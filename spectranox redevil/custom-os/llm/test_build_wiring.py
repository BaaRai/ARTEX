"""Tests for the build wiring of the Spectranox OS image.

Each test exercises one piece of the build on its own, in temporary folders,
without building an image:
  - sign-manifest.sh never makes a new vendor key unless asked to;
  - the builder image and its sync script ship every runtime module that
    build-iso.sh puts into the OS;
  - the package lists install what the boot menu's encrypted persistence
    entry needs;
  - the packs that OS_PACKS names exist, build-iso.sh copies them, none of
    them switches a service on by being installed, and (in the builder) every
    package they name can still be installed from the Kali archive;
  - stage-ollama-models.py copies only the wanted models of an Ollama store;
  - hook 0300 installs a pinned Ollama only after its SHA-256 matches.

Run from llm/:  python3 -m unittest test_build_wiring
"""

import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OS_DIR = HERE.parent
ON_LINUX = sys.platform.startswith("linux")
SCRIPTS = OS_DIR / "live-build" / "scripts"
SECURITY = OS_DIR / "live-build" / "security"
SIGN_MANIFEST = SCRIPTS / "sign-manifest.sh"
BUILD_ISO = SCRIPTS / "build-iso.sh"
PATCH_TERMINAL = SCRIPTS / "patch-iso-terminal-ai.sh"
SYNC_TOOLS = SCRIPTS / "sync-container-tools.sh"
# The builder container mounts only live-build/, llm/ and os-config.env, so the
# Dockerfile can be named with SPECTRANOX_DOCKERFILE (a copy) when run there.
DOCKERFILE = Path(os.environ.get("SPECTRANOX_DOCKERFILE") or OS_DIR / "docker" / "Dockerfile.kali-builder")
STAGE_MODELS = SCRIPTS / "stage-ollama-models.py"
OLLAMA_HOOK = OS_DIR / "live-build" / "overlay" / "hooks" / "live" / "0300-install-ollama-deepseek.hook.chroot"
OS_CONFIG = OS_DIR / "os-config.env"


def read_lf(path):
    """File text with Windows line endings removed, as the build reads it."""
    return Path(path).read_text(encoding="utf-8").replace("\r\n", "\n")


def write_lf_copy(src, dest):
    """Copy a script with CR removed, the way the build runs every script."""
    Path(dest).write_text(read_lf(src), encoding="utf-8", newline="\n")
    return Path(dest)


def have(cmd):
    return shutil.which(cmd) is not None


# --------------------------------------------------------------------------
# B1. sign-manifest.sh and the vendor key
# --------------------------------------------------------------------------
@unittest.skipUnless(have("openssl") and have("bash"), "needs openssl and bash")
class SignManifestVendorKeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sign-key-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(SIGN_MANIFEST, self.tmp / "sign-manifest.sh")
        self.root = self.tmp / "root"
        lib = self.root / "usr" / "local" / "lib" / "spectranox"
        lib.mkdir(parents=True)
        for i in range(5):
            (lib / f"module_{i}.py").write_text(f"VALUE = {i}\n", encoding="utf-8")
        self.keydir = self.tmp / "keys"
        self.priv = self.keydir / "guard-private.pem"
        self.manifest = self.root / "etc" / "spectranox" / "integrity-manifest.json"

    def run_sign(self, new_key=None):
        env = {k: v for k, v in os.environ.items() if k != "SPECTRANOX_NEW_VENDOR_KEY"}
        if new_key is not None:
            env["SPECTRANOX_NEW_VENDOR_KEY"] = new_key
        return subprocess.run(
            ["bash", str(self.script), str(self.root), str(self.keydir), str(HERE)],
            env=env, capture_output=True, text=True, timeout=120)

    def test_a_missing_key_without_the_variable_stops_with_an_error_and_creates_no_key(self):
        res = self.run_sign()
        self.assertNotEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(str(self.priv), res.stderr)
        self.assertIn("backup", res.stderr)
        self.assertIn("SPECTRANOX_NEW_VENDOR_KEY=yes", res.stderr)
        self.assertFalse(self.priv.exists(), "a key file was created")
        self.assertFalse(self.manifest.exists(), "a manifest was written")

    def test_a_missing_key_with_a_value_other_than_yes_still_stops(self):
        res = self.run_sign(new_key="true")
        self.assertNotEqual(res.returncode, 0)
        self.assertFalse(self.priv.exists())

    def test_a_missing_key_with_the_variable_set_to_yes_creates_the_key_and_signs(self):
        res = self.run_sign(new_key="yes")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(self.priv.is_file())
        self.assertIn("creating the vendor Ed25519 key pair", res.stdout)
        self.assertIn("BACK UP", res.stdout)
        self.assertTrue(self.manifest.is_file())
        self.assertTrue(Path(str(self.manifest) + ".sig").is_file())
        self.assertIn("manifest signed and verified", res.stdout)

    def test_an_existing_key_is_used_unchanged_with_or_without_the_variable(self):
        self.keydir.mkdir()
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.priv)],
                       check=True, capture_output=True)
        before = self.priv.read_bytes()
        pub = subprocess.run(["openssl", "pkey", "-in", str(self.priv), "-pubout"],
                             check=True, capture_output=True).stdout
        for value in (None, "yes"):
            with self.subTest(SPECTRANOX_NEW_VENDOR_KEY=value):
                res = self.run_sign(new_key=value)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertNotIn("creating the vendor", res.stdout)
                self.assertEqual(self.priv.read_bytes(), before)
                self.assertEqual((self.root / "etc/spectranox/guard-public.pem").read_bytes(), pub)
                self.assertIn("manifest signed and verified", res.stdout)

    def test_only_the_throwaway_key_caller_asks_for_a_new_key(self):
        call = re.compile(r"^.*sign-manifest\.sh.*$", re.M)
        boot = [l for l in call.findall(read_lf(SCRIPTS / "make-boot-test-disk.sh")) if "bash" in l]
        self.assertTrue(boot)
        for line in boot:
            self.assertIn("SPECTRANOX_NEW_VENDOR_KEY=yes", line)
        for real in (SECURITY / "guard-root.sh", SECURITY / "apply-guard-to-iso.sh",
                     SECURITY / "build-update-bundle.sh", BUILD_ISO):
            with self.subTest(route=real.name):
                self.assertNotIn("SPECTRANOX_NEW_VENDOR_KEY", read_lf(real))


# --------------------------------------------------------------------------
# B2. Hand-kept module lists
# --------------------------------------------------------------------------
def modules_build_iso():
    m = re.search(r"^for pyf in ([^;]+); do", read_lf(BUILD_ISO), re.M)
    return [w for w in m.group(1).split() if w.endswith(".py")]


def modules_patch_terminal():
    return re.findall(r"/workspace/llm/(\S+\.py) > \"\$\{SQ\}/usr/local/lib/spectranox/",
                      read_lf(PATCH_TERMINAL))


def modules_dockerfile():
    return re.findall(r"^COPY llm/(\S+\.py) /usr/local/lib/spectranox/", read_lf(DOCKERFILE), re.M)


def modules_sync_copied():
    return re.findall(r"/workspace/llm/(\S+\.py) > /usr/local/lib/spectranox/", read_lf(SYNC_TOOLS))


def modules_sync_compiled():
    m = re.search(r"python3 -m py_compile((?:[^\n]*\\\n)+[^\n]*)", read_lf(SYNC_TOOLS))
    return re.findall(r"/usr/local/lib/spectranox/(\S+\.py)", m.group(1))


class ModuleListTests(unittest.TestCase):
    def test_the_runtime_module_list_of_build_iso_is_found(self):
        mods = modules_build_iso()
        self.assertIn("spectranox_os_actions.py", mods)
        self.assertGreaterEqual(len(mods), 8)

    def test_every_module_build_iso_ships_is_in_the_other_three_lists(self):
        others = {
            "live-build/scripts/patch-iso-terminal-ai.sh": (PATCH_TERMINAL, modules_patch_terminal),
            "docker/Dockerfile.kali-builder": (DOCKERFILE, modules_dockerfile),
            "live-build/scripts/sync-container-tools.sh": (SYNC_TOOLS, modules_sync_copied),
        }
        for name, (path, parse) in others.items():
            with self.subTest(file=name):
                if not path.is_file():
                    self.skipTest(f"{path} is not visible here; set SPECTRANOX_DOCKERFILE to a copy")
                mods = parse()
                missing = [f"{name} does not ship {mod}" for mod in modules_build_iso() if mod not in mods]
                self.assertEqual(missing, [], "\n".join(missing))

    def test_the_sync_script_syntax_checks_the_kali_tools_module(self):
        self.assertIn("spectranox_kali_tools.py", modules_sync_compiled())

    @unittest.skipUnless(DOCKERFILE.is_file(), "Dockerfile not visible here; set SPECTRANOX_DOCKERFILE")
    def test_the_builder_image_installs_the_programs_the_test_scripts_call(self):
        m = re.search(r"apt-get install -y --no-install-recommends \\\n(.*?)&& apt-get clean",
                      read_lf(DOCKERFILE), re.S)
        packages = re.findall(r"^\s+([a-z0-9][a-z0-9.+-]*) \\$", m.group(1), re.M)
        for pkg in ("squashfuse", "xvfb", "imagemagick"):
            with self.subTest(package=pkg):
                self.assertIn(pkg, packages)


# --------------------------------------------------------------------------
# B2b. The package lists and the boot menu the image inherits from Kali
# --------------------------------------------------------------------------
PACKAGE_LISTS = OS_DIR / "live-build" / "package-lists"


def packages_of(list_name):
    """Package names of a live-build list: one per line, '#' starts a comment."""
    return [line.strip() for line in read_lf(PACKAGE_LISTS / list_name).split("\n")
            if line.strip() and not line.lstrip().startswith("#")]


class EncryptedPersistencePackageTests(unittest.TestCase):
    """The boot menu comes from Kali's live-build-config and always offers
    "Live with USB Encrypted persistence". live-boot opens that volume inside the
    initramfs, and the initramfs holds cryptsetup and the dm-crypt module only when
    cryptsetup and cryptsetup-initramfs are installed in the image. The image of
    2026-12-20 had neither, so the entry could not open its volume."""

    def test_both_package_lists_install_what_the_encrypted_persistence_entry_needs(self):
        for list_name in ("spectranox-default.list.chroot", "spectranox-minimal.list.chroot"):
            for pkg in ("cryptsetup", "cryptsetup-initramfs"):
                with self.subTest(list=list_name, package=pkg):
                    self.assertIn(pkg, packages_of(list_name))

    def test_the_desktop_list_has_the_package_kali_puts_in_every_live_image(self):
        # kali-config/variant-default: "Live images always want these": kali-linux-core, kali-desktop-live
        self.assertIn("kali-desktop-live", packages_of("spectranox-default.list.chroot"))


# --------------------------------------------------------------------------
# B2c. Packs: the extra package lists that OS_PACKS names
# --------------------------------------------------------------------------
# Packages that change how the system behaves the moment they are installed (read
# from their maintainer scripts on 2026-12-22). They belong to the mode that needs
# them, behind that mode's own switch, never to a list that is always installed.
SWITCH_ON_WHEN_INSTALLED = {
    "usbguard": "its daemon is enabled on install and blocks every USB device it has no rule for",
    "ferm": "it is enabled on install with a default rule set that drops incoming connections",
    "memlockd": "it is a daemon that is enabled on install",
    "clamav": "it brings clamav-freshclam, a daemon that fetches signatures at every start",
    "clamav-freshclam": "it is a daemon, enabled on install, that fetches signatures at every start",
    "geoclue-2.0": "it is a location service whose agent starts with the desktop and approves location requests",
}
# Members of kali-tools-forensics that pack-forensics leaves out, each with its reason.
FORENSICS_LEFT_OUT = {
    "ollydbg": "needs Wine (about 1.2 GB) and is a 32-bit Windows program the image's Wine cannot start",
    "chkrootkit": "recommends a mail server: on the real image it brought exim4, a daily timer and cron jobs",
    "rkhunter": "recommends a mail server: on the real image it brought exim4 and cron jobs",
}
# live-build/apt/*.pref: packages apt must never install, not even as a "recommended" extra.
APT_RULES = OS_DIR / "live-build" / "apt"


def never_install_names():
    """Package names that the rules in live-build/apt pin to -1."""
    names = set()
    for pref in sorted(APT_RULES.glob("*.pref")):
        for record in re.split(r"\n\s*\n", read_lf(pref)):
            package = re.search(r"^Package: (.+)$", record, re.M)
            priority = re.search(r"^Pin-Priority: (-?\d+)$", record, re.M)
            if package and priority and int(priority.group(1)) < 0:
                names.update(package.group(1).split())
    return names


def always_installed_lists():
    """The lists a default build installs: the tier list, Parrot core, the packs of OS_PACKS."""
    packs = (os_config_value("OS_PACKS") or "").split()
    return ["spectranox-default.list.chroot", "parrot-compat-core.list.chroot"] + \
           [f"pack-{pack}.list.chroot" for pack in packs]


class PackListTests(unittest.TestCase):
    def test_os_config_names_packs_and_every_pack_has_its_list(self):
        value = os_config_value("OS_PACKS")
        self.assertIsNotNone(value, "os-config.env has no OS_PACKS line")
        for pack in value.split():
            with self.subTest(pack=pack):
                self.assertTrue((PACKAGE_LISTS / f"pack-{pack}.list.chroot").is_file(),
                                f"OS_PACKS names '{pack}' but pack-{pack}.list.chroot does not exist")

    def test_the_default_tier_installs_the_whole_kali_default_set(self):
        self.assertIn("kali-linux-default", packages_of("spectranox-default.list.chroot"))

    def test_every_line_of_every_list_is_one_package_name(self):
        for path in sorted(PACKAGE_LISTS.glob("*.list.chroot")):
            for name in packages_of(path.name):
                with self.subTest(list=path.name, line=name):
                    self.assertRegex(name, r"^[a-z0-9][a-z0-9+.-]+$")

    def test_no_pack_names_a_package_twice(self):
        for path in sorted(PACKAGE_LISTS.glob("pack-*.list.chroot")):
            names = packages_of(path.name)
            twice = sorted({name for name in names if names.count(name) > 1})
            with self.subTest(list=path.name):
                self.assertEqual(twice, [])

    def test_no_always_installed_list_has_a_package_that_switches_itself_on(self):
        for list_name in always_installed_lists():
            names = packages_of(list_name)
            for pkg, why in SWITCH_ON_WHEN_INSTALLED.items():
                with self.subTest(list=list_name, package=pkg):
                    self.assertNotIn(pkg, names, f"{pkg} must wait for its mode: {why}")

    def test_the_forensics_pack_leaves_out_what_it_says_it_leaves_out(self):
        names = packages_of("pack-forensics.list.chroot")
        for pkg, why in FORENSICS_LEFT_OUT.items():
            with self.subTest(package=pkg):
                self.assertNotIn(pkg, names, why)


class BuildIsoPackBlockTests(unittest.TestCase):
    """Runs build-iso.sh's own pack block against lists in a temporary folder."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="iso-packs-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.lists = self.tmp / "lists"
        self.lists.mkdir()
        (self.lists / "pack-alpha.list.chroot").write_bytes(b"# a comment\r\none\r\n\r\ntwo\r\n")
        (self.lists / "pack-beta.list.chroot").write_bytes(b"three\n")
        m = re.search(r"^# Packs: extra package lists named in OS_PACKS.*?^fi$", read_lf(BUILD_ISO), re.M | re.S)
        self.assertIsNotNone(m, "pack block not found in build-iso.sh")
        block = m.group(0).replace("/workspace/live-build/package-lists", self.lists.as_posix())
        self.block = self.tmp / "block.sh"
        self.block.write_text("set -euo pipefail\n" + block + "\n", encoding="utf-8", newline="\n")
        self.variant = self.tmp / "variant"
        (self.variant / "package-lists").mkdir(parents=True)

    def run_block(self, packs, tier="default", desktop="xfce"):
        env = dict(os.environ, VARIANT_DIR=self.variant.as_posix(), OS_PACKAGE_TIER=tier, OS_DESKTOP=desktop)
        env.pop("OS_PACKS", None)
        if packs is not None:
            env["OS_PACKS"] = packs
        return subprocess.run(["bash", self.block.as_posix()], env=env, capture_output=True, text=True, timeout=60)

    def copied(self):
        return sorted(p.name for p in (self.variant / "package-lists").iterdir())

    def test_the_named_packs_are_copied_without_carriage_returns(self):
        res = self.run_block("alpha beta")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.copied(), ["pack-alpha.list.chroot", "pack-beta.list.chroot"])
        self.assertNotIn(b"\r", (self.variant / "package-lists" / "pack-alpha.list.chroot").read_bytes())
        self.assertIn("'alpha' (2 packages)", res.stdout)

    def test_an_empty_os_packs_copies_nothing(self):
        res = self.run_block("")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.copied(), [])

    def test_an_unset_os_packs_means_features_and_forensics(self):
        res = self.run_block(None)          # neither list exists in the temporary folder
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("'features'", res.stderr)

    def test_a_pack_without_a_list_stops_the_build_and_names_it(self):
        res = self.run_block("alpha gamma")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("'gamma'", res.stderr)

    def test_the_minimal_tier_takes_no_pack(self):
        res = self.run_block("alpha", tier="minimal")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.copied(), [])


class NeverInstallRuleTests(unittest.TestCase):
    """live-build/apt/*.pref and the block of build-iso.sh that hands them to live-build."""

    def test_the_rules_keep_the_location_service_out(self):
        self.assertIn("geoclue-2.0", never_install_names())

    def test_every_rule_file_has_only_lines_apt_reads(self):
        for pref in sorted(APT_RULES.glob("*.pref")):
            self.assertRegex(pref.name, r"^[A-Za-z0-9_.-]+\.pref$")
            for line in read_lf(pref).split("\n"):
                with self.subTest(file=pref.name, line=line):
                    self.assertRegex(line, r"^(Explanation:( .*)?|Package: \S.*|Pin: \S.*|Pin-Priority: -?\d+|)$")

    def test_build_iso_hands_the_rules_to_live_build_under_a_name_that_stays(self):
        tmp = Path(tempfile.mkdtemp(prefix="iso-apt-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        rules = tmp / "apt"
        rules.mkdir()
        (rules / "one.pref").write_bytes(b"Explanation: test\r\nPackage: alpha beta\r\nPin: release *\r\nPin-Priority: -1\r\n")
        m = re.search(r"^# APT rules: packages that must never come in.*?^done$", read_lf(BUILD_ISO), re.M | re.S)
        self.assertIsNotNone(m, "APT rule block not found in build-iso.sh")
        script = tmp / "block.sh"
        script.write_text("set -euo pipefail\n" + m.group(0).replace("/workspace/live-build/apt", rules.as_posix()) + "\n",
                          encoding="utf-8", newline="\n")
        variant = tmp / "variant"
        res = subprocess.run(["bash", script.as_posix()], env=dict(os.environ, VARIANT_DIR=variant.as_posix()),
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        # live-build (chroot_archives) copies archives/NAME.pref into the build AND into the finished
        # system; a file named NAME.pref.chroot is removed again when the build ends.
        self.assertEqual(sorted(p.name for p in (variant / "archives").iterdir()), ["one.pref"])
        self.assertNotIn(b"\r", (variant / "archives" / "one.pref").read_bytes())
        self.assertIn("never install alpha beta", res.stdout)


PATCH_PACKAGES = SCRIPTS / "patch-iso-packages.sh"


@unittest.skipUnless(have("bash"), "needs bash")
class ProjectPartsTests(unittest.TestCase):
    """Step 5a of patch-iso-packages.sh: the project's home screen and programs, which no
    package brings, go into the image from the project's files (the owner, 2026-12-23:
    the clock fix and the AI texts must reach the image the patch makes)."""

    def section(self):
        text = read_lf(SCRIPTS / "patch-iso-packages.sh")
        return text[text.index("# --- the project's own parts"):text.index("# --- the initramfs ---")]

    def test_the_parts_go_in_after_the_last_look_and_before_the_rules_and_the_signature(self):
        text = read_lf(SCRIPTS / "patch-iso-packages.sh")
        order = ['cat "${KEPT}/restored.txt" >> "${KEPT}/restored-first.txt"', "\ninstall_home_screen\n", "\ninstall_programs\n",
                 'python3 "${SCRIPTS}/debrand_image.py" "$SQ" "$HOME_UI"', "\nclear_leftovers\n", "\nclear_new_bytecode\n",
                 'python3 -B "${SCRIPTS}/package_settings.py" "$SQ"', 'package_settings.py" --check "$SQ"', "\nlogs_after\n",
                 'bash "${SECURITY}/guard-root.sh" "$SQ" "$KEYDIR"', "the signed manifest does not hold"]
        places = [text.index(o) for o in order]
        self.assertEqual(places, sorted(places), "the order of step 5a, 5b, 5c and the signature")

    @unittest.skipUnless(ON_LINUX, "runs the shell functions and the installers on a scratch root")
    def test_the_parts_are_installed_from_the_project_and_held_against_it(self):
        tmp = Path(tempfile.mkdtemp(prefix="iso-parts-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        root, work = tmp / "root", tmp / "work"
        for d in (root / "etc/xdg/autostart", work):
            d.mkdir(parents=True)
        script = tmp / "parts.sh"
        script.write_text("set -euo pipefail\n" + self.section() + "\ninstall_home_screen\ninstall_programs\n",
                          encoding="utf-8", newline="\n")
        env = dict(os.environ, SQ=root.as_posix(), WORK=work.as_posix(), SCRIPTS=SCRIPTS.as_posix(),
                   HOME_UI=(OS_DIR / "live-build" / "home-ui").as_posix(), LLM_DIR=(OS_DIR / "llm").as_posix(),
                   LB_DIR=(OS_DIR / "live-build").as_posix())
        res = subprocess.run(["bash", script.as_posix()], env=env, capture_output=True, text=True, timeout=300)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        shell = read_lf(OS_DIR / "live-build" / "home-ui" / "spectranox-shell.py")
        self.assertEqual((root / "usr/local/share/spectranox-shell/shell.py").read_text(encoding="utf-8"), shell)
        self.assertEqual((root / "usr/local/bin/spectranox").read_text(encoding="utf-8"), read_lf(OS_DIR / "llm" / "spectranox-cli.py"))
        self.assertEqual((root / "usr/local/bin/protocol").read_text(encoding="utf-8"), read_lf(OS_DIR / "llm" / "spectranox-protocol.py"))
        self.assertTrue(os.access(root / "usr/local/bin/spectranox", os.X_OK))
        self.assertEqual(os.readlink(root / "usr/bin/spectranox"), "/usr/local/bin/spectranox")
        self.assertIn("home screen installed from", res.stdout)
        record = (work / "programs.txt").read_text().splitlines()
        self.assertEqual(len(record), 27, "the files of the AI command, the protocol command and its library")
        for part in ("spectranox_opsec_switch.py", "spectranox_tor_identity.py", "spectranox_blackarch.py", "blackarch-pack.json",
                     "spectranox_banner_art.py", "spectranox_astrarex.py"):
            self.assertTrue(any(line.endswith(f"  /usr/local/lib/spectranox/{part}") for line in record), part)
            self.assertEqual((root / "usr/local/lib/spectranox" / part).read_text(encoding="utf-8"), read_lf(OS_DIR / "llm" / part))
        # The launchers of the tools and the session start of the remote link are held against the project too.
        for launcher in sorted((OS_DIR / "live-build" / "home-ui" / "launchers").glob("*.desktop")):
            self.assertTrue((root / "usr/share/applications" / launcher.name).is_file(), launcher.name)
        self.assertTrue((root / "etc/xdg/autostart/spectranox-remote-link.desktop").is_file())
        self.assertTrue(any(line.endswith("  /usr/local/bin/protocol") for line in record), record)
        self.assertTrue(any(line.endswith("  /usr/local/lib/spectranox/spectranox_doomsday.py") for line in record), record)
        # An installer that leaves a program other than the project's stops the step, by its own comparison:
        # here a stand-in for apply-doomsday.sh writes over the AI command after it was copied in.
        scripts = tmp / "scripts"
        shutil.copytree(SCRIPTS, scripts, ignore=shutil.ignore_patterns("__pycache__"))
        (scripts / "apply-doomsday.sh").write_text('#!/bin/bash\necho "not the project\'s" >> "$1/usr/local/bin/spectranox"\n',
                                                     encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], env=dict(env, SCRIPTS=scripts.as_posix()), capture_output=True,
                             text=True, timeout=300)
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("/usr/local/bin/spectranox in the image is not the project's spectranox-cli.py", res.stderr)
        # So does a home screen installer that leaves another shell.
        (scripts / "apply-doomsday.sh").write_text((SCRIPTS / "apply-doomsday.sh").read_text(encoding="utf-8"), encoding="utf-8")
        (scripts / "apply-home-ui.sh").write_text('#!/bin/bash\nmkdir -p "$1/usr/local/share/spectranox-shell"\n'
                                                  'echo other > "$1/usr/local/share/spectranox-shell/shell.py"\n',
                                                  encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], env=dict(env, SCRIPTS=scripts.as_posix()), capture_output=True,
                             text=True, timeout=300)
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("the image's home screen is not the project's spectranox-shell.py", res.stderr)
        # And one that leaves a launcher of the project out.
        (scripts / "apply-home-ui.sh").write_text(
            (SCRIPTS / "apply-home-ui.sh").read_text(encoding="utf-8").replace("\r\n", "\n")
            + '\nrm -f "${ROOT}/usr/share/applications/spectranox-chat-page.desktop"\n', encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], env=dict(env, SCRIPTS=scripts.as_posix()), capture_output=True,
                             text=True, timeout=300)
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("the launcher spectranox-chat-page.desktop was not installed", res.stderr)


class InstallerAnswersTests(unittest.TestCase):
    """The installer answers build-iso.sh gives a full build (the owner, 2026-12-23: every
    installation asks for its own account name and password; root stays locked)."""

    def block(self):
        m = re.search(r"^PRESEED_FILE=.*?^EOF$", read_lf(BUILD_ISO), re.M | re.S)
        self.assertIsNotNone(m, "installer answer block not found in build-iso.sh")
        return m.group(0)

    def test_no_account_answers_and_the_hostname_stays(self):
        block = self.block()
        for gone in ("passwd/user-fullname", "passwd/username", "passwd/user-password", "OS_PASSWORD", "OS_USER"):
            self.assertNotIn(gone, block)
        self.assertIn("d-i netcfg/get_hostname string ${OS_HOSTNAME}", block)

    def test_the_hostname_is_forced_whatever_the_network_says(self):
        # The installer's network program takes the answer to its hostname question only until
        # the network hands out a name; after a name it cannot use it puts the base system's
        # name there (the word is built into the program) and shows the question filled in
        # with it. "d-i netcfg/hostname string <name>" is the installer's own way to fix the
        # name. debrand_iso.py adds the same line to a start file that lacks it, and its
        # --check names a start file without it.
        block = self.block()
        lines = block.splitlines()
        asked = lines.index("d-i netcfg/get_hostname string ${OS_HOSTNAME}")
        self.assertEqual(lines[asked + 1], "d-i netcfg/hostname string ${OS_HOSTNAME}")
        self.assertEqual(lines[asked + 2], "EOF")
        self.assertEqual(block.count("netcfg/hostname"), 1)
        source = read_lf(SCRIPTS / "debrand_iso.py")
        self.assertIn('HOSTNAME_FORCED = "netcfg/hostname"', source)
        self.assertIn("with_forced_hostname(without_account(old)", source, "the start files of an image built before get it too")

    def test_the_block_runs_and_refuses_an_answer_file_without_root_locked(self):
        tmp = Path(tempfile.mkdtemp(prefix="iso-answers-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        answers = tmp / "kali-config/common/includes.installer/preseed.cfg"
        answers.parent.mkdir(parents=True)
        script = tmp / "block.sh"
        script.write_text("set -euo pipefail\n" + self.block() + "\n", encoding="utf-8", newline="\n")
        env = dict(os.environ, LB_REPO_DIR=tmp.as_posix(), OS_HOSTNAME="spectranox")
        answers.write_text("d-i passwd/root-login boolean false\n", encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr)
        text = answers.read_text(encoding="utf-8")
        self.assertIn("d-i netcfg/get_hostname string spectranox\n", text)
        self.assertTrue(text.endswith("d-i netcfg/get_hostname string spectranox\nd-i netcfg/hostname string spectranox\n"),
                        "the name is forced right after its answer")
        self.assertNotIn("passwd/user", text)
        answers.write_text("d-i debian-installer/locale string en_US.UTF-8\n", encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], env=env, capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0, "an answer file that no longer keeps root locked stops the build")
        self.assertIn("root locked", res.stderr)


class PackagePatchListTests(unittest.TestCase):
    """patch-iso-packages.sh installs into an existing ISO what a full build would install.
    Its two --print modes show that choice without opening anything; here it is held
    against the choice build-iso.sh makes."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pkg-patch-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(PATCH_PACKAGES, self.tmp / "patch-iso-packages.sh")

    def run_print(self, mode, config=None, lists=None):
        cfg = self.tmp / "os-config.env"
        cfg.write_text(config if config is not None else read_lf(OS_CONFIG), encoding="utf-8", newline="\n")
        env = dict(os.environ, OS_CONFIG_FILE=cfg.as_posix(), LISTS_DIR=(lists or PACKAGE_LISTS).as_posix())
        return subprocess.run(["bash", self.script.as_posix(), mode], env=env, capture_output=True, text=True, timeout=60)

    def test_it_installs_the_lists_a_default_build_installs(self):
        res = self.run_print("--print-lists")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([Path(line).name for line in res.stdout.split()], always_installed_lists())

    def test_its_names_are_the_packages_of_those_lists(self):
        res = self.run_print("--print-names")
        self.assertEqual(res.returncode, 0, res.stderr)
        expected = sorted({name for list_name in always_installed_lists() for name in packages_of(list_name)})
        self.assertEqual(sorted(res.stdout.split()), expected)
        self.assertIn("kali-linux-default", res.stdout.split())
        self.assertIn("cryptsetup-initramfs", res.stdout.split())

    def test_the_tier_the_parrot_profile_and_the_packs_are_followed(self):
        base = 'OS_DESKTOP="xfce"\nOS_PACKAGE_TIER="{tier}"\nOS_PARROT_PARITY="{parrot}"\nOS_PACKS="{packs}"\n'
        cases = (
            (dict(tier="default", parrot="core", packs=""),
             ["spectranox-default.list.chroot", "parrot-compat-core.list.chroot"], None),
            (dict(tier="default", parrot="none", packs="features"),
             ["spectranox-default.list.chroot", "pack-features.list.chroot"], None),
            (dict(tier="default", parrot="everything", packs=""),
             ["spectranox-default.list.chroot", "parrot-compat-core.list.chroot", "parrot-compat-extra.list.chroot"], None),
            (dict(tier="large", parrot="none", packs=""), ["spectranox-default.list.chroot"], "kali-linux-large"),
        )
        for values, lists, extra_name in cases:
            with self.subTest(**values):
                res = self.run_print("--print-lists", base.format(**values))
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual([Path(line).name for line in res.stdout.split()], lists)
                names = self.run_print("--print-names", base.format(**values)).stdout.split()
                self.assertEqual("kali-linux-large" in names, extra_name == "kali-linux-large")

    def test_it_refuses_what_only_a_full_build_can_do(self):
        for config in ('OS_DESKTOP="xfce"\nOS_PACKAGE_TIER="minimal"\n', 'OS_DESKTOP="kde"\nOS_PACKAGE_TIER="default"\n',
                       'OS_DESKTOP="minimal"\nOS_PACKAGE_TIER="default"\n'):
            with self.subTest(config=config):
                res = self.run_print("--print-names", config)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("full build", res.stderr)

    def test_a_pack_without_a_list_is_refused_by_name(self):
        res = self.run_print("--print-names", 'OS_DESKTOP="xfce"\nOS_PACKAGE_TIER="default"\nOS_PACKS="features gamma"\n')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("'gamma'", res.stderr)

    def test_comments_blank_lines_and_carriage_returns_are_not_names(self):
        lists = self.tmp / "lists"
        lists.mkdir()
        (lists / "spectranox-default.list.chroot").write_bytes(b"# a comment\r\n\r\n  alpha  \r\nbeta\r\n   # indented comment\r\nalpha\r\n")
        res = self.run_print("--print-names", 'OS_DESKTOP="xfce"\nOS_PACKAGE_TIER="default"\nOS_PARROT_PARITY="none"\nOS_PACKS=""\n', lists)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split("\n"), ["alpha", "beta", ""])


def off_units_of_the_build():
    """The units apply-os-optimizations.sh switches off after the packages are in."""
    text = read_lf(SCRIPTS / "apply-os-optimizations.sh")
    block = re.search(r"^DISABLE_UNITS=\(\n(.*?)^\)", text, re.S | re.M).group(1)
    return [line.strip() for line in block.splitlines() if line.strip() and not line.strip().startswith("#")]


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux (symbolic links, GNU tools)")
class PackagePatchRootTests(unittest.TestCase):
    """What patch-iso-packages.sh does to the unpacked system around the install, on a
    made-up system tree: the script is read as a library and its functions are called.
    (The parts that need a real Debian system, dpkg and a chroot, are exercised on the
    image itself before a bake.)"""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pkg-patch-root-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(PATCH_PACKAGES, self.tmp / "patch-iso-packages.sh")
        self.work = self.tmp / "work"
        self.root = self.work / "squashfs-root"
        self.kept = self.work / "kept"
        self.root.mkdir(parents=True)
        self.kept.mkdir()

    def lib(self, body, check=True):
        script = f'source "{self.script.as_posix()}"\nset_work "{self.work.as_posix()}"\n{body}\n'
        res = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120,
                             env=dict(os.environ, SCRIPTS=SCRIPTS.as_posix()))
        if check:
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        return res

    def put(self, rel, text="x", mode=None):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if mode is not None:
            path.chmod(mode)
        return path

    # -- reading the script as a library does nothing --------------------------
    def test_reading_it_as_a_library_runs_nothing(self):
        res = self.lib("echo read")
        self.assertEqual(res.stdout, "read\n")
        self.assertEqual(sorted(p.name for p in self.work.iterdir()), ["kept", "squashfs-root"])

    # -- the units a build switches off ----------------------------------------
    def test_the_units_to_switch_off_are_read_from_the_build_s_own_list(self):
        res = subprocess.run(["bash", self.script.as_posix(), "--print-off-units"], capture_output=True, text=True,
                             timeout=60, env=dict(os.environ, SCRIPTS=SCRIPTS.as_posix()))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), off_units_of_the_build())
        self.assertIn("tor.service", res.stdout.split())
        self.assertGreaterEqual(len(res.stdout.split()), 20)

    def test_a_build_script_without_that_list_stops_the_patch(self):
        scripts = self.tmp / "scripts"
        scripts.mkdir()
        write_lf_copy(SCRIPTS / "image-checks.sh", scripts / "image-checks.sh")
        (scripts / "apply-os-optimizations.sh").write_text("#!/bin/sh\necho nothing here\n", encoding="utf-8")
        res = subprocess.run(["bash", self.script.as_posix(), "--print-off-units"], capture_output=True, text=True,
                             timeout=60, env=dict(os.environ, SCRIPTS=scripts.as_posix()))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("DISABLE_UNITS", res.stderr)

    def test_only_the_links_the_install_made_for_those_units_are_taken_away(self):
        wants = self.root / "etc/systemd/system/multi-user.target.wants"
        wants.mkdir(parents=True)
        (wants / "postgresql.service").symlink_to("/usr/lib/systemd/system/postgresql.service")   # there before
        self.lib('switched_on "$WORK/on-before.txt"')
        (wants / "tor.service").symlink_to("/usr/lib/systemd/system/tor.service")
        (wants / "lvm2-monitor.service").symlink_to("/usr/lib/systemd/system/lvm2-monitor.service")
        (self.root / "etc/systemd/system/fstrim.timer").symlink_to("/usr/lib/systemd/system/fstrim.timer")
        deep = self.root / "etc/systemd/system/a/b"
        deep.mkdir(parents=True)
        (deep / "tor.service").symlink_to("/usr/lib/systemd/system/tor.service")                  # deeper than the build looks
        self.lib('off_units > "$WORK/off.txt"; switched_on "$WORK/on-after.txt"\n'
                 'comm -13 "$WORK/on-before.txt" "$WORK/on-after.txt" > "$WORK/made.txt"\n'
                 'switch_off_as_build "$WORK/made.txt" "$WORK/off.txt" "$WORK/switched-off.txt"')
        self.assertEqual((self.work / "switched-off.txt").read_text().split(),
                         ["system/fstrim.timer", "system/multi-user.target.wants/tor.service"])
        self.assertFalse((wants / "tor.service").is_symlink())
        self.assertFalse((self.root / "etc/systemd/system/fstrim.timer").is_symlink())
        self.assertTrue((wants / "lvm2-monitor.service").is_symlink())
        self.assertTrue((wants / "postgresql.service").is_symlink())
        self.assertTrue((deep / "tor.service").is_symlink())

    # -- what the build changed stays changed ----------------------------------
    def test_configuration_files_are_left_out_of_what_dpkg_reports(self):
        (self.tmp / "verify.txt").write_text(
            "??5??????   /usr/lib/os-release\n"
            "??5?????? c /etc/issue\n"
            "missing     /usr/share/grub/themes/kali/theme.txt\n"
            "missing   c /etc/default/grub.d/kali-themes.cfg\n"
            "?M5??????   /usr/sbin/update-initramfs\n"
            "??5?????? c /etc/xdg/menus/applications-merged/kali-applications.menu\n", encoding="utf-8")
        res = self.lib(f'verify_paths "{(self.tmp / "verify.txt").as_posix()}"')
        self.assertEqual(res.stdout.split("\n"), ["/usr/lib/os-release", "/usr/share/grub/themes/kali/theme.txt",
                                                  "/usr/sbin/update-initramfs", ""])

    def test_both_names_of_every_diversion_are_read(self):
        (self.tmp / "divert.txt").write_text(
            "diversion of /usr/sbin/update-initramfs to /usr/sbin/update-initramfs.orig.initramfs-tools by live-tools\n"
            "local diversion of /usr/share/applications/edb.desktop to /usr/share/applications/edb.desktop.disabled-by-kali-menu\n",
            encoding="utf-8")
        res = self.lib(f'diverted_paths "{(self.tmp / "divert.txt").as_posix()}"')
        self.assertEqual(res.stdout.split(), ["/usr/sbin/update-initramfs", "/usr/sbin/update-initramfs.orig.initramfs-tools",
                                              "/usr/share/applications/edb.desktop",
                                              "/usr/share/applications/edb.desktop.disabled-by-kali-menu"])

    def note(self, *paths):
        (self.kept / "paths.txt").write_text("".join(p + "\n" for p in sorted(paths)), encoding="utf-8")
        self.lib("note_paths")

    def test_an_upgrade_that_writes_over_a_build_change_is_undone(self):
        release = self.put("usr/lib/os-release", 'PRETTY_NAME="Spectranox Security OS"\n')
        motd = self.put("usr/bin/kali-motd", "#!/bin/sh\nexit 0\n", 0o755)
        machine_id = self.put("etc/machine-id", "")
        link = self.root / "usr/share/icons/start-here.svg"
        link.parent.mkdir(parents=True)
        link.symlink_to("spectranox.svg")
        untouched = self.put("usr/share/plymouth/plymouthd.defaults", "Theme=spectranox\n")
        self.note("/usr/lib/os-release", "/usr/bin/kali-motd", "/etc/machine-id", "/usr/share/icons/start-here.svg",
                  "/usr/share/plymouth/plymouthd.defaults", "/usr/share/grub/themes/kali/theme.txt",
                  "/usr/share/desktop-base/kali-theme/wallpaper.svg")
        # what an install with upgrades does
        release.write_text('PRETTY_NAME="Kali GNU/Linux Rolling"\n', encoding="utf-8")
        motd.chmod(0o700)
        machine_id.write_text("0123456789abcdef0123456789abcdef\n", encoding="utf-8")
        link.unlink()
        link.write_text("<svg/>", encoding="utf-8")
        self.put("usr/share/grub/themes/kali/theme.txt", "kali")
        self.put("usr/share/desktop-base/kali-theme/wallpaper.svg", "kali")
        self.put("usr/share/desktop-base/kali-theme/new-in-this-version.svg", "a file the build never took out")
        self.lib("keep_changes_after")
        self.assertEqual(release.read_text(encoding="utf-8"), 'PRETTY_NAME="Spectranox Security OS"\n')
        self.assertEqual(motd.stat().st_mode & 0o777, 0o755)
        self.assertEqual(machine_id.read_text(encoding="utf-8"), "")
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), "spectranox.svg")
        self.assertEqual(untouched.read_text(encoding="utf-8"), "Theme=spectranox\n")
        self.assertFalse((self.root / "usr/share/grub").exists(), "the folders that came back with a removed file go too")
        self.assertFalse((self.root / "usr/share/desktop-base/kali-theme/wallpaper.svg").exists())
        self.assertTrue((self.root / "usr/share/desktop-base/kali-theme/new-in-this-version.svg").exists(),
                        "a folder that holds something else is kept")
        restored = (self.kept / "restored.txt").read_text(encoding="utf-8").splitlines()
        self.assertEqual(sorted(line.split()[-1] for line in restored),
                         ["/etc/machine-id", "/usr/bin/kali-motd", "/usr/lib/os-release",
                          "/usr/share/desktop-base/kali-theme/wallpaper.svg", "/usr/share/grub/themes/kali/theme.txt",
                          "/usr/share/icons/start-here.svg"])
        self.lib("keep_changes_after")
        self.assertEqual((self.kept / "restored.txt").read_text(encoding="utf-8"), "", "a second pass has nothing to do")

    def test_a_folder_the_build_took_out_goes_again_unless_it_holds_files_the_build_never_saw(self):
        keep = self.put("usr/share/desktop-base/active-theme.txt")
        self.note("/usr/share/desktop-base/joy-theme", "/usr/share/desktop-base/joy-theme/wallpaper.svg",
                  "/usr/share/desktop-base/lines-theme", "/usr/share/desktop-base/lines-theme/grub/grub.png")
        # an upgraded package brings both folders back, one of them with a file that is new in its version
        self.put("usr/share/desktop-base/joy-theme/wallpaper.svg", "back")
        self.put("usr/share/desktop-base/lines-theme/grub/grub.png", "back")
        new_file = self.put("usr/share/desktop-base/lines-theme/new-in-this-version.svg", "new")
        self.lib("keep_changes_after")
        self.assertFalse((self.root / "usr/share/desktop-base/joy-theme").exists())
        self.assertFalse((self.root / "usr/share/desktop-base/lines-theme/grub").exists())
        self.assertTrue(new_file.exists())
        self.assertTrue(keep.exists())
        text = (self.kept / "restored.txt").read_text(encoding="utf-8")
        self.assertIn("taken out   /usr/share/desktop-base/joy-theme\n", text)
        self.assertIn("taken out   /usr/share/desktop-base/joy-theme/wallpaper.svg\n", text)
        self.assertIn("left in     /usr/share/desktop-base/lines-theme  (", text)

    def test_a_file_that_became_a_folder_stops_the_patch(self):
        self.put("usr/lib/os-release", "Spectranox\n")
        self.note("/usr/lib/os-release")
        (self.root / "usr/lib/os-release").unlink()
        (self.root / "usr/lib/os-release").mkdir()
        res = self.lib("keep_changes_after", check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("/usr/lib/os-release", res.stderr)

    def test_a_boot_theme_a_new_package_brings_is_taken_out_and_the_kept_ones_stay(self):
        for name in ("spectranox", "details", "text"):
            self.put(f"usr/share/plymouth/themes/{name}/{name}.plymouth")
        self.lib('themes_now > "$KEPT/themes-before.txt"')
        self.put("usr/share/plymouth/themes/kali/kali.plymouth")
        self.put("usr/share/grub/themes/kali/theme.txt")
        self.put("boot/grub/themes/kali/theme.txt")
        self.put("etc/default/grub.d/kali-themes.cfg")
        self.put("etc/default/grub.d/99-spectranox.cfg")
        self.lib("purge_new_themes")
        self.assertEqual(sorted((self.kept / "themes-purged.txt").read_text().split()),
                         ["boot/grub/themes/kali", "etc/default/grub.d/kali-themes.cfg", "usr/share/grub/themes/kali",
                          "usr/share/plymouth/themes/kali"])
        self.assertEqual(sorted(p.name for p in (self.root / "usr/share/plymouth/themes").iterdir()),
                         ["details", "spectranox", "text"])
        self.assertTrue((self.root / "etc/default/grub.d/99-spectranox.cfg").exists())

    # -- what a build clears away after its packages ---------------------------
    def test_host_keys_identity_and_leftovers_the_install_made_are_cleared_and_older_ones_stay(self):
        before = [self.put("etc/passwd-"), self.put("var/lib/dpkg/status-old"), self.put("root/.zshrc"),
                  self.put("var/tmp/from-the-build"), self.put("etc/ssh/sshd_config")]
        self.lib('leftover_candidates > "$KEPT/leftovers-before.txt"')
        made = [self.put(f"etc/ssh/ssh_host_{kind}_key{ext}") for kind in ("rsa", "ecdsa", "ed25519") for ext in ("", ".pub")]
        made += [self.put("etc/ssl/certs/ssl-cert-snakeoil.pem"), self.put("etc/ssl/private/ssl-cert-snakeoil.key"),
                 self.put("var/lib/dbus/machine-id"), self.put("etc/mdadm/mdadm.conf"), self.put("etc/shadow-"),
                 self.put("etc/zsh/zshenv.dpkg-dist"), self.put("var/cache/debconf/config.dat-old"),
                 self.put("var/cache/apt/pkgcache.bin"), self.put("var/tmp/apt-left"), self.put("root/.cache/x"),
                 self.put("boot/initrd.img-7.bak"), self.put("etc/.pwd.lock"),
                 self.put("var/lib/apt/listchanges"), self.put("var/lib/apt/listchanges-old")]
        before.append(self.put("var/lib/apt/extended_states"))
        hash_name = self.root / "etc/ssl/certs/0a1b2c3d.0"
        hash_name.symlink_to("ssl-cert-snakeoil.pem")
        other_cert = self.put("etc/ssl/certs/ca-certificates.crt")
        self.lib("clear_leftovers")
        for path in made:
            self.assertFalse(path.exists(), f"{path.relative_to(self.root)} should be cleared")
        self.assertFalse(hash_name.is_symlink(), "the certificate's hash name goes with it")
        self.assertFalse((self.root / "root/.cache").exists())
        for path in before + [other_cert]:
            self.assertTrue(path.exists(), f"{path.relative_to(self.root)} was there before and must stay")
        cleared = (self.kept / "leftovers-new.txt").read_text().split()
        self.assertIn("etc/ssh/ssh_host_ed25519_key", cleared)
        self.assertIn("root/.cache", cleared)
        self.assertNotIn("etc/passwd-", cleared)

    def test_compiled_python_files_the_install_made_are_deleted_and_older_ones_stay(self):
        old = self.put("usr/lib/python3/dist-packages/wx/__pycache__/core.cpython-314.pyc")
        source = self.put("usr/lib/python3/dist-packages/plaso/engine.py")
        self.lib('pyc_now > "$KEPT/pyc-before.txt"')
        made = [self.put("usr/lib/python3/dist-packages/plaso/__pycache__/engine.cpython-314.pyc"),
                self.put("usr/share/powershell-empire/empire/__pycache__/server.cpython-314.pyc"),
                self.put("usr/lib/python3/dist-packages/name with space/__pycache__/x.cpython-314.pyc")]
        outside = self.put("opt/tool/__pycache__/kept.cpython-314.pyc")       # a build's hook looks under /usr only
        self.lib("clear_new_bytecode")
        for path in made:
            self.assertFalse(path.exists(), path.name)
        for path in (old, source, outside):
            self.assertTrue(path.exists(), path.name)
        self.assertEqual(len((self.kept / "pyc-new.txt").read_text(encoding="utf-8").splitlines()), 3)
        self.lib("clear_new_bytecode")
        self.assertEqual((self.kept / "pyc-new.txt").read_text(encoding="utf-8"), "")

    def test_a_log_gets_its_old_content_back_and_a_log_the_install_started_is_emptied(self):
        old = self.put("var/log/dpkg.log", "from the build\n")
        nested = self.put("var/log/apt/history.log", "from the build\n")
        self.lib('cp -a "$SQ/var/log" "$KEPT/var-log"')
        old.write_text("from the build\nfrom the install\n", encoding="utf-8")
        nested.write_text("", encoding="utf-8")
        new = self.put("var/log/alternatives.log", "from the install\n")
        self.lib("logs_after")
        self.assertEqual(old.read_text(encoding="utf-8"), "from the build\n")
        self.assertEqual(nested.read_text(encoding="utf-8"), "from the build\n")
        self.assertEqual(new.read_text(encoding="utf-8"), "")

    def test_files_of_etc_that_read_differently_after_the_install_are_reported(self):
        same = self.put("etc/hostname", "spectranox\n")
        menu = self.put("etc/xdg/menus/applications-merged/kali-applications.menu", "<Menu/>\n")
        self.lib('etc_hashes > "$KEPT/etc-before.tsv"')
        menu.write_text("<Menu><Include/></Menu>\n", encoding="utf-8")
        self.put("etc/new-package.conf", "new files are not a change to an old one\n")
        res = self.lib("etc_changed")
        self.assertEqual(res.stdout.split(), ["/etc/xdg/menus/applications-merged/kali-applications.menu"])
        self.assertEqual(same.read_text(encoding="utf-8"), "spectranox\n")

    # -- the live-boot rule for a machine's disks, held against the initramfs --
    def initramfs_with(self, files):
        tree = self.tmp / "initramfs-tree"
        shutil.rmtree(tree, True)
        for rel, text in files.items():
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (tree / rel).write_text(text, encoding="utf-8")
        image = self.tmp / "initrd.img"
        subprocess.run(f'cd "{tree.as_posix()}" && find . -mindepth 1 | sed "s|^\\./||" | cpio -o -H newc --quiet | zstd -q -f -o "{image.as_posix()}"',
                       shell=True, check=True, capture_output=True, timeout=60)
        return image

    # The packaged rule, shortened, and the same rule with the condition of rule 1.
    STOCK_RULE = ('# pvscan and vgchange -aay are run below, once a volume group is complete\n'
                  'SUBSYSTEM!="block", GOTO="lvm_end"\nKERNEL!="dm-[0-9]*", GOTO="next"\nGOTO="lvm_scan"\nLABEL="next"\n'
                  'ACTION!="add", GOTO="lvm_end"\n\nLABEL="lvm_scan"\n\nENV{SYSTEMD_READY}="1"\n'
                  '# pvscan will check if this device completes a VG\n'
                  'IMPORT{program}="/usr/sbin/lvm pvscan"\nTEST!="/run/systemd/system", GOTO="lvm_direct_vgchange"\n'
                  'RUN+="/usr/bin/systemd-run /usr/sbin/lvm vgchange -aay"\nGOTO="lvm_end"\n'
                  'LABEL="lvm_direct_vgchange"\nRUN+="/usr/sbin/lvm vgchange -aay"\nLABEL="lvm_end"\n')
    CONDITION = '# spectranox-live-disks: a note\nIMPORT{cmdline}="boot"\nENV{boot}=="live", GOTO="lvm_end"\n'
    GUARDED_RULE = STOCK_RULE.replace('LABEL="lvm_scan"\n', 'LABEL="lvm_scan"\n' + CONDITION)
    RULE_PATH = "usr/lib/udev/rules.d/69-lvm.rules"
    BOOT_SCRIPT = "scripts/init-bottom/spectranox-live-disks"
    ORDER = "scripts/init-bottom/ORDER"
    ORDER_TEXT = '/scripts/init-bottom/spectranox-live-disks "$@"\n[ -e /conf/param.conf ] && . /conf/param.conf\n'

    def good_initramfs(self, replace=None, drop=()):
        files = {self.RULE_PATH: self.GUARDED_RULE, self.BOOT_SCRIPT: "#!/bin/sh\n", self.ORDER: self.ORDER_TEXT,
                 "usr/sbin/lvm": "", "etc/lvm/lvmlocal.conf": "local {\n}\n", "etc/lvm/lvm.conf": "config {\n}\n"}
        files.update(replace or {})
        for rel in drop:
            del files[rel]
        return files

    def check_rule(self, files, root=None):
        image = self.initramfs_with(files)
        root_arg = f' "{root.as_posix()}"' if root else ""
        return self.lib(f'list_initramfs "{image.as_posix()}" "$WORK/list.txt"\n'
                        f'check_live_disks_rule "{image.as_posix()}" "$WORK/list.txt" "$WORK"{root_arg}\necho "$LVM_NOTE"',
                        check=False)

    @unittest.skipUnless(have("cpio") and have("zstd"), "needs cpio and zstd")
    def test_an_initramfs_whose_lvm_rule_would_switch_volume_groups_on_at_a_live_boot_is_refused(self):
        late = self.STOCK_RULE.replace('RUN+="/usr/sbin/lvm vgchange -aay"\n',
                                       'RUN+="/usr/sbin/lvm vgchange -aay"\n' + self.CONDITION)
        cases = (
            ("the rule with its condition, the boot script and its place in the boot order", 0, self.good_initramfs()),
            ("no LVM in the initramfs at all", 0, {"init": "#!/bin/sh\n"}),
            ("a setting that is only a comment", 0,
             self.good_initramfs({"etc/lvm/lvmlocal.conf": '# auto_activation_volume_list = [ "vg1" ]\nlocal {\n}\n'})),
            ("the packaged rule as it is", 1, self.good_initramfs({self.RULE_PATH: self.STOCK_RULE})),
            ("one of the two lines only", 1,
             self.good_initramfs({self.RULE_PATH: self.GUARDED_RULE.replace('IMPORT{cmdline}="boot"\n', "")})),
            ("the condition below the line that scans", 1, self.good_initramfs({self.RULE_PATH: late})),
            ("something that switches a volume group on above the label", 1,
             self.good_initramfs({self.RULE_PATH: 'RUN+="/usr/sbin/lvm vgchange -aay"\n' + self.GUARDED_RULE})),
            ("a jump from above the label to a label below the condition", 1,
             self.good_initramfs({self.RULE_PATH: 'ENV{DM_X}=="1", GOTO="lvm_activate"\n' + self.GUARDED_RULE.replace(
                 'LABEL="lvm_direct_vgchange"', 'LABEL="lvm_activate"\nRUN+="/usr/sbin/lvm lvchange -ay"\nLABEL="lvm_direct_vgchange"')})),
            ("an initramfs whose main archive this check cannot read", 1, None),
            ("the rule under another name", 1,
             self.good_initramfs({"usr/lib/udev/rules.d/69-dm-lvm.rules": self.GUARDED_RULE}, drop=[self.RULE_PATH])),
            ("lvm in the initramfs and no rule for it", 1, self.good_initramfs(drop=[self.RULE_PATH])),
            ("the condition without the script that hands the rule to the running system", 1,
             self.good_initramfs({self.ORDER: "[ -e /conf/param.conf ] && . /conf/param.conf\n"}, drop=[self.BOOT_SCRIPT])),
            ("the boot script in the initramfs but not in the boot order", 1,
             self.good_initramfs({self.ORDER: "[ -e /conf/param.conf ] && . /conf/param.conf\n"})),
            ("an LVM setting that would follow an installed system", 1,
             self.good_initramfs({"etc/lvm/lvmlocal.conf": "local {\n}\nactivation {\n\tauto_activation_volume_list = []\n}\n"})),
            ("event activation switched off in lvm.conf", 1,
             self.good_initramfs({"etc/lvm/lvm.conf": "global {\n\tevent_activation = 0\n}\n"})),
        )
        for what, expected, files in cases:
            with self.subTest(what=what):
                if files is None:
                    # only an uncompressed archive, with lvm in it: nothing of its rules can be read
                    image = self.tmp / "initrd.img"
                    tree = self.tmp / "plain-tree"
                    (tree / "usr/sbin").mkdir(parents=True, exist_ok=True)
                    (tree / "usr/sbin/lvm").write_text("", encoding="utf-8")
                    subprocess.run(f'cd "{tree.as_posix()}" && find . -mindepth 1 | cpio -o -H newc --quiet > "{image.as_posix()}"',
                                   shell=True, check=True, capture_output=True, timeout=60)
                    res = self.lib(f'list_initramfs "{image.as_posix()}" "$WORK/list.txt"\n'
                                   f'check_live_disks_rule "{image.as_posix()}" "$WORK/list.txt" "$WORK"', check=False)
                    self.assertIn("could not be read", res.stderr)
                else:
                    res = self.check_rule(files)
                self.assertEqual(res.returncode, expected, res.stderr + res.stdout)
                if expected:
                    self.assertIn("ERROR", res.stderr)
                    self.assertNotIn("switches nothing on", res.stdout)
        self.assertIn("LVM rule switches nothing on at a live boot", self.check_rule(self.good_initramfs()).stdout)
        self.assertIn("no LVM in it", self.check_rule({"init": "#!/bin/sh\n"}).stdout)

    @unittest.skipUnless(have("cpio") and have("zstd"), "needs cpio and zstd")
    def test_an_initramfs_laid_out_as_a_real_one_is_read(self):
        """A real initramfs starts with an uncompressed archive (CPU microcode), its names
        can carry "./", and an older one has lvm at sbin/lvm."""
        tree, early = self.tmp / "main-tree", self.tmp / "early-tree"
        for folder in (tree, early):
            shutil.rmtree(folder, True)
        files = self.good_initramfs(drop=["usr/sbin/lvm"])
        files["sbin/lvm"] = ""
        for rel, text in files.items():
            (tree / rel).parent.mkdir(parents=True, exist_ok=True)
            (tree / rel).write_text(text, encoding="utf-8")
        (early / "kernel/x86/microcode").mkdir(parents=True)
        (early / "kernel/x86/microcode/AuthenticAMD.bin").write_bytes(b"\0" * 64)
        image = self.tmp / "initrd.img"
        subprocess.run(f'( cd "{early.as_posix()}" && find . -mindepth 1 | cpio -o -H newc --quiet ) > "{image.as_posix()}" && '
                       f'( cd "{tree.as_posix()}" && find . -mindepth 1 | cpio -o -H newc --quiet | zstd -q ) >> "{image.as_posix()}"',
                       shell=True, check=True, capture_output=True, timeout=60)
        res = self.lib(f'list_initramfs "{image.as_posix()}" "$WORK/list.txt"\n'
                       f'check_live_disks_rule "{image.as_posix()}" "$WORK/list.txt" "$WORK"\necho "$LVM_NOTE"\n'
                       f'initramfs_cat "{image.as_posix()}" etc/lvm/lvm.conf', check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("LVM rule switches nothing on at a live boot", res.stdout)
        self.assertIn("config {", res.stdout, "a file is read out of the main archive whatever comes before it")
        names = (self.work / "list.txt").read_text(encoding="utf-8").split()
        self.assertTrue(any(n.endswith("microcode/AuthenticAMD.bin") for n in names), "the first archive is listed too")
        self.assertTrue(any(n.endswith("sbin/lvm") for n in names))
        # the same image with the packaged rule is refused: the layout does not hide a rule from the check
        (tree / self.RULE_PATH).write_text(self.STOCK_RULE, encoding="utf-8")
        subprocess.run(f'( cd "{early.as_posix()}" && find . -mindepth 1 | cpio -o -H newc --quiet ) > "{image.as_posix()}" && '
                       f'( cd "{tree.as_posix()}" && find . -mindepth 1 | cpio -o -H newc --quiet | zstd -q ) >> "{image.as_posix()}"',
                       shell=True, check=True, capture_output=True, timeout=60)
        res = self.lib(f'list_initramfs "{image.as_posix()}" "$WORK/list.txt"\n'
                       f'check_live_disks_rule "{image.as_posix()}" "$WORK/list.txt" "$WORK"', check=False)
        self.assertNotEqual(res.returncode, 0)

    def system_root(self, files, links=None):
        root = self.tmp / "system-root"
        shutil.rmtree(root, True)
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        for rel, target in (links or {}).items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).symlink_to(target)
        return root

    @unittest.skipUnless(have("cpio") and have("zstd"), "needs cpio and zstd")
    def test_a_link_among_the_rule_files_is_read_inside_the_image(self):
        """A link is followed inside the image, never into the system the check runs on."""
        cases = (
            ("a rule switched off by a link to /dev/null", 0, {"etc/udev/rules.d/80-site.rules": "/dev/null"}),
            ("the rule's own name in /etc, as a link to the packaged rule", 1,
             {"etc/udev/rules.d/69-lvm.rules": "/usr/lib/udev/rules.d/69-lvm.rules"}),
            ("the rule's own name in /etc, as a link to nothing", 1, {"etc/udev/rules.d/69-lvm.rules": "/dev/null"}),
            ("another name that leads to the packaged rule", 1,
             {"etc/udev/rules.d/90-again.rules": "/usr/lib/udev/rules.d/69-lvm.rules"}),
            ("another name that leads to it by a path of its own", 1,
             {"etc/udev/rules.d/90-again.rules": "../../../usr/lib/udev/rules.d/69-lvm.rules"}),
        )
        for what, expected, links in cases:
            with self.subTest(what=what):
                res = self.check_rule(self.good_initramfs(), root=self.system_root(self.GOOD_ROOT, links))
                self.assertEqual(res.returncode, expected, res.stderr + res.stdout)

    GOOD_ROOT = {"usr/sbin/lvm": "", "usr/lib/udev/rules.d/69-lvm.rules": STOCK_RULE,
                 "usr/lib/udev/rules.d/56-lvm.rules": 'IMPORT{program}="/usr/sbin/dmsetup splitname"\n',
                 "etc/lvm/lvm.conf": "config {\n}\n"}

    @unittest.skipUnless(have("cpio") and have("zstd"), "needs cpio and zstd")
    def test_the_running_system_s_own_rules_and_settings_are_held_against_the_rule_too(self):
        cases = (
            ("the packaged rule, which the boot script's copy stands in for", 0, {}, self.good_initramfs()),
            ("a rule of the same name in /etc, which goes before the boot script's copy", 1,
             {"etc/udev/rules.d/69-lvm.rules": self.STOCK_RULE}, self.good_initramfs()),
            ("another rule that switches volume groups on", 1,
             {"usr/lib/udev/rules.d/70-site.rules": 'RUN+="/usr/sbin/lvm vgchange -aay"\n'}, self.good_initramfs()),
            ("lvm in the system and none in its initramfs", 1, {}, {"init": "#!/bin/sh\n"}),
            ("a setting in the system's lvm.conf", 1,
             {"etc/lvm/lvm.conf": "activation {\n\tauto_activation_volume_list = []\n}\n"}, self.good_initramfs()),
        )
        for what, expected, extra, files in cases:
            with self.subTest(what=what):
                res = self.check_rule(files, root=self.system_root(dict(self.GOOD_ROOT, **extra)))
                self.assertEqual(res.returncode, expected, res.stderr + res.stdout)
                if expected:
                    self.assertIn("ERROR", res.stderr)

    @unittest.skipUnless(have("cpio") and have("zstd") and have("mksquashfs") and have("unsquashfs"),
                         "needs cpio, zstd and squashfs-tools")
    def test_a_finished_image_is_checked_from_its_initramfs_and_its_squashfs(self):
        def squashfs(files):
            image = self.tmp / "filesystem.squashfs"
            image.unlink(missing_ok=True)
            subprocess.run(["mksquashfs", self.system_root(files).as_posix(), image.as_posix(), "-noappend", "-quiet"],
                           check=True, capture_output=True, timeout=120)
            return image

        def check(files, initramfs):
            return self.lib(f'check_live_disks_of "{self.initramfs_with(initramfs).as_posix()}" "{squashfs(files).as_posix()}" '
                            f'"$WORK/of"\necho "$LVM_NOTE"', check=False)

        res = check(self.GOOD_ROOT, self.good_initramfs())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("switches nothing on", res.stdout)
        bad = check(dict(self.GOOD_ROOT, **{"etc/udev/rules.d/69-lvm.rules": self.STOCK_RULE}), self.good_initramfs())
        self.assertNotEqual(bad.returncode, 0)
        self.assertNotEqual(check(self.GOOD_ROOT, self.good_initramfs({self.RULE_PATH: self.STOCK_RULE})).returncode, 0)
        not_an_image = self.tmp / "not.squashfs"
        not_an_image.write_text("no squashfs\n", encoding="utf-8")
        res = self.lib(f'check_live_disks_of "{self.initramfs_with(self.good_initramfs()).as_posix()}" '
                       f'"{not_an_image.as_posix()}" "$WORK/of"', check=False)
        self.assertNotEqual(res.returncode, 0, "an image that cannot be read is not passed")
        self.assertIn("could not be read", res.stderr)

    def test_a_file_that_names_the_builder_is_found(self):
        self.put("etc/mailname", "5aea6480562e\n")
        self.put("var/lib/dpkg/info/x.list", "/usr/bin/x\n")
        self.put("var/lib/apt/lists/archive_Packages", "5aea6480562e is only apt's own index, put aside anyway\n")
        res = self.lib("BUILDER_NAME=5aea6480562e; name_leaks")
        self.assertEqual(res.stdout.split(), ["etc/mailname"])
        self.assertEqual(self.lib("BUILDER_NAME=; name_leaks").stdout, "")

    def test_cryptsetup_is_announced_to_the_initramfs_once_and_only_when_it_is_installed(self):
        hook = self.put("etc/cryptsetup-initramfs/conf-hook", "# comment\n#CRYPTSETUP=\nKEYFILE_PATTERN=\n")
        self.lib("enable_cryptsetup_in_initramfs")
        self.assertFalse((self.root / "etc/initramfs-tools/conf.d/cryptsetup").exists())
        self.assertIn("#CRYPTSETUP=", hook.read_text(encoding="utf-8"))
        self.put("usr/sbin/cryptsetup", "", 0o755)
        self.lib("enable_cryptsetup_in_initramfs; enable_cryptsetup_in_initramfs")
        self.assertEqual(hook.read_text(encoding="utf-8"), "# comment\nCRYPTSETUP=y\nKEYFILE_PATTERN=\n")
        self.assertEqual((self.root / "etc/initramfs-tools/conf.d/cryptsetup").read_text(encoding="utf-8"),
                         "CRYPTSETUP=yes\nexport CRYPTSETUP\n")

    # -- the rebuilt initramfs must still start the live system ----------------
    KERNEL = "7.2.15+kali-amd64"
    OLD_INITRAMFS = ["init", "conf/initramfs.conf", "scripts/live", "scripts/init-top/udev", "usr/lib/live/boot/9990-main.sh",
                     f"usr/lib/modules/{KERNEL}/kernel/fs/squashfs/squashfs.ko.xz",
                     f"usr/lib/modules/{KERNEL}/kernel/fs/overlayfs/overlay.ko.xz",
                     "usr/share/plymouth/themes/spectranox/frames/boot-001.png"]

    def initramfs_check(self, new, old=None, kernel=None):
        (self.tmp / "old.list").write_text("".join(n + "\n" for n in (self.OLD_INITRAMFS if old is None else old)), encoding="utf-8")
        (self.tmp / "new.list").write_text("".join(n + "\n" for n in new), encoding="utf-8")
        return self.lib(f'check_initramfs "{(self.tmp / "old.list").as_posix()}" "{(self.tmp / "new.list").as_posix()}" '
                        f'"{kernel or self.KERNEL}"', check=False)

    def test_an_initramfs_with_all_the_old_one_boots_with_and_more_passes(self):
        more = self.OLD_INITRAMFS + ["usr/sbin/cryptsetup", f"usr/lib/modules/{self.KERNEL}/kernel/drivers/md/dm-crypt.ko.xz"]
        self.assertEqual(self.initramfs_check(more).returncode, 0)
        # the same entries without the usr/ prefix, as an older initramfs-tools writes them
        self.assertEqual(self.initramfs_check([n.removeprefix("usr/") if "/lib/" in n else n for n in more]).returncode, 0)

    def test_an_initramfs_that_lost_what_starts_the_live_system_is_refused(self):
        for lost in ("scripts/live", "usr/lib/live/boot/9990-main.sh", "scripts/init-top/udev", "init",
                     f"usr/lib/modules/{self.KERNEL}/kernel/fs/squashfs/squashfs.ko.xz"):
            with self.subTest(lost=lost):
                res = self.initramfs_check([n for n in self.OLD_INITRAMFS if n != lost])
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("ERROR", res.stderr)

    def test_an_initramfs_for_another_kernel_or_one_that_cannot_be_read_is_refused(self):
        self.assertNotEqual(self.initramfs_check(self.OLD_INITRAMFS, kernel="7.3.7+kali-amd64").returncode, 0)
        self.assertNotEqual(self.initramfs_check([]).returncode, 0)
        self.assertNotEqual(self.initramfs_check(self.OLD_INITRAMFS, old=[]).returncode, 0)


class PackagePatchSafetyTests(unittest.TestCase):
    """Properties of patch-iso-packages.sh that keep the ISO in the output folder safe,
    read from the text of the script: the order of steps that only a real ISO could run.
    What the script does at its start, with a kept image, and when it replaces the ISO
    is run for real in PackagePatchRunTests."""

    @classmethod
    def setUpClass(cls):
        cls.text = read_lf(PATCH_PACKAGES)

    def position(self, needle):
        at = self.text.find(needle)
        self.assertGreaterEqual(at, 0, f"not found in the script: {needle!r}")
        return at

    def test_the_install_may_not_remove_a_package_and_a_removal_is_checked_for(self):
        install = [line for line in self.text.splitlines() if "apt-get install -" in line and not line.lstrip().startswith("#")]
        self.assertEqual(len(install), 1)
        self.assertIn("--no-remove", install[0])
        self.assertIn('comm -23 "${WORK}/packages-before.txt" "${WORK}/installed.txt"', self.text)

    def test_what_nothing_needed_before_the_install_is_noted_before_it_and_what_it_left_is_taken_out_after(self):
        # The functions are run in SupersededPackagesTests; here: the order in the run itself.
        noted = self.position("\nnote_before\n")
        before = self.position('unneeded_now "${WORK}/unneeded-before.txt"')
        install = self.position("apt-get install -y --no-remove")
        look = self.text.find("\nlook_at_packages\n", install)
        settle = self.text.find("\nsettle_superseded\n", install)
        self.assertTrue(noted < before < install < look < settle,
                        "asked after the look at the system as the build left it (so that a trace of the question would count as new), "
                        "before the install; looked at and settled after it")
        function = self.text[self.position("settle_superseded() {"):self.position("# look_at_packages: after a change")]
        steps = [function.find(step) for step in ('comm -13 "${WORK}/unneeded-before.txt" "${WORK}/unneeded-after.txt" > "${WORK}/superseded.txt"',
                                                  "take_out_superseded || return 1", "look_at_packages || return 1")]
        self.assertEqual(steps, sorted(steps))
        self.assertNotIn(-1, steps)

    def test_no_image_goes_out_with_a_package_this_run_left_unneeded_or_a_linked_kernel_in_boot(self):
        # What the two looks do is run in SupersededPackagesTests; here: where they stand in the run.
        lists_back = self.position('mv "$LISTS_KEEP" "${SQ}/var/lib/apt/lists"')
        held = self.text.find("\nhold_kernel_packages\n", lists_back)
        last_look = self.text.find("\nnothing_left_unneeded\n", held)
        boot = self.text.find("\nboot_files_are_their_own\n", last_look)
        listed = self.position("in_root dpkg-query -W -f='${binary:Package}\\t${Version}\\n' > \"$NEW_PACKAGES\"")
        packed = self.position('mksquashfs "$SQ" "$NEW_SQ"')
        self.assertTrue(0 < lists_back < held < last_look < boot < listed < packed,
                        "both are looked at on the system as it is packed, after the holds are set and before its package list is written")
        rules = self.position('"${SCRIPTS}/apply-image-rules.sh") "$SQ"')
        self.assertLess(rules, boot, "rule 4 is applied before it is checked")
        logs_back = self.text.find("\nlogs_after\n")
        cleared = self.text.find("\nclear_leftovers\n")
        logs_checked = self.text.find("\nlogs_are_as_before\n", logs_back)
        leftovers_checked = self.text.find("\nleftovers_are_as_before\n", logs_checked)
        left = self.text.find("\nleave_root\n", leftovers_checked)
        self.assertTrue(0 < logs_back < logs_checked < leftovers_checked < left < packed and 0 < cleared < leftovers_checked,
                        "the logs are put back and what a build clears is cleared, and both are looked at once more before the system is left")
        self.assertNotIn("apt-get", self.text[logs_checked:], "no apt call follows the look at the logs")
        simulated = [line for line in self.text.splitlines() if "apt-get -s" in line and not line.lstrip().startswith("#")]
        self.assertEqual(len(simulated), 3, simulated)
        for line in simulated:
            self.assertIn('"${ASK_APT[@]}"', line, "every question asked of apt leaves its planner log and its caches alone")
        self.assertIn("ASK_APT=(-o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=)", self.text)
        remove_sim = [line for line in simulated if "$LISTED" in line]
        self.assertEqual(len(remove_sim), 1)
        self.assertIn("--allow-change-held-packages", remove_sim[0], "the installer takes the holds off before its purge")
        self.assertIn("2>&1", remove_sim[0], "apt's own message is kept for the record")
        self.assertIn("apt could not tell what an install would have purged", self.text, "a failure is said, not counted as none")
        self.assertIn("(${REMOVE_WOULD_TEXT}), none now", self.text, "the record says what the run said")
        for call in ("nothing_left_unneeded", "boot_files_are_their_own", "hold_kernel_packages", "settle_superseded", "look_at_packages",
                     "logs_are_as_before", "leftovers_are_as_before"):
            plain = [line for line in self.text.splitlines() if line == call]
            self.assertGreaterEqual(len(plain), 1, f"{call} is called on a line of its own, so that its failure ends the run")

    def test_the_run_says_when_it_started_and_when_the_image_was_written_and_checked(self):
        started = self.position('STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"')
        self.assertLess(self.position('echo "=== [packages 1/8]'), started)
        self.assertIn('echo "  started ${STARTED_AT}"', self.text)
        self.assertIn('echo "patch-iso-packages.sh, started ${STARTED_AT}, the system was ready to pack', self.text,
                      "the record's first line")
        checked = self.position('PHASE="checked"')
        appended = self.position('echo "image written and checked: ${CHECKED_AT}, ${TOOK_MIN} minutes after the start" >> "$RECORD"')
        kept = self.position('if [[ "${SPECTRANOX_PATCH_KEEP:-0}" == "1" ]]')
        self.assertTrue(checked < appended < kept, "said once the image is noted as checked, before it is kept or put in place")

    def test_the_note_is_written_in_one_place_after_the_checks_and_before_the_image_is_kept_or_put_in_place(self):
        # What the checks do is run in NewImageCheckTests; here: nothing else writes the note, and nothing uses it earlier.
        calls = [m.start() for m in re.finditer(r"^\s*write_checked_note\s*$", self.text, re.M)]
        self.assertEqual(len(calls), 1, "written by note_if_checked and nowhere else")
        function = self.text[self.position("note_if_checked() {"):calls[0]]
        self.assertIn("check_new_image || return 1", function)
        run = self.position("\nnote_if_checked\n")
        self.assertGreater(run, self.position('PHASE="write"'))
        self.assertLess(run, self.position('PHASE="checked"'))
        self.assertLess(self.position('PHASE="checked"'), self.position('if [[ "${SPECTRANOX_PATCH_KEEP:-0}" == "1" ]]; then'))
        self.assertLess(run, self.text.rfind("\nreplace_and_sign\n"))

    def test_the_image_it_builds_on_may_be_another_one_than_the_iso_it_replaces(self):
        self.assertIn('BASE_ISO="${SPECTRANOX_PATCH_BASE:-$ISO}"', self.text)
        for reads in ('mount -o loop,ro "$BASE_ISO" "$MNT"', 'xorriso -indev "$BASE_ISO" -outdev "$NEW_ISO"',
                      'xorriso -indev "$BASE_ISO" -report_system_area'):
            self.assertIn(reads, self.text)
        body = self.text[self.position("# --- the patch"):]
        self.assertNotRegex(body, r'-indev "\$ISO"', "nothing is read from the ISO that gets replaced")
        self.assertRegex(self.text, r'replace_iso "\$2" "\$3"\' replace-iso \\\n\s+"\$\{SECURITY\}/space-guard\.sh" "\$NEW_ISO" "\$ISO"')

    def test_it_can_stop_with_the_checked_image_kept_when_the_iso_is_in_use(self):
        keep = self.position('if [[ "${SPECTRANOX_PATCH_KEEP:-0}" == "1" ]]; then')
        branch = self.text[keep:self.text.find("\nfi\n", keep)]
        self.assertGreater(keep, self.position("new ISO: written completely"), "only after the new image is written and checked")
        self.assertLess(keep, self.text.find("\nreplace_and_sign\n", keep))
        self.assertIn("exit 0", branch)
        self.assertIn("--finish", branch)
        self.assertNotIn("-delete", branch)
        self.assertNotIn("rm ", branch)

    def test_tidying_up_deletes_nothing_before_this_run_made_anything_and_survives_a_failed_unmount(self):
        tidy = self.text[self.position("tidy() {"):self.position("trap tidy EXIT")]
        self.assertLess(tidy.find("set +e"), tidy.find("stop_space_watch"))
        start = tidy[tidy.find('if [[ "$PHASE" == "start" ]]'):tidy.find("elif grep -q")]
        self.assertNotIn("-delete", start)
        self.assertNotIn("rm ", start)

    def test_the_space_watch_is_stopped_before_the_iso_is_replaced_and_room_is_checked_first(self):
        function = self.text[self.position("replace_and_sign() {"):self.position("# --- the image that was written, held against what was built")]
        at = {name: function.find(needle) for name, needle in (
            ("phase", 'PHASE="replace"'), ("stop", "stop_space_watch"), ("care", "start_memory_care"),
            ("room", '"replacing the ISO"'), ("probe", "if iso_in_use; then"), ("aside", "hold_previous_aside || return 1"),
            ("begun", "note_replace_begun"), ("replace", 'replace_iso "$2" "$3"'))}
        self.assertTrue(all(v >= 0 for v in at.values()), at)
        self.assertTrue(at["phase"] < at["stop"] < at["care"] < at["room"] < at["probe"] < at["aside"] < at["begun"] < at["replace"], at)

    def test_xorriso_s_own_verdict_is_read(self):
        write = self.text[self.position('PHASE="write"'):self.position('umount "$MNT"')]
        self.assertIn("|| XRC=$?", write)
        self.assertIn("(( XRC == 0 ))", write)
        self.assertIn("completed successfully", write)

    def test_the_kernel_is_checked_before_and_after_the_install_and_the_initramfs_is_built_for_it(self):
        first = self.position("same_kernel ||")
        self.assertLess(first, self.position("apt-get install"))
        self.assertGreater(self.text.find("same_kernel ||", first + 1), self.position("apt-get install"))
        self.assertIn('update-initramfs -u -k "$KVER"', self.text)
        self.assertNotIn("-k all", self.text)

    def test_nothing_inside_the_unpacked_system_keeps_the_job_lock(self):
        body = self.text[self.position("# --- the patch"):]
        code = "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotRegex(code, r'(?<!["\w])chroot "\$SQ"', "every command inside goes through in_root")
        self.assertIn("9>&-", self.text[self.position("in_root() {"):self.position("root_processes() {")])
        self.assertIn("start_space_watch 9>&-", self.text)

    def test_the_vendor_key_and_the_lists_are_checked_before_anything_is_opened(self):
        mount = self.position('mount -o loop,ro "$BASE_ISO" "$MNT"')
        for early in ('guard-private.pem', "package_names > /dev/null", "off_units > /dev/null", "did not load"):
            self.assertLess(self.position(early), mount, early)

    def test_the_guard_files_looked_for_are_those_the_guard_s_own_bake_looks_for(self):
        model = read_lf(SECURITY / "apply-guard-to-iso.sh")
        block = model[model.find("for f in usr/local/bin/spectranox-guard"):]
        wanted = re.findall(r"(?:usr|etc)/[\w./-]+", block[:block.find("; do")])
        self.assertGreaterEqual(len(wanted), 9)
        for name in wanted:
            self.assertIn(name, self.text, name)


STUB_SPACE_GUARD = r'''
MIN_FREE_MB=1
trim_work() { :; }
require_host_room() { :; }
stop_space_watch() { :; }
# A stand-in for replace_iso with a plan of what goes wrong, one word per call. It has the
# two renames of the real one and nothing else: no older .previous is dropped and there is
# no path without room. PackagePatchRunTests runs the real one.
replace_iso() {
  local new="$1" iso="$2" n
  n=$(( $(cat "$STATE/calls" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$STATE/calls"
  case "$(sed -n "${n}p" "$STATE/plan")" in
    no-copy)   false ;;
    bad-check) cp "$new" "${iso}.new"; false ;;
    between)   cp "$new" "${iso}.new"; mv -f "$iso" "${iso}.previous"; false ;;
    *)         cp "$new" "${iso}.new"; mv -f "$iso" "${iso}.previous"; mv -f "${iso}.new" "$iso"; unlink "$new" ;;
  esac
}
'''


IN_ROOT_STUB = r"""#!/bin/bash
# Stands in for what patch-iso-packages.sh runs inside the unpacked system (in_root).
# $STATE/installed: one package a line, as apt names it. $STATE/unneeded: what
# "apt-get autoremove" would take out of those. Other files of $STATE are switches.
set -u
S="$STATE"
if [ "${1:-}" = env ]; then shift; while [[ "${1:-}" == *=* ]]; do shift; done; fi
echo "$*" >> "$S/calls"
case "$*" in
  "dpkg --print-architecture") [ -e "$S/no-architecture" ] && exit 2; echo amd64 ;;
  "dpkg --audit") [ -e "$S/audit" ] && cat "$S/audit"; exit 0 ;;
  "apt-get -s -o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= autoremove")
    if [ -e "$S/autoremove-fails" ]; then echo "E: Unmet dependencies. Try 'apt --fix-broken install'."; exit 100; fi
    echo "Reading package lists..."
    word=Remv; [ -e "$S/apt-purges" ] && word=Purg       # an apt that is set to purge what it removes
    grep -x -F -f "$S/installed" "$S/unneeded" 2>/dev/null | while read -r p; do echo "$word $p [1.0]"; done
    echo "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded."
    exit 0 ;;
  "apt-get -s -y -o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= purge "*)
    shift 10
    if [ -e "$S/purge-sim-fails" ]; then echo "E: Unable to locate package"; exit 100; fi
    names="$* $(cat "$S/purge-drags" 2>/dev/null)"
    # apt prints the names in an order of its own
    if [ -e "$S/purge-sim-reversed" ]; then names="$(printf '%s\n' $names | tac | tr '\n' ' ')"; fi
    for p in $names; do echo "Purg $p [1.0]"; done
    exit 0 ;;
  "apt-get -s --yes --allow-change-held-packages -o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= purge "*)
    shift 11                      # the simulation of what the installer's remove list would purge
    if [ -e "$S/purge-sim-fails" ]; then echo "E: Unable to locate package $1"; exit 100; fi
    for p in "$@" $(cat "$S/purge-drags" 2>/dev/null); do echo "Purg $p [1.0]"; done
    exit 0 ;;
  "apt-mark hold "*)
    [ -e "$S/hold-fails" ] && exit 100
    [ -e "$S/hold-does-nothing" ] || echo "$3" >> "$S/held"
    echo "$3 set on hold."
    exit 0 ;;
  "apt-get purge -y "*)
    shift 3
    if [ -e "$S/purge-fails" ]; then echo "E: Sub-process /usr/bin/dpkg returned an error code (1)"; exit 100; fi
    for p in "$@" $(cat "$S/purge-takes-also" 2>/dev/null); do
      grep -v -x -F -- "$p" "$S/installed" > "$S/installed.new" || true
      mv "$S/installed.new" "$S/installed"
    done
    cat "$S/purge-brings" 2>/dev/null >> "$S/installed" || true
    exit 0 ;;
  "dpkg-query -W -f="*)
    fmt="$3"; shift 3            # what follows are name patterns, as dpkg-query takes them
    [ -e "$S/dpkg-query-fails" ] && { echo "dpkg-query: error: the status database is locked" >&2; exit 2; }
    # $STATE/config-files: packages that were removed and left their configuration ("rc")
    known="$(cat "$S/installed" "$S/config-files" 2>/dev/null)"
    while read -r p; do
      [ -n "$p" ] || continue
      if [ $# -gt 0 ]; then
        hit=0
        for pattern in "$@"; do case "${p%%:*}" in $pattern) hit=1 ;; esac; done
        [ "$hit" = 1 ] || continue
      fi
      state=ii
      grep -q -x -F -- "$p" "$S/half" 2>/dev/null && state=iU
      grep -q -x -F -- "$p" "$S/held" 2>/dev/null && state=hi
      grep -q -x -F -- "$p" "$S/config-files" 2>/dev/null && state=rc
      name="$p"; grep -q -x -F -- "$p" "$S/multiarch" 2>/dev/null && name="$p:amd64"
      case "$fmt" in
        *db:Status-Status*) if [ "$state" = rc ]; then echo "config-files $name"; else echo "installed $name"; fi ;;
        *binary:Package*) echo "$state $name" ;;
        *) echo "$state ${p%%:*} 1.0" ;;
      esac
    done <<< "$known"
    # as dpkg-query: every pattern that matches nothing is named, and the exit status is then 1
    missed=0
    for pattern in "$@"; do
      found=0
      while read -r p; do [ -n "$p" ] || continue; case "${p%%:*}" in $pattern) found=1 ;; esac; done <<< "$known"
      [ "$found" = 1 ] || { echo "dpkg-query: no packages found matching $pattern" >&2; missed=1; }
    done
    exit "$missed" ;;
  *) echo "the stand-in does not know: $*" >&2; exit 97 ;;
esac
"""


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
class SupersededPackagesTests(unittest.TestCase):
    """An upgrade that swaps a library for one with a new name leaves the old one
    installed with nothing needing it. A real installation showed what follows: the
    patched image carried libada-url0-3 and libsimdjson33 after libnode137 had moved
    on to their successors; apt named them as no longer required on every run; and
    the ISO's installer took them out ("apt-get autoremove"), so that the installed
    system had two packages fewer than the live one. patch-iso-packages.sh takes out
    what its own install left that way, that and nothing else. apt and dpkg are
    stood in for here; the real ones did it on the image."""

    BEFORE = ["bash", "keepassxc-doc", "libada-url0-3", "libnode137", "libsimdjson33", "nodejs", "old-orphan"]
    AFTER = BEFORE + ["keepassxc", "libada-url0-4", "libsimdjson36"]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pkg-patch-unneeded-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(PATCH_PACKAGES, self.tmp / "patch-iso-packages.sh")
        self.work = self.tmp / "work"
        (self.work / "squashfs-root").mkdir(parents=True)
        (self.work / "kept").mkdir()
        self.state = self.tmp / "state"
        self.state.mkdir()
        self.stub = self.tmp / "in-root-stand-in.sh"
        self.stub.write_bytes(IN_ROOT_STUB.encode("utf-8"))
        # The image before the run had one package nothing needed; the install brought
        # keepassxc and the successors of two libraries.
        self.put_state("installed", self.AFTER)
        self.put_state("unneeded", ["old-orphan", "libada-url0-3", "libsimdjson33"])
        self.put_work("asked.txt", ["keepassxc", "nodejs"])
        self.put_work("packages-before.txt", self.BEFORE)
        self.put_work("unneeded-before.txt", ["old-orphan"])

    def put_state(self, name, lines):
        (self.state / name).write_bytes(("".join(line + "\n" for line in lines)).encode("utf-8"))

    def put_work(self, name, lines):
        (self.work / name).write_bytes(("".join(line + "\n" for line in sorted(lines))).encode("utf-8"))

    def lines(self, path):
        return sorted(path.read_text(encoding="utf-8").split())

    def installed(self):
        return sorted(self.lines(self.state / "installed"))

    def calls(self):
        return (self.state / "calls").read_text(encoding="utf-8").splitlines() if (self.state / "calls").exists() else []

    def lib(self, body):
        script = (f'source "{self.script.as_posix()}"\nset_work "{self.work.as_posix()}"\n'
                  f'in_root() {{ STATE="{self.state.as_posix()}" bash "{self.stub.as_posix()}" "$@"; }}\n{body}\n')
        return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=120,
                              env=dict(os.environ, SCRIPTS=SCRIPTS.as_posix(), LC_ALL="C"))

    def result(self, call):
        """Runs CALL and says how it ended. (The script stops at the first failure when it
        is run; that is tried in test_a_failure_stops_the_run_itself.)"""
        return self.lib(f'if {call}; then echo "rc=0"; else echo "rc=1"; fi')

    STEP = "look_at_packages && settle_superseded"

    # -- what apt calls unneeded ------------------------------------------------
    def test_what_apt_would_take_out_is_listed_one_name_a_line(self):
        res = self.result('unneeded_now "$WORK/now.txt"')
        self.assertIn("rc=0", res.stdout, res.stderr)
        as_written = (self.work / "now.txt").read_text(encoding="utf-8").split()
        self.assertEqual(as_written, ["libada-url0-3", "libsimdjson33", "old-orphan"],
                         "sorted, whatever order apt names them in: the lists are held against each other with comm")

    def test_an_apt_that_purges_what_it_removes_is_read_too(self):
        (self.state / "apt-purges").write_text("x")
        res = self.result('unneeded_now "$WORK/now.txt"')
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.lines(self.work / "now.txt"), ["libada-url0-3", "libsimdjson33", "old-orphan"],
                         'apt prints "Purg" for them then; a list that read as empty would let everything through')
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.installed(), sorted(set(self.AFTER) - {"libada-url0-3", "libsimdjson33"}))

    def test_the_order_apt_names_them_in_does_not_matter(self):
        (self.state / "purge-sim-reversed").write_text("x")
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.installed(), sorted(set(self.AFTER) - {"libada-url0-3", "libsimdjson33"}))

    def test_when_apt_cannot_tell_the_run_stops_instead_of_taking_the_list_for_empty(self):
        (self.state / "autoremove-fails").write_text("x")
        res = self.result('unneeded_now "$WORK/now.txt"')
        self.assertIn("rc=1", res.stdout)
        self.assertIn("apt could not say what in the image is needed by nothing", res.stderr)
        self.assertIn("Unmet dependencies", res.stderr)
        self.assertFalse((self.work / "now.txt").exists(), "no list that could be read as 'nothing was unneeded before'")
        res = self.result("settle_superseded")
        self.assertIn("rc=1", res.stdout)
        self.assertEqual(self.installed(), sorted(self.AFTER))

    # -- the whole step -----------------------------------------------------------
    def test_what_the_install_left_unneeded_is_taken_out_and_what_was_so_before_stays(self):
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.installed(), sorted(set(self.AFTER) - {"libada-url0-3", "libsimdjson33"}))
        self.assertIn("old-orphan", self.installed(), "unneeded before this run: not this script's to judge")
        self.assertEqual(self.lines(self.work / "superseded-gone.txt"), ["libada-url0-3", "libsimdjson33"])
        self.assertIn("taken out as a build would not have them: libada-url0-3 libsimdjson33", res.stdout)
        self.assertEqual(self.lines(self.work / "installed.txt"), self.installed(), "the list the record is written from is taken again")
        purges = [call for call in self.calls() if call.startswith("apt-get purge")]
        self.assertEqual(purges, ["apt-get purge -y libada-url0-3 libsimdjson33"], "one purge, of exactly those names")
        self.assertLess(self.calls().index("apt-get -s -y -o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= purge libada-url0-3 libsimdjson33"),
                        self.calls().index(purges[0]), "tried out before it is done")
        asked = [call for call in self.calls() if call.startswith("apt-get -s")]
        self.assertTrue(asked and all("-o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=" in call for call in asked),
                        "a question asked of apt leaves no trace in the image: no planner log, no caches (the stand-in knows no other form)")

    def test_an_install_that_left_nothing_unneeded_changes_nothing(self):
        self.put_state("unneeded", ["old-orphan"])
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.installed(), sorted(self.AFTER))
        self.assertEqual([call for call in self.calls() if "purge" in call], [])
        self.assertEqual(self.lines(self.work / "superseded-gone.txt"), [])

    def test_a_name_the_build_lists_ask_for_is_never_taken_out(self):
        self.put_state("unneeded", ["old-orphan", "libada-url0-3", "keepassxc"])
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("apt calls unneeded what the build lists ask for: keepassxc", res.stderr)
        self.assertEqual(self.installed(), sorted(self.AFTER), "nothing was taken out")
        self.assertEqual([call for call in self.calls() if "purge" in call], [])

    def test_it_stops_if_taking_them_out_would_take_something_else_along(self):
        self.put_state("purge-drags", ["nodejs"])
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("would take out: libada-url0-3 libsimdjson33 nodejs", res.stderr)
        self.assertEqual(self.installed(), sorted(self.AFTER))
        self.assertEqual([call for call in self.calls() if call.startswith("apt-get purge")], [])

    def test_a_failure_stops_the_run_itself(self):
        self.put_state("purge-drags", ["nodejs"])
        res = self.lib('look_at_packages\nsettle_superseded\necho "went on"')
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("went on", res.stdout)
        self.assertIn("would take out", res.stderr)
        self.assertEqual(self.installed(), sorted(self.AFTER))

    def test_it_stops_if_apt_cannot_work_the_removal_out_or_fails_at_it(self):
        (self.state / "purge-sim-fails").write_text("x")
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("apt could not work out how to take out libada-url0-3 libsimdjson33", res.stderr)
        self.assertEqual(self.installed(), sorted(self.AFTER))
        (self.state / "purge-sim-fails").unlink()
        (self.state / "purge-fails").write_text("x")
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("apt-get purge failed", res.stderr)
        self.assertIn("returned an error code", res.stderr)
        self.assertEqual(self.lines(self.work / "superseded-gone.txt"), [], "nothing is recorded as taken out")

    def test_it_stops_if_the_removal_changed_more_than_it_said(self):
        self.put_state("purge-takes-also", ["nodejs"])
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("changed more than that. Gone: libada-url0-3 libsimdjson33 nodejs", res.stderr)
        (self.state / "purge-takes-also").unlink()
        self.put_state("installed", self.AFTER)
        self.put_state("purge-brings", ["surprise"])
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("new: surprise", res.stderr)

    def test_it_stops_if_something_of_that_kind_is_still_there_afterwards(self):
        # Taking a package out can leave another without a user; apt names the whole chain at
        # once, so nothing may be left. A chain apt named in two steps would stop the run here.
        stub = self.stub.read_text(encoding="utf-8").replace(
            'cat "$S/purge-brings" 2>/dev/null >> "$S/installed" || true',
            'cat "$S/purge-brings" 2>/dev/null >> "$S/installed" || true\n    echo libnode137 >> "$S/unneeded"')
        self.stub.write_bytes(stub.encode("utf-8"))
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("still installed and needed by nothing after taking those out: libnode137", res.stderr)

    def test_a_package_of_another_architecture_is_taken_out_under_the_name_apt_gives_it(self):
        self.put_state("installed", self.AFTER + ["libfoo3:i386", "libfoo3"])
        self.put_state("multiarch", ["libfoo3", "libada-url0-3"])     # dpkg names these with ":amd64"
        self.put_state("unneeded", ["old-orphan", "libfoo3:i386", "libada-url0-3"])
        self.put_work("packages-before.txt", self.BEFORE + ["libfoo3"])
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertIn("libfoo3", self.installed(), "the system's own libfoo3 stays")
        self.assertNotIn("libfoo3:i386", self.installed())
        self.assertNotIn("libada-url0-3", self.installed())
        self.assertEqual(self.lines(self.work / "superseded-gone.txt"), ["libada-url0-3", "libfoo3:i386"])

    def test_a_package_of_another_architecture_with_no_namesake_of_the_system_s_own_is_taken_out(self):
        self.put_state("installed", self.AFTER + ["libbar1:i386"])
        self.put_state("unneeded", ["old-orphan", "libbar1:i386"])
        self.put_work("packages-before.txt", self.BEFORE + ["libbar1"])     # dpkg's ${Package} has no architecture
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertNotIn("libbar1:i386", self.installed())
        self.assertEqual(self.lines(self.work / "superseded-gone.txt"), ["libbar1:i386"])

    def test_a_package_that_left_only_its_configuration_is_no_fault(self):
        self.put_state("config-files", ["oldtool"])
        res = self.result(self.STEP)
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertNotIn("oldtool", self.lines(self.work / "installed.txt"), "a removed package is not counted as installed")

    def test_without_the_system_s_architecture_nothing_is_taken_out(self):
        (self.state / "no-architecture").write_text("x")
        res = self.result(self.STEP)
        self.assertIn("rc=1", res.stdout)
        self.assertEqual(self.installed(), sorted(self.AFTER))

    # -- the look at the packages after a change ---------------------------------------
    def test_the_look_passes_what_was_taken_out_on_purpose_and_nothing_else_that_is_gone(self):
        self.put_state("installed", sorted(set(self.AFTER) - {"libada-url0-3", "libsimdjson33"}))
        res = self.result("look_at_packages")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("gone from the image that nobody took out on purpose: libada-url0-3 libsimdjson33", res.stderr)
        self.put_work("superseded-gone.txt", ["libada-url0-3", "libsimdjson33"])
        res = self.result("look_at_packages")
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.put_state("installed", sorted(set(self.AFTER) - {"libada-url0-3", "libsimdjson33", "bash"}))
        res = self.result("look_at_packages")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("nobody took out on purpose: bash", res.stderr)

    def test_the_look_stops_on_a_missing_name_a_half_installed_package_and_a_dpkg_complaint(self):
        self.put_state("installed", sorted(set(self.AFTER) - {"keepassxc"}))
        res = self.result("look_at_packages")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("asked for but not installed: keepassxc", res.stderr)
        self.put_state("installed", self.AFTER)
        self.put_state("half", ["libada-url0-4"])      # a package the install brought: nothing else would notice
        res = self.result("look_at_packages")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("packages not fully installed: iU:libada-url0-4", res.stderr)
        self.assertNotIn("nobody took out on purpose", res.stderr, "it is this check that stops, not a later one")
        self.assertNotIn("asked for but not installed", res.stderr)
        (self.state / "half").unlink()
        (self.state / "audit").write_text("The following packages are only half configured\n nodejs\n")
        res = self.result("look_at_packages")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("dpkg reports packages in a broken state", res.stderr)

    def test_a_held_package_counts_as_installed(self):
        self.put_state("held", ["libnode137"])
        res = self.result("look_at_packages")
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertIn("libnode137", self.lines(self.work / "installed.txt"))

    # -- the last look, at the system as it goes into the image ----------------------
    def test_the_last_look_passes_what_nothing_needed_before_the_run_and_writes_it_down(self):
        self.put_state("unneeded", ["old-orphan"])
        res = self.result("nothing_left_unneeded")
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.lines(self.work / "unneeded.txt"), ["old-orphan"], "what the record names as left as found")
        self.put_state("unneeded", [])
        res = self.result("nothing_left_unneeded")
        self.assertIn("rc=0", res.stdout, "a package that is needed again is no fault")
        self.assertEqual(self.lines(self.work / "unneeded.txt"), [])

    def test_the_last_look_stops_on_a_package_this_run_left_unneeded(self):
        # as set up: two libraries are unneeded that were not before the run, and nobody took them out
        res = self.result("nothing_left_unneeded")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("installed, needed by nothing, and not so before this run: libada-url0-3 libsimdjson33", res.stderr)
        self.assertNotIn("old-orphan", res.stderr)
        res = self.lib('nothing_left_unneeded\necho "went on"')
        self.assertNotEqual(res.returncode, 0, "called as the run calls it, it ends the run")
        self.assertNotIn("went on", res.stdout)
        # A list from an earlier call that would pass, so that only apt's failure can stop it.
        (self.work / "unneeded.txt").write_text("old-orphan\n", encoding="utf-8")
        (self.state / "autoremove-fails").write_text("x")
        res = self.result("nothing_left_unneeded")
        self.assertIn("rc=1", res.stdout, "when apt cannot tell, the image does not go out")
        self.assertIn("apt could not say what in the image is needed by nothing", res.stderr)

    def test_the_last_look_stops_on_a_kernel_in_boot_that_is_a_hard_link(self):
        root = self.work / "squashfs-root"
        (root / "boot").mkdir()
        (root / "usr/lib/modules/7.2").mkdir(parents=True)
        (root / "usr/lib/modules/7.2/vmlinuz").write_bytes(b"kernel")
        os.link(root / "usr/lib/modules/7.2/vmlinuz", root / "boot/vmlinuz-7.2")
        res = self.result("boot_files_are_their_own")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("files in /boot are hard links to files elsewhere", res.stderr)
        self.assertIn("/boot/vmlinuz-7.2", res.stderr)
        res = self.lib('boot_files_are_their_own\necho "went on"')
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("went on", res.stdout)
        (root / "boot/vmlinuz-7.2").unlink()
        (root / "boot/vmlinuz-7.2").write_bytes(b"kernel")
        res = self.result("boot_files_are_their_own")
        self.assertIn("rc=0", res.stdout, res.stderr)

    # -- the logs of the image ------------------------------------------------------------
    def logs(self, kept, now):
        for folder, files in ((self.work / "kept/var-log", kept), (self.work / "squashfs-root/var/log", now)):
            shutil.rmtree(folder, ignore_errors=True)
            for rel, data in files.items():
                (folder / rel).parent.mkdir(parents=True, exist_ok=True)
                (folder / rel).write_bytes(data)
            folder.mkdir(parents=True, exist_ok=True)
        return self.result("logs_are_as_before")

    def test_a_log_a_package_deleted_comes_back_as_it_was_and_a_new_one_is_emptied(self):
        kept, now = self.work / "kept/var-log", self.work / "squashfs-root/var/log"
        before = {"apt/history.log": b"history", "postgresql/postgresql-18-main.log": b"build", "dpkg.log": b"dpkg"}
        self.logs(before, {"apt/history.log": b"history and the install", "dpkg.log": b"dpkg",
                           "mysql/error.log": b"a new package wrote here"})
        (kept / "postgresql").chmod(0o2750)
        res = self.result("logs_after && logs_are_as_before")
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual((now / "postgresql/postgresql-18-main.log").read_bytes(), b"build", "back as it was")
        self.assertEqual((now / "postgresql").stat().st_mode & 0o7777, 0o2750, "the folder it lay in comes back with its mode")
        self.assertEqual((now / "apt/history.log").read_bytes(), b"history")
        self.assertEqual((now / "mysql/error.log").read_bytes(), b"", "a log the install started is emptied")
        # A log whose name is a folder now is not put back over it: the last look stops the run.
        shutil.rmtree(now / "postgresql")
        (now / "postgresql/postgresql-18-main.log").mkdir(parents=True)
        res = self.result("logs_after && logs_are_as_before")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("postgresql/postgresql-18-main.log(gone)", res.stderr)

    def test_the_last_look_stops_on_anything_a_build_clears_that_was_not_there_before(self):
        root = self.work / "squashfs-root"
        (root / "var/cache/apt").mkdir(parents=True)
        (root / "var/cache/apt/pkgcache.bin").write_bytes(b"apt cache")
        (self.work / "kept/leftovers-before.txt").write_text("", encoding="utf-8")
        res = self.result("leftovers_are_as_before")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("not there before the install: var/cache/apt/pkgcache.bin", res.stderr)
        res = self.lib('leftovers_are_as_before\necho "went on"')
        self.assertNotEqual(res.returncode, 0, "called as the run calls it, it ends the run")
        self.assertNotIn("went on", res.stdout)
        (self.work / "kept/leftovers-before.txt").write_text("var/cache/apt/pkgcache.bin\n", encoding="utf-8")
        res = self.result("leftovers_are_as_before")
        self.assertIn("rc=0", res.stdout, "what was there before is the build's own: " + res.stderr)

    def test_the_work_folder_is_named_as_the_kernel_names_it(self):
        link = self.tmp / "via-link"
        link.symlink_to(self.work, target_is_directory=True)
        real = os.path.realpath(self.work)
        res = self.lib(f'set_work "{link.as_posix()}//"\necho "$WORK|$SQ"')
        self.assertEqual(res.stdout.strip(), f"{real}|{real}/squashfs-root",
                         "the look for processes inside the unpacked system compares with the kernel's name for it: "
                         "no trailing slash, no link on the way")

    def test_apt_s_caches_never_count_as_the_build_s_own(self):
        """An image made by an earlier version of this script carried apt's caches; they go too."""
        root = self.work / "squashfs-root"
        (root / "var/cache/apt").mkdir(parents=True)
        for name in ("pkgcache.bin", "srcpkgcache.bin"):
            (root / "var/cache/apt" / name).write_bytes(b"cache")
        (root / "etc").mkdir(exist_ok=True)
        (root / "etc/passwd-").write_text("the build's backup", encoding="utf-8")
        res = self.lib('leftovers_before > "$KEPT/leftovers-before.txt"\nclear_leftovers\ncat "$KEPT/leftovers-before.txt"')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), ["etc/passwd-"])
        self.assertFalse((root / "var/cache/apt/pkgcache.bin").exists())
        self.assertFalse((root / "var/cache/apt/srcpkgcache.bin").exists())
        self.assertTrue((root / "etc/passwd-").exists(), "what the build left stays")
        res = self.result("leftovers_are_as_before")
        self.assertIn("rc=0", res.stdout, res.stderr)

    def test_what_the_installer_would_have_purged_is_said_and_a_failure_is_not_counted_as_none(self):
        text = read_lf(PATCH_PACKAGES)
        block = text[text.index("REMOVE_BEFORE=0\n"):text.index("# Nothing after this line runs inside the unpacked system.")]
        mnt = self.tmp / "mnt"
        (mnt / "live").mkdir(parents=True)
        (mnt / "live/filesystem.packages-remove").write_text("anonsurf\ncodium\n", encoding="utf-8")
        self.put_state("purge-drags", ["kali-tools-top10"])
        body = f'MNT="{mnt.as_posix()}"\n{block}\necho "record: ${{REMOVE_WOULD_TEXT}}"\n'
        res = self.lib(body)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("the installer's remove list: 2 packages (an install would have purged 3 with what depends on them); "
                      "none in the new ISO", res.stdout)
        self.assertEqual((self.work / "filesystem.packages-remove").read_text(encoding="utf-8"), "", "the new list is empty")
        self.assertIn("apt-get -s --yes --allow-change-held-packages -o Dir::Log::Planner=/dev/null -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= purge anonsurf codium", self.calls())
        (self.state / "purge-sim-fails").write_text("x")
        res = self.lib(body)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("record: apt could not tell what an install would have purged: E: Unable to locate package anonsurf", res.stdout)
        self.assertNotIn("would have purged 0", res.stdout, "a failure of apt is not counted as nothing")

    def test_the_logs_of_the_image_read_as_before_the_install_or_the_run_stops(self):
        """Found on a real image: apt's plan of a removal it had only tried out stood in
        /var/log/apt/eipp.log.xz of the patched image, in place of the build's own."""
        before = {"apt/eipp.log.xz": b"the build's plan", "apt/history.log": b"history", "dpkg.log": b"dpkg"}
        res = self.logs(before, dict(before, **{"nginx/access.log": b""}))
        self.assertIn("rc=0", res.stdout, res.stderr)
        res = self.logs(before, dict(before, **{"apt/eipp.log.xz": b"plan of a trial"}))
        self.assertIn("rc=1", res.stdout)
        self.assertIn("logs in the image do not read as before the install: apt/eipp.log.xz", res.stderr)
        gone = dict(before)
        del gone["dpkg.log"]
        res = self.logs(before, gone)
        self.assertIn("rc=1", res.stdout)
        self.assertIn("dpkg.log(gone)", res.stderr)
        res = self.logs(before, dict(before, **{"mysql/error.log": b"a new package wrote here"}))
        self.assertIn("rc=1", res.stdout)
        self.assertIn("mysql/error.log(new)", res.stderr)
        res = self.lib('logs_are_as_before\necho "went on"')
        self.assertNotEqual(res.returncode, 0, "called as the run calls it, it ends the run")
        self.assertNotIn("went on", res.stdout)

    # -- the kernel packages of a live image are held -----------------------------------
    KERNEL = ["linux-headers-7.2.15+kali-amd64", "linux-image-7.2.15+kali-amd64", "linux-image-amd64", "linux-kbuild-7.2.15+kali"]

    def test_the_kernel_packages_are_held_and_that_is_looked_at(self):
        self.put_state("installed", self.AFTER + self.KERNEL)
        res = self.result("hold_kernel_packages")
        self.assertIn("rc=0", res.stdout, res.stderr)
        self.assertEqual(self.lines(self.state / "held"), sorted(self.KERNEL))
        self.put_state("installed", self.AFTER)
        res = self.result("hold_kernel_packages")
        self.assertIn("rc=0", res.stdout, "a system without kernel packages has none to hold: " + res.stderr)

    def test_a_kernel_package_that_is_not_held_afterwards_stops_the_run(self):
        self.put_state("installed", self.AFTER + self.KERNEL)
        (self.state / "hold-does-nothing").write_text("x")
        res = self.result("hold_kernel_packages")
        self.assertIn("rc=1", res.stdout)
        self.assertIn("kernel packages of the image are not held", res.stderr)
        for name in self.KERNEL:
            self.assertIn(name, res.stderr)
        self.assertNotIn("libnode137", res.stderr)
        (self.state / "hold-does-nothing").unlink()
        (self.state / "hold-fails").write_text("x")
        res = self.result("hold_kernel_packages")
        self.assertIn("rc=1", res.stdout)

    def test_when_the_packages_cannot_be_listed_the_holds_are_not_taken_for_set(self):
        self.put_state("installed", self.AFTER + self.KERNEL)
        (self.state / "dpkg-query-fails").write_text("x")
        res = self.result("hold_kernel_packages")
        self.assertIn("rc=1", res.stdout, "no list of packages: nothing says that the kernel is held")
        res = self.lib('hold_kernel_packages\necho "went on"')
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("went on", res.stdout)


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
class PackagePatchReplaceTests(unittest.TestCase):
    """The last step of patch-iso-packages.sh puts the checked image in place of the ISO.
    On the first real run the check of the copy on drive C: failed with "Cannot allocate
    memory". The step now tries again, and the checked image is not lost. Here the replace
    itself is a stand-in with a plan of what goes wrong; PackagePatchRunTests runs the
    real one (space-guard.sh), with and without room for a second image."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pkg-patch-replace-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(PATCH_PACKAGES, self.tmp / "patch-iso-packages.sh")
        self.work, self.out, self.state, self.stubs = (self.tmp / n for n in ("work", "out", "state", "stubs"))
        for folder in (self.work, self.out, self.state, self.stubs):
            folder.mkdir()
        (self.stubs / "space-guard.sh").write_text(STUB_SPACE_GUARD, encoding="utf-8", newline="\n")
        (self.stubs / "finish-iso.sh").write_text(
            'echo "finish $1 lists-verified=${SPECTRANOX_LISTS_VERIFIED:-0}" >> "$STATE/finish.log"\n', encoding="utf-8", newline="\n")
        self.iso = self.out / "product.iso"
        self.iso.write_text("the old image", encoding="utf-8")
        self.new = self.work / "new.iso"
        self.new.write_text("the new, checked image", encoding="utf-8")
        (self.work / "packages-patch.txt").write_text("record of the run\n", encoding="utf-8")

    def replace(self, plan):
        (self.state / "plan").write_text("".join(word + "\n" for word in plan), encoding="utf-8")
        body = (f'source "{self.script.as_posix()}"\nset_work "{self.work.as_posix()}"\n'
                f'SECURITY="{self.stubs.as_posix()}"; KEYDIR=/nonexistent; ISO="{self.iso.as_posix()}"\n'
                f'source "$SECURITY/space-guard.sh"\nreplace_and_sign\n')
        env = dict(os.environ, STATE=self.state.as_posix(), SPECTRANOX_KEEP_CACHES="1", SPECTRANOX_RETRY_WAIT="0")
        return subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=120, env=env)

    def calls(self):
        return int((self.state / "calls").read_text())

    def assert_new_image_in_place(self):
        self.assertEqual(self.iso.read_text(encoding="utf-8"), "the new, checked image")
        self.assertEqual((self.out / "product.iso.previous").read_text(encoding="utf-8"), "the old image")
        self.assertFalse((self.out / "product.iso.new").exists())
        self.assertFalse(self.new.exists(), "the work copy goes once the copy in place is confirmed")
        self.assertEqual((self.out / "product.iso.packages-patch.txt").read_text(encoding="utf-8"), "record of the run\n")
        self.assertEqual((self.state / "finish.log").read_text(encoding="utf-8"),
                         f"finish {self.iso.as_posix()} lists-verified=1\n", "signed once, after the replace")

    def test_a_replace_that_works_at_once(self):
        res = self.replace(["ok"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls(), 1)
        self.assert_new_image_in_place()
        self.assertEqual(list(self.work.iterdir()), [], "the work folder is emptied")

    def test_a_copy_that_could_not_be_confirmed_is_made_again(self):
        res = self.replace(["bad-check", "no-copy", "ok"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls(), 3)
        self.assertIn("trying again (2 of 3)", res.stdout)
        self.assertIn("trying again (3 of 3)", res.stdout)
        self.assert_new_image_in_place()

    def test_a_stop_between_the_two_renames_puts_the_old_iso_back_before_the_next_try(self):
        res = self.replace(["between", "ok"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.calls(), 2)
        self.assert_new_image_in_place()

    def test_after_three_failed_tries_the_old_iso_is_in_place_and_the_checked_image_is_kept(self):
        for plan in (["bad-check", "bad-check", "bad-check"], ["between", "no-copy", "between"]):
            with self.subTest(plan=plan):
                self.setUp()
                res = self.replace(plan)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("could not be put in place in 3 tries", res.stderr)
                self.assertEqual(self.calls(), 3)
                self.assertEqual(self.iso.read_text(encoding="utf-8"), "the old image")
                self.assertFalse((self.out / "product.iso.new").exists(), "no half copy stays beside the ISO")
                self.assertFalse((self.out / "product.iso.previous").exists())
                self.assertEqual(self.new.read_text(encoding="utf-8"), "the new, checked image")
                self.assertTrue((self.work / "packages-patch.txt").exists(), "the record stays with the image")
                self.assertFalse((self.state / "finish.log").exists(), "nothing is signed")


def own_ancestors():
    """This process and the processes that started it (a shell whose command line names
    the script, for one)."""
    pids, pid = set(), os.getpid()
    while pid > 1 and pid not in pids:
        pids.add(pid)
        try:
            pid = int(Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return pids


def iso_job_seen():
    """The command line of a process that may be an ISO job, or "". Wider than the
    script's own look (which judges command lines of shells only, and leaves out its
    own copies): here any process counts whose program or command line names an ISO
    job, so that a test is skipped rather than run beside a real job. As in the
    script, the test's own callers do not count, and an ended process that nobody
    collected keeps its name in /proc and does not count; only one that still has a
    program does."""
    mine = own_ancestors()
    for entry in Path("/proc").glob("[0-9]*"):
        if int(entry.name) in mine:
            continue          # as the script does: its own callers are not another job
        try:
            os.readlink(entry / "exe")
            name = (entry / "comm").read_text(encoding="utf-8", errors="replace").strip()
            cmd = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if name in ("mksquashfs", "unsquashfs", "xorriso"):
            return cmd or name
        if re.search(r"patch-iso-[a-z-]+\.sh|build-iso\.sh|build-custom-os|/usr/lib/live/build/", cmd):
            return cmd        # a package patch too: it starts unsquashfs, mksquashfs and xorriso as it goes
    return ""


TEST_RUN_FOLDER = "pkg-patch-run-"      # the temporary folders of PackagePatchRunTests


# The tests whose temporary folders hold a copy of the script that starts its memory-care
# helper: PackagePatchRunTests runs the whole script, MemoryCareTests the helper itself.
TEST_HELPER_FOLDERS = (TEST_RUN_FOLDER, "memory-care-")


def another_iso_job_is_running(wait=12.0):
    """A real ISO job in this container makes the script under test refuse to go on;
    returns the command line of what was seen, or "" when there is none.
    A process an earlier test left behind is not such a job: the script's helper that
    watches the memory settings looks at its owner every four seconds and so outlives
    it for a moment. Such a process runs a copy of the script in one of the temporary
    folders of TEST_HELPER_FOLDERS; it is waited for, at most WAIT seconds. Anything
    else, a job started from a copy under the temporary folder too, counts at once.
    (The helper was the reason seven or eight of these tests were skipped in some runs
    and none in others.)"""
    ours = tuple(os.path.join(tempfile.gettempdir(), prefix) for prefix in TEST_HELPER_FOLDERS)
    until = time.monotonic() + wait
    while True:
        seen = iso_job_seen()
        if not seen:
            return ""
        if not any(folder in seen for folder in ours) or time.monotonic() >= until:
            return seen
        time.sleep(0.25)


# Stand-ins for three programs, put first in PATH. Each does the real thing unless a
# file in $STATE asks for a failure.
WRAP_SHA256SUM = r"""#!/bin/bash
# Fails for a file below $FAIL_UNDER as many times as $STATE/sha-fails says
# (the read-back on the share that ran out of memory).
left="$(cat "$STATE/sha-fails" 2>/dev/null || echo 0)"
for arg in "$@"; do
  if [[ "$left" -gt 0 && -n "${FAIL_UNDER:-}" && "$arg" == "$FAIL_UNDER"/* ]]; then
    echo $(( left - 1 )) > "$STATE/sha-fails"
    echo "sha256sum: $arg: Cannot allocate memory" >&2
    exit 1
  fi
done
exec @REAL@ "$@"
"""
WRAP_DF = r"""#!/bin/bash
# Answers "megabytes free" from $STATE/df-plan, one line per call, while lines are left.
if [[ -s "$STATE/df-plan" && "$*" == *"--output=avail"* ]]; then
  free="$(head -n 1 "$STATE/df-plan")"
  sed -i 1d "$STATE/df-plan"
  printf 'Avail\n%s\n' "$free"
  exit 0
fi
exec @REAL@ "$@"
"""
WRAP_MV = r"""#!/bin/bash
# Cannot rename the file named in $STATE/busy (a virtual machine has it open): the
# next to last word is what is renamed.
busy="$(cat "$STATE/busy" 2>/dev/null || true)"
if [[ -n "$busy" && $# -ge 2 && "${@: -2:1}" == "$busy" ]]; then
  echo "mv: cannot move '$busy': Device or resource busy" >&2
  exit 1
fi
exec @REAL@ "$@"
"""
NEW_IMAGE = "the new, checked image"
OLD_IMAGE = "the old image"


@unittest.skipUnless(have("bash") and os.name == "posix" and have("xorriso") and have("mksquashfs") and have("realpath"),
                     "needs bash on Linux and the tools the script asks for at its start")
class PackagePatchRunTests(unittest.TestCase):
    """patch-iso-packages.sh itself is run: what it does at its start, with an image an
    earlier run kept, and when it puts that image in place (--finish) or signs (--sign).
    The replace is the real one of space-guard.sh. The second review showed that these
    paths were held by tests that only looked for text: taking out an "exit 1" left
    every one of them passing."""

    def setUp(self):
        # The script looks for another ISO job before anything else and stops when it finds one.
        # With one running, every test here would see that stop instead of what it is about.
        seen = another_iso_job_is_running()
        if seen:
            self.skipTest(f"an ISO job is running in this container: {seen[:160]}")
        self.tmp = Path(tempfile.mkdtemp(prefix=TEST_RUN_FOLDER))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.scripts, self.security, self.bin, self.state, self.work, self.out, self.keys = (
            self.tmp / n for n in ("scripts", "security", "bin", "state", "work", "out", "keys"))
        for folder in (self.scripts, self.security, self.bin, self.state, self.out, self.keys):
            folder.mkdir()
        for name in ("patch-iso-packages.sh", "image-checks.sh", "apply-image-rules.sh", "apply-os-optimizations.sh",
                     "apply-home-ui.sh", "apply-doomsday.sh", "apply-redevil.sh", "apply-astrarex.sh", "apply-fast-start.sh", "apply-bugbounty-tools.sh", "apply-boot-animation.sh",
                     "install-plymouth-boot-sync.sh",
                     "apply-on-demand-services.sh",
                     "package_settings.py", "debrand_image.py", "debrand_iso.py"):
            write_lf_copy(SCRIPTS / name, self.scripts / name)
        # The real space-guard.sh, except that it does not trim the real work volume.
        (self.security / "space-guard.sh").write_text(read_lf(SECURITY / "space-guard.sh") + "\ntrim_work() { :; }\n",
                                                      encoding="utf-8", newline="\n")
        (self.security / "finish-iso.sh").write_text(
            'if [ -e "$STATE/sign-fails" ]; then echo "finish-iso: could not sign" >&2; exit 1; fi\n'
            'echo "finish $1 $2 lists-verified=${SPECTRANOX_LISTS_VERIFIED:-0}" >> "$STATE/finish.log"\n',
            encoding="utf-8", newline="\n")
        for name in ("guard-root.sh", "iso-checksum-lists.py"):
            (self.security / name).write_text("exit 1\n", encoding="utf-8")
        for name, text in (("sha256sum", WRAP_SHA256SUM), ("df", WRAP_DF), ("mv", WRAP_MV)):
            wrapper = self.bin / name
            wrapper.write_text(text.replace("@REAL@", shutil.which(name)), encoding="utf-8", newline="\n")
            wrapper.chmod(0o755)
        (self.keys / "guard-private.pem").write_text("not a real key\n", encoding="utf-8")
        self.iso = self.out / "product.iso"
        self.iso.write_text(OLD_IMAGE, encoding="utf-8")
        self.previous = self.out / "product.iso.previous"
        self.new = self.work / "new.iso"
        self.note = self.work / "new.iso.checked"
        self.record = self.work / "packages-patch.txt"
        self.me = (self.scripts / "patch-iso-packages.sh").as_posix()

    def stamp(self, path):
        info = path.stat()
        return f"{info.st_size}.{int(info.st_mtime)}"

    def keep_image(self, text=NEW_IMAGE, with_note=True, **noted):
        """What a run leaves on the work volume when it keeps its checked image."""
        self.work.mkdir(exist_ok=True)
        self.new.write_text(text, encoding="utf-8")
        self.record.write_text("record of the run\n", encoding="utf-8")
        (self.work / "apt-install.log").write_text("a file of the run that is not kept\n", encoding="utf-8")
        if with_note:
            values = {"size": len(text.encode()), "sha256": hashlib.sha256(text.encode()).hexdigest(),
                      "iso": self.iso.as_posix(), "keydir": self.keys.as_posix(), "base": self.iso.as_posix(),
                      "iso_stamp": self.stamp(self.iso) if self.iso.exists() else "none", "written": "2026-12-22T15:00Z"}
            values.update(noted)
            self.note.write_text("".join(f"{k}={v}\n" for k, v in values.items()), encoding="utf-8")

    def run_script(self, *args, **env):
        full = dict(os.environ, PATH=f"{self.bin.as_posix()}:{os.environ['PATH']}", STATE=self.state.as_posix(),
                    SCRIPTS=self.scripts.as_posix(), SECURITY=self.security.as_posix(),
                    OS_CONFIG_FILE=OS_CONFIG.as_posix(), LISTS_DIR=PACKAGE_LISTS.as_posix(),
                    SPECTRANOX_PATCH_WORK=self.work.as_posix(), SPECTRANOX_ISO_LOCK=(self.tmp / "job.lock").as_posix(),
                    SPECTRANOX_MIN_FREE_KEPT=(self.tmp / "min-free.kept").as_posix(),
                    SPECTRANOX_HOST_PROBE=self.out.as_posix(), SPECTRANOX_MIN_FREE_MB="1",
                    SPECTRANOX_KEEP_CACHES="1", SPECTRANOX_VM_SYS=(self.tmp / "no-kernel-settings-here").as_posix(),
                    SPECTRANOX_RETRY_WAIT="0", FAIL_UNDER=self.out.as_posix(),
                    HOME_UI=(OS_DIR / "live-build" / "home-ui").as_posix(), LLM_DIR=(OS_DIR / "llm").as_posix())
        for name in ("SPECTRANOX_PATCH_BASE", "SPECTRANOX_PATCH_KEEP", "SPECTRANOX_PATCH_HOLD",
                     "SPECTRANOX_PATCH_OVER_CHANGED", "SPECTRANOX_GUARD", "GUARD_KEYDIR"):
            full.pop(name, None)
        full.update(env)
        return subprocess.run(["bash", self.me, *args], capture_output=True, text=True, timeout=180, env=full)

    def text(self, path):
        return path.read_text(encoding="utf-8")

    def assert_kept_image_untouched(self):
        self.assertEqual(self.text(self.new), NEW_IMAGE)
        self.assertTrue(self.note.exists(), "the note stays with the image")
        self.assertEqual(self.text(self.record), "record of the run\n")

    def assert_signed(self, lists_verified=1):
        self.assertEqual(self.text(self.state / "finish.log"),
                         f"finish {self.iso.as_posix()} {self.keys.as_posix()} lists-verified={lists_verified}\n")

    def finish_command(self):
        return f'bash {self.me} --finish "{self.iso.as_posix()}" "{self.keys.as_posix()}"'

    # -- the start of a run ----------------------------------------------------------
    def test_a_new_run_never_wipes_a_checked_image_and_names_the_command_that_puts_it_in_place(self):
        self.keep_image()
        res = self.run_script(self.iso.as_posix(), self.keys.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(self.finish_command(), res.stderr)
        self.assertIn("Nothing was changed", res.stderr)
        self.assert_kept_image_untouched()
        self.assertTrue((self.work / "apt-install.log").exists(), "nothing in the work folder is deleted")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)

    def test_an_image_left_without_its_note_is_not_a_checked_image(self):
        self.keep_image(with_note=False)
        res = self.run_script(self.iso.as_posix(), self.keys.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("not a checked image", res.stderr)
        self.assertNotIn("--finish", res.stderr, "nobody is told to put it in place")
        self.assertEqual(self.text(self.new), NEW_IMAGE, "it is not deleted without a word either")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no note of a finished check", res.stderr)
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assertFalse((self.state / "finish.log").exists())

    def test_the_image_to_build_on_may_not_be_one_the_last_step_deletes(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        res = self.run_script(self.iso.as_posix(), self.keys.as_posix(), SPECTRANOX_PATCH_BASE=self.previous.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("would delete the image it", res.stderr)
        self.assertIn("SPECTRANOX_PATCH_KEEP=1", res.stderr)
        half = self.out / "product.iso.new"
        half.write_text("x", encoding="utf-8")
        res = self.run_script(self.iso.as_posix(), self.keys.as_posix(), SPECTRANOX_PATCH_BASE=half.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the name the last step writes its copy to", res.stderr)
        self.assertEqual(self.text(self.previous), "the image before the old one")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assertFalse(self.work.exists(), "nothing was made")

    def test_the_previous_image_is_known_under_any_spelling_of_its_name(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        link = self.tmp / "a-link-to-it.iso"
        link.symlink_to(self.previous)
        for spelling in ((self.out / ".." / "out" / "product.iso.previous").as_posix(), link.as_posix()):
            with self.subTest(spelling=spelling):
                res = self.run_script(self.iso.as_posix(), self.keys.as_posix(), SPECTRANOX_PATCH_BASE=spelling)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("would delete the image it", res.stderr)
                self.assertFalse(self.work.exists(), "nothing was made")

    def test_built_on_the_previous_image_is_allowed_when_the_run_stops_before_the_last_step(self):
        self.previous.write_text("not an ISO", encoding="utf-8")
        res = self.run_script(self.iso.as_posix(), self.keys.as_posix(),
                              SPECTRANOX_PATCH_BASE=self.previous.as_posix(), SPECTRANOX_PATCH_KEEP="1")
        self.assertNotEqual(res.returncode, 0, "the made-up image cannot be opened")
        self.assertNotIn("would delete the image it", res.stderr)
        self.assertIn("phase 'unpack'", res.stderr, "it got as far as opening the image")
        self.assertEqual(self.text(self.previous), "not an ISO")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)

    # -- --finish -----------------------------------------------------------------------
    def test_finish_without_a_kept_image_says_so(self):
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("there is none", res.stderr)
        self.assertEqual(self.text(self.iso), OLD_IMAGE)

    def test_finish_puts_the_image_in_place_keeps_one_earlier_image_and_signs_with_the_noted_keys(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        self.keep_image()
        res = self.run_script("--finish")                     # the ISO and the keys come from the note
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("the kept image is whole", res.stdout)
        self.assertIn("put aside for the time of the replace", res.stdout, "what happens to the older image is said before it happens")
        self.assertIn("is dropped now", res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), OLD_IMAGE, "one earlier image: the ISO that was replaced")
        for name in ("product.iso.new", "product.iso.rename-probe", "product.iso.previous.held"):
            self.assertFalse((self.out / name).exists(), name)
        self.assertEqual(self.text(self.out / "product.iso.packages-patch.txt"), "record of the run\n")
        self.assert_signed()
        self.assertEqual(list(self.work.iterdir()), [], "the work folder is emptied")

    def test_finish_refuses_an_image_that_is_not_the_one_that_was_checked(self):
        for damaged in (NEW_IMAGE[:-4], NEW_IMAGE[:-1] + "E"):            # cut short; same size, other content
            with self.subTest(damaged=damaged):
                self.keep_image()
                self.new.write_text(damaged, encoding="utf-8")
                res = self.run_script("--finish")
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("It is damaged", res.stderr)
                self.assertNotIn("fully checked", res.stderr)
                self.assertNotIn("put the image in place with", res.stderr)
                self.assertIn("is unchanged", res.stderr)
                self.assertEqual(self.text(self.iso), OLD_IMAGE)
                self.assertEqual(self.text(self.new), damaged, "nothing is deleted")
                self.assertFalse((self.state / "finish.log").exists(), "nothing is signed")

    def test_finish_refuses_another_iso_than_the_one_the_image_was_built_for(self):
        self.keep_image()
        other = self.out / "other.iso"
        other.write_text("another product", encoding="utf-8")
        res = self.run_script("--finish", other.as_posix(), self.keys.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("was built to replace", res.stderr)
        self.assertEqual(self.text(other), "another product")
        self.assert_kept_image_untouched()

    def test_finish_refuses_an_iso_that_was_written_again_since_unless_told_to(self):
        self.keep_image()
        self.iso.write_text("a newer build", encoding="utf-8")
        later = self.iso.stat().st_mtime + 60
        os.utime(self.iso, (later, later))
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("was written again since", res.stderr)
        self.assertEqual(self.text(self.iso), "a newer build")
        self.assert_kept_image_untouched()
        res = self.run_script("--finish", SPECTRANOX_PATCH_OVER_CHANGED="1")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), "a newer build")

    def test_finish_refuses_to_delete_the_image_the_kept_one_was_built_on(self):
        self.previous.write_text("the image it was built on", encoding="utf-8")
        self.keep_image(base=self.previous.as_posix())
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("was built on", res.stderr)
        self.assertEqual(self.text(self.previous), "the image it was built on")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assert_kept_image_untouched()

    def test_finish_does_not_copy_again_when_the_image_is_in_place_already(self):
        self.previous.write_text(OLD_IMAGE, encoding="utf-8")       # an earlier try got as far as the two renames
        self.iso.write_text(NEW_IMAGE, encoding="utf-8")
        self.keep_image(iso_stamp="13.1")                           # the note is of the ISO from before
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("is the checked image already", res.stdout)
        self.assertNotIn("ISO replaced", res.stdout)
        self.assertNotIn("the replace drops it", res.stdout, "nothing is said to be dropped when nothing is")
        self.assertNotIn("put aside", res.stdout)
        self.assertEqual(self.text(self.previous), OLD_IMAGE, "the earlier image is not dropped for a copy that is not needed")
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertFalse(self.new.exists())
        self.assert_signed()

    def test_an_iso_in_use_is_found_before_anything_is_copied_or_dropped(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        self.keep_image()
        (self.state / "busy").write_text(self.iso.as_posix(), encoding="utf-8")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("cannot be renamed now", res.stderr)
        self.assertIn(self.finish_command(), res.stderr)
        self.assertEqual(self.text(self.previous), "the image before the old one", "nothing was dropped")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assertFalse((self.out / "product.iso.new").exists(), "nothing was copied")
        self.assert_kept_image_untouched()
        self.assertFalse((self.state / "finish.log").exists())

    def test_a_copy_that_cannot_be_confirmed_is_made_again(self):
        self.keep_image()
        (self.state / "sha-fails").write_text("1", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("trying again (2 of 3)", res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), OLD_IMAGE)
        self.assert_signed()

    def test_after_three_tries_the_iso_and_the_earlier_image_are_as_they_were_and_finish_works_later(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        self.keep_image()
        (self.state / "sha-fails").write_text("9", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not be put in place in 3 tries", res.stderr)
        self.assertIn("is still the one from before", res.stderr)
        self.assertNotIn(".previous is gone", res.stderr)
        self.assertIn(self.finish_command(), res.stderr)
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assertEqual(self.text(self.previous), "the image before the old one",
                         "with room for it, the earlier image was put aside and is back")
        for name in ("product.iso.new", "product.iso.previous.held"):
            self.assertFalse((self.out / name).exists(), name)
        self.assert_kept_image_untouched()
        self.assertIn("replace_begun=", self.text(self.note))
        self.assertFalse((self.work / "apt-install.log").exists(), "only the image, its note and its record stay")
        self.assertFalse((self.state / "finish.log").exists(), "nothing is signed")
        (self.state / "sha-fails").write_text("0", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), OLD_IMAGE)
        self.assert_signed()

    def test_without_room_to_keep_it_the_earlier_image_goes_first_and_that_is_said(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        self.keep_image()
        # Room is asked for once, then for keeping the earlier image (none), then by each try (room once that image is gone).
        (self.state / "df-plan").write_text("5000\n0\n5000\n5000\n5000\n", encoding="utf-8")
        (self.state / "sha-fails").write_text("9", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no room to keep", res.stdout)
        self.assertIn("is still the one from before", res.stderr)
        self.assertIn(".previous is gone", res.stderr, "the earlier image the replace dropped is not passed over")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assertFalse(self.previous.exists())
        self.assert_kept_image_untouched()

    def test_without_room_the_iso_is_written_over_and_an_unconfirmed_copy_is_said_and_settled_by_finish(self):
        self.keep_image()
        # Room is asked for once before the replace; each try of the replace then finds none for a second image.
        (self.state / "df-plan").write_text("5000\n0\n0\n0\n", encoding="utf-8")
        (self.state / "sha-fails").write_text("9", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("overwritten", res.stdout)
        self.assertIn("could not be put in place in 3 tries", res.stderr)
        self.assertIn("Do not use", res.stderr)
        self.assertIn("it may be incomplete", res.stderr)
        self.assertNotIn("is still the one from before", res.stderr, "the ISO was written over: nothing says it was not")
        self.assertFalse(self.previous.exists(), "without room no earlier image is kept")
        self.assert_kept_image_untouched()
        self.assertIn("replace_begun=", self.text(self.note), "the note says that this script began to write the ISO")
        (self.state / "sha-fails").write_text("0", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("is the checked image already", res.stdout, "the copy was whole; only its check had failed")
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assert_signed()

    def test_a_copy_that_was_cut_short_without_room_is_finished_by_finish(self):
        """After a replace without room, the ISO is this script's own half copy: another size,
        a newer date. --finish must finish it, not take it for somebody else's new ISO."""
        self.keep_image()
        with self.note.open("a", encoding="utf-8") as note:
            note.write(f"replace_begun={self.stamp(self.iso)}\n")
        self.iso.write_text(NEW_IMAGE[:9], encoding="utf-8")
        later = self.iso.stat().st_mtime + 60
        os.utime(self.iso, (later, later))
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertNotIn("was written again since", res.stderr)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assert_signed()

    def test_an_iso_left_under_the_probe_s_name_is_put_back_and_the_earlier_image_is_not_taken_for_it(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        self.keep_image()
        self.iso.rename(self.out / "product.iso.rename-probe")           # a run was killed between the probe's two renames
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("put back", res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), OLD_IMAGE, "the ISO that was replaced, not the image before it")
        self.assertFalse((self.out / "product.iso.rename-probe").exists())

    def test_a_rename_back_that_fails_names_where_the_iso_is_and_moves_nothing_else(self):
        self.previous.write_text("the image before the old one", encoding="utf-8")
        self.keep_image()
        probe = self.out / "product.iso.rename-probe"
        (self.state / "busy").write_text(probe.as_posix(), encoding="utf-8")       # it can be renamed there, not back
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not be renamed back", res.stderr)
        self.assertIn(f'mv "{probe.as_posix()}" "{self.iso.as_posix()}"', res.stderr)
        self.assertNotIn("is still the one from before", res.stderr)
        self.assertNotIn(".previous is gone", res.stderr)
        self.assertEqual(self.text(probe), OLD_IMAGE, "the ISO is whole, under the probe's name")
        self.assertFalse(self.iso.exists())
        self.assertEqual(self.text(self.previous), "the image before the old one", "not moved into the ISO's place")
        self.assert_kept_image_untouched()
        (self.state / "busy").unlink()
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), OLD_IMAGE)

    def test_a_probe_file_beside_the_iso_stops_the_replace(self):
        self.keep_image()
        (self.out / "product.iso.rename-probe").write_text("left by somebody", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("left by an interrupted run", res.stderr)
        self.assertEqual(self.text(self.out / "product.iso.rename-probe"), "left by somebody", "never written over")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assert_kept_image_untouched()

    def test_an_earlier_image_left_aside_by_a_killed_replace_comes_back_at_the_next_start(self):
        self.keep_image()
        (self.out / "product.iso.previous.held").write_text("the image before the old one", encoding="utf-8")
        (self.state / "busy").write_text(self.iso.as_posix(), encoding="utf-8")     # stop the run right after its start
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("is back as product.iso.previous", res.stdout)
        self.assertEqual(self.text(self.previous), "the image before the old one")
        self.assertFalse((self.out / "product.iso.previous.held").exists())

    def test_keys_named_on_the_command_line_are_the_keys_that_sign(self):
        self.keep_image()
        moved = self.tmp / "keys-moved"
        moved.mkdir()
        (moved / "guard-private.pem").write_text("not a real key\n", encoding="utf-8")
        res = self.run_script("--finish", self.iso.as_posix(), moved.as_posix())
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("as named", res.stdout)
        self.assertEqual(self.text(self.state / "finish.log"), f"finish {self.iso.as_posix()} {moved.as_posix()} lists-verified=1\n")

    def test_the_note_a_run_writes_is_the_note_finish_reads(self):
        """The writer and the reader of the note, together: no test writes this note by hand."""
        self.work.mkdir()
        self.new.write_text(NEW_IMAGE, encoding="utf-8")
        self.record.write_text("record of the run\n", encoding="utf-8")
        body = (f'source "{self.me}"\nset_work "{self.work.as_posix()}"\n'
                f'ISO="{self.iso.as_posix()}"; KEYDIR="{self.keys.as_posix()}"; BASE_ISO="$ISO"\n'
                f'ISO_STAMP_START="$(stat -c %s.%Y "$ISO")"\nwrite_checked_note\necho "sum=$CHECKED_SUM"\n')
        res = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=60,
                             env=dict(os.environ, SCRIPTS=self.scripts.as_posix()))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("sum=" + hashlib.sha256(NEW_IMAGE.encode()).hexdigest(), res.stdout)
        note = dict(line.split("=", 1) for line in self.text(self.note).splitlines())
        self.assertEqual(note["size"], str(len(NEW_IMAGE)))
        self.assertEqual(note["iso"], self.iso.resolve().as_posix())
        self.assertEqual(note["iso_stamp"], self.stamp(self.iso))
        self.assertFalse((self.work / "new.iso.checked.tmp").exists())
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assert_signed()

    def test_a_signing_that_fails_after_the_replace_says_how_to_sign_and_leaves_the_record(self):
        self.keep_image()
        (self.state / "sign-fails").write_text("", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("it is not signed", res.stderr)
        self.assertIn(f'bash {self.me} --sign "{self.iso.as_posix()}" "{self.keys.as_posix()}"', res.stderr)
        self.assertEqual(self.text(self.iso), NEW_IMAGE, "the replace itself went through")
        self.assertEqual(self.text(self.out / "product.iso.packages-patch.txt"), "record of the run\n")
        (self.state / "sign-fails").unlink()
        res = self.run_script("--sign", self.iso.as_posix(), self.keys.as_posix())
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assert_signed(lists_verified=0)

    def test_a_signing_alone_that_fails_does_not_claim_a_new_image(self):
        self.keep_image()                                   # an image that is NOT in place, with its record
        (self.state / "sign-fails").write_text("", encoding="utf-8")
        res = self.run_script("--sign", self.iso.as_posix(), self.keys.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("Signing did not go through", res.stderr)
        self.assertNotIn("is the new image", res.stderr)
        self.assertFalse((self.out / "product.iso.packages-patch.txt").exists(), "the kept image's record is not put beside this ISO")
        self.assertEqual(self.text(self.iso), OLD_IMAGE)
        self.assert_kept_image_untouched()

    def test_a_stop_after_the_check_keeps_the_image_and_says_the_iso_was_not_touched(self):
        """tidy() for the phase between "noted as checked" and the replace."""
        self.keep_image()
        body = (f'source "{self.me}"\nset_work "{self.work.as_posix()}"\n'
                f'source "{(self.security / "space-guard.sh").as_posix()}"\n'
                f'ISO="{self.iso.as_posix()}"; KEYDIR="{self.keys.as_posix()}"; HAD_PREVIOUS=0\n'
                f'ISO_STAMP_START="$(stat -c %s.%Y "$ISO")"; PHASE="checked"\nset +e\n( exit 7 )\ntidy\n')
        res = subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=60,
                             env=dict(os.environ, SCRIPTS=self.scripts.as_posix(), SPECTRANOX_KEEP_CACHES="1"))
        self.assertEqual(res.returncode, 7, res.stderr)
        self.assertIn("Stopped before the ISO in the output folder was touched", res.stderr)
        self.assertIn("is still the one from before", res.stderr)
        self.assertIn(self.finish_command(), res.stderr)
        self.assert_kept_image_untouched()
        self.assertFalse((self.work / "apt-install.log").exists())

    def test_a_replace_cut_off_between_its_two_renames_is_put_back_before_finish_looks_for_the_iso(self):
        self.keep_image()
        self.iso.rename(self.previous)
        (self.out / "product.iso.new").write_text("half a copy", encoding="utf-8")
        res = self.run_script("--finish")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("put back", res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)
        self.assertEqual(self.text(self.previous), OLD_IMAGE)
        self.assertFalse((self.out / "product.iso.new").exists())

    def test_finish_does_not_need_the_package_lists(self):
        self.keep_image()
        res = self.run_script("--finish", OS_CONFIG_FILE=(self.tmp / "no-such-config.env").as_posix(),
                              LISTS_DIR=(self.tmp / "no-lists").as_posix())
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.text(self.iso), NEW_IMAGE)

    # -- --sign -------------------------------------------------------------------------
    def test_signing_alone_reads_the_checksum_lists_again(self):
        res = self.run_script("--sign", self.iso.as_posix(), self.keys.as_posix())
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assert_signed(lists_verified=0)
        self.assertEqual(self.text(self.iso), OLD_IMAGE)

    def test_a_missing_vendor_key_stops_every_mode_before_anything_is_touched(self):
        self.keep_image()
        (self.keys / "guard-private.pem").unlink()
        for args in (("--finish",), ("--sign", self.iso.as_posix(), self.keys.as_posix())):
            with self.subTest(args=args):
                res = self.run_script(*args)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("guard-private.pem", res.stderr)
                self.assertEqual(self.text(self.iso), OLD_IMAGE)
                self.assert_kept_image_untouched()
                self.assertFalse((self.state / "finish.log").exists())


# The accounts of an image as the base system has them: root, service accounts, nobody.
PASSWD = ("root:x:0:0:root:/root:/usr/bin/zsh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "postgres:x:118:122:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
          "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")

CHECK_STUBS = {
    "xorriso": r"""#!/bin/bash
case "$*" in
  *-report_el_torito*) cat "$STATE/el-torito" ;;
  *-report_system_area*) echo "System area summary: $(cat "$STATE/system-area")" ;;
esac
""",
    "mount": '#!/bin/bash\n[ ! -e "$STATE/mount-fails" ]\n',
    "umount": "#!/bin/bash\nexit 0\n",
    "unsquashfs": r"""#!/bin/bash
# unsquashfs -cat IMAGE etc/passwd: the image's accounts ($STATE/passwd)
if [ "$1" = -cat ]; then [ "${@: -1}" = etc/passwd ] && cat "$STATE/passwd" 2>/dev/null; exit 0; fi
# unsquashfs -l IMAGE FILE: lists the file when $STATE/in-the-image names it
grep -x -F -- "${@: -1}" "$STATE/in-the-image" | sed 's|^|squashfs-root/|'
""",
}


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
class NewImageCheckTests(unittest.TestCase):
    """The note "checked" is what --finish trusts. It is written by note_if_checked, after
    check_new_image has held the written ISO against what was built. Here those checks run,
    with stand-ins for xorriso, mount and unsquashfs and a folder that plays the mounted ISO:
    every check that fails must stop before the note is written."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="new-image-check-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(PATCH_PACKAGES, self.tmp / "patch-iso-packages.sh")
        self.work, self.state, self.bin, self.security, self.out = (self.tmp / n for n in ("work", "state", "bin", "security", "out"))
        for folder in (self.work, self.state, self.bin, self.security, self.out):
            folder.mkdir()
        for name, text in CHECK_STUBS.items():
            (self.bin / name).write_text(text, encoding="utf-8", newline="\n")
            (self.bin / name).chmod(0o755)
        (self.security / "iso-checksum-lists.py").write_text(
            'import os, sys\nsys.exit(1 if os.path.exists(os.environ["STATE"] + "/lists-do-not-match") else 0)\n', encoding="utf-8")
        (self.state / "el-torito").write_text("El Torito boot img :   1  BIOS  y   none\nEl Torito boot img :   2  UEFI  y   none\n", encoding="utf-8")
        (self.state / "system-area").write_text("MBR isohybrid cyl-align-on GPT\n", encoding="utf-8")
        (self.state / "in-the-image").write_text("etc/apt/preferences.d/spectranox-never.pref\nusr/local/bin/spectranox-guard\n", encoding="utf-8")
        (self.state / "passwd").write_text(PASSWD, encoding="utf-8")
        live = self.work / "mnt-new" / "live"
        live.mkdir(parents=True)
        # As the patch writes it: the versioned kernel and initramfs, whose names carry the
        # base system's suffix, are left out (debrand_iso.py), and the label is Spectranox's.
        for name, text in (("filesystem.squashfs", "the squashfs"), ("initrd.img", "the initramfs"),
                           ("filesystem.packages", "dpkg\t1.22\n"), ("filesystem.packages-remove", "")):
            (live / name).write_text(text, encoding="utf-8")
        (self.work / "mnt-new" / ".disk").mkdir()
        (self.work / "mnt-new" / ".disk" / "info").write_text("Spectranox Security OS 1.0 - Live/Install amd64 20261223", encoding="utf-8")
        (self.work / "mnt-new" / "sha256sum.txt").write_text("x\n", encoding="utf-8")
        (self.work / "new.iso").write_text("the new image", encoding="utf-8")
        (self.work / "new.squashfs").write_text("the squashfs", encoding="utf-8")
        (self.work / "new-initrd.img").write_text("the initramfs", encoding="utf-8")
        (self.work / "filesystem.packages").write_text("dpkg\t1.22\n", encoding="utf-8")
        (self.work / "sha256sum.txt").write_text("x\n", encoding="utf-8")
        (self.out / "product.iso").write_text("the old image", encoding="utf-8")

    def note_if_checked(self, initrd_name="initrd.img-7.2.15+kali-amd64", kept=0):
        body = (f'source "{self.script.as_posix()}"\nset_work "{self.work.as_posix()}"\ntrim_work() {{ :; }}\n'
                f'SECURITY="{self.security.as_posix()}"; ISO="{(self.out / "product.iso").as_posix()}"; KEYDIR=/keys; BASE_ISO="$ISO"\n'
                f'INITRD_NAME="{initrd_name}"; INITRD_KEPT={kept}; SYSTEM_AREA_OLD="System area summary: MBR isohybrid cyl-align-on GPT"\n'
                'LISTS=("${WORK}/sha256sum.txt"); MUST_HAVE=(etc/apt/preferences.d/spectranox-never.pref usr/local/bin/spectranox-guard)\n'
                'note_if_checked\necho "noted"\n')
        return subprocess.run(["bash", "-c", body], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, PATH=f"{self.bin.as_posix()}:{os.environ['PATH']}", STATE=self.state.as_posix(),
                                       SCRIPTS=SCRIPTS.as_posix()))

    def test_an_image_that_passes_every_check_is_noted(self):
        res = self.note_if_checked()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("noted", res.stdout)
        note = (self.work / "new.iso.checked").read_text(encoding="utf-8")
        self.assertIn("sha256=" + hashlib.sha256(b"the new image").hexdigest(), note)
        self.assertFalse((self.work / "new.squashfs").exists(), "the pieces go once the image is checked")
        self.assertFalse((self.work / "new-initrd.img").exists())

    def test_a_kept_versioned_initramfs_is_held_against_the_new_one(self):
        # A base ISO whose versioned files carry no other distribution's name keeps them,
        # and the copy under the kernel's name must then be the new initramfs too.
        name = "initrd.img-7.2.15-amd64"
        (self.work / "mnt-new" / "live" / name).write_text("the initramfs", encoding="utf-8")
        res = self.note_if_checked(initrd_name=name, kept=1)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.setUp()
        (self.work / "mnt-new" / "live" / name).write_text("another", encoding="utf-8")
        res = self.note_if_checked(initrd_name=name, kept=1)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ERROR", res.stderr)
        self.assertFalse((self.work / "new.iso.checked").exists())

    def test_an_image_that_fails_any_check_is_not_noted(self):
        def live(name):          # looked up when the fault is made: every sub-test has a folder of its own
            return self.work / "mnt-new" / "live" / name

        faults = (
            ("its UEFI boot record is gone", lambda: (self.state / "el-torito").write_text("El Torito boot img :   1  BIOS  y   none\n")),
            ("its BIOS boot record is gone", lambda: (self.state / "el-torito").write_text("El Torito boot img :   2  UEFI  y   none\n")),
            ("its system area changed", lambda: (self.state / "system-area").write_text("MBR\n")),
            ("it cannot be opened", lambda: (self.state / "mount-fails").write_text("")),
            ("its squashfs is another one", lambda: live("filesystem.squashfs").write_text("another squashfs")),
            ("the initramfs the boot menu starts is another one", lambda: live("initrd.img").write_text("another")),
            ("the versioned initramfs, whose name carries the base system's suffix, is still on it",
             lambda: live("initrd.img-7.2.15+kali-amd64").write_text("the initramfs")),
            ("its label names the base system",
             lambda: (self.work / "mnt-new" / ".disk" / "info").write_text('Debian GNU/Linux 1.0 "Kali-rolling" - Snapshot amd64')),
            ("a boot menu still starts the versioned kernel", lambda: (
                (self.work / "mnt-new" / "boot" / "grub").mkdir(parents=True),
                (self.work / "mnt-new" / "boot" / "grub" / "grub.cfg").write_text(
                    "menuentry 'Live system' {\n  linux /live/vmlinuz-7.2.15+kali-amd64 boot=live\n}\n"))),
            ("its checksum list names a file that is not on it", lambda: (self.work / "mnt-new" / "sha256sum.txt").write_text(
                "0" * 64 + "  ./live/vmlinuz-7.2.15+kali-amd64\n")),
            ("its package list is not the one just made", lambda: live("filesystem.packages").write_text("dpkg\t1.21\n")),
            ("its installer list still names packages", lambda: live("filesystem.packages-remove").write_text("podman\n")),
            ("its checksum lists do not match", lambda: (self.state / "lists-do-not-match").write_text("")),
            ("a guard file is missing from it", lambda: (self.state / "in-the-image").write_text("etc/apt/preferences.d/spectranox-never.pref\n")),
            ("the never-install rule is missing from it", lambda: (self.state / "in-the-image").write_text("usr/local/bin/spectranox-guard\n")),
            ("it has an ordinary account, so an installation would get none", lambda: (self.state / "passwd").write_text(
                PASSWD + "builder:x:1000:1000:Builder:/home/builder:/bin/bash\n")),
            ("its accounts cannot be read", lambda: (self.state / "passwd").unlink()),
        )
        for what, break_it in faults:
            with self.subTest(what=what):
                self.setUp()
                break_it()
                res = self.note_if_checked()
                self.assertNotEqual(res.returncode, 0, what)
                self.assertIn("ERROR", res.stderr)
                self.assertNotIn("noted", res.stdout)
                self.assertFalse((self.work / "new.iso.checked").exists(), "no note for an image that failed a check")
                self.assertFalse((self.work / "new.iso.checked.tmp").exists())



@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
class MemoryCareTests(unittest.TestCase):
    """While the image is copied to drive C:, the script keeps the builder's file cache
    small and more memory free (a kernel setting). A run that is killed cannot put the
    setting back itself: its helper does, and a later run does if the helper went too."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="memory-care-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(PATCH_PACKAGES, self.tmp / "patch-iso-packages.sh")
        self.vm = self.tmp / "vm"
        self.vm.mkdir()
        self.setting = self.vm / "min_free_kbytes"
        self.setting.write_text("45056\n", encoding="utf-8")
        self.kept = self.tmp / "kept"
        # "sync" would write out everything the builder holds, however long a running build makes that take.
        stand_ins = self.tmp / "bin"
        stand_ins.mkdir()
        (stand_ins / "sync").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (stand_ins / "sync").chmod(0o755)
        self.env = dict(os.environ, PATH=f"{stand_ins.as_posix()}:{os.environ['PATH']}", SCRIPTS=SCRIPTS.as_posix(),
                        SPECTRANOX_VM_SYS=self.vm.as_posix(), SPECTRANOX_MIN_FREE_KEPT=self.kept.as_posix())
        self.env.pop("SPECTRANOX_KEEP_CACHES", None)

    def value(self):
        return self.setting.read_text(encoding="utf-8").strip()

    def lib(self, body):
        return subprocess.run(["bash", "-c", f'source "{self.script.as_posix()}"\n{body}\n'], capture_output=True, text=True,
                              timeout=60, env=self.env)

    def test_the_setting_is_raised_for_the_copy_and_put_back_after_it(self):
        res = self.lib(f'start_memory_care; cat "{self.setting.as_posix()}"; cat "{self.kept.as_posix()}"; '
                       f'start_memory_care; stop_memory_care; cat "{self.setting.as_posix()}"')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("memory care is on", res.stdout)
        self.assertEqual(res.stdout.count("memory care is on"), 1, "asked for twice, switched on once")
        self.assertEqual([line for line in res.stdout.splitlines() if line.isdigit()], ["524288", "45056", "45056"])
        self.assertFalse(self.kept.exists())
        self.assertEqual((self.vm / "drop_caches").read_text(encoding="utf-8").strip(), "3")

    def test_it_says_so_when_the_setting_cannot_be_changed(self):
        self.setting.unlink()
        self.setting.mkdir()                                      # nothing can be written to it
        res = self.lib("start_memory_care; stop_memory_care")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("memory care could not be switched on", res.stdout)

    def test_a_killed_run_s_helper_puts_the_setting_back(self):
        proc = subprocess.Popen(["bash", "-c", f'source "{self.script.as_posix()}"\nstart_memory_care\necho started\nsleep 20\n'],
                                stdout=subprocess.PIPE, text=True, env=self.env)
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.kill)
        lines = []

        def read_until_started():
            for line in proc.stdout:
                lines.append(line.strip())
                if lines[-1] == "started":
                    return

        reader = threading.Thread(target=read_until_started, daemon=True)
        reader.start()
        reader.join(timeout=30)
        self.assertIn("started", lines, "memory care was not switched on within 30 seconds")
        self.assertEqual(self.value(), "524288")
        self.assertEqual(self.kept.read_text(encoding="utf-8").strip(), "45056")
        proc.kill()                                               # no trap runs
        proc.wait(timeout=10)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and (self.value() != "45056" or self.kept.exists()):
            time.sleep(0.5)
        self.assertEqual(self.value(), "45056", "the helper noticed that its script was gone")
        self.assertFalse(self.kept.exists())

    def test_a_later_run_puts_back_what_a_run_ended_with_its_helper_left_raised(self):
        self.setting.write_text("524288\n", encoding="utf-8")
        self.kept.write_text("45056\n", encoding="utf-8")
        res = self.lib("settle_memory_care; settle_memory_care")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.count("is put back"), 1)
        self.assertEqual(self.value(), "45056")
        self.assertFalse(self.kept.exists())


IMAGE_RULES = SCRIPTS / "apply-image-rules.sh"
LVMLOCAL_DEFAULT = ("# This is a local configuration file template for the LVM2 system\n"
                    "# which should be installed as /etc/lvm/lvmlocal.conf .\n"
                    "#\n"
                    "# Configuration option activation/auto_activation_volume_list.\n"
                    "# auto_activation_volume_list = [ \"vg1\" ]\n"
                    "local {\n"
                    "\t# system_id = \"\"\n"
                    "}\n")
OLD_LVM_BLOCK = ("\n# Spectranox: no volume group of the machine is switched on by itself, in no\n"
                 "# boot entry (apply-image-rules.sh). \"sudo vgchange -ay\" switches them on.\n"
                 "activation {\n\tauto_activation_volume_list = []\n}\n")
# The packaged udev rule of lvm2, shortened: the same labels in the same order.
LVM_RULE = ('SUBSYSTEM!="block", GOTO="lvm_end"\n'
            'ENV{ID_FS_TYPE}!="LVM2_member", GOTO="lvm_end"\n'
            'ENV{ID_FS_UUID_ENC}=="?*", SYMLINK+="disk/by-id/lvm-pv-uuid-$env{ID_FS_UUID_ENC}"\n'
            'KERNEL!="dm-[0-9]*", GOTO="next"\n'
            'ENV{DM_UDEV_PRIMARY_SOURCE_FLAG}=="1", ENV{DM_ACTIVATION}=="1", GOTO="lvm_scan"\n'
            'GOTO="lvm_end"\n'
            'LABEL="next"\n'
            'ACTION!="add", GOTO="lvm_end"\n'
            '\n'
            'LABEL="lvm_scan"\n'
            '\n'
            'IMPORT{program}="/usr/sbin/lvm pvscan --cache --listvg --checkcomplete --vgonline --autoactivation event --udevoutput $env{DEVNAME}"\n'
            'TEST!="/run/systemd/system", GOTO="lvm_direct_vgchange"\n'
            'ENV{LVM_VG_NAME_COMPLETE}=="?*", RUN+="/usr/bin/systemd-run --no-block /usr/sbin/lvm vgchange -aay --autoactivation event $env{LVM_VG_NAME_COMPLETE}"\n'
            'GOTO="lvm_end"\n'
            '\n'
            'LABEL="lvm_direct_vgchange"\n'
            'ENV{LVM_VG_NAME_COMPLETE}=="?*", RUN+="/usr/sbin/lvm vgchange -aay --autoactivation event $env{LVM_VG_NAME_COMPLETE}"\n'
            'GOTO="lvm_end"\n'
            '\n'
            'LABEL="lvm_end"\n')
DIE_LAUNCHER = "usr/share/applications/io.github.horsicq.detect-it-easy.desktop"
MIMEAPPS_DEFAULT = "[Default Applications]\ntext/html=default-browser.desktop\nx-scheme-handler/http=default-browser.desktop\n"


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux (file modes)")
class ImageRulesTests(unittest.TestCase):
    """apply-image-rules.sh: the rules every image meets once its packages are in.
    A review of the first package patch found that the newly installed lvm2 would
    switch on the volume groups of a machine's disks at every boot, the forensic
    entry included; that Detect It Easy became the program a double click opens for
    every file of unknown type; and that the boot theme's script was writable by
    everyone. The first form of the LVM rule set LVM itself; the ISO carries an
    installer, and that setting would have stopped a system installed on LVM from
    starting. So the rule holds for a live boot only."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="image-rules-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(IMAGE_RULES, self.tmp / "apply-image-rules.sh")
        self.root = self.tmp / "root"
        self.root.mkdir()

    def put(self, rel, text="x", mode=None):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        if mode is not None:
            path.chmod(mode)
        return path

    def apply(self):
        res = subprocess.run(["bash", self.script.as_posix(), self.root.as_posix()], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        return res.stdout

    @staticmethod
    def settings(text):
        """The lines of an LVM configuration that are not comments."""
        return [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]

    def with_initramfs_tools(self):
        self.put("etc/initramfs-tools/initramfs.conf", "MODULES=most\n")
        out = self.apply()
        etc = self.root / "etc/initramfs-tools"
        return out, etc / "hooks/spectranox-live-disks", etc / "scripts/init-bottom/spectranox-live-disks"

    def test_a_system_without_an_initramfs_the_tool_or_the_theme_is_left_as_it_is(self):
        self.put("etc/hostname", "spectranox\n")
        out = self.apply()
        self.assertIn("makes no initramfs", out)
        self.assertEqual(sorted(p.relative_to(self.root).as_posix() for p in self.root.rglob("*")), ["etc", "etc/hostname"])

    def test_the_two_boot_files_are_installed_and_nothing_is_set_in_the_lvm_configuration(self):
        conf = self.put("etc/lvm/lvmlocal.conf", LVMLOCAL_DEFAULT)
        out, hook, boot = self.with_initramfs_tools()
        self.assertIn("on a live boot no volume group is switched on by itself", out)
        first = {}
        for script in (hook, boot):
            self.assertEqual(script.stat().st_mode & 0o777, 0o755, script.name)
            self.assertEqual(subprocess.run(["sh", "-n", script.as_posix()], capture_output=True).returncode, 0)
            self.assertNotIn("\r", script.read_text(encoding="utf-8"))
            first[script] = script.read_text(encoding="utf-8")
        self.assertEqual(conf.read_text(encoding="utf-8"), LVMLOCAL_DEFAULT,
                         "a setting in /etc/lvm would follow an installed system to its disk")
        self.apply()
        for script in (hook, boot):
            self.assertEqual(script.read_text(encoding="utf-8"), first[script], "applied twice, the same files")

    def test_the_first_form_of_the_rule_is_taken_out_of_the_lvm_configuration(self):
        conf = self.put("etc/lvm/lvmlocal.conf", LVMLOCAL_DEFAULT + OLD_LVM_BLOCK)
        out, _hook, _boot = self.with_initramfs_tools()
        self.assertIn("taken out again", out)
        self.assertEqual(conf.read_text(encoding="utf-8"), LVMLOCAL_DEFAULT)
        self.assertNotIn("taken out again", self.apply())

    def test_an_earlier_setting_that_somebody_changed_stops_the_rules(self):
        text = LVMLOCAL_DEFAULT + OLD_LVM_BLOCK.replace("= []", '= [ "vg0" ]')
        conf = self.put("etc/lvm/lvmlocal.conf", text)
        self.put("etc/initramfs-tools/initramfs.conf", "MODULES=most\n")
        res = subprocess.run(["bash", self.script.as_posix(), self.root.as_posix()], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("take it out by hand", res.stderr)
        self.assertEqual(conf.read_text(encoding="utf-8"), text)

    def run_hook(self, hook, destdir, *args):
        return subprocess.run(["sh", hook.as_posix(), *args], capture_output=True, text=True, timeout=30,
                              env=dict(os.environ, DESTDIR=destdir.as_posix()))

    def test_the_hook_puts_the_live_boot_condition_into_the_initramfs_copy_of_the_rule(self):
        _out, hook, _boot = self.with_initramfs_tools()
        dest = self.tmp / "initramfs"
        rule = dest / "usr/lib/udev/rules.d/69-lvm.rules"
        rule.parent.mkdir(parents=True)
        rule.write_text(LVM_RULE, encoding="utf-8")
        for _ in range(2):
            res = self.run_hook(hook, dest)
            self.assertEqual(res.returncode, 0, res.stderr)
        lines = rule.read_text(encoding="utf-8").splitlines()
        at = lines.index('LABEL="lvm_scan"')
        added = lines[at + 1:at + 4]
        self.assertEqual(added[1:], ['IMPORT{cmdline}="boot"', 'ENV{boot}=="live", GOTO="lvm_end"'])
        self.assertTrue(added[0].startswith("# spectranox-live-disks"))
        self.assertEqual(lines[:at + 1] + lines[at + 4:], LVM_RULE.splitlines(), "the rest is the packaged rule, once")
        self.assertLess(at, lines.index(next(line for line in lines if "pvscan" in line)), "before anything is scanned")
        if have("udevadm"):
            check = subprocess.run(["udevadm", "verify", rule.as_posix()], capture_output=True, text=True, timeout=60)
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    def test_the_hook_never_stops_an_initramfs_from_being_made(self):
        _out, hook, _boot = self.with_initramfs_tools()
        empty = self.tmp / "no-lvm"
        empty.mkdir()
        self.assertEqual(self.run_hook(hook, empty).returncode, 0, "an initramfs without lvm2")
        dest = self.tmp / "other-layout"
        rule = dest / "usr/lib/udev/rules.d/69-lvm.rules"
        rule.parent.mkdir(parents=True)
        changed = LVM_RULE.replace('LABEL="lvm_scan"', 'LABEL="lvm_probe"')
        rule.write_text(changed, encoding="utf-8")
        res = self.run_hook(hook, dest)
        self.assertEqual(res.returncode, 0)
        # Nothing is printed into a kernel update (the owner's rule of 2026-12-24): what the hook
        # found goes to root's own log, see test_scripts_show_no_internals.StartUpImageHook.
        self.assertEqual(res.stdout + res.stderr, "")
        self.assertEqual(rule.read_text(encoding="utf-8"), changed)
        self.assertEqual(self.run_hook(hook, dest, "prereqs").stdout, "\n")
        # lvm in the initramfs, its rule not where it was: kept for root's log, not printed
        moved = self.tmp / "rule-moved"
        (moved / "usr/sbin").mkdir(parents=True)
        (moved / "usr/sbin/lvm").write_text("", encoding="utf-8")
        res = self.run_hook(hook, moved)
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout + res.stderr, "")
        self.assertEqual(self.run_hook(hook, empty).stderr, "", "without lvm there is nothing to say")

    def boot(self, script, cmdline, with_rule=True):
        booted = self.tmp / "booted"
        shutil.rmtree(booted, True)
        (booted / "proc").mkdir(parents=True)
        (booted / "proc/cmdline").write_text(cmdline + "\n", encoding="utf-8")
        if with_rule:
            (booted / "usr/lib/udev/rules.d").mkdir(parents=True)
            (booted / "usr/lib/udev/rules.d/69-lvm.rules").write_text("the rule of this initramfs\n", encoding="utf-8")
        res = subprocess.run(["sh", script.as_posix()], capture_output=True, text=True, timeout=30,
                             env=dict(os.environ, SPECTRANOX_TEST_ROOT=booted.as_posix()))
        self.assertEqual(res.returncode, 0, res.stderr)
        return booted / "run/udev/rules.d/69-lvm.rules"

    def test_on_a_live_boot_the_running_system_gets_the_rule_and_on_any_other_boot_nothing(self):
        _out, _hook, boot = self.with_initramfs_tools()
        handed = self.boot(boot, "BOOT_IMAGE=/live/vmlinuz boot=live components quiet splash noswap noautomount")
        self.assertEqual(handed.read_text(encoding="utf-8"), "the rule of this initramfs\n")
        self.assertTrue(self.boot(boot, "boot=live").exists(), "the only word on the line")
        for cmdline in ("BOOT_IMAGE=/vmlinuz-7.2.15 root=/dev/mapper/vg-root ro quiet splash",    # an installed system
                        "boot=livecd quiet", "xboot=live quiet", "netboot=live", ""):
            with self.subTest(cmdline=cmdline):
                self.assertFalse(self.boot(boot, cmdline).exists())
        self.assertFalse(self.boot(boot, "boot=live quiet", with_rule=False).exists(), "an initramfs without lvm2")
        self.assertEqual(subprocess.run(["sh", boot.as_posix(), "prereqs"], capture_output=True, text=True).stdout, "\n")

    def test_a_file_of_unknown_type_is_not_opened_by_detect_it_easy(self):
        self.put(DIE_LAUNCHER, "[Desktop Entry]\nExec=die %f\nMimeType=application/octet-stream;\n")
        mimeapps = self.put("etc/xdg/mimeapps.list", MIMEAPPS_DEFAULT)
        out = self.apply() + self.apply()
        self.assertIn("already taken away", out)
        self.assertEqual(mimeapps.read_text(encoding="utf-8"),
                         MIMEAPPS_DEFAULT + "\n[Removed Associations]\n"
                         "application/octet-stream=io.github.horsicq.detect-it-easy.desktop;\n")

    def test_the_line_goes_under_a_removed_associations_section_that_is_already_there(self):
        self.put(DIE_LAUNCHER)
        mimeapps = self.put("etc/xdg/mimeapps.list", MIMEAPPS_DEFAULT + "\n[Removed Associations]\ntext/plain=geany.desktop;\n")
        self.apply()
        self.apply()
        lines = mimeapps.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines.count("[Removed Associations]"), 1)
        at = lines.index("[Removed Associations]")
        self.assertEqual(lines[at + 1], "application/octet-stream=io.github.horsicq.detect-it-easy.desktop;")
        self.assertIn("text/plain=geany.desktop;", lines)

    def test_without_the_tool_the_associations_file_is_not_touched(self):
        mimeapps = self.put("etc/xdg/mimeapps.list", MIMEAPPS_DEFAULT)
        self.assertIn("Detect It Easy is not installed", self.apply())
        self.assertEqual(mimeapps.read_text(encoding="utf-8"), MIMEAPPS_DEFAULT)
        mimeapps.unlink()
        self.assertIn("Detect It Easy is not installed", self.apply())
        self.assertFalse(mimeapps.exists(), "no file is made for a tool that is not there")

    DIE_LINE = "application/octet-stream=io.github.horsicq.detect-it-easy.desktop;"

    def removed(self, mimeapps):
        """What the desktop reads for the type under [Removed Associations]: the last line of that key."""
        group, value = None, None
        for line in mimeapps.read_text(encoding="utf-8").splitlines():
            if line.startswith("["):
                group = line.strip()
            elif group == "[Removed Associations]" and re.match(r"\s*application/octet-stream\s*=", line):
                value = line.split("=", 1)[1].strip()
        return value

    def test_with_the_tool_and_no_associations_file_the_file_is_made(self):
        self.put(DIE_LAUNCHER)
        mimeapps = self.root / "etc/xdg/mimeapps.list"
        out = self.apply()
        self.assertNotIn("is not installed", out)
        self.assertEqual(mimeapps.read_text(encoding="utf-8"), "[Removed Associations]\n" + self.DIE_LINE + "\n")
        self.assertEqual(mimeapps.stat().st_mode & 0o777, 0o644)
        self.assertIn("already taken away", self.apply())

    def test_a_line_for_the_type_that_is_already_under_removed_associations_gets_the_tool_added(self):
        self.put(DIE_LAUNCHER)
        for there in ("application/octet-stream=other.desktop;", "application/octet-stream=other.desktop",
                      "application/octet-stream="):
            with self.subTest(there=there):
                mimeapps = self.put("etc/xdg/mimeapps.list",
                                    MIMEAPPS_DEFAULT + "\n[Removed Associations]\n" + there + "\ntext/plain=geany.desktop;\n")
                self.apply()
                self.assertIn("already taken away", self.apply())
                lines = mimeapps.read_text(encoding="utf-8").splitlines()
                self.assertEqual(sum(line.startswith("application/octet-stream=") for line in lines), 1,
                                 "one line for the type: of two the desktop reads only the last")
                names = [name for name in self.removed(mimeapps).split(";") if name]
                self.assertEqual(names, [n for n in ("other.desktop",) if "other" in there] + ["io.github.horsicq.detect-it-easy.desktop"])
                self.assertIn("text/plain=geany.desktop;", lines)

    def test_a_key_written_with_spaces_and_a_group_that_stands_twice_are_read_as_the_desktop_reads_them(self):
        self.put(DIE_LAUNCHER)
        # "key = value" is the same key; of two lines for one type the desktop reads the last, also across
        # two parts of the group.
        cases = (
            ("[Removed Associations]\napplication/octet-stream = other.desktop;\n", ["other.desktop"]),
            ("[Removed Associations]\napplication/octet-stream=io.github.horsicq.detect-it-easy.desktop;\n"
             "[Default Applications]\ntext/html=x.desktop\n[Removed Associations]\napplication/octet-stream=other.desktop;\n",
             ["other.desktop"]),
            ("[Removed Associations] \ntext/plain=geany.desktop;\n", []),
        )
        for text, others in cases:
            with self.subTest(text=text):
                mimeapps = self.put("etc/xdg/mimeapps.list", text)
                self.assertNotIn("already taken away", self.apply())
                self.assertIn("already taken away", self.apply())
                last = [name for name in self.removed(mimeapps).replace(" ", "").split(";") if name]
                self.assertEqual(last, others + ["io.github.horsicq.detect-it-easy.desktop"],
                                 "the line the desktop reads names the tool")

    def test_the_same_line_under_another_heading_does_not_count_as_taken_away(self):
        self.put(DIE_LAUNCHER)
        for heading in ("[Added Associations]", "[Default Applications]"):
            with self.subTest(heading=heading):
                mimeapps = self.put("etc/xdg/mimeapps.list", heading + "\n" + self.DIE_LINE + "\n")
                out = self.apply()
                self.assertNotIn("already taken away", out)
                self.assertEqual(self.removed(mimeapps), "io.github.horsicq.detect-it-easy.desktop;")
                self.assertTrue(mimeapps.read_text(encoding="utf-8").startswith(heading + "\n" + self.DIE_LINE + "\n"),
                                "what was there is left as it was")

    @unittest.skipUnless(have("python3"), "needs python3")
    def test_the_default_wallpapers_become_jpeg_and_every_setting_names_them(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("needs Pillow")
        folder = self.root / "usr/share/backgrounds/spectranox"
        (folder / "login").mkdir(parents=True)
        picture = Image.new("RGB", (640, 360), (4, 6, 12))
        for x in range(0, 640, 7):                                   # thin red lines on dark, as in the artwork
            for y in range(360):
                picture.putpixel((x, y), (230, 20, 20))
        picture.save(folder / "spectranox-wallpaper.png")
        picture.save(folder / "login" / "spectranox-lightdm.png")
        Image.new("RGBA", (64, 64), (0, 0, 0, 0)).save(folder / "see-through.png")
        (folder / "not-a-picture.png").write_bytes(b"no picture")
        desktop = self.put("etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml",
                           '<property name="last-image" type="string" value="/usr/share/backgrounds/spectranox/spectranox-wallpaper.png"/>\n'
                           '<property name="other" value="/usr/share/backgrounds/other/picture.png"/>\n', 0o640)
        greeter = self.put("etc/lightdm/lightdm-gtk-greeter.conf",
                           "[greeter]\nbackground=/usr/share/backgrounds/spectranox/login/spectranox-lightdm.png\n")
        skel = self.put("etc/skel/.config/xfce4/desktop.xml", "/usr/share/backgrounds/spectranox/see-through.png\n")
        program = self.put("usr/local/lib/spectranox/tool.py", 'W = "/usr/share/backgrounds/spectranox/spectranox-wallpaper.png"\n')
        size_before = (folder / "spectranox-wallpaper.png").stat().st_size
        out = self.apply()
        self.assertIn("wallpapers: 2 PNG files are JPEG now", out)
        self.assertIn("2 settings files name the new files", out)
        self.assertIn("see-through.png has see-through parts, left as PNG", out)
        self.assertIn("not-a-picture.png could not be read", out)
        self.assertEqual(sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()),
                         ["login/spectranox-lightdm.jpg", "not-a-picture.png", "see-through.png", "spectranox-wallpaper.jpg"])
        with Image.open(folder / "spectranox-wallpaper.jpg") as made:
            self.assertEqual((made.format, made.size), ("JPEG", (640, 360)))
            red, dark = made.convert("RGB").getpixel((7, 100)), made.convert("RGB").getpixel((10, 100))
        self.assertTrue(red[0] > 200 and red[1] < 60 and dark[0] < 40, f"a thin red line stays red on dark: {red} {dark}")
        self.assertEqual((folder / "spectranox-wallpaper.jpg").stat().st_mode & 0o777, 0o644)
        self.assertIn('value="/usr/share/backgrounds/spectranox/spectranox-wallpaper.jpg"', desktop.read_text(encoding="utf-8"))
        self.assertIn("/usr/share/backgrounds/other/picture.png", desktop.read_text(encoding="utf-8"), "not one of ours: left alone")
        self.assertEqual(desktop.stat().st_mode & 0o777, 0o640, "the settings file keeps its mode")
        self.assertIn("login/spectranox-lightdm.jpg\n", greeter.read_text(encoding="utf-8"))
        self.assertIn("see-through.png", skel.read_text(encoding="utf-8"), "a picture that stayed PNG keeps its name")
        self.assertIn("spectranox-wallpaper.png", program.read_text(encoding="utf-8"),
                      "programs are not rewritten here: the project's own source names the JPEG")
        # a second run changes nothing; a setting written since then (a build hook) is still put right
        desktop.write_text(desktop.read_text(encoding="utf-8").replace("wallpaper.jpg", "wallpaper.png"), encoding="utf-8")
        again = self.apply()
        self.assertIn("wallpapers: already JPEG; 1 settings files changed to name them", again)
        self.assertIn("spectranox-wallpaper.jpg", desktop.read_text(encoding="utf-8"))
        self.assertIn("wallpapers: already JPEG, and every setting names them", self.apply())
        self.assertGreater(size_before, 0)

    def test_the_project_names_the_default_wallpaper_as_jpeg_wherever_a_program_reads_it(self):
        actions = read_lf(OS_DIR / "llm" / "spectranox_os_actions.py")
        self.assertIn('DEFAULT_SPECTRANOX_WALLPAPER = "/usr/share/backgrounds/spectranox/spectranox-wallpaper.jpg"', actions)

    def test_the_boot_theme_can_be_changed_by_root_only(self):
        script = self.put("usr/share/plymouth/themes/spectranox/spectranox.script", "x", 0o777)
        theme = self.put("usr/share/plymouth/themes/spectranox/spectranox.plymouth", "x", 0o666)
        frame = self.put("usr/share/plymouth/themes/spectranox/frames/boot-001.png", "x", 0o666)
        frames = frame.parent
        frames.chmod(0o777)
        other = self.put("usr/share/plymouth/themes/details/details.plymouth", "x", 0o666)   # not the product's theme
        out = self.apply()
        self.assertIn("boot theme: writable by root only (4 files or folders were writable by others)", out)
        self.assertEqual(script.stat().st_mode & 0o777, 0o644)
        self.assertEqual(theme.stat().st_mode & 0o777, 0o644)
        self.assertEqual(frame.stat().st_mode & 0o777, 0o644)
        self.assertEqual(frames.stat().st_mode & 0o777, 0o755)
        self.assertEqual(other.stat().st_mode & 0o777, 0o666)


@unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux (hard links, GNU tools)")
class KernelFilesInBootTests(unittest.TestCase):
    """The kernel package ships its image and config under /usr/lib/modules/<version>,
    and a hook of linux-base puts them into /boot as hard links to those files where
    it can. A real installation from the ISO, on LVM with /boot on its own partition,
    showed what the installer's tar makes of that: "Cannot hard link ... Invalid
    cross-device link" twice, and an installed system without
    /usr/lib/modules/<version>/vmlinuz and config (dpkg reported both missing). The
    hook that takes a removed kernel out of /boot looks for exactly those files.
    Rule 4 of apply-image-rules.sh makes the files in /boot files of their own."""

    KVER = "7.2.15+kali-amd64"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="boot-files-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script = write_lf_copy(IMAGE_RULES, self.tmp / "apply-image-rules.sh")
        self.root = self.tmp / "root"
        self.modules = self.root / "usr/lib/modules" / self.KVER
        self.modules.mkdir(parents=True)
        (self.root / "boot").mkdir()
        for name, data in (("vmlinuz", b"kernel image" * 400), ("config", b"CONFIG_X=y\n" * 50)):
            packaged = self.modules / name
            packaged.write_bytes(data)
            packaged.chmod(0o644 if name == "config" else 0o600)
            os.utime(packaged, (1_700_000_000, 1_700_000_000))
            os.link(packaged, self.root / "boot" / f"{name}-{self.KVER}")
        (self.root / "boot" / f"initrd.img-{self.KVER}").write_bytes(b"initramfs")
        (self.root / "boot" / f"System.map-{self.KVER}").write_bytes(b"map")

    def apply(self):
        res = subprocess.run(["bash", self.script.as_posix(), self.root.as_posix()], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        return res.stdout

    def checks(self, body):
        return subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n{body}\n'],
                              capture_output=True, text=True, timeout=120)

    def test_the_kernel_and_its_config_in_boot_become_files_of_their_own(self):
        boot_kernel = self.root / "boot" / f"vmlinuz-{self.KVER}"
        self.assertEqual(boot_kernel.stat().st_ino, (self.modules / "vmlinuz").stat().st_ino, "as the hook leaves them in a build")
        out = self.apply()
        self.assertIn(f"/boot/vmlinuz-{self.KVER} was a hard link to a file elsewhere; it is a file of its own now", out)
        self.assertIn(f"/boot/config-{self.KVER} was a hard link", out)
        for name in ("vmlinuz", "config"):
            in_boot, packaged = self.root / "boot" / f"{name}-{self.KVER}", self.modules / name
            self.assertNotEqual(in_boot.stat().st_ino, packaged.stat().st_ino, name)
            self.assertEqual(in_boot.stat().st_nlink, 1)
            self.assertEqual(packaged.stat().st_nlink, 1)
            self.assertEqual(in_boot.read_bytes(), packaged.read_bytes(), "the same kernel")
            self.assertEqual(in_boot.stat().st_mode, packaged.stat().st_mode, "its mode is kept")
            self.assertEqual(int(in_boot.stat().st_mtime), 1_700_000_000, "and its time")
        self.assertEqual(sorted(p.name for p in (self.root / "boot").iterdir()),
                         sorted(f"{n}-{self.KVER}" for n in ("System.map", "config", "initrd.img", "vmlinuz")), "nothing is left beside them")
        again = self.apply()
        self.assertNotIn("was a hard link", again)
        self.assertIn("/boot: every file in it is a file of its own", again)

    def test_links_inside_boot_and_in_its_folders_are_parted_too_and_a_symbolic_link_is_left_alone(self):
        (self.root / "boot/grub").mkdir()
        (self.root / "boot/grub/unicode.pf2").write_bytes(b"font")
        os.link(self.root / "boot/grub/unicode.pf2", self.root / "boot/unicode-copy.pf2")
        os.symlink(f"vmlinuz-{self.KVER}", self.root / "boot/vmlinuz")
        self.apply()
        self.assertEqual((self.root / "boot/grub/unicode.pf2").stat().st_nlink, 1)
        self.assertEqual((self.root / "boot/unicode-copy.pf2").read_bytes(), b"font")
        self.assertTrue((self.root / "boot/vmlinuz").is_symlink())
        self.assertEqual(os.readlink(self.root / "boot/vmlinuz"), f"vmlinuz-{self.KVER}")

    def test_a_file_with_more_than_two_names_is_parted_and_named_by_the_check(self):
        third = self.root / "usr/lib/kernel-copy"
        os.link(self.modules / "vmlinuz", third)
        in_boot = self.root / "boot" / f"vmlinuz-{self.KVER}"
        self.assertEqual(in_boot.stat().st_nlink, 3)
        res = self.checks(f'linked_boot_files "{self.root.as_posix()}"')
        self.assertIn(f"/boot/vmlinuz-{self.KVER}", res.stdout.split())
        self.apply()
        self.assertEqual(in_boot.stat().st_nlink, 1)
        self.assertEqual((self.modules / "vmlinuz").stat().st_nlink, 2, "the two names outside /boot are not this rule's")
        self.assertEqual(in_boot.read_bytes(), third.read_bytes())

    def test_what_tar_does_with_the_link_and_with_the_copy_when_boot_is_another_file_system(self):
        """The installer's copy, as it does it: tar from the system into a target whose
        /boot is a file system of its own. Only root can mount one here."""
        if os.geteuid() != 0 or not have("mount"):
            self.skipTest("needs root to mount a second file system")

        def install(tag):
            target = self.tmp / f"target-{tag}"
            (target / "boot").mkdir(parents=True)
            res = subprocess.run(["mount", "-t", "tmpfs", "tmpfs", (target / "boot").as_posix()], capture_output=True, text=True)
            if res.returncode != 0:
                self.skipTest("cannot mount a tmpfs here: " + res.stderr.strip())
            self.addCleanup(subprocess.run, ["umount", (target / "boot").as_posix()], capture_output=True)
            copy = subprocess.run(f'cd "{self.root.as_posix()}" && tar c . | (cd "{target.as_posix()}" && tar x)',
                                  shell=True, capture_output=True, text=True, timeout=120)
            return target, copy.stderr

        def both_names(target, name):
            return [target / "usr/lib/modules" / self.KVER / name, target / "boot" / f"{name}-{self.KVER}"]

        target, errors = install("linked")
        self.assertIn("Cannot hard link", errors, "what the real installation logged")
        for name in ("vmlinuz", "config"):
            there = [path.exists() for path in both_names(target, name)]
            self.assertEqual(sorted(there), [False, True], f"one name of {name} never reaches the disk (which one: the second tar meets)")
        self.apply()
        target, errors = install("own")
        self.assertEqual(errors, "")
        for name in ("vmlinuz", "config"):
            for path in both_names(target, name):
                self.assertEqual(path.read_bytes(), (self.modules / name).read_bytes(), path.as_posix())

    def test_the_check_names_the_linked_files_of_an_unpacked_system(self):
        res = self.checks(f'linked_boot_files "{self.root.as_posix()}"')
        self.assertEqual(res.stdout.split(), [f"/boot/config-{self.KVER}", f"/boot/vmlinuz-{self.KVER}"], res.stderr)
        self.apply()
        res = self.checks(f'linked_boot_files "{self.root.as_posix()}"; echo "rc=$?"')
        self.assertEqual(res.stdout, "rc=0\n")
        res = self.checks(f'linked_boot_files "{(self.tmp / "no-such-root").as_posix()}"; echo "rc=$?"')
        self.assertEqual(res.stdout, "rc=0\n", "a system without /boot has nothing to check")

    @unittest.skipUnless(have("mksquashfs") and have("unsquashfs"), "needs squashfs-tools")
    def test_verify_iso_reports_a_squashfs_whose_kernel_in_boot_is_a_link(self):
        def report(tag):
            sq = self.tmp / f"{tag}.squashfs"
            made = subprocess.run(["mksquashfs", self.root.as_posix(), sq.as_posix(), "-noappend", "-quiet", "-no-progress"],
                                  capture_output=True, text=True, timeout=120)
            self.assertEqual(made.returncode, 0, made.stderr)
            res = self.checks(f'boot_files_report "{sq.as_posix()}" "{(self.tmp / ("work-" + tag)).as_posix()}"')
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

        out = report("linked")
        self.assertIn("[FAULT] 2 files in /boot are hard links to the packaged files under /usr/lib/modules", out)
        self.assertIn(f"/boot/config-{self.KVER} /boot/vmlinuz-{self.KVER}", out)
        self.assertIn("rule 4", out)
        self.apply()
        out = report("own")
        self.assertIn("[OK]    vmlinuz, config and System.map in /boot are files of their own", out)
        self.assertNotIn("[FAULT]", out)

    @unittest.skipUnless(have("mksquashfs") and have("unsquashfs"), "needs squashfs-tools")
    def test_an_image_without_a_kernel_in_boot_and_an_extraction_that_stopped_are_said(self):
        sq = self.tmp / "no-kernel.squashfs"
        shutil.rmtree(self.root / "boot")
        (self.root / "boot").mkdir()
        made = subprocess.run(["mksquashfs", self.root.as_posix(), sq.as_posix(), "-noappend", "-quiet", "-no-progress"],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(made.returncode, 0, made.stderr)
        res = self.checks(f'boot_files_report "{sq.as_posix()}" "{(self.tmp / "work-none").as_posix()}"')
        self.assertIn("[NOTE]  there is no vmlinuz, config or System.map in /boot of the image", res.stdout)
        self.assertNotIn("[OK]", res.stdout)
        # An extraction that stops before the packaged twin is written leaves the file in /boot with
        # one name: the check sees that not everything came out and does not call it a file of its own.
        shutil.rmtree(self.root / "boot")
        (self.root / "boot").mkdir()
        os.link(self.modules / "vmlinuz", self.root / "boot" / f"vmlinuz-{self.KVER}")
        sq = self.tmp / "linked.squashfs"
        made = subprocess.run(["mksquashfs", self.root.as_posix(), sq.as_posix(), "-noappend", "-quiet", "-no-progress"],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(made.returncode, 0, made.stderr)
        tools = self.tmp / "tools"
        tools.mkdir()
        (tools / "unsquashfs").write_text(
            '#!/bin/bash\n"' + shutil.which("unsquashfs") + '" "$@"; rc=$?\n'
            'for a in "$@"; do [ "$a" = -l ] && exit $rc; done\n'
            'd=""; prev=""; for a in "$@"; do [ "$prev" = -d ] && d="$a"; prev="$a"; done\n'
            'rm -f "$d"/usr/lib/modules/*/vmlinuz\nexit 1\n', encoding="utf-8")
        (tools / "unsquashfs").chmod(0o755)
        res = subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n'
                                            f'boot_files_report "{sq.as_posix()}" "{(self.tmp / "work-stopped").as_posix()}"\n'],
                             capture_output=True, text=True, timeout=120, env=dict(os.environ, PATH=f"{tools.as_posix()}:{os.environ['PATH']}"))
        self.assertIn("[NOTE]  not checked", res.stdout, res.stderr)
        self.assertIn(f"not every kernel file came out of the squashfs: /usr/lib/modules/{self.KVER}/vmlinuz", res.stdout)
        self.assertNotIn("[OK]", res.stdout)

    def test_a_squashfs_that_cannot_be_read_is_not_reported_as_good(self):
        broken = self.tmp / "broken.squashfs"
        broken.write_bytes(b"not a squashfs")
        res = self.checks(f'boot_files_report "{broken.as_posix()}" "{(self.tmp / "work-broken").as_posix()}"')
        self.assertIn("[NOTE]  not checked", res.stdout)
        self.assertNotIn("[OK]", res.stdout)

    def test_verify_iso_makes_both_installer_checks(self):
        text = read_lf(SCRIPTS / "verify-iso.sh")
        section = text[text.index("=== 7. What the Installer on the ISO Would Leave Out of an Installed System ==="):text.index("=== 8.")]
        for call in ("remove_list_report ", "unneeded_report ", "boot_files_report "):
            self.assertIn(call, section)


@unittest.skipUnless(have("bash") and have("apt-get") and os.name == "posix", "needs bash and apt on Linux")
class UnneededPackagesOfAnImageTests(unittest.TestCase):
    """verify-iso.sh asks apt itself which packages of an image nothing needs: the
    installer's "apt-get autoremove" takes exactly those out of an installed system.
    On the three real images the answer was: none in the original, and in both patched
    ones the two libraries the real installation then took out. Here apt answers for a
    made-up package database."""

    STATUS = (
        "Package: dpkg\nStatus: install ok installed\nPriority: required\nSection: admin\nArchitecture: amd64\nVersion: 1.22\nDescription: x\n\n"
        "Package: nodejs\nStatus: install ok installed\nPriority: optional\nSection: web\nArchitecture: amd64\nVersion: 24.24\n"
        "Depends: libnode137 (= 24.24)\nDescription: x\n\n"
        "Package: libnode137\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: amd64\nVersion: 24.24\n"
        "Depends: libada-url0-4, libsimdjson36\nDescription: x\n\n"
        "Package: libada-url0-4\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: amd64\nVersion: 4.1\nDescription: x\n\n"
        "Package: libsimdjson36\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: amd64\nVersion: 4.9\nDescription: x\n\n"
        "Package: libada-url0-3\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: amd64\nVersion: 3.4\nDescription: x\n\n"
        "Package: libsimdjson33\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: amd64\nVersion: 4.6\nDescription: x\n\n")
    AUTO = ["libnode137", "libada-url0-4", "libsimdjson36", "libada-url0-3", "libsimdjson33"]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="unneeded-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        (self.root / "var/lib/dpkg").mkdir(parents=True)
        (self.root / "var/lib/apt").mkdir(parents=True)
        (self.root / "var/lib/dpkg/status").write_text(self.STATUS, encoding="utf-8")
        (self.root / "var/lib/dpkg/arch").write_text("amd64\n", encoding="utf-8")
        self.marks(self.AUTO)

    def marks(self, names):
        (self.root / "var/lib/apt/extended_states").write_text(
            "".join(f"Package: {name}\nArchitecture: amd64\nAuto-Installed: 1\n\n" for name in names), encoding="utf-8")

    def checks(self, body):
        return subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n{body}\n'],
                              capture_output=True, text=True, timeout=120)

    def unneeded(self):
        res = self.checks(f'unneeded_of_root "{self.root.as_posix()}" "{(self.tmp / "work").as_posix()}"; echo "rc=$?"')
        self.assertIn("rc=0", res.stdout, res.stderr + res.stdout)
        return [line for line in res.stdout.split() if not line.startswith("rc=")]

    def test_apt_names_the_libraries_an_upgrade_left_behind_and_nothing_that_is_needed(self):
        self.assertEqual(self.unneeded(), ["libada-url0-3", "libsimdjson33"])

    def test_a_package_somebody_asked_for_is_never_named(self):
        self.marks([name for name in self.AUTO if name != "libada-url0-3"])
        self.assertEqual(self.unneeded(), ["libsimdjson33"])
        (self.root / "var/lib/apt/extended_states").unlink()
        self.assertEqual(self.unneeded(), [], "no marks at all: every package was asked for")

    def protect(self, name):
        parts = self.root / "etc/apt/apt.conf.d"
        parts.mkdir(parents=True, exist_ok=True)
        (parts / "01autoremove").write_text(f'APT::NeverAutoRemove {{ "^{name}$"; }};\n', encoding="utf-8")

    def test_the_apt_settings_of_the_image_are_read(self):
        self.protect("libada-url0-3")
        self.assertEqual(self.unneeded(), ["libsimdjson33"], "what the image protects from autoremove is not named")
        (self.root / "etc/apt/apt.conf.d/01autoremove").unlink()
        (self.root / "etc/apt/apt.conf").write_text('APT::NeverAutoRemove { "^libsimdjson33$"; };\n', encoding="utf-8")
        self.assertEqual(self.unneeded(), ["libada-url0-3"], "the image's /etc/apt/apt.conf counts too, as on an installed system")

    def test_an_apt_that_purges_what_it_removes_is_read_too(self):
        parts = self.root / "etc/apt/apt.conf.d"
        parts.mkdir(parents=True, exist_ok=True)
        (parts / "10purge").write_text('APT::Get::Purge "true";\n', encoding="utf-8")
        self.assertEqual(self.unneeded(), ["libada-url0-3", "libsimdjson33"], 'apt prints "Purg" for them then')

    def test_a_package_of_the_image_s_second_architecture_is_named_with_it(self):
        (self.root / "var/lib/dpkg/arch").write_text("amd64\ni386\n", encoding="utf-8")
        status = (self.root / "var/lib/dpkg/status").read_text(encoding="utf-8")
        status += ("Package: libfoo1\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: i386\n"
                   "Multi-Arch: same\nVersion: 1.0\nDescription: x\n\n")
        (self.root / "var/lib/dpkg/status").write_text(status, encoding="utf-8")
        states = (self.root / "var/lib/apt/extended_states").read_text(encoding="utf-8")
        (self.root / "var/lib/apt/extended_states").write_text(states + "Package: libfoo1\nArchitecture: i386\nAuto-Installed: 1\n\n",
                                                                 encoding="utf-8")
        self.assertEqual(self.unneeded(), ["libada-url0-3", "libfoo1:i386", "libsimdjson33"])

    def test_a_setting_the_caller_hands_in_through_the_environment_does_not_count(self):
        """(That the settings under /etc/apt of the machine itself are left out was tried by hand in a
        container, with a file of the same kind in its /etc/apt/apt.conf.d; a test must not write there.)"""
        mine = self.tmp / "callers-apt.conf"
        mine.write_text('APT::NeverAutoRemove { "^libsimdjson33$"; };\n', encoding="utf-8")
        res = subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n'
                                            f'unneeded_of_root "{self.root.as_posix()}" "{(self.tmp / "work").as_posix()}"\n'],
                             capture_output=True, text=True, timeout=120, env=dict(os.environ, APT_CONFIG=mine.as_posix()))
        self.assertEqual(res.stdout.split(), ["libada-url0-3", "libsimdjson33"], res.stderr)

    def test_a_work_folder_named_from_where_one_stands_works_as_well(self):
        res = subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n'
                                            f'cd "{self.tmp.as_posix()}" && unneeded_of_root root work\n'],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(res.stdout.split(), ["libada-url0-3", "libsimdjson33"], res.stderr)

    def test_the_architecture_is_the_image_s_and_not_this_machine_s(self):
        """An image of another architecture than the machine that checks it: apt is told the
        image's own, from var/lib/dpkg/arch, or from the dpkg package where there is no such file."""
        import platform
        other = "arm64" if platform.machine() in ("x86_64", "AMD64") else "amd64"
        (self.root / "var/lib/dpkg/status").write_text(self.STATUS.replace("Architecture: amd64", f"Architecture: {other}"), encoding="utf-8")
        (self.root / "var/lib/apt/extended_states").write_text(
            "".join(f"Package: {name}\nArchitecture: {other}\nAuto-Installed: 1\n\n" for name in self.AUTO), encoding="utf-8")
        (self.root / "var/lib/dpkg/arch").write_text(other + "\n", encoding="utf-8")
        self.assertEqual(self.unneeded(), ["libada-url0-3", "libsimdjson33"])
        (self.root / "var/lib/dpkg/arch").unlink()
        self.assertEqual(self.unneeded(), ["libada-url0-3", "libsimdjson33"], "read from the dpkg package of the image")
        self.assertEqual((self.tmp / "work/architectures").read_text(encoding="utf-8").split(), [other])

    def test_a_package_database_without_an_architecture_is_not_guessed_at(self):
        (self.root / "var/lib/dpkg/arch").unlink()
        (self.root / "var/lib/dpkg/status").write_text(self.STATUS.replace("Package: dpkg\n", "Package: not-dpkg\n"), encoding="utf-8")
        res = self.checks(f'unneeded_of_root "{self.root.as_posix()}" "{(self.tmp / "work").as_posix()}"; echo "rc=$?"')
        self.assertIn("rc=1", res.stdout)
        self.assertIn("architecture of the image could not be read", res.stderr)

    def test_without_a_package_database_it_says_so_instead_of_naming_nothing(self):
        (self.root / "var/lib/dpkg/status").unlink()
        res = self.checks(f'unneeded_of_root "{self.root.as_posix()}" "{(self.tmp / "work").as_posix()}"; echo "rc=$?"')
        self.assertIn("rc=1", res.stdout)
        self.assertIn("no package database", res.stderr)

    @unittest.skipUnless(have("mksquashfs") and have("unsquashfs"), "needs squashfs-tools")
    def test_verify_iso_reports_what_the_installer_would_take_out_of_an_installed_system(self):
        def report(tag):
            sq = self.tmp / f"{tag}.squashfs"
            made = subprocess.run(["mksquashfs", self.root.as_posix(), sq.as_posix(), "-noappend", "-quiet", "-no-progress"],
                                  capture_output=True, text=True, timeout=120)
            self.assertEqual(made.returncode, 0, made.stderr)
            res = self.checks(f'unneeded_report "{sq.as_posix()}" "{(self.tmp / ("work-" + tag)).as_posix()}"')
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

        out = report("left-behind")
        self.assertIn("[FAULT] 2 packages of the image are needed by nothing", out)
        self.assertIn("libada-url0-3 libsimdjson33", out)
        self.protect("libada-url0-3")
        out = report("one-protected")
        self.assertIn("[FAULT] 1 packages of the image are needed by nothing", out)
        self.assertNotIn("libada-url0-3", out, "the image's own apt settings come out of the squashfs with the rest")
        (self.root / "etc/apt/apt.conf.d/01autoremove").unlink()
        (self.root / "etc/apt/apt.conf").write_text('APT::NeverAutoRemove { "^libsimdjson33$"; };\n', encoding="utf-8")
        out = report("main-conf")
        self.assertIn("[FAULT] 1 packages of the image are needed by nothing", out)
        self.assertIn("libada-url0-3", out)
        self.assertNotIn("libsimdjson33", out, "the image's /etc/apt/apt.conf comes out of the squashfs too")
        shutil.rmtree(self.root / "etc")
        status = self.STATUS.split("Package: libada-url0-3")[0]
        (self.root / "var/lib/dpkg/status").write_text(status, encoding="utf-8")
        out = report("clean")
        self.assertIn('[OK]    no package of the image is needed by nothing: the installer\'s "apt-get autoremove" takes nothing out', out)
        broken = self.tmp / "broken.squashfs"
        broken.write_bytes(b"not a squashfs")
        res = self.checks(f'unneeded_report "{broken.as_posix()}" "{(self.tmp / "work-broken").as_posix()}"')
        self.assertIn("[NOTE]  not checked", res.stdout)
        self.assertNotIn("[OK]", res.stdout)

    @unittest.skipUnless(have("mksquashfs") and have("unsquashfs"), "needs squashfs-tools")
    def test_marks_that_are_in_the_image_and_cannot_be_read_are_not_taken_for_no_marks(self):
        """Without the marks every package counts as asked for and nothing would be named. Here
        unsquashfs lists the file and does not take it out."""
        sq = self.tmp / "image.squashfs"
        made = subprocess.run(["mksquashfs", self.root.as_posix(), sq.as_posix(), "-noappend", "-quiet", "-no-progress"],
                              capture_output=True, text=True, timeout=120)
        self.assertEqual(made.returncode, 0, made.stderr)
        tools = self.tmp / "tools"
        tools.mkdir()
        real = shutil.which("unsquashfs")
        (tools / "unsquashfs").write_text(
            '#!/bin/bash\nargs=()\nfor a in "$@"; do [ "$a" = var/lib/apt/extended_states ] && [ "$1" != -l ] || args+=("$a"); done\n'
            f'exec "{real}" "${{args[@]}}"\n', encoding="utf-8")
        (tools / "unsquashfs").chmod(0o755)
        res = subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n'
                                            f'unneeded_report "{sq.as_posix()}" "{(self.tmp / "work-marks").as_posix()}"\n'],
                             capture_output=True, text=True, timeout=120, env=dict(os.environ, PATH=f"{tools.as_posix()}:{os.environ['PATH']}"))
        self.assertIn("[NOTE]  not checked", res.stdout, res.stderr)
        self.assertIn("extended_states, but it could not be read", res.stdout)
        self.assertNotIn("[OK]", res.stdout)


class ImageRulesWiringTests(unittest.TestCase):
    """The same rules file is used by a full build and by the package patch."""

    HOOK_0600 = OS_DIR / "live-build" / "overlay" / "hooks" / "live" / "0600-spectranox-optimize.hook.chroot"

    def test_a_full_build_stages_the_rules_whether_or_not_the_branding_kit_is_there(self):
        build = read_lf(BUILD_ISO)
        stage = build.find('/workspace/live-build/scripts/apply-image-rules.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-image-rules.sh"')
        self.assertGreaterEqual(stage, 0)
        self.assertEqual(build.count('/workspace/live-build/scripts/apply-image-rules.sh >'), 1)
        self.assertIn('chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-image-rules.sh"', build)
        branding = build.find('if [[ -f "${BRAND_COMPILED}/plymouth/spectranox/spectranox.plymouth" ]]; then')
        self.assertGreaterEqual(branding, 0)
        self.assertLess(stage, branding, "outside the branch that needs the branding kit: an image without the kit holds lvm2 too")
        self.assertLess(build.rfind('mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop"', 0, stage), stage)

    @unittest.skipUnless(have("sh") and os.name == "posix", "needs sh on Linux")
    def test_the_build_hook_runs_the_rules_stops_without_them_and_takes_the_folder_away(self):
        tmp = Path(tempfile.mkdtemp(prefix="hook-0600-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        staged = tmp / "spectranox-desktop"
        hook = tmp / "hook.sh"
        hook.write_text(read_lf(self.HOOK_0600).replace("/opt/spectranox-desktop", staged.as_posix()), encoding="utf-8", newline="\n")
        staged.mkdir()
        res = subprocess.run(["sh", hook.as_posix()], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(res.returncode, 0, "a build whose rules were not staged must stop")
        self.assertIn("apply-image-rules.sh is missing", res.stderr)
        for with_optimizations in (False, True):
            with self.subTest(with_optimizations=with_optimizations):
                staged.mkdir(exist_ok=True)
                ran = tmp / "ran.txt"
                ran.unlink(missing_ok=True)
                names = ["apply-image-rules.sh"] + (["apply-os-optimizations.sh"] if with_optimizations else [])
                for name in names:
                    (staged / name).write_text(f'#!/bin/sh\necho "{name} $1" >> "{ran.as_posix()}"\n', encoding="utf-8")
                    (staged / name).chmod(0o755)
                res = subprocess.run(["sh", hook.as_posix()], capture_output=True, text=True, timeout=30)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(ran.read_text(encoding="utf-8").splitlines(), [f"{name} /" for name in names])
                self.assertFalse(staged.exists(), "the staging folder does not stay in the image")

    def build_step_6a(self, verdict, parts_missing="", parts_rc=0, kit=True):
        """Step 6a of build-iso.sh and the line that moves the ISO, run with a check that answers `verdict`
        and a look for Spectranox's own programs that finds `parts_missing` missing."""
        tmp = Path(tempfile.mkdtemp(prefix="build-6a-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        build = read_lf(BUILD_ISO)
        start = build.find("# 6a.")
        end = build.find('mv -f "$BUILT_ISO" "$FINAL_ISO"', start)
        self.assertTrue(0 <= start < end)
        checks = tmp / "image-checks.sh"
        checks.write_text('check_built_iso() { echo "checked $1 in $2" >> "$STATE"; LVM_NOTE="the check\'s note"; '
                          'BOOT_NOTE="the note on /boot"; REMOVE_NOTE="the note on the remove list"; INSTALL_NOTE="the note on an installation"; '
                          'ACCOUNT_NOTE="the note on the account"; return ' + str(verdict) + '; }\n'
                          'product_files() { echo usr/local/bin/spectranox; echo usr/local/bin/protocol; }\n'
                          'product_files_missing_of_iso() { echo "looked for the programs in $1 in $2${3:+ ($3)}" >> "$STATE"; '
                          'printf "%s" "$PARTS_MISSING_STUB"; return ' + str(parts_rc) + '; }\n',
                          encoding="utf-8")
        if kit:
            (tmp / "kit" / "plymouth" / "spectranox").mkdir(parents=True)
            (tmp / "kit" / "plymouth" / "spectranox" / "spectranox.plymouth").write_text("[Plymouth Theme]\n", encoding="utf-8")
        block = build[start:end + len('mv -f "$BUILT_ISO" "$FINAL_ISO"')].replace("/workspace/live-build/scripts/image-checks.sh", checks.as_posix())
        (tmp / "built").mkdir()
        (tmp / "out").mkdir()
        built = tmp / "built" / "live-image.iso"
        built.write_text("the ISO that was built", encoding="utf-8")
        script = tmp / "step.sh"
        script.write_text("set -euo pipefail\n" + block + "\n", encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], capture_output=True, text=True, timeout=60,
                             env=dict(os.environ, BUILT_ISO=built.as_posix(), LB_REPO_DIR=(tmp / "built").as_posix(), STATE=(tmp / "state").as_posix(),
                                      OUTPUT_DIR=(tmp / "out").as_posix(), OS_ID="spectranox", OS_VERSION="1.0", OS_ARCH="amd64",
                                      BRAND_COMPILED=(tmp / "kit").as_posix(), PARTS_MISSING_STUB=parts_missing))
        return res, built, tmp / "out" / "spectranox-1.0-amd64.iso", (tmp / "state")

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_a_full_build_checks_the_rule_on_the_iso_it_built_before_the_iso_goes_to_the_output_folder(self):
        res, built, final, state = self.build_step_6a(0)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("the check's note", res.stdout)
        self.assertIn("the note on /boot", res.stdout)
        self.assertIn("the note on the remove list", res.stdout)
        self.assertIn("the note on an installation", res.stdout)
        self.assertIn("the note on the account", res.stdout)
        self.assertEqual(state.read_text(encoding="utf-8"), f"checked {built.as_posix()} in {built.parent.as_posix()}/rule-check\n"
                         f"looked for the programs in {built.as_posix()} in {built.parent.as_posix()}/parts-check\n")
        self.assertIn("Spectranox's own programs: all 2 files are in the image", res.stdout)
        self.assertTrue(final.exists() and not built.exists(), "a checked ISO goes to the output folder")
        res, built, final, _state = self.build_step_6a(1)
        self.assertNotEqual(res.returncode, 0, "an ISO that fails the check stops the build")
        self.assertIn("not put in the output folder", res.stderr)
        self.assertTrue(built.exists() and not final.exists(), "it stays where it was built")

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_a_full_build_whose_iso_lacks_one_of_spectranox_s_own_programs_does_not_reach_the_output_folder(self):
        gone = "usr/local/lib/spectranox/spectranox_blackarch.py\nusr/share/applications/spectranox-chat-page.desktop\n"
        res, built, final, _state = self.build_step_6a(0, parts_missing=gone)
        self.assertNotEqual(res.returncode, 0, "an ISO that lacks a program stops the build")
        self.assertIn("lacks 2 files of Spectranox's own programs", res.stderr)
        self.assertIn("/usr/local/lib/spectranox/spectranox_blackarch.py", res.stderr)
        self.assertIn("/usr/share/applications/spectranox-chat-page.desktop", res.stderr)
        self.assertIn("not put in the output folder", res.stderr)
        self.assertTrue(built.exists() and not final.exists(), "it stays where it was built")
        # An ISO that could not be looked at is no pass either.
        res, built, final, _state = self.build_step_6a(0, parts_rc=1)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not be looked at", res.stderr)
        self.assertTrue(built.exists() and not final.exists())
        # Built without the branding kit, the home screen and the protocol command are not staged at
        # all (the build said so at step 4): what is missing is listed, and the build goes on as before.
        res, built, final, _state = self.build_step_6a(0, parts_missing=gone, kit=False)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("WARNING: built without the branding kit, the image lacks 2 files", res.stdout)
        self.assertIn("/usr/share/applications/spectranox-chat-page.desktop", res.stdout)
        self.assertTrue(final.exists() and not built.exists())

    @unittest.skipUnless(have("bash") and os.name == "posix" and have("xorriso") and have("mksquashfs") and have("cpio") and have("zstd")
                         and hasattr(os, "geteuid") and os.geteuid() == 0, "needs root, xorriso, squashfs-tools, cpio and zstd")
    def test_an_iso_file_is_opened_checked_and_closed_again(self):
        """check_built_iso on a small real ISO: one whose live boot leaves disks alone, and one whose does not."""
        tmp = Path(tempfile.mkdtemp(prefix="built-iso-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        stock = 'SUBSYSTEM!="block", GOTO="lvm_end"\nLABEL="lvm_scan"\nIMPORT{program}="/usr/sbin/lvm pvscan"\nLABEL="lvm_end"\n'
        guarded = stock.replace('LABEL="lvm_scan"\n', 'LABEL="lvm_scan"\nIMPORT{cmdline}="boot"\nENV{boot}=="live", GOTO="lvm_end"\n')

        def iso(name, rule, more=None, remove=None):
            tree, root, disc = tmp / f"{name}-initramfs", tmp / f"{name}-root", tmp / f"{name}-disc"
            for rel, text in (("usr/lib/udev/rules.d/69-lvm.rules", rule), ("usr/sbin/lvm", ""),
                              ("scripts/init-bottom/spectranox-live-disks", "#!/bin/sh\n"),
                              ("scripts/init-bottom/ORDER", '/scripts/init-bottom/spectranox-live-disks "$@"\n')):
                (tree / rel).parent.mkdir(parents=True, exist_ok=True)
                (tree / rel).write_text(text, encoding="utf-8")
            for rel, text in (("usr/lib/udev/rules.d/69-lvm.rules", stock), ("usr/sbin/lvm", ""), ("etc/passwd", PASSWD)):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            if more:
                more(root)
            (disc / "live").mkdir(parents=True)
            if remove is not None:
                (disc / "live/filesystem.packages-remove").write_text(remove, encoding="utf-8")
            subprocess.run(f'cd "{tree.as_posix()}" && find . -mindepth 1 | cpio -o -H newc --quiet | zstd -q -o "{(disc / "live/initrd.img").as_posix()}"',
                           shell=True, check=True, capture_output=True, timeout=60)
            subprocess.run(["mksquashfs", root.as_posix(), (disc / "live/filesystem.squashfs").as_posix(), "-noappend", "-quiet"],
                           check=True, capture_output=True, timeout=120)
            image = tmp / f"{name}.iso"
            subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-o", image.as_posix(), disc.as_posix()],
                           check=True, capture_output=True, timeout=120)
            return image

        def check(image, env=None):
            work = tmp / "rule-check"
            res = subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n'
                                                f'check_built_iso "{image.as_posix()}" "{work.as_posix()}"; rc=$?\n'
                                                f'echo "$LVM_NOTE"\necho "boot: $BOOT_NOTE"\necho "remove: $REMOVE_NOTE"\n'
                                                f'echo "install: $INSTALL_NOTE"\necho "account: $ACCOUNT_NOTE"\nexit $rc\n'],
                                 capture_output=True, text=True, timeout=120, env=env)
            mounted = [line for line in Path("/proc/mounts").read_text().splitlines() if tmp.as_posix() in line]
            self.assertEqual(mounted, [], "nothing stays mounted")
            self.assertFalse(work.exists(), "the work folder is removed")
            return res

        good = check(iso("good", guarded))
        if "could not be opened" in good.stderr:
            self.skipTest("this container may not loop-mount an ISO")
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("switches nothing on", good.stdout)
        self.assertIn("boot: no vmlinuz, config or System.map in /boot of the image", good.stdout)
        self.assertIn("remove: the ISO has no /live/filesystem.packages-remove", good.stdout)
        self.assertIn("install: not checked", good.stdout, "an image without a package database: said, not passed over")
        self.assertIn("account: the image has no ordinary account", good.stdout)

        def ordinary_account(root):
            with open(root / "etc/passwd", "a", encoding="utf-8") as f:
                f.write("builder:x:1000:1000:Builder:/home/builder:/bin/bash\n")
        account = check(iso("account", guarded, ordinary_account))
        self.assertNotEqual(account.returncode, 0, "an image whose installation would get no account does not reach the output folder")
        self.assertIn("the image has an ordinary account (builder )", account.stderr)
        no_passwd = check(iso("no-passwd", guarded, lambda root: (root / "etc/passwd").unlink()))
        self.assertNotEqual(no_passwd.returncode, 0, "accounts that cannot be read are no pass")
        self.assertIn("/etc/passwd could not be read", no_passwd.stderr)

        def kernel(linked, leftovers=True):
            status = UnneededPackagesOfAnImageTests.STATUS
            auto = UnneededPackagesOfAnImageTests.AUTO
            if not leftovers:      # the image without the two libraries an upgrade left behind
                status = status.split("Package: libada-url0-3")[0]
                auto = [name for name in auto if name not in ("libada-url0-3", "libsimdjson33")]

            def more(root):
                (root / "usr/lib/modules/7.2").mkdir(parents=True)
                (root / "boot").mkdir()
                (root / "usr/lib/modules/7.2/vmlinuz").write_bytes(b"kernel" * 100)
                if linked:
                    os.link(root / "usr/lib/modules/7.2/vmlinuz", root / "boot/vmlinuz-7.2")
                else:
                    (root / "boot/vmlinuz-7.2").write_bytes(b"kernel" * 100)
                (root / "var/lib/dpkg").mkdir(parents=True)
                (root / "var/lib/apt").mkdir(parents=True)
                (root / "var/lib/dpkg/status").write_text(status, encoding="utf-8")
                (root / "var/lib/apt/extended_states").write_text(
                    "".join(f"Package: {name}\nArchitecture: amd64\nAuto-Installed: 1\n\n" for name in auto), encoding="utf-8")
            return more

        own = check(iso("kernel-own", guarded, kernel(linked=False, leftovers=False), remove=""))
        self.assertEqual(own.returncode, 0, own.stderr)
        self.assertIn("boot: vmlinuz, config and System.map in /boot are files of their own", own.stdout)
        self.assertIn("remove: the installer's remove list is empty", own.stdout)
        listed = check(iso("remove-list", guarded, kernel(linked=False, leftovers=False), remove="anonsurf\ncodium\n"))
        self.assertNotEqual(listed.returncode, 0, "an image whose installer would purge packages does not reach the output folder")
        self.assertIn("the installer's remove list (/live/filesystem.packages-remove) names 2 packages", listed.stderr)
        # An extraction of the kernel's files that stops part-way is no pass.
        tools = tmp / "tools"
        tools.mkdir()
        (tools / "unsquashfs").write_text(
            '#!/bin/bash\n"' + shutil.which("unsquashfs") + '" "$@"; rc=$?\n'
            'for a in "$@"; do [ "$a" = -l ] && exit $rc; done\n'
            'case "$*" in *boot/vmlinuz-*) d=""; prev=""; for a in "$@"; do [ "$prev" = -d ] && d="$a"; prev="$a"; done\n'
            '  rm -f "$d"/usr/lib/modules/*/vmlinuz; exit 1 ;; esac\nexit $rc\n', encoding="utf-8")
        (tools / "unsquashfs").chmod(0o755)
        stopped = check(iso("kernel-stopped", guarded, kernel(linked=True, leftovers=False), remove=""),
                        env=dict(os.environ, PATH=f"{tools.as_posix()}:{os.environ['PATH']}"))
        self.assertNotEqual(stopped.returncode, 0)
        self.assertIn("could not be held against rule 4", stopped.stderr)
        self.assertIn("not every kernel file came out", stopped.stderr)
        linked = check(iso("kernel-linked", guarded, kernel(linked=True, leftovers=False), remove=""))
        self.assertNotEqual(linked.returncode, 0, "a build whose kernel in /boot is a hard link does not reach the output folder")
        self.assertIn("files in /boot of the image are hard links", linked.stderr)
        self.assertIn("/boot/vmlinuz-7.2", linked.stderr)
        bad = check(iso("bad", stock))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("would switch on the volume groups", bad.stderr)
        missing = check(tmp / "no-such.iso")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("could not be opened", missing.stderr)
        if not have("apt-get"):
            self.skipTest("no apt-get here: what the installer's autoremove would take out was not tried")
        self.assertIn("install: no package of the image is needed by nothing", own.stdout)
        left = check(iso("kernel-own-leftovers", guarded, kernel(linked=False), remove=""))
        self.assertNotEqual(left.returncode, 0, "an image an installation would take packages out of does not reach the output folder")
        self.assertIn("2 packages of the image are needed by nothing", left.stderr)
        self.assertIn("libada-url0-3 libsimdjson33", left.stderr)

    @unittest.skipUnless(os.path.isfile("/usr/lib/live/build/chroot") and os.path.isfile("/usr/lib/live/build/binary"),
                         "needs live-build's own scripts (the builder container)")
    def test_live_build_makes_the_initramfs_after_its_hooks_and_runs_binary_hooks_before_the_checksums(self):
        chroot = read_lf(Path("/usr/lib/live/build/chroot"))
        self.assertLess(chroot.find("lb chroot_hooks"), chroot.find("lb chroot_hacks"))
        self.assertIn("update-initramfs -k all -t -u", read_lf(Path("/usr/lib/live/build/chroot_hacks")),
                      "the rebuild that takes rule 1 into the initramfs of a full build")
        binary = read_lf(Path("/usr/lib/live/build/binary"))
        self.assertTrue(binary.find("lb binary_manifest") < binary.find("lb binary_hooks") < binary.find("lb binary_checksums"),
                        "hook 0450 runs after the installer's list is written and before the checksum lists")
        hooks = read_lf(Path("/usr/lib/live/build/binary_hooks"))
        self.assertIn("config/hooks/live/*.binary", hooks)
        self.assertIn("cd binary", hooks)

    def test_the_package_patch_applies_the_rules_before_it_rebuilds_the_initramfs(self):
        text = read_lf(PATCH_PACKAGES)
        rules = text.find('"${SCRIPTS}/apply-image-rules.sh") "$SQ"')
        self.assertGreaterEqual(rules, 0)
        self.assertLess(text.find("apt-get install -y"), rules)
        rebuild = text.find('update-initramfs -u -k "$KVER"')
        self.assertLess(rules, rebuild)
        self.assertLess(text.find('[[ -f "${SCRIPTS}/apply-image-rules.sh" ]]'), text.find('mount -o loop,ro "$BASE_ISO" "$MNT"'))
        # ... and holds the initramfs it built against the rule, before anything is repacked
        check = text.find('check_live_disks_rule "$NEW_INITRD"')
        self.assertTrue(rebuild < check < text.find('mksquashfs "$SQ"'))

    def test_the_boot_sequence_patch_does_not_carry_windows_permissions_into_the_image(self):
        text = read_lf(SCRIPTS / "patch-iso-boot-sequence.sh")
        copy = text.find('/workspace/live-build/scripts/apply-boot-animation.sh) "$SQ" "$ANIMATION"')
        self.assertGreaterEqual(copy, 0)
        self.assertNotIn('rsync -a "${BRAND}/plymouth/spectranox/"', text, "the 360 pictures of the branding kit are not copied any more")
        self.assertGreater(text.find('chmod -R go-w "${SQ}/usr/share/plymouth/themes/spectranox"'), copy)


INSTALLER_HOOK = OS_DIR / "live-build" / "overlay" / "hooks" / "live" / "0450-installed-system-keeps-its-tools.hook.binary"


class InstalledSystemKeepsItsToolsTests(unittest.TestCase):
    """The installer on the ISO purges the packages named in /live/filesystem.packages-remove
    from a system it has installed, then runs "apt-get autoremove". live-build had filled the
    list with the 140 packages the build's hooks install; a simulation purged 153, among them
    the metapackage of the tool set, after which autoremove takes most of the tools. The list
    goes out empty: from a full build (hook 0450) and from the package patch."""

    @unittest.skipUnless(have("sh") and os.name == "posix", "needs sh on Linux")
    def test_the_build_hook_empties_the_list_and_leaves_an_iso_without_one_alone(self):
        tmp = Path(tempfile.mkdtemp(prefix="installer-hook-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        hook = write_lf_copy(INSTALLER_HOOK, tmp / "hook.sh")
        binary = tmp / "binary"
        (binary / "live").mkdir(parents=True)
        res = subprocess.run(["sh", hook.as_posix()], cwd=binary, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(list((binary / "live").iterdir()), [], "no list is made where there was none")
        self.assertIn("WARNING: no live/filesystem.packages-remove", res.stdout, "a hook that finds nothing says so in the build log")
        remove = binary / "live" / "filesystem.packages-remove"
        remove.write_text("anonsurf\ncodium\npodman\nlibkf6archive6:amd64\n", encoding="utf-8")
        other = binary / "live" / "filesystem.packages"
        other.write_text("anonsurf\t1.0\n", encoding="utf-8")
        res = subprocess.run(["sh", hook.as_posix()], cwd=binary, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue(remove.exists(), "the file stays: without it the installer removes the live-boot packages instead")
        self.assertEqual(remove.read_text(encoding="utf-8"), "")
        self.assertIn("had 4 packages", res.stdout)
        self.assertEqual(other.read_text(encoding="utf-8"), "anonsurf\t1.0\n")

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_a_full_build_stages_the_hook_with_the_others(self):
        self.assertTrue(INSTALLER_HOOK.name.endswith(".hook.binary"), "live-build runs it on the ISO's files, before the checksum lists")
        build = read_lf(BUILD_ISO)
        loop = re.search(r"^for hook in /workspace/live-build/overlay/hooks/live/\*; do\n.*?^done\n", build, re.S | re.M)
        self.assertIsNotNone(loop, "the loop that copies the hooks")
        tmp = Path(tempfile.mkdtemp(prefix="hook-staging-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        variant = tmp / "variant"
        (variant / "hooks" / "live").mkdir(parents=True)
        script = tmp / "stage.sh"
        script.write_text("set -euo pipefail\n" + loop.group(0).replace("/workspace/live-build/overlay/hooks/live", INSTALLER_HOOK.parent.as_posix()),
                          encoding="utf-8", newline="\n")
        res = subprocess.run(["bash", script.as_posix()], capture_output=True, text=True, timeout=60,
                             env=dict(os.environ, VARIANT_DIR=variant.as_posix()))
        self.assertEqual(res.returncode, 0, res.stderr)
        staged = variant / "hooks" / "live" / INSTALLER_HOOK.name
        self.assertTrue(staged.is_file(), "where live-build looks for the hooks of a variant (config/hooks/live)")
        self.assertTrue(os.access(staged, os.X_OK))
        self.assertNotIn(b"\r", staged.read_bytes())
        self.assertEqual(staged.read_text(encoding="utf-8"), read_lf(INSTALLER_HOOK))

    def test_the_package_patch_writes_the_list_empty_and_checks_the_iso_it_wrote(self):
        text = read_lf(PATCH_PACKAGES)
        self.assertIn(': > "$NEW_REMOVE"', text)
        self.assertIn('MAPS+=(-map "$NEW_REMOVE" /live/filesystem.packages-remove)', text)
        self.assertIn('OVERRIDES+=(--override "./live/filesystem.packages-remove=${NEW_REMOVE}")', text)
        check = text.find('[[ ! -s "${MNT_NEW}/live/filesystem.packages-remove" ]]')
        self.assertTrue(text.find('mount -o loop,ro "$NEW_ISO" "$MNT_NEW"') < check < text.find("replace_and_sign\n", check))

    def checks(self, body):
        return subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n{body}\n'],
                              capture_output=True, text=True, timeout=60)

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_verify_iso_reports_a_list_that_would_purge_installed_packages(self):
        tmp = Path(tempfile.mkdtemp(prefix="remove-list-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        packages = tmp / "filesystem.packages"
        packages.write_text("anonsurf\t4.2\ncodium\t1.9\nlibkf6archive6:amd64\t6.1\nlibfoo:amd64\t1.0\nzsh\t5.9\n", encoding="utf-8")
        remove = tmp / "filesystem.packages-remove"

        def report(text, package_list=packages):
            if text is None:
                remove.unlink(missing_ok=True)
            else:
                remove.write_text(text, encoding="utf-8")
            res = self.checks(f'remove_list_report "{remove.as_posix()}" "{package_list.as_posix()}"')
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

        self.assertIn("removes the live-boot packages", report(None))
        self.assertIn("[OK]    the list is empty", report(""))
        self.assertIn("[OK]    the list is empty", report("\n\n  \n"), "a list of empty lines names nothing")
        out = report("anonsurf\ncodium\nlibkf6archive6:amd64\nlibfoo:i386\nnot-installed\n")
        self.assertIn("[FAULT] the list names 5 packages, 3 of them installed in the image", out)
        self.assertIn("anonsurf codium libkf6archive6:amd64", out)
        self.assertNotIn("libfoo", out.split("installed in the image")[1], "another architecture is another package")
        self.assertIn("1 of them installed", report("libfoo\n"), "a name without an architecture is the package of that name")
        out = report("zsh:amd64\ncodium:i386\n")
        self.assertIn("2 packages, 1 of them installed", out, "a native package may be named with its architecture, a foreign one is another package")
        self.assertIn("zsh:amd64", out.split("installed in the image")[1])
        out = report("not-installed\nother-gone\n")
        self.assertIn("[NOTE]  the list names 2 packages, none of them a package of the image", out)
        self.assertNotIn("[FAULT]", out)
        out = report("anonsurf\n", package_list=tmp / "no-such-list")
        self.assertIn("[FAULT]", out)
        self.assertIn("has no package", out, "said plainly, not counted as nothing installed")
        self.assertNotIn("0 of them installed", out)

    def test_verify_iso_calls_the_shared_checks(self):
        text = read_lf(SCRIPTS / "verify-iso.sh")
        self.assertIn('source <(sed \'s/\\r$//\' "${SCRIPTS}/image-checks.sh")', text)
        self.assertIn('remove_list_report "$TMP_VERIFY/filesystem.packages-remove" "$TMP_VERIFY/filesystem.packages"', text)
        self.assertIn('package_list_report "$TMP_VERIFY/dpkg-status" "$TMP_VERIFY/filesystem.packages"', text)
        self.assertIn('check_live_disks_of "$TMP_VERIFY/initrd.img" "$TMP_VERIFY/filesystem.squashfs"', text)
        self.assertIn('list_initramfs "$TMP_VERIFY/initrd.img" "$INITRD_LIST"', text)


class PackageListStaysTrueTests(unittest.TestCase):
    """The ISO carries /live/filesystem.packages, the list of the packages in its
    squashfs. An ISO was found whose list lacked 16 packages a patch script had
    installed. So: a script that installs packages into the image writes the list again."""

    INSTALLS = re.compile(r"^[^#\n]*\bapt(?:-get)?\b[^\n]*\binstall\b", re.M)

    def test_every_patch_script_that_installs_packages_writes_the_package_list_again(self):
        installers = [path for path in sorted(SCRIPTS.glob("patch-iso-*.sh")) if self.INSTALLS.search(read_lf(path))]
        self.assertIn("patch-iso-packages.sh", [path.name for path in installers])
        self.assertIn("patch-iso-optimize.sh", [path.name for path in installers])
        for path in installers:
            with self.subTest(script=path.name):
                text = read_lf(path)
                self.assertIn("dpkg-query -W -f='${binary:Package}\\t${Version}\\n'", text)
                self.assertRegex(text, r"-map \S+ /live/filesystem\.packages")

    STATUS = (
        "Package: dpkg\nStatus: install ok installed\nArchitecture: amd64\nMulti-Arch: foreign\nVersion: 1.22\n\n"
        "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nMulti-Arch: same\nVersion: 2.43\n\n"
        "Package: libc6\nStatus: install ok installed\nArchitecture: i386\nMulti-Arch: same\nVersion: 2.43\n\n"
        "Package: kali-themes\nStatus: install ok installed\nArchitecture: all\nVersion: 2026.4\n\n"
        "Package: wine32\nStatus: install ok installed\nArchitecture: i386\nVersion: 10.0\n\n"
        "Package: linux-image-amd64\nStatus: hold ok installed\nArchitecture: amd64\nVersion: 7.2\n\n"
        "Package: old-conf\nStatus: deinstall ok config-files\nArchitecture: amd64\nVersion: 0.9\n\n"
        "Package: gone\nStatus: purge ok not-installed\nArchitecture: amd64\n\n")
    # what "dpkg-query -W -f='${binary:Package}\t${Version}\n'" prints for that database
    TRUE_LIST = "dpkg\t1.22\nkali-themes\t2026.4\nlibc6:amd64\t2.43\nlibc6:i386\t2.43\nlinux-image-amd64\t7.2\nold-conf\t0.9\nwine32:i386\t10.0\n"

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_verify_iso_holds_the_list_against_the_packages_inside(self):
        tmp = Path(tempfile.mkdtemp(prefix="package-list-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        status, listed = tmp / "status", tmp / "filesystem.packages"
        status.write_text(self.STATUS, encoding="utf-8")

        def report(text):
            listed.write_text(text, encoding="utf-8")
            res = subprocess.run(["bash", "-c", f'source "{(SCRIPTS / "image-checks.sh").as_posix()}"\n'
                                                f'package_list_report "{status.as_posix()}" "{listed.as_posix()}"\n'],
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout

        out = report(self.TRUE_LIST)
        self.assertIn("packages inside the squashfs: 7; lines in /live/filesystem.packages: 7", out)
        self.assertIn("[OK]    the ISO's package list is the list of the packages inside it", out)
        out = report(self.TRUE_LIST.replace("wine32:i386\t10.0\n", "") + "ghost\t1.0\n")
        self.assertIn("[FAULT] the ISO's package list is not true: 1 packages inside are not listed", out)
        self.assertIn("not listed: wine32:i386 10.0", out)
        self.assertIn("not inside: ghost 1.0", out)
        self.assertIn("[FAULT]", report(self.TRUE_LIST.replace("libc6:amd64\t2.43", "libc6:amd64\t2.42")), "an older version is not the package inside")


def kali_archive_visible():
    """True where apt-cache answers from the Kali archive (the builder container)."""
    if not have("apt-cache"):
        return False
    try:
        out = subprocess.run(["apt-cache", "policy"], capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "o=Kali" in out


def apt_candidates(names):
    """name -> candidate version; a name the archive does not know is absent."""
    out = subprocess.run(["apt-cache", "policy", *names], capture_output=True, text=True, timeout=600).stdout
    found, current = {}, None
    for line in out.split("\n"):
        head = re.match(r"^(\S+):$", line)
        if head:
            current = head.group(1)
            continue
        cand = re.match(r"^\s+Candidate: (.+)$", line)
        if cand and current:
            found[current] = cand.group(1).strip()
    return found


@unittest.skipUnless(kali_archive_visible(), "needs apt-cache with the Kali archive: run in the builder container")
class ArchiveDriftTests(unittest.TestCase):
    """Kali Rolling moves. A package that left the archive stops a build only after it
    has run for a long time, so the lists are checked against today's archive here.
    A failure in this class means the ARCHIVE changed: correct the list it names."""

    def test_every_package_of_the_always_installed_lists_can_be_installed(self):
        for list_name in always_installed_lists():
            names = packages_of(list_name)
            candidates = apt_candidates(names)
            gone = sorted(n for n in names if candidates.get(n, "(none)") == "(none)")
            with self.subTest(list=list_name):
                self.assertEqual(gone, [], f"{list_name} names packages the Kali archive cannot install: {gone}")

    def test_the_forensics_pack_has_every_member_of_the_kali_metapackage(self):
        out = subprocess.run(["apt-cache", "depends", "kali-tools-forensics"],
                             capture_output=True, text=True, timeout=120).stdout
        # A dependency printed as <name> is not a package of its own (another package provides it).
        members = set(re.findall(r"^\s+Depends: ([a-z0-9][a-z0-9+.-]+)$", out, re.M))
        self.assertGreater(len(members), 50, "kali-tools-forensics was not found in the archive")
        missing = sorted(members - set(FORENSICS_LEFT_OUT) - set(packages_of("pack-forensics.list.chroot")))
        self.assertEqual(missing, [], "kali-tools-forensics has members that pack-forensics.list.chroot lacks: "
                         f"{missing}. Add them, or name them in FORENSICS_LEFT_OUT with the reason.")

    def test_the_whole_closure_resolves_and_brings_nothing_that_switches_itself_on(self):
        """What the lists pull in matters as much as what they name: on 2026-12-22 a mail
        server came in as a "recommended" extra of two scanners, and a location service as
        one of Kali's default set. apt resolves the always-installed lists here on an empty
        system, with the never-install rules in force, exactly as a build does (about a minute)."""
        tmp = Path(tempfile.mkdtemp(prefix="sx-closure-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        prefs = tmp / "prefs"
        prefs.mkdir()
        for pref in APT_RULES.glob("*.pref"):
            write_lf_copy(pref, prefs / pref.name)
        (tmp / "status").write_text("", encoding="utf-8")
        names = sorted({name for list_name in always_installed_lists() for name in packages_of(list_name)})
        res = subprocess.run(
            ["apt-get", "-s", "-y", "-o", f"Dir::State::status={tmp / 'status'}",
             "-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "-o", "Debug::NoLocking=1",
             "-o", f"Dir::Etc::PreferencesParts={prefs}", "install", *names],
            capture_output=True, text=True, timeout=900)
        self.assertEqual(res.returncode, 0, "apt cannot install the lists together:\n" + (res.stdout + res.stderr)[-1500:])
        closure = set(re.findall(r"^Inst (\S+) ", res.stdout, re.M))
        self.assertGreater(len(closure), 2000, "the simulation installed far too little to be a system")
        shown = subprocess.run(["apt-cache", "showpkg", "mail-transport-agent"],
                               capture_output=True, text=True, timeout=120).stdout
        mail_servers = {line.split()[0] for line in shown.split("Reverse Provides:")[-1].split("\n") if line.strip()}
        self.assertGreater(len(mail_servers), 3, "could not read the providers of mail-transport-agent")
        unwanted = set(SWITCH_ON_WHEN_INSTALLED) | never_install_names() | mail_servers
        self.assertEqual(sorted(closure & unwanted), [],
                         "the lists pull in packages that switch themselves on or are ruled out")


# --------------------------------------------------------------------------
# B3. stage-ollama-models.py
# --------------------------------------------------------------------------
def blob_digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


class FakeStore:
    """An Ollama model store in a temp folder: manifests/<reg>/<ns>/<name>/<tag>."""

    def __init__(self, root):
        self.root = Path(root)
        (self.root / "blobs").mkdir(parents=True)
        self.blobs = {}

    def blob(self, data, write=True):
        digest = blob_digest(data)
        if write:
            (self.root / "blobs" / digest.replace(":", "-")).write_bytes(data)
        self.blobs[digest] = data
        return {"mediaType": "application/vnd.ollama.image.model", "digest": digest, "size": len(data)}

    def model(self, name, tag, layers, ns="library", reg="registry.ollama.ai"):
        config = self.blob(f"config {name}:{tag}".encode())
        doc = {"schemaVersion": 2, "config": config, "layers": layers}
        path = self.root / "manifests" / reg / ns / name / tag
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc), encoding="utf-8")
        return doc


def copied(dest):
    dest = Path(dest)
    manifests = sorted(str(p.relative_to(dest / "manifests")) for p in (dest / "manifests").rglob("*") if p.is_file()) \
        if (dest / "manifests").is_dir() else []
    blobs = sorted(p.name for p in (dest / "blobs").iterdir()) if (dest / "blobs").is_dir() else []
    return manifests, blobs


class StageOllamaModelsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="stage-models-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.src = FakeStore(self.tmp / "src")
        self.dest = self.tmp / "dest"
        s = self.src
        shared = s.blob(b"shared template")
        self.want = {
            "deepseek-r1/1.5b": s.model("deepseek-r1", "1.5b", [s.blob(b"ds 1.5b weights" * 100), shared]),
            "deepseek-r1/4B": s.model("deepseek-r1", "4B", [s.blob(b"ds 4b weights"), shared]),
            "spectranox-security-ai/latest": s.model("spectranox-security-ai", "latest",
                                                     [s.blob(b"sx latest"), shared], ns="library"),
        }
        self.unwanted = [
            s.model("deepseek-r1", "7b", [s.blob(b"ds 7b weights"), shared]),
            s.model("nomic-embed-text", "1.5b", [s.blob(b"nomic")]),
            s.model("qwen3", "4b", [s.blob(b"qwen")]),
        ]

    def run_stage(self, tiers, src=None):
        return subprocess.run(
            [sys.executable, str(STAGE_MODELS), str(src or self.src.root), str(self.dest), "--tiers", tiers],
            capture_output=True, text=True, timeout=60)

    def expected_blobs(self, docs):
        names = set()
        for doc in docs:
            for entry in [doc["config"]] + doc["layers"]:
                names.add(entry["digest"].replace(":", "-"))
        return sorted(names)

    def test_only_the_listed_tiers_and_their_blobs_are_copied(self):
        res = self.run_stage("1.5b,4b")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        manifests, blobs = copied(self.dest)
        self.assertEqual(manifests, sorted(f"registry.ollama.ai/library/{k}" for k in self.want))
        self.assertEqual(blobs, self.expected_blobs(self.want.values()))
        for name in blobs:
            digest = name.replace("-", ":", 1)
            self.assertEqual((self.dest / "blobs" / name).read_bytes(), self.src.blobs[digest])
        self.assertIn("deepseek-r1:1.5b", res.stdout)
        self.assertIn("spectranox-security-ai:latest", res.stdout)
        total = sum(len(self.src.blobs[b.replace("-", ":", 1)]) for b in blobs)
        self.assertIn(f"{total} bytes", res.stdout)

    def test_tiers_may_be_separated_by_spaces_and_match_without_regard_to_case(self):
        res = self.run_stage(" 1.5B ")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        manifests, _ = copied(self.dest)
        self.assertEqual(manifests, ["registry.ollama.ai/library/deepseek-r1/1.5b",
                                     "registry.ollama.ai/library/spectranox-security-ai/latest"])

    def test_a_missing_blob_stops_with_an_error(self):
        s = self.src
        s.model("spectranox-security-ai", "1.5b", [s.blob(b"never written", write=False)])
        res = self.run_stage("1.5b")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing", (res.stdout + res.stderr).lower())

    def test_a_blob_of_the_wrong_size_stops_with_an_error(self):
        s = self.src
        layer = s.blob(b"truncated later")
        s.model("spectranox-security-ai", "1.5b", [layer])
        (s.root / "blobs" / layer["digest"].replace(":", "-")).write_bytes(b"short")
        res = self.run_stage("1.5b")
        self.assertNotEqual(res.returncode, 0)

    def test_nothing_matching_stops_with_an_error(self):
        store = FakeStore(self.tmp / "other")
        store.model("qwen3", "4b", [store.blob(b"qwen")])
        res = self.run_stage("1.5b", src=store.root)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no model", (res.stdout + res.stderr).lower())

    def test_an_empty_tier_list_is_refused(self):
        res = self.run_stage(" , ")
        self.assertNotEqual(res.returncode, 0)


@unittest.skipUnless(have("bash") and have("rsync"), "needs bash and rsync")
class BuildIsoModelStagingTests(unittest.TestCase):
    """Runs build-iso.sh's own model-staging block against a fake store."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="iso-stage-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.store = FakeStore(self.tmp / "models")
        s = self.store
        s.model("deepseek-r1", "1.5b", [s.blob(b"small")])
        s.model("deepseek-r1", "8b", [s.blob(b"big")])
        text = read_lf(BUILD_ISO)
        m = re.search(r"^# Optional: Stage local Ollama models into ISO.*?^fi$", text, re.M | re.S)
        self.assertIsNotNone(m, "model staging block not found in build-iso.sh")
        block = m.group(0).replace("/models/models", str(s.root))
        block = block.replace("/workspace/live-build/scripts/stage-ollama-models.py", str(STAGE_MODELS))
        self.block = self.tmp / "block.sh"
        self.block.write_text("set -euo pipefail\n" + block + "\n", encoding="utf-8", newline="\n")
        self.variant = self.tmp / "variant"
        self.models = self.variant / "includes.chroot/var/lib/ollama/.ollama/models"

    def run_block(self, tiers):
        env = dict(os.environ, BUNDLE_OLLAMA_MODELS="true", VARIANT_DIR=str(self.variant),
                   BUNDLE_MODEL_TIERS=tiers)
        return subprocess.run(["bash", str(self.block)], env=env, capture_output=True, text=True, timeout=60)

    def test_the_block_stages_only_the_configured_tiers(self):
        res = self.run_block("1.5b")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        manifests, blobs = copied(self.models)
        self.assertEqual(manifests, ["registry.ollama.ai/library/deepseek-r1/1.5b"])
        self.assertEqual(len(blobs), 2)

    def test_an_empty_tier_list_keeps_the_whole_store_copy_and_says_so(self):
        res = self.run_block("")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        manifests, blobs = copied(self.models)
        self.assertEqual(len(manifests), 2)
        self.assertEqual(len(blobs), 4)
        self.assertIn("WHOLE", res.stdout)

    def test_a_failed_staging_stops_the_build(self):
        res = self.run_block("70b")
        self.assertNotEqual(res.returncode, 0)


# --------------------------------------------------------------------------
# B4. Pinned, checksum-verified Ollama download in hook 0300
# --------------------------------------------------------------------------
def hook_function_text():
    m = re.search(r"^ *spectranox_fetch_ollama\(\) \{\n.*?^ *\}\n", read_lf(OLLAMA_HOOK), re.M | re.S)
    return m.group(0) if m else None


def os_config_value(name):
    m = re.search(rf'^{name}="([^"]*)"', read_lf(OS_CONFIG), re.M)
    return m.group(1) if m else None


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@unittest.skipUnless(have("sh") and have("curl") and have("zstd") and have("sha256sum"),
                     "needs sh, curl, zstd and sha256sum")
class OllamaHookPinTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ollama-pin-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        func = hook_function_text()
        self.assertIsNotNone(func, "spectranox_fetch_ollama() not found in the hook")
        self.lib = self.tmp / "fetch.sh"
        self.lib.write_text(func, encoding="utf-8", newline="\n")

        # A real .tar.zst laid out like the Ollama release: bin/ollama.
        pkg = self.tmp / "pkg"
        (pkg / "bin").mkdir(parents=True)
        (pkg / "bin" / "ollama").write_text("#!/bin/sh\necho fake ollama\n", encoding="utf-8")
        self.www = self.tmp / "www"
        (self.www / "good").mkdir(parents=True)
        (self.www / "tampered").mkdir()
        good = self.www / "good" / "ollama-linux-amd64.tar.zst"
        subprocess.run(["tar", "--zstd", "-cf", str(good), "-C", str(pkg), "bin"], check=True)
        self.good_sha = hashlib.sha256(good.read_bytes()).hexdigest()
        pkg_bad = self.tmp / "pkg-bad"
        (pkg_bad / "bin").mkdir(parents=True)
        (pkg_bad / "bin" / "ollama").write_text("#!/bin/sh\necho NOT ollama\n", encoding="utf-8")
        subprocess.run(["tar", "--zstd", "-cf", str(self.www / "tampered" / good.name),
                        "-C", str(pkg_bad), "bin"], check=True)

        handler = lambda *a, **k: _QuietHandler(*a, directory=str(self.www), **k)
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.prefix = self.tmp / "prefix"
        self.prefix.mkdir()

    def fetch(self, path, sha):
        script = f'. "{self.lib}"\nspectranox_fetch_ollama "$1" "$2" "$3"\n'
        return subprocess.run(["sh", "-c", script, "sh", f"{self.base}/{path}", sha, str(self.prefix)],
                              capture_output=True, text=True, timeout=60)

    def test_a_good_archive_is_verified_and_unpacked(self):
        res = self.fetch("good/ollama-linux-amd64.tar.zst", self.good_sha)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("echo fake ollama", (self.prefix / "bin" / "ollama").read_text(encoding="utf-8"))

    def test_an_upper_case_checksum_is_accepted(self):
        res = self.fetch("good/ollama-linux-amd64.tar.zst", self.good_sha.upper())
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_a_tampered_archive_is_refused_and_nothing_is_unpacked(self):
        res = self.fetch("tampered/ollama-linux-amd64.tar.zst", self.good_sha)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("checksum mismatch", res.stderr)
        self.assertEqual(list(self.prefix.iterdir()), [])

    def test_a_failed_download_is_refused(self):
        res = self.fetch("missing/ollama-linux-amd64.tar.zst", self.good_sha)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("could not download", res.stderr)
        self.assertEqual(list(self.prefix.iterdir()), [])

    def test_an_empty_checksum_is_refused(self):
        res = self.fetch("good/ollama-linux-amd64.tar.zst", "")
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(list(self.prefix.iterdir()), [])


class OllamaPinConfigTests(unittest.TestCase):
    def test_os_config_pins_ollama_0_40_25_with_a_sha256(self):
        self.assertEqual(os_config_value("OLLAMA_VERSION"), "0.40.25")
        self.assertRegex(os_config_value("OLLAMA_SHA256") or "", r"^[0-9a-f]{64}$")

    def test_the_hook_downloads_the_pinned_release_from_github_and_stops_on_failure(self):
        text = read_lf(OLLAMA_HOOK)
        url = "https://github.com/ollama/ollama/releases/download/v${OLLAMA_VERSION}/ollama-linux-amd64.tar.zst"
        self.assertTrue(url in text, "the hook does not download the pinned GitHub release")
        m = re.search(r"if ! spectranox_fetch_ollama .*?\n(.*?)\n\s*fi", text, re.S)
        self.assertIsNotNone(m, "the hook does not check the result of spectranox_fetch_ollama")
        self.assertIn("exit 1", m.group(1))

    def test_the_unpinned_download_prints_a_warning(self):
        self.assertTrue("NOT pinned" in read_lf(OLLAMA_HOOK), "no 'NOT pinned' warning in the hook")


BOOT_ANIMATION = OS_DIR / "live-build" / "boot-animation" / "theme"
APPLY_ANIMATION = SCRIPTS / "apply-boot-animation.sh"
BOOT_SYNC = SCRIPTS / "install-plymouth-boot-sync.sh"


class BootAnimationTests(unittest.TestCase):
    """The loading animation is a script and a few pieces (3 MB), not 360 full-screen
    pictures (38 MB). These hold the folder, its installer and the wait before the
    login screen to that."""

    def named_pictures(self):
        text = read_lf(BOOT_ANIMATION / "spectranox.script")
        names = set(re.findall(r'"([a-z0-9-]+\.png)"', text))
        for stem, lo, hi in (("eyes-", 1, 8), ("ring-", 1, 6), ("stage-", 1, 6), ("pct-", 0, 9)):
            self.assertIn('"%s"' % stem, text)
            names.update("%s%d.png" % (stem, n) for n in range(lo, hi + 1))
        for kind in "rwb":
            self.assertIn('"rain-%s"' % kind, text)
            names.update("rain-%s%d.png" % (kind, n) for n in (1, 2, 3))
        return names

    def test_every_picture_the_script_names_is_in_the_folder_and_no_other(self):
        there = {p.name for p in BOOT_ANIMATION.glob("*.png")}
        self.assertEqual(self.named_pictures() - there, set(), "named by the script, missing in the folder")
        self.assertEqual(there - self.named_pictures(), set(), "in the folder, used by nothing")
        self.assertEqual({p.name for p in BOOT_ANIMATION.iterdir()} - there, {"spectranox.plymouth", "spectranox.script"})

    def test_the_folder_stays_small_and_plays_no_picture_sequence(self):
        total = sum(p.stat().st_size for p in BOOT_ANIMATION.iterdir())
        self.assertLess(total, 4 * 1024 * 1024, "the whole animation is under 4 MB (it was 38 MB)")
        self.assertLess(len(list(BOOT_ANIMATION.glob("*.png"))), 80)
        text = read_lf(BOOT_ANIMATION / "spectranox.script")
        self.assertNotIn("frames/", text)
        self.assertNotIn("boot-0", text)
        for png in BOOT_ANIMATION.glob("*.png"):
            self.assertEqual(png.read_bytes()[:8], b"\x89PNG\r\n\x1a\n", png.name)

    def test_the_theme_file_names_the_script_where_the_installer_puts_it(self):
        theme = read_lf(BOOT_ANIMATION / "spectranox.plymouth")
        self.assertIn("ModuleName=script\n", theme)
        self.assertIn("ImageDir=/usr/share/plymouth/themes/spectranox\n", theme)
        self.assertIn("ScriptFile=/usr/share/plymouth/themes/spectranox/spectranox.script\n", theme)

    def test_the_script_keeps_its_own_clock_and_stops_it_for_the_disk_password(self):
        text = read_lf(BOOT_ANIMATION / "spectranox.script")
        self.assertIn("Plymouth.SetBootProgressFunction(progress_callback);", text)
        self.assertIn("Plymouth.SetRefreshFunction(refresh_callback);", text)
        self.assertIn("Plymouth.SetDisplayPasswordFunction(display_password_callback);", text)
        self.assertIn("if (asking == 1) {", text)
        self.assertNotIn("SetSystemUpdateFunction", text, "nothing outside drives the animation any more")
        self.assertEqual(text.count("{"), text.count("}"))
        self.assertEqual(text.count("("), text.count(")"))

    def test_a_build_and_both_patches_install_the_folder_through_the_installer(self):
        build = read_lf(BUILD_ISO)
        self.assertIn('/workspace/live-build/scripts/apply-boot-animation.sh) "$VARIANT_DIR/includes.chroot" /workspace/live-build/boot-animation/theme', build)
        self.assertNotIn('rsync -a "${BRAND_COMPILED}/plymouth/spectranox/"', build)
        patch = read_lf(SCRIPTS / "patch-iso-packages.sh")
        install = patch.find('"${SCRIPTS}/apply-boot-animation.sh") "$SQ" "$BOOT_ANIMATION"')
        wait = patch.find('"${SCRIPTS}/install-plymouth-boot-sync.sh") "$SQ"')
        rules = patch.find('"${SCRIPTS}/apply-image-rules.sh") "$SQ"')
        initramfs = patch.find('in_root update-initramfs -u -k "$KVER"')
        self.assertTrue(0 <= install < wait < rules < initramfs, "installed before the rules and before the initramfs is rebuilt")
        self.assertIn("NEW_PIECES == PIECES_WANTED && NEW_FRAMES == 0", patch)
        self.assertNotIn("NEW_FRAMES >= OLD_FRAMES", patch, "an initramfs without the 360 pictures is what is wanted now")

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_the_installer_replaces_the_folder_and_the_old_pictures_go(self):
        root = Path(tempfile.mkdtemp(prefix="boot-anim-"))
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        theme = root / "usr/share/plymouth/themes/spectranox"
        (theme / "frames").mkdir(parents=True)
        (theme / "frames/boot-0000.png").write_bytes(b"old")
        (theme / "splash.png").write_bytes(b"old")
        (theme / "spectranox.script").write_text("old", encoding="utf-8")
        script = write_lf_copy(APPLY_ANIMATION, root / "apply.sh")
        run = subprocess.run(["bash", script.as_posix(), root.as_posix(), BOOT_ANIMATION.as_posix()], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("[boot animation] installed:", run.stdout)
        self.assertFalse((theme / "frames").exists())
        self.assertFalse((theme / "splash.png").exists())
        self.assertEqual({p.name for p in theme.iterdir()}, {p.name for p in BOOT_ANIMATION.iterdir()})
        self.assertEqual((root / "usr/share/spectranox/boot-last-picture.jpg").read_bytes(),
                         (BOOT_ANIMATION.parent / "last-picture.jpg").read_bytes())
        self.assertEqual((theme / "spectranox.script").read_bytes(), read_lf(BOOT_ANIMATION / "spectranox.script").encode("utf-8"))
        self.assertEqual(theme.stat().st_mode & 0o777, 0o755)
        for p in theme.iterdir():
            self.assertEqual(p.stat().st_mode & 0o777, 0o644, p.name)

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_the_installer_stops_on_a_missing_piece_and_leaves_a_system_without_plymouth_alone(self):
        tmp = Path(tempfile.mkdtemp(prefix="boot-anim-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        script = write_lf_copy(APPLY_ANIMATION, tmp / "apply.sh")
        short = tmp / "short"
        shutil.copytree(BOOT_ANIMATION, short)
        (short / "ring-3.png").unlink()
        root = tmp / "root"
        old = root / "usr/share/plymouth/themes/spectranox/keep.txt"
        old.parent.mkdir(parents=True)
        old.write_text("x", encoding="utf-8")
        run = subprocess.run(["bash", script.as_posix(), root.as_posix(), short.as_posix()], capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("names ring-3.png", run.stderr)
        self.assertTrue(old.exists(), "nothing was taken away before the check")
        bare = tmp / "bare"
        (bare / "etc").mkdir(parents=True)
        run = subprocess.run(["bash", script.as_posix(), bare.as_posix(), BOOT_ANIMATION.as_posix()], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("no Plymouth", run.stdout)
        self.assertFalse((bare / "usr").exists())

    @unittest.skipUnless(have("bash") and ON_LINUX, "needs bash and /proc")
    def test_the_login_screen_waits_only_for_what_is_left_of_the_animation(self):
        tmp = Path(tempfile.mkdtemp(prefix="boot-wait-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        script = write_lf_copy(BOOT_SYNC, tmp / "install.sh")
        root = tmp / "root"
        root.mkdir()
        self.assertEqual(subprocess.run(["bash", script.as_posix(), root.as_posix()], capture_output=True).returncode, 0)
        wait = root / "usr/local/libexec/spectranox-plymouth-wait.sh"
        text = wait.read_text(encoding="utf-8")
        self.assertNotIn("system-update", text)
        self.assertNotIn("\r", text)
        fake = tmp / "bin"
        fake.mkdir()
        (fake / "plymouth").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (fake / "plymouth").chmod(0o755)
        pid_file = tmp / "pid"
        env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", SPECTRANOX_PLYMOUTH_PID_FILE=pid_file.as_posix(),
                   SPECTRANOX_HOLD_SECS="0.1")

        def seconds(anim, pid):
            pid_file.write_text(f"{pid}\n", encoding="utf-8")
            began = time.monotonic()
            run = subprocess.run(["bash", wait.as_posix()], env=dict(env, SPECTRANOX_ANIM_SECS=anim), capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            return time.monotonic() - began

        # this test process stands in for plymouthd: it has been running for its own age
        old = subprocess.Popen(["sleep", "30"])
        self.addCleanup(old.wait)
        self.addCleanup(old.kill)
        time.sleep(1.2)
        self.assertLess(seconds("1.0", old.pid), 0.6, "an animation that ended already holds nothing up")
        waited = seconds("3.0", old.pid)
        self.assertTrue(1.0 < waited < 2.6, f"about what is left of 3 s after 1.2 s, waited {waited:.1f}")
        # no splash: nothing to wait for
        (fake / "plymouth").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        self.assertLess(seconds("9.0", old.pid), 0.5)


class DesktopHandOverTests(unittest.TestCase):
    """Between the loading animation and the desktop the screen was black for about
    25 seconds. install-plymouth-boot-sync.sh installs what shortens that: LightDM takes
    over on the animation's console, the display server is told where there is no
    graphics acceleration to look for, and the animation's last picture is put on the
    background of the screen until the desktop draws over it."""

    def installed(self):
        tmp = Path(tempfile.mkdtemp(prefix="hand-over-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        script = write_lf_copy(BOOT_SYNC, tmp / "install.sh")
        root = tmp / "root"
        root.mkdir()
        run = subprocess.run(["bash", script.as_posix(), root.as_posix()], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return tmp, root

    def test_the_installer_names_no_window_over_the_desktop_and_no_look_at_the_display(self):
        text = read_lf(BOOT_SYNC)
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for gone in ("spectranox-desktop-curtain", "Gtk.Window", "xset q", "/tmp/.X11-unix"):
            self.assertNotIn(gone, code, "given up after real boots: see the note in spectranox-desktop-backdrop")
        self.assertIn("minimum-vt=1", text)
        self.assertIn("display-setup-script=/usr/local/libexec/spectranox-desktop-backdrop", text)

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_lightdm_takes_over_on_the_console_of_the_animation(self):
        _tmp, root = self.installed()
        conf = (root / "etc/lightdm/lightdm.conf.d/50-spectranox-handover.conf").read_text(encoding="utf-8")
        self.assertIn("[LightDM]\nminimum-vt=1\n", conf)
        self.assertIn("[Seat:*]\ndisplay-setup-script=/usr/local/libexec/spectranox-desktop-backdrop\n", conf)
        drop = (root / "etc/systemd/system/lightdm.service.d/20-spectranox-console-1.conf").read_text(encoding="utf-8")
        self.assertIn("Conflicts=getty@tty1.service\n", drop)
        self.assertIn("After=getty@tty1.service\n", drop)
        # the wait for the end of the animation is still there
        self.assertTrue((root / "etc/systemd/system/lightdm.service.d/10-wait-spectranox-boot.conf").is_file())
        for name in ("spectranox-desktop-backdrop", "spectranox-display-accel", "spectranox-plymouth-wait.sh"):
            path = root / "usr/local/libexec" / name
            self.assertEqual(path.stat().st_mode & 0o777, 0o755, name)
            self.assertNotIn("\r", path.read_text(encoding="utf-8"))
        unit = (root / "etc/systemd/system/spectranox-display-accel.service").read_text(encoding="utf-8")
        self.assertIn("Before=display-manager.service lightdm.service spectranox-activation.service\n", unit)
        self.assertTrue((root / "etc/systemd/system/multi-user.target.wants/spectranox-display-accel.service").is_symlink())

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_the_backdrop_puts_the_whole_picture_on_the_screen_and_never_fails(self):
        tmp, root = self.installed()
        backdrop = root / "usr/local/libexec/spectranox-desktop-backdrop"
        fake = tmp / "bin"
        fake.mkdir()
        (fake / "xdpyinfo").write_text("#!/bin/sh\necho '  dimensions:    1280x800 pixels (338x211 millimeters)'\n", encoding="utf-8")
        (fake / "display").write_text(f"#!/bin/sh\necho \"$@\" > {tmp.as_posix()}/display-called\n", encoding="utf-8")
        for f in fake.iterdir():
            f.chmod(0o755)
        picture = tmp / "last.jpg"
        picture.write_bytes(b"jpg")
        env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", SPECTRANOX_BACKDROP=picture.as_posix())
        run = subprocess.run(["sh", backdrop.as_posix()], env=env, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0)
        called = tmp / "display-called"
        for _ in range(40):
            if called.exists():
                break
            time.sleep(0.05)
        self.assertEqual(called.read_text(encoding="utf-8").split(),
                         ["-resize", "1280x800", "-background", "black", "-gravity", "center", "-extent", "1280x800",
                          "-window", "root", picture.as_posix()])
        # no picture, or no display to ask: nothing is done and nothing fails
        called.unlink()
        self.assertEqual(subprocess.run(["sh", backdrop.as_posix()], env=dict(env, SPECTRANOX_BACKDROP="/nowhere.jpg")).returncode, 0)
        (fake / "xdpyinfo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        self.assertEqual(subprocess.run(["sh", backdrop.as_posix()], env=env).returncode, 0)
        time.sleep(0.3)
        self.assertFalse(called.exists())

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_acceleration_is_only_switched_off_where_there_is_none(self):
        tmp, root = self.installed()
        check = root / "usr/local/libexec/spectranox-display-accel"
        rule = tmp / "xorg.conf.d" / "20-spectranox-software-display.conf"
        fake = tmp / "bin"
        fake.mkdir()

        def decide(drivers, kernel_says=""):
            drm = tmp / "drm"
            shutil.rmtree(drm, ignore_errors=True)
            for n, driver in enumerate(drivers):
                target = tmp / "drivers" / driver
                target.mkdir(parents=True, exist_ok=True)
                (drm / f"card{n}" / "device").mkdir(parents=True)
                (drm / f"card{n}" / "device" / "driver").symlink_to(target)
                (drm / f"card{n}-Virtual-1").mkdir()          # outputs are listed there too
            drm.mkdir(exist_ok=True)
            (fake / "dmesg").write_text(f"#!/bin/sh\necho '{kernel_says}'\n", encoding="utf-8")
            (fake / "dmesg").chmod(0o755)
            env = dict(os.environ, SPECTRANOX_ACCEL_RULE=rule.as_posix(), SPECTRANOX_DRM_DIR=drm.as_posix(),
                       SPECTRANOX_DMESG=(fake / "dmesg").as_posix())
            run = subprocess.run(["sh", check.as_posix()], env=env, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            return rule.exists()

        legacy = "vmwgfx 0000:00:02.0: [drm] Available shader model: Legacy."
        self.assertTrue(decide(["vboxvideo"]))
        self.assertIn('Option "AccelMethod" "none"', rule.read_text(encoding="utf-8"))
        self.assertFalse(decide(["i915"]), "a real graphics card: the rule of the last machine is taken away")
        self.assertTrue(decide(["vmwgfx"], legacy))
        self.assertFalse(decide(["vmwgfx"], "vmwgfx 0000:00:02.0: [drm] Available shader model: SM4_1."), "3D is switched on")
        self.assertTrue(decide(["bochs-drm"]))
        self.assertFalse(decide(["simpledrm", "amdgpu"]), "one real card among them")
        self.assertTrue(decide(["hyperv_drm"]))
        self.assertFalse(decide([]), "nothing known about the display: left alone")
        self.assertFalse(decide(["virtio_gpu"]), "not known to be without acceleration")

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_on_few_processors_the_ai_service_and_the_database_wait_for_the_desktop(self):
        tmp, root = self.installed()
        for unit in ("ollama.service", "postgresql@.service"):
            drop = (root / "etc/systemd/system" / f"{unit}.d" / "10-spectranox-desktop-first.conf").read_text(encoding="utf-8")
            self.assertIn("[Service]\nExecStartPre=-/usr/local/libexec/spectranox-wait-for-desktop\n", drop,
                          "with the dash: the wait can never stop the service from starting")
        wait = root / "usr/local/libexec/spectranox-wait-for-desktop"
        self.assertEqual(wait.stat().st_mode & 0o777, 0o755)
        fake, proc = tmp / "bin", tmp / "proc"
        fake.mkdir()

        def seconds(processors, manager, programs, settle="1", longest="3"):
            shutil.rmtree(proc, ignore_errors=True)
            proc.mkdir()
            (proc / "uptime").write_text("100.00 90.00\n", encoding="utf-8")
            ticks = os.sysconf("SC_CLK_TCK")
            for n, (name, state, *age) in enumerate(programs, start=10):
                (proc / str(n)).mkdir()
                began_ticks = int((100 - (age[0] if age else 0)) * ticks)     # field 22: when it started
                (proc / str(n) / "stat").write_text(
                    f"{n} ({name}) {state} 1 {n} {n} 0 -1 4194304 0 0 0 0 5 5 0 0 20 0 1 0 {began_ticks} 0 0\n", encoding="utf-8")
            (fake / "nproc").write_text(f"#!/bin/sh\necho {processors}\n", encoding="utf-8")
            (fake / "systemctl").write_text(
                "#!/bin/sh\ncase \"$1\" in is-active) echo %s ;; list-jobs) %s ;; esac\n"
                % (manager, "echo '12 lightdm.service start waiting'" if manager == "queued" else ":"), encoding="utf-8")
            for f in fake.iterdir():
                f.chmod(0o755)
            env = dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}", SPECTRANOX_DESKTOP_WAIT_PROC=proc.as_posix(),
                       SPECTRANOX_DESKTOP_WAIT_SETTLE=settle, SPECTRANOX_DESKTOP_WAIT_LONGEST=longest)
            began = time.monotonic()
            run = subprocess.run(["sh", wait.as_posix()], env=env, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            return time.monotonic() - began

        desktop = [("systemd", "S"), ("xfdesktop", "S")]
        self.assertLess(seconds(8, "active", desktop), 0.3, "enough processors: nothing waits")
        self.assertLess(seconds(1, "inactive", desktop), 0.3, "no desktop is on its way (text mode): nothing waits")
        self.assertLess(seconds(1, "active", [("xfdesktop", "S", 30)]), 0.4,
                        "the desktop has been up for a while (a service started on first use): no wait at all")
        self.assertLess(seconds(1, "active", [("xfdesktop", "S", 1)], settle="1"), 0.4, "up for as long as the settling time")
        fresh = seconds(1, "active", desktop, settle="50")
        self.assertTrue(2.5 < fresh < 4.5, f"just started: waited for, up to the longest time, waited {fresh:.1f}")
        none = seconds(1, "active", [("systemd", "S")])
        self.assertTrue(2.5 < none < 4.5, f"no desktop comes: the longest time and no more, waited {none:.1f}")
        ended = seconds(1, "queued", [("xfdesktop", "Z")])
        self.assertTrue(2.5 < ended < 4.5, f"an ended program still listed is not a desktop, waited {ended:.1f}")
        self.assertLess(seconds(2, "activating", [("lightdm-gtk-gre", "R", 20)]), 0.4, "a login window counts as well")

    def test_the_finished_animation_does_no_more_work(self):
        text = read_lf(BOOT_ANIMATION / "spectranox.script")
        park = text.find("if (t >= 12.6 && asking == 0) {")
        self.assertGreater(park, text.find("fun refresh_callback() {"))
        self.assertLess(park, text.find("global.tick++;"), "before anything is worked out")

    def test_the_last_picture_is_beside_the_theme_and_installed_outside_it(self):
        picture = BOOT_ANIMATION.parent / "last-picture.jpg"
        self.assertEqual(picture.read_bytes()[:3], b"\xff\xd8\xff", "a JPEG")
        self.assertLess(picture.stat().st_size, 400 * 1024)
        self.assertFalse((BOOT_ANIMATION / "last-picture.jpg").exists(), "inside the theme it would go into the initramfs")
        text = read_lf(APPLY_ANIMATION)
        self.assertIn('cp "${SOURCE}/../last-picture.jpg" "${ROOT}/usr/share/spectranox/boot-last-picture.jpg"', text)
        self.assertIn("/usr/share/spectranox/boot-last-picture.jpg", read_lf(BOOT_SYNC))


ON_DEMAND = SCRIPTS / "apply-on-demand-services.sh"


class OnDemandServicesTests(unittest.TestCase):
    """The AI engine, ARTEX and its database start when they are first used, not at
    every start of the machine (apply-on-demand-services.sh)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="on-demand-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        self.sysd = self.root / "etc/systemd/system"
        self.sysd.mkdir(parents=True)
        self.script = write_lf_copy(ON_DEMAND, self.tmp / "apply.sh")

    def unit(self, name, wanted_by=None, proxy=True):
        (self.sysd / name).write_text("[Service]\nExecStart=/bin/true\n", encoding="utf-8")
        if wanted_by:
            wants = self.sysd / f"{wanted_by}.wants"
            wants.mkdir(exist_ok=True)
            (wants / name).symlink_to(f"/etc/systemd/system/{name}")
        if proxy:
            helper = self.root / "usr/lib/systemd/systemd-socket-proxyd"
            helper.parent.mkdir(parents=True, exist_ok=True)
            helper.write_text("#!/bin/sh\n", encoding="utf-8")
            helper.chmod(0o755)

    def apply(self):
        run = subprocess.run(["bash", self.script.as_posix(), self.root.as_posix()], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_the_ai_engine_is_put_behind_a_door_and_no_longer_started_at_boot(self):
        self.unit("ollama.service", "graphical.target")
        out = self.apply()
        self.assertIn("AI engine: starts at the first connection", out)
        self.assertIn("no longer started at boot: ollama.service", out)
        self.assertFalse((self.sysd / "graphical.target.wants/ollama.service").is_symlink())
        socket_unit = (self.sysd / "spectranox-ai-door.socket").read_text(encoding="utf-8")
        self.assertIn("ListenStream=127.0.0.1:11434\n", socket_unit, "the address every program already uses")
        self.assertTrue((self.sysd / "sockets.target.wants/spectranox-ai-door.socket").is_symlink())
        door = (self.sysd / "spectranox-ai-door.service").read_text(encoding="utf-8")
        for line in ("Requires=ollama.service\n", "After=ollama.service\n", "BindsTo=ollama.service\n",
                     "ExecStartPre=/usr/local/libexec/spectranox-ai-door-wait 11435\n",
                     "ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:11435\n"):
            self.assertIn(line, door)
        self.assertNotIn("[Install]", door, "started by the socket only")
        engine = (self.sysd / "ollama.service.d/20-spectranox-on-demand.conf").read_text(encoding="utf-8")
        self.assertIn('Environment="OLLAMA_HOST=127.0.0.1:11435"\n', engine)
        self.assertEqual((self.root / "usr/local/libexec/spectranox-ai-door-wait").stat().st_mode & 0o777, 0o755)
        # again: nothing more to take away, nothing doubled
        self.assertIn("none of them was set to start at boot", self.apply())

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_artex_and_its_database_are_only_taken_out_of_the_start(self):
        self.unit("artex.service", "multi-user.target", proxy=False)
        self.unit("postgresql.service", "multi-user.target", proxy=False)
        self.unit("tor.service", "multi-user.target", proxy=False)
        before = (self.sysd / "artex.service").read_text(encoding="utf-8")
        out = self.apply()
        self.assertIn("ARTEX and its database: started by opening ARTEX", out)
        self.assertEqual(sorted(p.name for p in (self.sysd / "multi-user.target.wants").iterdir()), ["tor.service"])
        self.assertEqual((self.sysd / "artex.service").read_text(encoding="utf-8"), before, "its unit is not changed")
        self.assertFalse((self.sysd / "spectranox-ai-door.socket").exists(), "no AI engine in this system: no door")

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_without_artex_the_database_stays_as_it_is_and_without_the_helper_the_engine_does(self):
        self.unit("postgresql.service", "multi-user.target", proxy=False)
        self.unit("ollama.service", "graphical.target", proxy=False)
        out = self.apply()
        self.assertIn("so the engine keeps starting at boot", out)
        self.assertTrue((self.sysd / "graphical.target.wants/ollama.service").is_symlink())
        self.assertTrue((self.sysd / "multi-user.target.wants/postgresql.service").is_symlink(), "somebody else's database")
        self.assertFalse((self.sysd / "ollama.service.d").exists())

    @unittest.skipUnless(have("bash") and os.name == "posix", "needs bash on Linux")
    def test_a_knock_on_a_held_engine_is_turned_away_at_once(self):
        """protocol lockdown / doomsday hold ollama.service with a condition: the door must not wait for it."""
        self.unit("ollama.service", "graphical.target")
        self.apply()
        wait = self.root / "usr/local/libexec/spectranox-ai-door-wait"
        fake = self.tmp / "bin"
        fake.mkdir()
        (fake / "systemctl").write_text("#!/bin/sh\necho inactive\nexit 3\n", encoding="utf-8")
        (fake / "systemctl").chmod(0o755)
        began = time.monotonic()
        run = subprocess.run(["sh", wait.as_posix(), "1"], env=dict(os.environ, PATH=f"{fake}:{os.environ['PATH']}"),
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 1)
        self.assertLess(time.monotonic() - began, 3.0)

    def test_the_build_and_the_package_patch_run_it_after_what_switches_the_services_on(self):
        hook = read_lf(OS_DIR / "live-build" / "overlay" / "hooks" / "live" / "0600-spectranox-optimize.hook.chroot")
        call = hook.find('/opt/spectranox-desktop/apply-on-demand-services.sh "/"')
        self.assertGreater(call, hook.find("/opt/spectranox-desktop/apply-os-optimizations.sh"),
                           "after the step that switches the AI engine on at boot")
        self.assertLess(call, hook.find("rm -rf /opt/spectranox-desktop"))
        self.assertIn('apply-on-demand-services.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-on-demand-services.sh"',
                      read_lf(BUILD_ISO))
        patch = read_lf(SCRIPTS / "patch-iso-packages.sh")
        self.assertGreater(patch.find('"${SCRIPTS}/apply-on-demand-services.sh") "$SQ"'),
                           patch.find('"${SCRIPTS}/install-plymouth-boot-sync.sh") "$SQ"'))


if __name__ == "__main__":
    unittest.main(verbosity=2)
