"""Tests for the test media that are made without building an ISO.

live-build/scripts/make-dev-disk.sh lays the project as it is now over the system
inside the last image and writes that as a changes disk and a small boot disc (the
owner, 2026-12-24: develop in a test machine, bake an ISO only when told to).

What is held here:
  - the script follows the package patch: the three helpers it repeats are the
    patch's own words, its steps run in the patch's order, every function the patch
    calls in its steps 4 to 6 is either called here or named as left out, and the
    list of files a finished image must hold is read from the patch itself;
  - the boot disc: its entries, their kernel lines (the image's own lines for each
    mode), which initramfs and which installer start files each one starts;
  - the changes disk: label, persistence.conf, the upper layer, its size from the
    content, and that a file the run took away stays taken away (a whiteout);
  - the stop when the build lists ask for a package the image does not have;
  - --check finds a file that was changed on the disk;
  - a run that fails leaves nothing mounted and no earlier result changed.

The tests that mount (an image, an overlay) need root and the builder's tools, and
a folder on a real file system for the overlay's upper layer: /lb-work in the
builder, or the one SPECTRANOX_DEV_TEST_DIR names. Everything else is skipped with
its reason where a tool is missing.

Run from llm/ in the builder:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest test_dev_machine
"""

import ctypes
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
OS_DIR = HERE.parent
LB = OS_DIR / "live-build"
SCRIPTS = LB / "scripts"
SECURITY = LB / "security"
HOME_UI = LB / "home-ui"
DEV = SCRIPTS / "make-dev-disk.sh"
PATCH = SCRIPTS / "patch-iso-packages.sh"
README = OS_DIR / "README.md"
ON_LINUX = sys.platform.startswith("linux")

T_TEST = "Spectranox OS (test)"
T_PLAIN = "Spectranox OS (test, no changes disk)"
T_FORENSIC = "Forensic mode"
T_INSTALL = "Installer"
T_TEXT = "Installer (text)"
T_NOSCREEN = "Spectranox OS (test, without the licence screen)"


def read_lf(path):
    """File text with Windows line endings removed, as the build reads it."""
    return Path(path).read_text(encoding="utf-8").replace("\r\n", "\n")


def have(*cmds):
    return all(shutil.which(c) is not None for c in cmds)


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def project_env(**more):
    """The project this test file belongs to, named the way the build scripts take it."""
    env = dict(os.environ, SCRIPTS=SCRIPTS.as_posix(), SECURITY=SECURITY.as_posix(), HOME_UI=HOME_UI.as_posix(),
               LLM_DIR=HERE.as_posix(), LB_DIR=LB.as_posix(), OS_CONFIG_FILE=(OS_DIR / "os-config.env").as_posix(),
               LISTS_DIR=(LB / "package-lists").as_posix(), APT_RULES_DIR=(LB / "apt").as_posix(),
               BOOT_ANIMATION=(LB / "boot-animation" / "theme").as_posix(), PYTHONDONTWRITEBYTECODE="1")
    for name in ("SPECTRANOX_GUARD", "GUARD_KEYDIR", "SPECTRANOX_DEV_WITHOUT_PACKAGES", "SPECTRANOX_DEV_KEEP_WORK",
                 "SPECTRANOX_DEV_WORK", "SPECTRANOX_DEV_TEST_KEYS", "SPECTRANOX_DEV_CHECK_WORK"):
        env.pop(name, None)
    env.update(more)
    return env


def lib(script, body, env=None, timeout=600):
    """The script read as a library, then BODY."""
    text = f'set -euo pipefail\nsource "{Path(script).as_posix()}"\n{body}\n'
    return subprocess.run(["bash", "-c", text], capture_output=True, text=True, timeout=timeout, env=env or project_env())


def function_text(text, name):
    """A shell function of TEXT, from its name to its closing brace (or its one line)."""
    m = re.search(r"^%s\(\) \{.*$" % re.escape(name), text, re.M)
    if not m:
        return ""
    if m.group(0).rstrip().endswith("}"):
        return m.group(0)
    end = text.find("\n}\n", m.start())
    return text[m.start():end + 2] if end >= 0 else ""


def without_comments(code):
    return "\n".join(re.sub(r"\s+#\s.*$", "", line).rstrip() for line in code.splitlines())


def menu_entries(text):
    """[(title, kernel line, initramfs)] of a GRUB menu."""
    found = []
    for m in re.finditer(r'^menuentry "([^"]*)" \{\n\tlinux\t(.*)\n\tinitrd\t(.*)\n\}$', text, re.M):
        found.append(m.groups())
    return found


def overlay_folder():
    """A folder for scratch files on a file system that can carry an overlay's upper layer and
    keeps the overlay's own marks as they are written (not an overlay itself, as the
    container's /tmp is), or None."""
    for base in (os.environ.get("SPECTRANOX_DEV_TEST_DIR"), "/lb-work", tempfile.gettempdir()):
        if not base or not os.path.isdir(base) or not os.access(base, os.W_OK):
            continue
        kind = subprocess.run(["stat", "-f", "-c", "%T", base], capture_output=True, text=True).stdout.strip()
        if kind in ("overlayfs", "overlay", "tmpfs", "v9fs", "fuseblk", "9p", "nfs"):
            continue
        return base
    return None


MOUNT_TOOLS = ("bash", "mount", "umount", "unshare", "squashfuse", "mksquashfs", "xorriso", "grub-mkrescue", "mke2fs", "e2fsck",
               "dumpe2fs", "resize2fs", "blkid", "dpkg-query", "cpio", "zstd", "flock", "losetup", "mdir", "mcopy")


def can_run_whole():
    """Root, the builder's tools, and the right to mount in a namespace of one's own."""
    if not (ON_LINUX and is_root() and have(*MOUNT_TOOLS) and overlay_folder()):
        return False
    return subprocess.run(["unshare", "--mount", "--propagation", "private", "true"], capture_output=True).returncode == 0


WHOLE_RUN_REASON = "needs root in the builder: its tools, the right to mount, and a folder that can carry an overlay"

# --- the menus of the image that the tests build (the texts of the image of 2026-12-23) ---
LIVE = ("boot=live components username=spectranox hostname=spectranox quiet splash nowatchdog nmi_watchdog=0 "
        "zswap.enabled=0 noeject findiso=${iso_path}")
FAILSAFE = ("boot=live components username=spectranox hostname=spectranox noeject memtest noapic noapm nodma nomce "
            "nolapic nomodeset nosmp nosplash vga=normal")
GRUB_CFG = """# Live Image (UEFI boot)
source /boot/grub/config.cfg

# Live boot
menuentry "Spectranox Security OS 1.0 Live (amd64)" --hotkey=l {
\tlinux\t/live/vmlinuz %(live)s
\tinitrd\t/live/initrd.img
}
menuentry "Spectranox Security OS 1.0 Live (amd64 fail-safe mode)" {
\tlinux\t/live/vmlinuz %(failsafe)s
\tinitrd\t/live/initrd.img
}

menuentry "Spectranox Security OS 1.0 Live (amd64 forensic mode)" {
        linux /live/vmlinuz %(live)s noswap noautomount
        initrd /live/initrd.img
}
menuentry "Spectranox Security OS 1.0 Live with USB persistence" {
        linux /live/vmlinuz %(live)s persistence
        initrd /live/initrd.img
}
menuentry "Spectranox Security OS 1.0 Live with USB Encrypted persistence" {
        linux /live/vmlinuz %(live)s persistent=cryptsetup persistence-encryption=luks persistence
        initrd /live/initrd.img
}

# Installer (if any)
if true; then

source  /boot/grub/install_start.cfg

submenu 'Advanced install options...' --hotkey=a {

        source /boot/grub/theme.cfg

        source\t/boot/grub/install.cfg

}
fi
""" % {"live": LIVE, "failsafe": FAILSAFE}
CONFIG_CFG = """set default=0
set timeout=5

loadfont $prefix/unicode.pf2
set gfxmode=1920x1080,1280x720,auto
set gfxpayload=keep
insmod all_video
insmod gfxterm
insmod png
"""
INSTALL_START_CFG = """menuentry 'Start installer' --hotkey=i {
\tlinux\t/install/gtk/vmlinuz vga=788 net.ifnames=0 --- quiet
\tinitrd\t/install/gtk/initrd.gz
}

menuentry 'Start installer with speech synthesis' --hotkey=s {
\tlinux\t/install/gtk/vmlinuz speakup.synth=soft vga=788 net.ifnames=0 --- quiet
\tinitrd\t/install/gtk/initrd.gz
}
"""
INSTALL_CFG = """submenu 'Graphical installer ...' --hotkey=g {

\tsource /boot/grub/theme.cfg

\tmenuentry 'Install' --hotkey=i {
\t\tlinux\t/install/gtk/vmlinuz vga=788 net.ifnames=0 --- quiet
\t\tinitrd\t/install/gtk/initrd.gz
\t}

\tmenuentry 'Expert install' --hotkey=x {
\t\tlinux\t/install/gtk/vmlinuz priority=low vga=788 net.ifnames=0
\t\tinitrd\t/install/gtk/initrd.gz
\t}
}

submenu 'Text installer ...' --hotkey=t {

\tsource /boot/grub/theme.cfg

\tmenuentry 'Expert install' --hotkey=x {
\t\tlinux\t/install/vmlinuz priority=low vga=788 net.ifnames=0
\t\tinitrd\t/install/initrd.gz
\t}

\tmenuentry 'Install' --hotkey=i {
\t\tlinux\t/install/vmlinuz vga=788 net.ifnames=0 --- quiet
\t\tinitrd\t/install/initrd.gz
\t}

\tmenuentry 'Rescue mode' --hotkey=r {
\t\tlinux\t/install/vmlinuz rescue/enable=true vga=788 net.ifnames=0 --- quiet
\t\tinitrd\t/install/initrd.gz
\t}
}
"""
KERNEL = b"the kernel of the made-up image\n" * 40
KVER = "9.9.9-test"


def image_files(tree, grub_cfg=GRUB_CFG):
    """The files of a made-up image's own menus and what they start, under TREE."""
    tree = Path(tree)
    for rel, text in (("boot/grub/grub.cfg", grub_cfg), ("boot/grub/config.cfg", CONFIG_CFG),
                      ("boot/grub/install_start.cfg", INSTALL_START_CFG), ("boot/grub/install.cfg", INSTALL_CFG)):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(text, encoding="utf-8", newline="\n")
    for rel, data in (("live/vmlinuz", KERNEL), ("live/initrd.img", b"the image's own initramfs\n"),
                      ("install/vmlinuz", KERNEL), ("install/initrd.gz", b"text installer, as the image has it\n"),
                      ("install/gtk/vmlinuz", KERNEL + b"another build\n"),
                      ("install/gtk/initrd.gz", b"graphical installer, as the image has it\n")):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_bytes(data)
    return tree


# --------------------------------------------------------------------------
# 1. The script follows the package patch
# --------------------------------------------------------------------------
class FollowsThePatchTests(unittest.TestCase):
    """What is tested must be what a bake makes: make-dev-disk.sh calls the patch's own
    functions in the patch's order, and says which of them it leaves out."""

    # The patch's functions that its steps 4 to 6 call, and whether the test media follow.
    DONE = {"clear_root", "enable_cryptsetup_in_initramfs", "in_root", "list_initramfs", "check_initramfs", "list_files",
            "check_live_disks_rule", "count_in", "hold_kernel_packages", "install_home_screen", "install_programs",
            "install_browser_and_astrarex",
            "clear_leftovers", "clear_new_bytecode", "logs_after", "boot_files_are_their_own", "name_leaks",
            "logs_are_as_before", "leftovers_are_as_before", "leave_root", "root_processes"}
    LEFT_OUT = {
        "undo_diversions": "no install was made, so nothing was diverted",
        "check_diversions_gone": "the same",
        "purge_new_themes": "no package came in",
        "keep_changes_after": "puts back what an upgrade wrote over; nothing is upgraded",
        "switched_on": "what new packages switched on; none came in",
        "switch_off_as_build": "the same",
        "nothing_left_unneeded": "no package state changes",
        "etc_changed": "a record of the install; manifest.txt lists every changed file instead",
    }

    @classmethod
    def setUpClass(cls):
        cls.dev = read_lf(DEV)
        cls.patch = read_lf(PATCH)
        cls.inner = cls.dev[cls.dev.index("dev_build_inner() {"):cls.dev.index("# --- the check ---")]
        start = cls.patch.index('echo "=== [packages 4/8]')
        cls.patch_steps = cls.patch[start:cls.patch.index('echo "=== [packages 7/8]')]

    def test_the_three_helpers_it_repeats_are_the_patch_s_own_words(self):
        for name in ("root_kernels", "same_kernel", "installed_in_root"):
            with self.subTest(helper=name):
                mine, theirs = function_text(self.dev, name), function_text(self.patch, name)
                self.assertTrue(mine and theirs, "the helper is in both files")
                self.assertEqual(without_comments(mine), without_comments(theirs))
                library = self.patch[:self.patch.index("# Read as a library")]
                self.assertNotIn(f"\n{name}() {{", library, "it is still not among the patch's functions; if it is now, drop the copy")

    def test_every_function_the_patch_calls_in_its_steps_4_to_6_is_called_here_or_named_as_left_out(self):
        defined = set(re.findall(r"^([a-z_]+)\(\) \{", self.patch[:self.patch.index("# Read as a library")], re.M))
        defined |= set(re.findall(r"^([a-z_]+)\(\) \{", read_lf(SCRIPTS / "image-checks.sh"), re.M))
        called = {name for name in defined if re.search(r"(^|[ \t(|&!;])%s($|[ \t;)|])" % name, self.patch_steps, re.M)}
        self.assertEqual(called, self.DONE | set(self.LEFT_OUT),
                         "the patch's steps 4 to 6 call other functions than this test knows: decide for each new one "
                         "whether make-dev-disk.sh must call it too, then name it in DONE or LEFT_OUT")
        for name in sorted(self.DONE):
            with self.subTest(function=name):
                self.assertRegex(self.inner, r"(?m)(^|[ \t(|&!;])%s($|[ \t;)|])" % name)
        for name in self.LEFT_OUT:
            with self.subTest(left_out=name):
                self.assertNotRegex(self.inner, r"(?m)(^|[ \t(|&!;])%s($|[ \t;)|])" % name)
                self.assertIn(name, self.dev[:self.dev.index("\nSCRIPTS=")], "the header says that it is left out")

    def test_the_steps_run_in_the_patch_s_order(self):
        order = ['apply-boot-animation.sh") "$SQ" "$BOOT_ANIMATION"', 'install-plymouth-boot-sync.sh") "$SQ"',
                 'PIECES_WANTED="$(find "${SQ}/usr/share/plymouth/themes/spectranox" -maxdepth 1 -name \'*.png\' | wc -l)"',
                 'apply-image-rules.sh") "$SQ"', "enable_cryptsetup_in_initramfs\n", 'in_root update-initramfs -u -k "$KVER"',
                 'check_initramfs "${WORK}/initrd-old.list"', 'check_live_disks_rule "$NEW_INITRD"',
                 "(( NEW_THEME >= 1 && PIECES_WANTED >= 1 && NEW_PIECES == PIECES_WANTED && NEW_FRAMES == 0 ))",
                 "hold_kernel_packages\n",
                 "\ninstall_home_screen", "\ninstall_programs", "\ninstall_browser_and_astrarex", 'debrand_image.py" "$SQ" "$HOME_UI" "${MNT}/boot/grub/theme"',
                 "\nclear_leftovers\n", "\nclear_new_bytecode\n", 'python3 -B "${SCRIPTS}/package_settings.py" "$SQ"',
                 'package_settings.py" --check "$SQ"', "\nlogs_after\n", "\nboot_files_are_their_own\n", "in_root updatedb",
                 "\nlogs_are_as_before\n", "\nleftovers_are_as_before\n", "\nleave_root\n",
                 'touch "${SQ}/etc/.updated" "${SQ}/var/.updated"', "the signed manifest does not hold", "\niso_maps\n"]
        after = self.patch[self.patch.index('echo "=== [packages 4/8]'):]
        mine = re.sub(r"\n[ \t]+", "\n", self.inner)          # the same statements, indented inside a function here
        for name, text in (("patch-iso-packages.sh", after), ("make-dev-disk.sh", mine)):
            with self.subTest(script=name):
                places = [text.find(o) for o in order]
                self.assertNotIn(-1, places, [o for o, p in zip(order, places) if p < 0])
                self.assertEqual(places, sorted(places), "the order of the steps")

    def test_every_project_script_the_patch_runs_in_its_steps_4_to_6_is_run_here(self):
        # A step that is added to the patch (the loading animation was, on 2026-12-24, while this script
        # was being written) must be added here, or the test media are no longer what a bake makes.
        named = re.compile(r'"\$\{(?:SCRIPTS|SECURITY)\}/([A-Za-z0-9_.-]+\.(?:sh|py))"')
        theirs = set(named.findall(without_comments(self.patch_steps)))
        mine = set(named.findall(without_comments(self.inner + function_text(self.dev, "dev_guard")
                                                  + function_text(self.dev, "dev_installer_findings"))))
        self.assertIn("guard-root.sh", theirs)
        self.assertEqual(theirs - {"guard-root.sh"}, mine - {"apply-guard.sh", "sign-manifest.sh", "debrand_iso.py"},
                         "the patch's steps 4 to 6 and make-dev-disk.sh run different scripts of the project")
        self.assertGreaterEqual(theirs, {"apply-boot-animation.sh", "install-plymouth-boot-sync.sh", "apply-image-rules.sh",
                                         "debrand_image.py", "package_settings.py"})
        # and the checks of the rebuilt initramfs are the patch's, line for line
        for line in ("(( NEW_THEME >= 1 && PIECES_WANTED >= 1 && NEW_PIECES == PIECES_WANTED && NEW_FRAMES == 0 ))",
                     "(( HAS_CRYPTSETUP >= 1 ))", '[[ -f "$BUILT" && "$BUILT" -nt "${WORK}/before-initramfs" ]]',
                     'cp "$BUILT" "$NEW_INITRD"'):
            with self.subTest(line=line):
                self.assertIn(line, self.patch_steps)
                self.assertIn(line, self.inner)

    def test_every_script_a_run_works_with_is_asked_for_before_it_starts_and_watched_by_the_check(self):
        named = re.compile(r'"\$\{(?:SCRIPTS|SECURITY|LB_DIR)\}/(?:scripts/)?([A-Za-z0-9_.-]+\.(?:sh|py|json))"')
        code = without_comments(self.dev[self.dev.index("\nSCRIPTS="):])
        run = set(named.findall(code))
        m = re.search(r"^DEV_USED_SCRIPTS=\((.*?)\)$", self.dev, re.M | re.S)
        n = re.search(r"^DEV_USED_SECURITY=\((.*?)\)$", self.dev, re.M | re.S)
        listed = set(m.group(1).split()) | set(n.group(1).split())
        self.assertTrue(run <= listed, sorted(run - listed))
        # and what those scripts run in their turn
        for script, inner in (("apply-guard.sh", "apply-control.sh"), ("apply-control.sh", "control.json"),
                              ("apply-guard.sh", "guard.json"), ("patch-iso-packages.sh", "image-checks.sh"),
                              ("patch-iso-packages.sh", "apply-home-ui.sh"), ("patch-iso-packages.sh", "apply-doomsday.sh"),
                              ("patch-iso-packages.sh", "debrand_iso.py")):
            with self.subTest(script=script, runs=inner):
                self.assertIn(inner, read_lf(SCRIPTS / script))
                self.assertIn(inner, listed)

    def test_the_guard_is_installed_and_signed_as_guard_root_does_it(self):
        guard_root = read_lf(SECURITY / "guard-root.sh")
        calls = re.findall(r'^bash <\(sed .*?"\$\{SCRIPTS\}/([a-z-]+\.sh)"\) "\$ROOT"', guard_root, re.M)
        self.assertEqual(calls, ["apply-guard.sh", "sign-manifest.sh"], "guard-root.sh changed: make-dev-disk.sh repeats its two calls")
        guard = function_text(self.dev, "dev_guard")
        self.assertLess(guard.index("apply-guard.sh"), guard.index("sign-manifest.sh"))
        self.assertIn('"${SCRIPTS}/apply-guard.sh") "$SQ" "$LLM_DIR" "$LB_DIR"', guard)
        real = guard[guard.index('if [[ "$DEV_GUARD" == "real" ]]'):guard.index("return 0\n  fi\n  python3")]
        self.assertIn('"${SCRIPTS}/sign-manifest.sh") "$SQ" "$DEV_KEYDIR" "$LLM_DIR"', real)
        self.assertNotIn("SPECTRANOX_NEW_VENDOR_KEY", real, "a real system is never signed with a key made on the spot")
        self.assertNotIn("guard.json", real, "a real system keeps the real settings")

    def test_only_a_test_system_is_pointed_at_the_stand_in_server_and_signed_with_the_test_key(self):
        guard = function_text(self.dev, "dev_guard")
        test = guard[guard.index("return 0\n  fi\n  python3"):]
        self.assertIn('cfg.update(firebase_db_url=server, update_url="", site_url="", auto_update=False)', test)
        self.assertIn(test.split("cfg.update(")[1].split("\n")[0],
                      read_lf(SCRIPTS / "make-boot-test-disk.sh"), "the same settings as make-boot-test-disk.sh")
        self.assertIn('SPECTRANOX_NEW_VENDOR_KEY=yes bash <(sed \'s/\\r$//\' "${SCRIPTS}/sign-manifest.sh") "$SQ" "$DEV_TEST_KEYS" "$LLM_DIR"', test)
        self.assertEqual(self.dev.count("SPECTRANOX_NEW_VENDOR_KEY=yes"), 1)
        self.assertIn("the test key may not lie in the vendor's key folder", self.dev)

    def test_the_patch_is_read_with_a_word_of_its_own_so_that_no_option_reaches_it(self):
        self.assertIn('source "$lib" --read-as-a-library', self.dev)
        self.assertRegex(self.patch, r'if \[\[ "\$\{BASH_SOURCE\[0\]\}" != "\$0" \]\]; then return 0; fi')

    def test_the_overlay_is_mounted_with_live_boot_s_own_options(self):
        self.assertIn('-o "lowerdir=${DEV_LOWER},upperdir=${DEV_DISK}/rw,workdir=${DEV_DISK}/work,redirect_dir=on" "$SQ"', self.inner)
        self.assertIn('echo "/ union" > "${DEV_DISK}/persistence.conf"', self.inner)

    def test_no_iso_is_written_and_no_package_is_installed(self):
        code = without_comments(self.dev[self.dev.index("\nSCRIPTS="):])
        for word in ("mksquashfs", "apt-get install", "apt-get upgrade", "-outdev", "replace_iso", "finish-iso.sh"):
            with self.subTest(word=word):
                self.assertNotIn(word, code)
        self.assertNotIn("/lb-work/run15-ref", code)

    @unittest.skipUnless(ON_LINUX and have("bash", "awk"), "needs bash on Linux")
    def test_the_files_an_image_must_hold_are_read_from_the_patch(self):
        body = ('RULE_FILES=(etc/apt/preferences.d/spectranox-never.pref)\n'
                'SETTINGS_UNITS=(spectranox-hold-artwork.service)\n'
                'dev_must_have')
        res = lib(DEV, body)
        self.assertEqual(res.returncode, 0, res.stderr)
        names = res.stdout.split()
        for name in ("etc/apt/preferences.d/spectranox-never.pref", "usr/local/bin/spectranox", "usr/local/bin/protocol",
                     "usr/local/share/spectranox-shell/shell.py", "usr/lib/spectranox-os/package_settings.py",
                     "etc/systemd/system/spectranox-hold-artwork.service",
                     "etc/systemd/system/multi-user.target.wants/spectranox-hold-artwork.service",
                     "usr/local/bin/spectranox-guard", "etc/spectranox/integrity-manifest.json.sig",
                     # Spectranox's own programs, each by its path (product_files in image-checks.sh)
                     "usr/local/lib/spectranox/spectranox_opsec_switch.py", "usr/local/lib/spectranox/spectranox_tor_identity.py",
                     "usr/local/lib/spectranox/spectranox_blackarch.py", "usr/local/lib/spectranox/blackarch-pack.json",
                     "usr/share/applications/spectranox-chat-page.desktop", "usr/share/applications/spectranox-cover.desktop",
                     "etc/xdg/autostart/spectranox-remote-link.desktop", "etc/systemd/system/spectranox-doomsday-enforce.service",
                     "usr/local/lib/spectranox/spectranox_plans.py", "usr/local/lib/spectranox/spectranox_policy.py",
                     "usr/local/lib/spectranox/spectranox_remote.py", "usr/local/bin/spectranox-chat", "usr/local/bin/spectranox-scope",
                     "etc/systemd/system/spectranox-control.service"):
            with self.subTest(name=name):
                self.assertIn(name, names)
        block = self.patch[self.patch.index("\nMUST_HAVE=("):self.patch.index("\n# Boot records, system area")]
        in_patch = set(re.findall(r'(?<![\w$/{"])((?:usr|etc|boot)/[A-Za-z0-9_./-]+)', block))
        self.assertTrue(in_patch <= set(names), sorted(in_patch - set(names)))
        self.assertGreaterEqual(len(names), 130)
        res = lib(DEV, "RULE_FILES=()\nSETTINGS_UNITS=()\ndev_must_have", env=project_env(SPECTRANOX_GUARD="false"))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertNotIn("usr/local/bin/spectranox-guard", res.stdout.split())
        self.assertNotIn("usr/local/bin/spectranox-scope", res.stdout.split(), "the control layer comes with the guard")
        self.assertIn("usr/local/bin/spectranox", res.stdout.split())
        self.assertIn("usr/local/lib/spectranox/spectranox_blackarch.py", res.stdout.split())

    @unittest.skipUnless(ON_LINUX and have("bash", "awk"), "needs bash on Linux")
    def test_the_list_is_read_whole_however_much_of_the_patch_follows_it(self):
        """Leaving the patch at the last line of the list closed the pipe on sed, and with much text
        after the list the run stopped on that (status 141) without a word."""
        tmp = Path(tempfile.mkdtemp(prefix="dev-must-long-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "patch-iso-packages.sh").write_text(self.patch + "# a line that follows the list\n" * 20000, encoding="utf-8", newline="\n")
        (tmp / "image-checks.sh").write_text((SCRIPTS / "image-checks.sh").read_text(encoding="utf-8").replace("\r\n", "\n"),
                                             encoding="utf-8", newline="\n")
        for _ in range(5):
            res = lib(DEV, "RULE_FILES=()\nSETTINGS_UNITS=()\ndev_must_have", env=project_env(SCRIPTS=tmp.as_posix()))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("usr/local/bin/spectranox", res.stdout.split())
            self.assertIn("usr/local/lib/spectranox/spectranox_plans.py", res.stdout.split())
        # Without image-checks.sh beside the patch there is no list of Spectranox's own programs: said, not passed over.
        (tmp / "image-checks.sh").unlink()
        res = lib(DEV, "RULE_FILES=()\nSETTINGS_UNITS=()\ndev_must_have", env=project_env(SCRIPTS=tmp.as_posix()))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("missing " + tmp.as_posix() + "/image-checks.sh", res.stderr)

    @unittest.skipUnless(ON_LINUX and have("bash", "awk"), "needs bash on Linux")
    def test_a_patch_without_that_list_stops_it(self):
        tmp = Path(tempfile.mkdtemp(prefix="dev-must-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "patch-iso-packages.sh").write_text("#!/bin/bash\necho no list here\n", encoding="utf-8", newline="\n")
        res = lib(DEV, "RULE_FILES=()\nSETTINGS_UNITS=()\ndev_must_have", env=project_env(SCRIPTS=tmp.as_posix()))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the list of files an image must hold was not found", res.stderr)

    @unittest.skipUnless(ON_LINUX and have("bash"), "needs bash on Linux")
    def test_reading_it_as_a_library_runs_nothing_and_its_own_names_start_with_dev(self):
        res = lib(DEV, "echo read; declare -F | awk '{print $3}'")
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.split()
        self.assertEqual(lines[0], "read")
        own = [n for n in lines[1:] if not n.startswith("dev_")]
        self.assertEqual(sorted(own), ["installed_in_root", "root_kernels", "same_kernel"],
                         "a function of this script with a name the patch may use one day")

    @unittest.skipUnless(ON_LINUX and have("bash"), "needs bash on Linux")
    def test_help_is_its_own_and_a_wrong_call_changes_nothing(self):
        res = subprocess.run(["bash", DEV.as_posix(), "--help"], capture_output=True, text=True, timeout=60, env=project_env())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("make-dev-disk.sh --check OUT_DIR BASE_ISO", res.stdout)
        self.assertIn("WHAT IS TESTED IS WHAT A BAKE MAKES", res.stdout)
        for args in ([], ["only-one"], ["--no-such-option", "a", "b"], ["--check", "only-one"], ["--room", "much", "a", "b"],
                     ["--append", 'a"; reboot', "a", "b"], ["--server", "not an address", "a", "b"]):
            with self.subTest(args=args):
                res = subprocess.run(["bash", DEV.as_posix(), *args], capture_output=True, text=True, timeout=60, env=project_env())
                self.assertNotEqual(res.returncode, 0, res.stdout)
                self.assertTrue("usage:" in res.stderr or "ERROR:" in res.stderr, res.stderr)

    @unittest.skipUnless(README.is_file(), "README.md is not visible here (the builder mounts only live-build/ and llm/)")
    def test_the_readme_says_how_to_use_them_and_what_they_do_not_cover(self):
        text = read_lf(README)
        self.assertIn("## Testing without building an ISO", text)
        section = text[text.index("## Testing without building an ISO"):]
        section = section[:section.index("\n## ", 5)]
        self.assertLess(text.index("patch-iso-packages.sh"), text.index("## Testing without building an ISO"))
        for word in ("make-dev-disk.sh", "changes.img", "boot.iso", "manifest.txt", "--check", "convertfromraw",
                     "--real-guard", "USB", "only when the owner says so"):
            with self.subTest(word=word):
                self.assertIn(word, section)


# --------------------------------------------------------------------------
# 2. The boot disc: its entries and what they start
# --------------------------------------------------------------------------
@unittest.skipUnless(ON_LINUX and have("bash", "python3"), "needs bash and python3 on Linux")
class BootDiscTests(unittest.TestCase):
    """dev_boot_files on a made-up image: the menu of the test disc is made from the image's own
    menus, and the disc holds what the menu starts."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dev-menu-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.tree = image_files(self.tmp / "image")
        # What a bake would write in place of one of the image's files (debrand_iso.py's output folder).
        self.changed = self.tmp / "changed"
        (self.changed / "install/gtk").mkdir(parents=True)
        (self.changed / "install/gtk/initrd.gz").write_bytes(b"graphical installer, as a bake would write it\n")
        self.new_initrd = self.tmp / "new-initrd.img"
        self.new_initrd.write_bytes(b"the initramfs this run built\n")
        self.out = self.tmp / "disc"

    def make(self, extra="", changed=None, mode="disc", out=None):
        changed = self.changed.as_posix() if changed is None else changed
        out = out or self.out
        return lib(DEV, f'dev_boot_files {mode} "{self.tree.as_posix()}" "{changed}" "{self.new_initrd.as_posix()}" '
                        f'"{extra}" "{Path(out).as_posix()}"')

    def entries(self, out=None):
        return menu_entries(((out or self.out) / "boot/grub/grub.cfg").read_text(encoding="utf-8"))

    def test_the_entries_and_their_order(self):
        res = self.make()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual([e[0] for e in self.entries()], [T_TEST, T_PLAIN, T_FORENSIC, T_INSTALL, T_TEXT, T_NOSCREEN])
        menu = (self.out / "boot/grub/grub.cfg").read_text(encoding="utf-8")
        for line in ("set default=0", "set timeout=5", "set gfxpayload=keep", "\tset gfxmode=1920x1080,1280x720,auto"):
            self.assertIn(line + "\n", menu)
        self.assertNotIn("\r", menu)
        self.assertNotIn("theme", menu, "the product's themed menu is on the image, not here")

    def test_every_kernel_line_is_the_image_s_own_line_for_that_mode(self):
        self.assertEqual(self.make().returncode, 0)
        lines = {title: (linux, initrd) for title, linux, initrd in self.entries()}
        # live with the changes disk: the image's "USB persistence" line, and the initramfs the run built
        self.assertEqual(lines[T_TEST], ("/vmlinuz " + LIVE + " persistence", "/initrd.img"))
        # without it: the image's plain line and the image's OWN initramfs, the last image as it is
        self.assertEqual(lines[T_PLAIN], ("/vmlinuz " + LIVE, "/initrd-last.img"))
        # forensic mode of the system with the changes: the image's line, and the word that lays the disk over it
        self.assertEqual(lines[T_FORENSIC], ("/vmlinuz " + LIVE + " noswap noautomount persistence", "/initrd.img"))
        self.assertEqual(lines[T_INSTALL], ("/installer/gtk-vmlinuz vga=788 net.ifnames=0 --- quiet", "/installer/gtk-initrd.gz"))
        self.assertEqual(lines[T_TEXT], ("/vmlinuz vga=788 net.ifnames=0 --- quiet", "/installer/initrd.gz"))
        self.assertEqual(lines[T_NOSCREEN], ("/vmlinuz " + LIVE + " persistence spectranox-noactivate", "/initrd.img"))
        for title, (linux, _initrd) in lines.items():
            with self.subTest(entry=title):
                self.assertNotIn("persistence-encryption", linux)
                self.assertNotIn("nomodeset", linux, "not the fail-safe line")
                self.assertNotIn("priority=low", linux, "not the expert installer")
                self.assertNotIn("rescue", linux)
        self.assertEqual(sum("persistence" in linux.split() for linux, _ in lines.values()), 3,
                         "only the entries that start the system with the changes look for the changes disk")

    def test_the_disc_holds_what_the_menu_starts_and_nothing_a_live_boot_would_take_for_the_image(self):
        res = self.make()
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual((self.out / "vmlinuz").read_bytes(), KERNEL)
        self.assertEqual((self.out / "initrd.img").read_bytes(), b"the initramfs this run built\n")
        self.assertEqual((self.out / "initrd-last.img").read_bytes(), b"the image's own initramfs\n")
        # the installer start file a bake would write goes on the disc; one it would not change is the image's
        self.assertEqual((self.out / "installer/gtk-initrd.gz").read_bytes(), b"graphical installer, as a bake would write it\n")
        self.assertEqual((self.out / "installer/initrd.gz").read_bytes(), b"text installer, as the image has it\n")
        # a kernel that is the same file is on the disc once; another build of it is there under its own name
        self.assertEqual((self.out / "installer/gtk-vmlinuz").read_bytes(), KERNEL + b"another build\n")
        files = sorted(p.relative_to(self.out).as_posix() for p in self.out.rglob("*") if p.is_file())
        self.assertEqual(files, ["boot/grub/grub.cfg", "initrd-last.img", "initrd.img", "installer/gtk-initrd.gz",
                                 "installer/gtk-vmlinuz", "installer/initrd.gz", "vmlinuz"])
        self.assertFalse((self.out / "live").exists(), "live-boot takes a medium with /live for the image")
        self.assertFalse((self.out / ".disk").exists(), "the installer takes a medium with /.disk/info for the image")
        for title in (T_TEST, T_PLAIN, T_FORENSIC, T_INSTALL, T_TEXT, T_NOSCREEN):
            self.assertIn(f'"{title}"', res.stdout)
        self.assertIn('the line of the image\'s entry "Spectranox Security OS 1.0 Live with USB persistence"', res.stdout)
        self.assertIn("as a bake would write it (debrand_iso.py)", res.stdout)
        self.assertIn("/install/initrd.gz as the image has it", res.stdout)

    def test_added_kernel_options_go_to_every_entry_and_before_the_installer_s_dashes(self):
        res = self.make(extra="maxcpus=2  console=ttyS0")
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = {title: linux for title, linux, _initrd in self.entries()}
        self.assertEqual(lines[T_TEST], "/vmlinuz " + LIVE + " persistence maxcpus=2 console=ttyS0")
        self.assertEqual(lines[T_PLAIN], "/vmlinuz " + LIVE + " maxcpus=2 console=ttyS0")
        self.assertEqual(lines[T_FORENSIC], "/vmlinuz " + LIVE + " noswap noautomount persistence maxcpus=2 console=ttyS0")
        # what stands after "---" would go to the installed system's own boot line
        self.assertEqual(lines[T_TEXT], "/vmlinuz vga=788 net.ifnames=0 maxcpus=2 console=ttyS0 --- quiet")
        self.assertEqual(lines[T_INSTALL], "/installer/gtk-vmlinuz vga=788 net.ifnames=0 maxcpus=2 console=ttyS0 --- quiet")
        self.assertEqual(lines[T_NOSCREEN], "/vmlinuz " + LIVE + " persistence spectranox-noactivate maxcpus=2 console=ttyS0")

    def test_the_menu_alone_is_the_menu_of_the_disc(self):
        self.assertEqual(self.make(extra="maxcpus=2").returncode, 0)
        alone = self.tmp / "menu-alone.cfg"
        res = self.make(extra="maxcpus=2", changed="", mode="menu", out=alone)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(alone.read_text(encoding="utf-8"), (self.out / "boot/grub/grub.cfg").read_text(encoding="utf-8"),
                         "the check holds a disc against the menu made from the image alone")
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["changed", "disc", "image", "menu-alone.cfg", "new-initrd.img"])

    def test_an_image_without_a_persistence_or_forensic_entry_or_an_installer(self):
        plain_only = GRUB_CFG[:GRUB_CFG.index('\nmenuentry "Spectranox Security OS 1.0 Live (amd64 forensic mode)"')]
        (self.tree / "boot/grub/grub.cfg").write_text(plain_only, encoding="utf-8", newline="\n")
        for name in ("install_start.cfg", "install.cfg"):
            (self.tree / "boot/grub" / name).unlink()
        res = self.make()
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = {title: linux for title, linux, _initrd in self.entries()}
        self.assertEqual(list(lines), [T_TEST, T_PLAIN, T_NOSCREEN], "no entry is made up for a mode the image does not have")
        self.assertEqual(lines[T_TEST], "/vmlinuz " + LIVE + " persistence")
        self.assertIn('with "persistence" added (the image has no such entry)', res.stdout)
        self.assertFalse((self.out / "installer").exists())

    def test_an_image_whose_menu_cannot_be_read_stops_it(self):
        cases = {
            "no live entry": "menuentry \"Memory test\" {\n\tlinux\t/live/memtest\n\tinitrd\t/live/x\n}\n",
            "not its plain live entry": GRUB_CFG.replace(LIVE + "\n\tinitrd", LIVE + " persistence\n\tinitrd", 1),
        }
        for what, text in cases.items():
            with self.subTest(case=what):
                (self.tree / "boot/grub/grub.cfg").write_text(text, encoding="utf-8", newline="\n")
                shutil.rmtree(self.out, True)
                res = self.make()
                self.assertNotEqual(res.returncode, 0, res.stdout)
                self.assertIn("ERROR:", res.stderr)
                self.assertFalse((self.out / "boot/grub/grub.cfg").exists(), "no menu is written")
        (self.tree / "boot/grub/grub.cfg").write_text(GRUB_CFG, encoding="utf-8", newline="\n")
        (self.tree / "live/initrd.img").unlink()
        res = self.make()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the image lacks the kernel or the initramfs its menu starts", res.stderr)
        (self.tree / "live/initrd.img").write_bytes(b"x")
        self.new_initrd.unlink()
        res = self.make()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the initramfs this run built is missing", res.stderr)

    @unittest.skipUnless(is_root() and have("grub-mkrescue", "xorriso", "mount", "umount", "unshare", "mdir"),
                         "needs root, grub-mkrescue and the right to mount")
    def test_the_disc_boots_both_ways_and_reads_back_as_it_was_put_together(self):
        self.assertEqual(self.make().returncode, 0)
        iso = self.tmp / "boot.iso"
        body = f'dev_make_boot_disc "{self.out.as_posix()}" "{iso.as_posix()}"'
        res = subprocess.run(["unshare", "--mount", "--propagation", "private", "bash", "-c",
                              f'set -euo pipefail\nsource "{DEV.as_posix()}"\n{body}\n'],
                             capture_output=True, text=True, timeout=600, env=project_env())
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        records = subprocess.run(["xorriso", "-indev", iso.as_posix(), "-report_el_torito", "plain"],
                                 capture_output=True, text=True).stdout
        self.assertIn("BIOS", records)
        self.assertIn("UEFI", records)
        label = subprocess.run(["blkid", "-s", "LABEL", "-o", "value", iso.as_posix()], capture_output=True, text=True).stdout.strip()
        self.assertEqual(label, "SPECTRANOX_TEST")
        self.assertNotEqual(label, "persistence", "live-boot would take the disc for the changes disk")
        menu = subprocess.run(["xorriso", "-osirrox", "on", "-indev", iso.as_posix(), "-extract", "/boot/grub/grub.cfg",
                               (self.tmp / "read-back.cfg").as_posix()], capture_output=True, text=True)
        self.assertEqual(menu.returncode, 0, menu.stderr)
        self.assertEqual((self.tmp / "read-back.cfg").read_text(encoding="utf-8"),
                         (self.out / "boot/grub/grub.cfg").read_text(encoding="utf-8"))
        listing = subprocess.run(["xorriso", "-indev", iso.as_posix(), "-find", "/", "-maxdepth", "2"],
                                 capture_output=True, text=True).stdout
        self.assertNotIn("'/live'", listing)
        self.assertNotIn("'/.disk/info'", listing)
        self.assertFalse(Path(str(iso) + ".mnt").exists(), "the folder it was read back through is gone")
        self.assertEqual(subprocess.run(["losetup", "-j", iso.as_posix()], capture_output=True, text=True).stdout, "")


# --------------------------------------------------------------------------
# 3. The changes disk
# --------------------------------------------------------------------------
@unittest.skipUnless(ON_LINUX and have("bash", "python3", "mke2fs", "dumpe2fs", "debugfs", "e2fsck", "blkid", "resize2fs"),
                     "needs bash, python3 and e2fsprogs on Linux")
class ChangesDiskTests(unittest.TestCase):
    """dev_make_image and dev_list_tree on a made-up upper layer: the disk is laid out as
    live-boot expects a persistence volume, sized from its content, and keeps the overlay's
    marks for what was taken away."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dev-test-", dir=overlay_folder() or tempfile.gettempdir()))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.stage = self.tmp / "disk"
        (self.stage / "rw/etc").mkdir(parents=True)
        (self.stage / "rw/usr/local/bin").mkdir(parents=True)
        (self.stage / "work").mkdir()
        (self.stage / "persistence.conf").write_text("/ union\n", encoding="utf-8")
        (self.stage / "rw/etc/changed.conf").write_text("as the run wrote it\n", encoding="utf-8")
        (self.stage / "rw/etc/secret").write_text("only root reads this\n", encoding="utf-8")
        (self.stage / "rw/etc/secret").chmod(0o600)
        (self.stage / "rw/usr/local/bin/tool").write_text("#!/bin/sh\necho tool\n", encoding="utf-8")
        (self.stage / "rw/usr/local/bin/tool").chmod(0o755)
        os.symlink("/usr/local/bin/tool", self.stage / "rw/usr/local/bin/tool-link")
        os.link(self.stage / "rw/etc/changed.conf", self.stage / "rw/etc/second-name.conf")
        self.img = self.tmp / "changes.img"

    def make(self, room=8, stage=None, img=None):
        res = lib(DEV, f'dev_make_image "{(stage or self.stage).as_posix()}" "{(img or self.img).as_posix()}" {room}\n'
                       'echo "$DEV_IMG_KB $DEV_IMG_FREE_KB $DEV_IMG_NEED_KB"')
        return res

    def debugfs(self, request, img=None):
        return subprocess.run(["debugfs", "-R", request, (img or self.img).as_posix()], capture_output=True, text=True).stdout

    def blkid(self, what, img=None):
        return subprocess.run(["blkid", "-s", what, "-o", "value", (img or self.img).as_posix()],
                              capture_output=True, text=True).stdout.strip()

    def test_the_layout_is_the_one_live_boot_looks_for(self):
        res = self.make()
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.blkid("LABEL"), "persistence", "live-boot finds the volume by this label")
        self.assertEqual(self.blkid("TYPE"), "ext4")
        self.assertEqual(self.debugfs("cat /persistence.conf"), "/ union\n")
        top = self.debugfs("ls -l /")
        for name in ("persistence.conf", "rw", "work", "lost+found"):
            self.assertIn(name, top)
        self.assertEqual(re.findall(r"\(\d+\) (\S+)", self.debugfs("ls /work")), [".", ".."], "the overlay's work folder is empty")
        self.assertEqual(self.debugfs("cat /rw/etc/changed.conf"), "as the run wrote it\n")
        self.assertIn("Mode:  0600", self.debugfs("stat /rw/etc/secret"))
        self.assertIn("Mode:  0755", self.debugfs("stat /rw/usr/local/bin/tool"))
        self.assertIn('Fast link dest: "/usr/local/bin/tool"', self.debugfs("stat /rw/usr/local/bin/tool-link"))
        self.assertIn("Links: 2", self.debugfs("stat /rw/etc/second-name.conf"), "a second name of a file stays one file")
        check = subprocess.run(["e2fsck", "-f", "-n", self.img.as_posix()], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stdout)
        self.assertFalse(list(self.tmp.glob("*.log")), "no log of a successful run is left beside the disk")

    def test_its_size_comes_from_the_content_and_the_room_asked_for(self):
        res = self.make(room=8)
        self.assertEqual(res.returncode, 0, res.stderr)
        small_kb, small_free, small_need = (int(x) for x in res.stdout.split())
        self.assertEqual(self.img.stat().st_size, small_kb * 1024)
        self.assertGreaterEqual(small_free, 8 * 1024, "the room asked for is free")
        self.assertLess(small_kb, 40 * 1024, "a few files and 8 MB of room do not make a big disk")
        (self.stage / "rw/usr/big").write_bytes(os.urandom(1024 * 1024) * 30)
        res = self.make(room=8)
        self.assertEqual(res.returncode, 0, res.stderr)
        big_kb, big_free, big_need = (int(x) for x in res.stdout.split())
        self.assertGreaterEqual(big_need - small_need, 30 * 1024)
        self.assertGreaterEqual(big_kb - small_kb, 30 * 1024, "30 MB more content, a disk at least 30 MB bigger")
        self.assertLess(big_kb - small_kb, 36 * 1024, "and not much more than that")
        self.assertGreaterEqual(big_free, 8 * 1024)
        res = self.make(room=64)
        self.assertEqual(res.returncode, 0, res.stderr)
        roomy_kb, roomy_free, _need = (int(x) for x in res.stdout.split())
        self.assertGreaterEqual(roomy_free, 64 * 1024)
        self.assertGreaterEqual(roomy_kb - big_kb, 50 * 1024)
        self.assertEqual(hashlib.sha256(subprocess.run(["debugfs", "-R", "cat /rw/usr/big", self.img.as_posix()],
                                                       capture_output=True).stdout).hexdigest(),
                         hashlib.sha256((self.stage / "rw/usr/big").read_bytes()).hexdigest())

    def test_many_small_files_fit(self):
        many = self.stage / "rw/usr/share/many"
        many.mkdir(parents=True)
        for i in range(3000):
            (many / f"file-{i:04d}").write_text("x", encoding="utf-8")
        res = self.make(room=0)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual(self.debugfs("cat /rw/usr/share/many/file-2999"), "x")
        self.assertIn("file-0000", self.debugfs("ls /rw/usr/share/many"))

    def test_a_folder_that_cannot_be_read_stops_it_and_leaves_no_disk(self):
        res = self.make(stage=self.tmp / "not-there")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ERROR:", res.stderr)
        self.assertFalse(self.img.exists())

    @unittest.skipUnless(is_root() and overlay_folder(), "needs root and a file system that keeps the overlay's marks")
    def test_a_file_that_was_taken_away_stays_taken_away(self):
        # What the overlay leaves in its upper layer: a character device 0,0 where a file of the image
        # was deleted, and a mark on a folder that replaced one of the image's.
        gone = self.stage / "rw/etc/gone"
        os.mknod(gone, stat.S_IFCHR | 0o000, os.makedev(0, 0))
        replaced = self.stage / "rw/usr/replaced"
        replaced.mkdir()
        os.setxattr(replaced, "trusted.overlay.opaque", b"y")
        (replaced / "new.txt").write_text("the run's\n", encoding="utf-8")
        renamed = self.stage / "rw/usr/renamed"
        renamed.mkdir()
        os.setxattr(renamed, "trusted.overlay.redirect", b"old-name")
        res = self.make()
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        info = self.debugfs("stat /rw/etc/gone")
        self.assertIn("Type: character special", info)
        self.assertIn("Mode:  0000", info)
        self.assertRegex(info, r"Device major/minor number: 00:00")
        self.assertIn('trusted.overlay.opaque (1) = "y"', self.debugfs("ea_list /rw/usr/replaced"))
        self.assertIn("trusted.overlay.redirect", self.debugfs("ea_list /rw/usr/renamed"))
        # The listing names them, and what they do to the image's system.
        lower = self.tmp / "image-system"
        for rel, text in (("etc/gone", "the image's\n"), ("etc/kept", "the image's\n"), ("etc/changed.conf", "as the image has it\n"),
                          ("usr/replaced/old.txt", "the image's\n"), ("usr/old-name/inside.txt", "the image's\n"),
                          ("usr/local/bin/tool", "#!/bin/sh\necho tool\n")):
            (lower / rel).parent.mkdir(parents=True, exist_ok=True)
            (lower / rel).write_text(text, encoding="utf-8")
        res = lib(DEV, f'dev_list_tree "{self.stage.as_posix()}" "{lower.as_posix()}" > "{self.tmp.as_posix()}/list.tsv"\n'
                       f'dev_format_changes "{self.tmp.as_posix()}/list.tsv"\necho ---\ndev_count_changes "{self.tmp.as_posix()}/list.tsv"')
        self.assertEqual(res.returncode, 0, res.stderr)
        rows = {r.split("\t")[6]: r.split("\t") for r in (self.tmp / "list.tsv").read_text(encoding="utf-8").splitlines()}
        self.assertEqual(rows["/rw/etc/gone"][:2], ["takes away", "whiteout"])
        self.assertEqual(rows["/rw/usr/replaced"][1], "folder")
        self.assertEqual(rows["/rw/usr/replaced"][5], "opaque")
        self.assertEqual(rows["/rw/usr/renamed"][5], "redirect:old-name")
        self.assertEqual(rows["/rw/etc/changed.conf"][0], "changed")
        self.assertEqual(rows["/rw/etc/secret"][0], "new")
        self.assertEqual(rows["/rw/usr/local/bin/tool"][0], "same", "written again with what the image has")
        self.assertEqual(rows["/rw/usr/local/bin/tool"][5], hashlib.sha256(b"#!/bin/sh\necho tool\n").hexdigest())
        text, count = res.stdout.split("---\n")
        self.assertRegex(text, r"(?m)^takes away +whiteout +0000 0:0 +- +/etc/gone$")
        self.assertRegex(text, r"(?m)^- +folder +0755 0:0 +- +/usr/replaced  \(in place of the folder the image has there\)$")
        self.assertRegex(text, r"(?m)^new +folder +0755 0:0 +- +/usr/renamed  \(the folder old-name of the image, renamed\)$")
        self.assertRegex(text, r"(?m)^changed +file +0644 0:0 +20  /etc/changed\.conf  sha256:[0-9a-f]{64}$")
        self.assertNotIn("persistence.conf", text, "only what lies under rw/ is the system's")
        self.assertIn("1 marks that take a file or folder of the image away", count)
        if not can_run_whole():
            self.skipTest("the marks are on the disk; laying it over a system needs the right to mount")
        # And laid over the image's system, read-only, as the check lays it: the file is gone.
        script = f"""
set -euo pipefail
source "{DEV.as_posix()}"
mkdir -p "{self.tmp}/p" "{self.tmp}/m"
dev_mount_loop loop,ro,noload "{self.img}" "{self.tmp}/p"
mount -t overlay overlay -o "ro,lowerdir={self.tmp}/p/rw:{lower}" "{self.tmp}/m"
[ ! -e "{self.tmp}/m/etc/gone" ] && echo "gone is gone"
cat "{self.tmp}/m/etc/kept" "{self.tmp}/m/etc/changed.conf"
ls "{self.tmp}/m/usr/replaced"
ls "{self.tmp}/m/usr/renamed"
[ ! -e "{self.tmp}/m/usr/old-name" ] && echo "the old name is gone"
umount "{self.tmp}/m"
umount "{self.tmp}/p"
"""
        res = subprocess.run(["unshare", "--mount", "--propagation", "private", "bash", "-c", script],
                             capture_output=True, text=True, timeout=120, env=project_env())
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "gone is gone\nthe image's\nas the run wrote it\nnew.txt\ninside.txt\n")

    def test_the_listing_names_the_project_file_a_file_on_the_disk_is(self):
        project = self.tmp / "project"
        (project / "llm").mkdir(parents=True)
        (project / "live-build/home-ui/__pycache__").mkdir(parents=True)
        source = "#!/usr/bin/env python3\r\nprint('the AI command')\r\n# long enough to be told from an empty file\r\n"
        (project / "llm/spectranox-cli.py").write_bytes(source.encode())
        (project / "live-build/home-ui/__pycache__/x.pyc").write_bytes(b"as the run wrote it\n" * 3)
        (project / "llm/tiny").write_text("x", encoding="utf-8")
        # as every install step writes a file: Windows line ends taken off
        (self.stage / "rw/usr/local/bin/spectranox").write_bytes(source.replace("\r\n", "\n").encode())
        (self.stage / "rw/etc/tiny").write_text("x", encoding="utf-8")
        res = lib(DEV, f'dev_list_tree "{self.stage.as_posix()}" "" "{project.as_posix()}"')
        self.assertEqual(res.returncode, 0, res.stderr)
        rows = {r.split("\t")[6]: r.split("\t") for r in res.stdout.splitlines()}
        self.assertEqual(rows["/rw/usr/local/bin/spectranox"][7], "llm/spectranox-cli.py")
        self.assertEqual(rows["/rw/etc/changed.conf"][7], "-")
        self.assertEqual(rows["/rw/etc/tiny"][7], "-", "a file of a few bytes is not taken for a project file")
        self.assertEqual(rows["/persistence.conf"][1], "file")
        self.assertEqual(rows["/work"][1], "folder")
        self.assertEqual(list(rows), sorted(rows), "sorted by path")
        self.assertEqual(rows["/rw/usr/local/bin/tool-link"][1:6:4], ["link", "-> /usr/local/bin/tool"])

    def test_a_mount_that_finds_no_free_loop_device_is_tried_again(self):
        # Other jobs in the builder use its few loop devices at the same time (seen: a test run beside
        # this one made a mount of the boot disc fail). A stand-in for mount fails twice that way.
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "mount").write_text(
            '#!/bin/bash\ncount="$(cat "$STATE" 2>/dev/null || echo 0)"\necho $(( count + 1 )) > "$STATE"\n'
            'if [ "$MODE" = busy ] && [ "$count" -lt 2 ]; then echo "mount: $4: failed to setup loop device for $3." >&2; exit 32; fi\n'
            'if [ "$MODE" = wrong ]; then echo "mount: $4: wrong fs type, bad option, bad superblock on $3." >&2; exit 32; fi\n'
            'echo "mounted $*"\n', encoding="utf-8", newline="\n")
        (bin_dir / "mount").chmod(0o755)
        (bin_dir / "sleep").write_text("#!/bin/bash\nexit 0\n", encoding="utf-8", newline="\n")
        (bin_dir / "sleep").chmod(0o755)
        state = self.tmp / "tries"
        env = project_env(PATH=f"{bin_dir.as_posix()}:{os.environ['PATH']}", STATE=state.as_posix(), MODE="busy")
        res = lib(DEV, 'dev_mount_loop loop,ro /some/file.img /some/folder && echo mounted-in-the-end', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "mounted-in-the-end\n")
        self.assertEqual(state.read_text().strip(), "3", "two tries found no loop device, the third went through")
        state.unlink()
        res = lib(DEV, 'dev_mount_loop loop,ro /some/file.img /some/folder', env=dict(env, MODE="wrong"))
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(state.read_text().strip(), "1", "a file that cannot be mounted at all is not tried again")
        self.assertIn("ERROR: /some/file.img could not be mounted: mount: /some/folder: wrong fs type", res.stderr)

    @unittest.skipUnless(can_run_whole(), WHOLE_RUN_REASON)
    def test_the_disk_is_held_against_what_the_run_changed_before_it_counts(self):
        self.assertEqual(self.make().returncode, 0)

        def verify():
            script = (f'set -euo pipefail\nsource "{DEV.as_posix()}"\nWORK="{self.tmp.as_posix()}"\n'
                      f'dev_verify_image "{self.stage.as_posix()}" "{self.img.as_posix()}" "{self.tmp.as_posix()}/at"\n'
                      f'umount "{self.tmp.as_posix()}/at"\n')
            return subprocess.run(["unshare", "--mount", "--propagation", "private", "bash", "-c", script],
                                  capture_output=True, text=True, timeout=300, env=project_env())
        res = verify()
        self.assertEqual(res.returncode, 0, res.stderr)
        (self.stage / "rw/etc/changed.conf").write_text("changed after the disk was written\n", encoding="utf-8")
        res = verify()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the changes disk does not hold what the run changed", res.stderr)
        self.assertIn("/rw/etc/changed.conf", res.stderr)
        subprocess.run(["tune2fs", "-L", "other", self.img.as_posix()], capture_output=True, check=True)
        res = verify()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("labelled 'other', not 'persistence'", res.stderr)


# --------------------------------------------------------------------------
# 4. The packages: held against the lists, never installed
# --------------------------------------------------------------------------
STANZA = ("Package: %s\nStatus: %s\nPriority: optional\nSection: misc\nInstalled-Size: 1\nMaintainer: a test\n"
          "Architecture: all\nVersion: 1.0\nDescription: a made-up package\n\n")


def system_root(root, packages=("base-files", "tool-one"), held=("held-one",), removed=("gone-one",)):
    """A made-up system: the kernel in /boot, a package database, the folders a system has."""
    root = Path(root)
    for d in ("boot", "etc/ssh", "etc/xdg", "var/lib/dpkg/info", "var/lib/dpkg/updates", "var/log", "var/tmp", "usr/bin",
              "usr/share/plymouth", "proc", "sys", "dev", "tmp", "run", "root", "home"):
        (root / d).mkdir(parents=True, exist_ok=True)
    (root / f"boot/vmlinuz-{KVER}").write_bytes(KERNEL)
    status = "".join(STANZA % (p, "install ok installed") for p in packages)
    status += "".join(STANZA % (p, "hold ok installed") for p in held)
    status += "".join(STANZA % (p, "deinstall ok config-files") for p in removed)
    (root / "var/lib/dpkg/status").write_text(status, encoding="utf-8")
    (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")
    (root / "etc/os-release").write_text('NAME="A made-up system"\nVERSION_ID="1.0"\n', encoding="utf-8")
    (root / "etc/motd").write_text("from the image\n", encoding="utf-8")
    (root / "var/log/dpkg.log").write_text("the image's own log\n", encoding="utf-8")
    return root


def scratch_lists(tmp, names, ruled_out=()):
    """An OS config, a list folder that asks for NAMES and a rules folder, in TMP. Returns what to add to the environment."""
    tmp = Path(tmp)
    (tmp / "lists").mkdir(parents=True, exist_ok=True)
    (tmp / "apt").mkdir(parents=True, exist_ok=True)
    (tmp / "os-config.env").write_text('OS_DESKTOP="xfce"\nOS_PACKAGE_TIER="default"\nOS_PARROT_PARITY="none"\nOS_PACKS=""\n',
                                       encoding="utf-8", newline="\n")
    (tmp / "lists/spectranox-default.list.chroot").write_text("# what the made-up build asks for\n" + "".join(n + "\n" for n in names),
                                                             encoding="utf-8", newline="\n")
    for old in (tmp / "apt").glob("*.pref"):
        old.unlink()
    if ruled_out:
        (tmp / "apt/spectranox-never.pref").write_text(
            "".join(f"Package: {n}\nPin: release *\nPin-Priority: -1\n\n" for n in ruled_out), encoding="utf-8", newline="\n")
    return {"OS_CONFIG_FILE": (tmp / "os-config.env").as_posix(), "LISTS_DIR": (tmp / "lists").as_posix(),
            "APT_RULES_DIR": (tmp / "apt").as_posix()}


@unittest.skipUnless(ON_LINUX and have("bash", "dpkg-query", "comm"), "needs bash and dpkg-query on Linux")
class PackagesAreHeldAgainstTheListsTests(unittest.TestCase):
    """This tool installs nothing. What the build lists ask for is compared with what the image
    has, with the names the patch itself compares after an install."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dev-pkgs-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = system_root(self.tmp / "root")
        self.out = self.tmp / "out"
        self.out.mkdir()

    def compare(self, names, ruled_out=()):
        env = project_env(**scratch_lists(self.tmp, names, ruled_out))
        res = lib(DEV, f'dev_load_patch "{self.out.as_posix()}"\ndev_compare_packages "{self.root.as_posix()}" "{self.out.as_posix()}"',
                  env=env)
        return res, {n: (self.out / f"{n}.txt").read_text(encoding="utf-8").split() if (self.out / f"{n}.txt").exists() else None
                     for n in ("asked", "installed", "missing", "ruled-out", "ruled-in")}

    def test_an_image_that_has_every_package_the_lists_ask_for(self):
        res, found = self.compare(["tool-one", "base-files", "held-one"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(found["asked"], ["base-files", "held-one", "tool-one"])
        self.assertEqual(found["installed"], ["base-files", "held-one", "tool-one"], "a held package is installed; a removed one is not")
        self.assertEqual(found["missing"], [])
        self.assertEqual(found["ruled-in"], [])

    def test_a_package_the_lists_ask_for_and_the_image_lacks_is_named(self):
        res, found = self.compare(["base-files", "not-in-the-image", "gone-one", "tool-one"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(found["missing"], ["gone-one", "not-in-the-image"],
                         "also a package that was removed and left its settings behind")

    def test_a_package_that_is_ruled_out_and_installed_is_named(self):
        res, found = self.compare(["base-files"], ruled_out=["tool-one", "never-there"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(found["ruled-out"], ["tool-one", "never-there"])
        self.assertEqual(found["ruled-in"], ["tool-one"])
        self.assertEqual(found["missing"], [])

    def test_a_system_without_a_package_database_stops_it(self):
        shutil.rmtree(self.root / "var/lib/dpkg")
        res, _found = self.compare(["base-files"])
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the package database of the system", res.stderr)

    def test_the_names_are_the_ones_the_patch_prints(self):
        env = project_env()
        res = lib(DEV, f'dev_load_patch "{self.out.as_posix()}"\nload_config\npackage_names', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        printed = subprocess.run(["bash", PATCH.as_posix(), "--print-names"], capture_output=True, text=True, timeout=120, env=env)
        self.assertEqual(printed.returncode, 0, printed.stderr)
        self.assertEqual(res.stdout, printed.stdout)
        self.assertGreater(len(printed.stdout.split()), 100)

    def test_the_rule_files_go_where_the_patch_puts_them(self):
        env = project_env(**scratch_lists(self.tmp, ["base-files"], ruled_out=["geoclue-2.0"]))
        (self.tmp / "apt/spectranox-never.pref").write_bytes((self.tmp / "apt/spectranox-never.pref").read_bytes().replace(b"\n", b"\r\n"))
        res = lib(DEV, f'SQ="{self.root.as_posix()}"\ndev_write_rule_files\nprintf "%s\\n" "${{RULE_FILES[@]}}"', env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), ["etc/apt/preferences.d/spectranox-never.pref"])
        written = self.root / "etc/apt/preferences.d/spectranox-never.pref"
        self.assertEqual(written.read_bytes(), b"Package: geoclue-2.0\nPin: release *\nPin-Priority: -1\n\n")
        self.assertEqual(stat.S_IMODE(written.stat().st_mode), 0o644)
        patch = read_lf(PATCH)
        for line in ('sed \'s/\\r$//\' "$pref" > "${SQ}/etc/apt/preferences.d/$(basename "$pref")"',
                     'chmod 644 "${SQ}/etc/apt/preferences.d/$(basename "$pref")"',
                     'RULE_FILES+=("etc/apt/preferences.d/$(basename "$pref")")'):
            self.assertIn(line, patch)
            self.assertIn(line, read_lf(DEV), "the same commands as the patch's step 3")


@unittest.skipUnless(ON_LINUX and have("bash", "openssl", "python3", "install"), "needs bash, openssl and python3 on Linux")
class GuardModesTests(unittest.TestCase):
    """dev_guard on an empty system folder, with the project's real guard installer and signer: a
    test system never knows the real licence server and never sees the vendor key, a real one
    keeps the real settings and is signed with the vendor key that is there, never a new one."""

    SERVER = "http://10.0.2.2:18081"

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dev-guard-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = self.tmp / "root"
        (self.root / "etc").mkdir(parents=True)
        self.vendor = self.tmp / "vendor-keys"
        self.test_keys = self.tmp / "test-keys"

    def guard(self, mode, **env):
        body = (f'SQ="{self.root.as_posix()}"\nDEV_GUARD={mode}\nDEV_KEYDIR="{self.vendor.as_posix()}"\n'
                f'DEV_TEST_KEYS="{self.test_keys.as_posix()}"\nDEV_SERVER="{self.SERVER}"\ndev_guard')
        return lib(DEV, body, env=project_env(SPECTRANOX_SCOPE_SHIMS="false", **env))

    def settings(self):
        import json
        return json.loads((self.root / "etc/spectranox/guard.json").read_text(encoding="utf-8"))

    def public_of(self, folder):
        return subprocess.run(["openssl", "pkey", "-in", (folder / "guard-private.pem").as_posix(), "-pubout"],
                              capture_output=True, check=True).stdout

    def test_a_test_system_knows_only_the_stand_in_server_and_is_signed_with_the_test_key(self):
        import json
        res = self.guard("test")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        real = json.loads(read_lf(SECURITY / "guard.json"))
        now = self.settings()
        self.assertEqual(now["firebase_db_url"], self.SERVER)
        self.assertEqual((now["update_url"], now["site_url"], now["auto_update"]), ("", "", False))
        self.assertNotIn(real["firebase_db_url"], (self.root / "etc/spectranox/guard.json").read_text(encoding="utf-8"),
                         "the real licence database is not named anywhere in a test system's settings")
        for key in ("require_activation", "licenses_path", "tamper_mode", "product"):
            self.assertEqual(now[key], real[key], "everything else is the project's")
        self.assertTrue((self.test_keys / "guard-private.pem").is_file())
        self.assertFalse(self.vendor.exists(), "the vendor's key folder is not touched, not even made")
        self.assertEqual((self.root / "etc/spectranox/guard-public.pem").read_bytes(), self.public_of(self.test_keys))
        self.assertIn(f"test settings: license server {self.SERVER}; no other address is contacted", res.stdout)
        # (the words of the signer's own verdict are its own; what counts is that nothing differs)
        self.assertRegex(res.stdout, r"\[sign\] check: .*\(signature_ok=True, files=\d+, changed=0, missing=0\)")
        self.assertIn("what the next lines call the vendor key is that test key", res.stdout)
        # the signature covers the settings as they are now
        signed = json.loads((self.root / "etc/spectranox/integrity-manifest.json").read_text(encoding="utf-8"))["files"]
        self.assertEqual(signed["/etc/spectranox/guard.json"],
                         hashlib.sha256((self.root / "etc/spectranox/guard.json").read_bytes()).hexdigest())
        # A second system made later is signed with the same test key.
        first = (self.test_keys / "guard-private.pem").read_bytes()
        self.assertEqual(self.guard("test").returncode, 0)
        self.assertEqual((self.test_keys / "guard-private.pem").read_bytes(), first)

    def test_a_real_system_keeps_the_real_settings_and_needs_the_vendor_key_that_is_there(self):
        res = self.guard("real")
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("vendor private key not found", res.stderr)
        self.assertFalse((self.vendor / "guard-private.pem").exists(), "no key is made on the spot for a real system")
        self.assertFalse((self.root / "etc/spectranox/integrity-manifest.json.sig").exists())
        self.vendor.mkdir(exist_ok=True)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", (self.vendor / "guard-private.pem").as_posix()],
                       check=True, capture_output=True)
        before = (self.vendor / "guard-private.pem").read_bytes()
        res = self.guard("real")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertEqual((self.root / "etc/spectranox/guard.json").read_text(encoding="utf-8"), read_lf(SECURITY / "guard.json"),
                         "the settings are the project's, to the letter")
        self.assertEqual((self.root / "etc/spectranox/guard-public.pem").read_bytes(), self.public_of(self.vendor))
        self.assertEqual((self.vendor / "guard-private.pem").read_bytes(), before)
        self.assertFalse(self.test_keys.exists(), "no test key is made for a real system")
        self.assertIn("the real settings stay; the manifest is signed with the vendor key in", res.stdout)
        self.assertNotIn("test settings", res.stdout)
        # (the words of the signer's own verdict are its own; what counts is that nothing differs)
        self.assertRegex(res.stdout, r"\[sign\] check: .*\(signature_ok=True, files=\d+, changed=0, missing=0\)")

    def test_without_the_guard_nothing_of_it_is_installed(self):
        res = self.guard("test", SPECTRANOX_GUARD="false")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Spectranox Guard: skipped (SPECTRANOX_GUARD=false)", res.stdout)
        self.assertFalse((self.root / "etc/spectranox").exists())
        self.assertFalse(self.test_keys.exists())


# --------------------------------------------------------------------------
# 5. The check's own lines
# --------------------------------------------------------------------------
@unittest.skipUnless(ON_LINUX and have("bash"), "needs bash on Linux")
class CheckLineTests(unittest.TestCase):
    """dev_check prints one line a check, OK or FAULT, and counts the faults."""

    def check(self, body):
        return lib(DEV, body + '\necho "faults=${DEV_FAULTS}"')

    def test_a_check_that_finds_nothing_says_ok_with_its_word(self):
        res = self.check('fine() { echo "+ 17 files"; echo "+ sound"; }\ndev_check "the files are the project\'s" fine')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "OK     the files are the project's (17 files; sound)\nfaults=0\n")

    def test_a_finding_makes_it_a_fault_and_is_shown_under_the_line(self):
        res = self.check('bad() { echo "+ 17 files"; echo "/usr/local/bin/spectranox is not the project\'s"; }\n'
                         'dev_check "the files are the project\'s" bad\ndev_check "another" bad')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "FAULT  the files are the project's\n         /usr/local/bin/spectranox is not the project's\n"
                                     "FAULT  another\n         /usr/local/bin/spectranox is not the project's\nfaults=2\n")

    def test_a_check_that_could_not_be_made_is_a_fault_too(self):
        res = self.check('broken() { return 1; }\nloud() { echo "it broke" >&2; return 3; }\n'
                         'dev_check "one" broken\ndev_check "two" loud')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout, "FAULT  one\n         (this could not be looked at)\nFAULT  two\n         it broke\nfaults=2\n")

    def test_a_long_list_of_findings_is_cut_with_a_count(self):
        res = self.check('many() { seq 1 45 | sed "s/^/finding /"; }\ndev_check "many" many')
        lines = res.stdout.splitlines()
        self.assertEqual(lines[0], "FAULT  many")
        self.assertEqual(len(lines), 1 + 30 + 1 + 1)
        self.assertEqual(lines[31], "         ... and 15 more")


# --------------------------------------------------------------------------
# 6. Whole runs on a made-up image: the stop, the tidying, the check
# --------------------------------------------------------------------------
def make_initramfs(path):
    """A small initramfs that the patch's checks can read: live-boot, the kernel's modules, the loading animation."""
    work = Path(tempfile.mkdtemp(prefix="dev-initrd-"))
    try:
        for rel in ("init", "scripts/live", "usr/lib/live/boot/9990-main.sh", "usr/share/plymouth/themes/spectranox/spectranox.script",
                    "usr/share/plymouth/themes/spectranox/ring.png", f"usr/lib/modules/{KVER}/kernel/one.ko"):
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            (work / rel).write_text("x\n", encoding="utf-8")
        names = subprocess.run("find . -mindepth 1 | LC_ALL=C sort", shell=True, cwd=work, capture_output=True, check=True).stdout
        archive = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], input=names, cwd=work, capture_output=True, check=True).stdout
        Path(path).write_bytes(subprocess.run(["zstd", "-q", "-c"], input=archive, capture_output=True, check=True).stdout)
    finally:
        shutil.rmtree(work, True)


def make_image(base, packages=("base-files", "tool-one")):
    """A made-up image file with a system inside it. Returns (iso, the system's folder, the image's files)."""
    base = Path(base)
    root = system_root(base / "system", packages=packages, held=(), removed=())
    tree = image_files(base / "image-files")
    make_initramfs(tree / "live/initrd.img")
    subprocess.run(["mksquashfs", root.as_posix(), (tree / "live/filesystem.squashfs").as_posix(), "-quiet", "-noappend", "-comp", "gzip"],
                   check=True, capture_output=True)
    digest = hashlib.sha256((tree / "live/filesystem.squashfs").read_bytes()).hexdigest()
    (tree / "sha256sum.txt").write_text(f"{digest}  ./live/filesystem.squashfs\n", encoding="utf-8")
    iso = base / "last-image.iso"
    subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-R", "-V", "MADEUP", "-o", iso.as_posix(), tree.as_posix()],
                   check=True, capture_output=True)
    return iso, root, tree


class WholeRunCase(unittest.TestCase):
    """A made-up image and a made-up project around the real scripts, on a file system that can carry an overlay."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dev-test-", dir=overlay_folder()))
        self.addCleanup(self.tidy)
        self.iso, self.system, self.image = make_image(self.tmp)
        self.work = self.tmp / "work"
        self.out = self.tmp / "out"
        self.lists = scratch_lists(self.tmp, ["base-files"])
        # The real space-guard.sh, except that it does not trim the real work volume.
        (self.tmp / "security").mkdir()
        (self.tmp / "security/space-guard.sh").write_text(read_lf(SECURITY / "space-guard.sh") + "\ntrim_work() { :; }\n",
                                                          encoding="utf-8", newline="\n")
        for name in ("guard.json", "control.json"):
            shutil.copy(SECURITY / name, self.tmp / "security" / name)
        # Of the project's programs only what the script asks for before it starts: these runs end before they are copied.
        (self.tmp / "llm").mkdir()
        for name in ("spectranox-protocol.py", "spectranox_doomsday.py", "spectranox_guard.py"):
            shutil.copy(HERE / name, self.tmp / "llm" / name)
        (self.tmp / "live-build").mkdir()

    def tidy(self):
        mounted = [line.split()[1] for line in Path("/proc/mounts").read_text().splitlines() if f" {self.tmp}/" in line]
        self.assertEqual(mounted, [], "never delete through a mount")
        shutil.rmtree(self.tmp, True)

    def env(self, **more):
        env = project_env(SECURITY=(self.tmp / "security").as_posix(), LLM_DIR=(self.tmp / "llm").as_posix(),
                          LB_DIR=(self.tmp / "live-build").as_posix(), SPECTRANOX_DEV_WORK=self.work.as_posix(),
                          SPECTRANOX_DEV_TEST_KEYS=(self.tmp / "test-keys").as_posix(),
                          SPECTRANOX_HOST_PROBE=self.tmp.as_posix(), SPECTRANOX_MIN_FREE_MB="1", **self.lists)
        env.update(more)
        return env

    def run_tool(self, *args, **env):
        return subprocess.run(["bash", DEV.as_posix(), *args], capture_output=True, text=True, timeout=900, env=self.env(**env))

    def assert_nothing_is_left(self, work=None):
        work = work or self.work
        mounts = Path("/proc/mounts").read_text()
        self.assertNotIn(f" {self.tmp}/", mounts, "nothing of the run is mounted")
        self.assertEqual(subprocess.run(["losetup", "-j", self.iso.as_posix()], capture_output=True, text=True).stdout, "",
                         "the image is no longer held by a loop device: the run's mount namespace is gone")
        alive = subprocess.run(["ps", "-eo", "pid,args"], capture_output=True, text=True).stdout
        self.assertEqual([l for l in alive.splitlines() if work.as_posix() in l and "<defunct>" not in l], [],
                         "no process of the run is alive")
        self.assertTrue(stat.S_ISCHR(os.stat("/dev/null").st_mode), "/dev of the container, which was bound inside the system, is whole")
        self.assertGreater(len(os.listdir("/dev")), 10)


@unittest.skipUnless(can_run_whole(), WHOLE_RUN_REASON)
class TheRunStopsAndTidiesTests(WholeRunCase):

    def test_a_package_the_lists_ask_for_and_the_image_lacks_stops_the_run_and_names_it(self):
        self.lists = scratch_lists(self.tmp, ["base-files", "not-in-the-image", "nor-this-one"])
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix())
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("ERROR: the build lists ask for packages that the last image does not have (2): nor-this-one not-in-the-image",
                      res.stdout)
        self.assertIn("This script installs and removes no package", res.stdout)
        self.assertIn("SPECTRANOX_DEV_WITHOUT_PACKAGES=1", res.stdout)
        last = res.stderr.strip().splitlines()[-1]
        self.assertRegex(last, r"^make-dev-disk\.sh: NOT MADE, nothing in \S+ was changed\. It stopped in step 2 \(The packages the "
                               r"build lists ask for: held against the image, none installed\): the build lists ask for packages "
                               r"that the last image does not have \(2\): nor-this-one not-in-the-image *\. The log: \S+/out/make-dev-disk\.failed\.log$")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["make-dev-disk.failed.log"])
        self.assertIn("not-in-the-image", (self.out / "make-dev-disk.failed.log").read_text(encoding="utf-8"))
        self.assertFalse(self.work.exists(), "the work folder is gone")
        self.assert_nothing_is_left()

    def test_a_package_that_is_ruled_out_and_installed_stops_it_too(self):
        self.lists = scratch_lists(self.tmp, ["base-files"], ruled_out=["tool-one"])
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix())
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("ERROR: the last image has packages installed that live-build/apt rules out: tool-one", res.stdout)
        self.assertIn("It stopped in step 2", res.stderr)
        self.assert_nothing_is_left()

    def test_a_failure_inside_the_system_leaves_nothing_mounted_and_no_earlier_result_changed(self):
        # The made-up system has no update-initramfs, so step 4 fails while /proc, /sys, /dev and two
        # tmpfs are mounted inside the system and the system itself is an overlay over the image.
        self.out.mkdir()
        for name in ("changes.img", "boot.iso", "manifest.txt"):
            (self.out / name).write_text(f"the earlier {name}\n", encoding="utf-8")
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix())
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("=== [test media 4/9]", res.stdout)
        self.assertIn("[boot animation] installed:", res.stdout, "the project's loading animation went into the overlay")
        self.assertIn("[rules] /boot: every file in it is a file of its own", res.stdout, "the step before it ran inside the overlay")
        self.assertIn("ERROR: update-initramfs failed:", res.stdout)
        self.assertNotIn("=== [test media 5/9]", res.stdout)
        last = res.stderr.strip().splitlines()[-1]
        self.assertIn("NOT MADE, nothing in", last)
        self.assertIn("It stopped in step 4 (", last)
        self.assertIn("update-initramfs failed", last)
        self.assertIn("The log: " + (self.out / "make-dev-disk.failed.log").as_posix(), last)
        for name in ("changes.img", "boot.iso", "manifest.txt"):
            self.assertEqual((self.out / name).read_text(encoding="utf-8"), f"the earlier {name}\n")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["boot.iso", "changes.img", "make-dev-disk.failed.log", "manifest.txt"])
        self.assertFalse(self.work.exists(), "the work folder is gone")
        self.assert_nothing_is_left()
        # The image was only read.
        self.assertEqual(subprocess.run(["xorriso", "-indev", self.iso.as_posix(), "-find", "/live", "-name", "filesystem.squashfs"],
                                        capture_output=True, text=True).stdout.strip(), "'/live/filesystem.squashfs'")
        # And the next run starts clean: nothing holds the lock or the folder.
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix())
        self.assertIn("It stopped in step 4 (", res.stderr)
        self.assertNotIn("another run", res.stderr + res.stdout)
        self.assert_nothing_is_left()

    def test_the_work_folder_can_be_kept_to_look_at_a_failure_with_nothing_mounted_in_it(self):
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix(), SPECTRANOX_DEV_KEEP_WORK="1")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the work folder is kept, as asked", res.stderr)
        self.assertTrue((self.work / "disk/rw").is_dir(), "what the run had changed so far is there to look at")
        self.assertTrue((self.work / "disk/rw/etc/apt/preferences.d").is_dir())
        self.assertEqual((self.work / "disk/rw/usr/share/plymouth/themes/spectranox/spectranox.script").read_text(encoding="utf-8"),
                         read_lf(LB / "boot-animation/theme/spectranox.script"), "the animation's script, from the project")
        self.assertTrue((self.work / "run.log").is_file())
        self.assert_nothing_is_left()
        self.assertEqual(os.listdir(self.work / "squashfs-root"), [], "the folder the system was mounted on is empty again")

    def test_with_the_packages_switch_the_run_goes_on_and_says_what_differs(self):
        self.lists = scratch_lists(self.tmp, ["base-files", "not-in-the-image"])
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix(), SPECTRANOX_DEV_WITHOUT_PACKAGES="1")
        self.assertIn("NOT THE SYSTEM THE LISTS DESCRIBE; made all the same, as asked", res.stdout)
        self.assertIn("asked by the lists and not in the image: not-in-the-image", res.stdout)
        self.assertIn("=== [test media 4/9]", res.stdout, "it went on past the packages")
        self.assert_nothing_is_left()

    def test_one_run_at_a_time(self):
        self.work.parent.mkdir(exist_ok=True)
        holder = subprocess.Popen(["flock", "-n", self.work.as_posix() + ".lock", "sleep", "30"])
        try:
            for _ in range(50):
                if Path(self.work.as_posix() + ".lock").exists():
                    break
                subprocess.run(["sleep", "0.1"])
            res = self.run_tool(self.iso.as_posix(), self.out.as_posix())
        finally:
            holder.kill()
            holder.wait()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("another run of make-dev-disk.sh is at work", res.stderr)
        self.assertFalse(self.work.exists())
        self.assertEqual(list(self.out.iterdir()), [], "nothing was written")

    def test_before_anything_is_opened(self):
        res = self.run_tool((self.tmp / "no-such.iso").as_posix(), self.out.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the image to build on was not found", res.stderr)
        self.assertFalse(self.out.exists())
        res = self.run_tool("--real-guard", "--keys", (self.tmp / "no-keys").as_posix(), self.iso.as_posix(), self.out.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the vendor key guard-private.pem is not in", res.stderr)
        self.assertFalse(self.out.exists())
        res = self.run_tool(self.iso.as_posix(), (self.work / "out-inside").as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("must not lie in one another", res.stderr)
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix(), SPECTRANOX_DEV_TEST_KEYS="/build/keys")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("the test key may not lie in the vendor's key folder", res.stderr)
        (self.tmp / "llm/spectranox_guard.py").unlink()
        res = self.run_tool(self.iso.as_posix(), self.out.as_posix())
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("ERROR: missing", res.stderr)
        self.assertFalse(self.work.exists())
        self.assert_nothing_is_left()


@unittest.skipUnless(can_run_whole(), WHOLE_RUN_REASON)
class TheCheckFindsWhatIsWrongTests(WholeRunCase):
    """--check on media put together by hand over the made-up image: the home screen and the
    programs are installed by the patch's own functions, so they are the project's files."""

    def setUp(self):
        super().setUp()
        self.out.mkdir()
        self.stage = self.tmp / "disk"
        (self.stage / "rw/boot").mkdir(parents=True)
        (self.stage / "work").mkdir()
        (self.stage / "persistence.conf").write_text("/ union\n", encoding="utf-8")
        shutil.copy(self.image / "live/initrd.img", self.stage / f"rw/boot/initrd.img-{KVER}")
        parts = self.tmp / "parts-work"
        parts.mkdir()
        (self.stage / "rw/usr/share/plymouth").mkdir(parents=True)
        res = lib(DEV, f'dev_load_patch "{parts.as_posix()}"\nSQ="{self.stage.as_posix()}/rw"\nWORK="{parts.as_posix()}"\n'
                       'bash "${SCRIPTS}/apply-boot-animation.sh" "$SQ" "$BOOT_ANIMATION" >/dev/null\n'
                       'bash "${SCRIPTS}/install-plymouth-boot-sync.sh" "$SQ" >/dev/null\n'
                       'install_home_screen >/dev/null\ninstall_programs >/dev/null')
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.write_disk()
        self.write_manifest()
        self.write_boot_disc()

    def write_disk(self):
        res = lib(DEV, f'dev_make_image "{self.stage.as_posix()}" "{self.out.as_posix()}/changes.img" 4')
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def write_manifest(self, size=None, read=()):
        squashfs = self.image / "live/filesystem.squashfs"
        body = (f'dev_list_tree "{self.stage.as_posix()}" "{self.system.as_posix()}" "{OS_DIR.as_posix()}" > "{self.tmp.as_posix()}/list.tsv"\n'
                f'dev_format_changes "{self.tmp.as_posix()}/list.tsv"')
        res = lib(DEV, body)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.listing = res.stdout
        (self.out / "manifest.txt").write_text(
            "Spectranox OS test media (put together by a test)\nmade: by a test\n"
            f"system inside: /live/filesystem.squashfs, {size or squashfs.stat().st_size} bytes\n"
            f"system inside SHA-256: {hashlib.sha256(squashfs.read_bytes()).hexdigest()} (as the image's own sha256sum.txt lists it)\n"
            "guard: none\nkernel options added: none\n\n"
            "--- what is on the changes disk, under rw/ (the system's own paths) ---\nstate, kind, mode, owner, size, path\n"
            + self.listing + "\n--- the project files this run read (SHA-256, path) ---\n"
            + "".join(f"{digest}  {rel}\n" for digest, rel in read), encoding="utf-8", newline="\n")

    def write_boot_disc(self):
        tree = self.tmp / "disc-files"
        body = (f'dev_boot_files disc "{self.image.as_posix()}" "" "{self.stage.as_posix()}/rw/boot/initrd.img-{KVER}" "" "{tree.as_posix()}" >/dev/null\n'
                f'dev_make_boot_disc "{tree.as_posix()}" "{self.out.as_posix()}/boot.iso"')
        res = subprocess.run(["unshare", "--mount", "--propagation", "private", "bash", "-c",
                              f'set -euo pipefail\nsource "{DEV.as_posix()}"\n{body}\n'],
                             capture_output=True, text=True, timeout=600, env=project_env())
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)

    def check(self, **env):
        full = project_env(SPECTRANOX_DEV_CHECK_WORK=(self.tmp / "check-work").as_posix(), **self.lists)
        full.update(env)
        res = subprocess.run(["bash", DEV.as_posix(), "--check", self.out.as_posix(), self.iso.as_posix()],
                             capture_output=True, text=True, timeout=900, env=full)
        lines = {}
        current = None
        for line in res.stdout.splitlines():
            m = re.match(r"^(OK|FAULT)  +(.*)$", line)
            if m:
                current = m.group(2)
                lines[current] = [m.group(1)]
            elif current and line.startswith("         "):
                lines[current].append(line.strip())
        self.assertFalse((self.tmp / "check-work").exists(), "the check's folder is gone")
        self.assert_nothing_is_left(self.tmp / "check-work")
        return res, lines

    def result(self, lines, start):
        found = [(what, got) for what, got in lines.items() if what.startswith(start)]
        self.assertEqual(len(found), 1, f"one line that starts with: {start}\n" + "\n".join(lines))
        return found[0][1]

    AI = "the AI command, its parts and the protocol command are the project's files"
    ANIMATION = "the loading animation is the project's"
    HOME = "the home screen is the project's"
    LISTED = "changes.img holds what manifest.txt lists, entry for entry"
    COPIES = "every project file that went onto the disk is still the same in the project"

    def test_media_that_are_what_the_project_is_pass_the_checks_a_made_up_system_can_pass(self):
        res, lines = self.check()
        for start in ('changes.img is a sound ext4 file system labelled "persistence"',
                      "changes.img is laid out as live-boot expects it", "the image is the one the media were made on",
                      self.LISTED, "every package the build lists ask for is installed",
                      "the system holds the kernel the image boots, and no other", self.ANIMATION, self.HOME, self.AI, self.COPIES,
                      "the system has no ordinary account", "the kernel's files in /boot are files of their own",
                      "boot.iso starts the image's kernel with the initramfs of the system"):
            with self.subTest(check=start):
                self.assertEqual(self.result(lines, start)[0], "OK", "\n".join(self.result(lines, start)))
        self.assertRegex(res.stdout, r"(?m)^OK     the AI command, its parts and the protocol command are the project's files \(26 files; ")
        # A made-up system has no guard, so that check finds a fault, and the status says so.
        self.assertEqual(self.result(lines, "the guard's signed manifest verifies")[0], "FAULT")
        self.assertEqual(res.returncode, 1)
        self.assertRegex(res.stdout, r"(?m)^\d+ of the checks found a fault\.$")
        self.assertEqual(len(lines), 20, "one line a check:\n" + "\n".join(lines))

    def test_a_file_that_was_changed_on_the_disk_is_found(self):
        target = self.stage / "rw/usr/local/bin/spectranox"
        with open(target, "a", encoding="utf-8") as fh:
            fh.write("\n# changed on the disk, not in the project\n")
        self.write_disk()
        res, lines = self.check()
        self.assertEqual(res.returncode, 1)
        ai = self.result(lines, self.AI)
        self.assertEqual(ai[0], "FAULT")
        self.assertIn("/usr/local/bin/spectranox in the system is not the project's spectranox-cli.py", ai)
        self.assertEqual(len(ai), 2, "that file and no other")
        listed = self.result(lines, self.LISTED)
        self.assertEqual(listed[0], "FAULT")
        self.assertTrue(any("/usr/local/bin/spectranox" in line for line in listed), "\n".join(listed))
        self.assertEqual(self.result(lines, self.HOME)[0], "OK", "the home screen was not touched")

    def test_a_file_that_was_taken_off_the_disk_is_found(self):
        (self.stage / "rw/usr/local/share/spectranox-shell/shell.py").unlink()
        self.write_disk()
        res, lines = self.check()
        home = self.result(lines, self.HOME)
        self.assertEqual(home[0], "FAULT")
        self.assertIn("/usr/local/share/spectranox-shell/shell.py is not the project's spectranox-shell.py", home)
        self.assertEqual(self.result(lines, self.AI)[0], "OK")
        self.assertEqual(self.result(lines, self.ANIMATION)[0], "OK")

    def test_a_loading_animation_that_is_not_the_project_s_is_found(self):
        theme = self.stage / "rw/usr/share/plymouth/themes/spectranox"
        (theme / "ring.png").write_bytes(b"another picture")
        (theme / "shield.png").unlink()
        (theme / "frames").mkdir()
        (theme / "frames/boot-0001.png").write_bytes(b"a picture of the earlier animation")
        self.write_disk()
        res, lines = self.check()
        animation = self.result(lines, self.ANIMATION)
        self.assertEqual(animation[0], "FAULT")
        for finding in ("/usr/share/plymouth/themes/spectranox/ring.png is not the project's ring.png",
                        "/usr/share/plymouth/themes/spectranox/shield.png is not the project's shield.png",
                        "/usr/share/plymouth/themes/spectranox/frames is not in the project's animation",
                        "/usr/share/plymouth/themes/spectranox/frames/boot-0001.png is not in the project's animation"):
            self.assertIn(finding, animation)
        self.assertEqual(len(animation), 5, "\n".join(animation))
        self.assertEqual(self.result(lines, self.HOME)[0], "OK")

    def test_a_project_that_changed_since_is_found(self):
        llm = self.tmp / "project-now"
        shutil.copytree(HERE, llm, ignore=shutil.ignore_patterns("__pycache__", "desktop-adapter*", "*.png", "*.jsonl"))
        with open(llm / "spectranox-cli.py", "a", encoding="utf-8") as fh:
            fh.write("\n# changed in the project after the media were made\n")
        res, lines = self.check(LLM_DIR=llm.as_posix())
        copies = self.result(lines, self.COPIES)
        self.assertEqual(copies[0], "FAULT")
        self.assertIn("/usr/local/bin/spectranox was made from llm/spectranox-cli.py, which has changed in the project since: "
                      "make the media again", copies)
        self.assertEqual(len(copies), 2)
        self.assertEqual(self.result(lines, self.AI)[0], "FAULT")
        self.assertEqual(self.result(lines, self.LISTED)[0], "OK", "the disk itself is as it was written")

    def test_a_script_that_changed_since_is_named_in_a_note(self):
        def digest(path):
            return hashlib.sha256(Path(path).read_bytes()).hexdigest()
        same = [(digest(SCRIPTS / "apply-home-ui.sh"), "live-build/scripts/apply-home-ui.sh"),
                (digest(SECURITY / "guard.json"), "live-build/security/guard.json"),
                (digest(self.lists["OS_CONFIG_FILE"]), "os-config.env"),
                (digest(Path(self.lists["LISTS_DIR"]) / "spectranox-default.list.chroot"), "live-build/package-lists/spectranox-default.list.chroot"),
                # read by the run's copy of the project, but nothing the run works with
                ("0" * 64, "llm/test_something.py"), ("0" * 64, "live-build/home-ui/activation/shield.png"),
                ("0" * 64, "live-build/scripts/build-iso.sh"), ("0" * 64, "live-build/security/firebase-rules.json")]
        self.write_manifest(read=same)
        res, lines = self.check()
        self.assertNotIn("NOTE", res.stdout, "nothing the run worked with has changed")
        faults_before = res.returncode, len([1 for got in lines.values() if got[0] == "FAULT"])
        self.write_manifest(read=same + [("3" * 64, "live-build/package-lists/a-list-that-is-gone.list.chroot"),
                                         ("1" * 64, "live-build/scripts/install-plymouth-boot-sync.sh"),
                                         ("2" * 64, "live-build/security/control.json")])
        res, lines = self.check()
        self.assertRegex(res.stdout, r"(?m)^NOTE   3 of the scripts, settings and lists the run worked with have changed in the project since:\n"
                                     r"         live-build/package-lists/a-list-that-is-gone\.list\.chroot\n"
                                     r"         live-build/scripts/install-plymouth-boot-sync\.sh\n"
                                     r"         live-build/security/control\.json\n"
                                     r"       What they put into the system may be different now\. To test the project as it is, make the media again\.$")
        self.assertEqual((res.returncode, len([1 for got in lines.values() if got[0] == "FAULT"])), faults_before,
                         "a note is not a fault")

    def test_a_disk_with_another_label_or_another_image_is_found(self):
        subprocess.run(["tune2fs", "-L", "other", (self.out / "changes.img").as_posix()], check=True, capture_output=True)
        res, lines = self.check()
        label = self.result(lines, "changes.img is a sound ext4 file system labelled")
        self.assertEqual(label[0], "FAULT")
        self.assertIn("its label is 'other', not 'persistence': live-boot would not find it", label)
        subprocess.run(["tune2fs", "-L", "persistence", (self.out / "changes.img").as_posix()], check=True, capture_output=True)
        self.write_manifest(size=12345)
        res, lines = self.check()
        base = self.result(lines, "the image is the one the media were made on")
        self.assertEqual(base[0], "FAULT")
        self.assertTrue(any("a changes disk belongs to the image it was made on" in line for line in base))

    def test_a_boot_disc_that_starts_another_initramfs_is_found(self):
        (self.stage / f"rw/boot/initrd.img-{KVER}").write_bytes((self.image / "live/initrd.img").read_bytes() + b"\0" * 512)
        self.write_disk()
        self.write_manifest()
        res, lines = self.check()
        disc = self.result(lines, "boot.iso starts the image's kernel with the initramfs of the system")
        self.assertEqual(disc[0], "FAULT")
        self.assertIn(f"/initrd.img on it is not the system's /boot/initrd.img-{KVER} (the initramfs the run built)", disc)

    def test_media_that_are_not_whole_are_not_checked_further(self):
        (self.out / "boot.iso").unlink()
        res, lines = self.check()
        self.assertEqual(res.returncode, 1)
        self.assertEqual(self.result(lines, "boot.iso is in the folder")[0], "FAULT")
        self.assertIn("The media are not whole: nothing more can be checked.", res.stdout)
        self.assertEqual(len(lines), 1)


@unittest.skipUnless(can_run_whole(), WHOLE_RUN_REASON)
class TheResultsReachTheFolderWholeTests(WholeRunCase):
    """How the caller's part starts the run, tidies after it and puts its results in place. The
    run inside the mount namespace is a stand-in here (the real one needs a whole system)."""

    MARK = "# Read as a library (the tests do): the functions above, and nothing else. Run as a script,"

    def stand_in(self, body):
        text = read_lf(DEV)
        self.assertEqual(text.count(self.MARK), 1)
        script = self.tmp / "make-dev-disk.sh"
        script.write_text(text.replace(self.MARK, "dev_build_inner() {\n" + body + "\n}\n\n" + self.MARK),
                          encoding="utf-8", newline="\n")
        return script

    def run_stand_in(self, body, **env):
        script = self.stand_in(body)
        return subprocess.run(["bash", script.as_posix(), self.iso.as_posix(), self.out.as_posix()],
                              capture_output=True, text=True, timeout=600, env=self.env(**env))

    WRITES = ('readlink /proc/self/ns/mnt > "${DEV_WORK}/ns"\n'
              'echo "inside $(cat "${DEV_WORK}/ns") outside ${DEV_OUTER_NS}"\n'
              'mkdir -p "${DEV_WORK}/out" "${DEV_WORK}/m"\n')

    def earlier_result(self):
        self.out.mkdir(exist_ok=True)
        for name in ("changes.img", "boot.iso", "manifest.txt"):
            (self.out / name).write_text(f"the earlier {name}\n", encoding="utf-8")
        (self.out / "make-dev-disk.failed.log").write_text("the log of an earlier failure\n", encoding="utf-8")

    def test_a_finished_run_s_three_files_take_the_place_of_the_earlier_ones(self):
        self.earlier_result()
        res = self.run_stand_in(self.WRITES + 'for f in changes.img boot.iso manifest.txt; do echo "the new $f" > "${DEV_WORK}/out/$f"; done\n'
                                              'echo "it was given: $*"')
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        for name in ("changes.img", "boot.iso", "manifest.txt"):
            self.assertEqual((self.out / name).read_text(encoding="utf-8"), f"the new {name}\n")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["boot.iso", "changes.img", "manifest.txt"],
                         "the log of the earlier failure goes, and no half-written name stays")
        self.assertIn("=== The test media are written: " + self.out.as_posix(), res.stdout)
        self.assertRegex(res.stdout, r"check them:  bash \S+/make-dev-disk\.sh --check " + re.escape(self.out.as_posix()) + " "
                                     + re.escape(self.iso.as_posix()))
        self.assertFalse(self.work.exists(), "the work folder is gone")
        # The run was in a mount namespace of its own, and was told the image and nothing about where the results go.
        inside, outside = re.search(r"inside (mnt:\[\d+\]) outside (mnt:\[\d+\])", res.stdout).groups()
        self.assertNotEqual(inside, outside)
        self.assertEqual(outside, os.readlink("/proc/self/ns/mnt"))
        self.assertIn(f"it was given: {self.iso.as_posix()}\n", res.stdout)
        self.assert_nothing_is_left()

    def test_a_run_that_fails_after_it_wrote_some_of_them_changes_nothing_in_the_folder(self):
        self.earlier_result()
        res = self.run_stand_in(self.WRITES + 'echo "the new changes.img" > "${DEV_WORK}/out/changes.img"\n'
                                              'echo "the new boot.iso" > "${DEV_WORK}/out/boot.iso"\n'
                                              'echo "3 (a made-up step)" > "${DEV_WORK}/step"\n'
                                              'echo "ERROR: the third file could not be written" >&2\nexit 7')
        self.assertEqual(res.returncode, 7, res.stdout)
        for name in ("changes.img", "boot.iso", "manifest.txt"):
            self.assertEqual((self.out / name).read_text(encoding="utf-8"), f"the earlier {name}\n")
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["boot.iso", "changes.img", "make-dev-disk.failed.log", "manifest.txt"])
        self.assertIn("ERROR: the third file could not be written", (self.out / "make-dev-disk.failed.log").read_text(encoding="utf-8"))
        self.assertEqual(res.stderr.strip().splitlines()[-1],
                         f"make-dev-disk.sh: NOT MADE, nothing in {self.out.as_posix()} was changed. It stopped in step 3 (a made-up step): "
                         f"the third file could not be written. The log: {self.out.as_posix()}/make-dev-disk.failed.log")
        self.assertFalse(self.work.exists())
        self.assert_nothing_is_left()

    def test_a_run_that_ends_well_without_all_three_is_a_failure(self):
        self.earlier_result()
        res = self.run_stand_in(self.WRITES + 'echo "the new changes.img" > "${DEV_WORK}/out/changes.img"\n: > "${DEV_WORK}/out/boot.iso"')
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("the run ended without writing boot.iso", res.stderr)
        self.assertIn("NOT MADE, nothing in", res.stderr)
        for name in ("changes.img", "boot.iso", "manifest.txt"):
            self.assertEqual((self.out / name).read_text(encoding="utf-8"), f"the earlier {name}\n")

    def test_what_a_run_leaves_mounted_and_running_is_gone_before_its_folder_is_deleted(self):
        # A run that is cut off does not tidy: it leaves a tmpfs, the container's /dev bound inside its
        # folder, and a process of its own alive. The mounts are in its own namespace, which goes when
        # its last process is ended; only then is the folder deleted, and /dev is not deleted with it.
        body = self.WRITES + ('mount -t tmpfs tmpfs "${DEV_WORK}/m"\necho inside-the-tmpfs > "${DEV_WORK}/m/file"\n'
                              'mkdir -p "${DEV_WORK}/dev"\nmount --bind /dev "${DEV_WORK}/dev"\n'
                              'grep -c " ${DEV_WORK}/" /proc/self/mounts | sed "s/^/mounted inside: /"\n'
                              'setsid sleep 600 > /dev/null 2>&1 &\necho "left alive: $!"\n'
                              'echo "ERROR: cut off" >&2\nkill -9 $$')
        before = sorted(os.listdir("/dev"))
        # What the run leaves alive becomes this test's child when the run is gone, so that it can be
        # collected here once it has been ended (the container's first process collects nothing).
        libc = ctypes.CDLL(None)
        libc.prctl(36, 1, 0, 0, 0)                   # PR_SET_CHILD_SUBREAPER
        try:
            res = self.run_stand_in(body)
        finally:
            libc.prctl(36, 0, 0, 0, 0)
        self.assertNotEqual(res.returncode, 0, res.stdout)
        self.assertIn("mounted inside: 2", res.stdout)
        pid = int(re.search(r"left alive: (\d+)", res.stdout).group(1))
        state = "gone"
        if os.path.exists(f"/proc/{pid}/stat"):
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        self.assertIn(state, ("Z", "gone"), "the process the run left alive was ended")
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        self.assertFalse(os.path.exists(f"/proc/{pid}"))
        self.assertFalse(self.work.exists(), "the work folder is gone")
        self.assertEqual(sorted(os.listdir("/dev")), before, "nothing of /dev was deleted through the mount")
        self.assertIn("NOT MADE", res.stderr)
        self.assert_nothing_is_left()

    def test_the_run_inside_is_never_told_where_the_results_go(self):
        text = read_lf(DEV)
        inner = text[text.index("dev_build_inner() {"):text.index("# --- the check ---")]
        self.assertIn('--inner-build "$base" >> "$log" 2>&1 9>&- &', text)
        self.assertIn('DEV_OUT="${WORK}/out"', inner)
        for word in ("$out", "${out}", "OUT_DIR", "dirname"):
            with self.subTest(word=word):
                self.assertNotIn(word, inner)
        outer = function_text(text, "dev_build_outer")
        self.assertLess(outer.index('mv -f "${DEV_WORK}/out/${f}" "${out}/.${f}.new"'), outer.index('mv -f "${out}/.${f}.new" "${out}/${f}"'))
        self.assertLess(outer.index("dev_reap_namespace"), outer.index('dev_clear_folder "$DEV_WORK" && rmdir "$DEV_WORK"'),
                        "the folder is deleted only after the run's namespace is gone")


# --------------------------------------------------------------------------
# 7. A real result, when one is named
# --------------------------------------------------------------------------
REAL_OUT = os.environ.get("SPECTRANOX_DEV_OUT", "")
REAL_BASE = os.environ.get("SPECTRANOX_DEV_BASE", "")


@unittest.skipUnless(REAL_OUT and REAL_BASE and can_run_whole(),
                     "set SPECTRANOX_DEV_OUT (a folder make-dev-disk.sh wrote) and SPECTRANOX_DEV_BASE (the image it was made on), "
                     "as root in the builder, to check a real result")
class ARealResultTests(unittest.TestCase):
    def test_every_check_passes(self):
        res = subprocess.run(["bash", DEV.as_posix(), "--check", REAL_OUT, REAL_BASE], capture_output=True, text=True,
                             timeout=1800, env=project_env())
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn("FAULT", res.stdout)
        self.assertEqual(len(re.findall(r"(?m)^OK     ", res.stdout)), 20, res.stdout)
        self.assertIn("Every check passed.", res.stdout)


if __name__ == "__main__":
    unittest.main()
