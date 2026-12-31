#!/usr/bin/env python3
"""Updates of the image never stop to ask about a package's settings file, nor fail
(live-build/scripts/package_settings.py).

With real dpkg, in small systems of their own under /tmp: the eleven configuration files
the image of 2026-12-23 changed or deleted, each as its package installs it and as the
build leaves it. Without the rules, an update that brings a new version of them stops at
dpkg's question and fails (its input is closed, as in an update run by a program); with
them it goes through, Spectranox's settings stay, and so does what the owner changes.
Purge and reinstall, a package that drops a file, a second run, runs cut off half way,
dpkg's lock, another language and a package of two architectures are tried as well. So
are the holds on the three desktop artwork packages (real apt keeps them back and updates
the rest), the hold again at the first start of an installed system, and xrdp's key: out
of the image, made by each computer at its first start (both units read by systemd).

The same files in the real image, with the real packages and apt, are tried by
live-build/scripts/test-package-settings-update.sh.

Run in the builder container (Linux, root, dpkg):
    cd /workspace/llm && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_package_settings
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parent / "live-build" / "scripts"
HOOKS = HERE.parent / "live-build" / "overlay" / "hooks" / "live"
MODULE = SCRIPTS / "package_settings.py"
ON_LINUX = sys.platform.startswith("linux")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8")
STORE = "usr/lib/spectranox-os/package-versions"

sys.path.insert(0, str(SCRIPTS))
import package_settings  # noqa: E402


def have(cmd):
    return shutil.which(cmd) is not None


def write(path, data, mode=0o644):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8", newline="\n")
    path.chmod(mode)
    return path


def md5(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.md5(data).hexdigest()      # noqa: S324


MENU_V1 = ('<?xml version="1.0"?>\n<!DOCTYPE Menu PUBLIC "-//freedesktop//DTD Menu 1.0//EN" '
           '"http://www.freedesktop.org/standards/menu-spec/1.0/menu.dtd">\n<Menu>\n  <Name>Applications</Name>\n'
           '  <Layout>\n    <Menuname>Usual Applications</Menuname>\n    <Merge type="all"/>\n  </Layout>\n</Menu>\n')


def as_the_build_inserts_folders(text):
    """What apply-desktop-branding.sh (step 4) and then apply-hacker-terminal.sh do to a menu."""
    skills, ai = package_settings.MENU_SNIPPETS[1], package_settings.MENU_SNIPPETS[0]
    text = text.replace("<Name>Applications</Name>", "<Name>Applications</Name>" + skills, 1)
    marker = "<Directory>skillsuprise.directory</Directory>"
    idx = text.find("</Menu>", text.find(marker)) + len("</Menu>")
    return text[:idx] + ai + text[idx:]


# The packages of the eleven files: (package, {path: version 1 as the package ships it}).
FACE_V1 = b"<svg>the base system's avatar</svg>\n"
PACKAGES = {
    "earlyoom": {"etc/default/earlyoom": '# Default settings for earlyoom.\nEARLYOOM_ARGS="-r 3600"\n'},
    "kali-defaults": {"etc/skel/.zshrc": "# ~/.zshrc file for zsh interactive shells.\nPROMPT='%n@%m'\n"},
    "kali-themes": {"etc/skel/.face": FACE_V1,
                    "etc/default/grub.d/kali-themes.cfg": 'GRUB_GFXMODE="1280x720,auto"\nGRUB_THEME="/boot/grub/themes/kali/theme.txt"\n'},
    "tor": {"etc/tor/torrc": "## Configuration file for a typical Tor user\n#SocksPort 9050\n#ControlPort 9051\n"},
    "zsh-common": {"etc/zsh/zshenv": '# /etc/zsh/zshenv\nif [[ -z "$PATH" ]]\nthen\n\texport PATH="/usr/bin:/bin"\nfi\n'},
    "open-vm-tools-desktop": {"etc/xdg/autostart/vmware-user.desktop":
                              "[Desktop Entry]\nType=Application\nExec=/usr/bin/vmware-user-suid-wrapper\nName=VMware User Agent\nNoDisplay=true\n"},
    "tumbler-common": {"etc/xdg/tumbler/tumbler.rc":
                       "[GstThumbnailer]\nDisabled=false\nPriority=1\n\n[FontThumbnailer]\nDisabled=false\nPriority=1\n"},
    "cryptsetup-initramfs": {"etc/cryptsetup-initramfs/conf-hook": "#\n# Configuration file for the cryptroot initramfs hook.\n#\n\n#ASKPASS=y\n"},
    "kali-menu": {"etc/xdg/menus/applications-merged/kali-applications.menu": MENU_V1,
                  "etc/xdg/xdg-kali-purple/menus/applications-merged/kali-applications.menu": MENU_V1.replace("Usual", "Purple usual")},
}
# The two other desktop artwork packages (kali-themes is above): held with it.
ARTWORK = {
    "kali-desktop-base": {"usr/share/doc/kali-desktop-base/README": "the base system's desktop pictures, named\n"},
    "kali-themes-common": {"usr/share/doc/kali-themes-common/README": "the base system's theme files\n"},
}
# xrdp as far as its key goes: its settings file and the program that makes the key.
XRDP = {"etc/xrdp/xrdp.ini": "[Globals]\nport=3389\n", "usr/bin/xrdp-keygen": "#!/bin/sh\n# a stand-in\n"}
BUILD_KEY = "[keys]\npub_exp=0x01,0x00,0x01,0x00\n# made by xrdp's install script when the image was built\n"
SPECTRANOX_EARLYOOM = '# Spectranox OS earlyoom\nEARLYOOM_ARGS="-r 3600 -m 5 -s 10"\n'
SPECTRANOX_ZSHRC = "# Spectranox OS default zsh configuration\nPROMPT='%B%F{red}%n@%m%f%b%# '\n"
SPECTRANOX_FACE = b"\x89PNG\r\n\x1a\nthe Spectranox shield\x00\xff"
VMWARE_EXEC = 'Exec=/bin/sh -c "grep -qi vmware /sys/class/dmi/id/sys_vendor 2>/dev/null && exec /usr/bin/vmware-user"'


def version_two(rel, data):
    """What a newer version of the package brings: the same file with a change."""
    if isinstance(data, bytes):
        return data + b"<!-- version 2 -->\n"
    if rel.endswith(".menu"):
        return data.replace("    <Merge", "    <Menuname>Version 2</Menuname>\n    <Merge")
    return data + "# version 2 of this file\n"


@unittest.skipUnless(ON_LINUX and have("dpkg") and have("dpkg-deb") and have("dpkg-divert") and os.geteuid() == 0,
                     "needs dpkg as root (the builder)")
class DpkgRoot(unittest.TestCase):
    """A system of its own under /tmp with real dpkg, the eleven packages installed."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pkg-settings-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.roots = 0
        self.fresh_root()

    def fresh_root(self):
        """A new system, the eleven packages and the other two artwork packages at version 1 in it."""
        self.roots += 1
        self.root = self.tmp / f"root{self.roots}"
        for d in ("var/lib/dpkg/info", "var/lib/dpkg/updates", "var/lib/dpkg/triggers", "etc/dpkg/dpkg.cfg.d"):
            (self.root / d).mkdir(parents=True)
        for f in ("var/lib/dpkg/status", "var/lib/dpkg/available", "var/lib/dpkg/diversions"):
            write(self.root / f, "")
        self.dpkg(*[self.package(name, "1", files) for name, files in {**PACKAGES, **ARTWORK}.items()])

    # --- helpers -------------------------------------------------------------------------
    def package(self, name, version, files, conffiles=None, arch="all", extra=""):
        tree = self.tmp / f"{name}-{version}-{arch}"
        if tree.exists():
            shutil.rmtree(tree)
        for rel, data in files.items():
            write(tree / rel, data)
        write(tree / "DEBIAN/control", f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\n{extra}"
                                       "Maintainer: Test <test@example.test>\nDescription: a stand-in\n")
        listed = conffiles if conffiles is not None else ["/" + rel for rel in files if rel.startswith("etc/")]
        if listed:
            write(tree / "DEBIAN/conffiles", "".join(c + "\n" for c in listed))
        # As debhelper makes it: the md5 of every file but the configuration files.
        plain = {c.split()[-1].lstrip("/") for c in listed}
        write(tree / "DEBIAN/md5sums", "".join(f"{md5((tree / rel).read_bytes())}  {rel}\n"
                                               for rel in sorted(files) if rel not in plain))
        deb = self.tmp / f"{name}_{version}_{arch}.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(deb)], check=True, capture_output=True)
        return deb

    def dpkg(self, *debs, options=(), expect_ok=True):
        """dpkg with its input closed, as an update run by a program has it."""
        res = subprocess.run(["dpkg", "--root", str(self.root), *options, "-i", *map(str, debs)],
                             stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300,
                             env=dict(os.environ, LC_ALL="C"))
        if expect_ok:
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertNotIn("Configuration file", res.stdout + res.stderr, "an update must not stop to ask")
        return res

    def as_the_build_leaves_it(self):
        r = self.root
        write(r / "etc/default/earlyoom", SPECTRANOX_EARLYOOM)
        write(r / "etc/skel/.zshrc", SPECTRANOX_ZSHRC)
        write(r / "etc/skel/.face", SPECTRANOX_FACE)
        (r / "etc/default/grub.d/kali-themes.cfg").unlink()
        torrc = r / "etc/tor/torrc"
        torrc.write_text(torrc.read_text() + "ControlPort 9051\nCookieAuthentication 1\n")
        zshenv = r / "etc/zsh/zshenv"
        zshenv.write_text(zshenv.read_text() + "[ -r /etc/profile.d/spectranox-env.sh ] && . /etc/profile.d/spectranox-env.sh\n")
        vm = r / "etc/xdg/autostart/vmware-user.desktop"
        vm.write_text(re.sub(r"(?m)^Exec=.*$", VMWARE_EXEC.replace("\\", "\\\\"), vm.read_text()))
        tumbler = r / "etc/xdg/tumbler/tumbler.rc"
        tumbler.write_text(tumbler.read_text().replace("Disabled=false", "Disabled=true"))
        hook = r / "etc/cryptsetup-initramfs/conf-hook"
        hook.write_text(hook.read_text() + "CRYPTSETUP=y\n")
        for rel in PACKAGES["kali-menu"]:
            menu = r / rel
            menu.write_text(as_the_build_inserts_folders(menu.read_text()))
        self.built = {rel: (r / rel).read_bytes() for files in PACKAGES.values() for rel in files if (r / rel).exists()}

    def settle(self, env=None):
        res = subprocess.run([sys.executable, str(MODULE), str(self.root)], capture_output=True, text=True,
                             env=env or ENV, timeout=120)
        return res

    def hook(self):
        """The image's hook after a dpkg run (dpkg --root does not read the root's dpkg.cfg.d)."""
        res = subprocess.run([sys.executable, str(MODULE), "--after-dpkg", str(self.root)], capture_output=True,
                             text=True, env=ENV, timeout=120)
        self.assertEqual((res.returncode, res.stderr), (0, ""))

    def purge(self, *names):
        res = subprocess.run(["dpkg", "--root", str(self.root), "--purge", *names], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=120, env=dict(os.environ, LC_ALL="C"))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        return res

    def check(self):
        res = subprocess.run([sys.executable, str(MODULE), "--check", str(self.root)], capture_output=True, text=True,
                             env=ENV, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        return [line for line in res.stdout.splitlines() if line]

    def questions(self):
        """The check's lines about configuration files and links: what an update would stop
        at. (A plain "dpkg -i" of kali-themes, which these tests use for an update, takes its
        hold off, as dpkg does; the holds, the units and xrdp's key have tests of their own.)"""
        other = tuple(f"{name} is installed and not on hold" for name in package_settings.HELD) + (
            package_settings.HOLD_UNIT + " ", package_settings.KEY_UNIT + " ", package_settings.XRDP_KEY + " ",
            package_settings.CERT_UNIT + " ")
        return [line for line in self.check() if not line.startswith(other)]

    def run_module(self, *args, **env):
        return subprocess.run([sys.executable, str(MODULE), *args], capture_output=True, text=True, env=dict(ENV, **env),
                              timeout=120)

    def selection(self, name):
        """dpkg's selection and state of package NAME ("hold installed"); "" when dpkg does not know it."""
        return subprocess.run(["dpkg-query", "--admindir", str(self.root / "var/lib/dpkg"), "-W",
                               "-f", "${db:Status-Want} ${db:Status-Status}", name],
                              capture_output=True, text=True, env=dict(os.environ, LC_ALL="C")).stdout.strip()

    def set_selections(self, *pairs):
        """(package, selection) pairs, as apt-mark hold / unhold set them."""
        res = subprocess.run(["dpkg", "--root", str(self.root), "--set-selections"],
                             input="".join(f"{name} {sel}\n" for name, sel in pairs), capture_output=True, text=True,
                             env=dict(os.environ, LC_ALL="C"), timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)

    def holds(self):
        return {name: self.selection(name) for name in package_settings.HELD}

    def recorded(self, sys_path):
        found, inside = [], False
        for line in (self.root / "var/lib/dpkg/status").read_text().splitlines():
            if line.startswith("Conffiles:"):
                inside = True
            elif inside and line.startswith(" "):
                parts = line.split()
                if parts[0] == sys_path:
                    found.append(parts[1])
            else:
                inside = False
        return found

    def diversions(self):
        return subprocess.run(["dpkg-divert", "--root", str(self.root), "--list"], capture_output=True, text=True,
                              env=dict(os.environ, LC_ALL="C")).stdout

    def verify(self, *packages):
        res = subprocess.run(["dpkg", "--root", str(self.root), "--verify", *packages], capture_output=True, text=True,
                             env=dict(os.environ, LC_ALL="C"))
        return res.stdout

    def update_all(self, version="2", **kw):
        debs = []
        for name, files in PACKAGES.items():
            newer = {rel: version_two(rel, data) for rel, data in files.items()}
            if version == "3":
                newer = {rel: version_two(rel, data) for rel, data in newer.items()}
            debs.append(self.package(name, version, newer))
        return self.dpkg(*debs, **kw)

    def text(self, rel):
        return (self.root / rel).read_bytes()


class WithoutTheRulesTests(DpkgRoot):
    """What the image of 2026-12-23 does today: the update stops at the question."""

    def test_an_update_of_any_one_of_the_files_stops_at_the_question(self):
        self.as_the_build_leaves_it()
        self.assertEqual(len(self.questions()), 11, "\n".join(self.check()))
        self.assertEqual(sorted(set(self.check()) - set(self.questions())),
                         sorted([f"{name} is installed and not on hold: {package_settings.WHY_HELD}"
                                 for name in package_settings.HELD]
                                + [f"{package_settings.HOLD_UNIT} is missing, not as package_settings.py writes it, "
                                   "or not switched on: an installed system would update the artwork packages, "
                                   "and those updates fail"]))
        for name, files in PACKAGES.items():
            for rel in files:
                with self.subTest(rel=rel):
                    self.fresh_root()
                    self.as_the_build_leaves_it()
                    newer = dict(files, **{rel: version_two(rel, files[rel])})     # only this file changes
                    res = self.dpkg(self.package(name, "2", newer), expect_ok=False)
                    out = res.stdout + res.stderr
                    self.assertNotEqual(res.returncode, 0, out)
                    self.assertIn(f"Configuration file '/{rel}'", out)
                    self.assertIn("end of file on <standard input> at conffile prompt", out)
                    if rel.endswith("kali-themes.cfg"):
                        self.assertIn("Deleted locally since installation", out)


class UpdateTests(DpkgRoot):
    def setUp(self):
        super().setUp()
        self.as_the_build_leaves_it()
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.report = res.stdout

    def test_nothing_is_left_that_an_update_would_ask_about(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.verify(*PACKAGES), "", "dpkg finds every file as it recorded it")
        for name in ("earlyoom", "skel/.zshrc", "skel/.face", "tor/torrc", "zsh/zshenv", "vmware-user.desktop", "tumbler.rc"):
            self.assertRegex(self.report, re.escape(name) + r"[^\n]*: kept \(", name)
        self.assertIn("kali-themes.cfg: kept away", self.report)
        self.assertEqual(self.report.count("put back as the package has it"), 3)

    def test_an_update_goes_through_and_the_settings_stay(self):
        self.update_all()
        self.assertEqual(self.questions(), [])
        for rel in ("etc/default/earlyoom", "etc/skel/.zshrc", "etc/skel/.face", "etc/tor/torrc", "etc/zsh/zshenv",
                    "etc/xdg/autostart/vmware-user.desktop", "etc/xdg/tumbler/tumbler.rc"):
            self.assertEqual(self.text(rel), self.built[rel], f"{rel} stays as the build made it")
            pkg_v2 = next(version_two(rel, files[rel]) for files in PACKAGES.values() if rel in files)
            pkg_v2 = pkg_v2 if isinstance(pkg_v2, bytes) else pkg_v2.encode()
            self.assertEqual(self.text(f"{STORE}/{rel}"), pkg_v2, f"{rel}: the package's new version is kept beside it")
            self.assertEqual(self.recorded("/" + rel), [md5(pkg_v2)], f"{rel}: dpkg records the version it wrote")
        self.assertIn(b"ControlPort 9051\nCookieAuthentication 1\n", self.text("etc/tor/torrc"))
        self.assertFalse((self.root / "etc/default/grub.d/kali-themes.cfg").exists(), "GRUB never reads it again")
        self.assertIn(b"version 2", self.text(f"{STORE}/etc/default/grub.d/kali-themes.cfg"))
        for rel in ("etc/cryptsetup-initramfs/conf-hook", "etc/xdg/menus/applications-merged/kali-applications.menu"):
            files = next(f for f in PACKAGES.values() if rel in f)
            self.assertEqual(self.text(rel), version_two(rel, files[rel]).encode(), f"{rel}: the package's new version")
        self.assertEqual(self.verify(*PACKAGES), "")
        # And the update after that: dpkg's record is the package's own md5 again.
        self.update_all(version="3")
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])
        self.assertEqual(self.questions(), [])

    def test_a_reinstall_of_the_same_version_asks_nothing(self):
        self.dpkg(*[self.package(name, "1", files) for name, files in PACKAGES.items()])
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])
        self.assertEqual(self.text(f"{STORE}/etc/tor/torrc"), PACKAGES["tor"]["etc/tor/torrc"].encode(),
                         "the package's own text now lies beside it")
        self.assertEqual(self.questions(), [])

    def test_a_second_run_changes_nothing(self):
        before = {str(p): (p.stat().st_mtime_ns, p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        after = {str(p): (p.stat().st_mtime_ns, p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertEqual(res.stdout.count("already kept"), 8)

    def test_what_the_owner_changes_is_the_owners_and_nothing_is_asked(self):
        torrc = self.root / "etc/tor/torrc"
        torrc.write_text(torrc.read_text() + "Bridge obfs4 192.0.2.1:443\n")
        (self.root / "etc/xdg/autostart/vmware-user.desktop").unlink()        # the owner switches it off
        self.update_all()
        self.assertIn("Bridge obfs4 192.0.2.1:443", torrc.read_text())
        self.assertFalse((self.root / "etc/xdg/autostart/vmware-user.desktop").exists(), "not made again")
        self.assertEqual(self.questions(), [])

    def newer_three(self):
        return (self.package("tor", "2", {"etc/tor/torrc": version_two("torrc", PACKAGES["tor"]["etc/tor/torrc"])}),
                self.package("earlyoom", "2", {"etc/default/earlyoom": "EARLYOOM_ARGS=new\n"}),
                self.package("kali-themes", "2", {k: version_two(k, v) for k, v in PACKAGES["kali-themes"].items()}))

    def test_a_purge_and_a_new_install_ask_nothing(self):
        self.purge("tor", "earlyoom", "kali-themes")
        self.assertEqual(self.recorded("/etc/tor/torrc"), [])
        # dpkg leaves a diverted configuration file alone when it purges (by design): without
        # the hook, its copy would make the next install ask.
        self.assertTrue((self.root / STORE / "etc/tor/torrc").exists())
        self.hook()
        for rel in ("etc/tor/torrc", "etc/default/earlyoom", "etc/skel/.face", "etc/default/grub.d/kali-themes.cfg"):
            self.assertFalse((self.root / STORE / rel).exists(), f"{rel}: the purged package's version goes")
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"], "Spectranox's file stays")
        self.assertIn("local diversion of /etc/tor/torrc", self.diversions())
        self.assertEqual(self.check(), [])
        self.dpkg(*self.newer_three())
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"], "Spectranox's settings are in force at once")
        self.assertEqual(self.text("etc/default/earlyoom"), self.built["etc/default/earlyoom"])
        self.assertEqual(self.text("etc/skel/.face"), self.built["etc/skel/.face"])
        self.assertFalse((self.root / "etc/default/grub.d/kali-themes.cfg").exists())
        self.assertEqual(self.text(f"{STORE}/etc/default/earlyoom"), b"EARLYOOM_ARGS=new\n")
        self.assertEqual(self.questions(), [])
        self.assertEqual(self.verify("tor", "earlyoom", "kali-themes"), "")

    def test_without_the_hook_the_new_install_after_a_purge_would_ask(self):
        self.purge("tor", "earlyoom", "kali-themes")
        res = self.dpkg(*self.newer_three(), expect_ok=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn(f"Configuration file '/{STORE}/etc/tor/torrc' (actually ", res.stdout + res.stderr)
        self.assertIn("File on system created locally", res.stdout + res.stderr)

    def test_the_hook_leaves_everything_while_a_package_is_installed_or_only_removed(self):
        res = subprocess.run(["dpkg", "--root", str(self.root), "--remove", "tor"], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        before = {str(p): p.read_bytes() for p in (self.root / STORE).rglob("*") if p.is_file()}
        self.hook()
        self.assertEqual({str(p): p.read_bytes() for p in (self.root / STORE).rglob("*") if p.is_file()}, before)
        self.dpkg(self.package("tor", "2", {"etc/tor/torrc": version_two("torrc", PACKAGES["tor"]["etc/tor/torrc"])}))
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])

    def test_the_hooks_run_after_apt_and_after_a_plain_dpkg_run(self):
        apt = (self.root / package_settings.APT_HOOK_FILE.lstrip("/")).read_text()
        dpkg = (self.root / package_settings.DPKG_HOOK_FILE.lstrip("/")).read_text()
        self.assertIn("DPkg::Post-Invoke", apt)
        self.assertIn("/usr/lib/spectranox-os/package_settings.py --after-dpkg /", apt)
        self.assertIn("|| true", apt)
        self.assertEqual((self.root / "usr/lib/spectranox-os/package_settings.py").read_text(), MODULE.read_text(),
                         "the image carries this very script")
        line = next(l for l in dpkg.splitlines() if l.startswith("post-invoke="))[len("post-invoke="):]
        # The line as dpkg runs it (sh -c), the script pointed at a stand-in that notes each call.
        stand_in = self.tmp / "stand-in.py"
        calls = self.tmp / "calls.txt"
        stand_in.write_text(f"import sys\nopen({str(calls)!r}, 'a').write(' '.join(sys.argv[1:]) + '\\n')\n")
        cmd = (line.replace("/usr/lib/spectranox-os/package_settings.py", str(stand_in))
                   .replace("/usr/bin/python3", sys.executable).replace(package_settings.LOG, str(self.tmp / "log")))
        env = {k: v for k, v in os.environ.items() if k != "DPKG_FRONTEND_LOCKED"}
        subprocess.run(["sh", "-c", cmd], check=True, env=env)
        self.assertEqual(calls.read_text(), "--after-dpkg /\n", "after a plain dpkg run")
        subprocess.run(["sh", "-c", cmd], check=True, env=dict(env, DPKG_FRONTEND_LOCKED="true"))
        self.assertEqual(calls.read_text(), "--after-dpkg /\n", "under apt: apt's own hook runs it")
        # A failing hook never stops the package tool.
        broken = line.replace("/usr/lib/spectranox-os/package_settings.py", str(self.tmp / "missing.py")) \
                     .replace("[ -f " + str(self.tmp / "missing.py") + " ]", "true").replace(package_settings.LOG, str(self.tmp / "log"))
        self.assertEqual(subprocess.run(["sh", "-c", broken], env=env).returncode, 0)

    def test_a_file_its_package_drops_asks_nothing(self):
        self.dpkg(self.package("tor", "2", {"usr/share/doc/tor/README": "no torrc here any more\n"},
                               conffiles=["remove-on-upgrade /etc/tor/torrc"]))
        self.hook()
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])
        self.assertEqual(self.check(), [])
        # A later version that ships the file again.
        self.dpkg(self.package("tor", "3", {"etc/tor/torrc": "## tor 3\n"}))
        self.hook()
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])
        self.assertEqual(self.check(), [])
        # And one that drops it without saying so (dpkg keeps it as an obsolete file).
        self.dpkg(self.package("tor", "4", {"usr/share/doc/tor/README": "dropped\n"}, conffiles=[]))
        self.hook()
        self.dpkg(self.package("tor", "5", {"etc/tor/torrc": "## tor 5\n"}))
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])
        self.assertEqual(self.check(), [])

    def test_in_another_language_too(self):
        # dpkg-divert's and dpkg's own messages are translated; the rules read them in the C locale.
        german = dict(ENV, LANG="de_DE.UTF-8", LANGUAGE="de:en", LC_ALL="de_DE.UTF-8")
        res = self.settle(env=german)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("already kept"), 8)


class CutOffAndLockTests(DpkgRoot):
    def setUp(self):
        super().setUp()
        self.as_the_build_leaves_it()

    def test_a_run_cut_off_after_the_copy_is_finished_by_the_next(self):
        store = self.root / STORE / "etc/tor/torrc"
        write(store, self.built["etc/tor/torrc"])                  # the copy made, nothing else
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.update_all()
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])

    def test_a_run_cut_off_after_the_diversion_is_finished_by_the_next(self):
        store = "/" + STORE + "/etc/tor/torrc"
        write(self.root / store.lstrip("/"), self.built["etc/tor/torrc"])
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--local", "--no-rename", "--divert", store,
                        "--add", "/etc/tor/torrc"], check=True, capture_output=True)
        self.assertEqual(len([f for f in self.check() if "torrc" in f]), 1, "dpkg's record is not yet the copy's")
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("/etc/tor/torrc: kept (finished a run that was cut off)", res.stdout)
        self.update_all()

    def test_nothing_is_changed_while_dpkg_holds_its_lock(self):
        child = subprocess.Popen([sys.executable, "-c", "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT); "
                                  "fcntl.lockf(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(60)",
                                  str(self.root / "var/lib/dpkg/lock")], stdout=subprocess.PIPE, text=True)
        self.addCleanup(child.kill)
        self.addCleanup(child.stdout.close)
        self.assertEqual(child.stdout.readline().strip(), "held")
        res = self.settle()
        self.assertEqual(res.returncode, 1)
        self.assertIn("dpkg is running", res.stderr)
        self.assertEqual(self.diversions(), "")
        self.assertEqual(self.text("etc/tor/torrc"), self.built["etc/tor/torrc"])
        self.assertEqual(set(self.holds().values()), {"install installed"}, "nothing put on hold either")
        child.kill()
        child.wait()
        write(self.root / "var/lib/dpkg/updates/0001", "Package: x\n")          # an interrupted dpkg run's journal
        res = self.settle()
        self.assertEqual(res.returncode, 1)
        self.assertIn("journal waiting", res.stderr)
        self.assertEqual(self.diversions(), "")
        self.assertEqual(set(self.holds().values()), {"install installed"})

    def test_a_change_these_rules_do_not_know_is_left_and_named(self):
        menu = self.root / "etc/xdg/menus/applications-merged/kali-applications.menu"
        menu.write_text(menu.read_text().replace("<Merge", "<Menuname>Mine</Menuname>\n    <Merge"))
        before = menu.read_bytes()
        res = self.settle()
        self.assertEqual(res.returncode, 1, "the build or the patch stops")
        self.assertIn("kali-applications.menu: changed in a way these rules do not know", res.stdout)
        self.assertIn("/etc/xdg/menus/applications-merged/kali-applications.menu of kali-menu was changed", res.stderr)
        self.assertEqual(menu.read_bytes(), before, "left as it is")

    def test_cryptsetup_y_added_twice_goes_too(self):
        # live-build's hook 1010 and the package patch can both add it.
        hook = self.root / "etc/cryptsetup-initramfs/conf-hook"
        hook.write_text(hook.read_text() + "CRYPTSETUP=y\n")
        self.assertEqual(hook.read_text().count("CRYPTSETUP=y\n"), 2)
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("/etc/cryptsetup-initramfs/conf-hook: put back as the package has it", res.stdout)
        self.assertEqual(hook.read_text(), PACKAGES["cryptsetup-initramfs"]["etc/cryptsetup-initramfs/conf-hook"])
        self.assertEqual(self.check(), [])
        self.update_all()
        self.assertEqual(hook.read_text(), version_two("conf-hook", PACKAGES["cryptsetup-initramfs"]["etc/cryptsetup-initramfs/conf-hook"]))
        self.assertEqual(self.questions(), [])


class CheckTests(DpkgRoot):
    def test_a_file_a_package_diverts_is_read_where_dpkg_reads_it(self):
        # kali-themes diverts xfce4-panel's file and puts its own copy in its place: dpkg holds
        # the panel's file under the diverted name, and the copy in place is no package's.
        self.dpkg(self.package("xfce4-panel", "1", {"etc/xdg/xfce4/panel/default.xml": "<channel name='panel'/>\n"}))
        subprocess.run(["dpkg-divert", "--root", str(self.root), "--package", "kali-themes", "--rename", "--divert",
                        "/etc/xdg/xfce4/panel/default.xml.original", "--add", "/etc/xdg/xfce4/panel/default.xml"],
                       check=True, capture_output=True)
        write(self.root / "etc/xdg/xfce4/panel/default.xml", "<channel name='panel'><!-- Spectranox --></channel>\n")
        self.assertEqual(self.questions(), [])
        self.dpkg(self.package("xfce4-panel", "2", {"etc/xdg/xfce4/panel/default.xml": "<channel name='panel' v='2'/>\n"}))
        self.assertIn("Spectranox", (self.root / "etc/xdg/xfce4/panel/default.xml").read_text())
        original = self.root / "etc/xdg/xfce4/panel/default.xml.original"
        original.write_text(original.read_text() + "<!-- changed -->\n")
        self.assertEqual(self.questions(), ["/etc/xdg/xfce4/panel/default.xml (dpkg holds it as /etc/xdg/xfce4/panel/default.xml.original) "
                                            "of xfce4-panel was changed since dpkg installed it: an update that brings a new "
                                            "version of it would stop and ask"])

    def test_a_package_of_two_architectures_gets_both_records(self):
        subprocess.run(["dpkg", "--root", str(self.root), "--add-architecture", "i386"], check=True)
        debs = [self.package("libtwo", "1", {"etc/two.conf": "one\n"}, arch=a, extra="Multi-Arch: same\n")
                for a in ("amd64", "i386")]
        self.dpkg(*debs, options=("--force-architecture",))
        write(self.root / "etc/two.conf", "Spectranox\n")
        root = str(self.root)
        with package_settings.names.DpkgLock(root):
            done = package_settings.settle_kept(root, "/etc/two.conf", package_settings.diversions(root),
                                                package_settings.live_conffiles(root))
        self.assertEqual(done, "kept")
        self.assertEqual(self.recorded("/etc/two.conf"), [md5("Spectranox\n")] * 2, "both instances")
        debs = [self.package("libtwo", "2", {"etc/two.conf": "two\n"}, arch=a, extra="Multi-Arch: same\n")
                for a in ("amd64", "i386")]
        self.dpkg(*debs, options=("--force-architecture",))
        self.assertEqual((self.root / "etc/two.conf").read_text(), "Spectranox\n")


class SnakeoilLinkTests(DpkgRoot):
    """The build takes the self-signed certificate out of the image; xrdp's links to it go
    too, so that xrdp's install script can make the certificate and the links again."""

    def links(self):
        etc = self.root / "etc"
        (etc / "xrdp").mkdir(parents=True, exist_ok=True)
        (etc / "ssl/certs").mkdir(parents=True, exist_ok=True)
        os.symlink("/etc/ssl/certs/ssl-cert-snakeoil.pem", etc / "xrdp/cert.pem")
        os.symlink("/etc/ssl/private/ssl-cert-snakeoil.key", etc / "xrdp/key.pem")
        os.symlink("ssl-cert-snakeoil.pem", etc / "ssl/certs/0c31d5ce.0")
        os.symlink("/usr/bin/not-here", etc / "unrelated-link")          # not a certificate's: stays
        write(etc / "ssl/certs/other.pem", "a certificate\n")
        os.symlink("other.pem", etc / "ssl/certs/abcdef01.0")             # points at a file that is there

    def test_links_to_the_certificate_the_image_lacks_are_named_and_go(self):
        self.links()
        found = [line for line in self.check() if "points to" in line]
        self.assertEqual(len(found), 3, found)
        self.assertTrue(any(line.startswith("/etc/xrdp/cert.pem points to /etc/ssl/certs/ssl-cert-snakeoil.pem")
                            for line in found))
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for rel in ("etc/xrdp/cert.pem", "etc/xrdp/key.pem", "etc/ssl/certs/0c31d5ce.0"):
            self.assertFalse(os.path.lexists(self.root / rel), rel)
        self.assertTrue(os.path.islink(self.root / "etc/unrelated-link"))
        self.assertTrue(os.path.islink(self.root / "etc/ssl/certs/abcdef01.0"))
        self.assertIn("/etc/xrdp/cert.pem: link to /etc/ssl/certs/ssl-cert-snakeoil.pem taken out", res.stdout)
        self.assertEqual(self.check(), [])

    def test_a_link_whose_certificate_is_there_stays(self):
        self.links()
        write(self.root / "etc/ssl/certs/ssl-cert-snakeoil.pem", "made on this machine\n")
        write(self.root / "etc/ssl/private/ssl-cert-snakeoil.key", "made on this machine\n", 0o600)
        self.assertEqual(self.questions(), [])
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(os.path.islink(self.root / "etc/xrdp/cert.pem"))

    def test_the_target_is_looked_for_inside_the_system_not_on_this_machine(self):
        # The machine that runs the patch may have its own certificate at the same path.
        self.links()
        pkg = package_settings.p
        self.assertEqual(pkg(str(self.root), "/etc/ssl/certs/ssl-cert-snakeoil.pem"),
                         str(self.root / "etc/ssl/certs/ssl-cert-snakeoil.pem"))
        self.assertEqual(len(package_settings.snakeoil_links(str(self.root))), 3)


def unit_fields(text):
    """{key: [values]} of a systemd unit's text, in order."""
    fields = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith(("#", "[")):
            key, _, value = line.partition("=")
            fields.setdefault(key, []).append(value)
    return fields


class HoldTests(DpkgRoot):
    """The three desktop artwork packages are held (the owner's decision, 2026-12-23): their
    install script needs pictures the build deleted, so every update of them fails."""

    def setUp(self):
        super().setUp()
        self.as_the_build_leaves_it()

    def test_the_build_holds_the_three_and_a_second_run_changes_nothing(self):
        self.assertEqual(set(self.holds().values()), {"install installed"})
        self.assertEqual(len([line for line in self.check() if " is installed and not on hold: " in line]), 3)
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.holds(), {name: "hold installed" for name in package_settings.HELD})
        self.assertEqual(res.stdout.count(": put on hold ("), 3, res.stdout)
        self.assertEqual(self.check(), [])
        status = self.root / "var/lib/dpkg/status"
        before = (status.stat().st_mtime_ns, status.read_bytes())
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count(": already on hold"), 3, res.stdout)
        self.assertEqual((status.stat().st_mtime_ns, status.read_bytes()), before, "dpkg is not even asked again")

    def test_a_package_that_is_not_installed_is_not_held(self):
        self.purge("kali-desktop-base")
        res = subprocess.run(["dpkg", "--root", str(self.root), "--remove", "kali-themes"], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=120, env=dict(os.environ, LC_ALL="C"))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.selection("kali-themes"), "deinstall config-files", "its settings files are left")
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("kali-desktop-base: not installed: nothing to hold", res.stdout)
        self.assertIn("kali-themes: not installed: nothing to hold", res.stdout)
        self.assertEqual(self.holds(), {"kali-desktop-base": "", "kali-themes": "deinstall config-files",
                                        "kali-themes-common": "hold installed"})
        self.assertEqual([line for line in self.check() if "not on hold" in line], [])

    def test_the_check_names_a_lifted_hold_and_the_hook_never_holds_it_again(self):
        self.assertEqual(self.settle().returncode, 0)
        self.set_selections(("kali-themes", "install"))                       # the owner: apt-mark unhold
        self.assertEqual(self.check(), [f"kali-themes is installed and not on hold: {package_settings.WHY_HELD}"])
        self.hook()
        self.assertEqual(self.selection("kali-themes"), "install installed", "the owner's choice stays")
        self.dpkg(self.package("tor", "2", {"etc/tor/torrc": version_two("torrc", PACKAGES["tor"]["etc/tor/torrc"])}))
        self.hook()
        self.assertEqual(self.selection("kali-themes"), "install installed", "after another update too")
        self.assertEqual(self.selection("kali-desktop-base"), "hold installed")

    def test_a_plain_dpkg_install_of_one_takes_its_hold_off_as_dpkg_does(self):
        # Only apt keeps a held package back; "dpkg -i" is the owner's own command, and dpkg
        # takes the hold off. The settings rules still keep the update from asking.
        self.assertEqual(self.settle().returncode, 0)
        self.dpkg(self.package("kali-themes", "2", {k: version_two(k, v) for k, v in PACKAGES["kali-themes"].items()}))
        self.assertEqual(self.selection("kali-themes"), "install installed")
        self.hook()
        self.assertEqual(self.selection("kali-themes"), "install installed")
        self.assertEqual(self.questions(), [])
        self.assertEqual(self.check(), [f"kali-themes is installed and not on hold: {package_settings.WHY_HELD}"])

    @unittest.skipUnless(have("apt-get") and have("apt-ftparchive"), "needs apt-get and apt-ftparchive (the builder)")
    def test_apt_keeps_the_three_back_and_updates_the_rest(self):
        self.assertEqual(self.settle().returncode, 0)
        repo, lists, cache, empty = (self.tmp / d for d in ("repo", "lists", "cache", "empty"))
        for d in (repo, lists / "partial", cache / "archives" / "partial", empty):
            d.mkdir(parents=True)
        for name, files in {**PACKAGES, **ARTWORK}.items():
            shutil.copy(self.package(name, "2", {rel: version_two(rel, data) for rel, data in files.items()}), repo)
        subprocess.run("apt-ftparchive packages . > Packages && apt-ftparchive release . > Release", shell=True, cwd=repo,
                       check=True, capture_output=True)
        write(self.tmp / "sources.list", f"deb [trusted=yes] file:{repo} ./\n")
        conf = write(self.tmp / "apt.conf", f'Dir::Etc::Parts "{empty}";\n')      # none of this machine's own settings
        opts = []
        for opt in (f"Dir::State::status={self.root}/var/lib/dpkg/status", f"Dir::Etc::SourceList={self.tmp}/sources.list",
                    f"Dir::Etc::SourceParts={empty}", f"Dir::State::Lists={lists}", f"Dir::Cache={cache}",
                    "Dir::Cache::pkgcache=", "Dir::Cache::srcpkgcache=", "Debug::NoLocking=1",
                    f"Dir::State::extended_states={self.tmp}/extended_states", "Dir::Etc::Preferences=/dev/null",
                    f"Dir::Etc::PreferencesParts={empty}"):
            opts += ["-o", opt]
        env = dict(os.environ, LC_ALL="C", APT_CONFIG=str(conf))
        res = subprocess.run(["apt-get", *opts, "update"], capture_output=True, text=True, env=env, timeout=300)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = subprocess.run(["apt-get", *opts, "--simulate", "dist-upgrade"], capture_output=True, text=True, env=env,
                             timeout=300)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        kept = re.search(r"The following packages have been kept back:\n((?:  .*\n)+)", res.stdout)
        self.assertIsNotNone(kept, res.stdout)
        self.assertEqual(sorted(kept.group(1).split()), sorted(package_settings.HELD))
        self.assertEqual(sorted(re.findall(r"(?m)^Inst (\S+)", res.stdout)), sorted(set(PACKAGES) - {"kali-themes"}),
                         "every other package is updated")

    def test_an_installed_system_holds_them_again_once(self):
        self.assertEqual(self.settle().returncode, 0)
        stamp = self.root / package_settings.HOLD_STAMP.lstrip("/")
        self.assertFalse(os.path.lexists(stamp), "the image carries no such note")
        # The installer: apt-mark showhold | while read pkg; do apt-mark unhold $pkg; done
        self.set_selections(*[(name, "install") for name in package_settings.HELD])
        detail = self.tmp / "detail-log"
        res = self.run_module("--hold-after-install", str(self.root), SPECTRANOX_DETAIL_LOG_DIR=str(detail))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(set(self.holds().values()), {"hold installed"})
        self.assertIn("kali-desktop-base kali-themes kali-themes-common", stamp.read_text())
        # The line for the journal names no package of the base system; root's log does (rv4-8).
        self.assertEqual((res.stdout, res.stderr), ("The desktop artwork packages are now kept from updating.\n", ""))
        if os.geteuid() == 0:
            self.assertIn(" packages held put on hold after the installation: kali-desktop-base kali-themes kali-themes-common",
                          (detail / "detail.log").read_text(encoding="utf-8"))
        # Without a machine-id (an image) the note is not this computer's: the check names it.
        note_line = (f"{package_settings.HOLD_STAMP} is in the image: a computer installed from it would never put the artwork "
                     "packages on hold again after the installer took the holds off")
        self.assertIn(note_line, self.check())
        # A computer has its machine-id from its first start on: the note names it, and is its own.
        write(self.root / "etc/machine-id", "0123456789abcdef0123456789abcdef\n", 0o444)
        stamp.unlink()
        self.set_selections(*[(name, "install") for name in package_settings.HELD])
        self.assertEqual(self.run_module("--hold-after-install", str(self.root)).returncode, 0)
        self.assertIn("machine-id 0123456789abcdef0123456789abcdef", stamp.read_text())
        self.assertEqual(self.check(), [], "an installed computer's own note is no finding")
        # The same note in an image made from that computer, whose machine-id the build cleared: named.
        write(self.root / "etc/machine-id", "", 0o444)
        self.assertIn(note_line, self.check())
        write(self.root / "etc/machine-id", "0123456789abcdef0123456789abcdef\n", 0o444)
        # The owner lifts one later: it stays lifted, the next start does nothing.
        self.set_selections(("kali-themes", "install"))
        res = self.run_module("--hold-after-install", str(self.root))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("nothing to do", res.stdout)
        self.assertEqual(self.selection("kali-themes"), "install installed")
        # An image made from such a system: the note is a computer's, not the image's.
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(os.path.lexists(stamp))
        self.assertIn(f"{package_settings.HOLD_STAMP}: taken out (it belongs to a computer, not to an image)", res.stdout)

    def test_a_busy_dpkg_leaves_it_to_the_next_start(self):
        self.assertEqual(self.settle().returncode, 0)
        self.set_selections(*[(name, "install") for name in package_settings.HELD])
        child = subprocess.Popen([sys.executable, "-c", "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT); "
                                  "fcntl.lockf(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(60)",
                                  str(self.root / "var/lib/dpkg/lock")], stdout=subprocess.PIPE, text=True)
        self.addCleanup(child.kill)
        self.addCleanup(child.stdout.close)
        self.assertEqual(child.stdout.readline().strip(), "held")
        # This runs as a service: what it prints is in the system journal, which the desktop
        # user can read. One fixed plain line; what dpkg said goes to root's own log (rv4-8).
        detail = self.tmp / "detail-log"
        res = self.run_module("--hold-after-install", str(self.root), SPECTRANOX_DETAIL_LOG_DIR=str(detail))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertEqual(res.stdout, "")
        self.assertEqual(res.stderr, "The desktop artwork packages could not be kept from updating. "
                                     "This is tried again at the next start of the computer.\n")
        from plain_text_checks import assert_plain
        assert_plain(res.stderr.strip(), sentence=True)
        for piece in ("lock", "dpkg", "kali", "ERROR", str(self.root)):
            self.assertNotIn(piece, res.stderr)
        if os.geteuid() == 0:
            logged = (detail / "detail.log").read_text(encoding="utf-8")
            self.assertIn(" packages hold_failed putting the artwork packages on hold after the installation: RuntimeError: "
                          "dpkg did not put", logged)
            self.assertIn("lock", logged, "what dpkg said is kept for root")
            self.assertIn("kali-themes", logged)
        self.assertFalse(os.path.lexists(self.root / package_settings.HOLD_STAMP.lstrip("/")), "tried again next start")
        child.kill()
        child.wait()
        self.assertEqual(self.run_module("--hold-after-install", str(self.root)).returncode, 0)
        self.assertEqual(set(self.holds().values()), {"hold installed"})

    def test_the_unit_for_an_installed_system(self):
        self.assertEqual(self.settle().returncode, 0)
        unit = self.root / package_settings.HOLD_UNIT.lstrip("/")
        self.assertEqual(unit.read_text(), package_settings.HOLD_UNIT_TEXT)
        link = self.root / "etc/systemd/system/multi-user.target.wants/spectranox-hold-artwork.service"
        self.assertEqual(os.readlink(link), "../spectranox-hold-artwork.service", "switched on as the image's own units are")
        fields = unit_fields(package_settings.HOLD_UNIT_TEXT)
        self.assertEqual(fields["ConditionKernelCommandLine"], ["!boot=live"], "never in a live start")
        self.assertEqual(fields["ConditionPathExists"], ["!" + package_settings.HOLD_STAMP], "once")
        self.assertEqual(fields["Before"], ["apt-daily.service apt-daily-upgrade.service unattended-upgrades.service packagekit.service"],
                         "before an automatic upgrade could try the artwork packages")
        self.assertEqual(fields["ExecStart"],
                         ["/usr/bin/python3 -B /usr/lib/spectranox-os/package_settings.py --hold-after-install /"])
        self.assertEqual(fields["WantedBy"], ["multi-user.target"])
        self.assertNotRegex(fields["Description"][0], r"(?i)kali|offsec|backtrack")
        link.unlink()
        self.assertEqual(self.check(), [f"{package_settings.HOLD_UNIT} is missing, not as package_settings.py writes it, "
                                        "or not switched on: an installed system would update the artwork packages, "
                                        "and those updates fail"])
        res = self.settle()
        self.assertIn(f"{package_settings.HOLD_UNIT}: installed and switched on", res.stdout)
        self.assertEqual(self.check(), [])


class XrdpKeyTests(DpkgRoot):
    """xrdp's install script made /etc/xrdp/rsakeys.ini when the image was built, so every
    computer made from the image would share it: it goes, and each computer makes its own."""

    def setUp(self):
        super().setUp()
        arch = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True).stdout.strip()
        self.dpkg(self.package("xrdp", "1", XRDP, arch=arch))
        self.key = write(self.root / "etc/xrdp/rsakeys.ini", BUILD_KEY, 0o640)
        self.unit = self.root / package_settings.KEY_UNIT.lstrip("/")
        self.link = self.root / "etc/systemd/system/xrdp.service.wants/spectranox-xrdp-key.service"

    def key_lines(self):
        return [line for line in self.check() if line.startswith((package_settings.XRDP_KEY + " ",
                                                                  package_settings.KEY_UNIT + " "))]

    def test_the_shared_key_goes_and_each_computer_makes_its_own(self):
        self.assertEqual(self.key_lines(), [
            "/etc/xrdp/rsakeys.ini is in the image: every computer made from it would share this remote desktop key",
            f"{package_settings.KEY_UNIT} is missing, not as package_settings.py writes it, or not switched on: "
            "a computer made from the image would get no remote desktop key of its own"])
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(os.path.lexists(self.key))
        self.assertIn("/etc/xrdp/rsakeys.ini: taken out", res.stdout)
        self.assertIn(f"{package_settings.KEY_UNIT}: installed and switched on", res.stdout)
        self.assertEqual(self.unit.read_text(), package_settings.KEY_UNIT_TEXT)
        self.assertEqual(os.readlink(self.link), "../spectranox-xrdp-key.service")
        self.assertIn(f"{package_settings.CERT_UNIT}: installed and switched on", res.stdout)
        self.assertEqual((self.root / package_settings.CERT_UNIT.lstrip("/")).read_text(), package_settings.CERT_UNIT_TEXT)
        self.assertEqual(os.readlink(self.root / "etc/systemd/system/multi-user.target.wants/spectranox-xrdp-certificate.service"),
                         "../spectranox-xrdp-certificate.service")
        self.assertEqual(self.check(), [])
        before = (self.unit.stat().st_mtime_ns, os.lstat(self.link).st_mtime_ns)
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(f"{package_settings.KEY_UNIT}: already in place", res.stdout)
        self.assertEqual((self.unit.stat().st_mtime_ns, os.lstat(self.link).st_mtime_ns), before)
        # The computer's first start: systemd gives it a machine-id, the unit makes its key and notes it.
        write(self.root / "etc/machine-id", "fedcba9876543210fedcba9876543210\n", 0o444)
        write(self.key, "this computer's own key\n", 0o640)
        res = self.run_module("--note-key", str(self.root))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        note = self.root / package_settings.KEY_NOTE.lstrip("/")
        self.assertIn("machine-id fedcba9876543210fedcba9876543210\n", note.read_text())
        self.assertEqual(self.check(), [], "the computer's own key is not a shared one")
        # The update after the computer made its key leaves it to the computer (only the build takes the image's out).
        self.hook()
        self.assertEqual(self.key.read_text(), "this computer's own key\n")
        # An image made from that computer (its machine-id cleared by the build): the key and the note are named.
        write(self.root / "etc/machine-id", "", 0o444)
        self.assertEqual(self.key_lines(), [
            "/etc/xrdp/rsakeys.ini is in the image: every computer made from it would share this remote desktop key"])
        self.assertIn(f"{package_settings.KEY_NOTE} is in the image: it belongs to the computer that made its remote desktop key",
                      self.check())
        # A note that names another computer does not make a key this one's.
        write(self.root / "etc/machine-id", "00000000000000000000000000000001\n", 0o444)
        self.assertEqual(len(self.key_lines()), 1)
        # The build takes both out.
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(os.path.lexists(self.key) or os.path.lexists(note))
        self.assertIn(f"{package_settings.KEY_NOTE}: taken out (it belongs to a computer, not to an image)", res.stdout)

    def test_the_unit_runs_xrdps_own_commands_before_xrdp(self):
        # xrdp 0.10.7's install script: test -e /etc/xrdp/rsakeys.ini || (umask 027;
        # xrdp-keygen xrdp auto; chown root:xrdp /etc/xrdp/rsakeys.ini); chmod 0640 on a first install.
        fields = unit_fields(package_settings.KEY_UNIT_TEXT)
        self.assertEqual(fields["ConditionPathExists"], ["!/etc/xrdp/rsakeys.ini"])
        self.assertEqual(fields["ConditionFileIsExecutable"], ["/usr/bin/xrdp-keygen"])
        self.assertEqual(fields["Before"], ["xrdp.service"])
        self.assertEqual(fields["Type"], ["oneshot"])
        self.assertEqual(fields["UMask"], ["0027"])
        self.assertEqual(fields["ExecStart"], ["/usr/bin/xrdp-keygen xrdp auto", "/bin/chown root:xrdp /etc/xrdp/rsakeys.ini",
                                               "/bin/chmod 0640 /etc/xrdp/rsakeys.ini",
                                               "/usr/bin/python3 -B /usr/lib/spectranox-os/package_settings.py --note-key /"])
        self.assertEqual(fields["WantedBy"], ["xrdp.service"])
        self.assertNotRegex(fields["Description"][0], r"(?i)kali|offsec|backtrack")

    def test_the_certificate_unit_runs_xrdps_own_certificate_step_before_xrdp(self):
        # xrdp's install script: test -e /etc/xrdp/cert.pem || (make-ssl-cert generate-default-snakeoil;
        # ln -s /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/xrdp/cert.pem; ln -s ...snakeoil.key /etc/xrdp/key.pem)
        fields = unit_fields(package_settings.CERT_UNIT_TEXT)
        self.assertEqual(fields["ConditionPathExists"], ["!/etc/xrdp/cert.pem"], "a link to nothing counts as none")
        self.assertEqual(fields["ConditionFileIsExecutable"], ["/usr/sbin/xrdp", "/usr/sbin/make-ssl-cert"])
        self.assertEqual(fields["Before"], ["xrdp.service"])
        self.assertEqual(fields["After"], ["live-config.service"])       # a live start has just made one
        self.assertEqual(fields["Type"], ["oneshot"])
        self.assertEqual(fields["ExecStart"], [
            # only when there is none: the database reads it too, and a machine image ships without it
            "/bin/sh -c 'test -s /etc/ssl/private/ssl-cert-snakeoil.key || exec /usr/sbin/make-ssl-cert generate-default-snakeoil'",
            "/bin/ln -sf /etc/ssl/certs/ssl-cert-snakeoil.pem /etc/xrdp/cert.pem",
            "/bin/ln -sf /etc/ssl/private/ssl-cert-snakeoil.key /etc/xrdp/key.pem"])
        self.assertEqual(fields["WantedBy"], ["multi-user.target"])
        self.assertNotRegex(fields["Description"][0], r"(?i)kali|offsec|backtrack")
        self.assertEqual(tuple(arg for line in fields["ExecStart"][1:] for arg in line.split()[2:3]),
                         package_settings.SNAKEOIL, "the links point where the image's links pointed")

    def test_links_of_earlier_images_are_set_right(self):
        """Run 36 and earlier made the key at every start (2.6 s of a one-processor start, for a service
        that is off); run 38 made the certificate only with remote desktop, which left a machine image's
        database without one. Both old links are taken away, and the check names them."""
        self.assertEqual(self.settle().returncode, 0)
        sysd = self.root / "etc/systemd/system"
        for folder, name in (("multi-user.target.wants", "spectranox-xrdp-key.service"),
                             ("xrdp.service.wants", "spectranox-xrdp-certificate.service")):
            (sysd / folder).mkdir(parents=True, exist_ok=True)
            os.symlink("../" + name, sysd / folder / name)
        self.assertEqual(len(self.check()), 2)
        self.assertEqual(self.settle().returncode, 0)
        self.assertEqual(self.check(), [])
        self.assertFalse(os.path.lexists(sysd / "multi-user.target.wants/spectranox-xrdp-key.service"))
        self.assertFalse(os.path.lexists(sysd / "xrdp.service.wants/spectranox-xrdp-certificate.service"))
        self.assertEqual(os.readlink(sysd / "xrdp.service.wants/spectranox-xrdp-key.service"), "../spectranox-xrdp-key.service")
        self.assertEqual(os.readlink(sysd / "multi-user.target.wants/spectranox-xrdp-certificate.service"),
                         "../spectranox-xrdp-certificate.service")

    def test_the_check_names_a_missing_certificate_unit(self):
        self.assertEqual(self.settle().returncode, 0)
        (self.root / "etc/systemd/system/multi-user.target.wants/spectranox-xrdp-certificate.service").unlink()
        self.assertEqual(self.check(), [f"{package_settings.CERT_UNIT} is missing, not as package_settings.py writes it, "
                                        "or not switched on: a computer made from the image would get no remote desktop "
                                        "certificate until xrdp's next update"])

    def test_a_key_that_is_not_one_the_install_script_made_is_left_and_named(self):
        self.key.unlink()
        write(self.root / "etc/xrdp/elsewhere.ini", BUILD_KEY, 0o640)
        os.symlink("/etc/xrdp/elsewhere.ini", self.key)
        res = self.settle()
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertTrue(os.path.islink(self.key), "left as it is")
        self.assertIn("/etc/xrdp/rsakeys.ini is in the image: every computer made from it would share this remote "
                      "desktop key (not a plain file that xrdp's install script made: left as it is)", res.stderr)
        # A package's own file.
        self.key.unlink()
        self.dpkg(self.package("xrdp-shared-key", "1", {"etc/xrdp/rsakeys.ini": BUILD_KEY}, conffiles=[]))
        res = self.settle()
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertEqual(self.key.read_text(), BUILD_KEY)
        self.assertIn("(not a plain file that xrdp's install script made: left as it is)", res.stderr)

    def test_without_xrdp_its_key_is_not_this_scripts(self):
        res = subprocess.run(["dpkg", "--root", str(self.root), "--remove", "xrdp"], stdin=subprocess.DEVNULL,
                             capture_output=True, text=True, timeout=120, env=dict(os.environ, LC_ALL="C"))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(self.key.read_text(), BUILD_KEY)
        self.assertFalse(os.path.lexists(self.unit))
        self.assertFalse(os.path.lexists(self.root / package_settings.CERT_UNIT.lstrip("/")))
        self.assertEqual(self.check(), [])


# A stand-in for this script, as its hook would run it: it notes the rights the log has at that
# moment, writes a file of its own, and fails the way the script does: with the text of the fault.
LOG_STAND_IN = r'''import os, stat, sys
log, notes, made = sys.argv[1:4]
with open(notes, "a") as fh:
    fh.write(oct(stat.S_IMODE(os.stat(log).st_mode)) + " " + " ".join(sys.argv[4:]) + "\n")
with open(made, "w") as fh:
    fh.write("x\n")
print("this goes to nobody")
print("spectranox: package settings after dpkg: [Errno 13] Permission denied: "
      "'/usr/lib/spectranox-os/package-versions/etc/tor/torrc'", file=sys.stderr)
sys.exit(1)
'''
LOG_FAULT = "[Errno 13] Permission denied: '/usr/lib/spectranox-os/package-versions/etc/tor/torrc'"


@unittest.skipUnless(ON_LINUX and have("sh"), "needs a POSIX shell (the builder)")
class HookLogTests(unittest.TestCase):
    """/var/log/spectranox-package-settings.log holds file paths and the text of a fault (the
    owner, 2026-12-24: no error tells about the OS's own data). Only root may read it: from
    its first line on, also when an earlier hook made it readable by everyone, and without
    changing the rights of anything the script writes."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="settings-log-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.log = self.tmp / "var-log" / "spectranox-package-settings.log"
        self.log.parent.mkdir()
        self.notes = self.tmp / "notes.txt"
        self.made = self.tmp / "made-by-the-script"
        self.stand_in = self.tmp / "stand-in.py"
        self.stand_in.write_text(LOG_STAND_IN)

    def lines(self):
        apt = re.search(r'^DPkg::Post-Invoke \{ "(.*)"; \};$', package_settings.APT_HOOK, re.M)
        self.assertIsNotNone(apt, "apt's hook is no longer one quoted command")
        dpkg = [l for l in package_settings.DPKG_HOOK.splitlines() if l.startswith("post-invoke=")]
        self.assertEqual(len(dpkg), 1)
        return [("apt", apt.group(1)), ("dpkg", dpkg[0][len("post-invoke="):])]

    def run_line(self, command):
        """COMMAND as dpkg and apt run it (sh -c), with the usual rights for new files (022)."""
        tool = "/usr/lib/spectranox-os/package_settings.py"
        cmd = (command.replace("[ -f " + tool + " ]", "true")
                      .replace(tool, f"{self.stand_in} {self.log} {self.notes} {self.made}")
                      .replace("/usr/bin/python3", sys.executable).replace(package_settings.LOG, str(self.log)))
        self.assertNotIn("/var/log/", cmd)
        env = {k: v for k, v in ENV.items() if k != "DPKG_FRONTEND_LOCKED"}
        return subprocess.run(["sh", "-c", "umask 022; " + cmd], capture_output=True, text=True, timeout=60, env=env)

    def mode(self, path):
        return os.lstat(path).st_mode & 0o7777

    def test_the_log_is_for_root_only_from_its_first_line_on(self):
        sys.path.insert(0, str(HERE))
        from plain_text_checks import problems_in
        self.assertTrue(problems_in(LOG_FAULT), "the fault text is of the kind no user may see")
        for name, command in self.lines():
            with self.subTest(hook=name):
                for path in (self.log, self.notes, self.made):
                    if path.exists():
                        path.unlink()
                res = self.run_line(command)
                self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""),
                                 "nothing reaches the screen, and the package tool goes on")
                self.assertEqual(self.mode(self.log), 0o600)
                self.assertIn(LOG_FAULT, self.log.read_text(), "the detail is kept, for root")
                self.assertEqual(self.notes.read_text(), "0o600 --after-dpkg /\n",
                                 "closed before the script writes its first line")
                self.assertEqual(self.mode(self.made), 0o644, "what the script writes keeps the usual rights")

    def test_a_log_an_earlier_hook_left_open_is_closed_and_kept(self):
        for name, command in self.lines():
            with self.subTest(hook=name):
                self.notes.unlink(missing_ok=True)
                self.log.write_text("an earlier line\n")
                os.chmod(self.log, 0o644)
                res = self.run_line(command)
                self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
                self.assertEqual(self.mode(self.log), 0o600)
                self.assertEqual(self.notes.read_text(), "0o600 --after-dpkg /\n")
                text = self.log.read_text()
                self.assertTrue(text.startswith("an earlier line\n"), "nothing is lost")
                self.assertIn(LOG_FAULT, text)

    def test_the_hook_text_closes_the_log_and_nothing_else(self):
        log = "/var/log/spectranox-package-settings.log"
        self.assertEqual(package_settings.LOG, log)
        self.assertTrue(package_settings.HOOK_RUN.startswith(f"(umask 077; : >>{log}) 2>/dev/null; chmod 600 {log} 2>/dev/null; "
                                                             "/usr/bin/python3 -B "))
        self.assertEqual(package_settings.HOOK_RUN.count("umask"), 1, "the closed rights hold for the log alone")
        self.assertTrue(package_settings.HOOK_RUN.endswith(f">/dev/null 2>>{log} || true"))
        self.assertNotIn('"', package_settings.HOOK_RUN, "apt holds the command in quotes")
        self.assertIn(f"is noted in {log},\n// which only root can read.\n", package_settings.APT_HOOK)

    @unittest.skipUnless(have("apt-config"), "needs apt-config")
    def test_apt_reads_the_command_as_it_is_written(self):
        # The hook file as apt itself reads it: one command, nothing cut at a ";" or a quote.
        conf = self.tmp / "99spectranox-package-settings"
        conf.write_text(package_settings.APT_HOOK)
        res = subprocess.run(["apt-config", "dump", "DPkg::Post-Invoke"], capture_output=True, text=True, timeout=60,
                             env=dict(ENV, APT_CONFIG=str(conf)))
        self.assertEqual(res.returncode, 0, res.stderr)
        ours = [l for l in res.stdout.splitlines() if "package_settings.py" in l]
        self.assertEqual(ours, ['DPkg::Post-Invoke:: "' + self.lines()[0][1] + '";'])

    def test_the_script_itself_closes_a_log_left_open(self):
        # A computer whose hook files are still the earlier ones, and an image an earlier
        # build wrote the file into: closed when the hooks are installed and each time the
        # hook runs the script, before it writes a line. Never through a link.
        def root_with_log():
            root = Path(tempfile.mkdtemp(prefix="root-", dir=self.tmp))
            log = root / package_settings.LOG.lstrip("/")
            log.parent.mkdir(parents=True)
            log.write_text("an earlier line\n")
            os.chmod(log, 0o644)
            return root, log

        root, log = root_with_log()
        res = subprocess.run([sys.executable, str(MODULE), "--after-dpkg", str(root)], capture_output=True, text=True,
                             env=ENV, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(self.mode(log), 0o600)
        self.assertEqual(log.read_text(), "an earlier line\n")
        root, log = root_with_log()
        package_settings.install_hook(str(root))
        self.assertEqual(self.mode(log), 0o600)
        self.assertEqual((root / package_settings.APT_HOOK_FILE.lstrip("/")).read_text(), package_settings.APT_HOOK)
        root, log = root_with_log()
        elsewhere = self.tmp / "elsewhere.txt"
        elsewhere.write_text("not the log\n")
        os.chmod(elsewhere, 0o644)
        log.unlink()
        self.assertFalse(package_settings.root_only_log(str(root)), "no log: nothing to do")
        log.symlink_to(elsewhere)
        self.assertFalse(package_settings.root_only_log(str(root)))
        self.assertEqual(self.mode(elsewhere), 0o644, "never through a link")


@unittest.skipUnless(ON_LINUX and have("systemd-analyze"), "needs systemd-analyze (the builder)")
class UnitFileTests(unittest.TestCase):
    def test_systemd_reads_the_units_without_a_fault(self):
        root = Path(tempfile.mkdtemp(prefix="pkg-settings-units-"))
        self.addCleanup(shutil.rmtree, root, True)
        units = {package_settings.KEY_UNIT: package_settings.KEY_UNIT_TEXT,
                 package_settings.HOLD_UNIT: package_settings.HOLD_UNIT_TEXT,
                 package_settings.CERT_UNIT: package_settings.CERT_UNIT_TEXT}
        for unit, text in units.items():
            write(root / unit.lstrip("/"), text)
        for prog in ("usr/bin/xrdp-keygen", "bin/chown", "bin/chmod", "usr/bin/python3", "usr/sbin/make-ssl-cert",
                     "bin/ln", "bin/sh", "usr/sbin/xrdp"):                                   # what the units run
            write(root / prog, "#!/bin/sh\n", 0o755)
        res = subprocess.run(["systemd-analyze", "verify", f"--root={root}", *units], capture_output=True, text=True,
                             timeout=120, env=dict(os.environ, SYSTEMD_LOG_LEVEL="notice", LC_ALL="C"))
        self.assertEqual((res.returncode, res.stdout + res.stderr), (0, ""))


class HookFileTests(DpkgRoot):
    def test_the_hooks_under_their_old_names_go(self):
        old_apt, old_dpkg = (self.root / f.lstrip("/") for f in package_settings.OLD_HOOK_FILES)
        write(old_apt, "// Spectranox Security OS (package_settings.py): an earlier version\n")
        write(old_dpkg, "# Spectranox Security OS (package_settings.py): an earlier version\n")
        someone_elses = write(self.root / "etc/apt/apt.conf.d/99spectranox-settings-of-another", "// not this script's\n")
        self.as_the_build_leaves_it()
        res = self.settle()
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertFalse(os.path.lexists(old_apt))
        self.assertFalse(os.path.lexists(old_dpkg))
        self.assertTrue(someone_elses.exists())
        self.assertTrue((self.root / package_settings.APT_HOOK_FILE.lstrip("/")).is_file())
        self.assertTrue((self.root / package_settings.DPKG_HOOK_FILE.lstrip("/")).is_file())


class BuildContractTests(unittest.TestCase):
    """The rules name exactly what the build's steps change."""

    def read(self, rel):
        return (HERE.parent / rel).read_text(encoding="utf-8").replace("\r\n", "\n")

    def test_the_menu_folders_are_the_build_scripts_own(self):
        branding = self.read("live-build/scripts/apply-desktop-branding.sh")
        terminal = self.read("live-build/scripts/apply-hacker-terminal.sh")
        ai, skills = package_settings.MENU_SNIPPETS
        self.assertIn('snippet = """' + skills + '"""', branding)
        self.assertIn('snippet = """' + ai + '"""', terminal)
        for script in (branding, terminal):
            self.assertIn("-name '*applications.menu'", script)
        self.assertIn("<Name>SkillsUprise</Name>", self.read("live-build/scripts/build-desktop-branding-pack.py"))
        self.assertIn("ai-tools-frameworks.menu", terminal, "the folder has a menu file of its own")

    def test_the_other_settings_are_made_by_the_named_steps(self):
        opt = self.read("live-build/scripts/apply-os-optimizations.sh")
        self.assertIn('cat > "${ROOT}/etc/default/earlyoom"', opt)
        self.assertIn("/etc/xdg/autostart/vmware-user.desktop", opt)
        self.assertIn("/etc/xdg/tumbler/tumbler.rc", opt)
        rebrand = self.read("live-build/overlay/hooks/live/0100-rebrand-os.hook.chroot")
        self.assertIn("cat > /etc/skel/.zshrc", rebrand)
        self.assertIn(">> /etc/zsh/zshenv", rebrand)
        self.assertIn("ControlPort 9051", self.read("live-build/overlay/hooks/live/0350-parrot-tools.hook.chroot"))
        self.assertIn("/etc/default/grub.d/*kali*", self.read("live-build/overlay/hooks/live/0250-spectranox-boot-sequence.hook.chroot"))
        self.assertIn('echo "CRYPTSETUP=y" >> "$hook"', self.read("live-build/scripts/patch-iso-packages.sh"))

    def test_every_rule_has_its_way(self):
        self.assertEqual(len(package_settings.RULES), 11)
        for path, how, why in package_settings.RULES:
            self.assertIn(how, package_settings.SETTLE, path)
            self.assertTrue(why, path)
            if how == "package":
                self.assertIn(path, package_settings.CANDIDATES)

    def test_the_hooks_run_after_the_name_rules_and_are_not_named_like_the_settings_window(self):
        names_src = self.read("live-build/scripts/debrand_image.py")
        self.assertIn('"etc/apt/apt.conf.d/99spectranox-names"', names_src)
        self.assertIn('"etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg"', names_src)
        self.assertIn('"etc/dpkg/dpkg.cfg.d/spectranox-names"', names_src)
        apt = os.path.basename(package_settings.APT_HOOK_FILE)
        dpkg = os.path.basename(package_settings.DPKG_HOOK_FILE)
        self.assertEqual(sorted(["99spectranox-names", apt])[-1], apt, "apt reads its parts in this order")
        self.assertEqual(sorted(["spectranox-before-dpkg", "spectranox-names", dpkg])[-1], dpkg)
        for path in (package_settings.LOG, package_settings.APT_HOOK_FILE, package_settings.DPKG_HOOK_FILE):
            self.assertIn("spectranox-package-settings", path)
            self.assertNotRegex(path, r"spectranox-settings(\.log)?$", "the Settings window is spectranox-settings")
        # No __pycache__ in /usr/lib/spectranox-os: python3 -B wherever the image runs this.
        self.assertIn("/usr/bin/python3 -B /usr/lib/spectranox-os/package_settings.py --after-dpkg /",
                      package_settings.HOOK_RUN)
        self.assertIn(package_settings.HOOK_RUN, package_settings.APT_HOOK)
        self.assertIn(package_settings.HOOK_RUN, package_settings.DPKG_HOOK)
        self.assertNotRegex(package_settings.HOLD_UNIT_TEXT + package_settings.KEY_UNIT_TEXT + package_settings.CERT_UNIT_TEXT,
                            r"python3 (?!-B )")

    def test_the_menu_scripts_leave_the_merged_menu_files_alone(self):
        for script in ("apply-desktop-branding.sh", "apply-hacker-terminal.sh"):
            text = self.read(f"live-build/scripts/{script}")
            finds = re.findall(r"""find "\$\{ROOT\}/etc/xdg" [^)\n]*-name '\*applications\.menu'[^)\n]*""", text)
            self.assertEqual(len(finds), 1, script)
            self.assertIn("-not -path '*/applications-merged/*'", finds[0], script)

    @unittest.skipUnless(ON_LINUX, "runs the scripts' own find (Linux)")
    def test_the_menu_scripts_find_finds_only_the_menus_they_may_change(self):
        tree = Path(tempfile.mkdtemp(prefix="pkg-settings-menus-"))
        self.addCleanup(shutil.rmtree, tree, True)
        for rel in ("etc/xdg/menus/xfce-applications.menu", "etc/xdg/menus/gnome-applications.menu",
                    "etc/xdg/menus/applications-merged/kali-applications.menu",
                    "etc/xdg/xdg-kali-purple/menus/applications-merged/kali-applications.menu"):
            write(tree / rel, MENU_V1)
        for script in ("apply-desktop-branding.sh", "apply-hacker-terminal.sh"):
            text = self.read(f"live-build/scripts/{script}")
            find = re.findall(r"""find "\$\{ROOT\}/etc/xdg" [^)\n]*-name '\*applications\.menu'[^)\n]*""", text)[0]
            out = subprocess.run(["bash", "-c", find], env=dict(os.environ, ROOT=str(tree)), capture_output=True,
                                 text=True, timeout=60).stdout
            self.assertEqual(sorted(out.split()), sorted(str(tree / rel) for rel in (
                "etc/xdg/menus/xfce-applications.menu", "etc/xdg/menus/gnome-applications.menu")), script)

    def test_the_older_patches_settle_the_files_before_the_guard_signs(self):
        for script in ("patch-iso-terminal-ai.sh", "patch-iso-home-ui.sh", "patch-iso-desktop.sh",
                       "patch-iso-optimize.sh", "patch-iso-boot-sequence.sh"):
            with self.subTest(script=script):
                lines = self.read(f"live-build/scripts/{script}").split("\n")
                at_names = [i for i, line in enumerate(lines)
                            if line.startswith('python3 /workspace/live-build/scripts/debrand_image.py "$SQ"')]
                at_settle = [i for i, line in enumerate(lines)
                             if line == 'python3 -B /workspace/live-build/scripts/package_settings.py "$SQ"']
                at_guard = [i for i, line in enumerate(lines)
                            if line.startswith('bash /workspace/live-build/security/guard-root.sh "$SQ"')]
                self.assertEqual((len(at_names), len(at_settle), len(at_guard)), (1, 1, 1))
                self.assertLess(at_names[0], at_settle[0])
                self.assertLess(at_settle[0], at_guard[0])
                self.assertTrue(lines[at_settle[0] - 1].startswith("# "), "with a short comment")
                self.assertIn("set -euo pipefail", lines[:5], "the patch stops when something is left")


if __name__ == "__main__":
    unittest.main()
