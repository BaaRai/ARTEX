#!/usr/bin/env python3
"""No error tells about the OS's own data (the owner, 2026-12-24; docs/ERROR-MESSAGES.md):
three places the first round left.

  * The names systemd shows at start-up for Spectranox's own units ("Starting ...", "Failed to
    start ..."): the Description= lines live-build/scripts/apply-guard.sh writes. They are
    short plain names now, without the inner workings ("integrity", "queued reports",
    "signed", "license revoked").
  * The log of the name rules' package hooks (/var/log/spectranox-names.log, written by the
    hooks of live-build/scripts/debrand_image.py). It holds file paths and the text of a fault,
    so only root may read it: from its first line on, also when an earlier hook made it
    readable by everyone, and without changing the rights of anything the rules write.
    (The same for the package settings' log is in test_package_settings.py.)
  * The texts Spectranox gives the installer (live-build/home-ui/installer/
    spectranox-installer.templates): plain words, no name of the base system. What
    debrand_iso.py does with them is in test_debranding.py.

Each failure here is forced for real: the hook lines run as dpkg and apt run them (sh -c),
over a stand-in for the rules that fails with a fault text, and apply-guard.sh really writes
its units into a scratch root.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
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
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain, problems_in  # noqa: E402

LIVE_BUILD = HERE.parent / "live-build"
SCRIPTS = LIVE_BUILD / "scripts"
APPLY_GUARD = SCRIPTS / "apply-guard.sh"
IMAGE = SCRIPTS / "debrand_image.py"
TEXTS = LIVE_BUILD / "home-ui" / "installer" / "spectranox-installer.templates"
ON_LINUX = sys.platform.startswith("linux")
ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8")

# Every unit apply-guard.sh writes, and the name a user sees for it at start-up.
UNIT_NAMES = {
    "spectranox-guard-gate.service": "Spectranox start-up check",
    "spectranox-activation.service": "Spectranox license screen",
    "spectranox-guard-locked.service": "Spectranox start-up notice",
    "spectranox-regate.service": "Spectranox license screen (again)",
    "spectranox-guard-online.service": "Spectranox check after connecting",
    "spectranox-guard-flush.service": "Spectranox regular background check",
    "spectranox-guard-flush.timer": "Spectranox background check timer",
    "spectranox-update.service": "Spectranox update check",
    "spectranox-update.timer": "Spectranox update check",
}
# What the earlier names gave away: how the checks work and what is sent.
INNER_WORKINGS = re.compile(r"guard|integrity|revoked|queued|report|deliver|signed|activation|periodic|session|"
                            r"re-check|animation|access|lock", re.I)
BASE = re.compile(r"(?<![A-Za-z0-9])(kali|offsec|backtrack)(?![A-Za-z0-9])", re.I)


def load_module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.path.insert(0, str(Path(path).parent))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.remove(str(Path(path).parent))
    return mod


def units_in_the_script():
    """{unit: [its Description= lines]} as apply-guard.sh writes them (each unit is one block)."""
    text = APPLY_GUARD.read_text(encoding="utf-8").replace("\r\n", "\n")
    found = {}
    for unit, body in re.findall(r"^cat > \"\$SYSD/([^\"]+)\" <<'EOF'\n(.*?)^EOF$", text, re.S | re.M):
        found[unit] = re.findall(r"^Description=(.*)$", body, re.M)
    return text, found


class UnitNameTests(unittest.TestCase):
    """systemd shows a unit's Description on the start-up screen and in the messages every user
    can read: "Starting <it>...", "Failed to start <it>."."""

    def test_every_unit_has_its_plain_name(self):
        text, units = units_in_the_script()
        self.assertNotIn("\r", APPLY_GUARD.read_text(encoding="utf-8", newline=""), "LF line ends")
        self.assertEqual({unit: lines for unit, lines in units.items() if lines},
                         {unit: [name] for unit, name in UNIT_NAMES.items()})
        self.assertEqual(len(re.findall(r"^Description=", text, re.M)), len(UNIT_NAMES),
                         "a Description outside the units known here: give it a plain name and add it")

    def test_the_names_show_no_inner_workings(self):
        for unit, name in UNIT_NAMES.items():
            with self.subTest(unit=unit):
                self.assertNotRegex(name, INNER_WORKINGS)
                self.assertNotRegex(name, BASE)
                self.assertNotIn(":", name)
                self.assertLessEqual(len(name), 40)
                self.assertTrue(name.startswith("Spectranox "))
                assert_plain(name)
                # As systemd puts it on the screen.
                for line in (f"Starting {name}...", f"Started {name}.", f"Failed to start {name}.",
                             f"Finished {name}."):
                    assert_plain(line, sentence=True)

    def test_the_earlier_names_would_not_pass(self):
        # The checks above bite: each name the script had before is refused by one of them.
        earlier = ("Spectranox Guard start-up checks (integrity and license)",
                   "Spectranox activation screen (after the boot animation, before the desktop)",
                   "Spectranox Guard access-locked notice",
                   "Spectranox: end the session and ask for activation again (license revoked)",
                   "Spectranox Guard: send queued reports and re-check the license",
                   "Spectranox Guard: periodic delivery of queued reports",
                   "Spectranox OS signed update check", "Spectranox OS periodic signed update check")
        for name in earlier:
            with self.subTest(name=name):
                self.assertRegex(name, INNER_WORKINGS)
                self.assertNotIn(name, APPLY_GUARD.read_text(encoding="utf-8"))

    @unittest.skipUnless(ON_LINUX and shutil.which("bash") and shutil.which("install"), "needs Linux (the builder)")
    def test_the_script_really_writes_these_names(self):
        tmp = Path(tempfile.mkdtemp(prefix="unit-names-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        res = subprocess.run(["bash", str(APPLY_GUARD), str(tmp), str(HERE), str(LIVE_BUILD)], capture_output=True,
                             text=True, timeout=300, env=ENV)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        written = {}
        for unit in UNIT_NAMES:
            path = tmp / "etc/systemd/system" / unit
            self.assertTrue(path.is_file(), unit)
            written[unit] = re.findall(r"^Description=(.*)$", path.read_text(encoding="utf-8"), re.M)
        self.assertEqual(written, {unit: [name] for unit, name in UNIT_NAMES.items()})
        if shutil.which("systemd-analyze"):
            for unit in UNIT_NAMES:
                out = subprocess.run(["systemd-analyze", "verify", str(tmp / "etc/systemd/system" / unit)],
                                     capture_output=True, text=True, timeout=120, env=ENV)
                self.assertNotIn("Description", out.stdout + out.stderr, unit)


class InstallerTextTests(unittest.TestCase):
    """The texts Spectranox gives the installer, shown in every language as they are."""

    def test_every_text_is_plain_and_names_no_other_system(self):
        raw = TEXTS.read_bytes()
        self.assertNotIn(b"\r", raw, "LF line ends: the installer reads the file as it is")
        self.assertTrue(raw.endswith(b"\n"))
        iso = load_module(SCRIPTS / "debrand_iso.py", "debrand_iso_leftovers")
        fields = iso.template_fields(raw.decode("utf-8"))
        # One text is a message, not the name of a step: what the installer says before its disk
        # step when the largest disk is too small (2026-12-31). It carries the size it found.
        message = fields.pop("spectranox/disk-too-small")
        self.assertEqual(message["Type"], "error")
        self.assertTrue(message["Description"].startswith("This disk is too small"))
        self.assertIn("${HAVE} GB", message["Description"])
        self.assertIn("at least 40 GB", message["Description"])
        self.assertNotRegex(message["Description"], BASE)
        self.assertEqual({name: f.get("Description") for name, f in fields.items()}, {
            "finish-install/progress/kali-finish-install": "Setting up the software sources and the new account...",
            "finish-install/progress/spectranox-free-user-name": "Checking the user name...",
            "anna/progress_step_retr": "Loading a component...",
            "anna/progress_step_conf": "Loading a component...",
            "finish-install/progress/update-initramfs": "Preparing the start files...",
            "finish-install/progress/remove-live-packages": "Removing what only the live system needs...",
            # The installer shows "Running <program name>..." for a finishing step without a text of
            # its own (seen in a real installation, 2026-12-24): each such step gets a plain one.
            **{"finish-install/progress/" + step: "Finishing the installation..." for step in (
                "kickseed", "espeakup", "speakup", "open-iscsi", "final-message", "netcfg-copy-config",
                "cleanup", "mdcfg", "partman-md", "eatmydata-udeb", "mtab", "hvcgetty", "base-installer",
                "console", "random-seed", "release-dhcp-lease", "exit-installer", "brltty", "preseed",
                "rootskel", "hw-detect")},
            # A package the installer lists in its main menu by its own short description, which
            # names the system the base is built from (the owner, 2026-12-24): its menu text.
            "debian-installer/openssh-client-udeb/title": "Secure shell (SSH) client",
        })
        for name, f in fields.items():
            with self.subTest(template=name):
                self.assertEqual(sorted(f), ["Description", "Type"], "one text for every language, nothing filled in")
                self.assertEqual(f["Type"], "text")
                self.assertNotRegex(f["Description"], BASE)
                self.assertNotIn("${", f["Description"], "no package or file name is put into the text")
                # A step's text is a sentence; an item of the main menu is a label.
                assert_plain(f["Description"], sentence=not name.endswith("/title"))


# A stand-in for the rules, as a hook would run them: it notes the rights the log has at that
# moment, writes a file of its own, and fails the way the rules do: with the text of the fault.
STAND_IN = r'''import os, stat, sys
log, notes, made = sys.argv[1:4]
with open(notes, "a") as fh:
    fh.write(oct(stat.S_IMODE(os.stat(log).st_mode)) + " " + " ".join(sys.argv[4:]) + "\n")
with open(made, "w") as fh:
    fh.write("x\n")
print("this goes to nobody")
print("spectranox: a name rule was not applied again (themes: [Errno 30] Read-only file system: "
      "'/usr/share/themes/Spectranox-Dark')", file=sys.stderr)
sys.exit(1)
'''
FAULT = "[Errno 30] Read-only file system: '/usr/share/themes/Spectranox-Dark'"


@unittest.skipUnless(ON_LINUX and shutil.which("sh"), "needs a POSIX shell (the builder)")
class NamesHookLogTests(unittest.TestCase):
    """/var/log/spectranox-names.log: what the name rules' hooks could not do."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="names-log-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.image = load_module(IMAGE, "debrand_image_leftovers")
        self.log = self.tmp / "var-log" / "spectranox-names.log"
        self.log.parent.mkdir()
        self.notes = self.tmp / "notes.txt"
        self.made = self.tmp / "made-by-the-rules"
        self.stand_in = self.tmp / "stand-in.py"
        self.stand_in.write_text(STAND_IN)

    def lines(self):
        """The three commands as the image's hook files hold them: (name, command)."""
        apt = re.search(r'^DPkg::Post-Invoke \{ "(.*)"; \};$', self.image.APT_HOOK, re.M)
        self.assertIsNotNone(apt, "apt's hook is no longer one quoted command")
        found = [("apt, after a package change", apt.group(1))]
        for key in ("pre-invoke=", "post-invoke="):
            line = [l for l in self.image.DPKG_HOOK.splitlines() if l.startswith(key)]
            self.assertEqual(len(line), 1, key)
            found.append((f"dpkg, {key.rstrip('=')}", line[0][len(key):]))
        return found

    def run_line(self, command):
        """COMMAND as dpkg and apt run it (sh -c), with the usual rights for new files (022)."""
        tool = "/usr/lib/spectranox-os/debrand_image.py"
        self.assertIn(tool, command)
        self.assertIn("/var/log/spectranox-names.log", command)
        cmd = (command.replace("[ -f " + tool + " ]", "true")
                      .replace(tool, f"{self.stand_in} {self.log} {self.notes} {self.made}")
                      .replace("/usr/bin/python3", sys.executable)
                      .replace("/var/log/spectranox-names.log", str(self.log)))
        self.assertNotIn("/var/log/", cmd)
        env = {k: v for k, v in ENV.items() if k != "DPKG_FRONTEND_LOCKED"}
        return subprocess.run(["sh", "-c", "umask 022; " + cmd], capture_output=True, text=True, timeout=60, env=env)

    def mode(self, path):
        return stat.S_IMODE(os.lstat(path).st_mode)

    def test_the_log_is_for_root_only_from_its_first_line_on(self):
        self.assertTrue(problems_in(FAULT), "the fault text is of the kind no user may see")
        for name, command in self.lines():
            with self.subTest(hook=name):
                for path in (self.log, self.notes, self.made):
                    if path.exists():
                        path.unlink()
                res = self.run_line(command)
                self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""),
                                 "nothing reaches the screen, and the package tool goes on")
                self.assertEqual(self.mode(self.log), 0o600)
                self.assertIn(FAULT, self.log.read_text(), "the detail is kept, for root")
                self.assertTrue(self.notes.read_text().startswith("0o600 --"),
                                "closed before the rules write their first line: " + self.notes.read_text())
                self.assertEqual(self.mode(self.made), 0o644, "what the rules write keeps the usual rights")

    def test_a_log_an_earlier_hook_left_open_is_closed_and_kept(self):
        for name, command in self.lines():
            with self.subTest(hook=name):
                self.notes.unlink(missing_ok=True)
                self.log.write_text("an earlier line\n")
                os.chmod(self.log, 0o644)
                res = self.run_line(command)
                self.assertEqual((res.returncode, res.stdout, res.stderr), (0, "", ""))
                self.assertEqual(self.mode(self.log), 0o600)
                self.assertTrue(self.notes.read_text().startswith("0o600 --"), self.notes.read_text())
                text = self.log.read_text()
                self.assertTrue(text.startswith("an earlier line\n"), "nothing is lost")
                self.assertIn(FAULT, text)

    def test_a_folder_that_cannot_be_written_never_stops_the_package_tool(self):
        shutil.rmtree(self.log.parent)
        for name, command in self.lines():
            with self.subTest(hook=name):
                res = self.run_line(command)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout, "")
                self.assertNotIn(FAULT, res.stderr)

    def test_the_hook_files_say_who_can_read_the_log(self):
        self.assertIn("// /var/log/spectranox-names.log, which only root can read.\n", self.image.APT_HOOK)
        self.assertEqual(self.image.LOG, "/var/log/spectranox-names.log")
        for name, command in self.lines():
            with self.subTest(hook=name):
                first = "(umask 077; : >>/var/log/spectranox-names.log) 2>/dev/null; chmod 600 /var/log/spectranox-names.log 2>/dev/null; "
                self.assertIn("then " + first + "/usr/bin/python3 ", command)
                self.assertEqual(command.count("umask"), 1, "the closed rights hold for the log alone")
                self.assertTrue(command.endswith(">/dev/null 2>>/var/log/spectranox-names.log || true; fi"))
                self.assertNotIn('"', command.replace('"$DPKG_FRONTEND_LOCKED"', ""), "apt holds the command in quotes")

    @unittest.skipUnless(shutil.which("apt-config"), "needs apt-config")
    def test_apt_reads_the_command_as_it_is_written(self):
        # The hook file as apt itself reads it: one command, nothing cut at a ";" or a quote.
        conf = self.tmp / "99spectranox-names"
        conf.write_text(self.image.APT_HOOK)
        res = subprocess.run(["apt-config", "dump", "DPkg::Post-Invoke"], capture_output=True, text=True, timeout=60,
                             env=dict(ENV, APT_CONFIG=str(conf)))
        self.assertEqual(res.returncode, 0, res.stderr)
        ours = [l for l in res.stdout.splitlines() if "debrand_image.py" in l]
        self.assertEqual(ours, ['DPkg::Post-Invoke:: "' + self.lines()[0][1] + '";'])

    @unittest.skipUnless(shutil.which("dpkg") and shutil.which("dpkg-deb") and hasattr(os, "geteuid") and os.geteuid() == 0,
                         "needs dpkg and root (the builder)")
    def test_a_real_dpkg_run_writes_the_log_for_root_only(self):
        # dpkg itself runs the two lines (its --pre-invoke and --post-invoke take what the
        # hook file's lines hold) around the install of a small package.
        root = self.root_with_log()[0]
        (root / "var/log/spectranox-names.log").unlink()
        tree = self.tmp / "pkg"
        (tree / "DEBIAN").mkdir(parents=True)
        (tree / "DEBIAN/control").write_text("Package: wl-standin\nVersion: 1\nArchitecture: all\n"
                                             "Maintainer: Test <test@example.test>\nDescription: a stand-in\n")
        (tree / "usr/share/wl-standin").mkdir(parents=True)
        (tree / "usr/share/wl-standin/file").write_text("x\n")
        deb = self.tmp / "wl-standin_1_all.deb"
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(tree), str(deb)], check=True, capture_output=True)
        tool = "/usr/lib/spectranox-os/debrand_image.py"
        options = []
        for (name, command), option in zip(self.lines()[1:], ("--pre-invoke=", "--post-invoke=")):
            options.append(option + command.replace("[ -f " + tool + " ]", "true")
                           .replace(tool, f"{self.stand_in} {self.log} {self.notes} {self.made}")
                           .replace("/usr/bin/python3", sys.executable).replace("/var/log/spectranox-names.log", str(self.log)))
        env = {k: v for k, v in ENV.items() if k != "DPKG_FRONTEND_LOCKED"}
        res = subprocess.run(["sh", "-c", 'umask 022; exec "$@"', "sh", "dpkg", "--root", str(root), "--force-not-root",
                              "--force-script-chrootless", *options, "-i", str(deb)],
                             capture_output=True, text=True, timeout=120, env=env, stdin=subprocess.DEVNULL)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertNotIn(FAULT, res.stdout + res.stderr, "the fault text is not shown by the package tool")
        self.assertNotIn("this goes to nobody", res.stdout + res.stderr)
        self.assertEqual(self.notes.read_text(), "0o600 --before-dpkg /\n0o600 --after-update /\n")
        self.assertEqual(self.mode(self.log), 0o600)
        self.assertEqual(self.log.read_text().count(FAULT), 2)
        self.assertEqual(self.mode(root / "usr/share/wl-standin/file"), 0o644, "the package's files keep their rights")

    def root_with_log(self, mode=0o644):
        root = Path(tempfile.mkdtemp(prefix="root-", dir=self.tmp))
        for folder in ("var/lib/dpkg/info", "var/lib/dpkg/updates"):       # an empty system, as dpkg knows one
            (root / folder).mkdir(parents=True)
        (root / "var/lib/dpkg/status").write_text("")
        log = root / "var/log/spectranox-names.log"
        log.parent.mkdir(parents=True)
        log.write_text("an earlier line\n")
        os.chmod(log, mode)
        return root, log

    def test_the_rules_themselves_close_a_log_left_open(self):
        # A computer whose hook files are still the earlier ones (they make the file open to
        # all), and an image an earlier build wrote the file into: the rules close it when
        # they are installed and each time a hook runs them, before they write a line.
        for how in ("--after-update", "--before-dpkg"):
            with self.subTest(how=how):
                root, log = self.root_with_log()
                res = subprocess.run([sys.executable, str(IMAGE), how, str(root)], capture_output=True, text=True,
                                     timeout=120, env=ENV)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(self.mode(log), 0o600)
                self.assertEqual(log.read_text(), "an earlier line\n")
        with self.subTest(how="the build"):
            root, log = self.root_with_log()
            with contextlib.redirect_stdout(io.StringIO()):
                self.image.debrand_boot_menu(str(root), "")
            self.assertEqual(self.mode(log), 0o600)
            self.assertEqual((root / "etc/apt/apt.conf.d/99spectranox-names").read_text(), self.image.APT_HOOK)
            self.assertEqual((root / "etc/dpkg/dpkg.cfg.d/spectranox-before-dpkg").read_text(), self.image.DPKG_HOOK)

    def test_closing_the_log_goes_through_no_link_and_needs_no_log(self):
        root, log = self.root_with_log()
        elsewhere = self.tmp / "elsewhere.txt"
        elsewhere.write_text("not the log\n")
        os.chmod(elsewhere, 0o644)
        log.unlink()
        self.assertFalse(self.image.root_only_log(str(root)), "no log: nothing to do")
        log.symlink_to(elsewhere)
        self.assertFalse(self.image.root_only_log(str(root)))
        self.assertEqual(self.mode(elsewhere), 0o644, "never through a link")
        log.unlink()
        log.mkdir()
        self.assertFalse(self.image.root_only_log(str(root)), "a folder of that name is left")
        log.rmdir()
        log.write_text("x\n")
        os.chmod(log, 0o640)
        self.assertTrue(self.image.root_only_log(str(root)))
        self.assertEqual(self.mode(log), 0o600)
        self.assertFalse(self.image.root_only_log(str(root)), "closed already")


if __name__ == "__main__":
    unittest.main()
