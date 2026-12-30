#!/usr/bin/env python3
"""The OPSEC switch and the Tor identity engine show and keep no internals.

What is checked here (docs/ERROR-MESSAGES.md):

  * the detail of a fault goes to the root-only detail log through the guard, with a code, and to
    no file in the folder of notes (which is in the home folder of whoever runs the command);
  * the folder of notes is used only when it is a real folder of the caller with rights 0700,
    never a link, never somebody else's, never a fixed folder under /tmp; without a safe folder
    nothing is written and a plain sentence is the answer;
  * notes and the worker's output file are never written through a link;
  * the worker's output file keeps only its last part;
  * every sentence a person can read is plain and uses no dash as punctuation.

No root rights, firewall, network or Tor are needed and nothing outside a temporary folder is
written: commands are recorded instead of run, and /run is replaced by the temporary folder.
"""
import contextlib
import io
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import DetailLog, assert_plain, exception_text_uses  # noqa: E402

import spectranox_opsec_switch as opsec  # noqa: E402
import spectranox_tor_identity as tor  # noqa: E402

MODULES = (opsec, tor)
ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
OLD_FALLBACK = "/tmp/spectranox-state"
REAL_FALLBACK = {mod.__name__: mod._ROOT_FALLBACK_DIR for mod in MODULES}
# A dash used as punctuation: a long dash anywhere, or a short one with a space on each side.
DASH = re.compile(r"[\u2012-\u2015]|\s-{1,2}\s")
EXIT_IP = "185.100.200.1"
OTHER_UID = 12345


def mode_of(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="g-opsec-")))
        self.state = self.tmp / "state"
        self.enterContext(mock.patch.dict(os.environ))
        os.environ["SPECTRANOX_STATE_DIR"] = str(self.state)
        os.environ.pop("XDG_STATE_HOME", None)
        self.assertIsNotNone(opsec.guard, "the guard library was not found beside the switch")
        self.assertIsNotNone(tor.guard, "the guard library was not found beside the Tor engine")
        self.log = DetailLog(self, opsec.guard, tor.guard)
        self.indicator = self.tmp / "run" / "opsec-indicator.json"
        self.fallback = self.tmp / "root-run" / "state"
        self.enterContext(mock.patch.object(opsec, "_INDICATOR_PATH", str(self.indicator)))
        for mod in MODULES:
            self.enterContext(mock.patch.object(mod, "_ROOT_FALLBACK_DIR", str(self.fallback)))
        was_there = os.path.lexists(OLD_FALLBACK)
        self.addCleanup(lambda: self.assertEqual(os.path.lexists(OLD_FALLBACK), was_there,
                                                 "the fixed folder under /tmp was made or removed"))

    def patch(self, target, name, value):
        self.enterContext(mock.patch.object(target, name, value))

    def no_dash(self, text):
        self.assertIsNone(DASH.search(text), f"a dash is used as punctuation in: {text!r}")

    def sentence(self, text, allow=(), where=""):
        assert_plain(text, allow=allow, sentence=True, where=where)
        self.no_dash(text)

    def files_under(self, folder) -> dict:
        found = {}
        for base, _dirs, names in os.walk(folder):
            for name in names:
                path = os.path.join(base, name)
                if not os.path.islink(path):
                    with open(path, "rb") as fh:
                        found[path] = fh.read()
        return found

    def assert_not_kept_in(self, folder, *markers):
        for path, data in self.files_under(folder).items():
            self.assertFalse(path.endswith(".log") and data, f"a log with text in it: {path}")
            for marker in markers:
                self.assertNotIn(marker.encode(), data, f"{marker!r} was written to {path}")

    def state_is_a_link(self) -> Path:
        """The folder of notes is a link to a folder somebody prepared: it must never be used."""
        real = self.tmp / "prepared"
        real.mkdir(mode=0o755)
        os.chmod(real, 0o755)
        os.symlink(real, self.state)
        return real


class OpsecBase(Base):
    """Root on a computer with every tool, as test_opsec_switch.py has it: commands are recorded,
    every look at the network is a stand-in."""

    def setUp(self):
        super().setUp()
        self.ran = []
        case = self

        def fake_run(plan, cmd, timeout=20.0, check=False, input_text=None):
            plan.steps.append(list(cmd))
            case.ran.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        def fake_tor_up(plan):
            case.ran.append(["iptables", "-A", "OUTPUT", "-m", "owner", "--uid-owner", "123", "-j", "ACCEPT"])
            return True, ""

        self.notes = []
        for name, value in (
                ("_is_root", lambda: True), ("_have", lambda _b: True), ("_default_iface", lambda: "eth0"),
                ("_public_ip_direct", lambda timeout=6.0: "5.6.7.8"),
                ("_iface_mac", lambda iface: "aa:bb:cc:dd:ee:ff"), ("_tor_uid", lambda: 123),
                ("_tor_bootstrapped", lambda *a, **k: True), ("_tor_exit_ip", lambda *a, **k: EXIT_IP),
                ("_killswitch_armed", lambda: True), ("_check_direct_blocked", lambda *a, **k: True),
                ("_check_dns_direct_blocked", lambda *a, **k: True), ("_ensure_torrc_include", lambda: None),
                ("_vpn_iface", lambda: "tun0"),
                ("_check_names_resolve", lambda *a, **k: True), ("_check_through_tunnel", lambda *a, **k: True),
                ("_physical_iface", lambda *a, **k: "eth0"), ("_proxy_answers", lambda proxy: True),
                ("_public_ip_via_proxy", lambda *a, **k: "198.51.100.7"),
                # the settings files of the system the switch changes: stand-ins in the test's folder
                ("_TORRC_DROPIN", str(self.tmp / "etc" / "torrc.d" / "spectranox-opsec.conf")),
                ("_TORRC_MAIN", str(self.tmp / "etc" / "torrc")),
                ("_RESOLV_CONF", str(self.tmp / "etc" / "resolv.conf")),
                ("_pin_dns_tor", lambda plan: case.ran.append(["write", "names"])),
                ("_restore_dns", lambda plan: case.ran.append(["restore", "names"])),
                ("_randomize_mac", lambda plan, iface: (True, "aa:bb:cc:dd:ee:ff", "02:11:22:33:44:55")),
                ("_tor_transport_up", fake_tor_up),
                ("_run", lambda cmd, timeout=15.0: subprocess.CompletedProcess(cmd, 0, "*filter\nCOMMIT\n", "")),
                ("_progress", lambda pct, note: case.notes.append(note))):
            self.patch(opsec, name, value)
        self.patch(opsec._Plan, "run", fake_run)


# --------------------------------------------------------------------------- 1. where details go

class OpsecDetailsGoToTheDetailLog(OpsecBase):
    def test_a_tunnel_that_does_not_come_up(self):
        self.patch(opsec, "_tor_transport_up", lambda plan: (False, "tor did not bootstrap MARK-7731 /etc/tor/torrc"))
        res = opsec.cover("tor")
        self.assertFalse(res["ok"])
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        self.assertTrue(opsec.is_active(), "a failed turn-on must leave the computer sealed")
        lines = [line for line in self.log.lines() if " opsec tunnel_not_up " in line]
        self.assertEqual(len(lines), 1, self.log.text())
        self.assertIn("MARK-7731", lines[0])
        self.assertNotIn("MARK-7731", json.dumps(res))
        self.assert_not_kept_in(self.state, "MARK-7731", "torrc")
        self.assertFalse((self.state / "opsec.log").exists())
        self.sentence(res["message"])

    def test_checks_that_do_not_pass(self):
        self.patch(opsec, "_check_direct_blocked", lambda *a, **k: False)
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
        lines = [line for line in self.log.lines() if " opsec checks_not_passed " in line]
        self.assertEqual(len(lines), 1, self.log.text())
        self.assertIn("direct_blocked", lines[0])
        self.assert_not_kept_in(self.state, "direct_blocked", "verify incomplete")
        self.assertNotIn("direct_blocked", res["message"])

    def test_a_command_that_cannot_be_started_or_fails(self):
        self.enterContext(mock.patch.object(opsec._Plan, "run", REAL_PLAN_RUN))   # not the recorder
        boom = OSError(2, "No such file or directory")
        with mock.patch.object(opsec.subprocess, "run", side_effect=boom):
            cp = opsec._Plan(False).run(["iptables", "-P", "OUTPUT", "DROP"], check=True)
        self.assertEqual((cp.returncode, cp.stdout, cp.stderr), (126, "", ""),
                         "the error's own text must not travel on in the result")
        failed = subprocess.CompletedProcess(["iptables"], 3, "", "iptables v1.8: MARK-12 can't initialize")
        with mock.patch.object(opsec.subprocess, "run", return_value=failed):
            opsec._Plan(False).run(["iptables", "-F"], check=True)
        text = self.log.text()
        self.assertRegex(text, r" opsec command_not_run .*'-P', 'OUTPUT', 'DROP'.*FileNotFoundError")
        self.assertRegex(text, r" opsec command_failed .*MARK-12")
        self.assert_not_kept_in(self.tmp / "state", "FileNotFound", "No such file", "MARK-12")

    def test_a_look_at_the_network_that_cannot_be_started(self):
        self.enterContext(mock.patch.object(opsec, "_run", REAL_RUN))
        with mock.patch.object(opsec.subprocess, "run", side_effect=OSError(13, "Permission denied")):
            cp = opsec._run(["ip", "-o", "link"])
        self.assertEqual((cp.returncode, cp.stdout, cp.stderr), (126, "", ""))
        self.assertRegex(self.log.text(), r" opsec probe_not_run .*'ip', '-o', 'link'.*PermissionError")
        self.assert_not_kept_in(self.tmp / "state", "PermissionError", "Permission denied")

    def test_the_light_for_the_desktop_that_cannot_be_written(self):
        blocker = self.tmp / "run"
        blocker.write_text("a file where the folder should be")
        opsec._write_indicator("COVERED", "tor")
        self.assertRegex(self.log.text(), r" opsec indicator_not_written ")
        self.assert_not_kept_in(self.state, "indicator write")

    def test_without_the_guard_nothing_is_said_and_nothing_is_kept(self):
        self.patch(opsec, "_tor_transport_up", lambda plan: (False, "MARK-7732"))
        for stand_in in (None, types.SimpleNamespace(detail_log=mock.Mock(side_effect=RuntimeError("MARK-7733")))):
            with self.subTest(guard=stand_in), mock.patch.object(opsec, "guard", stand_in):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    opsec._log("anything", "MARK-7734")
                    res = opsec.cover("tor")
                    opsec.expose()
                self.assertEqual(out.getvalue() + err.getvalue(), "")
                self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)")
                self.assert_not_kept_in(self.tmp, "MARK-7732", "MARK-7733", "MARK-7734")
        self.assertEqual(self.log.text(), "")


REAL_PLAN_RUN = opsec._Plan.run
REAL_RUN = opsec._run


class TorDetailsGoToTheDetailLog(Base):
    def closed_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    def test_tor_that_cannot_be_reached(self):
        self.patch(tor, "CONTROL_PORT", self.closed_port())
        self.patch(tor.shutil, "which", lambda name: None)
        self.patch(tor, "_tor_pid", lambda: None)
        ok, detail = tor._control_new_identity(timeout=3)
        self.assertEqual((ok, detail), (False, "control port unreachable"),
                         "the error's own text must not travel on in the result")
        res = tor.new_identity(check_ip=False)
        self.assertFalse(res["ok"])
        self.assertEqual(res["message"], "Could not reach Tor to change your identity. "
                                         "Check that Tor is running, then try again.")
        self.sentence(res["message"])
        text = self.log.text()
        self.assertRegex(text, r" tor tor_not_reached .*ConnectionRefusedError")
        self.assertRegex(text, r" tor new_identity_failed ")
        self.assert_not_kept_in(self.tmp / "state", "Refused", "unreachable")
        self.assertFalse((self.state / "tor-identity.log").exists())

    def test_a_key_file_that_cannot_be_read(self):
        # A stand-in control port that asks for the key file; the file is a folder, so reading fails.
        cookie = self.tmp / "MARK-21-cookie"
        cookie.mkdir()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        import threading

        def serve():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                fh = conn.makefile("rwb")
                fh.readline()
                fh.write(f'250-AUTH METHODS=COOKIE COOKIEFILE="{cookie}"\r\n250 OK\r\n'.encode())
                fh.flush()
                fh.readline()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.patch(tor, "CONTROL_PORT", srv.getsockname()[1])
        self.patch(tor, "_COOKIE_CANDIDATES", ())
        self.patch(tor.os.path, "isfile", lambda p: True)
        ok, detail = tor._control_new_identity(timeout=3)
        thread.join(timeout=3)
        self.assertEqual((ok, detail), (False, "cookie file not readable"))
        self.assertRegex(self.log.text(), r" tor cookie_not_read .*MARK-21-cookie")
        self.assert_not_kept_in(self.tmp / "state", "MARK-21")

    def test_without_the_guard_nothing_is_said_and_nothing_is_kept(self):
        self.patch(tor, "_control_new_identity", lambda timeout=10.0: (False, "MARK-31"))
        self.patch(tor.shutil, "which", lambda name: None)
        self.patch(tor, "_tor_pid", lambda: None)
        for stand_in in (None, types.SimpleNamespace(detail_log=mock.Mock(side_effect=RuntimeError("MARK-32")))):
            with self.subTest(guard=stand_in), mock.patch.object(tor, "guard", stand_in):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    tor._log("anything", "MARK-33")
                    res = tor.new_identity(check_ip=False)
                self.assertEqual(out.getvalue() + err.getvalue(), "")
                self.assertFalse(res["ok"])
                self.assert_not_kept_in(self.tmp, "MARK-31", "MARK-32", "MARK-33")
        self.assertEqual(self.log.text(), "")


class TheCodeItself(unittest.TestCase):
    def sources(self):
        for mod in MODULES:
            yield mod.__name__, Path(mod.__file__).read_text(encoding="utf-8")

    def test_no_log_file_of_their_own_and_no_fixed_folder(self):
        for name, src in self.sources():
            with self.subTest(file=name):
                self.assertNotIn(OLD_FALLBACK, src)
                self.assertNotIn("spectranox-state", src)
                self.assertNotIn('"opsec.log"', src)
                self.assertNotIn('"tor-identity.log"', src)
                self.assertNotIn("os.chmod(", src, "rights are set on the opened file, not through a name")

    def test_every_detail_has_a_code(self):
        for name, src in self.sources():
            with self.subTest(file=name):
                calls = re.findall(r"(?<![\w.])_log\(([^\n]*)", src)
                calls = [c for c in calls if not c.startswith("code: str")]
                self.assertGreater(len(calls), 8)
                for call in calls:
                    self.assertRegex(call, r'^"[a-z][a-z0-9_]{2,39}",', f"no code first in _log({call}")

    def test_an_error_is_turned_into_text_only_for_the_detail_log(self):
        for name, src in self.sources():
            with self.subTest(file=name):
                allowed = ("detail_log", "_detail", "_exc_text", "_log")
                self.assertEqual(exception_text_uses(src, allowed_calls=allowed), [])
                self.assertEqual(exception_text_uses(src, allowed_calls=allowed, strict=True), [])

    def test_the_guard_is_looked_for_where_the_updater_looks(self):
        for name, src in self.sources():
            with self.subTest(file=name):
                self.assertIn('"/usr/local/lib/spectranox/spectranox_guard.py"', src)
                self.assertIn('os.path.join(here, "spectranox_guard.py")', src)

    def test_a_guard_that_cannot_be_loaded_gives_none(self):
        for mod in MODULES:
            with self.subTest(file=mod.__name__):
                with mock.patch.object(mod.os.path, "isfile", return_value=False):
                    self.assertIsNone(mod._load_guard())
                with mock.patch.object(mod.importlib.util, "spec_from_file_location",
                                       side_effect=SyntaxError("a damaged file")):
                    self.assertIsNone(mod._load_guard())


# --------------------------------------------------------------------------- 2. the folder of notes

class TheFolderOfNotes(Base):
    def each(self):
        for mod in MODULES:
            with self.subTest(file=mod.__name__):
                yield mod

    def test_a_new_folder_is_made_private(self):
        for mod in self.each():
            self.assertEqual(mod._state_dir(), str(self.state))
            self.assertTrue(stat.S_ISDIR(os.lstat(self.state).st_mode))
            self.assertEqual(mode_of(self.state), 0o700)
            self.assertEqual(mod._state_path("x.json"), str(self.state / "x.json"))

    def test_the_callers_own_wider_folder_is_narrowed(self):
        for mod in self.each():
            self.state.mkdir(exist_ok=True)
            os.chmod(self.state, 0o755)
            self.assertEqual(mod._state_dir(), str(self.state))
            self.assertEqual(mode_of(self.state), 0o700)

    def test_a_link_is_never_used(self):
        real = self.state_is_a_link()
        for mod in self.each():
            self.assertEqual(mod._state_dir(), "")
            self.assertEqual(mod._state_path("opsec.json"), "")
            self.assertEqual(mode_of(real), 0o755, "the folder behind the link was touched")
            self.assertEqual(os.listdir(real), [])

    def test_a_link_to_the_callers_own_private_folder_is_never_used(self):
        # The link's own entry is looked at, not what it points to: behind this link is a folder
        # that would pass every check (the caller's own, rights 0700).
        real = self.tmp / "mine"
        real.mkdir(mode=0o700)
        os.chmod(real, 0o700)
        os.symlink(real, self.state)
        for mod in self.each():
            self.assertFalse(mod._safe_dir(str(self.state)))
            self.assertEqual(mod._state_dir(), "")
            self.assertEqual(mod._state_path("opsec.json"), "")
            self.assertEqual(os.listdir(real), [])
        self.assertTrue(os.path.islink(self.state), "the link itself was replaced")

    def test_a_name_swapped_for_a_link_after_the_look_is_not_opened(self):
        # The folder is the caller's own but too wide, so it is opened to narrow it. If the name
        # has become a link by then, the open must fail instead of going where the link points.
        real = self.state_is_a_link()
        true_lstat = os.lstat
        for mod in self.each():
            looks = []

            def lstat_before_the_swap(path, *a, **kw):
                if str(path) == str(self.state) and not looks:
                    looks.append(path)
                    return os.stat(path)                   # what was there before the swap: a folder
                return true_lstat(path, *a, **kw)

            with mock.patch.object(mod.os, "lstat", lstat_before_the_swap):
                self.assertFalse(mod._safe_dir(str(self.state)))
            self.assertEqual(len(looks), 1, "the stand-in was not used")
            self.assertEqual(mode_of(real), 0o755, "the folder behind the link was narrowed")
            self.assertEqual(os.listdir(real), [])

    def sticky_folder(self) -> Path:
        """A folder as /tmp: open to all, and nobody can move or remove another user's things."""
        sticky = self.tmp / "sticky"
        sticky.mkdir()
        os.chmod(sticky, 0o1777)
        for name in ("rootowned", "rootowned2"):
            (sticky / name).mkdir(mode=0o755)
            os.chmod(sticky / name, 0o755)
        return sticky

    @unittest.skipUnless(ROOT, "the check of the folders above is for root")
    def test_root_never_goes_through_another_users_link_on_the_way(self):
        sticky = self.sticky_folder()
        link = sticky / "lnk"
        os.symlink(sticky / "rootowned", link)
        os.lchown(link, OTHER_UID, OTHER_UID)
        os.environ["SPECTRANOX_STATE_DIR"] = str(link / "spectranox")
        for mod in self.each():
            self.assertFalse(mod._safe_dir(str(link / "spectranox")))
            self.assertEqual(mod._state_dir(), "")
            self.assertEqual(mod._state_path("opsec.json"), "")
            with self.assertRaises(OSError):
                mod._write_json_private(mod._state_path("opsec.json"), {"active": True})
            # Also when the folder behind the link is already there and would pass on its own.
            (sticky / "rootowned" / "spectranox").mkdir(mode=0o700)
            self.assertEqual(mod._state_dir(), "")
            (sticky / "rootowned" / "spectranox").rmdir()
        # The other user points the link somewhere else: still nothing is made or written.
        os.unlink(link)
        os.symlink(sticky / "rootowned2", link)
        os.lchown(link, OTHER_UID, OTHER_UID)
        for mod in self.each():
            self.assertEqual(mod._state_dir(), "")
        for name in ("rootowned", "rootowned2"):
            self.assertEqual(os.listdir(sticky / name), [], f"something was made in {name}")
        # Deeper down, behind a folder of root's own, it is the same.
        os.environ["SPECTRANOX_STATE_DIR"] = str(link / "a" / "b" / "spectranox")
        (sticky / "rootowned2" / "a").mkdir()
        for mod in self.each():
            self.assertEqual(mod._state_dir(), "")
        self.assertEqual(os.listdir(sticky / "rootowned2" / "a"), [])

    @unittest.skipUnless(ROOT, "the check of the folders above is for root")
    def test_another_users_link_is_refused_also_where_the_system_itself_would_follow_it(self):
        # In a folder such as /tmp the system may refuse to follow another user's link by itself.
        # In a folder of root's own it follows any link, so here only the walk's own look at
        # each name (at the link, not at what is behind it) can refuse.
        plain = self.tmp / "plain"
        plain.mkdir(mode=0o755)
        os.chmod(plain, 0o755)
        (plain / "rootowned").mkdir(mode=0o755)
        link = plain / "lnk"
        os.symlink(plain / "rootowned", link)
        os.lchown(link, OTHER_UID, OTHER_UID)
        self.assertTrue(os.path.isdir(link), "the system does not follow this link: the test proves nothing")
        want = link / "spectranox"
        os.environ["SPECTRANOX_STATE_DIR"] = str(want)
        for mod in self.each():
            self.assertFalse(mod._above_is_safe(str(want), 0))
            self.assertFalse(mod._safe_dir(str(want)))
            self.assertEqual(mod._state_dir(), "")
            self.assertEqual(os.listdir(plain / "rootowned"), [], "something was made behind the link")
            (plain / "rootowned" / "spectranox").mkdir(mode=0o700)   # there already, and fine on its own
            self.assertEqual(mod._state_dir(), "")
            (plain / "rootowned" / "spectranox").rmdir()

    @unittest.skipUnless(ROOT, "the check of the folders above is for root")
    def test_roots_own_link_on_the_way_is_followed_and_what_is_behind_it_is_checked(self):
        sticky = self.sticky_folder()
        # A link of root's own (as /var/run is on a real system) to a folder that passes: used.
        os.symlink("rootowned", sticky / "own-link")              # a link that names no whole path
        os.symlink(sticky / "rootowned2", sticky / "own-link2")   # a link that names a whole path
        for mod in self.each():
            for name, behind in (("own-link", "rootowned"), ("own-link2", "rootowned2")):
                want = sticky / name / mod.__name__
                os.environ["SPECTRANOX_STATE_DIR"] = str(want)
                self.assertEqual(mod._state_dir(), str(want))
                self.assertEqual(mode_of(sticky / behind / mod.__name__), 0o700)
        # A link of root's own that leads into another user's folder: refused, nothing made.
        theirs = self.tmp / "theirs"
        theirs.mkdir()
        os.chown(theirs, OTHER_UID, OTHER_UID)
        os.symlink(theirs, sticky / "to-theirs")
        # A link of root's own that leads on through another user's link: refused as well.
        os.symlink(sticky / "rootowned", sticky / "their-link")
        os.lchown(sticky / "their-link", OTHER_UID, OTHER_UID)
        os.symlink("their-link", sticky / "to-their-link")
        # Links that lead to each other without end: refused, no endless walk.
        os.symlink("loop-b", sticky / "loop-a")
        os.symlink("loop-a", sticky / "loop-b")
        made_before = sorted(os.listdir(sticky / "rootowned"))
        for mod in self.each():
            for name in ("to-theirs", "to-their-link", "loop-a"):
                os.environ["SPECTRANOX_STATE_DIR"] = str(sticky / name / "deeper" / "spectranox")
                self.assertEqual(mod._state_dir(), "", name)
        self.assertEqual(os.listdir(theirs), [])
        self.assertEqual(sorted(os.listdir(sticky / "rootowned")), made_before)

    @unittest.skipUnless(ROOT, "the check of the folders above is for root")
    def test_a_name_that_becomes_another_users_link_while_root_makes_the_folder(self):
        sticky = self.sticky_folder()
        middle = sticky / "middle"                         # not there at the first look
        want = middle / "spectranox"
        os.environ["SPECTRANOX_STATE_DIR"] = str(want)
        true_makedirs = os.makedirs
        for mod in self.each():
            def makedirs_after_the_other_user(path, *a, **kw):
                os.symlink(sticky / "rootowned", middle)
                os.lchown(middle, OTHER_UID, OTHER_UID)
                return true_makedirs(path, *a, **kw)

            with mock.patch.object(mod.os, "makedirs", makedirs_after_the_other_user):
                self.assertFalse(mod._safe_dir(str(want)))
            self.assertTrue((sticky / "rootowned" / "spectranox").is_dir(), "the stand-in did not do its part")
            self.assertEqual(mod._state_dir(), "")
            (sticky / "rootowned" / "spectranox").rmdir()
            os.unlink(middle)

    def test_a_file_under_that_name_is_never_used(self):
        self.state.write_text("not a folder")
        for mod in self.each():
            self.assertEqual(mod._state_dir(), "")
        self.assertEqual(self.state.read_text(), "not a folder")

    def test_a_name_that_is_not_a_whole_path_is_never_used(self):
        os.environ["SPECTRANOX_STATE_DIR"] = "notes-here"
        for mod in self.each():
            self.assertEqual(mod._state_dir(), "")
        self.assertFalse(os.path.lexists("notes-here"))

    @unittest.skipUnless(ROOT, "needs root rights to give a folder to another user")
    def test_another_users_folder_is_never_used(self):
        self.state.mkdir()
        os.chmod(self.state, 0o755)
        os.chown(self.state, OTHER_UID, OTHER_UID)
        for mod in self.each():
            self.assertEqual(mod._state_dir(), "")
            st = os.lstat(self.state)
            self.assertEqual((st.st_uid, stat.S_IMODE(st.st_mode)), (OTHER_UID, 0o755), "it was touched")
            self.assertEqual(os.listdir(self.state), [])

    @unittest.skipUnless(ROOT, "the check of the folders above is for root")
    def test_root_makes_nothing_inside_a_folder_another_user_can_change(self):
        theirs = self.tmp / "theirs"
        theirs.mkdir()
        os.chown(theirs, OTHER_UID, OTHER_UID)
        open_to_all = self.tmp / "open"
        open_to_all.mkdir()
        os.chmod(open_to_all, 0o777)
        for mod in self.each():
            for above in (theirs, open_to_all):
                os.environ["SPECTRANOX_STATE_DIR"] = str(above / "deeper" / "spectranox")
                self.assertEqual(mod._state_dir(), "")
                self.assertEqual(os.listdir(above), [], "something was made in it")
        # A folder open to all in which nobody can move another user's things (as /tmp) is fine.
        os.chmod(open_to_all, 0o1777)
        for mod in self.each():
            os.environ["SPECTRANOX_STATE_DIR"] = str(open_to_all / mod.__name__)
            self.assertEqual(mod._state_dir(), str(open_to_all / mod.__name__))

    def test_where_the_folder_is_looked_for(self):
        del os.environ["SPECTRANOX_STATE_DIR"]
        home = os.path.join(os.path.expanduser("~"), ".local", "state", "spectranox")
        for mod in self.each():
            with mock.patch.object(mod, "_euid", return_value=1000):
                self.assertEqual(mod._state_dir_candidates(), [home])
                with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "/somewhere/state"}):
                    self.assertEqual(mod._state_dir_candidates(), ["/somewhere/state/spectranox"])
                with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "not/a/whole/path"}):
                    self.assertEqual(mod._state_dir_candidates(), [home])
            with mock.patch.object(mod, "_euid", return_value=0), \
                    mock.patch.dict(os.environ, {"XDG_STATE_HOME": "/somewhere/state"}):
                self.assertEqual(mod._state_dir_candidates(), [home, str(self.fallback)])
            with mock.patch.dict(os.environ, {"SPECTRANOX_STATE_DIR": "/named"}):
                self.assertEqual(mod._state_dir_candidates(), ["/named"])

    def test_roots_second_choice_is_a_folder_of_its_own_under_run(self):
        for name, path in REAL_FALLBACK.items():
            with self.subTest(file=name):
                self.assertEqual(path, "/run/spectranox/state")
        self.assertEqual(os.path.dirname(REAL_FALLBACK[opsec.__name__]), os.path.dirname(REAL_INDICATOR),
                         "the folder with the light for the desktop itself must stay readable")

    def test_when_the_home_folder_cannot_be_used(self):
        del os.environ["SPECTRANOX_STATE_DIR"]
        not_a_home = self.tmp / "home"
        not_a_home.write_text("a file, so nothing can be made inside it")
        os.environ["HOME"] = str(not_a_home)
        for mod in self.each():
            got = mod._state_dir()
            if ROOT:
                self.assertEqual(got, str(self.fallback))
                self.assertEqual(mode_of(self.fallback), 0o700)
            else:
                self.assertEqual(got, "")
            self.assertNotEqual(got, OLD_FALLBACK)


REAL_INDICATOR = opsec._INDICATOR_PATH


class OpsecWithoutASafeFolder(OpsecBase):
    def setUp(self):
        super().setUp()
        self.real = self.state_is_a_link()

    def nothing_happened(self):
        self.assertEqual(self.ran, [], "something was run on the computer")
        self.assertEqual(os.listdir(self.real), [], "something was written behind the link")
        self.assertFalse(self.indicator.exists())

    def test_turning_on_is_refused_before_anything_is_touched(self):
        res = opsec.cover("tor")
        self.assertEqual((res["ok"], res["code"]), (False, "no_safe_folder"))
        self.assertEqual(res["message"], opsec.MSG_NO_SAFE_FOLDER_ON)
        self.assertNotIn("indicator", res)
        self.sentence(res["message"])
        self.nothing_happened()
        self.assertRegex(self.log.text(), r" opsec no_safe_folder ")

    def test_status_does_not_claim_exposed_or_covered(self):
        res = opsec.status()
        self.assertEqual((res["ok"], res["code"]), (False, "no_safe_folder"))
        self.assertEqual(res["message"], opsec.MSG_NO_SAFE_FOLDER)
        self.assertNotIn("indicator", res)
        self.sentence(res["message"])
        self.nothing_happened()

    def test_turning_off_undoes_nothing_on_a_guess(self):
        res = opsec.expose()
        self.assertEqual((res["ok"], res["code"]), (False, "no_safe_folder"))
        self.assertEqual(res["message"], opsec.MSG_NO_SAFE_FOLDER)
        self.nothing_happened()

    def test_a_dry_run_still_shows_its_plan_and_writes_nothing(self):
        res = opsec.cover("proxychains", dry_run=True)
        self.assertTrue(res["ok"])
        self.assertIn("write opsec-proxychains.conf", res["plan"])
        self.assertIn("iptables -P OUTPUT DROP", res["plan"])
        self.assertEqual(os.listdir(self.real), [])
        self.assertFalse(self.indicator.exists())

    def test_the_inner_writers_write_nothing_without_a_folder(self):
        with self.assertRaises(OSError):
            opsec._write_json_private(opsec._state_file(), {"active": True})
        self.assertEqual(opsec._snapshot_firewall(opsec._Plan(False)), {})
        self.assertRegex(self.log.text(), r" opsec rules_not_saved ")
        self.assertEqual(os.listdir(self.real), [])
        for name in ("opsec.json", "opsec.json.tmp", "opsec-rules.v4", "opsec-rules.v6"):
            self.assertFalse(os.path.lexists(name), f"{name} was written into the folder the command runs in")


class TorWithoutASafeFolder(Base):
    def setUp(self):
        super().setUp()
        self.real = self.state_is_a_link()
        self.popen = mock.Mock()
        self.patch(tor.subprocess, "Popen", self.popen)

    def test_rotation_is_not_started(self):
        res = tor.rotation_start(30)
        self.assertEqual((res["ok"], res["code"]), (False, "no_safe_folder"))
        self.assertEqual(res["message"], tor.MSG_NO_SAFE_FOLDER_START)
        self.sentence(res["message"])
        self.popen.assert_not_called()
        self.assertEqual(os.listdir(self.real), [])
        self.assertRegex(self.log.text(), r" tor no_safe_folder ")

    def test_status_and_stop_do_not_claim_off_or_stopped(self):
        for res in (tor.rotation_status(), tor.rotation_stop()):
            self.assertEqual((res["ok"], res["code"]), (False, "no_safe_folder"))
            self.assertEqual(res["message"], tor.MSG_NO_SAFE_FOLDER)
            self.sentence(res["message"])
        self.assertIs(tor.rotation_status()["running"], False)
        self.assertEqual(os.listdir(self.real), [])

    def test_the_worker_ends_and_writes_nothing(self):
        before = signal.getsignal(signal.SIGTERM)
        self.assertEqual(tor._worker(10), 1)
        self.assertIs(signal.getsignal(signal.SIGTERM), before)
        self.assertEqual(os.listdir(self.real), [])
        self.assertRegex(self.log.text(), r" tor rotation_stopped ")


# --------------------------------------------------------------------------- 2b. never through a link

class OpsecNeverWritesThroughALink(OpsecBase):
    def victim(self, name) -> Path:
        path = self.tmp / name
        path.write_text("KEEP " + name)
        return path

    def setUp(self):
        super().setUp()
        # A narrow setting of the person's shell must not decide the rights: the light for the
        # desktop has to stay readable for the desktop, and the notes private.
        self.addCleanup(os.umask, os.umask(0o077))

    def assert_ours(self, path, mode):
        st = os.lstat(path)
        self.assertTrue(stat.S_ISREG(st.st_mode), f"{path} is not an ordinary file")
        self.assertEqual(stat.S_IMODE(st.st_mode), mode)

    def test_the_notes_and_the_saved_rules(self):
        self.assertEqual(opsec._state_dir(), str(self.state))
        victims = {}
        for name in ("opsec.json.tmp", "opsec.json", "opsec-rules.v4", "opsec-rules.v6"):
            victims[name] = self.victim("victim-" + name)
            os.symlink(victims[name], self.state / name)
        res = opsec.cover("tor")
        self.assertEqual(res["indicator"], "COVERED")
        for name, path in victims.items():
            self.assertEqual(path.read_text(), "KEEP victim-" + name, f"written through the link {name}")
        self.assert_ours(self.state / "opsec.json", 0o600)
        self.assert_ours(self.state / "opsec-rules.v4", 0o600)
        self.assertIn("*filter", (self.state / "opsec-rules.v4").read_text())
        self.assertTrue(opsec.is_active())

    def test_the_light_for_the_desktop(self):
        self.indicator.parent.mkdir(parents=True)
        victim = self.victim("victim-light")
        os.symlink(victim, str(self.indicator) + ".tmp")
        opsec.cover("tor")
        self.assertEqual(victim.read_text(), "KEEP victim-light")
        self.assert_ours(self.indicator, 0o644)
        self.assertEqual(json.loads(self.indicator.read_text())["state"], "covered")

    def test_the_proxy_settings(self):
        self.assertEqual(opsec._state_dir(), str(self.state))
        victim = self.victim("victim-proxy")
        os.symlink(victim, self.state / "opsec-proxychains.conf")
        res = opsec.cover("proxychains")
        self.assertEqual(res["indicator"], "COVERED")
        self.assertEqual(victim.read_text(), "KEEP victim-proxy")
        self.assert_ours(self.state / "opsec-proxychains.conf", 0o644)


# --------------------------------------------------------------------------- 3. the worker's output file

class TorRotationFiles(Base):
    def setUp(self):
        super().setUp()
        self.assertEqual(tor._state_dir(), str(self.state))
        self.rotate_log = self.state / "tor-rotate.log"
        self.started = []

        class Proc:
            pid = 999_999

        def fake_popen(cmd, **kw):
            self.started.append((cmd, kw))
            return Proc()

        self.patch(tor.subprocess, "Popen", fake_popen)
        self.patch(tor.time, "sleep", lambda _s: None)
        self.patch(tor, "_alive", lambda pid: False)

    def fill(self, size) -> bytes:
        line = b"line %07d of the worker's own output\n"
        data = b"".join(line % n for n in range(size // len(line % 0) + 1))
        self.rotate_log.write_bytes(data)
        os.chmod(self.rotate_log, 0o644)
        return data

    def test_the_limit_is_256_kib(self):
        self.assertEqual(tor.ROTATE_LOG_MAX_BYTES, 256 * 1024)

    def test_starting_keeps_only_the_last_part(self):
        data = self.fill(400 * 1024)
        res = tor.rotation_start(30)
        self.assertTrue(res["ok"], res)
        kept = self.rotate_log.read_bytes()
        self.assertLessEqual(len(kept), tor.ROTATE_LOG_MAX_BYTES)
        self.assertGreater(len(kept), tor.ROTATE_LOG_MAX_BYTES - 200)
        self.assertTrue(data.endswith(kept), "what is kept is not the end of the file")
        self.assertTrue(kept.startswith(b"line "), "what is kept does not start at the start of a line")
        self.assertEqual(mode_of(self.rotate_log), 0o600)
        (_cmd, kw), = self.started
        self.assertIsInstance(kw["stdout"], int)
        self.assertEqual(kw["stdout"], kw["stderr"])

    def test_a_small_file_is_left_as_it_is(self):
        data = self.fill(2000)
        self.assertTrue(tor.rotation_start(30)["ok"])
        self.assertEqual(self.rotate_log.read_bytes(), data)

    def test_the_file_is_not_opened_through_a_link(self):
        victim = self.tmp / "victim"
        victim.write_bytes(b"KEEP\n" * 80_000)             # larger than the limit: it must not be cut either
        before = victim.read_bytes()
        os.symlink(victim, self.rotate_log)
        res = tor.rotation_start(30)
        self.assertEqual((res["ok"], res["code"]), (False, "rotation_not_started"))
        self.assertEqual(res["message"], tor.MSG_NOT_STARTED)
        self.sentence(res["message"])
        self.assertEqual(self.started, [])
        self.assertEqual(victim.read_bytes(), before)
        self.assertRegex(self.log.text(), r" tor rotation_not_started ")
        self.assertNotIn("rotation spawn", json.dumps(res))

    def refused_and_not_started(self):
        res = tor.rotation_start(30)
        self.assertEqual((res["ok"], res["code"]), (False, "rotation_not_started"))
        self.assertEqual(res["message"], tor.MSG_NOT_STARTED)
        self.assertEqual(self.started, [], "the worker was started with that file as its output")
        self.assertRegex(self.log.text(), r" tor rotation_not_started ")
        with self.assertRaises(OSError):
            tor._open_rotate_log()

    def test_the_file_is_used_only_if_it_is_an_ordinary_file(self):
        os.mkfifo(self.rotate_log, 0o600)                  # the caller's own, rights 0600, but no file
        self.refused_and_not_started()
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.rotate_log).st_mode), "it was replaced")

    @unittest.skipUnless(ROOT, "needs root rights to give a file to another user")
    def test_the_file_is_used_only_if_it_belongs_to_the_caller(self):
        data = self.fill(400 * 1024)                       # larger than the limit, rights 0644
        os.chown(self.rotate_log, OTHER_UID, OTHER_UID)
        self.refused_and_not_started()
        st = os.lstat(self.rotate_log)
        self.assertEqual((st.st_uid, stat.S_IMODE(st.st_mode)), (OTHER_UID, 0o644), "it was touched")
        self.assertEqual(self.rotate_log.read_bytes(), data, "another user's file was cut")

    def test_the_callers_own_ordinary_file_is_used(self):
        self.fill(2000)
        fd = tor._open_rotate_log()
        try:
            st = os.fstat(fd)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual((st.st_uid, stat.S_IMODE(st.st_mode)), (os.geteuid(), 0o600))
        finally:
            os.close(fd)

    def test_the_notes_are_not_written_through_a_link(self):
        victims = {}
        for name in ("tor-rotate.json.tmp", "tor-rotate.json"):
            victims[name] = self.tmp / ("victim-" + name)
            victims[name].write_text("KEEP")
            os.symlink(victims[name], self.state / name)
        self.assertTrue(tor.rotation_start(30)["ok"])
        for name, path in victims.items():
            self.assertEqual(path.read_text(), "KEEP", f"written through the link {name}")
        st = os.lstat(self.state / "tor-rotate.json")
        self.assertTrue(stat.S_ISREG(st.st_mode))
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)

    def keep_signals(self):
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))

    def test_the_running_worker_keeps_the_file_within_the_limit(self):
        self.keep_signals()
        calls = []

        def one_cycle(check_ip=True):
            calls.append(check_ip)
            with open(self.rotate_log, "ab") as fh:        # the worker's own output grows meanwhile
                fh.write(b"something printed by the worker\n" * 12_000)
            os.kill(os.getpid(), signal.SIGTERM)           # "stop": the worker ends after this cycle
            return {"ok": True}

        self.patch(tor, "new_identity", one_cycle)
        self.assertEqual(tor._worker(10), 0)
        self.assertGreaterEqual(len(calls), 1)
        self.assertLessEqual(self.rotate_log.stat().st_size, tor.ROTATE_LOG_MAX_BYTES)
        self.assertGreater(self.rotate_log.stat().st_size, 0)
        self.assertFalse((self.state / "tor-rotate.pid").exists())

    def test_an_error_in_the_worker_goes_to_the_detail_log(self):
        self.keep_signals()
        self.patch(tor, "new_identity", mock.Mock(side_effect=RuntimeError("MARK-41 /var/lib/tor broke")))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(tor._worker(10), 1)
        self.assertEqual(err.getvalue(), "")
        self.assertRegex(self.log.text(), r" tor rotation_stopped .*RuntimeError: MARK-41")
        self.assertFalse((self.state / "tor-rotate.pid").exists())
        self.assert_not_kept_in(self.state, "MARK-41")

    def test_the_workers_start_line_still_works_and_is_not_in_the_help(self):
        seen = []
        self.patch(tor, "_worker", lambda interval: seen.append(interval) or 0)
        self.assertEqual(tor.main(["_worker", "--interval", "12"]), 0)
        self.assertEqual(tor.main(["_worker"]), 0)
        self.assertEqual(seen, [12, tor.TOR_NEWNYM_FLOOR])


# --------------------------------------------------------------------------- 4. what a person reads

class AFaultThatStaysIsNotWrittenOverAndOver(Base):
    """Rotation runs while Tor does not: the worker tries every 10 seconds, the shared detail log
    gets each detail once, then once an hour with the count of the times in between."""

    INTERVAL = 10

    def setUp(self):
        super().setUp()
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        self.clock = [1000.0]
        self.cycles = 0
        self.stop_after = 200
        self.errors = lambda cycle: ConnectionRefusedError(111, "Connection refused")
        case = self

        def no_tor(*_a, **_kw):
            case.cycles += 1
            if case.cycles >= case.stop_after:
                os.kill(os.getpid(), signal.SIGTERM)       # "stop": the worker ends after this cycle
            raise case.errors(case.cycles)

        def sleep(seconds):
            case.clock[0] += seconds

        self.patch(tor.socket, "create_connection", no_tor)
        self.patch(tor.shutil, "which", lambda name: None)
        self.patch(tor, "_tor_pid", lambda: None)
        self.patch(tor.time, "sleep", sleep)
        self.patch(tor, "_monotonic", lambda: case.clock[0])

    def lines_of(self, code) -> list[str]:
        return [line for line in self.log.lines() if f" tor {code} " in line]

    def test_the_time_between_two_lines_of_the_same_fault_is_an_hour(self):
        self.assertEqual(tor.REPEAT_EVERY_SECONDS, 3600)
        self.assertIsNone(tor._repeats, "outside the worker every detail is written")

    def test_a_freshly_loaded_engine_holds_nothing_back(self):
        # tor._repeats above may have been set back by a worker of an earlier test: load anew.
        import importlib.util
        spec = importlib.util.spec_from_file_location("tor_loaded_anew", tor.__file__)
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        self.assertIsNone(fresh._repeats, "a single command would have its details held back")
        kept = []
        self.patch(fresh, "guard", types.SimpleNamespace(detail_log=lambda *a: kept.append(a)))
        for _ in range(3):
            fresh._log("tor_not_reached", "the same detail")
        self.assertEqual(kept, [("tor", "tor_not_reached", "the same detail")] * 3)

    def test_two_hundred_cycles_give_each_detail_once_and_a_count_at_the_end(self):
        self.assertEqual(tor._worker(self.INTERVAL), 0)
        self.assertEqual(self.cycles, 200)
        for code in ("tor_not_reached", "new_identity_failed", "rotation_cycle_failed"):
            with self.subTest(code=code):
                first, last = self.lines_of(code)
                self.assertNotIn("more times", first)
                self.assertIn("(the same fault came 199 more times before the worker ended)", last)
        self.assertIn("ConnectionRefusedError", self.lines_of("tor_not_reached")[0])
        self.assertEqual(len(self.log.lines()), 6, self.log.text())
        self.assertLess(len(self.log.text()), 1500)
        self.assertIsNone(tor._repeats, "the worker left its memory of repeats switched on")

    def test_after_an_hour_the_same_fault_is_written_again_with_its_count(self):
        self.stop_after = 2 * 3600 // self.INTERVAL        # two hours of cycles, one every 10 seconds
        self.assertEqual(tor._worker(self.INTERVAL), 0)
        for code in ("tor_not_reached", "new_identity_failed", "rotation_cycle_failed"):
            with self.subTest(code=code):
                first, hour_later, at_the_end = self.lines_of(code)
                self.assertNotIn("more times", first)
                self.assertIn("(the same fault came 359 more times since it was last written here)", hour_later)
                self.assertIn("(the same fault came 359 more times before the worker ended)", at_the_end)

    def test_another_cause_is_written_at_once(self):
        self.stop_after = 60
        self.errors = lambda cycle: (ConnectionRefusedError(111, "Connection refused") if cycle <= 30
                                     else TimeoutError("timed out MARK-77"))
        self.assertEqual(tor._worker(self.INTERVAL), 0)
        reached = self.lines_of("tor_not_reached")
        self.assertEqual(len(reached), 4, reached)         # each cause once, and each count at the end
        self.assertIn("ConnectionRefusedError", reached[0])
        self.assertIn("MARK-77", reached[1])
        self.assertNotIn("more times", reached[1])
        self.assertEqual(sum("came 29 more times before the worker ended" in line for line in reached[2:]), 2)

    def test_many_different_details_do_not_pile_up_in_memory(self):
        self.stop_after = 500
        self.errors = lambda cycle: OSError(f"cause number {cycle}")
        self.assertEqual(tor._worker(self.INTERVAL), 0)
        self.assertEqual(len(self.lines_of("tor_not_reached")), 500, "a new cause was held back")
        seen = []
        true_held_back = tor._held_back

        def watch(code, detail):
            out = true_held_back(code, detail)
            seen.append(len(tor._repeats))
            return out

        self.cycles = 0
        with mock.patch.object(tor, "_held_back", watch):
            self.assertEqual(tor._worker(self.INTERVAL), 0)
        self.assertLessEqual(max(seen), tor._REPEAT_MAX_KINDS)
        self.assertLessEqual(tor._REPEAT_MAX_KINDS, 64)

    def test_one_command_writes_every_detail_every_time(self):
        for _ in range(3):
            self.assertFalse(tor.new_identity(check_ip=False)["ok"])
        self.assertEqual(len(self.lines_of("tor_not_reached")), 3)
        self.assertEqual(len(self.lines_of("new_identity_failed")), 3)

    def test_a_worker_that_ends_by_an_error_also_tells_its_counts_and_forgets(self):
        true_new_identity = tor.new_identity

        def breaks_at_the_end(check_ip=True):
            res = true_new_identity(check_ip=check_ip)
            if self.cycles >= 20:
                raise RuntimeError("MARK-55")
            return res

        self.stop_after = 10 ** 9
        self.patch(tor, "new_identity", breaks_at_the_end)
        self.assertEqual(tor._worker(self.INTERVAL), 1)
        self.assertRegex(self.log.text(), r" tor rotation_stopped .*MARK-55")
        self.assertIn("came 19 more times before the worker ended", self.lines_of("tor_not_reached")[-1])
        self.assertIsNone(tor._repeats)


def shown(func, *args):
    """(what it returned or the exit code, what it printed, what it wrote as errors)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            got = func(*args)
        except SystemExit as stop:
            got = stop.code
    return got, out.getvalue(), err.getvalue()


# Words of the trade that the sentences used before: none of them may come back (OPSEC-11).
OLD_WORDS = re.compile(r"kill.?switch|sealed|\bDNS\b|tunnel|normal networking|exit address|leak check|"
                       r"randomi[sz]|\bMAC\b|dry run", re.I)
CHECK_KEYS = ("killswitch", "tunnel_up", "tunnel_reachable", "through_tunnel", "ip_changed", "names_resolve",
              "dns_direct_blocked", "direct_blocked")


class OpsecTexts(OpsecBase):
    def light(self, state, age=0, mode="tor"):
        self.indicator.parent.mkdir(parents=True, exist_ok=True)
        self.indicator.write_text(json.dumps({"state": state, "mode": mode, "checked": int(time.time() - age)}))

    def answers(self) -> dict:
        got = {}
        got["status, off"] = opsec.status()
        got["dry run on"] = opsec.cover("tor", dry_run=True)
        got["off, already off"] = opsec.expose()
        got["mode not known"] = opsec.cover("carrier pigeon")
        got["on, tor"] = opsec.cover("tor")
        got["on, already on"] = opsec.cover("tor")
        got["status, covered"] = opsec.status()
        with mock.patch.object(opsec, "_check_dns_direct_blocked", lambda *a, **k: False):
            got["status, not confirmed"] = opsec.status()
        with mock.patch.object(opsec, "_killswitch_armed", lambda: False):
            got["status, firewall open"] = opsec.status()
        got["dry run off"] = opsec.expose(dry_run=True)
        with mock.patch.dict(os.environ, {"SPECTRANOX_STATE_DIR": str(self.tmp / "another")}):
            got["off, notes in another folder"] = opsec.expose()
        got["off"] = opsec.expose()
        got["on, vpn"] = opsec.cover("vpn", vpn_server="203.0.113.9:1194")
        opsec.expose()
        got["on, proxy"] = opsec.cover("proxychains")
        opsec.expose()
        for mode, step, whys in (
                ("tor", "_tor_transport_up", (opsec.WHY_TOR_MISSING, opsec.WHY_TOR_ACCOUNT, opsec.WHY_TOR_SETTINGS,
                                              opsec.WHY_TOR_SLOW, "no")),
                ("vpn", "_vpn_transport_up", (opsec.WHY_VPN_NONE, opsec.WHY_VPN_BAD_SERVER,
                                              opsec.WHY_VPN_SERVER_UNKNOWN, "no")),
                ("proxychains", "_proxychains_transport_up", (opsec.WHY_PROXY_SETTINGS, "no"))):
            for why in whys:
                with mock.patch.object(opsec, step, lambda plan, *a, why=why: (False, why)):
                    got[f"not up, {mode}, {why}"] = opsec.cover(mode)
                opsec.expose()
        got["tunnel not up"] = got["not up, tor, no"]
        with mock.patch.object(opsec, "_check_direct_blocked", lambda *a, **k: False):
            got["a check not passed"] = opsec.cover("tor")
        opsec.expose()
        with mock.patch.object(opsec, "_killswitch_armed", lambda: False):
            got["on, firewall does not close"] = opsec.cover("tor")
        opsec.expose()
        opsec.cover("tor")
        (self.fallback / "opsec-on").unlink()
        with mock.patch.object(opsec, "_boot_id", lambda: "another-start"):
            got["status, after a restart"] = opsec.status()
            opsec.cover("tor")
            (self.fallback / "opsec-on").unlink()
        with mock.patch.object(opsec, "_boot_id", lambda: "a third start"):
            got["off, after a restart"] = opsec.expose()
        with mock.patch.object(opsec, "_is_root", lambda: False):
            got["on, no root rights"] = opsec.cover("tor")
            got["off, no root rights"] = opsec.expose()
            for state, age in (("covered", 20), ("covered", 90), ("covered", 4000), ("covered", 9000),
                               ("covered", 200000), ("locked", 200), ("locked", 5000)):
                self.light(state, age)
                got[f"status of a user, {state}, {age} s"] = opsec.status()
            self.indicator.unlink()
            got["status of a user, off"] = opsec.status()
            Path(opsec._RESOLV_CONF).parent.mkdir(parents=True, exist_ok=True)
            Path(opsec._RESOLV_CONF).write_text(opsec._RESOLV_MARK + "\nnameserver 127.0.0.1\n")
            got["status of a user, left after a restart"] = opsec.status()
            Path(opsec._RESOLV_CONF).unlink()
        with mock.patch.object(opsec, "_have", lambda tool: tool != "iptables"):
            got["no firewall tool"] = opsec.cover("tor")
        got["command not known"] = opsec.run_action("nonsense")
        for mode in ("tor", "vpn", "proxychains"):
            for key, _words in opsec._REASONS:
                checks = dict.fromkeys(CHECK_KEYS, True)
                checks.update({key: False, "covered": False})
                word, text = opsec._judge(mode, checks)
                got[f"not confirmed, {mode}, {key}"] = {"indicator": word, "message": text}
        return got

    def test_every_sentence_is_plain_and_has_no_dash(self):
        got = self.answers()
        for where, res in got.items():
            with self.subTest(case=where):
                # The exit address is the person's own new public address: it is what they asked to see.
                self.sentence(res["message"], allow=(EXIT_IP,), where=where)
                self.assertIsNone(OLD_WORDS.search(res["message"]), res["message"])
        self.assertGreaterEqual(len({res["message"] for res in got.values()}), 40)
        fixed = {name: text for name, text in vars(opsec).items() if name.startswith("MSG_")}
        self.assertGreaterEqual(len(fixed), 16)
        for name, text in fixed.items():
            with self.subTest(name=name):
                self.sentence(text, where=name)
                self.assertIsNone(OLD_WORDS.search(text), text)

    def test_the_words_of_the_light_and_the_meaning_stay(self):
        got = self.answers()
        self.assertEqual(got["status, off"]["message"],
                         "You are EXPOSED. OPSEC is off, so the internet sees your real address.")
        self.assertEqual(got["status, off"]["indicator"], "EXPOSED")
        self.assertEqual(got["status, covered"]["message"],
                         "You are COVERED. Everything goes out through Tor, and anything that tries another way "
                         "is blocked.")
        self.assertEqual(got["on, tor"]["indicator"], "COVERED")
        self.assertEqual(got["on, tor"]["message"],
                         "You are COVERED. Everything goes out through Tor, and anything that tries another way "
                         f"is blocked. The internet now sees the address {EXIT_IP}. Your network card has a new "
                         "address. If Tor stops working, nothing leaks: the internet simply stops until you turn "
                         "OPSEC off.")
        self.assertEqual(got["on, vpn"]["message"],
                         "You are COVERED. Everything goes out through your VPN, and anything that tries another "
                         "way is blocked. If your VPN stops working, nothing leaks: the internet simply stops "
                         "until you turn OPSEC off.")
        self.assertEqual(got["dry run on"]["message"],
                         "Trial run: this is what turning OPSEC on through Tor would do. Nothing was changed.")
        self.assertEqual(got["dry run off"]["message"],
                         "Trial run: this is what turning OPSEC off would do. Nothing was changed.")
        self.assertEqual(got["off, already off"]["message"], "OPSEC is already off. The internet is used directly.")
        self.assertEqual(got["off"]["message"],
                         "Done. OPSEC is off. Your network card address, the name look-ups and the firewall are "
                         "back as they were, and the internet is used directly again.")
        for where in ("tunnel not up", "a check not passed", "status, not confirmed"):
            self.assertIn("You are LOCKED, not covered", got[where]["message"])
            self.assertIn('type "sudo spectranox opsec off".', got[where]["message"])
            self.assertEqual(got[where]["indicator"], "LOCKED (NOT COVERED)")
        # LOCKED is never said of a firewall that is not seen to be closed
        for where in ("status, firewall open", "on, firewall does not close"):
            self.assertEqual(got[where]["indicator"], "EXPOSED")
            self.assertTrue(got[where]["message"].startswith("You are EXPOSED. OPSEC was turned on, but the "
                                                             "firewall is not closed"))
        for where, res in got.items():
            if where.startswith(("not up", "not confirmed")):
                self.assertEqual(res["indicator"], "LOCKED (NOT COVERED)", where)
        self.assertEqual(got["status, after a restart"]["indicator"], "EXPOSED")
        self.assertIn("a restart turns it off", got["status, after a restart"]["message"])
        self.assertIn("was restarted since it was turned on", got["off, after a restart"]["message"])

    def test_the_real_reason_is_said_when_a_step_cannot_be_done(self):
        """Before: every one of these read "check that the tunnel is available and try again"."""
        got = self.answers()
        for where, says in (
                (f"not up, tor, {opsec.WHY_TOR_MISSING}", 'Tor is not installed on this computer. Install it with '
                                                         '"sudo apt install tor".'),
                (f"not up, tor, {opsec.WHY_TOR_ACCOUNT}", "Tor is not installed completely"),
                (f"not up, tor, {opsec.WHY_TOR_SETTINGS}", "The settings for Tor could not be saved"),
                (f"not up, tor, {opsec.WHY_TOR_SLOW}", "Tor did not connect in time."),
                (f"not up, vpn, {opsec.WHY_VPN_NONE}", "No VPN is connected. Connect your VPN first"),
                (f"not up, vpn, {opsec.WHY_VPN_BAD_SERVER}", "After --vpn-server write the server's address, a colon "
                                                            "and its port number."),
                (f"not up, vpn, {opsec.WHY_VPN_SERVER_UNKNOWN}", "Add --vpn-server, then the server's address, a "
                                                                "colon and its port number."),
                (f"not up, proxychains, {opsec.WHY_PROXY_SETTINGS}", "The settings for the proxy could not be saved"),
                ("not up, tor, no", "Tor could not be used."),
                ("not up, vpn, no", "Your VPN could not be used."),
                ("not up, proxychains, no", "The proxy could not be used.")):
            with self.subTest(where=where):
                self.assertIn(says, got[where]["message"])
                self.assertEqual(got[where]["message"].index("You are LOCKED"), len(opsec._WHY_WORDS.get(
                    where.split(", ", 2)[2], says)) + 1)
                self.assertIn("You are LOCKED, not covered: the firewall is closed", got[where]["message"])
        # what the real steps answer is one of the notes that has a sentence
        source = Path(opsec.__file__).read_text(encoding="utf-8")
        answered = set(re.findall(r"(?m)return False, ([^,\n]+)$", source))
        self.assertEqual(answered, {name for name in vars(opsec) if name.startswith("WHY_")})
        self.assertEqual(set(opsec._WHY_WORDS), {getattr(opsec, name) for name in answered})
        # and the reason why "covered" is not said names the check that did not pass
        self.assertIn("names of websites cannot be looked up through Tor right now",
                      got["not confirmed, tor, names_resolve"]["message"])
        self.assertIn("your VPN is not connected", got["not confirmed, vpn, tunnel_up"]["message"])
        self.assertIn("the internet cannot be reached through the proxy right now",
                      got["not confirmed, proxychains, tunnel_reachable"]["message"])
        self.assertIn("could not confirm that nothing goes out directly",
                      got["not confirmed, tor, direct_blocked"]["message"])

    def test_a_user_without_root_rights_reads_when_it_was_checked(self):
        got = self.answers()
        self.assertEqual(got["status of a user, covered, 20 s"]["message"],
                         "You are COVERED. Everything goes out through Tor. This was checked less than a minute "
                         'ago. For a check right now, type "sudo spectranox opsec status".')
        self.assertIn("checked 1 minute ago", got["status of a user, covered, 90 s"]["message"])
        self.assertIn("the last check said COVERED. That check was about 2 hours ago, so this was not checked "
                      "lately", got["status of a user, covered, 9000 s"]["message"])
        self.assertIn("66 minutes ago", got["status of a user, covered, 4000 s"]["message"])
        self.assertIn("more than a day ago", got["status of a user, covered, 200000 s"]["message"])
        self.assertIn("the last check, 3 minutes ago, could not confirm", got["status of a user, locked, 200 s"]["message"])
        self.assertIn("the last check said LOCKED, not covered", got["status of a user, locked, 5000 s"]["message"])
        self.assertEqual(got["status of a user, off"]["message"], opsec.MSG_EXPOSED)
        self.assertEqual(got["status of a user, left after a restart"]["message"], opsec.MSG_EXPOSED_RESTART_LEFT)

    def test_the_notes_about_progress(self):
        self.enterContext(mock.patch.object(opsec, "_progress", REAL_PROGRESS))
        _, _, err = shown(lambda: (opsec.cover("tor"), opsec.status(), opsec.expose(),
                                   opsec.cover("vpn", vpn_server="203.0.113.9:1194"),
                                   opsec.expose(), opsec.cover("tor", dry_run=True)))
        notes = [n.strip() for n in re.findall(r"\[\s*\d+%\] ([^\r\n]*)", err)]
        self.assertGreaterEqual(len(set(notes)), 10, notes)
        for note in set(notes):
            with self.subTest(note=note):
                assert_plain(note)
                self.no_dash(note)
                self.assertIsNone(OLD_WORDS.search(note), note)
        self.assertIn("closing the firewall", notes)
        self.assertIn("checking that nothing gets past", notes)
        # a check by `status` can take a while: it shows that it is working, and when it is done
        self.assertEqual(notes.count("checking that nothing gets past"), 3)
        self.assertIn("checked", notes)

    def test_what_the_command_prints(self):
        code, out, _ = shown(opsec.main, ["status"])
        self.assertEqual(out, "[!] EXPOSED\nYou are EXPOSED. OPSEC is off, so the internet sees your real address.\n")
        shown(opsec.main, ["on"])
        code, out, _ = shown(opsec.main, ["status"])
        self.assertIn("[+] COVERED\n", out)
        self.assertEqual(out.splitlines()[2:], [
            "    ok  the firewall is closed to everything else",
            "    ok  Tor is connected",
            "    ok  the internet can be reached through Tor",
            "    ok  ordinary programs go out through Tor",
            "    ok  the internet sees another address than your real one",
            "    ok  names of websites are looked up through Tor",
            "    ok  no name look-up goes out directly",
            "    ok  nothing else goes out directly"])
        for line in out.splitlines():
            assert_plain(line)
            self.no_dash(line)
            self.assertIsNone(OLD_WORDS.search(line), line)
        with mock.patch.object(opsec, "_check_names_resolve", lambda *a, **k: False):
            code, out, _ = shown(opsec.main, ["status"])
        self.assertIn("[*] LOCKED (NOT COVERED)\n", out)
        self.assertIn("    NO  names of websites are looked up through Tor\n", out)

    def test_the_words_for_the_checks(self):
        self.assertEqual(tuple(opsec.CHECK_LABELS), CHECK_KEYS)
        shown(opsec.main, ["on"])
        self.assertLessEqual(set(opsec.status()["checks"]), set(CHECK_KEYS) | {"covered"})
        for mode in ("tor", "vpn", "proxychains"):
            for key in CHECK_KEYS:
                with self.subTest(mode=mode, key=key):
                    text = opsec.check_label(key, mode)
                    assert_plain(text)
                    self.no_dash(text)
                    self.assertIsNone(OLD_WORDS.search(text), text)
                    self.assertNotIn("{", text)
        self.assertEqual(opsec.check_label("tunnel_up", "vpn"), "your VPN is connected")

    def test_a_dry_run_shows_its_steps_to_root_only(self):
        for argv in (["on", "--dry-run"], ["off", "--dry-run"]):
            if argv[0] == "off":
                shown(opsec.main, ["on"])                  # there is something to turn off
            with self.subTest(argv=argv, who="root"):
                _, out, _ = shown(opsec.main, argv)
                self.assertIn("# planned steps:", out)
                self.assertRegex(out, r"(?m)^  ip6?tables")
            with self.subTest(argv=argv, who="a user"), mock.patch.object(opsec, "_is_root", lambda: False):
                code, out, _ = shown(opsec.main, argv)
                self.assertEqual(code, 0)
                self.assertNotIn("planned steps", out)
                self.assertNotIn("iptables", out)
                self.assertNotIn("/etc", out)
                self.assertTrue(out.endswith("Nothing was changed.\nRun it with sudo to see each step.\n"), out)
                for line in out.splitlines():
                    self.sentence(line)

    def test_the_help(self):
        for argv in (["--help"], ["on", "--help"], ["off", "--help"], ["status", "--help"]):
            with self.subTest(argv=argv):
                code, out, _ = shown(opsec.main, argv)
                self.assertEqual(code, 0)
                self.assertNotIn("_json", out)
                self.assertNotIn("SUPPRESS", out)
                # "socks5://host:port" is the form in which the person types their own proxy.
                assert_plain(out, allow=("socks5://host:port",))
                self.no_dash(out)
                # the names of the two options stay as they are typed
                self.assertIsNone(OLD_WORDS.search(out.replace("--dry-run", "").replace("--no-mac", "")), out)
        code, _, err = shown(opsec.main, ["bogus"])
        self.assertEqual(code, 2)
        self.assertNotIn("_json", err)

    def test_the_form_for_programs_still_works(self):
        for argv in (["_json"], ["_json", "status"]):
            code, out, _ = shown(opsec.main, argv)
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["indicator"], "EXPOSED")


REAL_PROGRESS = opsec._progress


class TheOlderTestsStayInTheirOwnFolder(unittest.TestCase):
    def test_they_do_not_write_under_run(self):
        import test_opsec_switch as older
        case = older.TestLifecycle("test_status_inactive_is_exposed")
        case.setUp()
        try:
            for path in (opsec._INDICATOR_PATH, opsec._ROOT_FALLBACK_DIR):
                self.assertTrue(path.startswith(case._tmp + os.sep), path)
        finally:
            case.tearDown()
        self.assertEqual(opsec._INDICATOR_PATH, REAL_INDICATOR)
        self.assertEqual(opsec._ROOT_FALLBACK_DIR, REAL_FALLBACK[opsec.__name__])


class TorTexts(Base):
    def setUp(self):
        super().setUp()
        self.patch(tor.time, "sleep", lambda _s: None)

    def test_new_identity(self):
        self.patch(tor, "_control_new_identity", lambda timeout=10.0: (True, ""))
        cases = {
            "changed": (["1.2.3.4", "5.6.7.8"],
                        "Done. Your Tor identity changed. The exit address went from 1.2.3.4 to 5.6.7.8."),
            "same": (["1.2.3.4"] * 9,
                     "Identity change sent. Tor may still be building the new route. It gives a fresh "
                     "identity about every 10 seconds."),
            "not known": ([""] * 9, "Done. Your Tor identity was changed."),
        }
        for where, (ips, want) in cases.items():
            with self.subTest(case=where), mock.patch.object(tor, "exit_ip", mock.Mock(side_effect=ips)):
                res = tor.new_identity()
                self.assertTrue(res["ok"])
                self.assertEqual(res["message"], want)
                # The exit addresses are the person's own public addresses: what they asked to see.
                self.sentence(res["message"], allow=("1.2.3.4", "5.6.7.8"))

    def test_rotation(self):
        class Proc:
            pid = 999_999

        self.patch(tor.subprocess, "Popen", lambda cmd, **kw: Proc())
        alive = {"now": False}
        self.patch(tor, "_alive", lambda pid: alive["now"])
        self.patch(tor.os, "killpg", mock.Mock())
        self.patch(tor.os, "getpgid", mock.Mock(return_value=999_999))
        got = {"status, off": tor.rotation_status()}
        got["start"] = tor.rotation_start(5)
        alive["now"] = True
        got["status, on"] = tor.rotation_status()
        got["start, already on"] = tor.rotation_start(60)
        got["stop, still running"] = tor.rotation_stop()
        tor.os.killpg.assert_called()
        alive["now"] = False
        got["start, 45"] = tor.rotation_start(45)
        got["stop"] = tor.rotation_stop()
        got["command not known"] = tor.run_action("nonsense")
        for where, res in got.items():
            with self.subTest(case=where):
                self.sentence(res["message"], where=where)
        self.assertEqual(got["start"]["message"],
                         "On it. Your Tor identity now changes every 10 seconds. Say \"stop changing my identity\" "
                         "to turn it off. Tor only gives a genuinely new identity about every 10 seconds, "
                         "so I set it to 10.")
        self.assertEqual(got["status, on"]["message"],
                         "Tor identity rotation is on. You get a new identity every 10 seconds.")
        self.assertEqual(got["start, 45"]["message"],
                         "On it. Your Tor identity now changes every 45 seconds. Say \"stop changing my identity\" "
                         "to turn it off.")
        self.assertEqual(got["stop"]["message"], "Stopped. Your Tor identity is no longer changing on a timer.")
        self.assertIn("still winding down", got["stop, still running"]["message"])
        self.assertEqual(len({res["message"] for res in got.values()}), 8)

    def test_a_worker_that_cannot_be_started(self):
        self.patch(tor.subprocess, "Popen", mock.Mock(side_effect=OSError(12, "Cannot allocate memory")))
        res = tor.rotation_start(30)
        self.assertEqual((res["ok"], res["code"]), (False, "rotation_not_started"))
        # The old sentence told the person to check Tor, which has nothing to do with this fault.
        self.assertEqual(res["message"], "Could not start identity rotation. Try again in a moment. "
                                         "If it still does not start, restart the computer.")
        self.sentence(res["message"])
        self.assertRegex(self.log.text(), r" tor rotation_not_started .*Cannot allocate memory")
        self.assertFalse((self.state / "tor-rotate.json").exists())

    def test_the_fixed_sentences(self):
        for text in (tor.MSG_NO_SAFE_FOLDER, tor.MSG_NO_SAFE_FOLDER_START, tor.MSG_NOT_STARTED):
            self.sentence(text)

    def test_the_help(self):
        for argv in (["--help"], ["start", "--help"], ["once", "--help"]):
            with self.subTest(argv=argv):
                code, out, _ = shown(tor.main, argv)
                self.assertEqual(code, 0)
                self.assertNotIn("_worker", out)
                self.assertNotIn("SUPPRESS", out)
                assert_plain(out)
                self.no_dash(out)
        self.assertIn("--interval SECONDS  how many seconds between two changes (10 at least)",
                      shown(tor.main, ["start", "--help"])[1])
        code, _, err = shown(tor.main, ["bogus"])
        self.assertEqual(code, 2)
        self.assertNotIn("_worker", err)


if __name__ == "__main__":
    unittest.main()
