#!/usr/bin/env python3
"""The second review of the license parts (docs/ERROR-MESSAGES.md): what it found, forced again.

The owner's rule (2026-12-24): no error tells about the OS's own data, and a message is true
and in everyday words. A first round of fixes was reviewed; these are the tests of what the
review still found in the guard library, the commands spectranox-guard and spectranox-account,
the account library, the license screen and the start-up script. Each test forces the failure
for real and fails when its fix is taken out again:

  * a library that is there but damaged (cut off, empty, not readable) ends a command with one
    plain line and exit status 3, never with a traceback;
  * a user's program, however many lines it hands in, cannot push a line root made out of the
    root-only detail log; details are cut by bytes, not by characters;
  * the masked e-mail address of the account is shown only when it has the shape of one;
  * `spectranox-guard recheck` without the right to read the license says "use sudo";
  * the words kept in the license record, and the number of days allowed offline, are never
    shown: the state of a license is told by a code and a fixed sentence;
  * a reply that is cut off, and an empty reply, are a fault of the server, not "no connection"
    and not "this key is not recognised";
  * the detail log's scrubber: keys typed without dashes, "name: value", headers, cookies,
    command lines, private keys, one-time codes, characters that are not seen;
  * something that is not a file under the log's name does not hang the program, a rotation
    that cannot be done does not stop the log, a service that is stuck costs one wait only;
  * wording: the count of checked files, one spelling of "license", no name of the base system
    in an installed file, three background units that can be told apart.

Stand-in servers listen on this machine's loopback address only; nothing here reaches the real
license database or a real account service.
"""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import assert_answer_plain, assert_plain  # noqa: E402
import test_spectranox_guard_messages as base  # noqa: E402  (the sandbox, the stand-in server, the command)
import test_spectranox_account_messages as abase  # noqa: E402

g, cmd, cg, KEY = base.g, base.cmd, base.cg, base.KEY
cli, acct = abase.cli, abase.acct
GUARD_LIB = _HERE / "spectranox_guard.py"
GUARD_CMD = _HERE / "spectranox-guard.py"
ACCOUNT_LIB = _HERE / "spectranox_account.py"
ACCOUNT_CMD = _HERE / "spectranox-account.py"
LIVE_BUILD = _HERE.parent / "live-build"
SCREEN = LIVE_BUILD / "home-ui" / "spectranox-activation.py"
APPLY_GUARD = LIVE_BUILD / "scripts" / "apply-guard.sh"
ON_LINUX = sys.platform.startswith("linux")
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
# What a traceback or a Python fault looks like on a screen.
FAULT_WORDS = ("Traceback", "Error", "line ", "File \"", "spectranox_guard", "spectranox_account", ".py")
NOT_FIT_TO_SHOW = "<b>/etc/x</b> Traceback KeyError"


# --------------------------------------------------------------------------------------------- #
# rv3-1  a library that is there but damaged
# --------------------------------------------------------------------------------------------- #

@unittest.skipUnless(ON_LINUX, "the commands are run as on the OS")
class ADamagedLibrary(unittest.TestCase):
    """A half-written update leaves a library cut off in the middle. Every command then said so
    with a Python traceback: on the start-up console, in the system journal and in a terminal."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="damaged-", dir="/tmp"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.chmod(self.tmp, 0o755)
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1",
                    "SPECTRANOX_GUARD_ETC": str(self.tmp / "etc"), "SPECTRANOX_GUARD_VAR": str(self.tmp / "var"),
                    "SPECTRANOX_GUARD_RUN": str(self.tmp / "run"), "no_proxy": "*",
                    "SPECTRANOX_ACCOUNT_VAR": str(self.tmp / "account"),
                    "SPECTRANOX_ACCOUNT_RUN": str(self.tmp / "run"),
                    "SPECTRANOX_CONTROL_RUN": str(self.tmp / "no-service"),
                    "SPECTRANOX_DETAIL_LOG_DIR": str(self.tmp / "detail")}

    def damaged(self, source: Path, how: str) -> None:
        """Put a damaged copy of a library beside the commands in the scratch folder."""
        target = self.tmp / source.name
        if how == "cut off":
            target.write_bytes(source.read_bytes()[:30000])          # ends in the middle of a function
        elif how == "empty":
            target.write_bytes(b"")
        elif how == "not Python":
            target.write_bytes(b"<!doctype html><html><body>502 Bad Gateway</body></html>\n")
        else:
            raise AssertionError(how)
        os.chmod(target, 0o644)

    def run_copy(self, command: Path, *argv, user=None):
        copy = self.tmp / command.name
        if not copy.exists():
            shutil.copy(command, copy)
            os.chmod(copy, 0o755)
        extra = {"user": user, "group": user, "extra_groups": []} if user else {}
        proc = subprocess.run([sys.executable, str(copy), *argv], env=self.env, capture_output=True, text=True,
                              timeout=120, stdin=subprocess.DEVNULL, **extra)
        return proc.returncode, proc.stdout, proc.stderr

    def assertOnePlainLine(self, result, sentence, what):
        code, out, err = result
        self.assertEqual((code, out, err), (3, "", sentence + "\n"), what)
        for word in FAULT_WORDS:
            self.assertNotIn(word, err, what)
        assert_plain(sentence, allow=("spectranox-guard", "spectranox-account"))

    def test_the_guard_command_says_one_plain_line_for_every_command(self):
        for how in ("cut off", "empty", "not Python"):
            self.damaged(GUARD_LIB, how)
            for argv in (("status",), ("activate-tty",), ("is-activated",), ("gate-needed",), ("boot", "--gate"),
                         ("recheck",), ("verify",), ("lock-notice",)):
                with self.subTest(library=how, command=argv[0]):
                    self.assertOnePlainLine(self.run_copy(GUARD_CMD, *argv), cmd.MSG_PART_MISSING,
                                            f"{how}: spectranox-guard {' '.join(argv)}")

    @unittest.skipUnless(IS_ROOT, "needs root, to run the command as another user")
    def test_a_library_the_user_may_not_read(self):
        shutil.copy(GUARD_LIB, self.tmp / GUARD_LIB.name)
        os.chmod(self.tmp / GUARD_LIB.name, 0o600)                    # root's alone
        self.assertOnePlainLine(self.run_copy(GUARD_CMD, "status", user=65534), cmd.MSG_PART_MISSING,
                                "not readable: spectranox-guard status")

    def test_a_whole_library_still_works_from_the_same_folder(self):
        # The scratch copy is not broken by the test's own set-up: with a whole library it answers.
        shutil.copy(GUARD_LIB, self.tmp / GUARD_LIB.name)
        code, out, err = self.run_copy(GUARD_CMD, "gate-needed")
        self.assertEqual((code, out, err), (0, "", ""))               # not activated: the screen is needed

    def test_the_account_command_says_one_plain_line(self):
        shutil.copy(GUARD_LIB, self.tmp / GUARD_LIB.name)
        for how in ("cut off", "empty", "not Python"):
            self.damaged(ACCOUNT_LIB, how)
            for argv in (("status",), ("needed",), ("needed", "--ask"), ("register",), ("recover",)):
                with self.subTest(library=how, command=" ".join(argv)):
                    self.assertOnePlainLine(self.run_copy(ACCOUNT_CMD, *argv), cli.MSG_PART_MISSING,
                                            f"{how}: spectranox-account {' '.join(argv)}")

    def test_the_account_command_with_a_damaged_license_library(self):
        shutil.copy(ACCOUNT_LIB, self.tmp / ACCOUNT_LIB.name)
        for how in ("cut off", "empty"):
            self.damaged(GUARD_LIB, how)
            for argv in (("status",), ("needed",)):
                with self.subTest(library=how, command=argv[0]):
                    code, out, err = self.run_copy(ACCOUNT_CMD, *argv)
                    self.assertEqual((code, out), (3, ""))
                    self.assertEqual(err, cli.MSG_PART_MISSING + "\n")

    def test_the_exit_status_of_a_missing_library_is_the_same(self):
        with mock.patch("pathlib.Path.is_file", return_value=False), \
                contextlib.redirect_stderr(io.StringIO()) as said:
            with self.assertRaises(SystemExit) as stop:
                cmd._load_guard()
        self.assertEqual((stop.exception.code, said.getvalue()), (3, cmd.MSG_PART_MISSING + "\n"))

    @unittest.skipUnless(shutil.which("Xvfb"), "no in-memory display (Xvfb) on this machine")
    def test_the_license_screen_ends_with_its_plain_line(self):
        shutil.copy(SCREEN, self.tmp / SCREEN.name)
        self.damaged(GUARD_LIB, "cut off")
        probe = subprocess.run([sys.executable, "-c", "import gi, cairo"], capture_output=True)
        if probe.returncode != 0:
            self.skipTest("no GTK for Python on this machine")
        with open_display() as display:
            proc = subprocess.run([sys.executable, str(self.tmp / SCREEN.name)],
                                  env=dict(self.env, DISPLAY=display, NO_AT_BRIDGE="1"),
                                  capture_output=True, text=True, timeout=120)
        self.assertEqual((proc.returncode, proc.stdout), (3, ""))
        lines = [line for line in proc.stderr.splitlines() if "Gtk-WARNING" not in line and line.strip()]
        self.assertEqual(lines, ["spectranox-activation: this screen cannot start on this system."])


@unittest.skipUnless(ON_LINUX and shutil.which("sh"), "needs a POSIX shell")
class TheGateWithADamagedGuard(unittest.TestCase):
    """The start-up script asks `spectranox-guard gate-needed`. Exit 3 (a part is missing or
    damaged) is neither yes nor no: root finds a note in the script's log. What the script then
    does is as before (only "yes" shows the screen): that is the owner's to change."""

    def test_the_script_notes_that_the_license_could_not_be_checked(self):
        text = APPLY_GUARD.read_text(encoding="utf-8")
        start = text.index("cat > \"${ROOT}/usr/local/bin/spectranox-activate-screen\" <<'EOF'\n")
        script = text[start:].split("\n", 1)[1].split("\nEOF\n", 1)[0]
        tmp = Path(tempfile.mkdtemp(prefix="gate-damaged-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        log = tmp / "activation.log"
        for name, body in (("spectranox-guard", 'echo "guard $*" >> "$CALLS"\n[ "$1" = gate-needed ] && exit "$GATE"\nexit 1\n'),
                           ("spectranox-account", 'echo "account $*" >> "$CALLS"\nexit 1\n'),
                           ("xinit", 'echo "xinit" >> "$CALLS"\nexit 0\n'), ("nmcli", "echo disconnected\n"),
                           ("chvt", "exit 0\n"), ("plymouth", "exit 1\n")):
            (tmp / name).write_text("#!/bin/sh\n" + body)
            os.chmod(tmp / name, 0o755)
        script = (script.replace("G=/usr/local/bin/spectranox-guard", f"G={tmp}/spectranox-guard")
                  .replace("A=/usr/local/bin/spectranox-account", f"A={tmp}/spectranox-account")
                  .replace("LOG=/var/log/spectranox-activation.log", f"LOG={log}"))
        (tmp / "gate.sh").write_text(script)
        notes = {}
        for gate in ("1", "3", "127"):
            log.unlink(missing_ok=True)
            (tmp / "calls").write_text("")
            proc = subprocess.run(["sh", str(tmp / "gate.sh")], capture_output=True, text=True, timeout=60,
                                  env={"PATH": f"{tmp}:/usr/bin:/bin", "CALLS": str(tmp / "calls"), "GATE": gate})
            self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "", ""), gate)
            self.assertNotIn("xinit", (tmp / "calls").read_text(), "what is decided stays as it was")
            notes[gate] = log.read_text() if log.exists() else ""
        self.assertNotIn("could not be checked", notes["1"])
        for gate in ("3", "127"):
            self.assertIn("the license could not be checked on this computer (a part is missing or damaged)",
                          notes[gate])


@contextlib.contextmanager
def open_display():
    """A display that exists only in memory; yields its name (":N")."""
    read_fd, write_fd = os.pipe()
    xvfb = subprocess.Popen(["Xvfb", "-displayfd", str(write_fd), "-screen", "0", "1671x941x24", "-nolisten", "tcp"],
                            pass_fds=(write_fd,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.close(write_fd)
    try:
        with os.fdopen(read_fd) as fh:
            number = fh.readline().strip()
        if not number.isdigit():
            raise unittest.SkipTest("the in-memory display did not start")
        yield ":" + number
    finally:
        xvfb.terminate()
        try:
            xvfb.wait(10)
        except subprocess.TimeoutExpired:
            xvfb.kill()


# --------------------------------------------------------------------------------------------- #
# rv3-2, rv3-8  the detail log itself
# --------------------------------------------------------------------------------------------- #

@unittest.skipUnless(ON_LINUX, "the log's file rights are Linux's")
class TheDetailLog(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.folder = self.tmp / "log"
        self.file, self.older = self.folder / "detail.log", self.folder / "detail.log.1"
        self.enterContext(mock.patch.dict(os.environ))
        for name in ("SPECTRANOX_DETAIL_LOG_DIR", "SPECTRANOX_DEBUG"):
            os.environ.pop(name, None)
        self.enterContext(mock.patch.object(g, "DETAIL_LOG_DIR", self.folder))
        self.enterContext(mock.patch.object(g, "_is_root", return_value=True))
        self.enterContext(mock.patch.object(g, "_HAND_OFF_PAUSED_UNTIL", 0.0))

    def everything(self) -> str:
        return "".join(p.read_text(encoding="utf-8") for p in (self.older, self.file) if p.exists())

    def hand_in(self, text, uid=1000):
        """As the root service stores a line a user's program handed in."""
        return g.detail_log("settings", "failed", text, origin=f"uid:{uid}")


class RootsLinesCannotBePushedOut(TheDetailLog):
    """The review: one real line, then a user's program handing in lines inside its allowed rate.
    After 261 lines (8.7 minutes) the real line was in neither file."""

    REAL = "update not_confirmed REAL-EVIDENCE the signature of /var/cache/update.tar does not match"

    def test_the_reviews_flood_with_the_real_limits(self):
        self.assertTrue(g.detail_log("update", "not_confirmed", self.REAL.split(" ", 2)[2]))
        wide = "\U0001F600" * 2000                                     # 2,000 characters, 8,000 bytes
        for n in range(1500):                                          # the review needed 261
            self.assertTrue(self.hand_in(f"{n} {wide}"), n)
        self.assertFalse(self.older.exists(), "a handed-in line never makes the log the older file")
        log = self.file.read_text(encoding="utf-8")
        self.assertIn(self.REAL, log)
        self.assertEqual(log.splitlines()[0].split(" ", 1)[1], self.REAL)
        self.assertLessEqual(self.file.stat().st_size, g.DETAIL_USER_SHARE_BYTES + 1000)
        self.assertIn("[from uid:1000] 1499 ", log)                    # the newest handed-in lines are there
        self.assertNotIn("[from uid:1000] 0 ", log)                    # the oldest of them went
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["detail.log"])

    def test_roots_lines_stay_in_their_order_and_only_they_make_the_older_file(self):
        with mock.patch.object(g, "DETAIL_LOG_MAX_BYTES", 6000), mock.patch.object(g, "DETAIL_USER_SHARE_BYTES", 2000):
            for n in range(40):
                self.assertTrue(g.detail_log("update", "offline", f"root-line-{n:03d}"))
                for m in range(25):
                    self.assertTrue(self.hand_in(f"user-line-{n}-{m} " + "x" * 60))
                self.assertLessEqual(self.file.stat().st_size, 6000 + 2000)
            own = [line.rsplit(" ", 1)[1] for line in self.everything().splitlines() if "[from " not in line]
        # No line of root is missing between the oldest that is kept and the newest.
        self.assertEqual(own, [f"root-line-{n:03d}" for n in range(40 - len(own), 40)])
        self.assertGreaterEqual(len(own), 40)                          # 40 short lines: far below one file of root's
        self.assertFalse(self.older.exists())
        with mock.patch.object(g, "DETAIL_LOG_MAX_BYTES", 6000), mock.patch.object(g, "DETAIL_USER_SHARE_BYTES", 2000):
            for n in range(200):
                self.assertTrue(g.detail_log("update", "offline", f"more-{n:03d} " + "y" * 60))
        self.assertTrue(self.older.exists(), "root's own lines still make the older file")
        self.assertIn("more-199", self.file.read_text())

    def test_a_line_of_root_that_looks_handed_in_is_still_roots(self):
        with mock.patch.object(g, "DETAIL_USER_SHARE_BYTES", 2000):
            self.assertTrue(g.detail_log("control", "failed", "[from uid:1000] the reply began like this"))
            for n in range(100):
                self.assertTrue(self.hand_in(f"{n} " + "x" * 80))
        first = self.file.read_text().splitlines()[0]
        self.assertRegex(first, r"Z control failed - \[from uid:1000\] the reply began like this\Z")

    def test_the_tidied_copy_is_never_written_through_a_link(self):
        target = self.tmp / "target"
        target.write_text("untouched\n")
        with mock.patch.object(g, "DETAIL_USER_SHARE_BYTES", 2000):
            self.assertTrue(self.hand_in("first"))
            os.symlink(target, self.folder / "detail.log.tmp")
            for n in range(100):
                self.hand_in(f"{n} " + "x" * 80)
        self.assertEqual(target.read_text(), "untouched\n")
        self.assertIn("[from uid:1000] 99 ", self.file.read_text())
        self.assertFalse((self.folder / "detail.log.tmp").exists())

    def test_a_detail_is_cut_by_bytes_not_by_characters(self):
        wide = "\u00e9\U0001F600" * 2000                               # 2 and 4 bytes a character
        self.assertTrue(g.detail_log("update", "offline", wide))
        self.assertTrue(self.hand_in(wide))
        own, handed = self.file.read_bytes().splitlines()
        self.assertLessEqual(len(own.split(b" offline ", 1)[1]), g.DETAIL_MAX_BYTES)
        self.assertGreater(len(own.split(b" offline ", 1)[1]), g.DETAIL_MAX_BYTES - 8)
        self.assertLessEqual(len(handed.split(b"] ", 1)[1]), g.DETAIL_USER_MAX_BYTES)
        self.assertEqual((g.DETAIL_MAX_BYTES, g.DETAIL_USER_MAX_BYTES, g.DETAIL_USER_SHARE_BYTES),
                         (2000, 600, 256 * 1024))
        self.file.read_text(encoding="utf-8")                          # no character was cut in two
        self.assertLess(g.DETAIL_USER_SHARE_BYTES, g.DETAIL_LOG_MAX_BYTES)

    def test_a_program_without_root_rights_hands_in_a_short_detail(self):
        sent = []
        with mock.patch.object(g, "_is_root", return_value=False), \
                mock.patch.object(g, "_detail_hand_off", lambda part, code, text: sent.append(text) or True):
            self.assertTrue(g.detail_log("settings", "failed", "\U0001F600" * 2000))
        self.assertLessEqual(len(sent[0].encode("utf-8")), g.DETAIL_USER_MAX_BYTES)


class TheLogNeverGetsInTheWay(TheDetailLog):
    def in_its_own_process(self, lines: str, limit=20):
        """detail_log() run in a process of its own: a call that hangs is ended, not waited for."""
        code = ("import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('guard_under_test', {str(GUARD_LIB)!r})\n"
                "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
                "g._is_root = lambda: True\n" + lines)
        return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=limit,
                              env=dict(os.environ, SPECTRANOX_DETAIL_LOG_DIR=str(self.folder),
                                       PYTHONDONTWRITEBYTECODE="1"))

    def test_a_pipe_under_the_logs_name_does_not_hang_the_program(self):
        self.folder.mkdir(mode=0o700)
        os.mkfifo(self.file, 0o600)
        try:
            proc = self.in_its_own_process("print(g.detail_log('update', 'offline', 'x'))\n")
        except subprocess.TimeoutExpired:
            self.fail("detail_log() never came back: it waits for somebody to read the pipe")
        self.assertEqual((proc.returncode, proc.stdout.strip(), proc.stderr), (0, "False", ""))
        # ... and with a reader on the pipe it is still not written to: it is not a file.
        reader = os.open(self.file, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        proc = self.in_its_own_process("print(g.detail_log('update', 'offline', 'x'))\n")
        self.assertEqual(proc.stdout.strip(), "False")
        self.assertEqual(os.read(reader, 100), b"")

    def test_a_rotation_that_cannot_be_done_does_not_stop_the_log_for_good(self):
        self.folder.mkdir(mode=0o700)
        self.older.mkdir()                                             # something else has the older file's name
        (self.older / "kept").write_text("x")
        with mock.patch.object(g, "DETAIL_LOG_MAX_BYTES", 500):
            results = [g.detail_log("update", "offline", f"line-{n:02d} " + "y" * 100) for n in range(20)]
        self.assertEqual(results, [True] * 20)
        log = self.file.read_text()
        self.assertIn("line-19", log)
        self.assertLessEqual(self.file.stat().st_size, 500)
        self.assertTrue((self.older / "kept").exists())

    def test_a_service_that_is_stuck_costs_one_wait_only(self):
        sock_path = self.tmp / "control.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(8)                                               # connections are taken, never answered
        self.addCleanup(server.close)
        with mock.patch.object(g, "_is_root", return_value=False), \
                mock.patch.object(g, "CONTROL_SOCKET_PATH", sock_path), \
                mock.patch.object(g, "_SERVICE_UID", os.geteuid()):
            started = time.monotonic()
            self.assertIs(g.detail_log("settings", "failed", "first"), False)
            first = time.monotonic() - started
            started = time.monotonic()
            for n in range(5):
                self.assertIs(g.detail_log("settings", "failed", f"more {n}"), False)
            rest = time.monotonic() - started
            self.assertGreater(first, 0.8)                             # the one wait for an answer
            self.assertLess(rest, 0.5, "every further detail waited again: a window would freeze for seconds")
            # After the pause the service is asked again.
            with mock.patch.object(g, "_HAND_OFF_PAUSED_UNTIL", time.monotonic() - 1):
                started = time.monotonic()
                g.detail_log("settings", "failed", "later")
                self.assertGreater(time.monotonic() - started, 0.8)
        self.assertEqual(g.DETAIL_HAND_OFF_PAUSE_SEC, 60.0)


# --------------------------------------------------------------------------------------------- #
# rv3-7, rv2-7  what the scrubber takes out
# --------------------------------------------------------------------------------------------- #

class TheScrubber(unittest.TestCase):
    SECRET = "hunter2Zq"
    TAKEN_OUT = (
        # the review rv3-7
        ("a key typed without dashes", "the key ABCDEFGHIJKLMNOPQRSTUV123 was refused", "ABCDEFGHIJKLMNOPQRSTUV123"),
        ("a key typed with spaces", "key ABCDE 23456 FGHJK LMNPQ RSTUV refused", "23456 FGHJK"),
        ("a key typed with long dashes", "key ABCDE\u201423456\u2014FGHJK\u2014LMNPQ\u2014RSTUV", "FGHJK"),
        ("a key typed with underscores", "key ABCDE_23456_FGHJK_LMNPQ_RSTUV", "FGHJK"),
        ("a key glued to a word", "keyABCDE-23456-FGHJK-LMNPQ-RSTUVend", "FGHJK"),
        ("name: value", f"password: {SECRET}", SECRET),
        ("a header", f"x-api-key: {SECRET}", SECRET),
        ("a quoted value after a colon", f"api_key: '{SECRET} and more'", SECRET),
        ("a variable", f"SPECTRANOX_SECRET={SECRET}", SECRET),
        ("a cookie", f"Cookie: session={SECRET}; theme=dark", SECRET),
        ("a second cookie", f"Cookie: theme=dark; sid={SECRET}", SECRET),
        ("set-cookie", f"Set-Cookie: sid={SECRET}; Path=/", SECRET),
        ("a password on a command line", f"nmcli dev wifi connect Home password '{SECRET} horse battery'", SECRET),
        ("the same, without quotes", f"nmcli dev wifi connect Home password {SECRET} ifname wlan0", SECRET),
        ("an option", f"tool --password {SECRET} --user bob", SECRET),
        ("the grant of an account reply", f'{{"grant": "{SECRET}", "email": "a@b.example"}}', SECRET),
        ("the verifier", f'{{"verifier": "{SECRET}"}}', SECRET),
        ("a proof", f'{{"proof": "{SECRET}"}}', SECRET),
        ("a one-time code in a reply", '{"code": "482913"}', "482913"),
        ("a one-time code of letters and digits", '{"code": "AB12CD34"}', "AB12CD34"),
        ("a recovery code in a sentence", "recovery code 482913 sent", "482913"),
        ("a Google key", "AIzaSyA1234567890abcdefghijklmnopqrstuvw", "SyA1234567890"),
        ("a private key", "-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkq hkiG9w0B -----END PRIVATE KEY----- x",
         "MIIEvQIBADANBgkq"),
        ("a private key that is cut off", "-----BEGIN EC PRIVATE KEY----- MHcCAQEEIIGl", "MHcCAQEEIIGl"),
        # the review rv2-7
        ("a field whose name ends in a secret word", f'{{"cloud_token": "{SECRET}"}}', SECRET),
        ("passphrase=", f"passphrase={SECRET}", SECRET),
        ("the header with capitals", f"X-Api-Key: {SECRET}", SECRET),
        ("Authorization without Bearer", f"Authorization: {SECRET}", SECRET),
        ("an AWS key id", "AKIAIOSFODNN7EXAMPLE", "IOSFODNN7"),
        ("a GitHub token", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "abcdefghijklmnop"),
        ("a signed token", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36P", "eyJzdWIi"),
        ("a quote that is never closed", f'password: "{SECRET} and the rest', "the rest"),
    )
    STAYS = (
        "which would never reach those hosts today",                   # five words of five letters
        "writing /var/lib/spectranox/guard/license.json: PermissionError: [Errno 13] Permission denied",
        'the service answered {"ok": false, "code": "unknown_op"}',    # the code of an answer is not a secret
        "HTTP 503: HTTPError: HTTP Error 503: Service Unavailable",
        "exit code 3, status code 403, 123456 bytes",
        "GET https://updates.example.com/stable/latest.json: URLError: <urlopen error [Errno 111] Connection refused>",
        "the public key: /etc/spectranox/guard-public.pem",
        "Authorization: Bearer [hidden]",
    )

    def test_what_is_taken_out(self):
        for what, text, secret in self.TAKEN_OUT:
            with self.subTest(what=what):
                self.assertIn(secret, text)                            # the sample holds it ...
                clean = g.scrub_detail(text)
                self.assertNotIn(secret, clean, clean)                 # ... and the log does not
                self.assertRegex(clean, r"\[(hidden|key|license key|private key)\]")

    def test_what_stays(self):
        for text in self.STAYS:
            with self.subTest(text=text):
                self.assertEqual(g.scrub_detail(text), text)
        self.assertEqual(g.scrub_detail('{"password": "p w", "ok": false}'), '{"password": "[hidden]", "ok": false}')
        self.assertEqual(g.scrub_detail("token=abc&x=1"), "token=[hidden]&x=1")

    def test_characters_that_are_not_seen_are_taken_out(self):
        self.assertEqual(g.scrub_detail("a\u202eb\ufeffc\u200bd\u2066e"), "abcde")
        # ... also when they were put into a key to hide it from the rules
        hidden = "ABCDE-23456-FG\u200bHJK-LMNPQ-RSTUV"
        self.assertEqual(g.scrub_detail(hidden), "[license key]")

    def test_a_long_hostile_text_costs_no_more_than_its_length(self):
        for text in ("auth" * 2000, '"' + "auth" * 2000, "a_" * 4000, "a: " * 2600, "abcde " * 1300,
                     "abcde-" * 1300, "cookie: " + "a=b; " * 1500, "--auth" * 1300, "token=" * 1300,
                     ("A" * 25 + " ") * 300, "password " * 800, "x" * 8000, "-" * 8000, "'" * 8000):
            started = time.monotonic()
            g.scrub_detail(text)
            self.assertLess(time.monotonic() - started, 1.0, text[:20])


# --------------------------------------------------------------------------------------------- #
# rv3-3  the masked address of the account
# --------------------------------------------------------------------------------------------- #

class TheAccountsAddress(abase.Case):
    BAD = ("KeyError /etc/x 10.0.0.1",
           "TypeError: Cannot read properties of undefined (reading 'uid') at /srv/app/index.js:42 host db-7.internal",
           "KeyError@db-7.internal", "root@10.0.0.1", "a\u2022\u2022@db-7", "a\u2022\u2022@x.example.com\n/etc/passwd",
           "/etc/\u2022@x.example.com", "a\u2022 \u2022@x.example.com", "asha.rao@example.com",
           ["a\u2022\u2022@x.example.com"], 7, "<b>a\u2022</b>@x.example.com")
    GOOD = ("a\u2022\u2022\u2022\u2022\u2022\u2022@example.com", "j\u2022@mail.example.co.in", "a***@example.com")

    def test_only_a_masked_address_is_an_address(self):
        for text in self.BAD:
            with self.subTest(text=text):
                self.assertEqual(acct.clean_hint(text), "")
        for text in self.GOOD:
            with self.subTest(text=text):
                self.assertEqual(acct.clean_hint(text), text)

    def test_what_the_service_puts_there_is_not_shown_and_not_kept(self):
        for text in self.BAD:
            with self.subTest(text=text):
                self.service.answer(200, {"registered": True, "email_hint": text})
                st = acct.status()
                self.assertEqual((st["reachable"], st["registered"], st["email_hint"]), (True, True, ""))
                kept = acct.STATE_PATH.read_text(encoding="utf-8")     # every user can read this file
                self.assertEqual(json.loads(kept)["email_hint"], "")
                for piece in ("KeyError", "TypeError", "/etc", "10.0.0.1", "db-7", "/srv"):
                    self.assertNotIn(piece, kept)

    def test_the_hint_this_machine_made_itself_stays(self):
        own = "a\u2022\u2022\u2022\u2022\u2022\u2022@example.com"
        acct._remember_state(registered=True, email_hint=own)
        self.service.answer(200, {"registered": True, "email_hint": self.BAD[0]})
        self.assertEqual(acct.status()["email_hint"], own)
        self.assertEqual(acct.local_state()["email_hint"], own)
        # ... but not for a machine the service no longer counts as registered
        self.service.answer(200, {"registered": False, "email_hint": self.BAD[0]})
        self.assertEqual(acct.status()["email_hint"], "")

    def test_a_masked_address_from_the_service_is_taken(self):
        self.service.answer(200, {"registered": True, "email_hint": self.GOOD[1]})
        self.assertEqual(acct.status()["email_hint"], self.GOOD[1])

    def test_a_hint_an_earlier_version_kept_is_not_shown_either(self):
        acct._remember_state(registered=True, email_hint=self.BAD[1])
        with mock.patch.object(acct, "service_urls", lambda: [abase.closed_port()]):
            st = acct.status()
        self.assertEqual((st["reachable"], st["email_hint"]), (False, ""))

    def test_the_command_prints_the_address_only_in_that_shape(self):
        self.service.answer(200, {"registered": True, "email_hint": self.BAD[0]})
        code, out, err = abase.run_cli("status")
        self.assertEqual((code, err, out), (0, "", "This system is registered to an account.\n"))
        self.service.answer(200, {"registered": True, "email_hint": self.GOOD[0]})
        code, out, err = abase.run_cli("status")
        self.assertEqual((code, err, out), (0, "", f"This system is registered to the account {self.GOOD[0]}.\n"))
        # Whatever a library hands the command, the command looks at the shape itself.
        with mock.patch.object(acct, "status", return_value={"configured": True, "reachable": True,
                                                             "registered": True, "email_hint": self.BAD[1]}):
            code, out, err = abase.run_cli("status")
        self.assertEqual(out, "This system is registered to an account.\n")
        assert_plain(out.strip(), sentence=True)

    def test_a_reply_that_is_not_a_reply_is_a_fault_of_the_service(self):
        # The service was reached and sent something that is no answer at all. The library let
        # that fault through as it was (it is neither "no connection" nor a refusal).
        with junk_server() as url, mock.patch.object(acct, "service_urls", lambda: [url]):
            err = self.refused(acct._post, "account/status", {"key_hash": "a" * 32, "machine": "b" * 24})
            self.assertEqual((err.code, err.message), ("service_problem", acct.MSG_SERVICE_FAULT))
            st = acct.status()
            self.assertEqual((st["reachable"], st["problem"]), (False, acct.MSG_SERVICE_FAULT))
        self.assertIn("BadStatusLine", self.log.text())

    def test_a_reply_that_is_cut_off_is_not_called_no_connection(self):
        with cut_off_server(self) as url, mock.patch.object(acct, "service_urls", lambda: [url]):
            err = self.refused(acct._post, "account/status", {"key_hash": "a" * 32, "machine": "b" * 24})
        self.assertEqual((err.code, err.message), ("bad_answer", acct.MSG_BAD_ANSWER))


# --------------------------------------------------------------------------------------------- #
# rv3-6  a reply that is cut off, and an empty one
# --------------------------------------------------------------------------------------------- #

@contextlib.contextmanager
def cut_off_server(case):
    """A server that promises 5,000 bytes, sends 13 and closes the connection."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def _answer(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "5000")
            self.end_headers()
            self.wfile.write(b'{"issued": tr')
            self.wfile.flush()
            self.close_connection = True

        do_GET = do_PUT = do_POST = _answer

        def log_message(self, *_args):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(5)


@contextlib.contextmanager
def junk_server():
    """Something on the port that takes the request and answers with a line that is not HTTP."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)

    def loop():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    if data:
                        conn.sendall(b"SSH-2.0-OpenSSH_9.6 this is not the account service\r\n\r\n")
                except OSError:
                    pass

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.getsockname()[1]}"
    finally:
        server.close()
        thread.join(5)


class ACutOffReply(base.Sandbox):
    def test_activating_says_the_server_is_not_working(self):
        with cut_off_server(self) as url:
            self.cfg["firebase_db_url"] = url
            res = self.shown(g.activate_license(KEY, self.cfg))        # it raised IncompleteRead before
            self.assertEqual((res["ok"], res["code"], res["reason"]), (False, "server_problem", g.MSG_SERVER))
            self.assertEqual(g.check_license("a" * 32, self.cfg)["problem"], "bad_reply")
            res = self.shown(g.restore_activation(self.cfg))
            self.assertEqual((res["code"], res["reason"]), ("server_problem", g.MSG_SERVER))
        self.assertIn("IncompleteRead", self.log.text())
        self.assertFalse(g.is_activated(self.cfg))

    def test_a_connection_dropped_before_any_reply_is_still_no_connection(self):
        import http.client
        with mock.patch.object(g, "_firebase_get", side_effect=http.client.RemoteDisconnected("closed")):
            status = g.check_license("a" * 32, self.cfg)
        self.assertEqual((status["answered"], status["problem"]), (False, "no_answer"))

    def test_an_empty_reply_is_not_this_key_is_not_recognised(self):
        srv = base.StandIn(self)
        srv.answer(status=200, body=b"")
        self.cfg["firebase_db_url"] = srv.url
        res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("server_problem", g.MSG_SERVER))
        self.assertNotEqual(res["reason"], g.MSG_UNKNOWN)
        # The database's own "no such key" is still told as that.
        srv.answer(status=200, body=b"null")
        res = g.activate_license(KEY, self.cfg)
        self.assertEqual((res["code"], res["reason"]), ("unknown", g.MSG_UNKNOWN))

    def test_an_empty_reply_does_not_take_a_license_away(self):
        g._save_license_state({"key_hash": "a" * 32, "machine": g.machine_id(), "activated": "2026-12-20T10:00:00Z",
                               "last_checked": "2026-12-20T10:00:00Z", "expires": None, "revoked": False})
        srv = base.StandIn(self)
        srv.answer(status=200, body=b"")
        self.cfg["firebase_db_url"] = srv.url
        res = g.recheck_license(self.cfg)
        self.assertEqual((res["checked"], res["status"], res["changed"]), (False, "active", False))
        self.assertTrue(g.is_activated(self.cfg))

    def test_an_answer_that_was_read_says_answered(self):
        srv = base.StandIn(self)
        srv.answer(status=200, body=b'{"issued": true}')
        self.cfg["firebase_db_url"] = srv.url
        status = g.check_license("a" * 32, self.cfg)
        self.assertEqual((status["reachable"], status["answered"], status["problem"]), (True, True, ""))


class TheBackgroundCheckWithACutOffReply(base.CommandCase):
    def test_recheck_ends_well_and_says_what_it_knows(self):
        import http.client
        self.activated()
        with mock.patch.object(cg, "_firebase_get", side_effect=http.client.IncompleteRead(b'{"issued": tr', 4987)):
            code, out, err = base.run_cmd("recheck")
        self.assertEqual((code, err), (0, ""))                          # it ended with 1 and "contact support"
        self.assertEqual(out, "reports: sent 0, waiting 0; license: active (activated on 2026-12-20)\n")
        self.plain(out)


# --------------------------------------------------------------------------------------------- #
# rv3-4, rv3-5  the state of the license in plain, fixed words
# --------------------------------------------------------------------------------------------- #

class TheStateOfTheLicense(base.Sandbox):
    def record(self, **fields):
        state = {"key_hash": "a" * 32, "machine": g.machine_id(), "activated": "2019-01-01T10:00:00Z",
                 "last_checked": "2019-01-01T10:00:00Z", "expires": None, "revoked": False}
        state.update(fields)
        g._save_license_state(state)

    def status(self, **cfg):
        res = g.license_status(dict(self.cfg, **cfg))
        assert_answer_plain(res)
        self.assertIn(res["code"], g.LICENSE_REASONS)
        return res

    def test_words_kept_in_the_record_are_never_passed_on(self):
        self.record(revoked=True, revoked_reason=NOT_FIT_TO_SHOW)
        res = self.status()
        self.assertEqual((res["status"], res["activated"], res["code"]), ("revoked", False, "revoked"))
        self.assertEqual(res["reason"], "The license of this computer is no longer valid. "
                                        "Contact the person who issued your key.")
        self.assertNotIn("etc", json.dumps(res))
        # A code in the record that the guard does not know is not passed on either.
        self.record(revoked=True, revoked_code="../../etc/x", revoked_reason="x")
        self.assertEqual(self.status()["code"], "revoked")
        self.record(revoked=True, revoked_code=["revoked_by_vendor"])
        self.assertEqual(self.status()["code"], "revoked")

    def test_each_reason_has_its_code_and_its_sentence(self):
        for fields, code, sentence in (
                ({"revoked_code": "revoked_by_vendor"}, "revoked_by_vendor",
                 "The license of this computer has been revoked. Contact the person who issued your key."),
                ({"revoked_code": "no_longer_exists"}, "no_longer_exists",
                 "The license of this computer is no longer known to the activation server. "
                 "Contact the person who issued your key."),
                ({"revoked_code": "expired", "expires": "2020-01-31"}, "expired",
                 "The license of this computer ran out on 2020-01-31."),
                ({"revoked_code": "expired", "expires": "<b>soon</b>"}, "expired",
                 "The license of this computer has run out."),
                # records written before the codes existed hold the guard's own three phrases
                ({"revoked_reason": "revoked by the vendor"}, "revoked_by_vendor", None),
                ({"revoked_reason": "license no longer exists"}, "no_longer_exists", None),
                ({"revoked_reason": "expired on 2020-01-31", "expires": "2020-01-31"}, "expired", None),
                ({"revoked_reason": "expired on /etc/x"}, "revoked", None)):
            with self.subTest(fields=fields):
                self.record(revoked=True, **fields)
                res = self.status()
                self.assertEqual((res["status"], res["code"]), ("revoked", code))
                if sentence:
                    self.assertEqual(res["reason"], sentence)

    def test_offline_for_too_long_names_no_number_of_days(self):
        self.record()
        res = self.status(license_mode="enforce", offline_grace_days=14)
        self.assertEqual((res["status"], res["activated"], res["code"]), ("stale", False, "offline_too_long"))
        self.assertEqual(res["reason"], "This computer has been offline for too long. "
                                        "Connect to the internet to continue.")
        self.assertNotRegex(res["reason"], r"\d")                      # no days counted, no limit
        self.assertNotIn("limit", res["reason"])

    def test_the_other_states(self):
        self.assertEqual(self.status()["code"], "not_activated")
        self.record()
        res = self.status()
        self.assertEqual((res["status"], res["activated"], res["code"], res["reason"]),
                         ("active", True, "active", "The license of this computer is active."))
        self.record(expires="2020-01-31")
        res = self.status()
        self.assertEqual((res["status"], res["code"], res["reason"]),
                         ("expired", "expired", "The license of this computer ran out on 2020-01-31."))
        g.LICENSE_STATE_PATH.unlink()
        with mock.patch.object(g, "open", create=True, side_effect=PermissionError(13, "Permission denied")):
            res = g.license_status(self.cfg)
        self.assertEqual((res["status"], res.get("hidden"), res["code"]), ("unlicensed", True, "needs_root"))
        assert_answer_plain(res)
        for sentence in g.LICENSE_REASONS.values():
            assert_plain(sentence, sentence=True)

    def test_the_online_check_notes_a_code_and_answers_with_a_fixed_sentence(self):
        for reply, code, why in ((b'{"issued": true, "revoked": true}', "revoked_by_vendor", "revoked by the vendor"),
                                 (b"null", "no_longer_exists", "license no longer exists"),
                                 (b'{"issued": true, "expires": "2020-01-31"}', "expired", "expired on 2020-01-31")):
            with self.subTest(code=code):
                self.record()
                srv = base.StandIn(self)
                srv.answer(status=200, body=reply)
                with mock.patch.object(g, "report_event") as sent:
                    res = g.recheck_license(dict(self.cfg, firebase_db_url=srv.url))
                self.assertEqual((res["status"], res["changed"], res["code"]), ("revoked", True, code))
                assert_answer_plain(res)
                kept = g.load_license_state()
                self.assertEqual((kept["revoked"], kept["revoked_code"], kept["revoked_reason"]), (True, code, why))
                self.assertEqual(sent.call_args[0][1]["why"], why)     # the vendor's report is as it was
                self.assertEqual(g.license_status(self.cfg)["code"], code)
                self.assertEqual(g.license_status(self.cfg)["reason"], res["reason"])


class TheCommandAboutTheLicense(base.CommandCase):
    def test_status_and_the_start_up_lines_never_print_the_records_words(self):
        state = self.activated()
        cg._save_license_state(dict(state, revoked=True, revoked_reason=NOT_FIT_TO_SHOW))
        for argv in (("status",), ("boot",), ("recheck",)):
            with self.subTest(command=argv[0]):
                code, out, err = base.run_cmd(*argv)
                self.assertEqual(err, "")
                self.assertRegex(out, r"(?im)license\s*: no longer valid$|license: no longer valid$")
                for piece in ("<b>", "/etc/x", "Traceback", "KeyError"):
                    self.assertNotIn(piece, out)
                self.plain(out)

    def test_each_reason_in_the_commands_words(self):
        state = self.activated()
        for fields, line in (({"revoked_code": "revoked_by_vendor"}, "no longer valid (revoked by the vendor)"),
                             ({"revoked_code": "no_longer_exists"},
                              "no longer valid (the activation server does not know it any more)"),
                             ({"revoked_code": "expired", "expires": "2020-01-31"},
                              "no longer valid (expired on 2020-01-31)"),
                             ({"revoked_reason": "revoked by the vendor"}, "no longer valid (revoked by the vendor)")):
            with self.subTest(fields=fields):
                cg._save_license_state(dict(state, revoked=True, **fields))
                out = base.run_cmd("status")[1]
                self.assertIn(f"  License            : {line}\n", out)
                self.plain(out)

    def test_on_hold_shows_no_number_of_days(self):
        state = self.activated()
        cg._save_license_state(dict(state, activated="2019-01-01T10:00:00Z", last_checked="2019-01-01T10:00:00Z"))
        cfg = json.loads(cg.CONFIG_PATH.read_text())
        cg.CONFIG_PATH.write_text(json.dumps(dict(cfg, license_mode="enforce", offline_grace_days=14)))
        code, out, err = base.run_cmd("status")
        self.assertIn("  License            : on hold (this computer has been offline for too long; "
                      "connect to the internet)\n", out)
        self.assertNotIn("limit", out)
        self.assertNotRegex(out, r"\b\d+ days")
        self.assertNotIn("(limit 14)", out)
        self.plain(out)

    def test_recheck_without_the_right_to_read_the_license_asks_for_sudo(self):
        self.activated()
        with mock.patch.object(cg, "open", create=True, side_effect=PermissionError(13, "Permission denied")), \
                mock.patch.object(cmd, "_is_root", return_value=False), \
                mock.patch.object(cg, "flush_outbox") as flushed, mock.patch.object(cg, "recheck_license") as asked:
            code, out, err = base.run_cmd("recheck")
        self.assertEqual((code, out, err), (1, "Run this command with sudo.\n", ""))
        self.assertNotIn("unlicensed", out)                            # it said that of an activated computer
        flushed.assert_not_called()
        asked.assert_not_called()

    def test_recheck_as_root_uses_the_plain_words(self):
        code, out, err = base.run_cmd("recheck")
        self.assertEqual((code, err, out), (0, "", "reports: sent 0, waiting 0; license: not activated\n"))
        self.activated()
        code, out, err = base.run_cmd("recheck")
        self.assertEqual(out, "reports: sent 0, waiting 0; license: active (activated on 2026-12-20)\n")
        for inner in ("unlicensed", "stale", "revoked"):
            self.assertNotIn(inner, out)

    def test_recheck_says_checked_online_when_the_server_took_the_license_away(self):
        self.activated()
        with mock.patch.object(cg, "_firebase_get", side_effect=None, return_value={"issued": True, "revoked": True}):
            code, out, err = base.run_cmd("recheck")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "reports: sent 0, waiting 0; license: no longer valid (revoked by the vendor) "
                              "(checked online)\n")


@unittest.skipUnless(ON_LINUX and IS_ROOT and shutil.which("setpriv"), "needs root and a second user")
class RecheckAsAnOrdinaryUser(unittest.TestCase):
    """The review's run: the store root-only as on the OS, the command as another user."""

    def test_an_activated_computer_is_not_called_unlicensed(self):
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        os.chmod(tmp, 0o755)
        for name, mode in (("etc", 0o755), ("run", 0o755), ("var", 0o700)):
            (tmp / name).mkdir()
            os.chmod(tmp / name, mode)
        (tmp / "etc" / "guard.json").write_text(json.dumps(
            {"firebase_db_url": base.closed_port(), "update_url": "", "site_url": ""}))
        (tmp / "var" / "license.json").write_text(json.dumps(
            {"key_hash": "a" * 32, "activated": "2026-12-20T10:00:00Z", "revoked": False}))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1",
               "SPECTRANOX_GUARD_ETC": str(tmp / "etc"), "SPECTRANOX_GUARD_VAR": str(tmp / "var"),
               "SPECTRANOX_GUARD_RUN": str(tmp / "run"), "no_proxy": "*",
               "SPECTRANOX_CONTROL_RUN": str(tmp / "no-service")}
        proc = subprocess.run(["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
                               sys.executable, str(GUARD_CMD), "recheck"],
                              env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (1, "Run this command with sudo.\n", ""))
        proc = subprocess.run([sys.executable, str(GUARD_CMD), "recheck"], env=env, capture_output=True, text=True,
                              timeout=60)
        self.assertEqual((proc.returncode, proc.stderr), (0, ""))
        self.assertEqual(proc.stdout, "reports: sent 0, waiting 0; license: active (activated on 2026-12-20)\n")


# --------------------------------------------------------------------------------------------- #
# rv3-10  wording
# --------------------------------------------------------------------------------------------- #

class Wording(base.CommandCase):
    def test_verify_does_not_count_files_it_then_says_it_could_not_check(self):
        cg.MANIFEST_SIG_PATH.unlink()                                  # the list is there, its signature is not
        code, out, err = base.run_cmd("verify")
        self.assertEqual((code, err), (2, ""))
        self.assertEqual(out, "The system files could not be checked on this computer. Contact support.\n")
        self.assertNotIn("checked:", out)
        cg.MANIFEST_PATH.unlink()
        self.assertNotIn("checked:", base.run_cmd("verify")[1])

    def test_verify_still_counts_when_the_files_were_checked(self):
        self.assertEqual(base.run_cmd("verify")[1].splitlines()[0], "System files checked: 2")
        self.file.write_text("changed\n")
        code, out, _ = base.run_cmd("verify")
        self.assertEqual((code, out.splitlines()[0]), (2, "System files checked: 2"))
        cg.MANIFEST_SIG_PATH.unlink()                                  # changed, and no signature
        self.assertEqual(base.run_cmd("verify")[1].splitlines()[0], "System files checked: 2")


class OneSpelling(unittest.TestCase):
    def test_the_account_sentences_say_license_as_the_rest_of_the_os(self):
        sentences = [acct.MSG_BAD_KEY, acct.MSG_NO_PROOF, *acct.REFUSALS.values(),
                     acct.refusal_sentence("no_credits", "This costs 5 credits and this licence has 2."),
                     acct.refusal_sentence("no_credits", "This costs 1 credit and that is too many.")]
        self.assertEqual(sentences[-2], "This costs 5 credits and this license has 2. Add credits under Settings, License.")
        for text in sentences:
            with self.subTest(text=text):
                self.assertNotRegex(text, r"(?i)licence")
        for path in (ACCOUNT_LIB, ACCOUNT_CMD, GUARD_LIB, GUARD_CMD, SCREEN):
            with self.subTest(file=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)licence")
        with self.assertRaises(acct.AccountError) as ctx, \
                mock.patch.object(acct, "_guard") as guard:
            guard.return_value.load_license_state.return_value = {}
            acct._ids()
        self.assertEqual(ctx.exception.message, "This system has no verified license yet.")

    def test_the_installed_library_does_not_name_the_base_system(self):
        for path in (GUARD_LIB, GUARD_CMD, ACCOUNT_LIB, ACCOUNT_CMD):
            with self.subTest(file=path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"(?i)\b(kali|offsec|backtrack|debian)\b")

    def test_the_three_background_units_can_be_told_apart(self):
        text = APPLY_GUARD.read_text(encoding="utf-8")
        names = {}
        for unit, body in re.findall(r"^cat > \"\$SYSD/([^\"]+)\" <<'EOF'\n(.*?)^EOF$", text, re.S | re.M):
            found = re.findall(r"^Description=(.*)$", body, re.M)
            if found:
                names[unit] = found[0]
        ours = {unit: names[unit] for unit in ("spectranox-guard-online.service", "spectranox-guard-flush.service",
                                               "spectranox-guard-flush.timer")}
        self.assertEqual(ours, {"spectranox-guard-online.service": "Spectranox check after connecting",
                                "spectranox-guard-flush.service": "Spectranox regular background check",
                                "spectranox-guard-flush.timer": "Spectranox background check timer"})
        self.assertEqual(len(set(ours.values())), 3)
        for name in ours.values():
            assert_plain(name)
            self.assertLessEqual(len(name), 40)
            for line in (f"Starting {name}...", f"Failed to start {name}."):
                assert_plain(line, sentence=True)


# --------------------------------------------------------------------------------------------- #
# The license screen: the red line of a license that is no longer valid, and the address
# --------------------------------------------------------------------------------------------- #

SCREEN_DRIVER = r'''
import importlib.util, json, os, subprocess, sys, time

screen_file, result_file, shots = sys.argv[1], sys.argv[2], sys.argv[3]
real_isfile = os.path.isfile
os.path.isfile = lambda p: False if str(p).startswith("/usr/local/lib/spectranox/") else real_isfile(p)
try:
    spec = importlib.util.spec_from_file_location("spectranox_activation_review", screen_file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    from gi.repository import Gtk
except Exception as exc:
    json.dump({"skip": f"{type(exc).__name__}: {exc}"}, open(result_file, "w"))
    sys.exit(0)
finally:
    os.path.isfile = real_isfile

guard, account = mod.guard, mod.account
results = {}
settings = Gtk.Settings.get_default()
settings.set_property("gtk-theme-name", "Adwaita")
settings.set_property("gtk-application-prefer-dark-theme", True)
guard.have_network = lambda *_a, **_k: False
guard.find_provisioned_key = lambda: None
guard.restore_activation = lambda *_a, **_k: {"ok": False, "code": "offline", "reason": guard.MSG_OFFLINE}


def pump(until=lambda: False, limit=10.0):
    end = time.time() + limit
    while time.time() < end:
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        if until():
            return True
        time.sleep(0.01)
    return False


def picture(name):
    pump(limit=0.6)
    if shots:
        subprocess.run(["import", "-window", "root", os.path.join(shots, name + ".png")],
                       capture_output=True, timeout=60)


def record(**fields):
    state = {"key_hash": "a" * 32, "machine": guard.machine_id(), "activated": "2019-01-01T10:00:00Z",
             "last_checked": "2019-01-01T10:00:00Z", "expires": None, "revoked": False}
    state.update(fields)
    guard._save_license_state(state)


def first_line(name):
    win = mod.Screen("activate")
    win.show_all()
    win._apply_page()
    results[name] = list(win.status)
    picture(name)
    win.finished = True
    win.destroy()
    pump(limit=0.2)


record(revoked=True, revoked_reason=os.environ["TEST_NOT_FIT"])
first_line("revoked_with_words_in_the_record")
record(revoked=True, revoked_code="revoked_by_vendor", revoked_reason="revoked by the vendor")
first_line("revoked_by_vendor")
record(expires="2020-01-31")
first_line("expired")
config = json.load(open(os.path.join(os.environ["SPECTRANOX_GUARD_ETC"], "guard.json")))
json.dump(dict(config, license_mode="enforce", offline_grace_days=14),
          open(os.path.join(os.environ["SPECTRANOX_GUARD_ETC"], "guard.json"), "w"))
record()
first_line("offline_too_long")

# the masked address on the password page
if account is not None:
    os.makedirs(os.path.dirname(str(account.STATE_PATH)), exist_ok=True)
    json.dump({"registered": True, "email_hint": os.environ["TEST_BAD_HINT"]}, open(str(account.STATE_PATH), "w"))
    guard.have_network = lambda *_a, **_k: True
    said = {"configured": True, "reachable": True, "registered": True, "ask": True,
            "recovery_channels": ["email"], "email_hint": os.environ["TEST_BAD_HINT"]}
    account.status = lambda *_a, **_k: dict(said)       # what a service that misbehaves makes of it
    win = mod.Screen("recover")
    results["hint_from_the_file"] = win.acct_hint
    win.show_all()
    win._apply_page()
    pump(lambda: win.online is not None and not win.busy)
    pump(limit=1.0)
    pump(lambda: not win.acct_checking and not win.busy)
    results["hint_from_the_service"] = win.acct_hint
    results["page"] = win.page
    picture("recover_without_an_address")
    said["email_hint"] = os.environ["TEST_GOOD_HINT"]
    win._account_state(dict(said))
    results["good_hint"] = win.acct_hint
    win.queue_draw()
    picture("recover_with_the_masked_address")
    win.finished = True
    win.destroy()
json.dump(results, open(result_file, "w"))
'''


@unittest.skipUnless(ON_LINUX and shutil.which("Xvfb"), "no in-memory display (Xvfb) on this machine")
class TheLicenseScreen(unittest.TestCase):
    """The real screen, on a display that exists only in memory, in a process of its own."""

    BAD_HINT = "KeyError /etc/x 10.0.0.1"                              # 24 characters: the page drew it
    GOOD_HINT = "a\u2022\u2022\u2022\u2022\u2022\u2022@example.com"

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        for name in ("etc", "var", "run"):
            (cls.tmp / name).mkdir()
        (cls.tmp / "etc" / "guard.json").write_text(json.dumps(
            {"firebase_db_url": base.closed_port(), "update_url": "", "site_url": "", "network_timeout_sec": 2}))
        (cls.tmp / "driver.py").write_text(SCREEN_DRIVER, encoding="utf-8")
        shots = os.environ.get("SPECTRANOX_TEST_SHOTS", "")
        if shots:
            os.makedirs(shots, exist_ok=True)
        result = cls.tmp / "result.json"
        with open_display() as display:
            env = dict(os.environ, DISPLAY=display, NO_AT_BRIDGE="1", PYTHONDONTWRITEBYTECODE="1",
                       SPECTRANOX_GUARD_ETC=str(cls.tmp / "etc"), SPECTRANOX_GUARD_VAR=str(cls.tmp / "var"),
                       SPECTRANOX_GUARD_RUN=str(cls.tmp / "run"), SPECTRANOX_DETAIL_LOG_DIR=str(cls.tmp / "detail"),
                       SPECTRANOX_ACCOUNT_VAR=str(cls.tmp / "account"), SPECTRANOX_ACCOUNT_RUN=str(cls.tmp / "run"),
                       SPECTRANOX_CONTROL_RUN=str(cls.tmp / "no-service"), SPECTRANOX_CONTROL_VAR=str(cls.tmp / "control-var"), no_proxy="*", NO_PROXY="*",
                       TEST_NOT_FIT=NOT_FIT_TO_SHOW, TEST_BAD_HINT=cls.BAD_HINT, TEST_GOOD_HINT=cls.GOOD_HINT)
            for name in ("SPECTRANOX_GUARD_CONFIG", "SPECTRANOX_FIREBASE_URL", "SPECTRANOX_DEBUG"):
                env.pop(name, None)
            cls.proc = subprocess.run([sys.executable, str(cls.tmp / "driver.py"), str(SCREEN), str(result), shots],
                                      env=env, capture_output=True, text=True, timeout=300)
        if not result.is_file():
            raise AssertionError(f"the screen's driver ended with {cls.proc.returncode}:\n{cls.proc.stderr[-3000:]}")
        cls.shown = json.loads(result.read_text(encoding="utf-8"))
        if "skip" in cls.shown:
            raise unittest.SkipTest("the screen cannot run here: " + cls.shown["skip"])

    def line(self, name, expected):
        text, kind = self.shown[name]
        self.assertEqual((text, kind), (expected, "error"), name)
        assert_plain(text, where=f"the line shown for {name!r}")

    def test_words_kept_in_the_record_are_not_drawn(self):
        self.line("revoked_with_words_in_the_record",
                  "The license of this computer is no longer valid. Contact the person who issued your key.")
        self.assertNotIn("etc", self.shown["revoked_with_words_in_the_record"][0])

    def test_each_state_has_its_fixed_sentence(self):
        self.line("revoked_by_vendor",
                  "The license of this computer has been revoked. Contact the person who issued your key.")
        self.line("expired", "The license of this computer ran out on 2020-01-31.")
        self.line("offline_too_long",
                  "This computer has been offline for too long. Connect to the internet to continue.")
        self.assertNotIn("limit", self.shown["offline_too_long"][0])

    def test_the_address_is_drawn_only_in_the_shape_of_a_masked_address(self):
        if "good_hint" not in self.shown:
            self.skipTest("this image has no account module")
        self.assertEqual(self.shown["page"], "recover")                 # the page that draws the address
        self.assertEqual(self.shown["hint_from_the_file"], "")
        self.assertEqual(self.shown["hint_from_the_service"], "")
        self.assertEqual(self.shown["good_hint"], self.GOOD_HINT)


if __name__ == "__main__":
    unittest.main()
