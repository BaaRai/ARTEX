#!/usr/bin/env python3
"""Tests for the shared pieces behind the owner's rule of 2026-12-24: "no error should
disclose about OS data" (docs/ERROR-MESSAGES.md).

  * the root-only detail log in spectranox_guard.py: detail_log(), its rights, its size limit,
    what it takes out, that it never raises or prints, and what a program without root rights does
  * the debug switch: debug_details() and show_details()
  * plain_text_checks.py, the checker every writer uses on the texts a user can see
"""
import contextlib
import importlib.util
import io
import json
import os
import re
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
import plain_text_checks as checks                                             # noqa: E402
from plain_text_checks import (DetailLog, FakeTerminal, assert_answer_plain,  # noqa: E402
                               assert_plain, exception_text_uses, problems_in, sentence_problems)

GUARD_FILE = _HERE / "spectranox_guard.py"


def load_guard():
    """A private copy of the guard module (nothing else in this process shares it)."""
    spec = importlib.util.spec_from_file_location("spectranox_guard", str(GUARD_FILE))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = load_guard()
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
as_root_only = unittest.skipUnless(IS_ROOT, "run as root: the real owner and rights are looked at")
LINE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ \S+ \S+( .*)?")


def mode(path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


class Quiet(unittest.TestCase):
    """Every test here also checks that nothing is printed."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out, self.err = io.StringIO(), io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.out))
        self.enterContext(contextlib.redirect_stderr(self.err))
        self.addCleanup(lambda: self.assertEqual((self.out.getvalue(), self.err.getvalue()), ("", ""),
                                                 "the shared pieces never print"))
        self.enterContext(mock.patch.dict(os.environ))
        for name in ("SPECTRANOX_DEBUG", "SPECTRANOX_DETAIL_LOG_DIR"):
            os.environ.pop(name, None)
        self.enterContext(mock.patch.object(g, "_DETAIL_MEMORY", []))


class TheDetailLogOfRoot(Quiet):
    def setUp(self):
        super().setUp()
        self.folder = self.tmp / "log" / "spectranox"
        self.enterContext(mock.patch.object(g, "DETAIL_LOG_DIR", self.folder))
        if not IS_ROOT:                         # without root rights the writing is still tried out
            self.enterContext(mock.patch.object(g, "_is_root", return_value=True))
        self.file = self.folder / "detail.log"

    def test_the_standard_place_is_one_folder_under_var_log(self):
        fresh = load_guard()
        self.assertEqual(str(fresh.DETAIL_LOG_DIR), "/var/log/spectranox")
        self.assertEqual((fresh.DETAIL_LOG_NAME, fresh.DETAIL_LOG_MAX_BYTES), ("detail.log", 1024 * 1024))

    def test_one_line_with_the_time_the_part_the_code_and_the_detail(self):
        self.assertIs(g.detail_log("update", "server_problem", "HTTP 200, text/html; JSONDecodeError: "
                                                               "Expecting value: line 1 column 1 (char 0)"), True)
        text = self.file.read_text(encoding="utf-8")
        self.assertRegex(text, r"\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ update server_problem HTTP 200, text/html; "
                               r"JSONDecodeError: Expecting value: line 1 column 1 \(char 0\)\n\Z")
        g.detail_log("settings", "bad_reply")
        self.assertEqual(len(self.file.read_text().splitlines()), 2)
        self.assertRegex(self.file.read_text().splitlines()[1], r"Z settings bad_reply\Z")

    @as_root_only
    def test_root_makes_the_folder_0700_and_the_file_0600_whatever_the_mask(self):
        for mask in (0o022, 0o000, 0o077, 0o002):
            with self.subTest(mask=oct(mask)):
                for path in (self.file, self.folder):
                    if path.is_dir():
                        path.rmdir()
                    elif path.exists():
                        path.unlink()
                old = os.umask(mask)
                try:
                    self.assertIs(g.detail_log("update", "offline", "x"), True)
                finally:
                    os.umask(old)
                self.assertEqual((mode(self.folder), mode(self.file)), (0o700, 0o600))
                self.assertEqual((os.lstat(self.folder).st_uid, os.lstat(self.file).st_uid), (0, 0))

    def test_rights_of_the_logs_own_folder_that_are_too_wide_are_narrowed(self):
        # The real folder, made too wide by something else in the OS: it is the log's own, so it
        # is narrowed. (The stand-in is given as the standard place, as the installed program sees it.)
        self.folder.mkdir(parents=True)
        os.chmod(self.folder, 0o755)
        self.file.write_text("an older line\n")
        os.chmod(self.file, 0o644)
        with mock.patch.object(g, "_STANDARD_DETAIL_DIR", self.folder), mock.patch.object(g, "_SOURCE_TREE", False):
            self.assertIs(g.detail_log("update", "offline", "x"), True)
        self.assertEqual((mode(self.folder), mode(self.file)), (0o700, 0o600))
        self.assertEqual(self.file.read_text().splitlines()[0], "an older line")

    def test_a_folder_that_is_not_the_logs_own_is_never_changed(self):
        # A test or a developer may send the log anywhere. A folder that was there before and is
        # open to others (think of /tmp) keeps its rights, and no detail is written into it.
        shared = self.tmp / "shared"
        shared.mkdir()
        os.chmod(shared, 0o755)
        (shared / "someone-elses-file").write_text("x")
        os.environ["SPECTRANOX_DETAIL_LOG_DIR"] = str(shared)
        self.assertIs(g.detail_log("update", "offline", "x"), False)
        self.assertEqual(mode(shared), 0o755)
        self.assertEqual(sorted(p.name for p in shared.iterdir()), ["someone-elses-file"])
        os.chmod(shared, 0o700)                 # private already: then it can be used
        self.assertIs(g.detail_log("update", "offline", "x"), True)
        self.assertEqual(mode(shared / "detail.log"), 0o600)

    def test_a_link_in_place_of_the_folder_is_not_followed(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        self.folder.parent.mkdir(parents=True)
        os.symlink(elsewhere, self.folder)
        self.assertIs(g.detail_log("update", "offline", "x"), False)
        self.assertEqual(list(elsewhere.iterdir()), [])

    def test_a_link_in_place_of_the_file_is_not_followed(self):
        target = self.tmp / "target.txt"
        target.write_text("someone else's file\n")
        self.folder.mkdir(parents=True)
        os.symlink(target, self.file)
        self.assertIs(g.detail_log("update", "offline", "x"), False)
        self.assertEqual(target.read_text(), "someone else's file\n")

    @as_root_only
    def test_the_folder_or_the_file_of_another_user_is_not_written_to(self):
        self.folder.mkdir(parents=True)
        os.chown(self.folder, 65534, 65534)
        self.assertIs(g.detail_log("update", "offline", "x"), False)
        self.assertFalse(self.file.exists())
        os.chown(self.folder, 0, 0)
        self.file.write_text("theirs\n")
        os.chown(self.file, 65534, 65534)
        self.assertIs(g.detail_log("update", "offline", "x"), False)
        self.assertEqual(self.file.read_text(), "theirs\n")

    def test_the_log_stops_growing_and_keeps_one_older_file(self):
        with mock.patch.object(g, "DETAIL_LOG_MAX_BYTES", 1000):
            for n in range(120):
                self.assertIs(g.detail_log("update", "offline", f"line {n:03d} " + "x" * 60), True)
        older = self.folder / "detail.log.1"
        self.assertEqual(sorted(p.name for p in self.folder.iterdir()), ["detail.log", "detail.log.1"])
        self.assertLessEqual(self.file.stat().st_size, 1000)
        self.assertLessEqual(older.stat().st_size, 1000)
        self.assertEqual((mode(self.file), mode(older)), (0o600, 0o600))
        kept = (older.read_text() + self.file.read_text()).splitlines()
        self.assertTrue(all(LINE.fullmatch(line) for line in kept), kept[:3])
        numbers = [int(re.search(r"line (\d{3})", line).group(1)) for line in kept]
        self.assertEqual(numbers, list(range(numbers[0], 120)), "the newest lines are kept, in order, unbroken")
        self.assertGreater(numbers[0], 0, "the oldest lines are gone")

    def test_a_first_line_longer_than_the_limit_is_still_written(self):
        with mock.patch.object(g, "DETAIL_LOG_MAX_BYTES", 50):
            self.assertIs(g.detail_log("update", "offline", "y" * 400), True)
            self.assertIs(g.detail_log("update", "offline", "z" * 400), True)
        self.assertIn("z" * 400, self.file.read_text())
        self.assertIn("y" * 400, (self.folder / "detail.log.1").read_text())

    def test_keys_tokens_and_passwords_are_taken_out_and_the_rest_stays(self):
        secrets = {
            "a license key": "AB12C-DE34F-GH56I-JK78L-MN90P",
            "an API key": "sk-proj-9f8e7d6c5b4a39281706",
            "a Spectranox key": "spx1.qwertyuiop1234567890",
            "a bearer token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123",
            "a password in an address": "hunter2secret",
            "a token in an address": "AIzaSyD3adB33fC0ffee",
            "a token after token=": "t0kenValue123456",
            "a password in a reply": "correct horse battery",
            "the end of a hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"[12:],
            "a long token": "Zm9vYmFyQmF6UXV4MTIzNDU2Nzg5MEFCQ0RFRkdISUpLTE1OT1A",
        }
        detail = (f"key {secrets['a license key']} or {secrets['an API key']} or {secrets['a Spectranox key']}; "
                  f"Authorization: Bearer {secrets['a bearer token']}; "
                  f"GET https://user:{secrets['a password in an address']}@db.example.com/x/y.json"
                  f"?auth={secrets['a token in an address']}&print=silent failed; "
                  f"token={secrets['a token after token=']} "
                  f'reply {{"password": "{secrets["a password in a reply"]}", "ok": false}}; '
                  f"sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08; "
                  f"session {secrets['a long token']}; "
                  "URLError: <urlopen error [Errno 111] Connection refused> at /etc/spectranox/guard.json; HTTP 503")
        self.assertIs(g.detail_log("update", "offline", detail), True)
        line = self.file.read_text()
        for name, secret in secrets.items():
            with self.subTest(secret=name):
                self.assertNotIn(secret, line)
        for stays in ("https://[hidden]@db.example.com/x/y.json?[hidden]", "9f86d081884c...[hidden]",
                      "URLError: <urlopen error [Errno 111] Connection refused>", "/etc/spectranox/guard.json",
                      "HTTP 503", "[license key]", "Bearer [hidden]"):
            with self.subTest(stays=stays):
                self.assertIn(stays, line)
        self.assertEqual(g.scrub_detail(detail), line.split(" offline ", 1)[1].rstrip("\n"))

    def test_a_detail_is_always_one_line_so_no_line_can_be_forged(self):
        forged = "first\n2026-01-01T00:00:00Z update ok a forged line\r\nthird\x1b[31m red\x00\x07 \u2028 end"
        self.assertIs(g.detail_log("up date\n", "co/de\x00", forged), True)
        lines = self.file.read_text().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertRegex(lines[0], r"Z up_date_ co_de_ first 2026-01-01T00:00:00Z update ok a forged line third "
                                   r"\[31m red end\Z")
        self.assertNotRegex(self.file.read_text(), r"[\x00-\x09\x0b-\x1f\x7f]")

    def test_a_long_detail_is_cut(self):
        self.assertIs(g.detail_log("update", "offline", "word " * 5000), True)
        line = self.file.read_text().rstrip("\n")
        self.assertLessEqual(len(line.split(" offline ", 1)[1]), g.DETAIL_MAX_CHARS)
        self.assertEqual(len(g.scrub_detail("a" * 10, limit=4)), 4)

    def test_it_never_raises_whatever_it_is_given(self):
        class Unprintable:
            def __str__(self):
                raise RuntimeError("no text for you")

        for value in (None, b"\xff\xfe bytes", 12.5, ["a", {"b": 1}], Unprintable(), "x" * 200000, object()):
            with self.subTest(value=type(value).__name__):
                self.assertIn(g.detail_log(value, value, value), (True, False))
                self.assertIn(g.detail_log("update", "offline", value, origin=value), (True, False))
        self.assertEqual(g.scrub_detail(Unprintable()), "[unreadable]")
        self.assertTrue(all(LINE.fullmatch(line) for line in self.file.read_text().splitlines()))

    def test_it_never_raises_when_the_log_cannot_be_written(self):
        blocker = self.tmp / "a-file"
        blocker.write_text("not a folder")
        for place in (blocker, blocker / "below", Path("/proc/no-such-place/log")):
            with self.subTest(place=str(place)), mock.patch.object(g, "DETAIL_LOG_DIR", place):
                self.assertIs(g.detail_log("update", "offline", "x"), False)
        with mock.patch.object(g.os, "write", side_effect=OSError(28, "No space left on device")):
            self.assertIs(g.detail_log("update", "offline", "x"), False)
        with mock.patch.object(g, "_utc_now", side_effect=RuntimeError("clock")):
            self.assertIs(g.detail_log("update", "offline", "x"), False)

    def test_a_line_from_another_program_says_who_handed_it_over(self):
        self.assertIs(g.detail_log("settings", "bad_reply", "the text", origin="uid:1000"), True)
        self.assertRegex(self.file.read_text(), r"Z settings bad_reply \[from uid:1000\] the text\n\Z")
        g.detail_log("settings", "bad_reply", "x", origin="uid 1000] forged [")
        self.assertRegex(self.file.read_text().splitlines()[1], r"\[from uid_1000__forged__\] x\Z")

    @as_root_only
    def test_many_programs_writing_at_once_never_break_a_line(self):
        writer = ("import importlib.util, sys\n"
                  "spec = importlib.util.spec_from_file_location('spectranox_guard', sys.argv[1])\n"
                  "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
                  "g.DETAIL_LOG_MAX_BYTES = 20000\n"
                  "for n in range(150):\n"
                  "    g.detail_log('writer' + sys.argv[2], 'many', 'line %04d ' % n + 'x' * 60)\n")
        env = dict(os.environ, SPECTRANOX_DETAIL_LOG_DIR=str(self.folder), PYTHONDONTWRITEBYTECODE="1")
        procs = [subprocess.Popen([sys.executable, "-c", writer, str(GUARD_FILE), str(n)], env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) for n in range(6)]
        for proc in procs:
            out, err = proc.communicate(timeout=120)
            self.assertEqual((proc.returncode, out, err), (0, b"", b""))
        names = sorted(p.name for p in self.folder.iterdir())
        self.assertEqual(names, ["detail.log", "detail.log.1"])
        one = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ writer\d many line \d{4} x{60}")
        kept = []
        for name in names:
            path = self.folder / name
            self.assertLessEqual(path.stat().st_size, 20000 + 200)
            self.assertEqual(mode(path), 0o600)
            text = path.read_text()
            self.assertTrue(text.endswith("\n"))
            kept += text.splitlines()
        self.assertGreater(len(kept), 150)
        broken = [line for line in kept if not one.fullmatch(line)]
        self.assertEqual(broken, [])

    def test_only_a_copy_from_the_source_tree_can_be_sent_elsewhere(self):
        self.assertIs(g._SOURCE_TREE, True, "these tests run from the source tree")
        other = self.tmp / "other"
        os.environ["SPECTRANOX_DETAIL_LOG_DIR"] = str(other)
        self.assertEqual(g._detail_folder(), other)
        self.assertIs(g.detail_log("update", "offline", "x"), True)
        self.assertTrue((other / "detail.log").is_file())
        with mock.patch.object(g, "_SOURCE_TREE", False):       # the installed program
            self.assertEqual(g._detail_folder(), self.folder, "the installed program ignores the variable")
            self.assertIs(g.detail_log("update", "offline", "y"), True)
        self.assertTrue(self.file.is_file())
        self.assertNotIn(" y", (other / "detail.log").read_text())

    def test_the_installed_program_uses_the_standard_place_and_a_source_tree_never_does(self):
        # A stand-in for /var/log/spectranox, so that this test cannot reach the real one either.
        standard = self.tmp / "standard"
        with mock.patch.object(g, "_STANDARD_DETAIL_DIR", standard), mock.patch.object(g, "DETAIL_LOG_DIR", standard):
            with mock.patch.object(g, "_SOURCE_TREE", False):
                self.assertEqual(g._detail_folder(), standard)
                os.environ["SPECTRANOX_DETAIL_LOG_DIR"] = str(self.tmp / "other")
                self.assertEqual(g._detail_folder(), standard, "the installed program ignores the variable")
                del os.environ["SPECTRANOX_DETAIL_LOG_DIR"]
            # From the source tree, and sent nowhere: the line is dropped and the place stays untouched.
            self.assertIsNone(g._detail_folder())
            self.assertIs(g.detail_log("update", "offline", "a test must never reach the real log"), False)
            self.assertFalse(standard.exists())
            with mock.patch.object(g, "_SOURCE_TREE", False):
                self.assertIs(g.detail_log("update", "offline", "the installed program writes it"), True)
            self.assertEqual((mode(standard), mode(standard / "detail.log")), (0o700, 0o600))

    def test_what_makes_a_copy_the_installed_program(self):
        # Installed: in the installed folder (even with the test helper beside it), or anywhere
        # without the test helper. The helper is never installed by the build.
        probe = ("import importlib.util, sys\n"
                 "spec = importlib.util.spec_from_file_location('spectranox_guard', sys.argv[1])\n"
                 "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
                 "print(g._SOURCE_TREE)\n")
        alone = self.tmp / "alone"
        alone.mkdir()
        (alone / "spectranox_guard.py").write_bytes(GUARD_FILE.read_bytes())
        for path, expected in ((GUARD_FILE, "True"), (alone / "spectranox_guard.py", "False")):
            run = subprocess.run([sys.executable, "-B", "-c", probe, str(path)], capture_output=True, text=True,
                                 timeout=60)
            self.assertEqual((run.returncode, run.stdout.strip(), run.stderr), (0, expected, ""))
        scripts = _HERE.parent / "live-build" / "scripts"
        shipping = [p.name for p in sorted(scripts.glob("*.sh"))
                    if "plain_text_checks" in p.read_text(encoding="utf-8", errors="ignore")]
        self.assertEqual(shipping, [], "the test helper must never be installed in the OS")

    @as_root_only
    def test_a_shell_script_can_hand_a_detail_in_on_standard_input(self):
        env = dict(os.environ, SPECTRANOX_DETAIL_LOG_DIR=str(self.folder), PYTHONDONTWRITEBYTECODE="1")
        run = subprocess.run([sys.executable, str(GUARD_FILE), "detail-log", "artex", "not_running"],
                             input=b"curl: (7) Failed to connect to 127.0.0.1 port 3100\nsecond line",
                             capture_output=True, env=env, timeout=60)
        self.assertEqual((run.returncode, run.stdout, run.stderr), (0, b"", b""))
        self.assertRegex(self.file.read_text(), r"Z artex not_running curl: \(7\) Failed to connect to 127\.0\.0\.1 "
                                                r"port 3100 second line\n\Z")
        for argv in (["detail-log"], ["detail-log", "a"], ["detail-log", "a", "b", "the detail as an argument"],
                     ["something-else", "a", "b"], []):
            with self.subTest(argv=argv):
                run = subprocess.run([sys.executable, str(GUARD_FILE), *argv], input=b"x", capture_output=True,
                                     env=env, timeout=60)
                self.assertEqual((run.returncode, run.stdout, run.stderr), (0, b"", b""))
        self.assertEqual(len(self.file.read_text().splitlines()), 1, "nothing else was written")


class FakeService:
    """A stand-in for the root service on its socket: keeps every request, answers with *reply*
    (None: it takes the request and never answers)."""

    def __init__(self, path: Path, reply):
        self.requests, self.reply = [], reply
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(8)
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                data = b""
                while b"\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                self.requests.append(json.loads(data))
                if self.reply is None:
                    time.sleep(2.5)
                else:
                    conn.sendall(json.dumps(self.reply).encode() + b"\n")

    def close(self):
        self.sock.close()


class WithoutRootRights(Quiet):
    """A program of the desktop user never writes the detail anywhere a user can read: it hands
    the line to the root service, and drops it when the service is not there or does not take it."""

    def setUp(self):
        super().setUp()
        self.folder = self.tmp / "log"
        self.sock_path = self.tmp / "control.sock"
        for name, value in (("DETAIL_LOG_DIR", self.folder), ("CONTROL_SOCKET_PATH", self.sock_path),
                            ("_SERVICE_UID", os.geteuid()),
                            # a service that did not answer in an earlier test pauses the hand-off
                            ("_HAND_OFF_PAUSED_UNTIL", 0.0)):
            self.enterContext(mock.patch.object(g, name, value))
        self.enterContext(mock.patch.object(g, "_is_root", return_value=False))

    def service(self, reply):
        srv = FakeService(self.sock_path, reply)
        self.addCleanup(srv.close)
        return srv

    def assertNothingWritten(self):
        self.assertFalse(self.folder.exists(), "a program without root rights never makes the log itself")
        self.assertEqual([p.name for p in self.tmp.iterdir() if p.name != "control.sock"], [])

    def test_with_no_service_the_line_is_dropped(self):
        self.assertIs(g.detail_log("settings", "bad_reply", "the detail"), False)
        self.assertNothingWritten()

    def test_the_line_is_handed_to_the_service_cleaned_and_nothing_is_written_here(self):
        srv = self.service({"ok": True, "result": {"stored": True}})
        self.assertIs(g.detail_log("set tings", "bad_reply", "token=abc123secret failed\nat /etc/x"), True)
        self.assertEqual(srv.requests, [{"op": "detail.log", "args": {
            "part": "set_tings", "code": "bad_reply", "detail": "token=[hidden] failed at /etc/x"}}])
        self.assertEqual(g.DETAIL_HAND_OFF_OP, "detail.log")
        self.assertNothingWritten()

    def test_a_service_that_does_not_know_the_operation_yet_means_dropped(self):
        # What today's service answers until the operation is added to it.
        srv = self.service({"ok": False, "code": "unknown_op", "error": "unknown operation: detail.log"})
        self.assertIs(g.detail_log("settings", "bad_reply", "the detail"), False)
        self.assertEqual(len(srv.requests), 1)
        self.assertNothingWritten()

    def test_a_service_that_refuses_or_answers_nonsense_means_dropped(self):
        for reply in ({"ok": False, "code": "rate", "error": "too many"}, [], "ok", {"ok": "yes"}):
            with self.subTest(reply=reply):
                srv = self.service(reply)
                self.assertIs(g.detail_log("settings", "bad_reply", "x"), False)
                srv.close()
                self.sock_path.unlink()
        self.assertNothingWritten()

    def test_a_service_that_never_answers_does_not_hold_the_program_up(self):
        srv = self.service(None)
        started = time.monotonic()
        self.assertIs(g.detail_log("settings", "bad_reply", "x"), False)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(len(srv.requests), 1)

    def test_a_socket_that_is_not_the_root_services_is_never_given_a_detail(self):
        srv = self.service({"ok": True})
        with mock.patch.object(g, "_SERVICE_UID", os.geteuid() + 1):
            self.assertIs(g.detail_log("settings", "bad_reply", "x"), False)
        plain = self.tmp / "plain-file"
        plain.write_text("")
        with mock.patch.object(g, "CONTROL_SOCKET_PATH", plain):
            self.assertIs(g.detail_log("settings", "bad_reply", "x"), False)
        self.assertEqual(srv.requests, [])
        plain.unlink()
        self.assertNothingWritten()

    def test_a_line_that_was_handed_over_is_never_handed_on(self):
        srv = self.service({"ok": True})
        self.assertIs(g.detail_log("settings", "bad_reply", "x", origin="uid:1000"), False)
        self.assertEqual(srv.requests, [])
        self.assertNothingWritten()

    def test_the_real_root_check(self):
        with mock.patch.object(g.os, "geteuid", return_value=0):
            self.assertTrue(load_guard()._is_root())
        with mock.patch.object(g.os, "geteuid", return_value=1000):
            self.assertFalse(load_guard()._is_root())

    def test_the_service_socket_is_the_one_the_service_opens(self):
        code = ("import importlib.util, sys\n"
                "def load(name):\n"
                "    spec = importlib.util.spec_from_file_location(name, sys.argv[1] + '/' + name + '.py')\n"
                "    mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod\n"
                "    spec.loader.exec_module(mod); return mod\n"
                "guard = load('spectranox_guard'); hub = load('spectranox_control')\n"
                "print(str(guard.CONTROL_SOCKET_PATH)); print(str(hub.SOCKET_PATH))\n")
        for run_dir in (None, str(self.tmp / "run")):
            with self.subTest(run_dir=run_dir):
                env = {k: v for k, v in os.environ.items() if k != "SPECTRANOX_CONTROL_RUN"}
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                if run_dir:
                    env["SPECTRANOX_CONTROL_RUN"] = run_dir
                run = subprocess.run([sys.executable, "-c", code, str(_HERE)], capture_output=True, text=True,
                                     env=env, timeout=120)
                self.assertEqual(run.returncode, 0, run.stderr)
                ours, theirs = run.stdout.split()
                self.assertEqual(ours, theirs)
                self.assertEqual(ours, (run_dir or "/run/spectranox/control") + "/control.sock")


class TheDebugSwitch(Quiet):
    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(g, "DETAIL_LOG_DIR", self.tmp / "log"))

    def test_only_root_with_the_switch_on_a_terminal(self):
        cases = ((True, "1", FakeTerminal(), True),
                 (False, "1", FakeTerminal(), False),          # not root
                 (True, None, FakeTerminal(), False),          # the switch is not set
                 (True, "0", FakeTerminal(), False),
                 (True, "true", FakeTerminal(), False),        # only "1" switches it on
                 (True, "1", io.StringIO(), False),            # not a terminal: a service, a pipe, a file
                 (True, "1", object(), False),                 # not even a stream
                 (False, None, io.StringIO(), False))
        for root, switch, stream, expected in cases:
            with self.subTest(root=root, switch=switch, stream=type(stream).__name__), \
                    mock.patch.object(g, "_is_root", return_value=root), mock.patch.dict(os.environ):
                os.environ.pop("SPECTRANOX_DEBUG", None)
                if switch is not None:
                    os.environ["SPECTRANOX_DEBUG"] = switch
                self.assertIs(g.debug_details(stream), expected)

    def test_without_a_stream_it_looks_at_stderr(self):
        with mock.patch.object(g, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}):
            with contextlib.redirect_stderr(FakeTerminal()):
                self.assertIs(g.debug_details(), True)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertIs(g.debug_details(), False)

    def test_show_details_prints_what_was_logged_and_forgets_it(self):
        term = FakeTerminal()
        with mock.patch.object(g, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}), contextlib.redirect_stderr(term):
            g.detail_log("update", "offline", "first detail")
            g.detail_log("update", "offline", "second detail token=abc123secret")
            self.assertEqual(g.show_details(), 2)
            self.assertEqual(g.show_details(), 0, "shown once")
        lines = term.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertRegex(lines[0], r"\Adetail: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ update offline first detail\Z")
        self.assertIn("token=[hidden]", lines[1])
        self.assertNotIn("abc123secret", term.getvalue())

    def test_nothing_is_kept_or_shown_while_the_switch_is_off(self):
        term = FakeTerminal()
        for root, switch in ((False, "1"), (True, "")):
            with self.subTest(root=root, switch=switch), mock.patch.object(g, "_is_root", return_value=root), \
                    mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": switch}), contextlib.redirect_stderr(term):
                g.detail_log("update", "offline", "a detail nobody may see")
                self.assertEqual(g._DETAIL_MEMORY, [])
                self.assertEqual(g.show_details(), 0)
        with mock.patch.object(g, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}):
            with contextlib.redirect_stderr(term):
                g.detail_log("update", "offline", "kept for the terminal")
            pipe = io.StringIO()
            self.assertEqual(g.show_details(pipe), 0, "never into a pipe or a service's journal")
            self.assertEqual(pipe.getvalue(), "")
        self.assertEqual(term.getvalue(), "")

    def test_the_memory_is_bounded(self):
        with mock.patch.object(g, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}), contextlib.redirect_stderr(FakeTerminal()):
            for n in range(120):
                g.detail_log("update", "offline", f"line {n}")
            self.assertEqual(len(g._DETAIL_MEMORY), 50)
            self.assertTrue(g._DETAIL_MEMORY[-1].endswith("line 119"))
            g.show_details()


# --------------------------------------------------------------------------------------------------
# The checker
# --------------------------------------------------------------------------------------------------

# What the OS showed on 2026-12-24 (the audit quotes each of these), with the kind of problem
# the checker must name.
LEAKS = (
    ("Could not check for updates: could not reach the update channel: Expecting value: line 1 column 1 (char 0).",
     "exception wording"),
    ("could not reach the update channel: <urlopen error [Errno -3] Temporary failure in name resolution>",
     "exception wording"),
    ("could not reach the update channel: HTTP Error 404: Not Found", "server reply"),
    ("<urlopen error [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer "
     "certificate (_ssl.c:1010)>", "exception wording"),
    ("'utf-8' codec can't decode byte 0x8b in position 1: invalid start byte", "exception wording"),
    ("unknown url type: 'spectranox.in/securityos/updates/stable/latest.json'", "address"),
    ("Could not check for updates: no update_url configured.", "internal name"),
    ("Could not check for updates: update channel metadata is malformed.", "technical word"),
    ("download failed: no mirror served the signed bundle (https://dl.spectranox.in/os/spectranox-1.1.0.tar.zst"
     "?token=abc: HTTP Error 403: Forbidden)", "address"),
    ("verification failed: signature invalid: Could not read public key from /etc/spectranox/guard-public.pem",
     "internal path"),
    ("error:1E08010C:DECODER routines::unsupported", "exception wording"),
    ("failed writing usr/local/lib/spectranox/spectranox_guard.py: [Errno 28] No space left on device "
     "(all changes undone)", "file name of the OS"),
    ("could not prepare the backup folder: [Errno 13] Permission denied: '/var/lib/spectranox/update-backup'",
     "internal path"),
    ("update_url        : https://spectranox.in/securityos/updates", "address"),
    ("machine           : 3f9a6c21d07e4b58a1c2e9f4", "key-like text"),
    ("source   : legacy update channel (latest.json)", "file name of the OS"),
    ("  1.0.0 -> 1.1.0  (integrity_after=True)", "internal name"),
    ("spectranox_update: guard runtime not found", "internal name"),
    ("Traceback (most recent call last):", "exception name"),
    ("UnicodeEncodeError: 'ascii' codec can't encode character '\\u2013' in position 5", "exception name"),
    ("The update service could not be started: Failed to start spectranox-update.service: Unit not found.",
     "file name of the OS"),
    ("the control service is not running (/run/spectranox/control/control.sock is missing)", "internal path"),
    ("the settings.get request failed (KeyError)", "exception name"),
    ("Cannot reach local Ollama at http://127.0.0.1:11434: Expecting value: line 1 column 1 (char 0)", "address"),
    ("License   7c41d2a9...     Device ID   3f9a-6c21-d07e-4b58-a1c2-e9f4", "key-like text"),
    ("The account service refused the request (404).", "server reply"),
    ("Server: BaseHTTP/0.6 Python/3.13.5", "server reply"),
    ("Could not save the activation: [Errno 30] Read-only file system: '/var/lib/spectranox/guard/license.tmp'",
     "exception wording"),
    ("manifest unreadable: [Errno 2] No such file or directory: '/etc/spectranox/integrity-manifest.json'",
     "technical word"),
    ("run with SPECTRANOX_ACTIVATION_DEBUG=1 to see more", "internal name"),
    ("the request to 10.0.2.2 failed", "address"),
    ("key AB12C-DE34F-GH56I-JK78L-MN90P was not accepted", "key-like text"),
    ("the handler load_config() returned None", "internal name"),
    ("Could not start: {exc}", "unfilled template"),
    ("answer: {'ok': False, 'reason': 'x'}", "python value"),
    ("the engine answered: <html><body>502 Bad Gateway</body></html>", "server reply"),
    ("sudo protocol doomsday failed: exit status 2", "exception wording"),
    ("the connection timed out", "exception wording"),
)

# What the audit proposes instead, and the sentences of the Updates fix. All of them must pass.
PLAIN = (
    "Could not check for updates. Check the internet connection and try again.",
    "The update service is not ready right now. Nothing is wrong with your computer. Try again later.",
    "Updates are not set up on this computer.",
    "The update was not installed because it could not be confirmed as a real Spectranox update. "
    "Nothing was changed.",
    "The update could not be installed, so nothing was changed. Free some disk space or restart the computer, "
    "then try again.",
    "Run this command with sudo.",
    "Something went wrong and the command stopped. Nothing was changed.",
    "That is not a complete license key. A key has 25 letters and numbers.",
    "That did not work, and nothing was changed. Try again. If it keeps happening, restart the computer.",
    "The download failed: not enough free disk space (2.6 GB needed, 0.9 GB free).",
    "The model was downloaded but could not be installed. Restart the computer and try again.",
    "Your key is valid, but this computer could not save the activation. Restart the computer and try again.",
    "The activation server is not working right now. Try again in a few minutes.",
    "The account service could not do this right now. Try again in a few minutes.",
    "Spectranox Cloud could not be reached. Check the internet connection and try again.",
    "Your license does not include this download. Open Settings > License.",
    "The AI engine is not running yet. Wait a minute and try again. If it still does not start, "
    "restart the computer.",
    "ARTEX is not set up yet. Start it once with: sudo artex-ctl start. Then run this again.",
    "The 14b size is not available on this system. Choose 1.5b, 7b or 8b.",
    "Downloading the 7b model: 42% (1980 of 4683 MB)",
    "The AI gave no usable answer. Try again; if it keeps happening, restart the AI under Settings > AI.",
    "The AI is not running. Start it under Settings > AI, then type /status.",
    "Your safety settings file is damaged, so the standard settings are used. To repair it run: "
    "spectranox guardrails reset",
    "Not allowed: opening websites is switched off in your safety settings. To change it: /guardrails.",
    "That file is not a valid evidence file. It must be a JSON file with a list of items.",
    "Write the time with a time zone, for example 2026-12-24T10:00:00+05:30.",
    "The DNS check took too long. Check your internet connection and try again.",
    "The site's certificate could not be checked: it is self-signed.",
    "Your document index is damaged. Build it again with: spectranox-rag index --force",
    "git is needed for this and is not installed. Install it with: sudo apt install git",
    "The Studio is already open, or another program uses its port. Close the other Studio and try again.",
    "System files: 3 do not match the original copy. Run this command with sudo to see which.",
    "SPECTRANOX SECURITY OS - CANNOT START. This copy of the system has been changed, so it will not start.",
    "License: active since 22 December 2026",
    "Installed version: 1.0.0",
    "Automatic updates are switched off, so nothing was installed. To install an update now, run "
    "'sudo spectranox-update apply --force' in a terminal.",
    "A key looks like this: XXXXX-XXXXX-XXXXX-XXXXX-XXXXX",
    "All files, with the exception of your own, were checked.",
    "usage: spectranox-update [-h] {check,apply,status} ...\n\npositional arguments:\n  {check,apply,status}",
)

# Plain sentences that show something of the user's own: they pass when that piece is allowed.
PLAIN_WITH_THE_USERS_OWN = (
    ("That address is not valid. Start it with http:// or https://, for example http://192.168.1.20:11434.",
     ("http://192.168.1.20:11434", "http://", "https://")),
    ("The target list targets.txt could not be read, so the scan was not started.", ("targets.txt",)),
    ("notes.pdf could not be read and was skipped.", ("notes.pdf",)),
    ("example.com is blocked by your license.", ("example.com",)),
    ("Device ID for support: 3f9a-6c21-d07e-4b58-a1c2-e9f4", ("3f9a-6c21-d07e-4b58-a1c2-e9f4",)),
    ("Help: spectranox.in/securityos/documentation", ("spectranox.in/securityos/documentation",)),
)


class TheChecker(unittest.TestCase):
    def test_what_the_os_showed_on_the_day_of_the_rule_is_flagged(self):
        for text, kind in LEAKS:
            with self.subTest(text=text):
                found = problems_in(text)
                self.assertTrue(any(item.startswith(kind + ": ") for item in found), (kind, found))
                with self.assertRaises(AssertionError):
                    assert_plain(text)

    def test_plain_sentences_pass(self):
        for text in PLAIN:
            with self.subTest(text=text):
                self.assertEqual(problems_in(text), [])
                assert_plain(text)

    def test_the_users_own_input_may_be_echoed_back_when_it_is_named(self):
        for text, own in PLAIN_WITH_THE_USERS_OWN:
            with self.subTest(text=text):
                self.assertNotEqual(problems_in(text), [], "without the allowance it is a problem")
                self.assertEqual(problems_in(text, allow=own), [])
                assert_plain(text, allow=own)

    def test_every_kind_of_problem_can_be_found_and_be_left_out_by_name(self):
        samples = {
            "exception name": "KeyError",
            "exception wording": "[Errno 2]",
            "python value": "ok: False",
            "unfilled template": "{exc}",
            "internal path": "/var/lib/spectranox",
            "file name of the OS": "guard.json",
            "address": "https://spectranox.in/x",
            "server reply": "HTTP Error 500",
            "key-like text": "9f86d081884c7d659a2feaa0c55ad015",
            "internal name": "SPECTRANOX_DEBUG",
            "program name": "systemctl",
            "base name": "Kali",
            "unreadable character": "\ufffd",
            "security shorthand": "RCE",
            "technical word": "stderr",
        }

        self.assertEqual(set(samples), set(checks.KINDS))
        for kind, text in samples.items():
            with self.subTest(kind=kind):
                self.assertTrue(any(item.startswith(kind + ": ") for item in problems_in(text)), problems_in(text))
                self.assertFalse(any(item.startswith(kind + ": ") for item in problems_in(text, skip=(kind,))))
        with self.assertRaises(ValueError):
            problems_in("x", skip=("no such kind",))
        self.assertEqual(problems_in(None), ["not a text: NoneType"])
        self.assertEqual(problems_in(b"bytes"), ["not a text: bytes"])

    def test_a_command_for_the_person_to_type_passes_and_can_be_named(self):
        text = "git is needed for this and is not installed. Install it with: sudo apt install git"
        self.assertEqual(problems_in(text), [])
        self.assertEqual(problems_in(text, allow=("sudo apt install git",)), [])
        # a command that names an inner program is a problem until the test names it as the command to type
        text = "The AI is not running. Start it with: sudo systemctl start spectranox-ai"
        self.assertTrue(any(item.startswith("program name: ") for item in problems_in(text)))
        self.assertEqual(problems_in(text, allow=("sudo systemctl start spectranox-ai",)), [])

    def test_the_shorthand_of_security_people_is_flagged_in_a_refusal(self):
        """The old refusals of the command step passed as plain; the sentences said now still pass."""
        for text in ("Remote pipe-to-shell RCE blocked", "Cloud instance metadata SSRF endpoint blocked",
                     "LFI attempt", "Fork bomb blocked", "Access to sudoers blocked",
                     "The binary was not found", "Too long (max 64 chars)",
                     # in any letter case and in the close forms (they passed before fix5)
                     "rce blocked", "Ssrf blocked", "RCEs are blocked", "Too many chars", "64-char limit",
                     "It would pipe to a shell"):
            with self.subTest(text=text):
                self.assertTrue(any(item.startswith("security shorthand: ") for item in problems_in(text)),
                                problems_in(text))
                with self.assertRaises(AssertionError):
                    assert_plain(text)
        for text in ("That command is not run. It asks for the secret settings address of a cloud server.",
                     "That command is not run. It would download a program and run it at once, before anybody "
                     "could look at it.",
                     "Test the page for XSS.", "That value is too long (64 characters at most).",
                     # words the users of this OS know from their work: never a fault (fix5)
                     "The scan detected XSS on 3 pages.", "No XSS was detected.", "XSS blocked",
                     "The first attempt found no CSRF.", "Try the SQLi attack again?",
                     "Binary file (text preview skipped)."):
            with self.subTest(text=text):
                self.assertEqual(problems_in(text), [])

    def test_the_rules_for_what_a_shell_command_prints_are_a_named_set(self):
        self.assertEqual(len(checks.SHELL_KINDS), 6)
        self.assertEqual(set(checks.SHELL_KINDS) & set(checks.KINDS), set())
        line = "bash: jq: command not found"
        self.assertTrue(any(item.startswith("the shell's own words: ") for item in checks.shell_problems_in(line)))
        self.assertEqual(checks.problems_in_shell_output(line), problems_in(line) + checks.shell_problems_in(line))
        # stricter than the rules for every sentence: for the lines of the OS's own commands
        self.assertEqual(problems_in("The download was killed."), [])
        self.assertEqual(checks.problems_in_shell_output("The download was killed."), ["the system's own words: 'killed'"])
        plain = "The AI engine is not running yet. Wait a minute and try again."
        self.assertEqual(checks.problems_in_shell_output(plain), [])
        self.assertEqual(checks.problems_in_shell_output("There is no model size 'curl'.", allow=("curl",)), [])
        with self.assertRaises(ValueError):
            checks.problems_in_shell_output("x", skip=("no such kind",))

    def test_a_sentence_starts_with_a_capital_and_ends_with_a_full_stop(self):
        assert_plain("Try again later.", sentence=True)
        assert_plain("Is the computer online?", sentence=True)
        assert_plain("3 files do not match.", sentence=True)
        for text, why in (("try again later.", "capital"), ("Try again later", "full stop"),
                          ("Try again later. ", "spare spaces"), ("Try again\nlater.", "line break"),
                          ("Try  again later.", "spare spaces"), ("", "empty"), ("A" * 301 + ".", "long")):
            with self.subTest(text=text[:30]):
                self.assertTrue(any(why in p for p in sentence_problems(text)), sentence_problems(text))
                with self.assertRaises(AssertionError):
                    assert_plain(text, sentence=True)
        assert_plain("try again later", sentence=False)

    def test_an_answer_has_a_code_and_a_plain_sentence(self):
        good = {"code": "server_problem", "reason": "The update service is not ready right now. Try again later."}
        assert_answer_plain(good)
        assert_answer_plain(dict(good, fix="Wait a minute."), text_keys=("reason", "fix"))
        for bad in (dict(good, code="Server-Problem"), dict(good, code=""), dict(good, code=7),
                    {"reason": good["reason"]}, dict(good, reason="could not reach: [Errno 111]"),
                    dict(good, reason="no update_url configured"), dict(good, reason=None),
                    {"code": "offline"}, "a text", None):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                assert_answer_plain(bad)
        with self.assertRaises(AssertionError):
            assert_answer_plain(dict(good, fix="see /var/log/x"), text_keys=("reason", "fix"))

    def test_the_failure_names_the_text_and_every_problem(self):
        with self.assertRaises(AssertionError) as caught:
            assert_plain("HTTP Error 404 from https://spectranox.in/x", where="the Updates page")
        message = str(caught.exception)
        for piece in ("the Updates page", "server reply: 'HTTP Error'", "address: 'https://spectranox.in/x'"):
            self.assertIn(piece, message)

    def test_where_code_turns_a_caught_exception_into_text(self):
        leaking = '''
def check():
    try:
        work()
    except OSError as exc:
        out["reason"] = f"could not reach the update channel: {exc}"
        other = "failed: " + str(exc)
        third = "failed: %s" % exc
        fourth = "failed: {}".format(exc)
        print(exc)
        fifth = repr(exc)
'''
        found = exception_text_uses(leaking)
        self.assertEqual([item.split(":")[0] for item in found],
                         ["line 6", "line 7", "line 8", "line 9", "line 10", "line 11"], found)
        fine = '''
def check():
    try:
        work()
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return "denied"
        exc.close()
        guard.detail_log("update", "server_problem", f"GET {url}: {type(exc).__name__}: {exc}")
        _detail("server_problem", "text " + str(exc))
        answered, cause = _why(exc)
        raise LocalFault(_exc_text(exc)) from exc
    except Exception:
        return None
'''
        self.assertEqual(exception_text_uses(fine), [])
        self.assertEqual(exception_text_uses(leaking, allowed_calls=("print", "str", "repr", "format")),
                         ["line 6: {exc}", "line 8: \"failed: %s\" % exc"])

    def test_the_detail_log_helper_gives_the_code_a_temporary_log(self):
        log = DetailLog(self, g)
        self.assertEqual(log.text(), "")
        self.assertIs(g.detail_log("update", "offline", "a detail"), True)
        self.assertEqual(len(log.lines()), 1)
        self.assertTrue(log.lines()[0].endswith(" update offline a detail"))
        self.assertEqual(log.env(), {"SPECTRANOX_DETAIL_LOG_DIR": str(log.folder)})
        self.assertTrue(str(log.path).startswith(tempfile.gettempdir()))
        log.clear()
        self.assertEqual(log.text(), "")

    def test_the_fake_terminal_is_a_terminal(self):
        term = FakeTerminal()
        print("x", file=term)
        self.assertTrue(term.isatty())
        self.assertEqual(term.getvalue(), "x\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
