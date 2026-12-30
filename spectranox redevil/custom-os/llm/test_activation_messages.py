#!/usr/bin/env python3
"""What the license screen says when something does not work (docs/ERROR-MESSAGES.md).

The license screen (live-build/home-ui/spectranox-activation.py) is the first thing a person
sees of the OS, before the desktop. The owner's rule: what it shows is plain words, never the
text or the name of an exception, never a file path, an address or what a server wrote.

The real screen is run here, on a display that exists only in memory (Xvfb), in a process of
its own: this test process never loads GTK. A small driver opens the screen, forces each
failure and reports the line the screen shows:

  * the check of a typed key breaks (a connection cut in the middle of the answer; a folder
    that may not be written);
  * the license server answers the key with a fault (HTTP 503 and a web page) - from a stand-in
    server on this machine's loopback address;
  * the key is accepted but the disk is full;
  * a key supplied with the computer cannot be checked;
  * a step of the account pages breaks; the account service refuses with a web page.

Also here: the start-up script that shows the screen (written by live-build/scripts/
apply-guard.sh) keeps its log readable by root only, because that log takes everything the
screen and its X server print.

Nothing here reaches the real license database or a real account service.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import assert_plain, exception_text_uses  # noqa: E402

SCREEN = _HERE.parent / "live-build" / "home-ui" / "spectranox-activation.py"
APPLY_GUARD = _HERE.parent / "live-build" / "scripts" / "apply-guard.sh"
KEY = "ABCDE-23456-FGHJK-LMNPQ-RSTUV"
WEB_PAGE = b"<!doctype html><html><head><title>503 Service Unavailable</title></head><body>nginx/1.24.0</body></html>"

# The driver: runs in its own process with the screen's module, forces the failures and writes
# what the screen shows to a file. Arguments: the screen's file, the result file, a folder for
# pictures ("" for none).
DRIVER = r'''
import contextlib, http.client, importlib.util, io, json, os, subprocess, sys, time

screen_file, result_file, shots = sys.argv[1], sys.argv[2], sys.argv[3]
real_isfile = os.path.isfile
os.path.isfile = lambda p: False if str(p).startswith("/usr/local/lib/spectranox/") else real_isfile(p)
try:
    spec = importlib.util.spec_from_file_location("spectranox_activation_under_test", screen_file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    from gi.repository import Gtk
except Exception as exc:                               # no GTK or no display here: the test is skipped
    json.dump({"skip": f"{type(exc).__name__}: {exc}"}, open(result_file, "w"))
    sys.exit(0)
finally:
    os.path.isfile = real_isfile

guard, account = mod.guard, mod.account
if not guard._is_root():
    guard._is_root = lambda: True                      # the detail log of the test folder is written as root would
KEY = os.environ["TEST_KEY"]
results = {}
settings = Gtk.Settings.get_default()
settings.set_property("gtk-theme-name", "Adwaita")
settings.set_property("gtk-application-prefer-dark-theme", True)


def pump(until=lambda: False, limit=15.0):
    end = time.time() + limit
    while time.time() < end:
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        if until():
            return True
        time.sleep(0.01)
    return False


def picture(name):
    pump(limit=0.5)
    if shots:
        subprocess.run(["import", "-window", "root", os.path.join(shots, name + ".png")],
                       capture_output=True, timeout=60)


def open_screen(mode="activate"):
    win = mod.Screen(mode)
    win.show_all()
    win._apply_page()
    pump(lambda: win.online is not None and not win.busy and (win.auto_done or mode != "activate"))
    pump(limit=0.8 if mode != "activate" else 0.3)        # the account pages ask about the account first
    pump(lambda: not win.acct_checking and not win.busy)
    return win


def close(win):
    win.finished = True
    win.destroy()
    pump(limit=0.2)


def type_key_and_verify(win):
    win.show_page("license")
    win.entry.set_text(KEY)
    pump(limit=0.3)
    win.verify()
    pump(lambda: not win.busy and win.status[1] == "error")
    return list(win.status)


class patched:
    def __init__(self, obj, **values):
        self.obj, self.values, self.old = obj, values, {}

    def __enter__(self):
        for name, value in self.values.items():
            self.old[name] = getattr(self.obj, name)
            setattr(self.obj, name, value)

    def __exit__(self, *_exc):
        for name, value in self.old.items():
            setattr(self.obj, name, value)


def raising(exc):
    def call(*_args, **_kwargs):
        raise exc
    return call


unknown = lambda *_a, **_k: {"ok": False, "code": "unknown_machine", "reason": guard.MSG_NEVER_ACTIVATED}
quiet = dict(have_network=lambda *_a, **_k: True, restore_activation=unknown, find_provisioned_key=lambda: None)

# 1. the check of a typed key breaks: a connection cut in the middle of the answer
with patched(guard, **quiet):
    win = open_screen()
    results["start"] = list(win.status)
    with patched(guard, activate_license=raising(http.client.IncompleteRead(b""))):
        results["cut_connection"] = type_key_and_verify(win)
        picture("1-key-could-not-be-checked")
    # 2. ... and a folder that may not be written
    with patched(guard, activate_license=raising(
            PermissionError(13, "Permission denied", "/var/lib/spectranox/guard/outbox"))):
        results["no_rights"] = type_key_and_verify(win)
    # 3. the license server answers the key with a fault (the stand-in: HTTP 503 and a web page)
    results["server_fault"] = type_key_and_verify(win)
    picture("2-server-fault")
    # 4. the key is accepted, but the disk is full
    accepted = {"reachable": True, "denied": False, "answered": True, "problem": "", "exists": True,
                "revoked": False, "expired": False, "expires": None, "record": {"issued": True}}
    with patched(guard, check_license=lambda *_a, **_k: accepted,
                 _save_license_state=raising(OSError(28, "No space left on device",
                                                     "/var/lib/spectranox/guard/license.tmp"))):
        results["full_disk"] = type_key_and_verify(win)
        picture("3-full-disk")
    close(win)

# 5. a key supplied with the computer cannot be checked
with patched(guard, have_network=lambda *_a, **_k: True, restore_activation=raising(RuntimeError("restore broke")),
             find_provisioned_key=lambda: KEY,
             activate_license=raising(UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"))):
    win = open_screen()
    pump(lambda: not win.busy and win.status[1] == "error")
    results["supplied_key"] = list(win.status)
    close(win)

# 6. the account pages: a step breaks; the account service refuses with a web page
if account is not None:
    with patched(guard, **quiet), patched(account, stored_token=lambda: "c" * 64,
                                          status=lambda *_a, **_k: {"configured": True, "reachable": True,
                                                                    "registered": False, "ask": True}):
        win = open_screen("account")
        said = []

        def done(result):
            win._acct_say(result.message if isinstance(result, account.AccountError) else "no failure", "error")
            said.append(1)

        win._acct_work("Creating your account\u2026",
                       raising(ImportError("No module named 'spectranox_control' (/usr/local/lib/spectranox)")), done)
        pump(lambda: bool(said))
        results["account_step"] = list(win.acct_note)
        picture("4-account-step")
        del said[:]
        with patched(account, service_urls=lambda: [os.environ["TEST_ACCOUNT_URL"]],
                     _ids=lambda: ("a" * 32, "b" * 24)):
            win._acct_work("Sending the code\u2026",
                           lambda: account.recovery_start("asha.rao@example.com", "+919876543210"), done)
            pump(lambda: bool(said))
        results["account_refusal"] = list(win.acct_note)
        picture("5-account-refusal")
        close(win)

# 7. a system on which the screen cannot start
err = io.StringIO()
with patched(mod, guard=None), contextlib.redirect_stderr(err):
    results["cannot_start"] = [mod.main(), err.getvalue()]
err = io.StringIO()
with patched(mod, account=None), patched(sys, argv=["spectranox-activation", "--account"]), \
        contextlib.redirect_stderr(err):
    results["cannot_start_account"] = [mod.main(), err.getvalue()]

results["messages"] = {name: getattr(mod, name) for name in ("MSG_CHECK_FAILED", "MSG_WENT_WRONG", "MSG_CANNOT_START")}
results["guard"] = {name: getattr(guard, name) for name in ("MSG_SERVER", "MSG_STORAGE")}
results["account"] = {"MSG_NOT_ACCEPTED": getattr(account, "MSG_NOT_ACCEPTED", "")} if account is not None else {}
json.dump(results, open(result_file, "w"))
'''


class StandIn:
    """A server on the loopback address: the license database says "this device is not known"
    and answers every question about a key with a fault; the account service refuses with a
    web page."""

    def __init__(self):
        owner = self
        self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                owner.seen.append((self.command, self.path))
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                if "/machines/" in self.path:
                    status, body, ctype = 200, b"null", "application/json"
                elif self.path.startswith("/device/v1/"):
                    status, body, ctype = 404, WEB_PAGE, "text/html"
                else:
                    status, body, ctype = 503, WEB_PAGE, "text/html"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_PUT = do_POST = _answer

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


@unittest.skipUnless(shutil.which("Xvfb"), "no in-memory display (Xvfb) on this machine")
class TheScreen(unittest.TestCase):
    """One run of the real screen for the whole class; each test looks at one line it showed."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.server = StandIn()
        cls.addClassCleanup(cls.server.stop)
        for name in ("etc", "var", "run"):
            (cls.tmp / name).mkdir()
        (cls.tmp / "etc" / "guard.json").write_text(json.dumps(
            {"firebase_db_url": cls.server.url, "update_url": "", "site_url": "", "network_timeout_sec": 3}))
        (cls.tmp / "driver.py").write_text(DRIVER, encoding="utf-8")
        read_fd, write_fd = os.pipe()
        cls.xvfb = subprocess.Popen(["Xvfb", "-displayfd", str(write_fd), "-screen", "0", "1671x941x24",
                                     "-nolisten", "tcp"], pass_fds=(write_fd,),
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.addClassCleanup(cls._stop_display)
        os.close(write_fd)
        with os.fdopen(read_fd) as fh:
            number = fh.readline().strip()
        if not number.isdigit():
            raise unittest.SkipTest("the in-memory display did not start")
        shots = os.environ.get("SPECTRANOX_TEST_SHOTS", "")
        if shots:
            os.makedirs(shots, exist_ok=True)
        cls.detail = cls.tmp / "detail"
        env = dict(os.environ, DISPLAY=":" + number, NO_AT_BRIDGE="1", PYTHONDONTWRITEBYTECODE="1",
                   SPECTRANOX_ACTIVATION_DEBUG="1", TEST_KEY=KEY, TEST_ACCOUNT_URL=cls.server.url,
                   SPECTRANOX_GUARD_ETC=str(cls.tmp / "etc"), SPECTRANOX_GUARD_VAR=str(cls.tmp / "var"),
                   SPECTRANOX_GUARD_RUN=str(cls.tmp / "run"), SPECTRANOX_DETAIL_LOG_DIR=str(cls.detail),
                   SPECTRANOX_ACCOUNT_VAR=str(cls.tmp / "account"), SPECTRANOX_ACCOUNT_RUN=str(cls.tmp / "run"),
                   SPECTRANOX_CONTROL_RUN=str(cls.tmp / "no-service"), no_proxy="*", NO_PROXY="*")
        for name in ("SPECTRANOX_GUARD_CONFIG", "SPECTRANOX_FIREBASE_URL", "SPECTRANOX_DEBUG"):
            env.pop(name, None)
        result = cls.tmp / "result.json"
        cls.proc = subprocess.run([sys.executable, str(cls.tmp / "driver.py"), str(SCREEN), str(result), shots],
                                  env=env, capture_output=True, text=True, timeout=300)
        if not result.is_file():
            raise AssertionError(f"the screen's driver ended with {cls.proc.returncode}:\n{cls.proc.stderr[-3000:]}")
        cls.shown = json.loads(result.read_text(encoding="utf-8"))
        if "skip" in cls.shown:
            raise unittest.SkipTest("the screen cannot run here: " + cls.shown["skip"])
        try:
            cls.log = (cls.detail / "detail.log").read_text(encoding="utf-8")
        except OSError:
            cls.log = ""

    @classmethod
    def _stop_display(cls):
        cls.xvfb.terminate()
        try:
            cls.xvfb.wait(10)
        except subprocess.TimeoutExpired:
            cls.xvfb.kill()

    def line(self, name, expected):
        text, kind = self.shown[name]
        self.assertEqual((text, kind), (expected, "error"), name)
        assert_plain(text, sentence=True, where=f"the line shown for {name!r}")
        return text

    def test_nothing_is_shown_before_anything_was_tried(self):
        self.assertEqual(self.shown["start"][0], "")                   # a device that is simply not activated

    def test_a_connection_cut_in_the_middle_shows_no_exception(self):
        text = self.line("cut_connection", "The key could not be checked just now. Try again in a moment.")
        self.assertEqual(text, self.shown["messages"]["MSG_CHECK_FAILED"])
        self.assertNotIn("IncompleteRead", text)
        self.assertIn("IncompleteRead", self.log)                      # kept for root in the detail log

    def test_a_folder_that_may_not_be_written_shows_no_path(self):
        text = self.line("no_rights", self.shown["messages"]["MSG_CHECK_FAILED"])
        self.assertNotIn("/var/lib", text)
        self.assertIn("Permission denied", self.log)
        self.assertIn("/var/lib/spectranox/guard/outbox", self.log)

    def test_a_server_fault_is_not_told_as_a_network_fault(self):
        text = self.line("server_fault", "The activation server is not working right now. Try again in a few minutes.")
        self.assertEqual(text, self.shown["guard"]["MSG_SERVER"])
        self.assertNotIn("network", text.lower())
        self.assertNotIn("connection", text.lower())
        self.assertTrue(any("/licenses/" in path for _method, path in self.server.seen), "the stand-in was not asked")
        self.assertIn("HTTP 503", self.log)

    def test_a_full_disk_shows_no_error_number(self):
        text = self.line("full_disk", self.shown["guard"]["MSG_STORAGE"])
        self.assertNotIn("Errno", text)
        self.assertIn("No space left on device", self.log)

    def test_a_supplied_key_that_cannot_be_checked(self):
        self.line("supplied_key", self.shown["messages"]["MSG_CHECK_FAILED"])
        self.assertIn("restore broke", self.log)                       # the first fault of that start is kept too
        self.assertIn("UnicodeDecodeError", self.log)

    def test_a_broken_account_step_names_no_exception(self):
        text = self.line("account_step", "Something went wrong. Try again.")
        self.assertNotIn("ImportError", text)
        self.assertIn("ImportError", self.log)
        self.assertIn("Creating your account", self.log)               # which step it was

    def test_a_refusal_of_the_account_service_shows_no_status_and_no_page(self):
        text = self.line("account_refusal", self.shown["account"]["MSG_NOT_ACCEPTED"])
        self.assertNotIn("404", text)
        self.assertIn("HTTP 404", self.log)

    def test_a_screen_that_cannot_start_names_no_part(self):
        for name, code in (("cannot_start", 3), ("cannot_start_account", 4)):
            status, text = self.shown[name]
            self.assertEqual(status, code)
            self.assertEqual(text.strip(), self.shown["messages"]["MSG_CANNOT_START"])
            assert_plain(text.strip(), allow=("spectranox-activation",))
            self.assertNotIn("guard", text)
            self.assertNotIn("module", text)

    def test_the_key_is_never_printed_also_not_in_a_test_run(self):
        printed = self.proc.stdout + self.proc.stderr
        self.assertIn("KEY typed=25 ", printed)                        # the test output still follows the typing
        self.assertNotIn(KEY, printed)
        self.assertNotIn(KEY.replace("-", ""), printed)
        self.assertIn("STATUS error 'The key could not be checked just now. Try again in a moment.'", printed)

    def test_what_the_screen_printed_holds_no_traceback(self):
        self.assertNotIn("Traceback", self.proc.stdout + self.proc.stderr)
        self.assertEqual(self.proc.returncode, 0, self.proc.stderr[-2000:])

    def test_the_key_is_in_no_log(self):
        self.assertNotIn(KEY, self.log)


class TheSource(unittest.TestCase):
    def test_no_caught_exception_is_turned_into_shown_text(self):
        found = exception_text_uses(SCREEN.read_text(encoding="utf-8"),
                                    allowed_calls=("detail_log", "_detail", "_exc_text", "fault"))
        self.assertEqual(found, [])

    def test_the_old_leaks_are_gone(self):
        source = SCREEN.read_text(encoding="utf-8")
        for gone in ("Verification failed: {exc}", "({type(exc).__name__})", "KEY {text!r}",
                     "guard runtime missing", "the account module is missing"):
            self.assertNotIn(gone, source)


def gate_script() -> str:
    """The start-up script as apply-guard.sh writes it to /usr/local/bin/spectranox-activate-screen."""
    text = APPLY_GUARD.read_text(encoding="utf-8")
    found = re.search(r"^cat > \"\$\{ROOT\}/usr/local/bin/spectranox-activate-screen\" <<'EOF'\n(.*?)^EOF$",
                      text, re.S | re.M)
    if not found:
        raise AssertionError("apply-guard.sh no longer writes spectranox-activate-screen as one block")
    return found.group(1)


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "needs a POSIX shell")
class TheGateLog(unittest.TestCase):
    """The log of the start-up script takes the output of the screen and of its X server, also
    the text of a fault. Only root may read it."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.tmp / "spectranox-activation.log"
        self.probe = self.tmp / "made-by-a-program"
        self.guard = self.tmp / "guard"
        tools = self.tmp / "bin"
        tools.mkdir()
        (tools / "nmcli").write_text("#!/bin/sh\necho connected\n")
        os.chmod(tools / "nmcli", 0o755)
        script = gate_script()
        for old, new in (("G=/usr/local/bin/spectranox-guard", f"G={self.guard}"),
                         ("A=/usr/local/bin/spectranox-account", f"A={self.tmp / 'no-account-command'}"),
                         ("LOG=/var/log/spectranox-activation.log", f"LOG={self.log}")):
            self.assertEqual(script.count(old + "\n"), 1, old)
            script = script.replace(old + "\n", new + "\n")
        self.script = self.tmp / "spectranox-activate-screen"
        self.script.write_text(script)
        self.path = f"{tools}:{os.environ.get('PATH', '/usr/bin:/bin')}"

    def run_gate(self, guard_body: str):
        self.guard.write_text("#!/bin/sh\n" + guard_body)
        os.chmod(self.guard, 0o755)
        return subprocess.run(["sh", "-c", f'umask 022; exec sh "{self.script}"'], env={"PATH": self.path},
                              capture_output=True, text=True, timeout=60)

    def mode(self, path: Path) -> int:
        return stat.S_IMODE(path.stat().st_mode)

    def test_the_log_is_made_for_root_only(self):
        proc = self.run_gate('case "$1" in gate-needed) exit 0 ;; restore) echo "DETAIL /var/lib/x [Errno 13]"; '
                             f'echo made > "{self.probe}"; exit 0 ;; esac\nexit 1\n')
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "", ""))     # nothing on the screen
        self.assertEqual(self.mode(self.log), 0o600)
        text = self.log.read_text()
        self.assertIn("this machine is not activated", text)
        self.assertIn("DETAIL /var/lib/x [Errno 13]", text)           # the detail is in the log, and only there
        # The mask is narrowed for that one step: what the script's programs make keeps its rights.
        self.assertEqual(self.mode(self.probe), 0o644)

    def test_a_log_left_open_by_an_earlier_start_is_narrowed(self):
        self.log.write_text("--- an earlier start\n")
        os.chmod(self.log, 0o644)
        proc = self.run_gate('case "$1" in gate-needed) exit 1 ;; esac\nexit 1\n')
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "", ""))
        self.assertEqual(self.mode(self.log), 0o600)
        self.assertIn("an earlier start", self.log.read_text())        # nothing of it is lost

    def test_the_script_itself_prints_nothing_to_a_screen(self):
        script = gate_script()
        for line in script.splitlines():
            code = line.split("#", 1)[0]
            if re.search(r"\b(echo|printf)\b", code):
                self.assertTrue(">>\"$LOG\"" in code or "> \"/dev/tty${VT}\"" in code, line)


if __name__ == "__main__":
    unittest.main()
