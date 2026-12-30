#!/usr/bin/env python3
"""What the license parts say when something does not work (docs/ERROR-MESSAGES.md).

The owner's rule: a message a user can see says in plain words what did not work and what the
person can do. It never holds exception text, a file path of the OS, an address of a Spectranox
server, what a server answered, or a key, id or hash. And it must be true.

Here: the guard library (spectranox_guard.py: license answers, the check of the system files,
signatures, reports) and the command spectranox-guard (terminal output, the start-up journal
lines, the "access locked" notice, the text-mode license prompt).

Every failure is forced for real where that is possible: a license server that answers with a
web page, with HTTP 503 or 429, a port nothing listens on, a folder that cannot be written, a
list of system files that is missing or is not JSON, a signature made with another key, a key
file openssl cannot read. The license server is a stand-in on this machine's own loopback
address; nothing here reaches the real license database.
"""
from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import (CODE_RE, DetailLog, FakeTerminal, assert_answer_plain,  # noqa: E402
                               assert_plain, exception_text_uses, problems_in)


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


g = _load("spectranox_guard_messages_lib", _HERE / "spectranox_guard.py")
with mock.patch("pathlib.Path.is_file", lambda self: str(self).startswith(str(_HERE)) and os.path.isfile(self)):
    # The command looks for an installed guard first; the test must use the one beside it.
    cmd = _load("spectranox_guard_messages_cmd", _HERE / "spectranox-guard.py")
cg = cmd.g                                              # the command's own copy of the guard

HAVE_OPENSSL = shutil.which("openssl") is not None
KEY = "ABCDE-23456-FGHJK-LMNPQ-RSTUV"
SUPPORT = "https://spectranox.in/securityos/support"   # the public help address: it may be shown
WEB_PAGE = b"<!doctype html><html><head><title>Spectranox</title></head><body>Welcome</body></html>"
# Keys of an answer that hold a word for programs, not a text for people.
CODE_KEYS = ("code", "problem", "status", "kind")


class StandIn:
    """A license server on this machine's loopback address that answers what a test tells it to."""

    def __init__(self, case):
        self.status, self.body, self.ctype, self.seen = 200, b"null", "application/json", []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                owner.seen.append((self.command, self.path))
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self.send_response(owner.status)
                self.send_header("Content-Type", owner.ctype)
                self.send_header("Content-Length", str(len(owner.body)))
                self.end_headers()
                self.wfile.write(owner.body)

            do_GET = do_PUT = do_POST = _answer

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        thread.start()
        case.addCleanup(self._stop, thread)

    def _stop(self, thread):
        self.httpd.shutdown()
        self.httpd.server_close()
        thread.join(5)

    def answer(self, status=200, body=b"null", ctype="application/json"):
        self.status, self.body, self.ctype = status, body, ctype


def closed_port() -> str:
    """An address on this machine that nothing listens on: every connection is refused."""
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def texts_in(value, key=""):
    """Every text in an answer that is meant for people (not the words under CODE_KEYS)."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from texts_in(v, str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from texts_in(v, key)
    elif isinstance(value, str) and key not in CODE_KEYS:
        yield key, value


class Sandbox(unittest.TestCase):
    """Own folders for one guard copy, a detail log in a temporary folder, no real connection."""

    guard = g

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        m = self.guard
        var, run, etc = self.tmp / "var", self.tmp / "run", self.tmp / "etc"
        etc.mkdir()
        for name, value in (("ETC_DIR", etc), ("VAR_DIR", var), ("RUN_DIR", run), ("OUTBOX_DIR", var / "outbox"),
                            ("REJECTED_DIR", var / "rejected"), ("STATE_PATH", var / "state.json"),
                            ("LICENSE_STATE_PATH", var / "license.json"), ("CONFIG_PATH", etc / "guard.json"),
                            ("MACHINE_ID_CACHE", run / "machine-id"), ("OS_VERSION_PATH", etc / "version"),
                            ("PUBLIC_KEY_PATH", etc / "guard-public.pem"),
                            ("MANIFEST_PATH", etc / "integrity-manifest.json"),
                            ("MANIFEST_SIG_PATH", etc / "integrity-manifest.json.sig"),
                            ("CONTROL_SOCKET_PATH", self.tmp / "no-service" / "control.sock")):
            self.enterContext(mock.patch.object(m, name, value))
        self.enterContext(mock.patch.object(m, "_SIGNATURE_LOGGED", set()))
        # Whether "the internet is there" is decided by each test; no test opens a connection to it.
        self.enterContext(mock.patch.object(m, "_can_connect", return_value=False))
        self.enterContext(mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}))
        for name in ("SPECTRANOX_GUARD_CONFIG", "SPECTRANOX_FIREBASE_URL", "SPECTRANOX_GUARD_ROOT",
                     "SPECTRANOX_DEBUG"):
            os.environ.pop(name, None)
        self.log = DetailLog(self, m)
        # The default "license server" is a port on this machine that nothing listens on.
        self.cfg = dict(m.DEFAULT_CONFIG, firebase_db_url=closed_port(), network_timeout_sec=2,
                        update_url="", site_url="")

    # ---- helpers ---------------------------------------------------------------------------------
    def shown(self, answer, allow=()):
        """An answer as a library hands it on: a code for programs, one fixed plain sentence, and
        no text anywhere in it that a user must not see."""
        # "license" is the server's answer about the key as check_license() read it, and "state"
        # the record that was saved (the key's hash, the device id): both are for the program
        # that asked and are never shown. Their texts are still looked at just below, apart
        # from the words for programs and the two ids.
        assert_answer_plain(answer, allow=allow, data=("license", "state"))
        for key, text in texts_in(answer):
            if key in ("key_hash", "machine"):
                continue
            assert_plain(text, allow=allow, where=f"the field {key!r}")
        for key in CODE_KEYS:
            if isinstance(answer.get(key), str) and answer[key]:
                self.assertRegex(answer[key], CODE_RE, key)
        return answer


# --------------------------------------------------------------------------------------------- #
# The license server: what is said when it cannot be asked
# --------------------------------------------------------------------------------------------- #

class ActivationAnswers(Sandbox):
    def server(self, **reply):
        srv = StandIn(self)
        srv.answer(**reply)
        self.cfg["firebase_db_url"] = srv.url
        return srv

    def test_a_server_that_answers_with_a_web_page_is_not_called_no_connection(self):
        srv = self.server(status=200, body=WEB_PAGE, ctype="text/html")
        res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["ok"], res["code"], res["reason"]), (False, "server_problem", g.MSG_SERVER))
        self.assertEqual(res["reason"], "The activation server is not working right now. Try again in a few minutes.")
        self.assertTrue(srv.seen, "the stand-in was not asked")
        self.assertIsNone(g.load_license_state())                      # still refused: nothing is saved
        self.assertIn("JSONDecodeError", self.log.text())              # the detail is kept for root ...
        self.assertIn("Expecting value", self.log.text())
        self.assertNotIn("Expecting value", json.dumps(res))           # ... and is nowhere in the answer

    def test_a_server_fault_is_told_as_a_server_fault(self):
        for status in (500, 503, 429, 404):
            with self.subTest(status=status):
                self.log.clear()
                self.server(status=status, body=b'{"error": "internal"}')
                res = self.shown(g.activate_license(KEY, self.cfg))
                self.assertEqual((res["code"], res["reason"]), ("server_problem", g.MSG_SERVER))
                self.assertNotIn("connection", res["reason"].lower())
                self.assertNotIn("network", res["reason"].lower())
                self.assertNotIn(str(status), json.dumps(res))
                self.assertIn(f"HTTP {status}", self.log.text())
                self.assertIsNone(g.load_license_state())

    def test_a_server_fault_is_not_blamed_on_the_network_even_when_the_site_answers(self):
        # Before: "This network does not let the OS reach the activation server. Try another network".
        self.server(status=503, body=b"")
        self.cfg["site_url"] = "https://site.invalid"
        with mock.patch.object(g, "_can_connect", return_value=True):
            res = g.activate_license(KEY, self.cfg)
        self.assertEqual(res["code"], "server_problem")
        self.assertNotEqual(res["reason"], g.MSG_BLOCKED)

    def test_a_refused_connection_is_no_connection_and_says_nothing_of_the_system(self):
        self.cfg["firebase_db_url"] = closed_port()
        res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("offline", g.MSG_OFFLINE))
        self.assertIn("Connection refused", self.log.text())
        self.assertNotIn("refused", json.dumps(res).lower())
        self.assertNotIn("127.0.0.1", json.dumps(res))

    def test_a_network_that_blocks_only_the_server_is_still_told_apart(self):
        self.cfg.update(firebase_db_url=closed_port(), site_url="https://site.invalid")
        with mock.patch.object(g, "_can_connect", return_value=True):          # the vendor's site answers
            res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("blocked", g.MSG_BLOCKED))

    def test_a_server_that_refuses_the_question_is_denied_as_before(self):
        for status in (401, 403):
            with self.subTest(status=status):
                self.server(status=status, body=b'{"error": "Permission denied"}')
                res = self.shown(g.activate_license(KEY, self.cfg))
                self.assertEqual((res["code"], res["reason"]), ("denied", g.MSG_DENIED))
                self.assertNotIn("Permission denied", json.dumps(res))

    def test_no_server_set_up_is_said_as_that(self):
        self.cfg["firebase_db_url"] = ""
        res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("not_set_up", g.MSG_NOT_SET_UP))
        self.assertNotIn("connection", res["reason"].lower())

    def test_the_answer_about_a_key_holds_no_exception_text_and_no_status(self):
        cases = ((dict(status=503, body=b"busy"), "server_fault", True),
                 (dict(status=200, body=WEB_PAGE, ctype="text/html"), "bad_reply", True),
                 (dict(status=403, body=b"{}"), "refused", True))
        for reply, problem, answered in cases:
            with self.subTest(problem=problem):
                self.server(**reply)
                out = g.check_license("a" * 32, self.cfg)
                self.assertNotIn("error", out)                         # the old free text is gone
                self.assertEqual((out["reachable"], out["answered"], out["problem"]), (False, answered, problem))
                for key, text in texts_in(out):
                    assert_plain(text, where=key)
        self.cfg["firebase_db_url"] = closed_port()
        out = g.check_license("a" * 32, self.cfg)
        self.assertEqual((out["reachable"], out["answered"], out["problem"]), (False, False, "no_answer"))
        self.assertNotIn("error", out)
        self.assertNotIn("urlopen", json.dumps(out))
        self.assertIn("urlopen error", self.log.text())

    def test_a_key_the_server_knows_still_activates(self):
        srv = self.server(status=200, body=b'{"issued": true}')
        res = g.activate_license(KEY, self.cfg)
        # "state" is the saved record and "license" the server's answer, for the program that asked.
        assert_answer_plain(res, data=("state", "license"))
        self.assertEqual((res["ok"], res["code"]), (True, "ok"))
        self.assertTrue(g.is_activated(self.cfg))
        self.assertEqual(self.log.text(), "")                          # nothing failed: nothing is logged
        self.assertTrue(any(method == "PUT" for method, _ in srv.seen))


class SavingTheActivation(Sandbox):
    def setUp(self):
        super().setUp()
        self.ok = {"reachable": True, "denied": False, "answered": True, "problem": "", "exists": True,
                   "revoked": False, "expired": False, "expires": None, "record": {"issued": True}}
        self.enterContext(mock.patch.object(g, "check_license", return_value=self.ok))
        self.enterContext(mock.patch.object(g, "_firebase_put", return_value=True))

    def test_a_full_disk_is_said_in_plain_words(self):
        full = OSError(28, "No space left on device", "/var/lib/spectranox/guard/license.tmp")
        with mock.patch.object(g, "_save_license_state", side_effect=full):
            res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["ok"], res["code"], res["reason"]), (False, "storage", g.MSG_STORAGE))
        self.assertEqual(res["reason"], "Your key was accepted, but this computer could not save the "
                                        "activation. Restart the computer and try again.")
        self.assertIn("No space left on device", self.log.text())
        self.assertIn("license.tmp", self.log.text())

    def test_a_folder_that_cannot_be_written_is_said_in_plain_words(self):
        (self.tmp / "var").write_text("a file where the folder should be")      # a real failure, no stand-in
        res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("storage", g.MSG_STORAGE))
        self.assertNotIn(str(self.tmp), json.dumps(res))
        self.assertIn(str(self.tmp / "var"), self.log.text())

    def test_without_sudo_the_person_is_told_to_use_sudo(self):
        denied = PermissionError(13, "Permission denied", "/var/lib/spectranox/guard/license.tmp")
        with mock.patch.object(g, "_is_root", return_value=False), \
                mock.patch.object(g, "_save_license_state", side_effect=denied):
            res = self.shown(g.activate_license(KEY, self.cfg))
        self.assertEqual((res["ok"], res["code"], res["reason"]), (False, "needs_root", "Run this command with sudo."))

    def test_restoring_says_the_same_things(self):
        full = OSError(28, "No space left on device", "/var/lib/spectranox/guard/license.tmp")
        with mock.patch.object(g, "_firebase_get", return_value={"key_hash": "b" * 32, "activated": "x"}), \
                mock.patch.object(g, "_save_license_state", side_effect=full):
            res = self.shown(g.restore_activation(self.cfg))
        self.assertEqual((res["ok"], res["code"], res["reason"]), (False, "storage", g.MSG_RESTORE_STORAGE))
        self.assertIn("No space left on device", self.log.text())


class RestoreAnswers(Sandbox):
    def test_every_way_the_server_cannot_be_asked(self):
        srv = StandIn(self)
        self.cfg["firebase_db_url"] = srv.url
        for reply, code, reason in ((dict(status=503, body=b""), "server_problem", g.MSG_SERVER),
                                    (dict(status=429, body=b"slow down"), "server_problem", g.MSG_SERVER),
                                    (dict(status=200, body=WEB_PAGE, ctype="text/html"), "server_problem", g.MSG_SERVER),
                                    (dict(status=403, body=b"{}"), "denied", g.MSG_DENIED),
                                    (dict(status=200, body=b"null"), "unknown_machine", g.MSG_NEVER_ACTIVATED)):
            with self.subTest(reply=reply["status"], code=code):
                srv.answer(**reply)
                res = self.shown(g.restore_activation(self.cfg))
                self.assertEqual((res["ok"], res["code"], res["reason"]), (False, code, reason))
        self.cfg["firebase_db_url"] = closed_port()
        res = self.shown(g.restore_activation(self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("offline", g.MSG_OFFLINE))
        self.cfg["firebase_db_url"] = ""
        res = self.shown(g.restore_activation(self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("not_set_up", g.MSG_NOT_SET_UP))

    def test_the_license_itself_failing_on_the_server_is_a_server_fault(self):
        with mock.patch.object(g, "_firebase_get", side_effect=[{"key_hash": "c" * 32},
                                                              urllib.error.HTTPError("http://x", 500, "err", {},
                                                                                     io.BytesIO(b""))]):
            res = self.shown(g.restore_activation(self.cfg))
        self.assertEqual((res["code"], res["reason"]), ("server_problem", g.MSG_SERVER))

    def test_every_fixed_sentence_is_plain(self):
        for name in ("MSG_OFFLINE", "MSG_BLOCKED", "MSG_DENIED", "MSG_FORMAT", "MSG_UNKNOWN", "MSG_REVOKED",
                     "MSG_SERVER", "MSG_NOT_SET_UP", "MSG_STORAGE", "MSG_RESTORE_STORAGE", "MSG_NEEDS_ROOT",
                     "MSG_ALREADY", "MSG_NEVER_ACTIVATED", "MSG_NOT_CHECKED"):
            assert_plain(getattr(g, name), sentence=True, where=name)
        for code, sentence in g.INTEGRITY_REASONS.items():
            self.assertRegex(code, CODE_RE)
            assert_plain(sentence, sentence=True, where=code)


class Reports(Sandbox):
    def test_a_report_that_cannot_be_stored_answers_without_the_systems_words(self):
        (self.tmp / "var").write_text("a file where the folder should be")
        res = g.report_event("tamper", {"a": 1}, self.cfg)
        self.assertEqual((res["spooled"], res["delivered"], res["code"]), (None, False, "not_stored"))
        self.assertNotIn("error", res)
        for key, text in texts_in(res):
            assert_plain(text, where=key)
        self.assertIn("NotADirectoryError", self.log.text())

    def test_a_user_without_rights_leaves_no_line_for_every_report(self):
        (self.tmp / "var").write_text("x")
        with mock.patch.object(g, "_is_root", return_value=False), \
                mock.patch.object(g, "detail_log") as kept:
            res = g.report_event("tamper", None, self.cfg)
        self.assertIsNone(res["spooled"])
        kept.assert_not_called()


class TheLicenseStore(Sandbox):
    def test_a_store_this_user_may_not_read_is_not_called_no_license(self):
        with mock.patch.object(g, "open", create=True, side_effect=PermissionError(13, "Permission denied")):
            self.assertTrue(g.license_store_hidden())
            status = g.license_status(self.cfg)
        self.assertEqual((status["status"], status["activated"], status.get("hidden")), ("unlicensed", False, True))
        self.assertNotIn("no license", status["reason"])
        assert_plain(status["reason"])
        self.assertFalse(g.is_activated(self.cfg))                     # what is decided stays as it was

    def test_a_computer_that_really_has_no_license_says_so(self):
        self.assertFalse(g.license_store_hidden())
        status = g.license_status(self.cfg)
        self.assertEqual(status, {"status": "unlicensed", "activated": False, "code": "not_activated",
                                  "reason": "This computer is not activated."})
        assert_answer_plain(status)


# --------------------------------------------------------------------------------------------- #
# Signatures and the system files
# --------------------------------------------------------------------------------------------- #

@unittest.skipUnless(HAVE_OPENSSL, "openssl not available")
class Signed(Sandbox):
    def setUp(self):
        super().setUp()
        self.priv, self.pub = self.tmp / "priv.pem", self.guard.PUBLIC_KEY_PATH
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.priv)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(self.priv), "-pubout", "-out", str(self.pub)],
                       check=True, capture_output=True)
        self.root = self.tmp / "root"
        self.file = self.root / "usr/local/bin/spectranox"
        self.file.parent.mkdir(parents=True)
        self.file.write_text("#!/bin/sh\necho hi\n")
        (self.root / "usr/local/bin/second").write_text("two\n")
        self.names = ["/usr/local/bin/spectranox", "/usr/local/bin/second"]
        self.manifest = self.guard.build_manifest(self.root, self.names)
        self.guard.MANIFEST_PATH.write_text(json.dumps(self.manifest))
        self.guard.MANIFEST_SIG_PATH.write_bytes(self.sign(self.guard.canonical_manifest_bytes(self.manifest)))
        self.enterContext(mock.patch.dict(os.environ, {"SPECTRANOX_GUARD_ROOT": str(self.root)}))

    def sign(self, data: bytes, key: Path | None = None) -> bytes:
        d, s = self.tmp / "d.bin", self.tmp / "s.bin"
        d.write_bytes(data)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key or self.priv), "-rawin",
                        "-in", str(d), "-out", str(s)], check=True, capture_output=True)
        return s.read_bytes()

    def other_key(self) -> Path:
        other = self.tmp / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(other)],
                       check=True, capture_output=True)
        return other

    def integrity(self, code, ok=False):
        m = self.guard
        res = m.verify_integrity()
        self.assertEqual((res["ok"], res["code"]), (ok, code), res)
        self.assertEqual(res["reason"], m.INTEGRITY_REASONS[code])
        # "mismatches" and "missing" name the files for the program that asked, which shows a
        # user their number only (the tests of the command check that).
        assert_answer_plain(res, data=("mismatches", "missing"))
        self.assertEqual(problems_in(res["reason"]), [])
        self.assertNotIn(str(self.tmp), res["reason"])
        return res


class Signatures(Signed):
    def test_the_answer_is_a_fixed_word_never_the_tools_output(self):
        data = b"payload"
        self.assertEqual(g.verify_signature(data, self.sign(data), self.pub), (True, "ok"))
        self.assertEqual(g.verify_signature(b"changed", self.sign(data), self.pub), (False, "not_valid"))
        self.assertEqual(g.verify_signature(data, self.sign(data, self.other_key()), self.pub), (False, "not_valid"))
        self.assertEqual(self.log.text(), "")           # a wrong signature is the caller's to log: keys are tried in turn

    def test_a_missing_key_file_is_a_word_and_the_path_goes_to_the_log(self):
        missing = self.tmp / "nowhere" / "guard-public.pem"
        self.assertEqual(g.verify_signature(b"x", b"y" * 64, missing), (False, "no_key"))
        self.assertIn(str(missing), self.log.text())
        self.assertEqual(g.verify_signature(b"x", b"y" * 64, missing), (False, "no_key"))
        self.assertEqual(len(self.log.lines()), 1)       # once for each key file, not at every check

    def test_a_key_file_the_tool_cannot_read_is_not_called_a_wrong_signature(self):
        self.pub.write_text("this is not a key\n")
        ok, word = g.verify_signature(b"payload", self.sign(b"payload"), self.pub)
        self.assertEqual((ok, word), (False, "tool_failed"))
        self.assertIn("openssl ended with", self.log.text())           # what the tool printed is kept for root

    def test_a_missing_tool_is_a_word(self):
        with mock.patch.object(g, "_openssl", return_value=None):
            self.assertEqual(g.verify_signature(b"x", b"y", self.pub), (False, "no_tool"))
        for word in ("ok", "no_tool", "no_key", "tool_failed", "not_valid"):
            self.assertIn(word, g.SIGNATURE_WORDS)
            self.assertRegex(word, CODE_RE)


class SystemFiles(Signed):
    def test_an_untouched_copy(self):
        res = self.integrity("ok", ok=True)
        self.assertEqual(res["checked"], 2)
        self.assertEqual(self.log.text(), "")

    def test_a_missing_list_is_missing_not_changed(self):
        g.MANIFEST_PATH.unlink()
        res = self.integrity("list_missing")
        self.assertIn("missing", res["reason"])
        self.assertNotIn("changed", res["reason"])
        self.assertIn("No such file or directory", self.log.text())
        self.assertIn(str(g.MANIFEST_PATH), self.log.text())

    def test_a_list_that_is_not_json_shows_no_parser_text(self):
        g.MANIFEST_PATH.write_bytes(WEB_PAGE)
        res = self.integrity("list_unreadable")
        self.assertNotIn("Expecting value", json.dumps(res))
        self.assertIn("Expecting value", self.log.text())
        g.MANIFEST_PATH.write_text(json.dumps({"schema": 1}))
        self.integrity("list_unreadable")

    def test_a_missing_signature_is_not_called_a_wrong_one(self):
        g.MANIFEST_SIG_PATH.unlink()
        res = self.integrity("signature_missing")
        self.assertEqual(res["reason"], "The system files could not be checked on this computer.")
        self.assertNotIn("does not match", res["reason"])
        self.assertFalse(res["signature_present"])

    def test_a_signature_made_with_another_key(self):
        g.MANIFEST_SIG_PATH.write_bytes(self.sign(g.canonical_manifest_bytes(self.manifest), self.other_key()))
        res = self.integrity("signature_bad")
        self.assertFalse(res["signature_ok"])
        self.assertNotIn("Signature Verification Failure", json.dumps(res))
        self.assertIn("Signature Verification Failure", self.log.text())

    def test_a_checking_program_that_is_missing_is_not_called_a_wrong_signature(self):
        with mock.patch.object(g, "_openssl", return_value=None):
            res = self.integrity("check_failed")
        self.assertEqual(res["reason"], g.MSG_NOT_CHECKED)

    def test_changed_and_missing_files_are_counted_and_named_only_in_the_log(self):
        self.file.write_text("#!/bin/sh\necho EVIL\n")
        (self.root / "usr/local/bin/second").unlink()
        res = self.integrity("files_changed")
        self.assertEqual((res["mismatches"], res["missing"]), (["/usr/local/bin/spectranox"], ["/usr/local/bin/second"]))
        self.assertNotIn("/usr/local", res["reason"])
        self.assertIn("/usr/local/bin/spectranox", self.log.text())
        self.assertIn("/usr/local/bin/second", self.log.text())

    def test_changed_files_without_a_signature(self):
        g.MANIFEST_SIG_PATH.unlink()
        self.file.write_text("other\n")
        self.integrity("files_changed_unsigned")


# --------------------------------------------------------------------------------------------- #
# The command spectranox-guard
# --------------------------------------------------------------------------------------------- #

def run_cmd(*argv, stdin_lines=None, stderr=None):
    """spectranox-guard run in this process: (exit code, what it printed, what it printed as errors)."""
    out, err = io.StringIO(), (stderr if stderr is not None else io.StringIO())
    inputs = iter(stdin_lines or [])

    def typed(_prompt=""):
        try:
            return next(inputs)
        except StopIteration:
            raise EOFError from None

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("builtins.input", typed):
        try:
            code = cmd.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class CommandCase(Signed):
    guard = cg

    def setUp(self):
        super().setUp()
        self.enterContext(mock.patch.object(cmd, "LOCK_FLAG", self.tmp / "spectranox-guard-locked"))
        self.enterContext(mock.patch.object(cmd, "LOCK_NOTICE", self.tmp / "run" / "lock-notice.txt"))
        cfg = {"firebase_db_url": "https://license-db.invalid", "support_url": SUPPORT, "tamper_mode": "enforce",
               "update_url": "", "site_url": ""}
        cg.CONFIG_PATH.write_text(json.dumps(cfg))
        cg.OS_VERSION_PATH.write_text("1.0.0\n")
        # The command reads its own configuration: no test of it may open a connection.
        nothing = urllib.error.URLError("no connection in this test")
        self.enterContext(mock.patch.object(cg, "_firebase_put", side_effect=nothing))
        self.enterContext(mock.patch.object(cg, "_firebase_get", side_effect=nothing))
        self.machine = cg.machine_id()

    def plain(self, text, allow=()):
        """What the command printed, line by line: nothing a user must not see."""
        for line in text.splitlines():
            if line.strip(" ="):
                assert_plain(line.strip(), allow=("1.0.0", SUPPORT, "spectranox-guard machine-id") + tuple(allow),
                             where="a line the command printed")
        for secret in (self.machine, "license-db.invalid", str(self.tmp), "Traceback", "Errno"):
            self.assertNotIn(secret, text)

    def activated(self):
        state = {"key_hash": cg.license_key_hash(KEY), "machine": self.machine, "activated": "2026-12-20T10:00:00Z",
                 "last_checked": "2026-12-20T10:00:00Z", "expires": None, "revoked": False}
        cg._save_license_state(state)
        return state


class Status(CommandCase):
    def test_status_shows_no_address_key_id_or_setting(self):
        state = self.activated()
        code, out, err = run_cmd("status")
        self.assertEqual((code, err), (0, ""))
        self.plain(out)
        self.assertIn("License            : active (activated on 2026-12-20)", out)
        self.assertIn("System files       : This copy of the system is original and unchanged.", out)
        for hidden in (state["key_hash"][:12], "mode", "warn", "enforce", "revocation", "telemetry", "server      :"):
            self.assertNotIn(hidden, out)

    def test_root_with_the_debug_switch_sees_the_details_on_a_terminal(self):
        state = self.activated()
        terminal = FakeTerminal()
        with mock.patch.object(cg, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}), mock.patch.object(sys, "stderr", terminal):
            code, out, _ = run_cmd("status", stderr=terminal)
        self.assertEqual(code, 0)
        self.plain(out)                                                # the plain lines stay plain
        self.assertIn("detail: activation server: https://license-db.invalid", terminal.getvalue())
        self.assertIn(state["key_hash"][:12], terminal.getvalue())
        self.assertIn(self.machine, terminal.getvalue())

    def test_without_a_terminal_the_switch_shows_nothing(self):
        self.activated()
        with mock.patch.object(cg, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}):
            code, out, err = run_cmd("status")                         # a service: stderr is not a terminal
        self.assertEqual((code, err), (0, ""))
        self.plain(out)

    def test_a_user_who_may_not_read_the_license_is_told_to_use_sudo(self):
        with mock.patch.object(cg, "open", create=True, side_effect=PermissionError(13, "Permission denied")), \
                mock.patch.object(cmd, "_is_root", return_value=False):
            code, out, _ = run_cmd("status")
            gate, _out, gate_err = run_cmd("is-activated")
        self.assertEqual(code, 0)
        self.plain(out)
        self.assertIn("Run this command with sudo to see the license of this computer.", out)
        self.assertNotIn("unlicensed", out)
        self.assertNotIn("not activated", out)
        self.assertNotIn("waiting to be sent", out)                    # "0 queued" would be untrue too
        self.assertEqual(gate, 1)                                      # the exit code scripts rely on is kept
        self.assertEqual(gate_err.strip(), "Run this command with sudo to see the license of this computer.")

    def test_revoked_and_expired_in_plain_words(self):
        state = self.activated()
        cg._save_license_state(dict(state, revoked=True, revoked_reason="revoked by the vendor"))
        self.assertIn("License            : no longer valid (revoked by the vendor)", run_cmd("status")[1])
        cg._save_license_state(dict(state, expires="2020-01-31"))
        code, out, _ = run_cmd("status")
        self.assertIn("License            : expired on 2020-01-31", out)
        self.plain(out)


class Verify(CommandCase):
    def test_an_original_copy(self):
        code, out, err = run_cmd("verify")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out.splitlines(), ["System files checked: 2",
                                            "This copy of the system is original and unchanged."])

    def test_changed_files_are_counted_not_named(self):
        self.file.write_text("#!/bin/sh\necho EVIL\n")
        code, out, err = run_cmd("verify")
        self.assertEqual((code, err), (2, ""))
        self.plain(out)
        self.assertIn("This copy of the system has been changed: 1 system file does not match the original copy.", out)
        for hidden in ("CHANGED", "MISSING", "TAMPERED", "/usr/local", "spectranox\n", "signature valid"):
            self.assertNotIn(hidden, out)
        self.assertIn("/usr/local/bin/spectranox", self.log.text())    # root finds the names in the detail log

    def test_two_files(self):
        self.file.write_text("x")
        (self.root / "usr/local/bin/second").unlink()
        code, out, _ = run_cmd("verify")
        self.assertEqual(code, 2)
        self.assertIn("2 system files do not match the original copy.", out)

    def test_a_missing_or_unreadable_list_is_not_called_tampered(self):
        cg.MANIFEST_PATH.unlink()
        code, out, _ = run_cmd("verify")
        self.assertEqual(code, 2)
        self.plain(out)
        self.assertIn("The vendor's list of system files is missing on this computer. Contact support.", out)
        self.assertNotIn("changed", out)
        self.assertNotIn("TAMPERED", out)
        cg.MANIFEST_PATH.write_bytes(WEB_PAGE)
        code, out, _ = run_cmd("verify")
        self.assertEqual(code, 2)
        self.plain(out)
        self.assertIn("cannot be read", out)
        self.assertNotIn("Expecting value", out)

    def test_root_with_the_debug_switch_sees_which_files(self):
        self.file.write_text("other")
        terminal = FakeTerminal()
        with mock.patch.object(cg, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}), mock.patch.object(sys, "stderr", terminal):
            code, out, _ = run_cmd("verify", stderr=terminal)
        self.assertEqual(code, 2)
        self.plain(out)
        self.assertIn("detail: changed: /usr/local/bin/spectranox", terminal.getvalue())


class StartUp(CommandCase):
    def notice(self):
        return cmd.LOCK_NOTICE.read_text(encoding="utf-8")

    def test_the_lock_notice_names_no_file_and_no_reason_from_the_system(self):
        self.file.write_text("#!/bin/sh\necho EVIL\n")
        code, out, err = run_cmd("boot", "--gate")
        self.assertEqual((code, err), (1, ""))
        self.assertTrue(cmd.LOCK_FLAG.exists())                        # the gate still locks: nothing decided differently
        text = self.notice()
        self.plain(text)
        self.plain(out, allow=("1.1.0",))
        self.assertIn("SPECTRANOX SECURITY OS - ACCESS LOCKED", text)
        self.assertIn("This copy of the system has been changed, so it will not", text)
        self.assertIn("Use a fresh, original copy of Spectranox Security OS.", text)
        self.assertIn(SUPPORT, text)
        for hidden in ("Reason", "Files", "/usr/local", "integrity", "manifest"):
            self.assertNotIn(hidden, text)
        self.assertIn("/usr/local/bin/spectranox", self.log.text())

    def test_a_list_that_cannot_be_read_is_not_told_as_changed(self):
        cg.MANIFEST_PATH.write_bytes(WEB_PAGE)
        code, out, _ = run_cmd("boot", "--gate")
        self.assertEqual(code, 1)
        text = self.notice()
        self.plain(text)
        self.plain(out, allow=("1.1.0",))
        self.assertIn("could not be confirmed as original", text)
        self.assertNotIn("has been changed", text)
        self.assertNotIn("Expecting value", text + out)
        self.assertIn("Expecting value", self.log.text())

    def test_the_journal_lines_show_no_device_id_and_no_path(self):
        cg.MANIFEST_PATH.unlink()
        code, out, _ = run_cmd("boot")
        self.assertEqual(code, 1)
        self.plain(out, allow=("1.1.0",))
        self.assertIn("Spectranox Guard 1.1.0 - start-up checks\n", out)
        self.assertIn("system files : NOT CONFIRMED - The vendor's list of system files is missing on this computer.",
                      out)
        self.assertNotIn("machine", out)

    def test_a_lock_that_cannot_be_written_is_said_without_the_systems_words(self):
        self.file.write_text("changed")
        (self.tmp / "run").mkdir(exist_ok=True)
        cmd.LOCK_NOTICE.mkdir()                                        # a folder where the notice should be written
        code, out, err = run_cmd("boot", "--gate")
        self.assertEqual((code, err), (1, ""))
        self.plain(out, allow=("1.1.0",))
        self.assertIn("start-up     : the lock could not be set on this computer", out)
        self.assertIn("IsADirectoryError", self.log.text())

    def test_the_notice_on_the_screen_when_its_file_is_gone(self):
        cmd.LOCK_FLAG.write_text("locked\n")
        written = []

        class Tty(io.StringIO):
            def close(self):
                written.append(self.getvalue())
                super().close()

        real_open = open

        def fake_open(path, *args, **kwargs):
            return Tty() if str(path).startswith("/dev/") else real_open(path, *args, **kwargs)

        with mock.patch.object(cmd, "_run", return_value=1), mock.patch.object(cmd.shutil, "which", return_value=None), \
                mock.patch.object(cmd, "open", fake_open, create=True):
            self.assertEqual(run_cmd("lock-notice")[0], 0)
        self.assertEqual(len(written), 2)
        self.plain(written[0])
        self.assertIn("ACCESS LOCKED", written[0])
        self.assertIn("could not be confirmed as original", written[0])
        self.assertNotIn("integrity", written[0])


class Activate(CommandCase):
    def test_a_failed_save_prints_one_plain_sentence(self):
        ok = {"reachable": True, "denied": False, "exists": True, "revoked": False, "expired": False,
              "expires": None, "record": {"issued": True}}
        full = OSError(28, "No space left on device", "/var/lib/spectranox/guard/license.tmp")
        with mock.patch.object(cg, "check_license", return_value=ok), \
                mock.patch.object(cg, "_save_license_state", side_effect=full):
            code, out, err = run_cmd("activate", KEY)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.strip(), cg.MSG_STORAGE)
        self.assertIn("No space left on device", self.log.text())

    def test_a_success_prints_no_device_id(self):
        ok = {"reachable": True, "denied": False, "exists": True, "revoked": False, "expired": False,
              "expires": None, "record": {"issued": True}}
        with mock.patch.object(cg, "check_license", return_value=ok), mock.patch.object(cg, "_firebase_put",
                                                                                         return_value=True):
            code, out, _ = run_cmd("activate", KEY)
        self.assertEqual((code, out.strip()), (0, "Activated."))
        self.assertNotIn(self.machine, out)

    def test_restore_prints_the_fixed_sentence(self):
        with mock.patch.object(cg, "_firebase_get", side_effect=urllib.error.HTTPError("http://x", 503, "err", {},
                                                                                       io.BytesIO(b""))):
            code, out, _ = run_cmd("restore")
        self.assertEqual((code, out.strip()), (1, cg.MSG_SERVER))


class TextMode(CommandCase):
    def test_the_prompt_never_says_not_connected_and_survives_a_fault(self):
        with mock.patch.object(cg, "have_network", return_value=False), \
                mock.patch.object(cg, "activate_license", side_effect=RuntimeError("boom /var/lib/x")), \
                mock.patch.object(cmd.subprocess, "call", return_value=0) as called:
            code, out, err = run_cmd("activate-tty", stdin_lines=["1", KEY, "3"])
        self.assertEqual((code, err), (1, ""))
        self.assertNotIn("NOT connected", out)
        self.assertIn("Internet: the activation service cannot be reached from here.", out)
        self.assertIn("  " + cmd.MSG_UNEXPECTED, out)
        self.assertNotIn("boom", out)
        self.assertNotIn("RuntimeError", out)
        self.assertEqual(out.count("[1] Enter license key"), 2)        # the prompt came back after the fault
        called.assert_called_once_with(["systemctl", "poweroff"])
        self.assertIn("RuntimeError: boom", self.log.text())
        self.plain(out, allow=("spectranox.in/securityos/license", self.machine, cg.KEY_PATTERN,
                               "https://spectranox.in/securityos/license"))

    def plain(self, text, allow=()):
        for line in text.splitlines():
            if line.strip(" ="):
                assert_plain(line.strip(), allow=(SUPPORT,) + tuple(allow), where="a line of the text prompt")

    def test_the_sentence_of_a_refused_key_is_shown_as_it_is(self):
        with mock.patch.object(cg, "have_network", return_value=True), \
                mock.patch.object(cg, "restore_activation", return_value={"ok": False, "code": "unknown_machine"}), \
                mock.patch.object(cg, "activate_license",
                                  return_value={"ok": False, "code": "storage", "reason": cg.MSG_STORAGE}):
            code, out, _ = run_cmd("activate-tty", stdin_lines=["1", KEY])
        self.assertEqual(code, 1)
        self.assertIn("  Internet: connected", out)
        self.assertIn("  " + cg.MSG_STORAGE, out)


class Faults(CommandCase):
    def test_anything_unexpected_ends_in_one_plain_sentence(self):
        boom = UnicodeEncodeError("ascii", "\u2013", 0, 1, "ordinal not in range(128)")
        with mock.patch.object(cg, "verify_integrity", side_effect=boom):
            code, out, err = run_cmd("verify")
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err.strip(), "Something went wrong and the command stopped. If it keeps happening, "
                                      "contact support.")
        assert_plain(err.strip(), sentence=True)
        self.assertIn("UnicodeEncodeError", self.log.text())
        self.assertIn("Traceback", self.log.text())

    def test_a_missing_part_is_said_without_naming_it(self):
        assert_plain(cmd.MSG_PART_MISSING, allow=("spectranox-guard",))
        with mock.patch.object(cmd, "_CANDIDATES", [self.tmp / "nowhere.py"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stop:
                cmd._load_guard()
        self.assertEqual(stop.exception.code, 3)
        self.assertEqual(err.getvalue().strip(), cmd.MSG_PART_MISSING)

    def test_reports_that_were_not_stored_are_not_called_queued(self):
        code, out, _ = run_cmd("report", "lab_test", "--detail", "a=b")
        self.assertEqual((code, out.strip()), (0, "The report 'lab_test' is waiting to be sent."))
        shutil.rmtree(self.tmp / "var")
        (self.tmp / "var").write_text("a file where the folder should be")
        with mock.patch.object(cmd, "_is_root", return_value=False):
            code, out, _ = run_cmd("report", "lab_test")
        self.assertEqual(code, 1)
        self.assertEqual(out.strip(), "The report could not be stored on this computer. Run this command with sudo.")
        self.assertNotIn("queued", out)
        self.assertNotIn("waiting", out)

    def test_the_first_start_is_not_called_already_reported_when_nothing_was_stored(self):
        shutil.rmtree(self.tmp / "var", ignore_errors=True)
        (self.tmp / "var").write_text("a file where the folder should be")
        with mock.patch.object(cmd, "_is_root", return_value=False):
            code, out, _ = run_cmd("unseal")
        self.assertEqual(code, 1)
        self.assertEqual(out.strip(), "The first start could not be noted on this computer. Run this command with sudo.")
        self.assertNotIn("already", out)
        (self.tmp / "var").unlink()
        self.assertEqual(run_cmd("unseal"), (0, "The first start of this system is noted; the report is waiting "
                                                "to be sent.\n", ""))
        self.assertEqual(run_cmd("unseal"), (0, "The first start of this system was already reported.\n", ""))

    def test_sending_reports_without_the_right_to_see_them(self):
        with mock.patch.object(cmd, "_is_root", return_value=False), \
                mock.patch.object(cg, "license_store_hidden", return_value=True):
            code, out, _ = run_cmd("flush")
        self.assertEqual((code, out.strip()), (1, "Run this command with sudo."))
        code, out, _ = run_cmd("flush")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"^Reports sent: 0\. Still waiting: \d+\.\n$")

    def test_every_fixed_sentence_of_the_command_is_plain(self):
        for name in ("MSG_UNEXPECTED", "MSG_STOPPED", "MSG_SUDO", "MSG_SUDO_LICENSE"):
            assert_plain(getattr(cmd, name), sentence=True, where=name)


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("setpriv"),
                     "needs root and setpriv to become an ordinary user")
class AsAnOrdinaryUser(unittest.TestCase):
    """The real command, started as a user without rights, on a computer that IS activated."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/tmp")))
        os.chmod(self.tmp, 0o755)
        for name, mode in (("etc", 0o755), ("run", 0o755), ("var", 0o700)):
            (self.tmp / name).mkdir()
            os.chmod(self.tmp / name, mode)                            # the license store is root's, as in the OS
        (self.tmp / "etc" / "guard.json").write_text(json.dumps(
            {"firebase_db_url": closed_port(), "update_url": "", "site_url": ""}))
        (self.tmp / "var" / "license.json").write_text(json.dumps(
            {"key_hash": "a" * 32, "activated": "2026-12-20T10:00:00Z", "revoked": False}))
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1",
                    "SPECTRANOX_GUARD_ETC": str(self.tmp / "etc"), "SPECTRANOX_GUARD_VAR": str(self.tmp / "var"),
                    "SPECTRANOX_GUARD_RUN": str(self.tmp / "run"), "no_proxy": "*",
                    "SPECTRANOX_CONTROL_RUN": str(self.tmp / "no-service")}

    def user(self, *argv):
        proc = subprocess.run(["setpriv", "--reuid", "65534", "--regid", "65534", "--clear-groups",
                               sys.executable, str(_HERE / "spectranox-guard.py"), *argv],
                              env=self.env, capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout, proc.stderr

    def root(self, *argv):
        proc = subprocess.run([sys.executable, str(_HERE / "spectranox-guard.py"), *argv],
                              env=self.env, capture_output=True, text=True, timeout=60)
        return proc.returncode, proc.stdout, proc.stderr

    def test_root_sees_the_license_and_the_user_is_told_to_use_sudo(self):
        code, out, err = self.root("status")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("License            : active (activated on 2026-12-20)", out)
        code, out, err = self.user("status")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("License            : Run this command with sudo to see the license of this computer.", out)
        self.assertNotIn("not activated", out)
        self.assertNotIn("unlicensed", out)
        self.assertNotIn("waiting to be sent", out)
        self.assertNotIn(str(self.tmp), out)

    def test_nothing_is_called_stored_that_was_not(self):
        code, out, err = self.user("report", "lab_test")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.strip(), "The report could not be stored on this computer. Run this command with sudo.")
        code, out, err = self.user("unseal")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.strip(), "The first start could not be noted on this computer. Run this command with sudo.")
        code, out, err = self.user("flush")
        self.assertEqual((code, out.strip(), err), (1, "Run this command with sudo.", ""))
        code, out, err = self.user("is-activated")
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err.strip(), "Run this command with sudo to see the license of this computer.")
        self.assertEqual(sorted(p.name for p in (self.tmp / "var").iterdir()), ["license.json"])

    def test_activating_without_sudo_asks_for_sudo(self):
        srv = StandIn(self)
        srv.answer(status=200, body=b'{"issued": true}')
        (self.tmp / "etc" / "guard.json").write_text(json.dumps(
            {"firebase_db_url": srv.url, "update_url": "", "site_url": ""}))
        (self.tmp / "var" / "license.json").unlink()
        code, out, err = self.user("activate", KEY)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.strip(), "Run this command with sudo.")
        self.assertNotIn("Permission denied", out)
        self.assertNotIn(str(self.tmp), out)


class NoExceptionTextOutsideTheLog(unittest.TestCase):
    def test_the_sources_turn_no_caught_exception_into_shown_text(self):
        for path in (_HERE / "spectranox_guard.py", _HERE / "spectranox-guard.py"):
            with self.subTest(file=path.name):
                found = exception_text_uses(path.read_text(encoding="utf-8"),
                                            allowed_calls=("detail_log", "_detail", "_exc_text", "_fault"))
                self.assertEqual(found, [])

    def test_the_old_leaks_are_gone_from_the_sources(self):
        lib = (_HERE / "spectranox_guard.py").read_text(encoding="utf-8")
        tool = (_HERE / "spectranox-guard.py").read_text(encoding="utf-8")
        for gone in ('Could not save the activation: {exc}', 'out["error"] = ', 'f"manifest unreadable: {exc}"',
                     'f"public key missing: {public_key_path}"', '"error": str(exc)'):
            self.assertNotIn(gone, lib)
        for gone in ("{integ['reason']}\\n", "firebase_db_url') or '(not configured)'", "NOT connected",
                     "TAMPERED", "CHANGED  {p}", "(machine {g.machine_id()})"):
            self.assertNotIn(gone, tool)


if __name__ == "__main__":
    unittest.main()
