#!/usr/bin/env python3
"""What the account parts say when something does not work (docs/ERROR-MESSAGES.md).

The owner's rule: a message a user can see says in plain words what did not work and what the
person can do. It never holds exception text, a file path, an address, an HTTP status or what
a server wrote. And it must be true: a service that was reached and failed is not "could not
be reached".

Here: spectranox_account.py (the sentences of the account pages on the license screen, of
`spectranox-account`, and of every paid use through the control service) and the command
spectranox-account. The account service is a stand-in on this machine's loopback address that
answers what each test tells it to: a refusal with a status only, a refusal whose text is not
fit to show, a fault, a web page. Nothing here reaches a real server or changes a password.
"""
from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import CODE_RE, DetailLog, assert_plain, exception_text_uses  # noqa: E402

_spec = importlib.util.spec_from_file_location("spectranox_account_messages_cli", str(_HERE / "spectranox-account.py"))
cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cli)
acct = cli.acct                                         # the account module the command uses

KEY = "ABCDE-23456-FGHJK-LMNPQ-RSTUV"
DASH_KEY = "ABCDE\u201323456\u2013FGHJK\u2013LMNPQ\u2013RSTU"      # typed with long dashes, and one character short
EMAIL, PHONE, PASSWORD = "asha.rao@example.com", "+919876543210", "Lab-Machine-Pass-7"
WEB_PAGE = b"<!doctype html><html><head><title>502 Bad Gateway</title></head><body>nginx/1.24.0</body></html>"
NOT_FIT_TO_SHOW = "TypeError: Cannot read properties of undefined (reading 'uid') at /srv/app/accounts.js:41"


class Service:
    """An account service on the loopback address that answers what a test tells it to."""

    def __init__(self, case):
        self.status, self.body, self.seen = 200, b"{}", []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                owner.seen.append((self.path, json.loads(self.rfile.read(length) or b"{}")))
                self.send_response(owner.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(owner.body)))
                self.end_headers()
                self.wfile.write(owner.body)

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

    def answer(self, status=200, body=b"{}"):
        self.status = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")

    def refuse(self, status, code=None, message=None):
        error = {k: v for k, v in (("code", code), ("message", message)) if v is not None}
        self.answer(status, {"error": error} if error else b"")


def closed_port() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.guard = acct._guard()                      # the guard copy the account module uses
        self.log = DetailLog(self, self.guard)
        self.enterContext(mock.patch.object(self.guard, "CONTROL_SOCKET_PATH", self.tmp / "none" / "control.sock"))
        self.enterContext(mock.patch.dict(os.environ, {"no_proxy": "*", "NO_PROXY": "*"}))
        os.environ.pop("SPECTRANOX_DEBUG", None)
        self.service = Service(self)
        for name, value in (("service_urls", lambda: [self.service.url]),
                            ("_ids", lambda: ("a" * 32, "b" * 24)),
                            ("STATE_DIR", self.tmp / "account"), ("STATE_PATH", self.tmp / "account" / "state.json"),
                            ("TOKEN_PATH", self.tmp / "account" / "token"),
                            ("DEFER_PATH", self.tmp / "run" / "account-later")):
            self.enterContext(mock.patch.object(acct, name, value))

    def refused(self, call, *args):
        """The AccountError of a call, checked: a code for programs, one plain sentence, and
        nothing of the service's address in it."""
        with self.assertRaises(acct.AccountError) as ctx:
            call(*args)
        err = ctx.exception
        self.assertRegex(err.code, CODE_RE)
        assert_plain(err.message, sentence=True, allow=(PHONE,), where=f"the sentence for {err.code!r}")
        self.assertEqual(str(err), err.message)
        self.assertNotIn("127.0.0.1", err.message)
        return err


class Refusals(Case):
    def post(self):
        return acct._post("account/status", {"key_hash": "a" * 32, "machine": "b" * 24})

    def test_a_refusal_with_only_a_status_shows_no_status(self):
        for status in (403, 404, 405, 409):
            with self.subTest(status=status):
                self.log.clear()
                self.service.answer(status, WEB_PAGE)
                err = self.refused(self.post)
                self.assertEqual((err.code, err.message, err.status), ("refused", acct.MSG_NOT_ACCEPTED, status))
                self.assertNotIn(str(status), err.message)
                self.assertIn(f"HTTP {status}", self.log.text())       # the status is kept for root
                self.assertIn("Bad Gateway", self.log.text())          # and so is what the service sent

    def test_the_services_own_text_is_never_shown(self):
        self.service.refuse(403, "wrong_code", NOT_FIT_TO_SHOW)
        err = self.refused(self.post)
        self.assertEqual(err.code, "wrong_code")
        self.assertEqual(err.message, "That code is not right, or it has expired. Check it or ask for a new one.")
        self.assertIn("Cannot read properties of undefined", self.log.text())

    def test_a_code_this_system_does_not_know_gets_the_general_sentence(self):
        self.service.refuse(403, "something_new", "Missing or insufficient permissions.")
        err = self.refused(self.post)
        self.assertEqual((err.code, err.message), ("something_new", acct.MSG_NOT_ACCEPTED))
        self.assertNotIn("permissions", err.message)
        self.service.refuse(400, "Weird Code! /etc/passwd", "x")
        err = self.refused(self.post)
        self.assertEqual((err.code, err.message), ("refused", acct.MSG_NOT_ACCEPTED))

    def test_every_known_refusal_has_its_own_plain_sentence(self):
        for code, sentence in acct.REFUSALS.items():
            with self.subTest(code=code):
                self.assertRegex(code, CODE_RE)
                assert_plain(sentence, sentence=True, allow=(PHONE,), where=code)
                self.service.refuse(403, code, NOT_FIT_TO_SHOW)
                err = self.refused(self.post)
                self.assertEqual((err.code, err.message), (code, sentence))

    def test_the_numbers_of_a_refusal_are_kept_and_its_words_are_not(self):
        self.service.refuse(402, "no_credits", "This costs 5 credits and this licence has 2. Add credits under "
                                               "Settings, License. <script>alert(1)</script>")
        err = self.refused(self.post)
        self.assertEqual(err.message, "This costs 5 credits and this license has 2. Add credits under Settings, License.")
        self.service.refuse(402, "no_credits", "This costs 1 credit and this licence does not have that many left.")
        self.assertEqual(self.refused(self.post).message,
                         "This costs 1 credit and this license does not have that many left. "
                         "Add credits under Settings, License.")
        self.service.refuse(402, "no_credits", "Payment Required")
        self.assertEqual(self.refused(self.post).message, acct.REFUSALS["no_credits"])
        self.service.refuse(429, "throttled", "Too many attempts for this device. Try again in 7 minutes.")
        self.assertEqual(self.refused(self.post).message, "Too many tries. Try again in 7 minutes.")
        self.service.refuse(429, "throttled", "Too many requests. Try again in 1 minute.")
        self.assertEqual(self.refused(self.post).message, "Too many tries. Try again in 1 minute.")
        self.service.refuse(429, "throttled", "slow down")
        self.assertEqual(self.refused(self.post).message, acct.REFUSALS["throttled"])


class Faults(Case):
    def post(self):
        return acct._post("account/status", {})

    def test_a_service_that_failed_is_not_called_unreachable(self):
        for status in (500, 502, 503):
            with self.subTest(status=status):
                self.service.answer(status, WEB_PAGE)
                err = self.refused(self.post)
                self.assertEqual((err.code, err.message, err.status), ("service_problem", acct.MSG_SERVICE_FAULT, status))
                self.assertEqual(err.message, "The account service is not working right now. Try again in a few minutes.")
                self.assertNotEqual(err.message, acct.MSG_OFFLINE)
                self.assertNotIn("internet", err.message)
                self.assertTrue(self.service.seen)                     # it WAS reached
                self.assertIn(f"HTTP {status}", self.log.text())

    def test_a_fault_with_a_refusal_in_it_keeps_the_refusals_sentence(self):
        self.service.refuse(503, "unavailable", "Credits cannot be used at the moment.")
        err = self.refused(self.post)
        self.assertEqual((err.code, err.message), ("unavailable", acct.REFUSALS["unavailable"]))

    def test_no_connection_is_still_no_connection(self):
        with mock.patch.object(acct, "service_urls", lambda: [closed_port()]), \
                mock.patch.object(acct, "CONNECT_DEADLINE", 1.0):
            err = self.refused(self.post)
        self.assertEqual((err.code, err.message), ("offline", acct.MSG_OFFLINE))

    def test_a_connection_that_breaks_after_it_was_made(self):
        with mock.patch.object(acct, "_can_connect", return_value=True), \
                mock.patch.object(acct, "service_urls", lambda: [closed_port()]):
            err = self.refused(self.post)
        self.assertEqual((err.code, err.message), ("offline", acct.MSG_OFFLINE))
        self.assertNotIn("refused", err.message.lower())
        self.assertIn("Connection refused", self.log.text())

    def test_a_fault_on_the_first_address_is_not_hidden_by_a_dead_second_one(self):
        self.service.answer(500, b"")
        with mock.patch.object(acct, "service_urls", lambda: [self.service.url, closed_port()]), \
                mock.patch.object(acct, "CONNECT_DEADLINE", 1.0):
            err = self.refused(self.post)
        self.assertEqual(err.code, "service_problem")

    def test_a_web_page_instead_of_an_answer(self):
        self.service.answer(200, WEB_PAGE)
        err = self.refused(self.post)
        self.assertEqual((err.code, err.message), ("bad_answer", acct.MSG_BAD_ANSWER))
        self.assertIn("doctype html", self.log.text())

    def test_the_state_of_the_account_tells_a_fault_as_a_fault(self):
        self.service.answer(500, b"")
        st = acct.status()
        self.assertEqual((st["reachable"], st["problem"]), (False, acct.MSG_SERVICE_FAULT))
        assert_plain(st["problem"], sentence=True)
        with mock.patch.object(acct, "service_urls", lambda: [closed_port()]), \
                mock.patch.object(acct, "CONNECT_DEADLINE", 1.0):
            self.assertEqual(acct.status()["problem"], acct.MSG_OFFLINE)

    def test_a_charge_that_fails_on_the_server_says_so(self):
        (self.tmp / "account").mkdir()
        acct.TOKEN_PATH.write_text("c" * 64 + "\n")
        self.service.answer(500, WEB_PAGE)
        err = self.refused(acct.spend, "tools", "nmap")
        self.assertEqual((err.code, err.message), ("service_problem", acct.MSG_SERVICE_FAULT))
        self.service.answer(200, {"charged": "two", "balance": 5})
        err = self.refused(acct.spend, "tools", "nmap")
        self.assertEqual((err.code, err.message), ("bad_answer", acct.MSG_BAD_ANSWER))


class Recovery(Case):
    def test_the_sentence_about_the_code_is_chosen_here_not_copied(self):
        self.service.answer(200, {"ok": True, "channels": ["email", "pigeon"],
                                  "message": "<b>internal</b> see /var/log/mail.log on 10.0.0.5"})
        started = acct.recovery_start(EMAIL, PHONE)
        self.assertEqual(started, {"ok": True, "channels": ["email"], "message": acct.MSG_CODE_SENT})
        assert_plain(started["message"], sentence=True)
        self.service.answer(200, {"ok": True, "channels": [], "message": "x" * 900})
        started = acct.recovery_start(EMAIL, PHONE)
        self.assertEqual((started["channels"], started["message"]), ([], acct.MSG_CODE_NOT_SENT))
        assert_plain(started["message"], sentence=True)

    def test_an_answer_without_what_was_asked_for(self):
        self.service.answer(200, {"grant": "", "email": "nobody"})
        err = self.refused(acct.recovery_verify, "123456")
        self.assertEqual((err.code, err.message), ("bad_answer", acct.MSG_BAD_ANSWER))


class Keys(Case):
    def test_a_key_typed_with_other_characters_is_a_sentence_not_a_crash(self):
        err = self.refused(acct.token_for_key, DASH_KEY)
        self.assertEqual((err.code, err.message),
                         ("bad_key", "That is not a complete license key. A key has 25 letters and numbers."))
        for odd in ("", "ABCDE", "\u00e9" * 25, KEY + "X", None):
            self.assertEqual(self.refused(acct.token_for_key, odd).code, "bad_key")
        self.assertFalse(acct.remember_key(DASH_KEY))
        self.assertFalse(acct.TOKEN_PATH.exists())

    def test_a_real_key_still_gives_its_proof(self):
        token = acct.token_for_key(KEY)
        self.assertRegex(token, r"^[0-9a-f]{64}$")
        self.assertEqual(token, acct.token_for_key(" abcde 23456 fghjk lmnpq rstuv "))
        self.assertTrue(acct.remember_key(KEY))
        self.assertEqual(acct.stored_token(), token)

    def test_registering_with_such_a_key_is_refused_before_anything_is_sent(self):
        err = self.refused(acct.register, EMAIL, PHONE, PASSWORD, "", DASH_KEY)
        self.assertEqual(err.code, "bad_key")
        self.assertEqual(self.service.seen, [])


class SystemPassword(Case):
    def test_a_failed_change_is_plain_and_the_password_is_in_no_log(self):
        with mock.patch.object(acct, "_chpasswd", return_value=1):
            done, sentence = acct.set_system_password(PASSWORD, "student")
        self.assertFalse(done)
        assert_plain(sentence, sentence=True)
        with mock.patch.object(acct, "_chpasswd", side_effect=OSError(2, "No such file or directory", "/usr/sbin/chpasswd")):
            done, sentence = acct.set_system_password(PASSWORD, "student")
        self.assertFalse(done)
        assert_plain(sentence, sentence=True)
        self.assertEqual(len(self.log.lines()), 2)
        self.assertNotIn(PASSWORD, self.log.text())


def run_cli(*argv, typed=(), secrets=()):
    """spectranox-account run in this process: (exit code, printed, printed as errors)."""
    out, err = io.StringIO(), io.StringIO()
    lines, hidden = iter(typed), iter(secrets)
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch("builtins.input", lambda _prompt="": next(lines)), \
            mock.patch.object(cli.getpass, "getpass", lambda _prompt="": next(hidden)), \
            mock.patch.object(cli.os, "geteuid", lambda: 0, create=True):
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class Command(Case):
    def test_a_key_with_long_dashes_ends_in_a_sentence_not_a_traceback(self):
        code, out, err = run_cli("register", typed=[EMAIL, PHONE, "Asha", DASH_KEY], secrets=[PASSWORD, PASSWORD])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.strip().splitlines()[-1], acct.MSG_BAD_KEY)
        self.assertNotIn("Traceback", out + err)
        self.assertNotIn("UnicodeEncodeError", out + err)
        self.assertEqual(self.service.seen, [])

    def test_anything_unexpected_ends_in_one_plain_sentence(self):
        with mock.patch.object(cli, "cmd_status", side_effect=RuntimeError("boom in /usr/local/lib/spectranox")):
            code, out, err = run_cli("status")
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err.strip(), cli.MSG_STOPPED)
        assert_plain(err.strip(), sentence=True)
        self.assertIn("RuntimeError: boom", self.log.text())
        self.assertIn("Traceback", self.log.text())

    def test_status_tells_a_fault_of_the_service_as_that(self):
        self.service.answer(502, WEB_PAGE)
        code, out, err = run_cli("status")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.splitlines(), [acct.MSG_SERVICE_FAULT, "Last known: not registered."])
        for line in out.splitlines():
            assert_plain(line, sentence=True)

    def test_a_refusal_while_recovering_shows_the_fixed_sentence(self):
        self.service.refuse(403, "wrong_code", NOT_FIT_TO_SHOW)
        code, out, err = run_cli("recover", typed=["y", "123456", "654321", "111111", "222222", "333333"])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out.count(acct.REFUSALS["wrong_code"]), 5)
        self.assertNotIn("TypeError", out)
        for line in out.splitlines():
            assert_plain(line, where="a line the command printed")

    def test_a_missing_part_is_said_without_naming_it(self):
        assert_plain(cli.MSG_PART_MISSING, allow=("spectranox-account",))
        said = io.StringIO()
        with mock.patch.dict(sys.modules), mock.patch.object(cli.os.path, "isfile", return_value=False), \
                contextlib.redirect_stderr(said):
            sys.modules.pop("spectranox_account", None)
            with self.assertRaises(SystemExit) as stop:
                cli._load()
        self.assertEqual(stop.exception.code, 3)           # 3: a part is missing or damaged
        self.assertEqual(said.getvalue(), cli.MSG_PART_MISSING + "\n")
        self.assertNotIn("module", cli.MSG_PART_MISSING)


class NoExceptionTextOutsideTheLog(unittest.TestCase):
    def test_the_sources_turn_no_caught_exception_into_shown_text(self):
        for name in ("spectranox_account.py", "spectranox-account.py"):
            with self.subTest(file=name):
                self.assertEqual(exception_text_uses((_HERE / name).read_text(encoding="utf-8")), [])

    def test_the_old_leaks_are_gone_from_the_sources(self):
        lib = (_HERE / "spectranox_account.py").read_text(encoding="utf-8")
        for gone in ("refused the request ({err.code})", 'AccountError(str(error.get("message")',
                     'str(answer.get("message")',
                     'AccountError(MSG_OFFLINE, "offline", err.code)'):
            self.assertNotIn(gone, lib)
        self.assertNotIn("the account module is missing", (_HERE / "spectranox-account.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
