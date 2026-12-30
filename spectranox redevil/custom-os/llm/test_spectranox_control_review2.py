#!/usr/bin/env python3
"""The second review of the control group's messages (docs/ERROR-MESSAGES.md): one test for
each thing it found. Each test forces the case and fails when its fix is taken out again.

- A normal user must not be able to push root's fault record out of the root-only detail
  log, or to fill the journal, by sending requests (hand-off lines or failing requests).
- An answer on the service's socket holds no download address, checksum, signature or
  license fingerprint for a user who is not root.
- Sentences are true: a request that is still running is not "stopped", a sync that cannot
  store is not always a full disk, a person's own AI server knows no license or plan.
- Download jobs are bounded, per user and in the service's memory.
"""

import contextlib
import errno
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_spectranox_control_daemon as base          # noqa: E402 - its sandbox and its fake parts
from plain_text_checks import DetailLog, assert_answer_plain, assert_plain  # noqa: E402

hub, guard, dmod = base.hub, base.guard, base.dmod
models, providers, update = base.models, base.providers, base.update
KH = base.KH

USER = 1000
OTHER = 1001
FROM_REQUEST = f"[from request-of-uid:{USER}]"


def _load(name, filename):
    import importlib.util
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


aicli = _load("spectranox_ai_cli_plain", "spectranox-ai.py")


def journal_lines(text):
    return [line.split(" ", 2)[2] for line in text.splitlines() if line.startswith("spectranox-control: ")]


def detail_of(line):
    """The detail of a log line: what follows the mark of the user."""
    return line.split("] ", 1)[1] if "] " in line else ""


def closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class AsUser(base.ServerCase):
    """The real socket of the service; the caller is an ordinary user unless a test says root."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)
        self.err = io.StringIO()
        p = mock.patch.object(sys, "stderr", self.err)          # the journal
        p.start()
        self.addCleanup(p.stop)

    def send(self, line: bytes, uid=USER):
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (4242, uid, uid)):
            return self.raw(line, timeout=30.0)

    def ask(self, op, args=None, uid=USER):
        return self.send(json.dumps({"op": op, "args": args or {}}).encode() + b"\n", uid)

    def journal(self):
        return journal_lines(self.err.getvalue())


# --------------------------------------------------------------------------- #
# rv2-1: the detail log and the journal cannot be flooded through the service
# --------------------------------------------------------------------------- #

class Flood(AsUser):

    def failing(self, text="boom number {n} " + "x" * 500):
        count = [0]

        def boom(*_a, **_k):
            count[0] += 1
            raise RuntimeError(text.format(n=count[0]))
        return mock.patch.dict(self.daemon.ops, {"ping": boom})

    def test_a_request_with_half_a_character_pair_is_refused_and_writes_no_line(self):
        # "\ud800" alone cannot be written as UTF-8. It used to come back inside the answer,
        # break the sending of it, and leave one unmarked line in the root-only log and one in
        # the journal for every request: 16,000 of them emptied the log in 15 seconds.
        for line in (b'{"op":"policy.check","args":{"targets":["\\ud800"]}}\n',
                     b'{"op":"feedback.send","args":{"text":"hello \\udfff"}}\n',
                     b'{"op":"ping","args":{"x":{"y":["\\ud83d"]}}}\n'):
            with self.subTest(line=line):
                reply = self.send(line)
                self.assertEqual(reply, {"ok": False, "code": "bad_args", "error": dmod.MSG_REQUEST})
                assert_answer_plain(reply, text_keys=("error",))
        self.assertEqual(self.details.lines(), [])
        self.assertEqual(self.journal(), [])
        # a whole pair is one character and is fine
        self.assertTrue(self.send(b'{"op":"ping","args":{"x":"\\ud83d\\ude00"}}\n')["ok"])

    def test_no_text_inside_an_answer_can_keep_the_answer_from_being_sent(self):
        for obj in ({"ok": True, "result": [{"target": "\ud800", "reason": "caf\u00e9 \U0001F600"}]},
                    {"ok": True, "result": {"\udfff": "\ud83d"}}):
            raw = dmod._json_line(obj)
            self.assertTrue(raw.endswith(b"\n"))
            raw.decode("ascii")                                       # nothing but ASCII on the wire
            self.assertEqual(json.loads(raw), obj)                    # and nothing is lost
        self.assertEqual(self.details.lines(), [])

    def test_a_thousand_failing_requests_of_a_user_leave_the_services_own_lines_in_the_log(self):
        dmod._detail("command_failed", "ROOT-EVIDENCE 'nft -f -' ended with 1")       # the service's own line
        with self.failing():
            for _ in range(1000):
                reply = self.ask("ping")
        self.assertEqual(reply, {"ok": False, "code": "internal", "error": dmod.MSG_FAILED})
        lines = self.details.lines()
        self.assertIn("ROOT-EVIDENCE", lines[0])
        self.assertNotIn("[from", lines[0])
        caused = lines[1:]
        self.assertTrue(caused)
        for line in caused:                                           # each one is marked with the user
            self.assertIn(FROM_REQUEST, line)
        self.assertLessEqual(len(caused), dmod.DETAIL_LIMIT)
        self.assertLessEqual(sum(len(detail_of(line).encode()) for line in caused), dmod.DETAIL_BYTES)
        self.assertIn("the ping request", caused[0])                  # root still learns what happened
        self.assertIn("RuntimeError: boom number 1 ", caused[0])
        self.assertFalse(self.details.older.exists())
        # the journal: a bounded number of plain lines and one note that more are left out
        journal = self.journal()
        self.assertEqual(len(journal), dmod.JOURNAL_LIMIT + 1)
        self.assertEqual(set(journal[:-1]), {"a request did not work (internal)"})
        self.assertEqual(journal[-1], "more lines caused by the requests of one user are left out for a "
                                      "minute (rate)")
        for line in journal:
            assert_plain(line, where="a journal line")

    def test_a_user_who_keeps_at_it_for_an_hour_stays_inside_a_budget_counted_in_bytes(self):
        dmod._detail("command_failed", "ROOT-EVIDENCE")
        with self.failing("boom {n} " + "\U0001F600" * 400):           # 400 characters, 1,600 bytes
            for _minute in range(40):
                for _ in range(40):
                    self.ask("ping")
                self.clock.t += dmod.DETAIL_WINDOW + 1
        lines = self.details.lines()
        self.assertIn("ROOT-EVIDENCE", lines[0])
        caused = [line for line in lines if FROM_REQUEST in line]
        self.assertEqual(len(caused), len(lines) - 1)
        size = sum(len(detail_of(line).encode()) for line in caused)
        self.assertLessEqual(size, dmod.DETAIL_HOUR_BYTES)
        self.assertGreater(size, dmod.DETAIL_HOUR_BYTES // 2)           # the budget is used, not zero
        self.assertLessEqual(len(caused), dmod.DETAIL_HOUR_LIMIT)
        for line in caused:
            self.assertLessEqual(len(detail_of(line).encode()), dmod.DETAIL_LINE_BYTES)
        # an hour later the user may cause lines again
        self.clock.t += dmod.DETAIL_HOUR
        with self.failing("a new hour {n}"):
            self.ask("ping")
        self.assertIn("a new hour 1", self.details.lines()[-1])

    def test_the_same_line_many_times_is_written_once_with_a_count(self):
        with self.failing("the same every time"):
            for _ in range(200):
                self.ask("ping")
        lines = self.details.lines()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(FROM_REQUEST + " a request did not work; the ping request; RuntimeError: the same", lines[0])
        self.clock.t += dmod.DETAIL_WINDOW + 1
        self.daemon.tick()                                            # the service's own loop writes the count
        lines = self.details.lines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn(f" control repeated {FROM_REQUEST} the line before this one came 199 more times", lines[1])
        self.daemon.tick()
        self.assertEqual(len(self.details.lines()), 2)                # once

    def test_a_handed_in_detail_is_counted_and_cut_in_bytes_not_in_characters(self):
        codes = []
        fit = dmod.DETAIL_BYTES // dmod.DETAIL_LINE_BYTES
        self.assertLess(fit, dmod.DETAIL_LIMIT)                       # here the bytes end first, not the lines
        for n in range(fit + 5):
            # 2,000 characters are accepted; in the file they would be 8,000 bytes
            reply = self.ask("detail.log", {"part": "settings", "code": "failed",
                                            "detail": f"{n:02d} " + "\U0001F600" * 1997})
            codes.append(reply.get("code"))
        lines = self.details.lines()
        for line in lines:
            self.assertIn(f"[from uid:{USER}]", line)
            self.assertLessEqual(len(detail_of(line).encode()), dmod.DETAIL_LINE_BYTES)
        self.assertEqual(codes, [None] * fit + ["rate"] * 5)
        self.assertEqual(len(lines), fit)
        self.assertLessEqual(sum(len(detail_of(line).encode()) for line in lines), dmod.DETAIL_BYTES)
        over = self.ask("detail.log", {"part": "settings", "code": "failed", "detail": "y" * 400})
        self.assertEqual((over["code"], over["error"]), ("rate", dmod.MSG_DETAIL_RATE))
        assert_answer_plain(over, text_keys=("error",))
        # it is the bytes that are counted: a short line still has room
        self.assertTrue(self.ask("detail.log", {"part": "settings", "code": "failed", "detail": "short"})["ok"])
        # 2,001 characters are still refused outright
        self.assertEqual(self.ask("detail.log", {"part": "p", "code": "c", "detail": "d" * 2001},
                                  uid=OTHER)["code"], "bad_args")

    def test_handed_in_lines_and_request_lines_share_one_budget(self):
        with self.failing("boom {n}"):
            for _ in range(dmod.DETAIL_LIMIT + 5):
                self.ask("ping")
        self.assertEqual(self.ask("detail.log", {"part": "settings", "code": "failed", "detail": "x"})["code"],
                         "rate")
        self.assertTrue(self.ask("detail.log", {"part": "settings", "code": "failed", "detail": "x"},
                                 uid=OTHER)["ok"])                    # another user has a budget of their own

    def test_lines_that_a_library_writes_during_a_request_are_marked_with_the_user(self):
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{closed_port()}"
        reply = self.ask("sync")
        self.assertEqual(reply["result"]["codes"], ["offline"])
        lines = self.details.lines()
        self.assertTrue(lines)
        for line in lines:                                            # written by the library, not the service file
            self.assertIn(f" control offline {FROM_REQUEST} GET http://127.0.0.1:", line)
        # every copy of the guard in the process is covered, also the one the updater loaded itself
        for g in (guard, hub.guard, models.guard, update.guard):
            self.assertTrue(hasattr(g.detail_log, "_spx_plain"), g)

    def test_what_a_request_starts_in_the_background_still_counts_for_the_user(self):
        seen = []

        def react(_kinds):
            seen.append(getattr(dmod._REQUEST, "who", None))
            dmod._detail("internal", "written by the reaction thread")
        with mock.patch.object(self.daemon, "react", react), \
                mock.patch.dict(self.daemon.ops, {"ping": lambda a, c: self.daemon._react_async(["policy"])}):
            self.ask("ping")
            self.assertTrue(base.wait_for(lambda: bool(seen)))
        self.assertEqual(seen[0], (self.daemon.user_lines, USER))
        self.assertTrue(base.wait_for(lambda: bool(self.details.lines())))
        self.assertIn(FROM_REQUEST + " written by the reaction thread", self.details.lines()[0])

    def test_roots_own_requests_and_the_services_own_work_are_not_limited_or_marked(self):
        with self.failing():
            for _ in range(dmod.DETAIL_LIMIT + 20):
                self.ask("ping", uid=0)
        for n in range(dmod.DETAIL_LIMIT + 20):
            dmod._detail("offline", f"the service's own line {n}")
            dmod.log("warning", f"the service's own journal line {n}")
        lines = self.details.lines()
        self.assertEqual(len(lines), 2 * (dmod.DETAIL_LIMIT + 20))
        self.assertFalse([line for line in lines if "[from" in line])
        self.assertEqual(len(self.journal()), 2 * (dmod.DETAIL_LIMIT + 20))

    def test_a_failure_while_the_answer_is_sent_counts_for_the_user_too(self):
        with mock.patch.object(dmod, "_json_line", side_effect=[RuntimeError("cannot send /etc/x")] * 200
                               + [b'{"ok": false}\n'] * 400):
            for _ in range(100):
                with contextlib.suppress(Exception):
                    self.ask("ping")
        base.wait_for(lambda: len(self.details.lines()) >= 1)
        lines = self.details.lines()
        self.assertEqual(len(lines), 1, lines)                        # the same line: once
        self.assertIn(FROM_REQUEST + " serving a connection failed: RuntimeError", lines[0])
        self.assertLessEqual(len(self.journal()), dmod.JOURNAL_LIMIT + 1)


class UserLines(unittest.TestCase):
    """The budget itself."""

    def setUp(self):
        self.clock = base.FakeClock()
        self.lines = dmod.UserLines(self.clock)
        self.written = []

    def write(self, part, code, detail, origin=""):
        self.written.append((part, code, detail, origin))
        return True

    def test_a_line_over_the_budget_is_dropped_and_counted_and_the_count_is_written_later(self):
        for n in range(dmod.DETAIL_LIMIT):
            self.assertIs(self.lines.keep(self.write, 7, "p", "c", f"line {n}"), True)
        for n in range(5):
            self.assertIsNone(self.lines.keep(self.write, 7, "p", "c", f"more {n}"))
        self.assertEqual(len(self.written), dmod.DETAIL_LIMIT)
        self.assertEqual(self.lines.flush(self.write), 0)             # not yet: the minute is not over
        self.clock.t += dmod.DETAIL_WINDOW
        self.assertEqual(self.lines.flush(self.write), 1)
        self.assertEqual(self.written[-1], ("control", "left_out", "5 lines were left out: over this user's limit",
                                            "request-of-uid:7"))

    def test_the_log_refusing_a_line_is_not_reported_as_stored(self):
        self.assertIs(self.lines.keep(lambda *a, **k: False, 7, "p", "c", "x"), False)

        def broken(*_a, **_k):
            raise OSError("disk")
        self.assertIs(self.lines.keep(broken, 7, "p", "c", "y"), False)

    def test_users_who_are_gone_are_forgotten(self):
        for uid in range(2000, 2300):
            self.lines.keep(self.write, uid, "p", "c", "x")
            self.lines.journal(uid)
        self.clock.t += dmod.DETAIL_HOUR + 1
        self.lines.keep(self.write, 1, "p", "c", "x")
        self.assertEqual(list(self.lines._users), [1])

    def test_the_journal_budget_opens_again_after_a_minute(self):
        got = [self.lines.journal(7) for _ in range(dmod.JOURNAL_LIMIT + 3)]
        self.assertEqual(got, ["yes"] * dmod.JOURNAL_LIMIT + ["last", "no", "no"])
        self.assertEqual(self.lines.journal(8), "yes")
        self.clock.t += dmod.DETAIL_WINDOW
        self.assertEqual(self.lines.journal(7), "yes")


# --------------------------------------------------------------------------- #
# rv2-7: secrets in a line a user hands in. The net itself is guard.scrub_detail (the license
# writer's file); this is the proof, through the service, that none of them reaches the log.
# --------------------------------------------------------------------------- #

SECRETS = ("hunter2", "tok_ABCDEFGH12345678", "zzzzzzzzzzzzzzzz", "AKIAIOSFODNN7EXAMPLE",
           "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "opensesame", "ABCDEFGHIJKLMNOPQRSTUV123", "abcd1234",
           "s3ss10n-value", "correct horse battery", "gr4nt-value", "v3rifier-value", "AIzaSyA1234567890abcdefghijklmnopqrstuv",
           "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", "ABCDE FGHIJ KLMNP QRSTU VWXY2", "ABCDE_FGHIJ_KLMNP_QRSTU_VWXY2",
           "ABCDE\u2014FGHIJ\u2014KLMNP\u2014QRSTU\u2014VWXY2", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig",
           "654321", "basic-cred-value", "xoxb-1234567890-abcdefghij")
LEAKY_LINES = (
    'password: hunter2 {"cloud_token": "tok_ABCDEFGH12345678"} X-Api-Key: zzzzzzzzzzzzzzzz AKIAIOSFODNN7EXAMPLE '
    'ghp_abcdefghijklmnopqrstuvwxyz0123456789 passphrase=opensesame',
    "the key ABCDEFGHIJKLMNOPQRSTUV123 was typed without dashes",
    "SPECTRANOX_SECRET=abcd1234 was in the environment",
    "Cookie: session=s3ss10n-value; theme=dark",
    "nmcli dev wifi connect Home password 'correct horse battery' failed",
    'reply {"grant": "gr4nt-value", "verifier": "v3rifier-value", "code": "654321"}',
    "api_key: 'AIzaSyA1234567890abcdefghijklmnopqrstuv'",
    "-----BEGIN PRIVATE KEY----- MIIEvQIBADANBgkqhkiG9w0BAQEFAASC -----END PRIVATE KEY----- after",
    "typed as ABCDE FGHIJ KLMNP QRSTU VWXY2 and ABCDE_FGHIJ_KLMNP_QRSTU_VWXY2 and "
    "ABCDE\u2014FGHIJ\u2014KLMNP\u2014QRSTU\u2014VWXY2",
    "Authorization: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig",
    "Proxy-Authorization: Basic basic-cred-value and slack xoxb-1234567890-abcdefghij",
)


class Scrub(AsUser):

    def test_secrets_in_the_shapes_the_review_found_are_taken_out(self):
        for text in LEAKY_LINES:
            with self.subTest(text=text[:50]):
                out = dmod.user_detail(text)
                for secret in SECRETS:
                    self.assertNotIn(secret, out)
        self.assertEqual(dmod.user_detail("a\u202eb\ufeffc\u200bd"), "abcd")      # no hidden direction marks

    def test_what_the_log_is_for_stays_readable(self):
        kept = ("OSError: [Errno 28] No space left on device: '/var/lib/spectranox/settings/ai.json'",
                "GET https://updates.spectranox.example/stable/latest.json: HTTP 503",
                "the tokenizer could not be loaded", "the password could not be read",
                "5 lines were left out: over this user's limit", "the code offline was answered 3 times")
        for text in kept:
            self.assertEqual(dmod.user_detail(text), text)

    def test_a_handed_in_line_reaches_the_log_without_them(self):
        for n, text in enumerate(LEAKY_LINES):
            self.assertTrue(self.ask("detail.log", {"part": "settings", "code": f"c{n}", "detail": text})["ok"])
        log = self.details.text()
        self.assertEqual(len(self.details.lines()), len(LEAKY_LINES))
        for secret in SECRETS:
            self.assertNotIn(secret, log)
        self.assertNotIn(SECRETS[0], self.err.getvalue())


# --------------------------------------------------------------------------- #
# rv2-2: no address, checksum, signature or fingerprint for a user on the socket
# --------------------------------------------------------------------------- #

HIDDEN = ("vendor-internal", "SECRETSIG123", "LINKTOKEN", "a" * 64, "b" * 64, "QUJD", "U0lH", "INNER-SYSTEM-TEXT",
          "{{ .Prompt }}", KH)


def leaky_state():
    st = hub.load_state()
    st["links"] = {"model-spectranox-4b": ["https://cdn.vendor-internal.example/p/abc?token=LINKTOKEN"],
                   "gateway": ["https://gw.vendor-internal.example"]}
    st["catalog"] = {"rev": 3, "models": {"spectranox-4b": {
        "title": "Spectranox 4B", "tier": "4b", "version": "1.2.0", "system": "INNER-SYSTEM-TEXT",
        "template": "{{ .Prompt }}",
        "files": [{"role": "weights", "name": "m.gguf", "size": 5, "sha256": "b" * 64, "sig": "U0lH",
                   "urls": ["https://dl.vendor-internal.example/models/m.gguf?X-Sig=SECRETSIG123"]}]}}}
    st["releases"] = {"stable": {"version": "9.9.9", "notes": "Faster.", "sha256": "a" * 64, "sig": "QUJD",
                                 "urls": ["https://dl.vendor-internal.example/os.tar"]}}
    st["license"]["key_hash"] = KH
    st["config"] = {"endpoints": {"cloud": ["https://gw.vendor-internal.example"]}, "poll_interval_sec": 900}
    return st


class NoInsidesOnTheSocket(AsUser):

    def test_the_plan_of_a_model_says_whether_and_how_large_never_from_where(self):
        plan = {"ok": False, "problems": [models.Problem(code="not_confirmed")], "codes": ["not_confirmed"],
                "code": "not_confirmed", "reason": models.REASONS["not_confirmed"],
                "model": {"id": "spectranox-4b", "title": "Spectranox 4B", "tier": "4b", "version": "1.2.0",
                          "system": "INNER-SYSTEM-TEXT", "template": "{{ .Prompt }}", "ollama_name": "x:1",
                          "files": [{"role": "weights", "sha256": "a" * 64}]},
                "file": {"name": "m.gguf", "size": 4096, "sha256": "a" * 64, "sig": "QUJD",
                         "urls": ["https://dl.vendor-internal.example/models/m.gguf?X-Sig=SECRETSIG123"]},
                "urls": ["https://dl.vendor-internal.example/models/m.gguf?X-Sig=SECRETSIG123"],
                "need_mb": 9, "free_mb": 100, "have_blob": False}
        for uid in (USER, 0):                    # the plan is never needed outside the service: also not for root
            with self.subTest(uid=uid), mock.patch.object(models, "plan", return_value=plan):
                reply = self.ask("models.plan", {"id": "spectranox-4b"}, uid=uid)
            self.assertTrue(reply["ok"])
            result = reply["result"]
            self.assertEqual(result, {"ok": False, "problems": [models.REASONS["not_confirmed"]],
                                      "codes": ["not_confirmed"], "code": "not_confirmed",
                                      "reason": models.REASONS["not_confirmed"], "need_mb": 9, "free_mb": 100,
                                      "have_blob": False,
                                      "model": {"id": "spectranox-4b", "title": "Spectranox 4B", "tier": "4b",
                                                "version": "1.2.0", "size": 4096}})
            assert_answer_plain(result, allow=("spectranox-4b",))      # every text in it, at any depth
            for piece in HIDDEN:
                self.assertNotIn(piece, json.dumps(reply))

    def test_the_real_plan_of_a_model_that_is_not_listed_is_plain_all_through(self):
        reply = self.ask("models.plan", {"id": "spectranox-4b"})
        self.assertEqual(reply["result"]["code"], "no_list")
        assert_answer_plain(reply["result"])
        self.assertEqual(set(reply["result"]) - set(models.PLAN_SHOWN), {"model"})

    def test_the_state_goes_to_a_user_without_links_checksums_signatures_and_the_fingerprint(self):
        st = leaky_state()
        with mock.patch.object(hub, "load_state", side_effect=lambda: json.loads(json.dumps(st))):
            user = self.ask("state")["result"]
            root = self.ask("state", uid=0)["result"]
        text = json.dumps(user)
        for piece in HIDDEN:
            self.assertNotIn(piece, text)
        self.assertEqual(user["links"], {})
        self.assertEqual(user["license"]["key_hash"], "")
        self.assertNotIn("endpoints", user["config"])
        # what a program of the user may want to show is still there
        model = user["catalog"]["models"]["spectranox-4b"]
        self.assertEqual((model["title"], model["tier"], model["version"]), ("Spectranox 4B", "4b", "1.2.0"))
        self.assertEqual(model["files"], [{"role": "weights", "name": "m.gguf", "size": 5}])
        self.assertEqual(user["releases"], {"stable": {"version": "9.9.9", "notes": "Faster."}})
        self.assertEqual(user["config"]["poll_interval_sec"], 900)
        self.assertEqual(user["license"]["status"], st["license"]["status"])
        # root gets the whole record, and with it whether the OS has an administrator
        self.assertIs(root["entitlements"].pop("admin"), False)
        self.assertEqual(root, json.loads(json.dumps(st)))

    def test_the_view_for_users_never_changes_the_state_it_was_made_from(self):
        st = leaky_state()
        before = json.dumps(st, sort_keys=True)
        dmod.state_for_users(st)
        self.assertEqual(json.dumps(st, sort_keys=True), before)
        self.assertEqual(dmod.state_for_users(None)["links"], {})
        self.assertEqual(dmod.state_for_users({"catalog": "x", "releases": [1], "license": 5, "config": None})["links"],
                         {})


# --------------------------------------------------------------------------- #
# rv2-4: the sync sentences are true
# --------------------------------------------------------------------------- #

class Sync(base.SandboxCase):

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)

    def run_main(self, *argv, root=True):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(dmod, "_is_root", return_value=root):
            rc = dmod.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_without_the_service_a_user_is_told_that_the_service_is_not_running(self):
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}}})
        asked = mock.Mock(side_effect=AssertionError("a user without rights must not start a sync alone"))
        with mock.patch.object(hub, "sync_once", asked):
            rc, out, err = self.run_main("sync", root=False)
        self.assertEqual((rc, out.splitlines(), err), (1, ["Sync: did not work. " + hub.MSG_SERVICE_DOWN], ""))
        asked.assert_not_called()
        self.assertNotIn("disk", out)
        assert_plain(out.strip(), where="the line on the terminal")
        # root can still do it alone
        rc, out, _err = self.run_main("sync", root=True)
        self.assertEqual((rc, out.splitlines()[0]), (0, "Sync: done."))

    def test_only_a_full_disk_gets_the_advice_to_free_disk_space(self):
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}}})
        cases = ((errno.ENOSPC, "disk_full", hub.MSG_DISK_FULL), (errno.EDQUOT, "disk_full", hub.MSG_DISK_FULL),
                 (errno.EACCES, "not_saved", hub.MSG_NOT_SAVED), (errno.EROFS, "not_saved", hub.MSG_NOT_SAVED),
                 (errno.EIO, "not_saved", hub.MSG_NOT_SAVED))
        for number, code, sentence in cases:
            with self.subTest(errno=errno.errorcode[number]):
                failure = OSError(number, os.strerror(number), "/var/lib/spectranox/control/public.json")
                with mock.patch.object(hub, "apply_public", side_effect=failure):
                    res = hub.sync_once()
                self.assertEqual((res["ok"], res["codes"], res["errors"]), (False, [code], [sentence]))
                assert_plain(sentence, sentence=True)
                self.assertEqual("disk" in sentence, code == "disk_full")
                self.assertIn(f" control {code} sync: the public answer could not be stored", self.details.text())
        self.assertNotIn("disk", hub.MSG_NOT_SAVED)
        self.assertIn("Restart the computer", hub.MSG_NOT_SAVED)

    def test_an_answer_of_the_wrong_shape_is_not_a_sync_that_is_done(self):
        for tree in ([1, 2, 3], "a text", 7):
            with self.subTest(tree=tree):
                self.use_db({"spectranox": {"public": tree}})
                res = hub.sync_once()
                self.assertEqual((res["ok"], res["online"], res["codes"], res["errors"]),
                                 (False, True, ["server_problem"], [hub.MSG_SERVER]))
                rc, out, _err = self.run_main("sync")
                self.assertEqual((rc, out.splitlines()[0], out.splitlines()[-1]),
                                 (1, "Sync: did not work.", "Problem: " + hub.MSG_SERVER))
        self.assertIn("the public answer is not an object but list", self.details.text())

    def test_no_answer_at_all_from_the_database_is_not_done_either(self):
        self.use_db({})                                               # nothing is published: the answer is empty
        res = hub.sync_once()
        self.assertEqual((res["ok"], res["codes"]), (False, ["server_problem"]))


# --------------------------------------------------------------------------- #
# rv2-5: a refused request, by the kind of AI server
# --------------------------------------------------------------------------- #

class Refused(unittest.TestCase):
    BACKENDS = {
        "cloud": {"provider": "spectranox", "route": "spectranox", "local": False},
        "openai": {"provider": "openai", "route": "openai", "local": False},
        "anthropic": {"provider": "anthropic", "route": "anthropic", "local": False},
        "custom": {"provider": "custom", "route": "openai", "local": False},
        "local": {"provider": "local_server", "route": "ollama", "local": True},
        "builtin": {"provider": "builtin", "route": "ollama", "local": True},
    }

    def test_only_spectranox_cloud_is_told_about_the_license_the_device_and_the_plan(self):
        exc = providers.ProviderError("blocked", "HTTP 403 Forbidden", status=403)
        texts = {name: providers.error_text(exc, backend) for name, backend in self.BACKENDS.items()}
        for name, text in texts.items():
            with self.subTest(backend=name):
                assert_plain(text, sentence=True)
                self.assertEqual(text.count(". "), 0, text)           # one sentence
                for word in ("license", "device", "plan"):
                    self.assertEqual(word in text, name == "cloud", (word, text))
        for name in ("openai", "anthropic", "custom"):
            self.assertIn("API key", texts[name])
        for name in ("local", "builtin"):                            # these servers have no key to check
            self.assertNotIn("API key", texts[name])
        self.assertIn("this computer", texts["builtin"])


# --------------------------------------------------------------------------- #
# rv2-6: download jobs are bounded
# --------------------------------------------------------------------------- #

class Downloads(AsUser):

    def jobs_folder(self):
        return os.path.join(str(hub.MODELS_STATE_DIR), "jobs")

    def test_a_name_that_is_not_in_the_list_of_models_never_becomes_a_job(self):
        for n in range(60):
            reply = self.ask("models.download", {"id": f"m-{n}"})
            self.assertEqual((reply["ok"], reply["code"], reply["error"]),
                             (False, "no_list", models.REASONS["no_list"]))
        with mock.patch.object(hub, "catalog", return_value={"rev": 1, "models": {"spectranox-4b": {}}}):
            for n in range(60):
                reply = self.ask("models.download", {"id": f"m-{n}"})
                self.assertEqual((reply["code"], reply["error"]), ("unknown_model", models.REASONS["unknown_model"]))
        assert_answer_plain(reply, text_keys=("error",))
        self.assertIsNone(self.daemon._jobs)                          # nothing in the service's memory
        self.assertFalse(os.path.exists(self.jobs_folder()))          # nothing on the disk
        self.assertEqual(self.ask("models.jobs")["result"], [])
        self.assertEqual(self.details.lines(), [])                    # and not a line in the log
        self.assertEqual(self.journal(), [])

    def test_each_user_may_start_a_bounded_number_of_downloads_a_minute(self):
        fake = mock.Mock()
        fake.start.side_effect = lambda mid: "0123456789abcdef"
        self.daemon._jobs = fake
        with mock.patch.object(models, "not_offered", return_value=None):
            codes = [self.ask("models.download", {"id": "spectranox-4b"}).get("code")
                     for _ in range(dmod.DOWNLOAD_LIMIT + 3)]
            self.assertEqual(codes, [None] * dmod.DOWNLOAD_LIMIT + ["rate"] * 3)
            over = self.ask("models.download", {"id": "spectranox-4b"})
            self.assertEqual(over["error"], dmod.MSG_DOWNLOAD_RATE)
            assert_answer_plain(over, text_keys=("error",))
            self.assertEqual(fake.start.call_count, dmod.DOWNLOAD_LIMIT)
            self.assertTrue(self.ask("models.download", {"id": "spectranox-4b"}, uid=OTHER)["ok"])
            self.clock.t += dmod.DOWNLOAD_WINDOW + 1
            self.assertTrue(self.ask("models.download", {"id": "spectranox-4b"})["ok"])

    def test_finished_jobs_are_forgotten_beyond_the_number_kept_on_the_disk_and_in_memory(self):
        refused = {"ok": False, "problems": [], "code": "paused", "reason": models.REASONS["paused"]}
        with mock.patch.object(models, "plan", return_value=refused):
            jobs = models.Jobs()
            ids = [jobs.start(f"model-{n}") for n in range(models.JOBS_KEPT + 25)]
            self.assertTrue(base.wait_for(lambda: all(jobs.get(j).get("stage") in ("failed", None) for j in ids)
                                          and jobs._worker is None, 30))
        self.assertLessEqual(len(jobs._jobs), models.JOBS_KEPT)
        self.assertLessEqual(len(jobs._events), models.JOBS_KEPT)
        self.assertEqual(len(os.listdir(self.jobs_folder())), models.JOBS_KEPT)
        listed = jobs.list()
        self.assertEqual(len(listed), models.JOBS_KEPT)
        self.assertEqual({j["id"] for j in listed}, set(ids[-models.JOBS_KEPT:]))   # the newest are the ones kept
        self.assertEqual(jobs.get(ids[0]), {})

    def test_a_job_record_names_no_process_and_no_start_of_the_computer(self):
        with mock.patch.object(models, "plan", return_value={"ok": False, "code": "paused", "reason": "x"}):
            jobs = models.Jobs()
            jid = jobs.start("spectranox-4b")
            self.assertTrue(base.wait_for(lambda: jobs.get(jid).get("stage") == "failed"))
        path = os.path.join(self.jobs_folder(), jid + ".json")
        with open(path, encoding="utf-8") as fh:
            record = json.load(fh)
        self.assertNotIn("pid", record)
        self.assertNotIn("boot", record)
        self.assertNotRegex(json.dumps(record), r'[:,] "?%d"?[,}]' % os.getpid())
        self.assertNotIn("pid", jobs.get(jid))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)        # every user may follow a download
        owner = os.path.join(str(hub.MODELS_STATE_DIR), "jobs-owner.json")
        self.assertEqual(os.stat(owner).st_mode & 0o777, 0o600)       # who runs it is for root
        with open(owner, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["pid"], os.getpid())

    def write_job(self, jid, **more):
        os.makedirs(self.jobs_folder(), exist_ok=True)
        job = {"id": jid, "model_id": "spectranox-4b", "stage": "downloading", "started": "2026-12-24T00:00:00Z",
               "updated": "2026-12-24T00:00:00Z", "code": "", "error": ""}
        job.update(more)
        hub.write_json(os.path.join(self.jobs_folder(), jid + ".json"), job)

    def stage_of(self, jid):
        with open(os.path.join(self.jobs_folder(), jid + ".json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_a_job_whose_process_is_gone_is_still_found_and_ended_after_a_restart(self):
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        owner = os.path.join(str(hub.MODELS_STATE_DIR), "jobs-owner.json")
        # today's records: the process is named in the root-only file
        self.write_job("a" * 16)
        hub.write_json(owner, {"pid": dead.pid, "boot": models._boot_id()}, mode=0o600)
        models.Jobs()
        self.assertEqual((self.stage_of("a" * 16)["stage"], self.stage_of("a" * 16)["code"]),
                         ("failed", "interrupted"))
        # ... a job of a process that is alive is left alone
        self.write_job("b" * 16)
        hub.write_json(owner, {"pid": os.getpid(), "boot": models._boot_id()}, mode=0o600)
        models.Jobs()
        self.assertEqual(self.stage_of("b" * 16)["stage"], "downloading")
        # ... a record of the older version names its process itself: it is read once more and cleaned
        self.write_job("c" * 16, pid=dead.pid, boot=models._boot_id())
        jobs = models.Jobs()
        record = self.stage_of("c" * 16)
        self.assertEqual((record["stage"], record["code"]), ("failed", "interrupted"))
        self.assertNotIn("pid", record)
        self.assertNotIn("boot", record)
        self.write_job("d" * 16, stage="done", pid=4242, boot="8e292f12")
        self.assertNotIn("pid", jobs.get("d" * 16))
        self.assertFalse([j for j in jobs.list() if "pid" in j or "boot" in j])

    def test_a_process_that_may_not_read_who_runs_the_jobs_ends_none_of_them(self):
        self.write_job("e" * 16)
        with mock.patch.object(models.Jobs, "_owner", return_value=None):
            models.Jobs()
        self.assertEqual(self.stage_of("e" * 16)["stage"], "downloading")


# --------------------------------------------------------------------------- #
# rv2-9: the license in everyday words
# --------------------------------------------------------------------------- #

class LicenseWords(base.SandboxCase):

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = aicli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def license_line(self, out):
        return [line for line in out.splitlines() if line.startswith("License: ")]

    def test_the_status_never_prints_the_inner_word_for_the_state_of_the_license(self):
        self.assertEqual(aicli.LICENSE_WORDS, dmod._LICENSE_WORDS)     # the same words as spectranox-control
        real = hub.entitlements
        for status, words in sorted(dmod._LICENSE_WORDS.items()):
            with self.subTest(status=status):
                ent = dict(real(), status=status, edition_label="Free Edition", max_tier="4b")
                with mock.patch.object(hub, "entitlements", return_value=ent):
                    rc, out, _err = self.run_cli("status")
                self.assertEqual(rc, 0)
                self.assertEqual(self.license_line(out), [f"License: {words}, Free Edition, models up to 4B"])
                if status != "active":
                    self.assertNotIn(status, self.license_line(out)[0])
                if status in ("unlicensed", "stale"):                 # words nobody uses in everyday talk
                    self.assertNotIn(status, out)
        # the two commands say the same about the same computer
        rc, out, _err = self.run_cli("status")
        ctl = io.StringIO()
        with contextlib.redirect_stdout(ctl):
            dmod.main(["status"])
        self.assertTrue(self.license_line(out)[0].startswith("License: not activated"))
        self.assertIn("License: not activated", ctl.getvalue())
        self.assertNotIn("unlicensed", out + ctl.getvalue())


# --------------------------------------------------------------------------- #
# The real service as its own process, flooded by a second user
# --------------------------------------------------------------------------- #

FLOOD = r'''
import json, socket, sys
path = sys.argv[1]

def ask(line):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(30)
        s.connect(path)
        s.sendall(line)
        buf = b""
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    return json.loads(buf.split(b"\n", 1)[0]) if buf.strip() else {}

codes = {}
def count(reply):
    code = reply.get("code") or ("ok" if reply.get("ok") else "none")
    codes[code] = codes.get(code, 0) + 1

for n in range(1000):          # the request that used to empty the log
    count(ask(b'{"op":"policy.check","args":{"targets":["\\ud800"]}}\n'))
for n in range(150):           # requests that make the service write a line (nothing answers its database)
    count(ask(b'{"op":"sync","args":{}}\n'))
for n in range(300):           # hand-off lines, each 2,000 characters (8,000 bytes as they arrive)

    count(ask(json.dumps({"op": "detail.log", "args": {"part": "flood", "code": "flood",
                                                       "detail": "%04d " % n + "\U0001F600" * 1995}}).encode() + b"\n"))
for n in range(200):           # names of models that do not exist
    count(ask(json.dumps({"op": "models.download", "args": {"id": "m-%d" % n}}).encode() + b"\n"))
print(json.dumps(codes, sort_keys=True))
'''


@unittest.skipUnless(base.HAS_UNIX and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "needs root (the service) and a second user")
class RealServiceFlood(unittest.TestCase):

    def test_a_second_user_cannot_empty_the_root_only_log_or_fill_the_journal_and_the_jobs_folder(self):
        work = tempfile.mkdtemp(prefix="control-flood-")
        self.addCleanup(shutil.rmtree, work, True)
        os.chmod(work, 0o755)
        dead = f"http://127.0.0.1:{closed_port()}"
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1", "HOME": work,
               "SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:9", "SPECTRANOX_FIREBASE_URL": dead,
               "SPECTRANOX_DETAIL_LOG_DIR": os.path.join(work, "detail")}
        for name, sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                          ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                          ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                          ("SPECTRANOX_CONTROL_RUN", "run")):
            env[name] = os.path.join(work, sub)
            os.makedirs(env[name], mode=0o755)
        env["SPECTRANOX_GUARD_CONFIG"] = os.path.join(work, "getc", "guard.json")
        with open(env["SPECTRANOX_GUARD_CONFIG"], "w", encoding="utf-8") as fh:
            json.dump({"firebase_db_url": dead, "update_url": ""}, fh)
        journal_path = os.path.join(work, "journal.txt")
        with open(journal_path, "wb") as journal_file:
            service = subprocess.Popen([sys.executable, base.DAEMON_PATH, "watch"], env=env,
                                       stdout=subprocess.DEVNULL, stderr=journal_file)

        def stop():
            if service.poll() is None:
                service.terminate()
                try:
                    service.wait(10)
                except subprocess.TimeoutExpired:
                    service.kill()
        self.addCleanup(stop)
        sock = os.path.join(work, "run", "control.sock")
        log = os.path.join(work, "detail", "detail.log")
        self.assertTrue(base.wait_for(lambda: os.path.exists(sock), 15), "the service did not start")

        def read(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    return fh.read()
            except OSError:
                return ""
        # The service's own fault record: nothing answers at its database, and it says so.
        self.assertTrue(base.wait_for(lambda: " control " in read(log), 30), "the service wrote no line of its own")
        own = [line for line in read(log).splitlines() if "[from" not in line]
        self.assertTrue(own)
        evidence = own[0]

        started = time.monotonic()
        user = subprocess.run([sys.executable, "-c", FLOOD, sock], env=env, user=65534, group=65534,
                              extra_groups=[], capture_output=True, text=True, timeout=600)
        took = time.monotonic() - started
        self.assertEqual((user.returncode, user.stderr), (0, ""))
        codes = json.loads(user.stdout)
        self.assertEqual(codes.get("bad_args"), 1000, codes)          # the half character pair: refused
        self.assertEqual(codes.get("no_list"), 200, codes)            # no job for a name nobody offers
        self.assertGreater(codes.get("rate", 0), 250, codes)          # the hand-off is over its byte budget
        stop()

        text = read(log)
        self.assertIn(evidence, text, "root's own line was pushed out")
        self.assertFalse(os.path.exists(log + ".1"), "the log was filled until it was turned over")
        lines = text.splitlines()
        marked = [line for line in lines if "[from " in line]
        # at most the budget of one user for the time the flood took (it runs well under two minutes)
        windows = int(took // dmod.DETAIL_WINDOW) + 1
        self.assertLessEqual(len(marked), windows * dmod.DETAIL_LIMIT + 10, len(marked))
        self.assertLessEqual(sum(len(detail_of(line).encode()) for line in marked), windows * dmod.DETAIL_BYTES)
        self.assertLess(os.path.getsize(log), 256 * 1024)
        for line in marked:
            self.assertRegex(line, r"\[from (?:request-of-)?uid:65534\] ")
        self.assertTrue([line for line in marked if "[from request-of-uid:65534] GET http://127.0.0.1:" in line],
                        "a line the user's request caused is not marked with the user")
        self.assertFalse([line for line in lines if "[from" not in line and "flood" in line])
        self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)
        # the journal: the flood left a bounded number of lines there
        journal = read(journal_path).splitlines()
        self.assertLess(len(journal), 200, len(journal))
        self.assertNotIn("Traceback", "\n".join(journal))
        # no job record, readable by everybody, for a name that is not a model
        self.assertFalse(os.path.exists(os.path.join(work, "var", "models", "jobs")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
