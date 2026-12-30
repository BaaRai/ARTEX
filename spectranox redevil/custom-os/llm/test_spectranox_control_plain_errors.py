#!/usr/bin/env python3
"""No message of the control service, its library, the model manager, the AI settings, the
AI providers, the hardware check, the target policy or their two commands shows a person the
insides of the OS (docs/ERROR-MESSAGES.md, the owner's rule of 2026-12-24).

Every test forces a real failure (an exception with a path, an address and a status in it, a
refused connection, a web page instead of JSON, a full disk, a missing part, a bad signature)
and then looks at what a person would see: the answer on the service's socket, the file every
user can read, the line in the journal, the line on the terminal. That text must be plain
(plain_text_checks.assert_plain), must be true, and the detail must be in the root-only
detail log and nowhere else.
"""

import contextlib
import errno
import http.server
import importlib.util
import io
import json
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_spectranox_control_daemon as base          # noqa: E402 - its sandbox and its fake parts
import test_spectranox_models as mt                    # noqa: E402 - its mirrors and its fake AI engine
from plain_text_checks import (DetailLog, FakeTerminal, assert_answer_plain, assert_plain,  # noqa: E402
                               exception_text_uses, problems_in)

hub, guard, dmod = base.hub, base.guard, base.dmod
models, settings, providers, hardware, policy, update = (base.models, base.settings, base.providers,
                                                         base.hardware, base.policy, base.update)
KEY = base.KEY


def _load(name, filename):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


aicli = _load("spectranox_ai_cli_plain", "spectranox-ai.py")

MY_FILES = ("spectranox-control.py", "spectranox_control.py", "spectranox_models.py", "spectranox_ai_settings.py",
            "spectranox_ai_providers.py", "spectranox-ai.py", "spectranox_hardware.py", "spectranox_policy.py")

# What a forced failure carries, and what must never reach a person: a path of the OS, the
# system's own words, the kind of the exception, a server's address, a port, a status.
POISON_PATH = "/var/lib/spectranox/settings/ai.json"
POISON = ("/var/lib/spectranox", "Errno", "No space left", "OSError", "RuntimeError", "KeyError",
          "updates.spectranox.in", "10.0.0.7", "8443", "503", "Traceback", "token=abc")


def full_disk():
    return OSError(errno.ENOSPC, "No space left on device", POISON_PATH)


def nasty():
    return RuntimeError("boom at https://updates.spectranox.in/x?token=abc from 10.0.0.7:8443: "
                        "KeyError('size'), HTTP Error 503: Service Unavailable")


def raiser(make=full_disk):
    def fail(*_a, **_k):
        raise make()
    return fail


def no_poison(case, text, where=""):
    for piece in POISON:
        case.assertNotIn(piece, text, f"{where}: {piece!r} is shown")


def journal_lines(text):
    """The lines the service wrote, without the name and the level in front."""
    out = []
    for line in text.splitlines():
        if line.startswith("spectranox-control: "):
            out.append(line.split(" ", 2)[2])
    return out


# The requests of the service, each with arguments it accepts.
ARGS = {
    # The conversation page and remote control for an ordinary desktop user (24 December 2026).
    "remote.status": {}, "remote.set": {"on": True}, "chat.list": {}, "chat.create": {"title": "A talk"},
    "chat.read": {"sid": "0123456789abcdef"}, "chat.append": {"sid": "0123456789abcdef", "item": {"kind": "user", "text": "hello"}},
    "chat.state": {"sid": "0123456789abcdef", "state": "idle"},
    "chat.answer": {"sid": "0123456789abcdef", "ask": "01234567", "allow": False},
    "plans.get": {}, "website.open": {"to": "plans"}, "website.status": {}, "website.unlink": {},
    "ping": {}, "status": {}, "sync": {}, "state": {}, "entitlements": {}, "notices.list": {},
    "notices.ack": {"id": "n-1"}, "settings.get": {}, "settings.set": {"settings": {"mode": "offline"}},
    "settings.reset": {}, "secrets.set": {"provider": "openai", "api_key": "sk-test-1234567890"},
    "cloud.link": {"license_key": KEY}, "cloud.unlink": {}, "ai.backend": {}, "ai.test": {}, "ai.models": {},
    "hardware": {}, "tiers": {}, "models.installed": {}, "models.plan": {"id": "spx-4b"},
    "models.download": {"id": "spx-4b"}, "models.cancel": {"job": "0123456789abcdef"}, "models.jobs": {},
    "models.remove": {"id": "spx-4b"}, "models.use": {"id": "spx-4b"}, "update.check": {}, "update.apply": {},
    "license.activate": {"license_key": KEY}, "policy.get": {}, "policy.check": {"targets": ["a.example"]},
    "tools.status": {"tool": "run_nmap"},
    "telemetry.error": {"component": "x", "message": "m"}, "telemetry.violation": {"target": "a.example"},
    "feedback.send": {"text": "hello"}, "credits.prices": {}, "credits.spend": {"kind": "tools", "item": "run_nmap"},
    "detail.log": {"part": "settings", "code": "failed", "detail": "a line"},
}
JUNK = {"id": 5, "settings": "x", "provider": 7, "api_key": [], "license_key": {}, "job": 1, "targets": "x",
        "text": 3, "kind": [], "item": {}, "part": 1, "code": 2, "detail": 4, "record": "x", "where": "x",
        "context": "x", "unread": "yes", "target": 9, "category": 1, "rating": "five", "contact": 2,
        "tool": 7}


class Service(base.ServerCase):
    """The answers of the root service: they go to every local user."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)
        self.err = io.StringIO()
        p = mock.patch.object(sys, "stderr", self.err)          # the journal
        p.start()
        self.addCleanup(p.stop)

    def ask(self, op, args=None):
        """The raw answer, as any program on the machine gets it."""
        line = json.dumps({"op": op, "args": ARGS[op] if args is None else args}).encode() + b"\n"
        return self.raw(line, timeout=30.0)

    def check_failure(self, reply, where):
        self.assertIs(reply.get("ok"), False, where)
        assert_answer_plain(reply, text_keys=("error",))
        no_poison(self, json.dumps(reply), where)

    # -- every request ---------------------------------------------------------------------- #

    def test_the_table_of_requests_is_complete(self):
        self.assertEqual(set(ARGS), set(self.daemon.ops))

    def test_an_exception_in_every_operation_gives_one_fixed_plain_sentence(self):
        for op in sorted(self.daemon.ops):
            for make in (full_disk, nasty):
                with self.subTest(op=op, failure=make.__name__):
                    self.details.clear()
                    self.err.seek(0)
                    self.err.truncate()
                    with mock.patch.dict(self.daemon.ops, {op: raiser(make)}):
                        reply = self.ask(op)
                    self.assertEqual(reply, {"ok": False, "code": "internal", "error": dmod.MSG_FAILED})
                    self.check_failure(reply, op)
                    # root finds the request and the exception in the detail log ...
                    log = self.details.text()
                    self.assertIn(f"the {op} request", log)
                    self.assertIn("No space left on device" if make is full_disk else "KeyError('size')", log)
                    self.assertNotIn("token=abc", log)                # ... with secrets taken out
                    # ... and the journal, which the desktop user can read, holds a plain line
                    lines = journal_lines(self.err.getvalue())
                    self.assertIn("a request did not work (internal)", lines)
                    for line in lines:
                        no_poison(self, line, f"journal after {op}")
                        self.assertNotIn(op, line.split()) if "." in op else None

    def test_every_real_operation_with_broken_parts_answers_plainly(self):
        """The real code of every request, while everything it uses fails with an error that
        carries a path, an address and a status."""
        broken = [(hub, n) for n in ("read_json", "load_state", "entitlements", "notices", "ack_notice",
                                     "unread_count", "sync_once", "scope_policy", "price_of", "prices",
                                     "send_feedback", "queue_error_record", "rebuild_state", "deep_merge")]
        broken += [(settings, n) for n in ("load_settings", "save_settings", "resolve_backend", "set_secret",
                                           "link_cloud", "unlink_cloud", "reset_settings", "tiers_view",
                                           "detect_hardware", "secret_status", "describe")]
        broken += [(models, n) for n in ("installed", "plan", "remove", "Jobs")]
        broken += [(update, "check"), (guard, "activate_license")]
        with contextlib.ExitStack() as stack:
            for i, (mod, name) in enumerate(broken):
                stack.enter_context(mock.patch.object(mod, name, raiser(full_disk if i % 2 else nasty)))
            stack.enter_context(mock.patch.object(self.daemon, "runner", raiser(nasty)))
            failed = []
            for op in sorted(self.daemon.ops):
                with self.subTest(op=op):
                    reply = self.ask(op)
                    no_poison(self, json.dumps(reply), op)
                    if reply.get("ok") is not True:
                        failed.append(op)
                        self.check_failure(reply, op)
        self.assertGreaterEqual(len(failed), 30, failed)         # the failures really were forced
        self.assertIn("No space left on device", self.details.text())
        for line in journal_lines(self.err.getvalue()):
            no_poison(self, line, "journal")

    def test_refused_arguments_never_name_a_field_of_the_request(self):
        with mock.patch.object(update, "check", return_value={"available": False, "code": "up_to_date",
                                                              "reason": "Spectranox OS is up to date."}):
            for op in sorted(self.daemon.ops):
                with self.subTest(op=op):
                    reply = self.ask(op, dict(JUNK))
                    if reply.get("ok") is True:
                        continue
                    self.check_failure(reply, op)
                    if reply["code"] == "bad_args":
                        # ("settings", "targets" and "text" are also everyday words; the names
                        # that are only names of fields must not be in the sentence.)
                        for name in ("id", "api_key", "license_key", "job", "kind", "item", "part", "code",
                                     "detail", "record", "where", "context", "unread"):
                            self.assertNotIn(name, reply["error"].replace(".", " ").split(), reply)

    def test_an_unknown_request_is_not_echoed_back(self):
        reply = self.ask("no.such.op", {})
        self.assertEqual(reply, {"ok": False, "code": "unknown_op", "error": dmod.REASONS["unknown_op"]})
        assert_answer_plain(reply, text_keys=("error",))
        for bad in (b"this is not json\n", b'["ping"]\n', b'{"args": {}}\n', b'{"op": "ping", "args": []}\n'):
            reply = self.raw(bad)
            self.assertEqual((reply["code"], reply["error"]), ("bad_args", dmod.MSG_REQUEST))

    def test_a_user_who_may_not_use_the_service_gets_a_plain_refusal(self):
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (4242, 33, 33)):
            reply = self.ask("ping")
        self.assertEqual((reply["code"], reply["error"]), ("denied", dmod.REASONS["denied"]))
        assert_answer_plain(reply, text_keys=("error",))

    def test_a_request_that_takes_too_long_is_told_plainly_and_the_journal_names_no_request(self):
        finished = threading.Event()

        def slow(*_a, **_k):
            time.sleep(1.0)
            finished.set()
            return {}
        with mock.patch.object(dmod, "OP_TIMEOUT", 0.3), mock.patch.dict(self.daemon.ops, {"settings.get": slow}):
            reply = self.ask("settings.get")
            self.assertFalse(finished.is_set())
            self.assertEqual(reply, {"ok": False, "code": "timeout", "error": dmod.REASONS["timeout"]})
            assert_answer_plain(reply, text_keys=("error",))
            # The request is NOT stopped: it finishes after the answer went out. So neither the
            # sentence nor the journal may say "stopped", and the sentence must not tell the
            # person to do it again at once (the change may be made a moment later).
            self.assertTrue(finished.wait(5), "the request went on, as the sentence says it may")
        for text in (reply["error"], self.err.getvalue()):
            self.assertNotIn("stopped", text)
        self.assertIn("It may still finish", reply["error"])
        self.assertIn("look again before you try again", reply["error"])
        self.assertEqual(journal_lines(self.err.getvalue()), ["a request is taking too long (timeout)"])
        self.assertNotIn("settings.get", self.err.getvalue())
        self.assertIn("the settings.get request did not finish", self.details.text())

    # -- wrong meanings ----------------------------------------------------------------------- #

    def test_a_missing_part_is_not_told_as_the_service_not_running(self):
        """"unavailable" means "the service is not running" to Settings and the commands. A part
        that is missing while the service runs has a code and a sentence of its own."""
        with mock.patch.object(dmod, "_optional", return_value=None):
            for op in ("settings.get", "update.check", "models.installed", "ai.models", "hardware"):
                with self.subTest(op=op):
                    reply = self.ask(op)
                    self.assertEqual(reply, {"ok": False, "code": "part_missing",
                                             "error": dmod.REASONS["part_missing"]})
                    assert_answer_plain(reply, text_keys=("error",))
        self.assertNotIn("module", json.dumps(reply))
        self.assertIn("spectranox_ai_settings", self.details.text())      # which part: for root

    def test_a_slow_ai_provider_is_told_as_the_provider_and_the_plain_sentence_is_kept(self):
        backend = {"ok": True, "route": "openai", "provider": "openai", "base_url": "https://api.example.test/v1",
                   "model": "m", "local": False, "headers": {"Authorization": "Bearer sk-live-1234567890abcdef"},
                   "options": {}, "label": "OpenAI: m"}
        slow = providers.ProviderError("timeout", "The server did not answer within 10 seconds.")
        with mock.patch.object(settings, "resolve_backend", return_value=backend), \
                mock.patch.object(providers, "list_models", side_effect=slow):
            reply = self.ask("ai.models")
        self.assertEqual(reply["code"], "timeout")                    # the provider's code ...
        self.assertEqual(reply["error"], providers.error_text(slow, backend))     # ... with ITS sentence
        self.assertIn("The AI did not answer in time", reply["error"])
        self.assertNotIn("settings service", reply["error"])
        assert_answer_plain(reply, text_keys=("error",))
        self.assertIn("listing the models (openai): The server did not answer within 10 seconds.",
                      self.details.text())
        self.assertNotIn("sk-live", self.details.text())

    def test_what_an_ai_provider_really_answered_goes_to_the_detail_log_only(self):
        backend = {"ok": True, "route": "spectranox", "provider": "spectranox", "local": False,
                   "base_url": "https://gw7.cloud.spectranox.example/v1", "model": "4b", "headers": {},
                   "options": {}, "label": "Spectranox Cloud: 4B"}
        said = providers.ProviderError("server", "HTTP 500 from Spectranox Cloud: 4B: upstream exploded",
                                       status=500, provider="spectranox")
        with mock.patch.object(settings, "resolve_backend", return_value=backend), \
                mock.patch.object(providers, "list_models", side_effect=said):
            for op in ("ai.models", "ai.test"):
                with self.subTest(op=op):
                    self.details.clear()
                    reply = self.ask(op)
                    shown = json.dumps(reply)
                    for piece in ("500", "upstream", "gw7", "spectranox.example"):
                        self.assertNotIn(piece, shown)
                    text = reply["error"] if op == "ai.models" else reply["result"]["detail"]
                    assert_plain(text, sentence=True)
                    self.assertIn("upstream exploded", self.details.text())
                    self.assertIn("HTTP 500", self.details.text())

    def test_a_refused_setting_names_the_field_as_the_page_does_and_says_nothing_was_saved(self):
        before = self.ask("settings.get")["result"]["settings"]
        reply = self.ask("settings.set", {"settings": {"offline": {"server": {"base_url": "192.168.1.20:11434"}}}})
        self.assertEqual(reply["code"], "bad_args")
        self.assertEqual(reply["error"],
                         'The server address must start with "http://" or "https://". Nothing was saved.')
        self.assertEqual(reply["arg"], "offline.server.base_url")     # for programs, not shown
        assert_answer_plain(reply, text_keys=("error",))
        self.assertNotIn("the default is used", reply["error"])       # it was untrue: nothing was saved
        self.assertNotIn("base_url", reply["error"])
        self.assertEqual(self.ask("settings.get")["result"]["settings"], before)
        long_name = self.ask("settings.set", {"settings": {"providers": {"openai": {"model": "m" * 201}}}})
        self.assertEqual(long_name["error"], "The model name is longer than 200 characters. Nothing was saved.")
        unknown = self.ask("settings.set", {"settings": {"no_such_setting": 1}})
        self.assertEqual(unknown["code"], "bad_args")
        assert_answer_plain(unknown, text_keys=("error",))
        self.assertNotIn("no_such_setting", unknown["error"])
        tested = self.ask("ai.test", {"settings": {"providers": {"custom": {"base_url": "has space"}}}})
        self.assertEqual(tested["error"], "The server address must not contain spaces.")   # a test saves nothing

    def test_a_refused_api_key_is_told_without_the_name_of_the_field(self):
        reply = self.ask("secrets.set", {"provider": "openai", "api_key": "k" * 5000})
        self.assertEqual((reply["code"], reply["error"]),
                         ("bad_args", "The API key is too long (4096 characters at most)."))
        spaced = self.ask("secrets.set", {"provider": "openai", "api_key": "sk abc"})
        self.assertEqual(spaced["code"], "bad_args")
        assert_answer_plain(spaced, text_keys=("error",))
        self.assertNotIn("api_key", spaced["error"])
        self.assertNotIn("sk abc", json.dumps(spaced))

    def test_a_model_that_was_not_removed_is_never_answered_as_removed(self):
        ollama = base.FakeOllama(["spectranox-4b:1.0"])
        self.addCleanup(ollama.stop)
        os.environ["SPECTRANOX_OLLAMA_URL"] = ollama.url
        self.write(os.path.join(str(hub.MODELS_STATE_DIR), "installed.json"),
                   {"spx-4b": {"ollama_name": "spectranox-4b:1.0", "tier": "4b", "version": "1.0"}})
        self.assertTrue(self.ask("models.use", {"id": "spx-4b"})["ok"])
        res = self.ask("models.remove", {"id": "spx-4b"})["result"]
        self.assertIs(res["ok"], False)
        self.assertEqual((res["code"], res["reason"]), ("in_use", models.REASONS["in_use"]))
        assert_answer_plain(res)
        self.assertIn("spx-4b", hub.read_json(os.path.join(str(hub.MODELS_STATE_DIR), "installed.json"), {}))
        with mock.patch.object(models, "remove", return_value=None):          # an answer that says nothing
            res = self.ask("models.remove", {"id": "spx-4b"})["result"]
        self.assertIs(res["ok"], False)
        assert_answer_plain(res)

    def test_an_update_that_could_not_be_started_shows_nothing_of_the_start_command(self):
        self.runner.results["systemctl"] = (
            1, "", "Failed to start spectranox-update.service: Unit spectranox-update.service is masked.")
        reply = self.ask("update.apply")
        self.assertEqual(reply, {"ok": False, "code": "failed", "error": dmod.MSG_UPDATE_NOT_STARTED})
        assert_answer_plain(reply, text_keys=("error",))
        self.assertIn("Unit spectranox-update.service is masked", self.details.text())
        lines = journal_lines(self.err.getvalue())
        self.assertIn("starting the updater did not work (command_failed)", lines)
        self.assertNotIn("systemctl", self.err.getvalue())
        self.assertNotIn("masked", self.err.getvalue())

    def test_install_now_with_automatic_updates_off_says_so_instead_of_started(self):
        """The unit runs the updater without --force: with automatic updates off it installs
        nothing, so "started" would be untrue."""
        with mock.patch.object(guard, "load_config", return_value={"auto_update": False}):
            reply = self.ask("update.apply")
        self.assertEqual((reply["ok"], reply["code"]), (False, "auto_off"))
        self.assertEqual(reply["error"], update.REASONS["auto_off"])
        self.assertNotIn(list(dmod.UPDATE_CMD), self.runner.argvs())
        with mock.patch.object(guard, "load_config", return_value={"auto_update": True}):
            self.assertEqual(self.ask("update.apply"), {"ok": True, "result": {"started": True}})

    def test_the_update_answer_carries_no_download_link_checksum_or_signature(self):
        answer = {"available": True, "current": "1.0.0", "latest": "1.1.0", "checked": True, "code": "available",
                  "reason": update.REASONS["available"], "source": "control",
                  "meta": {"version": "1.1.0", "notes": "Fixes.", "mandatory": True,
                           "urls": ["https://dl.spectranox.example/u.tar.zst?token=abc"], "sha256": "ab" * 32,
                           "sig": "c2ln", "bundle": "https://dl.spectranox.example/u.tar.zst"}}
        with mock.patch.object(update, "check", return_value=answer):
            res = self.ask("update.check")["result"]
        self.assertEqual(res["meta"], {"version": "1.1.0", "notes": "Fixes.", "mandatory": True})
        self.assertEqual((res["code"], res["latest"]), ("available", "1.1.0"))
        for piece in ("spectranox.example", "token=abc", "ab" * 32, "c2ln"):
            self.assertNotIn(piece, json.dumps(res))

    def test_feedback_that_could_not_be_stored_is_not_answered_as_queued(self):
        self.events.return_value = {"kind": "feedback", "spooled": None, "delivered": False,
                                    "error": "[Errno 28] No space left on device: "
                                             "'/var/lib/spectranox/guard/outbox/1.json'"}
        res = self.ask("feedback.send")["result"]
        self.assertEqual(res, {"queued": False, "code": "not_saved", "reason": hub.MSG_FEEDBACK_NOT_SAVED})
        assert_answer_plain(res)
        self.assertIn("No space left on device", self.details.text())
        self.events.return_value = {"kind": "feedback", "spooled": "x", "delivered": False}
        self.assertEqual(self.ask("feedback.send")["result"], {"queued": True})

    # -- the detail line of a program without root rights ----------------------------------------- #

    def test_a_program_without_root_rights_hands_a_detail_line_to_the_service(self):
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (4242, 1000, 1000)):
            reply = self.ask("detail.log", {"part": "settings", "code": "offline",
                                            "detail": "GET https://x.example/a?token=abc: [Errno 111] refused"})
        self.assertEqual(reply, {"ok": True, "result": {"stored": True}})
        line = self.details.lines()[-1]
        self.assertIn(" settings offline [from uid:1000] GET https://x.example/a", line)
        self.assertNotIn("token=abc", line)                           # secrets are taken out
        self.assertEqual(self.err.getvalue(), "")                     # never copied into the journal
        self.assertNotIn("refused", json.dumps(reply))

    def hand_in(self, n):
        return self.ask("detail.log", {"part": "settings", "code": "failed", "detail": f"line number {n}"})

    def test_detail_lines_are_limited_for_each_user(self):
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (1, 1000, 1000)):
            codes = [self.hand_in(n).get("code") for n in range(dmod.DETAIL_LIMIT + 3)]
            self.assertEqual(codes, [None] * dmod.DETAIL_LIMIT + ["rate"] * 3)
            over = self.hand_in(99)
            assert_answer_plain(over, text_keys=("error",))
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (2, 1001, 1001)):
            self.assertTrue(self.hand_in(0)["ok"])                   # another user is not held back
        self.assertEqual(len(self.details.lines()), dmod.DETAIL_LIMIT + 1)
        self.clock.t += dmod.DETAIL_WINDOW + 1
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (1, 1000, 1000)):
            self.assertTrue(self.hand_in(100)["ok"])                 # a minute later the user may again
        # ... and root learns that lines of this user were left out in between
        self.assertIn(" control left_out [from uid:1000] 4 lines were left out", self.details.text())

    def test_a_detail_line_must_be_text_of_a_bounded_length(self):
        for bad in ({}, {"part": "p"}, {"part": "p" * 41, "code": "c"}, {"part": "p", "code": 5},
                    {"part": "p", "code": "c", "detail": "d" * 2001}, {"part": "p", "code": "c", "detail": ["x"]}):
            with self.subTest(bad=bad):
                reply = self.ask("detail.log", bad)
                self.assertEqual(reply["code"], "bad_args")
                assert_answer_plain(reply, text_keys=("error",))
        self.assertEqual(self.details.lines(), [])


@unittest.skipUnless(base.HAS_UNIX and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "needs root (the service) and a second user")
class HandOff(unittest.TestCase):
    """The whole way of one detail line: a program of an ordinary user, the real service started
    as its own process, the log that only root can read."""

    def test_an_ordinary_users_program_gets_its_detail_into_the_root_only_log_through_the_service(self):
        import shutil
        import subprocess
        import tempfile
        work = tempfile.mkdtemp(prefix="control-handoff-")
        self.addCleanup(shutil.rmtree, work, True)
        os.chmod(work, 0o755)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1", "HOME": work,
               "SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:9",
               "SPECTRANOX_DETAIL_LOG_DIR": os.path.join(work, "detail")}
        for name, sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                          ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                          ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                          ("SPECTRANOX_CONTROL_RUN", "run")):
            env[name] = os.path.join(work, sub)
            os.makedirs(env[name], mode=0o755)
        env["SPECTRANOX_GUARD_CONFIG"] = os.path.join(work, "getc", "guard.json")
        with open(env["SPECTRANOX_GUARD_CONFIG"], "w", encoding="utf-8") as fh:
            json.dump({"firebase_db_url": "", "update_url": ""}, fh)
        service = subprocess.Popen([sys.executable, base.DAEMON_PATH, "watch"], env=env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        def stop():
            if service.poll() is None:
                service.terminate()
                try:
                    service.wait(10)
                except subprocess.TimeoutExpired:
                    service.kill()
        self.addCleanup(stop)
        sock = os.path.join(work, "run", "control.sock")
        self.assertTrue(base.wait_for(lambda: os.path.exists(sock), 15), "the service did not start")
        code = ("import importlib.util, sys\n"
                f"spec = importlib.util.spec_from_file_location('spectranox_guard', {os.path.join(HERE, 'spectranox_guard.py')!r})\n"
                "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
                "print(g.detail_log('settings', 'offline', "
                "'GET https://updates.x.example/a?token=abc: [Errno 111] Connection refused'))\n")
        user = subprocess.run([sys.executable, "-c", code], env=env, user=65534, group=65534, extra_groups=[],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual((user.returncode, user.stdout.strip(), user.stderr), (0, "True", ""))
        log = os.path.join(work, "detail", "detail.log")
        self.assertTrue(base.wait_for(lambda: os.path.exists(log), 5))
        with open(log, encoding="utf-8") as fh:
            line = fh.read()
        self.assertIn(" settings offline [from uid:65534] GET https://updates.x.example/a", line)
        self.assertIn("Connection refused", line)
        self.assertNotIn("token=abc", line)
        self.assertEqual(os.stat(log).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.dirname(log)).st_mode & 0o777, 0o700)
        peek = subprocess.run(["cat", log], user=65534, group=65534, extra_groups=[], capture_output=True, text=True)
        self.assertNotEqual(peek.returncode, 0)                    # the user who sent it cannot read it
        self.assertEqual(peek.stdout, "")
        stop()
        journal = service.stderr.read().decode("utf-8", "replace")
        self.assertIn("starting", journal)
        for piece in ("x.example", "Errno", "refused", "detail"):
            self.assertNotIn(piece, journal)                       # never copied into the journal


class Journal(base.SandboxCase):
    """What the service writes to the system journal: the desktop user can read it."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)
        self.err = io.StringIO()
        p = mock.patch.object(sys, "stderr", self.err)
        p.start()
        self.addCleanup(p.stop)

    def lines(self):
        return journal_lines(self.err.getvalue())

    def test_a_failed_command_is_one_plain_line_and_its_output_is_for_root(self):
        self.runner.results["nft"] = (1, "", "Error: Could not process rule: No such file or directory "
                                             "at /etc/nftables.d/spx.nft")
        self.write(hub.PUBLIC_CACHE, {"policy": {"mode": "blocklist", "block": ["bad.example"],
                                                 "enforcement": "network"}})
        hub.rebuild_state()
        self.daemon.apply_nft()
        self.assertEqual(self.lines(), ["setting the firewall rules for targets did not work (command_failed)"])
        self.assertIn("/etc/nftables.d/spx.nft", self.details.text())
        self.assertIn("'nft -f -' ended with 1", self.details.text())

    def test_a_failing_step_reports_no_function_name_and_no_exception(self):
        def react_license(_state):
            raise nasty()
        with mock.patch.object(self.daemon, "react_license", react_license):
            self.daemon.react(["license"], {"license": {}})
        self.daemon._safe(raiser(full_disk))
        self.assertEqual(self.lines(), ["acting on a change from Spectranox did not work (internal)",
                                        "a step of the service did not work (internal)"])
        for line in self.lines():
            no_poison(self, line, "journal")
        log = self.details.text()
        self.assertIn("the reaction to a license change", log)
        self.assertIn("KeyError('size')", log)
        self.assertIn("No space left on device", log)

    def test_a_failed_poll_and_a_failed_sync_show_a_code_not_the_address(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        self.write(hub.BAKED_CONFIG_PATH, {"realtime": "poll", "poll_interval_sec": 100, "backoff_min_sec": 7})
        self.daemon.tick()
        self.daemon.sync_and_react()
        lines = self.lines()
        self.assertIn("asking for news from Spectranox did not work (offline); trying again in 7 s", lines)
        self.assertIn("the sync did not work (offline)", lines)
        for line in lines:
            self.assertNotIn("127.0.0.1", line)
            self.assertNotIn("Errno", line)
            self.assertNotIn("refused", line.lower())
        self.assertIn(f"GET http://127.0.0.1:{port}/spectranox/public", self.details.text())
        self.assertIn("Connection refused", self.details.text())

    def test_the_status_file_and_the_journal_hold_one_word_for_a_stream_that_ended(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        self.assertEqual(self.daemon.stream_step("public"), "retry")
        self.daemon.write_status("stream", self.clock())
        status = hub.read_json(hub.STATUS_PATH, {})
        self.assertEqual(status["trees"]["public"]["last_stream_result"], "error")
        self.assertIn(status["trees"]["public"]["last_stream_result"], hub.STREAM_RESULTS)
        self.assertEqual(self.lines(), ["the live connection for news ended (error): connecting again in 5 s"])
        self.assertNotIn("Errno", json.dumps(status))
        self.assertIn("Connection refused", self.details.text())


class _Page(http.server.BaseHTTPRequestHandler):
    """A server that answers every address as a careless website does."""

    def log_message(self, *_a):
        pass

    def do_GET(self):
        status, body = self.server.answer
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Library(base.SandboxCase):
    """spectranox_control: the texts of its exceptions and results are shown by other programs."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)

    def page_server(self, status, body):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Page)
        srv.answer = (status, body)
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{srv.server_address[1]}"
        return srv

    def test_a_service_that_is_not_there_is_told_without_the_path_of_its_socket(self):
        with self.assertRaises(hub.ControlUnavailable) as cm:
            hub.call("ping")
        self.assertEqual(str(cm.exception), hub.MSG_SERVICE_DOWN)
        assert_plain(str(cm.exception), sentence=True)
        with open(str(hub.SOCKET_PATH), "w") as fh:               # something is there, but no service
            fh.write("stale")
        with self.assertRaises(hub.ControlUnavailable) as cm:
            hub.call("ping")
        self.assertEqual((str(cm.exception), cm.exception.message), (hub.MSG_SERVICE_DOWN, hub.MSG_SERVICE_DOWN))
        self.assertNotIn(self.root, str(cm.exception))
        self.assertIn(str(hub.SOCKET_PATH), self.details.text())   # the path and the system's words: for root
        self.assertIn("refused the connection", self.details.text())

    @unittest.skipUnless(base.HAS_UNIX, "needs unix sockets")
    def test_an_answer_that_cannot_be_read_and_a_bare_refusal_get_fixed_sentences(self):
        for said, code, text in ((b"<html>busy</html>\n", "bad_reply", hub.MSG_SERVICE_ANSWER),
                                 (b"[1, 2]\n", "bad_reply", hub.MSG_SERVICE_ANSWER),
                                 (b'{"ok": false}\n', "error", hub.MSG_FAILED),
                                 (b'{"ok": false, "code": "rate", "error": "Wait a minute."}\n', "rate",
                                  "Wait a minute.")):
            with self.subTest(said=said):
                with contextlib.suppress(OSError):
                    os.unlink(str(hub.SOCKET_PATH))
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(hub.SOCKET_PATH))
                srv.listen(1)

                def serve():
                    conn, _ = srv.accept()
                    with conn:
                        conn.recv(65536)
                        conn.sendall(said)
                t = threading.Thread(target=serve, daemon=True)
                t.start()
                try:
                    with self.assertRaises(hub.ControlError) as cm:
                        hub.call("ping", timeout=5.0)
                finally:
                    t.join(2)
                    srv.close()
                self.assertEqual((cm.exception.code, cm.exception.message, str(cm.exception)), (code, text, text))
                assert_plain(str(cm.exception), sentence=True)

    def test_a_web_page_instead_of_the_database_is_a_server_problem_not_no_connection(self):
        self.page_server(200, b"<!doctype html><html><title>Spectranox</title></html>")
        with self.assertRaises(hub.DbError) as cm:
            hub.db_get("spectranox/public")
        self.assertEqual((cm.exception.code, str(cm.exception)), ("server_problem", hub.MSG_SERVER))
        assert_plain(str(cm.exception), sentence=True)
        self.assertIn("begins b'<!doctype html>", self.details.text())
        self.assertIn("JSONDecodeError", self.details.text())
        res = hub.sync_once()
        self.assertEqual((res["ok"], res["online"]), (False, True))        # it WAS reached
        self.assertEqual((res["codes"], res["errors"]), (["server_problem"], [hub.MSG_SERVER]))

    def test_an_http_error_and_a_refused_connection_are_told_apart(self):
        self.page_server(503, b"upstream connect error")
        with self.assertRaises(hub.DbError) as cm:
            hub.db_get("spectranox/public")
        self.assertEqual((cm.exception.code, cm.exception.status, str(cm.exception)),
                         ("server_problem", 503, hub.MSG_SERVER))
        self.assertIn("HTTP 503", self.details.text())
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        with self.assertRaises(hub.DbError) as cm:
            hub.db_get("spectranox/public")
        self.assertEqual((cm.exception.code, cm.exception.status, str(cm.exception)),
                         ("offline", None, hub.MSG_OFFLINE))
        res = hub.sync_once()
        self.assertEqual((res["online"], res["codes"], res["errors"]), (False, ["offline"], [hub.MSG_OFFLINE]))
        for sentence in res["errors"]:
            assert_plain(sentence, sentence=True)
        os.environ.pop("SPECTRANOX_FIREBASE_URL")
        with self.assertRaises(hub.DbError) as cm:
            hub.db_get("spectranox/public")
        self.assertEqual((cm.exception.code, str(cm.exception)), ("not_set_up", hub.MSG_NOT_SET_UP))

    def test_a_sync_that_cannot_store_or_breaks_says_so_without_the_systems_words(self):
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}}})
        with mock.patch.object(hub, "apply_public", side_effect=full_disk()):
            res = hub.sync_once()
        self.assertEqual((res["codes"], res["errors"]), (["disk_full"], [hub.MSG_DISK_FULL]))
        self.assertIn("No space left on device", self.details.text())
        with mock.patch.object(hub, "load_config", side_effect=nasty()):
            res = hub.sync_once()
        self.assertEqual((res["ok"], res["codes"], res["errors"]), (False, ["failed"], [hub.MSG_SYNC_FAILED]))
        no_poison(self, json.dumps(res), "sync result")
        self.assertIn("KeyError('size')", self.details.text())

    def test_the_state_file_keeps_a_code_for_a_document_that_was_not_taken(self):
        self.write(hub.PUBLIC_CACHE, {"config": {"payload": "{}", "sig": "not base64 !"}})
        state, _changed = hub.rebuild_state()
        doc = state["docs"]["config"]
        self.assertEqual((doc["ok"], doc["reason"]), (False, "not_confirmed"))
        self.assertIn(doc["reason"], hub.DOC_CODES)
        on_disk = hub.read_json(hub.STATE_PATH, {})["docs"]["config"]["reason"]
        self.assertEqual(on_disk, "not_confirmed")
        self.assertIn("sig is not base64", self.details.text())
        self.assertEqual(hub.verify_envelope("config", {"payload": "{}", "sig": "!"})[1],
                         "sig is not base64 of a 64-byte signature")           # the words stay for a log

    def test_feedback_and_reports_answer_with_a_code_and_a_plain_sentence(self):
        self.assertEqual(hub.send_feedback("   "), {"queued": False, "code": "empty",
                                                    "reason": hub.MSG_FEEDBACK_EMPTY})
        self.events.side_effect = full_disk()
        res = hub.send_feedback("hello")
        self.assertEqual(res, {"queued": False, "code": "failed", "reason": hub.MSG_FEEDBACK_NOT_SAVED})
        self.assertIn("No space left on device", self.details.text())
        self.events.side_effect = None
        with mock.patch.object(hub, "_is_root", return_value=False):          # no service is running
            res = hub.send_feedback("hello")
            self.assertEqual(res, {"queued": False, "code": "service_down", "reason": hub.MSG_SERVICE_DOWN})
            refuse = hub.ControlError("rate", "Too much feedback was sent in a short time.")
            with mock.patch.object(hub, "call", side_effect=refuse):
                res = hub.send_feedback("hello")
            self.assertEqual(res, {"queued": False, "code": "rate",
                                   "reason": "Too much feedback was sent in a short time."})
            with mock.patch.object(hub, "call", side_effect=nasty()):
                res = hub.send_feedback("hello")
            self.assertEqual(res, {"queued": False, "code": "failed", "reason": hub.MSG_FEEDBACK_NOT_SAVED})
        for answer in (hub.queue_error_record("x"), hub.heartbeat()):
            self.assertIs(answer["queued"], False)
            assert_answer_plain(answer)
        with mock.patch.object(hub, "_error_record", side_effect=nasty()):
            answer = hub.report_error("ai-chat", ValueError("x"))
        self.assertEqual(answer, {"queued": False, "code": "failed", "reason": hub.MSG_REPORT_FAILED})

    def test_every_fixed_sentence_of_the_library_and_the_service_is_plain(self):
        texts = [v for k, v in vars(hub).items() if k.startswith("MSG_") and isinstance(v, str)]
        texts += list(hub.DB_REASONS.values()) + list(dmod.REASONS.values())
        texts += [v for k, v in vars(dmod).items() if k.startswith("MSG_") and isinstance(v, str)]
        self.assertGreaterEqual(len(texts), 25)
        for text in texts:
            assert_plain(text, sentence=True)


class Commands(base.SandboxCase):
    """spectranox-control typed in a terminal, by any user."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)

    def run_main(self, *argv, root=True, stderr=None):
        out, err = io.StringIO(), (stderr if stderr is not None else io.StringIO())
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stderr", err), \
                mock.patch.object(dmod, "_is_root", return_value=root):
            rc = dmod.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def assert_lines_plain(self, text, allow=()):
        self.assertTrue(text.strip())
        for line in text.splitlines():
            # "OK" / "FAIL" / "WARN" in front of a doctor line are marks, not words of a sentence.
            assert_plain(line, allow=allow, where="a line on the terminal")

    def test_status_entitlements_policy_and_guardrails_print_plain_lines(self):
        self.write(hub.PUBLIC_CACHE, {"policy": {"mode": "allowlist", "allow": ["client.example"],
                                                 "block": ["bad.example"]}})
        hub.rebuild_state()
        for cmd in ("status", "entitlements", "policy", "guardrails"):
            with self.subTest(cmd=cmd):
                rc, out, _err = self.run_main(cmd, root=False)
                self.assertEqual(rc, 0)
                self.assert_lines_plain(out, allow=("client.example", "bad.example"))    # the user's own targets
                self.assertNotIn("{", out)                                               # no raw record
        rc, out, _err = self.run_main("status", root=False)
        self.assertEqual(out.splitlines(), ["Settings service: not running. Restart the computer.",
                                            "Connected to Spectranox: no", "License: not activated",
                                            "Unread notices: 0"])
        rc, out, _err = self.run_main("policy", root=False)
        self.assertIn("Targets: only the targets your license lists may be tested.", out)
        self.assertIn("Allowed: client.example", out)

    def test_the_raw_records_and_single_requests_are_for_the_administrator(self):
        for argv in (("status", "--raw"), ("entitlements", "--raw"), ("policy", "--raw"), ("guardrails", "--raw")):
            with self.subTest(argv=argv):
                rc, out, err = self.run_main(*argv, root=False)
                self.assertEqual((rc, out, err.strip()), (1, "", dmod.MSG_RAW_ROOT))
                rc, out, _err = self.run_main(*argv, root=True)
                self.assertEqual(rc, 0)
                self.assertIsInstance(json.loads(out), dict)
        rc, out, err = self.run_main("call", "state", root=False)
        self.assertEqual((rc, out, err.strip()), (1, "", dmod.MSG_ROOT_ONLY))
        assert_plain(dmod.MSG_ROOT_ONLY, sentence=True)
        assert_plain(dmod.MSG_RAW_ROOT, sentence=True)
        rc, out, _err = self.run_main("call", "ping", root=True)            # no service: one plain sentence
        self.assertEqual((rc, out.strip()), (1, hub.MSG_SERVICE_DOWN))

    def test_doctor_shows_the_vendor_side_checks_to_the_administrator_only(self):
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}, "licenses": {base.KH: {"edition": "student"}}}})
        rc, out, _err = self.run_main("doctor", root=False)
        self.assertEqual(out.splitlines()[0], "OK    Connection to Spectranox: working.")
        self.assertNotIn("list of licenses", out)
        self.assertNotIn("127.0.0.1", out)
        self.assertIn("More checks are shown to the administrator", out)
        self.assert_lines_plain(out)
        rc, out, _err = self.run_main("doctor", root=True)
        self.assertIn("FAIL  The list of licenses can be read by anyone. Tell Spectranox support.", out)
        self.assertNotIn("127.0.0.1", out)
        self.assert_lines_plain(out)

    def test_doctor_tells_no_connection_from_an_answer_it_cannot_use(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        rc, out, _err = self.run_main("doctor", root=False)
        self.assertEqual(rc, 1)
        self.assertEqual(out.splitlines()[0],
                         "FAIL  Connection to Spectranox: not working. Check the internet connection.")
        self.assert_lines_plain(out)
        self.assertNotIn(str(port), out)

    def test_sync_prints_plain_sentences_for_its_problems(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        rc, out, _err = self.run_main("sync")
        self.assertEqual((rc, out.splitlines()), (1, ["Sync: did not work.", "Changed: nothing",
                                                      "Problem: " + hub.MSG_OFFLINE]))
        self.assert_lines_plain(out)
        self.use_db({"spectranox": {"public": {"rev": {"policy": 1},
                                               "policy": {"mode": "blocklist", "block": ["bad.example"]}}}})
        rc, out, _err = self.run_main("sync")
        self.assertEqual(rc, 0, out)
        self.assertIn("Changed: the rules for targets", out)      # in words, not the name inside the state
        self.assert_lines_plain(out)

    def test_feedback_that_was_not_stored_prints_the_plain_reason(self):
        self.events.return_value = {"kind": "feedback", "spooled": None, "delivered": False,
                                    "error": "[Errno 28] No space left on device"}
        rc, out, _err = self.run_main("feedback", "--text", "It works")
        self.assertEqual((rc, out.strip()), (1, hub.MSG_FEEDBACK_NOT_SAVED))
        rc, out, _err = self.run_main("feedback", "--text", "It works", root=False)
        self.assertEqual(rc, 1)
        with mock.patch.object(hub, "_is_root", return_value=False):
            rc, out, _err = self.run_main("feedback", "--text", "It works", root=False)
        self.assertEqual((rc, out.strip()), (1, hub.MSG_SERVICE_DOWN))        # was: the path of the socket

    def test_a_command_that_breaks_prints_one_sentence_and_no_traceback(self):
        for cmd in ("status", "entitlements", "notices", "policy", "guardrails", "doctor", "sync"):
            with self.subTest(cmd=cmd):
                self.details.clear()
                with mock.patch.object(hub, "entitlements", side_effect=nasty()), \
                        mock.patch.object(hub, "notices", side_effect=full_disk()), \
                        mock.patch.object(hub, "scope_policy", side_effect=nasty()), \
                        mock.patch.object(hub, "load_state", side_effect=full_disk()), \
                        mock.patch.object(hub, "sync_once", side_effect=nasty()):
                    rc, out, err = self.run_main(cmd)
                self.assertEqual((rc, err.strip()), (1, dmod.MSG_COMMAND_FAILED))
                no_poison(self, out + err, cmd)
                self.assertIn(f"spectranox-control {cmd} stopped", self.details.text())
        assert_plain(dmod.MSG_COMMAND_FAILED, sentence=True)

    def test_a_missing_or_damaged_part_ends_the_command_with_one_sentence_and_exit_3(self):
        import shutil
        import subprocess
        import tempfile
        work = tempfile.mkdtemp(prefix="control-part-")
        self.addCleanup(shutil.rmtree, work, True)
        shutil.copy2(os.path.join(HERE, "spectranox-control.py"), os.path.join(work, "spectranox-control"))
        with open(os.path.join(work, "spectranox_control.py"), "w", encoding="utf-8") as fh:
            fh.write("this is not Python (\n")                    # the library beside it is damaged
        res = subprocess.run([sys.executable, os.path.join(work, "spectranox-control"), "status"],
                             capture_output=True, text=True, timeout=60,
                             env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        self.assertEqual((res.returncode, res.stdout, res.stderr.strip()), (3, "", dmod.MSG_PART_DAMAGED))
        assert_plain(dmod.MSG_PART_DAMAGED, sentence=True)

    def test_only_root_with_the_debug_switch_sees_the_detail_on_a_terminal(self):
        def run(root, debug, stream):
            env = {"SPECTRANOX_DEBUG": "1"} if debug else {}
            with mock.patch.dict(os.environ, env), mock.patch.object(guard, "_is_root", return_value=root), \
                    mock.patch.object(hub, "entitlements", side_effect=nasty()):
                if not debug:
                    os.environ.pop("SPECTRANOX_DEBUG", None)
                guard._DETAIL_MEMORY.clear()
                return self.run_main("entitlements", stderr=stream)[2]
        shown = run(True, True, FakeTerminal())
        self.assertIn(dmod.MSG_COMMAND_FAILED, shown)
        self.assertIn("detail: ", shown)
        self.assertIn("KeyError('size')", shown)
        for root, debug, stream in ((True, False, FakeTerminal()), (True, True, io.StringIO())):
            with self.subTest(root=root, debug=debug, terminal=isinstance(stream, FakeTerminal)):
                self.assertEqual(run(root, debug, stream).strip(), dmod.MSG_COMMAND_FAILED)


class Models(mt.Base):
    """The model manager: its results reach Settings, the terminal and a file every user can read."""

    MID = "spectranox-security-ai-1_5b"

    def closed_port(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        return port

    def wait(self, jobs, jid, timeout=20):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            job = jobs.get(jid)
            if job.get("stage") in ("done", "failed", "cancelled"):
                return job
            time.sleep(0.05)
        self.fail(f"job {jid} did not end: {jobs.get(jid)}")

    def test_every_fixed_sentence_is_plain(self):
        for code, text in models.REASONS.items():
            with self.subTest(code=code):
                assert_plain(text, sentence=True)
                self.assertRegex(code, r"^[a-z][a-z0-9_]*$")

    def test_no_connection_at_any_address_is_told_as_no_connection_and_the_job_file_names_no_server(self):
        port = self.closed_port()
        self.state({self.MID: self.entry(self.MID, self.content, urls=[f"https://127.0.0.1:{port}/a.gguf",
                                                                       f"https://127.0.0.1:{port}/b.gguf"])})
        r = models.download(self.MID)
        self.assertEqual((r["ok"], r["code"], r["reason"]), (False, "offline", models.REASONS["offline"]))
        assert_answer_plain(r)
        self.assertNotIn("127.0.0.1", json.dumps(r))
        log = self.details.text()
        self.assertIn(f"every download address failed: https://127.0.0.1:{port}/a.gguf: could not connect", log)
        self.assertIn("Connection refused", log)
        jobs = models.Jobs()
        job = self.wait(jobs, jobs.start(self.MID))
        self.assertEqual((job["stage"], job["code"], job["error"]), ("failed", "offline", models.REASONS["offline"]))
        with open(os.path.join(str(hub.MODELS_STATE_DIR), "jobs", job["id"] + ".json"), encoding="utf-8") as fh:
            on_disk = fh.read()                                   # readable by every user
        for piece in ("127.0.0.1", str(port), "Errno", "refused", "download:", "a.gguf"):
            self.assertNotIn(piece, on_disk)
        assert_plain(json.loads(on_disk)["error"], sentence=True)

    def test_a_server_that_answers_not_found_is_a_server_problem_not_no_connection(self):
        srv = mt.mirror(self.content, "the-real-name.gguf")
        self.addCleanup(mt._stop, srv)
        self.state({self.MID: self.entry(self.MID, self.content, urls=[srv.base + "/missing.gguf"])})
        r = models.download(self.MID)
        self.assertEqual((r["code"], r["reason"]), ("server_problem", models.REASONS["server_problem"]))
        assert_answer_plain(r)
        self.assertNotIn("404", json.dumps(r))
        self.assertIn("the server answered HTTP 404", self.details.text())

    def test_a_full_disk_is_told_as_a_full_disk(self):
        self.one()
        real_open = open

        def no_room(path, mode="r", *a, **k):
            if str(path).endswith(".part") and "b" in mode and mode[0] in "wa":
                raise OSError(errno.ENOSPC, "No space left on device", str(path))
            return real_open(path, mode, *a, **k)
        with mock.patch("builtins.open", no_room):
            r = models.download(self.MID)
        self.assertEqual((r["ok"], r["code"], r["reason"]), (False, "disk_full", models.REASONS["disk_full"]))
        assert_answer_plain(r)
        no_poison(self, json.dumps(r), "download result")
        self.assertNotIn(self.staging, json.dumps(r))
        self.assertIn("No space left on device", self.details.text())

    def test_too_little_room_is_told_with_sizes_and_without_the_folder(self):
        self.one()
        with mock.patch.object(models, "_free_mb", return_value=0), \
                mock.patch.object(models, "_have_blob", return_value=False):
            p = models.plan(self.MID)
        self.assertEqual(p["codes"], ["disk_full"])
        self.assertEqual(p["reason"], "There is not enough free disk space for this model: 1 MB is needed and "
                                      "0 MB is free.")
        assert_plain(p["reason"], sentence=True)
        self.assertNotIn(self.staging, p["reason"])
        self.assertEqual(models._gb(2700), "2.6 GB")

    def test_a_file_the_ai_engine_holds_already_needs_no_download_and_no_instruction(self):
        """It answered "install it without downloading": nothing a person can do."""
        srv = self.one()
        self.ollama.blobs.add(mt._sha(self.content))
        r = models.download(self.MID)
        self.assertEqual((r["ok"], r["path"], r["mirror"], r["reason"]), (True, "", "engine", ""))
        self.assertEqual(srv.log, [])
        done = models.install(self.MID, r["path"])
        self.assertTrue(done["ok"], done)

    def test_a_model_that_cannot_be_checked_shows_no_exception(self):
        self.one()
        with mock.patch.object(hub, "entitlements", side_effect=nasty()):
            p = models.plan(self.MID)
        self.assertEqual((p["ok"], p["codes"], p["problems"]),
                         (False, ["check_failed"], [models.REASONS["check_failed"]]))
        no_poison(self, json.dumps(p["problems"]), "plan problems")
        self.assertIn("KeyError('size')", self.details.text())

    def test_an_install_that_cannot_write_its_record_shows_no_path(self):
        self.one()
        got = models.download(self.MID)
        self.assertTrue(got["ok"], got)
        with mock.patch.object(hub, "write_json", side_effect=OSError(
                errno.EACCES, "Permission denied", "/var/lib/spectranox/models/installed.json.tmp-812")):
            r = models.install(self.MID, got["path"])
        self.assertEqual((r["ok"], r["stage"], r["code"], r["reason"]),
                         (False, "record", "install", models.REASONS["install"]))
        assert_answer_plain(r)
        self.assertNotIn("installed.json", json.dumps(r))
        self.assertIn("step record: PermissionError", self.details.text())
        self.assertIn("installed.json.tmp-812", self.details.text())

    def test_a_job_that_breaks_inside_shows_no_exception_in_its_file(self):
        self.one()
        jobs = models.Jobs()
        with mock.patch.object(models, "plan", side_effect=nasty()):
            job = self.wait(jobs, jobs.start(self.MID))
        self.assertEqual((job["stage"], job["code"], job["error"]), ("failed", "failed", models.REASONS["failed"]))
        no_poison(self, json.dumps(job), "job")
        self.assertIn("KeyError('size')", self.details.text())

    def test_a_cancelled_job_and_a_removal_that_failed_answer_with_fixed_sentences(self):
        self.one(mode="slow", content=os.urandom(1024 * 1024), chunk=8192, delay=0.05)
        jobs = models.Jobs()
        jid = jobs.start(self.MID)
        end = time.monotonic() + 10
        while jobs.get(jid)["stage"] != "downloading" and time.monotonic() < end:
            time.sleep(0.02)
        self.assertTrue(jobs.cancel(jid))
        job = self.wait(jobs, jid)
        self.assertEqual((job["stage"], job["code"], job["error"]),
                         ("cancelled", "cancelled", models.REASONS["cancelled"]))
        self.assertEqual(models.remove("no-such-model"),
                         {"ok": False, "code": "not_installed", "reason": models.REASONS["not_installed"],
                          "model_id": "no-such-model"})
        hub.write_json(models._installed_path(), {self.MID: {"ollama_name": "spectranox-x:1", "tier": "24b",
                                                             "version": "1"}})
        with mock.patch.dict(os.environ, {"SPECTRANOX_OLLAMA_URL": f"http://127.0.0.1:{self.closed_port()}"}):
            r = models.remove(self.MID)
        self.assertEqual((r["ok"], r["code"], r["reason"]), (False, "not_removed", models.REASONS["not_removed"]))
        assert_answer_plain(r)
        self.assertNotIn("127.0.0.1", json.dumps(r))
        self.assertIn("did not answer DELETE /api/delete", self.details.text())
        self.assertIn(self.MID, hub.read_json(models._installed_path(), {}))      # it is still there


class AiSettings(base.SandboxCase):
    """spectranox_ai_settings: shown by Settings, by spectranox-ai-settings and by the AI command."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)

    def test_a_cloud_sign_in_that_cannot_be_saved_shows_no_exception(self):
        self.activate(guard.license_key_hash(KEY))
        with mock.patch.object(settings, "_write_secrets", side_effect=PermissionError(
                errno.EACCES, "Permission denied", "/var/lib/spectranox/settings/secrets.json")):
            res = settings.link_cloud(KEY)
        self.assertEqual(res, {"ok": False, "code": "not_saved", "reason": settings.LINK_REASONS["not_saved"]})
        assert_answer_plain(res)
        self.assertIn("PermissionError", self.details.text())
        self.assertNotIn(KEY, self.details.text())                     # never the key
        self.assertEqual(settings.link_cloud("short")["code"], "format")
        self.assertEqual(settings.link_cloud("ZZZZZ-FGHIJ-KLMNP-QRSTU-VWXY2")["code"], "wrong_key")
        self.gstate = None
        self.assertEqual(settings.link_cloud(KEY)["code"], "no_license")
        for code, text in settings.LINK_REASONS.items():
            assert_plain(text, sentence=True)

    def test_settings_that_cannot_be_applied_show_no_exception_and_the_command_is_a_field_of_its_own(self):
        with mock.patch.object(hub, "entitlements", side_effect=nasty()):
            b = settings.resolve_backend()
        self.assertEqual((b["ok"], b["code"], b["error"], b["fix"], b["command"]),
                         (False, "internal", settings.MSG_SETTINGS_UNUSABLE, settings.FIX_SETTINGS_UNUSABLE,
                          "spectranox-ai-settings reset"))
        assert_plain(b["error"], sentence=True)
        assert_plain(b["fix"], sentence=True)
        self.assertIn("KeyError('size')", self.details.text())
        with mock.patch.object(settings, "resolve_backend", side_effect=nasty()):
            d = settings.describe()
        self.assertEqual((d["ok"], d["code"], d["error"]), (False, "internal", settings.MSG_SETTINGS_UNUSABLE))
        no_poison(self, json.dumps(d), "describe")

    def test_what_to_do_names_the_page_as_it_is_and_never_a_command_or_a_key(self):
        cases = [
            ({"mode": "online", "online": {"provider": "openai"}}, "key"),
            ({"mode": "online", "online": {"provider": "anthropic"}}, "key"),
            ({"mode": "online", "online": {"provider": "custom"}}, "address"),
            ({"mode": "online", "online": {"provider": "custom"},
              "providers": {"custom": {"base_url": "https://ai.example.test"}}}, "model"),
            ({"mode": "online", "online": {"provider": "spectranox"}}, "cloud_link"),
            ({"mode": "offline", "offline": {"source": "local_server"}}, "address"),
            ({"mode": "offline", "offline": {"source": "local_server",
                                             "server": {"base_url": "https://ai.example.test"}}}, "address"),
            ({"mode": "offline", "offline": {"source": "builtin", "tier": "4b"}}, "not_installed"),
        ]
        ent = hub._static_entitlements()
        ent.update(licensed=True, status="active", edition="security", edition_label="Security Edition",
                   max_tier="24b")
        ent["features"] = {k: True for k in ("ai.offline", "ai.local_server", "ai.cloud", "ai.byo")}
        for partial, code in cases:
            with self.subTest(partial=partial):
                chosen = hub.deep_merge(settings.DEFAULT_SETTINGS, dict(partial, configured=True))
                with mock.patch.object(settings, "host_is_local", return_value=False):
                    b = settings.resolve_backend(chosen, ent=ent)
                self.assertEqual((b["ok"], b["code"]), (False, code), b)
                for field in ("error", "fix"):
                    self.assertNotIn("spectranox-ai-settings", b[field])
                    self.assertNotIn("providers.", b[field])
                    for gone in ("> Offline", "> Models", "Online >", "Offline mode", "Settings > AI > Online,",
                                 "Settings > AI > Online."):
                        self.assertNotIn(gone, b[field])
                    assert_plain(b[field], sentence=True, allow=("http://192.168.1.20:11434",))
                if b["command"]:
                    self.assertTrue(b["command"].startswith("spectranox-ai-settings "))

    def test_a_problem_in_the_settings_has_a_plain_sentence_that_claims_nothing_about_saving(self):
        merged = hub.deep_merge(settings.DEFAULT_SETTINGS, {
            "offline": {"server": {"base_url": "192.168.1.20:11434"}, "num_ctx": 7},
            "providers": {"custom": {"base_url": "has space", "label": "x" * 300}}, "models_dir": "relative",
            "diagnostics": "sometimes", "what": 1})
        _clean, problems = settings.validate_settings(merged)
        self.assertGreaterEqual(len(problems), 6)
        for p in problems:
            with self.subTest(problem=str(p)):
                assert_plain(p.plain, sentence=True, skip=("address",) if "http://" in p.plain else ())
                self.assertNotIn("is used", p.plain)                   # no claim about what was saved
                if "." in p.key or "_" in p.key:                       # a key, not an everyday word
                    self.assertNotIn(p.key, p.plain)
        by_key = {p.key: p for p in problems}
        self.assertEqual(by_key["offline.server.base_url"].plain,
                         'The server address must start with "http://" or "https://".')
        self.assertEqual(str(by_key["offline.server.base_url"]),
                         'offline.server.base_url: must start with "http://" or "https://"; the default is used')
        self.assertEqual(by_key["what"].plain, "One of the settings is not known to this version of Spectranox.")

    def test_a_hardware_check_that_fails_shows_no_exception(self):
        with mock.patch.object(sys.modules["spectranox_hardware"], "recommend", side_effect=nasty()):
            rec = settings.recommendation(hw={"ram_mb": 8000})
        self.assertEqual((rec["tier"], rec["code"], rec["why"]), (None, "not_checked", settings.MSG_NOT_CHECKED))
        assert_plain(rec["why"] + ".", sentence=True)
        self.assertIn("KeyError('size')", self.details.text())
        with mock.patch.object(settings, "_optional", return_value=None):
            rec = settings.recommendation(hw={"ram_mb": 8000})
        self.assertEqual(rec["why"], settings.MSG_NOT_CHECKED)
        self.assertNotIn("installed", rec["why"])

    def test_a_refused_api_key_carries_a_plain_sentence(self):
        for key in (5, "k" * 5000, "sk with space"):
            with self.subTest(key=key):
                with self.assertRaises(settings.Refused) as cm:
                    settings.set_secret("openai", key)
                assert_plain(cm.exception.plain, sentence=True)
        with self.assertRaises(settings.Refused) as cm:
            settings.set_secret("nobody", "sk-test-12345678")
        assert_plain(cm.exception.plain, sentence=True)


class Providers(unittest.TestCase):
    """spectranox_ai_providers.error_text(): the one sentence a person gets for a failed AI request."""

    BACKENDS = {
        "cloud": {"provider": "spectranox", "route": "spectranox", "local": False,
                  "base_url": "https://gw7.cloud.spectranox.example/v1", "headers": {}},
        "openai": {"provider": "openai", "route": "openai", "local": False, "base_url": "https://api.openai.com/v1"},
        "custom": {"provider": "custom", "route": "openai", "local": False, "base_url": "https://ai.my.example/v1"},
        "local": {"provider": "local_server", "route": "ollama", "local": True, "base_url": "http://192.168.1.20:11434"},
        "builtin": {"provider": "builtin", "route": "ollama", "local": True, "base_url": ""},
        "none": None,
    }

    def test_every_code_for_every_kind_of_backend_is_one_plain_sentence(self):
        for name, backend in self.BACKENDS.items():
            for code in providers.ERROR_CODES:
                hints = providers.CONFIG_HINTS + ("",) if code == "config" else ("",)
                for hint in hints:
                    with self.subTest(backend=name, code=code, hint=hint):
                        exc = providers.ProviderError(
                            code, "HTTP 502 from gw7.cloud.spectranox.example: <html>Bad Gateway</html> sk-abc12345678",
                            status=502, hint=hint, detail="ConnectionResetError: [Errno 104] reset by peer")
                        text = providers.error_text(exc, backend)
                        assert_plain(text, sentence=True)
                        for piece in ("gw7", "spectranox.example", "502", "Bad Gateway", "sk-abc", "Errno",
                                      "my.example", "192.168.1.20", "openai.com"):
                            self.assertNotIn(piece, text)
                        self.assertEqual(text.count(". "), 0, text)           # one sentence

    def test_spectranox_cloud_is_never_told_to_check_a_server_address(self):
        cloud = self.BACKENDS["cloud"]
        text = providers.error_text(providers.ProviderError("network"), cloud)
        self.assertEqual(text, "Could not reach Spectranox Cloud; check the internet connection and try again.")
        for hint in ("no_address", "bad_address", "insecure", "redirect"):
            text = providers.error_text(providers.ProviderError("config", hint=hint), cloud)
            self.assertEqual(text, providers.MSG_CLOUD_NOT_NOW)
            self.assertNotIn("address", text)
        custom = providers.error_text(providers.ProviderError("network"), self.BACKENDS["custom"])
        self.assertIn("server address in AI settings", custom)       # there the user typed one
        own = providers.error_text(providers.ProviderError("network"), self.BACKENDS["builtin"])
        self.assertEqual(own, "The AI on this computer is not answering; wait a moment and try again, or "
                              "restart the computer.")                # the built-in engine has no address
        self.assertIn("address in AI settings",
                      providers.error_text(providers.ProviderError("network"), self.BACKENDS["local"]))

    def test_a_setting_that_needs_attention_says_which_one_in_fixed_words(self):
        seen = set()
        for hint in providers.CONFIG_HINTS:
            text = providers.error_text(providers.ProviderError("config", "raw text HTTP 302", hint=hint),
                                        self.BACKENDS["custom"])
            self.assertNotIn("raw text", text)
            self.assertNotIn("302", text)
            seen.add(text)
        self.assertEqual(len(seen), len(providers.CONFIG_HINTS))
        with self.assertRaises(providers.ProviderError) as cm:
            providers._check_url("ftp://files.example/x", False)
        self.assertEqual((cm.exception.code, cm.exception.hint), ("config", "bad_address"))
        with self.assertRaises(providers.ProviderError) as cm:
            providers._check_url("http://public.example.org/v1", False)
        self.assertEqual(cm.exception.hint, "insecure")
        with self.assertRaises(providers.ProviderError) as cm:
            providers._prepare({"route": "openai", "provider": "custom", "base_url": "", "model": "m"})
        self.assertEqual(cm.exception.hint, "no_address")

    def test_the_kind_of_a_system_error_is_a_detail_not_a_part_of_the_message(self):
        call = providers._Call({"route": "openai", "provider": "custom", "base_url": "https://ai.my.example",
                                "model": "m", "headers": {"Authorization": "Bearer sk-secret-1234567890"}})
        exc = providers._network_error(call, OSError(errno.EHOSTUNREACH, "No route to host sk-secret-1234567890"), 5)
        self.assertEqual((exc.code, exc.message), ("network", "The server could not be reached."))
        self.assertIn("OSError", exc.detail)
        self.assertNotIn("sk-secret-1234567890", exc.detail)

    def test_the_connection_test_hands_the_real_failure_to_its_caller_and_shows_a_sentence(self):
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        got = []
        out = providers.test({"route": "ollama", "provider": "local_server", "local": True,
                              "base_url": f"http://127.0.0.1:{port}", "model": "m"}, on_error=got.append)
        self.assertEqual((out["ok"], out["code"]), (False, "network"))
        assert_plain(out["detail"], sentence=True)
        self.assertNotIn(str(port), out["detail"])
        self.assertEqual(len(got), 1)
        self.assertIsInstance(got[0], providers.ProviderError)
        with mock.patch.object(providers, "list_models", side_effect=nasty()):
            out = providers.test({"route": "ollama"}, on_error=got.append)
        assert_plain(out["detail"], sentence=True)
        no_poison(self, json.dumps(out), "test result")
        self.assertIsInstance(got[1], RuntimeError)
        out = providers.test({"route": "ollama", "base_url": f"http://127.0.0.1:{port}", "model": "m"},
                             on_error=raiser(nasty))                 # a log that fails does not fail the test
        self.assertFalse(out["ok"])


class Hardware(unittest.TestCase):
    """spectranox_hardware: its "why" is shown in Settings, its notes in a terminal."""

    def test_the_reasons_shown_in_settings_name_no_program_of_the_system(self):
        for name in ("WHY_NVIDIA_NO_DRIVER", "WHY_NVIDIA_NO_SMI", "WHY_AMD_NO_VRAM", "WHY_AMD_NO_ROCM",
                     "WHY_INTEL", "WHY_VM", "WHY_OTHER"):
            text = getattr(hardware, name)
            with self.subTest(name=name):
                assert_plain(text + ".", sentence=True)
                for word in ("nvidia-smi", "amdgpu", "Ollama", "ROCm"):
                    self.assertNotIn(word, text)

    def test_notes_are_plain_and_what_lies_behind_them_goes_to_the_detail_function(self):
        got = []

        def run(argv, timeout):
            return (9, "NVIDIA-SMI has failed") if argv[0] == "nvidia-smi" else (127, "")
        hw = hardware.detect(models_dir="/var/lib/ollama/.ollama/models", runner=run,
                             readers={"read": lambda path: None, "statvfs": lambda path: None},
                             on_detail=lambda code, text: got.append((code, text)))
        self.assertIn("The processor could not be read.", hw["notes"])
        self.assertIn("The amount of memory could not be read.", hw["notes"])
        self.assertIn("The memory of the NVIDIA card could not be read.", hw["notes"])
        self.assertIn("The free disk space could not be checked.", hw["notes"])
        for note in hw["notes"]:
            assert_plain(note, sentence=True)
        said = " | ".join(text for _code, text in got)
        for piece in ("/proc/cpuinfo", "/proc/meminfo", "nvidia-smi ended with exit code 9",
                      "/var/lib/ollama/.ollama/models"):
            self.assertIn(piece, said)
            self.assertNotIn(piece, json.dumps(hw["notes"]))
        self.assertIsInstance(json.loads(json.dumps(hw))["notes"], list)      # still a plain list on the wire

    def test_a_step_that_breaks_gives_a_plain_note_and_the_exception_to_the_detail_function(self):
        got = []
        with mock.patch.object(hardware, "_detect_cpu", side_effect=nasty()):
            hw = hardware.detect(on_detail=lambda code, text: got.append(text))
        self.assertIn("Could not check the processor.", hw["notes"])
        no_poison(self, json.dumps(hw["notes"]), "notes")
        self.assertTrue(any("KeyError('size')" in text for text in got))
        with mock.patch.object(hardware, "_detect_cpu", side_effect=nasty()):
            hardware.detect()                                        # no function given: nothing kept, no error


class Policy(unittest.TestCase):
    """spectranox_policy: why a scan was refused, in a terminal."""

    POLICY = {"mode": "allowlist", "allow": ["client.example"], "block": [], "allow_private": True}

    def test_a_target_list_that_cannot_be_read_is_told_without_the_systems_words(self):
        with mock.patch.object(policy.os.path, "exists", return_value=True), \
                mock.patch.object(policy.os.path, "getsize", side_effect=PermissionError(
                    errno.EACCES, "Permission denied", "targets.txt")):
            d = policy.check_command("nmap -iL targets.txt", self.POLICY)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason, "the target list targets.txt could not be read, so the scan was not started")
        assert_plain(d.reason, allow=("targets.txt",))                   # the file the person named
        self.assertNotIn("Permission denied", d.reason)
        with mock.patch.object(policy.os.path, "exists", return_value=True), \
                mock.patch.object(policy.os.path, "getsize", return_value=policy.TARGET_FILE_MAX_BYTES + 1):
            d = policy.check_command("nmap -iL targets.txt", self.POLICY)
        self.assertIn("is larger than 1 MiB", d.reason)
        assert_plain(d.reason, allow=("targets.txt",))
        d = policy.check_command("nmap -iL -", self.POLICY)
        self.assertFalse(d.allowed)
        assert_plain(d.reason)
        self.assertIn("put the targets in a file or write them out", d.reason)
        self.assertNotIn("against your license policy", d.reason)

    def test_no_limit_is_said_in_everyday_words(self):
        d = policy.check_target("a.example", {"mode": "open"})
        self.assertEqual((d.allowed, d.reason), (True, "your license sets no limit on targets"))
        self.assertTrue(policy.check_command("nmap a.example", {"mode": "open"}).allowed)
        self.assertNotIn("scope policy", d.reason)


class AiCommand(base.SandboxCase):
    """spectranox-ai-settings typed in a terminal."""

    def setUp(self):
        super().setUp()
        self.details = DetailLog(self, guard)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = aicli.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_a_command_that_breaks_prints_one_sentence(self):
        with mock.patch.object(aicli.App, "status", side_effect=nasty()):
            rc, out, err = self.run_cli("status")
        self.assertEqual((rc, out, err.strip()), (1, "", aicli.MSG_COMMAND_FAILED))
        self.assertIn("KeyError('size')", self.details.text())
        with mock.patch.object(aicli.App, "__init__", side_effect=full_disk()):
            rc, out, err = self.run_cli("status")
        self.assertEqual((rc, err.strip()), (1, aicli.MSG_NOT_LOADED))
        with mock.patch.object(aicli.App, "__init__", side_effect=full_disk()):
            rc, out, err = self.run_cli("status", "--json")
        self.assertEqual(json.loads(out), {"ok": False, "error": aicli.MSG_NOT_LOADED})
        for text in (aicli.MSG_COMMAND_FAILED, aicli.MSG_NOT_LOADED, aicli.MSG_NOT_DONE, aicli.MSG_PART_MISSING,
                     aicli.MSG_TEST_NOT_RUN, aicli.NOT_RUNNING):
            assert_plain(text, sentence=True)

    def test_a_model_that_was_not_removed_is_not_reported_as_removed(self):
        refused = {"ok": False, "code": "in_use", "reason": models.REASONS["in_use"], "model_id": "spx-4b"}
        with mock.patch.object(models, "remove", return_value=refused):
            rc, out, err = self.run_cli("models", "remove", "spx-4b")
        self.assertEqual(rc, 1)
        self.assertEqual(err.strip(), "spx-4b was not removed. " + models.REASONS["in_use"])
        self.assertNotIn("was removed", out + err)
        with mock.patch.object(models, "remove", return_value={"ok": True, "model_id": "spx-4b"}):
            rc, out, err = self.run_cli("models", "remove", "spx-4b")
        self.assertEqual((rc, out.strip()), (0, "spx-4b was removed."))

    def test_a_download_that_fails_prints_the_fixed_sentence(self):
        plan = {"ok": False, "problems": [models.REASONS["not_in_license"]], "code": "not_in_license",
                "reason": models.REASONS["not_in_license"]}
        with mock.patch.object(models, "plan", return_value=plan):
            rc, _out, err = self.run_cli("models", "download", "spx-4b")
        self.assertEqual((rc, err.strip()), (1, models.REASONS["not_in_license"]))
        failed = {"ok": False, "code": "offline", "reason": models.REASONS["offline"]}
        with mock.patch.object(models, "plan", return_value={"ok": True, "problems": []}), \
                mock.patch.object(models, "download", return_value=failed):
            rc, _out, err = self.run_cli("models", "download", "spx-4b")
        self.assertEqual((rc, err.strip()), (1, models.REASONS["offline"]))

    def test_the_fix_and_the_command_for_it_are_two_lines(self):
        hub.write_json(hub.AI_SETTINGS_PATH, hub.deep_merge(settings.DEFAULT_SETTINGS, {
            "configured": True, "mode": "online", "online": {"provider": "openai"}}))
        ent = hub._static_entitlements()
        ent.update(licensed=True, status="active")
        ent["features"] = {"ai.byo": True, "ai.offline": True}
        with mock.patch.object(hub, "entitlements", return_value=ent):
            rc, out, _err = self.run_cli("status")
        self.assertEqual(rc, 0)
        self.assertIn("Fix: Save one under Settings > AI > Online provider.", out.splitlines())
        self.assertIn("Or run: spectranox-ai-settings key openai", out.splitlines())

    def test_an_old_job_record_with_raw_text_is_not_shown(self):
        old = {"stage": "failed", "error": "download: every download address failed: https://dl.x.example/m.gguf: "
                                           "could not connect: [Errno -3] Temporary failure in name resolution"}
        self.assertEqual(aicli.job_progress(old), "failed: " + aicli.MSG_JOB_FAILED)
        new = {"stage": "failed", "code": "offline", "error": models.REASONS["offline"]}
        self.assertEqual(aicli.job_progress(new), "failed: " + models.REASONS["offline"])
        self.assertEqual(aicli.job_progress({"stage": "cancelled", "code": "cancelled",
                                             "error": models.REASONS["cancelled"]}),
                         "cancelled: " + models.REASONS["cancelled"])


# Where an exception may go in these files without becoming a text for a person: the detail
# log and its helpers, and the two helpers of the AI providers that turn a system error into
# a code (the text they keep goes to the detail log through on_error / _provider_detail).
TO_THE_DETAIL_LOG = ("detail_log", "_detail", "_exc_text", "_provider_detail", "_http_error", "_network_error")


class Sources(unittest.TestCase):

    def test_no_file_turns_a_caught_exception_into_text_outside_the_detail_log(self):
        for name in MY_FILES:
            with self.subTest(file=name):
                with open(os.path.join(HERE, name), encoding="utf-8") as fh:
                    self.assertEqual(exception_text_uses(fh.read(), allowed_calls=TO_THE_DETAIL_LOG), [])

    def test_the_old_leaking_texts_are_gone_from_the_source(self):
        gone = ('request failed ({type(exc).__name__})', "is not installed on this system",
                "could not be started: \" + scrub", "feedback failed:", "hand-off failed:", "report failed:",
                "could not be saved ({type(exc).__name__})", "could not be applied ({type(exc).__name__})",
                "The hardware check failed ({type(exc).__name__})", "install it without downloading",
                "The command failed ({type(exc).__name__})", "The test could not run ({type(exc).__name__})",
                "firebase_db_url in /etc/spectranox/guard.json", "unknown operation: {op", "database unreachable:",
                "against your license policy\"", "the scope policy is open", "nvidia-smi did not report",
                "internal error: {type(exc).__name__}", "every download address failed: \" + \"; \".join(reasons)\n")
        for name in MY_FILES:
            with open(os.path.join(HERE, name), encoding="utf-8") as fh:
                source = fh.read()
            for text in gone:
                with self.subTest(file=name, text=text):
                    self.assertNotIn(text, source)

    def test_the_checker_itself_rejects_what_the_service_used_to_answer(self):
        for old in ("the settings.set request failed (PermissionError)",
                    "offline.server.base_url: must start with http:// or https://; the default is used",
                    "The update service could not be started: Failed to start spectranox-update.service",
                    "feedback failed: OSError",
                    "the control service is not running (/run/spectranox/control/control.sock is missing)",
                    "database unreachable: [Errno -3] Temporary failure in name resolution"):
            self.assertTrue(problems_in(old), old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
