#!/usr/bin/env python3
"""The Settings app shows no internals in what a user reads (live-build/home-ui/spectranox-settings.py).

The owner's rule (docs/ERROR-MESSAGES.md): a message says in plain words what did not work and
what the person can do, and it is true. It never holds exception text, a file path of the OS,
an address of a Spectranox server, a server's reply, or the name of an internal part.

These tests force real failures (a web page where an update list should be, a refused
connection, a full disk, a missing file, a bad signature, a service that is not there) and
look at what the window would show. The window must be safe by itself: whatever text a
library or the settings service hands to it, the window shows its own sentence for the code
of the failure, and one fixed sentence for a code it does not know.

The module is loaded by path; GTK is never imported. Methods of the window are run on a
stand-in window without a display.
"""
import contextlib
import copy
import http.server
import importlib.util
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import (DetailLog, assert_plain, exception_text_uses,       # noqa: E402
                               problems_in)

# A scratch copy can be tested by naming it here (used to show that a test fails when a fix is undone).
APP_PATH = Path(os.environ.get("SPECTRANOX_SETTINGS_APP_FILE")
                or HERE / ".." / "live-build" / "home-ui" / "spectranox-settings.py")


def _load():
    spec = importlib.util.spec_from_file_location("spectranox_settings_plain", str(APP_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load()
import spectranox_guard as guard                                                    # noqa: E402
import spectranox_update as upd                                                     # noqa: E402

NOW = 1_800_000_000.0
KEY = "ABCDE-12345-ABCDE-12345-ABCDE"

# What libraries, the settings service and Python really hand to this window when something
# fails (collected by the audit of 2026-12-24, each one produced by running the code).
RAW = (
    "could not reach the update channel: Expecting value: line 1 column 1 (char 0)",
    "could not reach the update channel: <urlopen error [Errno -3] Temporary failure in name resolution>",
    "could not reach the update channel: HTTP Error 404: Not Found",
    "no update_url configured",
    "the settings.set request failed (PermissionError)",
    "unknown operation: feedback.send",
    "[Errno 13] Permission denied: '/var/lib/spectranox/control/state.json'",
    "'NoneType' object is not subscriptable",
    "the control service is not running (/run/spectranox/control/control.sock is missing)",
    "Could not save the activation: [Errno 28] No space left on device: '/var/lib/spectranox/guard/license.tmp'",
    "The cloud sign-in could not be saved (PermissionError).",
    "The AI settings could not be applied (KeyError).",
    "The hardware check failed (KeyError)",
    "feedback failed: OSError",
    "download: every download address failed: https://dl.spectranox.in/models/spectranox-4b.gguf: could not "
    "connect: [Errno -3] Temporary failure in name resolution",
    "blob: the AI engine (Ollama) is not answering at http://127.0.0.1:11434",
    "plan: not enough free space in the downloads folder (/var/lib/ollama/.ollama/spectranox-staging): "
    "2625 MB is needed and 900 MB is free",
    "internal error: KeyError: 'size'",
    "offline.server.base_url: must start with http:// or https://; the default is used",
    "The update service could not be started: Failed to start spectranox-update.service: Unit not found.",
    "manifest signature invalid: openssl failed: Could not read public key from /etc/spectranox/keys/vendor.pem",
)
# Pieces of the texts above that must never reach the screen.
MARKS = ("Errno", "Expecting value", "urlopen", "HTTP Error", "update_url", "settings.set", "feedback.send",
         "PermissionError", "KeyError", "OSError", "NoneType", "/var/", "/run/", "/etc/", ".sock", ".json",
         ".tmp", "spectranox.in", "127.0.0.1", "11434", "openssl", "manifest", "base_url", ".service",
         "the default is used", "Ollama")


def plain(case, text, allow=(), sentence=True, where=""):
    """The shared checker, and none of the marks of the raw texts."""
    assert_plain(text, allow=allow, sentence=sentence, where=where)
    for mark in MARKS:
        if not any(mark in a for a in allow):
            case.assertNotIn(mark, text, where)


def ent(**over):
    base = {"licensed": True, "status": "active", "status_reason": "", "edition": "student",
            "edition_label": "Free Edition", "edition_rank": 1, "max_tier": "4b", "max_params_b": 4.0,
            "features": dict(app.EDITION_FEATURES), "credits": {"balance": 0, "updated": None},
            "expires": "2027-06-30", "plan": None, "max_devices": 1, "device_blocked": False,
            "kill": {"cloud": False, "downloads": False, "byo": False}, "min_version_ok": True,
            "update_channel": "stable", "diagnostics": "errors", "diagnostics_locked": False}
    base.update(over)
    return base


def row(**over):
    base = {"id": "4b", "label": "4B", "params_b": 4, "state": "available", "allowed": True, "lock_reason": "",
            "fit": "cpu", "speed": "usable", "fit_reason": "Runs on the processor: needs 4.4 GB of memory, "
                                                          "5.6 GB is available for AI",
            "disk_ok": True, "installed": False, "installed_version": None, "model_id": "spectranox-4b",
            "available": True, "version": "1.2.0", "update_available": False, "size_mb": 2500, "active": False,
            "recommended": False, "cloud": True}
    base.update(over)
    return base


# =============================================================================
# 1. Every sentence the window can say about a failure is plain
# =============================================================================

class EverySentenceOfTheWindowIsPlain(unittest.TestCase):
    def test_the_fixed_sentences(self):
        tables = (app.ERROR_SENTENCES, app.OP_ERROR_SENTENCES, app.AI_OPS, app.ACTIVATION_SENTENCES,
                  app.CLOUD_LINK_SENTENCES, app.JOB_FAILURE_SENTENCES)
        said = [s for t in tables for s in t.values()]
        said += [s for s, _kind in app.UPDATE_SENTENCES.values()]
        said += [app.MSG_TRY_AGAIN, app.MSG_NOT_REACHED, app.MSG_UNREADABLE, app.MSG_KEY_FORMAT, app.MSG_ADDRESS,
                 app.MSG_UPDATE_NOT_STARTED, app.MSG_UPDATE_STARTED, app.MSG_NOT_REMOVED,
                 app.MSG_FEEDBACK_NOT_SAVED, app.MSG_NOT_ACTIVATED, app.MSG_NOT_LINKED, app.MSG_JOB_FAILED,
                 app.MSG_UPDATE_CHECK, app.MSG_INTEGRITY_NOT_DONE, " ".join(app.MSG_AI_SETTINGS)]
        # The plans on the License page (llm/test_settings_plans.py has the rest of their tests).
        said += list(app.PLANS_SENTENCES.values()) + list(app.PLAN_NOW_ENDED.values()) + [
            app.MSG_PLANS, app.MSG_PLANS_OLD, app.MSG_PLANS_OPENED, app.MSG_PLANS_NO_BROWSER, app.MSG_PLANS_WHERE,
            app.PLAN_NOW_NONE, app.PLAN_NOW_NOT_ACTIVE, app.PLAN_ENDED_CHOOSE]
        self.assertGreater(len(said), 70)
        for s in said:
            plain(self, s, where=s)

    def test_the_banner_texts_and_the_lines_for_a_terminal(self):
        for s in list(app.BANNER_TEXTS.values()) + [app.BANNER_OTHER, app.DAEMON_DOWN_TEXT]:
            plain(self, s, sentence=False, where=s)
            self.assertIn("changes are disabled", s)
        for s in (app.MSG_TERMINAL_READ, app.MSG_TERMINAL_PART, app.MSG_TERMINAL_NO_WINDOW):
            plain(self, s, sentence=False, where=s)

    def test_every_problem_with_the_ai_settings_in_every_state(self):
        codes = sorted(app.AI_SETTING_CODES) + ["internal", "", "something_new"]
        providers = ("builtin", "local_server", "spectranox", "openai", "anthropic", "custom", None)
        states = [ent(), ent(status="revoked"), ent(status="expired"), ent(status="suspended"),
                  ent(status="stale"), ent(device_blocked=True),
                  ent(kill={"cloud": True, "downloads": True, "byo": True}),
                  ent(features={k: False for k in app.EDITION_FEATURES})]
        seen = set()
        for e in states:
            for with_address in (False, True):
                s = copy.deepcopy(app.DEFAULT_SETTINGS)
                s["offline"]["tier"] = "8b"
                if with_address:
                    s["offline"]["server"]["base_url"] = "http://203.0.113.9:11434"
                snap = {"ent": e, "settings": s, "tiers": [dict(t, label=t["label"]) for t in app.TIERS]}
                for code in codes:
                    for pid in providers:
                        error, fix = app.ai_problem(code, snap, pid)
                        for part in (error, fix):
                            plain(self, part, where=f"{code}/{pid}")
                        seen.add(error)
        self.assertGreater(len(seen), 20)           # the cases really get different sentences

    def test_every_answer_of_a_provider(self):
        codes = ("auth", "credits", "rate", "refused", "bad_request", "not_found", "server", "network",
                 "timeout", "blocked", "config")
        for code in codes:
            for pid in ("builtin", "local_server", "spectranox", "openai", "anthropic", "custom", None, ""):
                plain(self, app.provider_problem(code, pid), where=f"{code}/{pid}")
        self.assertEqual(app.provider_problem("something_new", "openai"), "")

    def test_the_fix_sentences_name_the_parts_of_the_page_as_the_page_names_them(self):
        """The audit: fix sentences named "Settings > AI > Offline", "> Models", "> Online" and
        "Offline mode". The page says "On this device", "Model size", "Engine", "Online provider"."""
        src = APP_PATH.read_text(encoding="utf-8")
        for title in ("Model size", "Engine", "Online provider"):
            self.assertIn(f'"{title}")', src, title)               # a section the page really has
        every = []
        snap = {"ent": ent(), "settings": copy.deepcopy(app.DEFAULT_SETTINGS), "tiers": list(app.TIERS)}
        for code in sorted(app.AI_SETTING_CODES):
            for pid in ("builtin", "local_server", "spectranox", "openai", "custom"):
                every.append(" ".join(app.ai_problem(code, snap, pid)))
        text = " ".join(every)
        for wrong in ("Settings > AI", "Offline mode", "Online mode", "> Offline", "> Models", "> Online",
                      "spectranox-ai-settings", "run it as root"):
            self.assertNotIn(wrong, text, wrong)
        for right in ("under Model size", "under Engine", "under Online provider", "On this device"):
            self.assertIn(right, text, right)


# =============================================================================
# 2. A failed request: the window's own sentence for the code, never the text it was given
# =============================================================================

class AFailedRequestIsToldInTheWindowsOwnWords(unittest.TestCase):
    OPS = ("settings.set", "secrets.set", "cloud.link", "cloud.unlink", "models.download", "models.cancel",
           "models.remove", "models.use", "notices.ack", "license.activate", "update.apply", "update.check",
           "feedback.send", "policy.check", "ai.models", "ai.test", "")
    CODES = ("unavailable", "part_missing", "timeout", "denied", "bad_args", "internal", "unknown_op", "rate",
             "failed", "not_found", "not_installed", "too_large", "bad_reply", "error", "refused", "auth",
             "network", "server", "config", "key", "license", "local_check", "", "never_heard_of")

    def test_whatever_text_comes_with_a_failure_none_of_it_is_shown(self):
        for raw in RAW:
            for code in self.CODES:
                for op in self.OPS:
                    said = app.error_message(app.BackendError(code, raw), op)
                    plain(self, said, where=f"{op}/{code}")
                    self.assertNotIn(raw, said)

    def test_a_fault_of_python_inside_the_window_gets_the_fixed_sentence(self):
        faults = (PermissionError(13, "Permission denied", "/var/lib/spectranox/control/state.json"),
                  TypeError("'NoneType' object is not subscriptable"), KeyError("effective"),
                  OSError(28, "No space left on device"), ValueError("Expecting value: line 1 column 1 (char 0)"),
                  RuntimeError(""))
        for exc in faults:
            for op in ("policy.check", "settings.set", ""):
                self.assertEqual(app.error_message(exc, op), app.MSG_TRY_AGAIN, repr(exc))

    def test_an_unknown_code_gets_the_fixed_sentence(self):
        for code in ("internal", "unknown_op", "error", "never_heard_of", ""):
            self.assertEqual(app.error_message(app.BackendError(code, "the settings.set request failed "
                                                                      "(PermissionError)"), "settings.set"),
                             app.MSG_TRY_AGAIN)

    def test_the_known_codes_keep_their_meaning(self):
        m = app.error_message
        self.assertEqual(m(app.BackendError("unavailable"), "settings.set"), app.MSG_NOT_REACHED)
        self.assertIn("could not be reached", app.MSG_NOT_REACHED)
        self.assertIn("in time", m(app.BackendError("timeout"), "settings.set"))
        self.assertIn("not allowed", m(app.BackendError("denied"), "settings.set"))
        self.assertIn("nothing was saved", m(app.BackendError("bad_args", RAW[18]), "settings.set"))
        self.assertEqual(m(app.BackendError("bad_args", RAW[18]), "settings.set", field="address"), app.MSG_ADDRESS)
        self.assertEqual(m(app.BackendError("bad_args"), "license.activate"), app.MSG_KEY_FORMAT)
        self.assertEqual(m(app.BackendError("bad_args"), "cloud.link"), app.MSG_KEY_FORMAT)
        self.assertIn("few seconds", m(app.BackendError("rate"), "license.activate"))
        self.assertEqual(m(app.BackendError("failed", RAW[19]), "update.apply"), app.MSG_UPDATE_NOT_STARTED)
        self.assertIn("no longer running", m(app.BackendError("not_found"), "models.cancel"))
        self.assertIn("Download it first", m(app.BackendError("not_installed"), "models.use"))

    def test_a_paid_download_that_was_not_charged_says_why(self):
        m = lambda code: app.error_message(app.BackendError(code, RAW[6]), "models.download")     # noqa: E731
        self.assertIn("enough credits", m("no_credits"))
        self.assertIn("License page", m("no_credits"))
        self.assertIn("internet connection", m("offline"))
        self.assertIn("few minutes", m("service_problem"))
        self.assertIn("license key again", m("no_token"))
        for code in ("no_credits", "offline", "service_problem", "no_token", "throttled", "bad_args"):
            self.assertNotEqual(m(code), app.MSG_TRY_AGAIN, code)
            plain(self, m(code), where=code)

    def test_a_missing_part_is_not_called_a_service_that_is_not_running(self):
        """The service uses the code "unavailable" for a missing part of the OS. The window's
        "unavailable" means "the service could not be reached": the two get different sentences."""
        missing = app.error_message(app.BackendError("part_missing"), "models.download")
        self.assertIn("missing", missing)
        self.assertNotIn("reached", missing)
        self.assertNotIn("not running", missing)
        self.assertNotEqual(missing, app.error_message(app.BackendError("unavailable"), "models.download"))

    def test_a_slow_provider_is_not_called_a_slow_settings_service(self):
        """ai.models failing with the provider's "timeout" used to read "The Spectranox settings
        service did not answer in time"."""
        said = app.error_message(app.BackendError("timeout", "The AI did not answer in time"), "ai.models",
                                 provider="openai")
        self.assertNotIn("settings service", said)
        self.assertIn("in time", said)

    def test_load_models_explains_by_the_code_and_the_provider(self):
        snap = {"ent": ent(), "settings": copy.deepcopy(app.DEFAULT_SETTINGS)}
        m = lambda code, pid: app.error_message(app.BackendError(code, RAW[5]), "ai.models", snap, pid)  # noqa: E731
        self.assertEqual(m("key", "openai"),
                         "No API key is saved for OpenAI. Paste your key under Online provider and press Save key.")
        self.assertIn("did not accept the API key", m("auth", "anthropic"))
        self.assertIn("Spectranox Cloud could not be reached", m("network", "spectranox"))
        # Spectranox Cloud has no address the user could check (the audit: "check ... the server address").
        self.assertNotIn("address", m("network", "spectranox"))
        self.assertIn("address", m("network", "custom"))
        self.assertEqual(m("internal", "openai"), "The models could not be loaded. Try again.")
        self.assertEqual(m("unavailable", "openai"), app.MSG_NOT_REACHED)


# =============================================================================
# 3. The Updates page, with the real updater and real failures
# =============================================================================

WEB_PAGE = (b"<!doctype html>\n<html lang=\"en\"><head><title>Spectranox</title></head><body><div id=\"root\">"
            b"</div></body></html>\n")


class _Answers(http.server.BaseHTTPRequestHandler):
    status, body, ctype = 200, WEB_PAGE, "text/html"

    def do_GET(self):                                                              # noqa: N802
        self.send_response(self.status)
        self.send_header("Content-Type", self.ctype)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *a):
        pass


class TheUpdatesPage(unittest.TestCase):
    """The owner's case and its neighbours, end to end: the real spectranox_update.check()
    against a local stand-in for the update address, then what the page shows."""

    SNAP = {"ent": ent(), "os_version": "1.3.2", "state": {"sync": {"last_ok": NOW - 600}}}

    def setUp(self):
        self.log = DetailLog(self, upd.guard)
        self.enterContext(mock.patch.object(upd, "control_release", lambda _cfg=None: None))
        self.enterContext(mock.patch.object(upd, "installed_version", lambda: "1.3.2"))

    def serve(self, status=200, body=WEB_PAGE, ctype="text/html"):
        handler = type("H", (_Answers,), {"status": status, "body": body, "ctype": ctype})
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/securityos/updates"

    def check(self, update_url):
        cfg = dict(upd.guard.DEFAULT_CONFIG)
        cfg.update(firebase_db_url="", site_url="", update_channel="stable", network_timeout_sec=3,
                   update_url=update_url)
        return upd.check(cfg)

    def shown(self, answer):
        v = app.update_view(self.SNAP, answer, now=NOW)
        plain(self, v["line"], where="the line of the Updates card")
        plain(self, v["checked"], sentence=False)
        self.assertNotIn(str(answer.get("reason")) + ":", v["line"])
        return v

    def test_a_web_page_instead_of_the_update_list_the_owners_case(self):
        answer = self.check(self.serve())
        v = self.shown(answer)
        self.assertEqual(answer["code"], "server_problem")
        self.assertEqual(v["line"], "The update service is not ready right now. Nothing is wrong with your "
                                    "computer. Try again later.")
        self.assertEqual(v["kind"], "error")
        self.assertNotIn("Could not check for updates:", v["line"])
        self.assertNotIn("reach", v["line"])                       # the address WAS reached
        self.assertIn("Expecting value", self.log.text())          # the detail is in root's log only

    def test_not_found_and_a_server_error(self):
        for status in (404, 500):
            v = self.shown(self.check(self.serve(status, b"<html><body>nginx/1.24</body></html>")))
            self.assertEqual(v["line"], app.UPDATE_SENTENCES["server_problem"][0], status)
            self.assertEqual(v["kind"], "error")

    def test_a_refused_connection_is_no_internet(self):
        answer = self.check("http://127.0.0.1:9/securityos/updates")
        v = self.shown(answer)
        self.assertEqual(answer["code"], "offline")
        self.assertEqual(v["line"], "Could not check for updates. Check the internet connection and try again.")
        self.assertEqual(v["kind"], "error")

    def test_no_update_address_is_plain_information_not_an_error(self):
        v = self.shown(self.check(""))
        self.assertEqual(v["line"], "Updates are not set up on this computer.")
        self.assertEqual(v["kind"], "info")

    def test_an_unusable_update_address(self):
        v = self.shown(self.check("spectranox.in/securityos/updates"))
        self.assertEqual(v["line"], "Updates are not set up correctly on this computer. Contact support.")
        self.assertEqual(v["kind"], "error")

    def test_a_real_update_list_is_shown_as_before(self):
        body = json.dumps({"version": "1.4.0", "url": "https://example.com/u.tar.zst", "sha256": "ab" * 32,
                           "notes": "Faster downloads."}).encode()
        answer = self.check(self.serve(200, body, "application/json"))
        if answer.get("available"):                     # the list's own rules are the updater's business
            v = app.update_view(self.SNAP, answer, now=NOW)
            self.assertEqual(v["line"], "Spectranox Security OS 1.4.0 is ready to install.")
            self.assertTrue(v["available"])

    def test_up_to_date_by_its_code(self):
        v = app.update_view(self.SNAP, {"available": False, "latest": "1.3.2", "meta": {}, "checked": True,
                                        "code": "up_to_date", "reason": "whatever the library says"}, now=NOW)
        self.assertEqual((v["line"], v["kind"]), ("Spectranox Security OS is up to date.", "good"))

    def test_the_sentence_is_chosen_by_the_code_never_by_the_reason(self):
        for raw in RAW:
            for code in ("offline", "server_problem", "not_set_up", "setup_problem", "", "never_heard_of"):
                answer = {"available": False, "latest": None, "meta": None, "checked": False, "code": code,
                          "reason": raw}
                v = app.update_view(self.SNAP, answer, now=NOW)
                plain(self, v["line"], where=f"{code}: {raw}")
                expected = app.UPDATE_SENTENCES.get(code, (app.MSG_UPDATE_CHECK, "error"))
                self.assertEqual((v["line"], v["kind"]), expected)
        # The answer of the updater before codes existed: no code, the old words. Nothing of it is shown.
        old = {"available": False, "latest": None, "meta": None, "reason": RAW[0], "unreachable": True}
        self.assertEqual(app.update_view(self.SNAP, old, now=NOW)["line"], app.MSG_UPDATE_CHECK)
        # ... and "up to date" is not recognised by its words any more.
        words = {"available": False, "latest": "1.3.2", "meta": {}, "reason": "up to date"}
        self.assertEqual(app.update_view(self.SNAP, words, now=NOW)["line"], app.MSG_UPDATE_CHECK)

    def test_the_windows_sentences_are_the_updaters_word_for_word(self):
        for code, (sentence, _kind) in app.UPDATE_SENTENCES.items():
            self.assertEqual(sentence, upd.REASONS[code], code)
        self.assertEqual(app.UPDATE_SENTENCES["not_set_up"][1], "info")
        for code in ("offline", "server_problem", "setup_problem"):
            self.assertEqual(app.UPDATE_SENTENCES[code][1], "error", code)

    def test_a_version_that_is_not_a_version_is_not_shown(self):
        bad = {"available": True, "latest": "<!doctype html>", "meta": {}, "checked": True, "code": "available"}
        v = app.update_view(self.SNAP, bad, now=NOW)
        self.assertFalse(v["available"])
        plain(self, v["line"])

    def test_the_source_does_not_compare_the_words_of_a_reason(self):
        src = APP_PATH.read_text(encoding="utf-8")
        for old in ('not in ("up to date",)', 'reason.startswith("manifest', '"signature" in reason',
                    "Could not check for updates: {", "m.group(0)"):
            self.assertNotIn(old, src, old)


# =============================================================================
# 4. The window's actions, run on a stand-in window (no display)
# =============================================================================

class Status:
    def __init__(self):
        self.kind, self.text, self.history = "", "", []

    def set(self, kind, text):
        self.kind, self.text = kind, text
        self.history.append((kind, text))


class Entry:
    def __init__(self, text=""):
        self.text = text

    def get_text(self):
        return self.text

    def set_text(self, text):
        self.text = text

    def set_active(self, _on):
        pass

    def get_active(self):
        return False


class Buffer(Entry):
    def get_buffer(self):
        return self

    def get_start_iter(self):
        return 0

    def get_end_iter(self):
        return -1

    def get_text(self, *_a):
        return self.text


class Scripted(app.DemoBackend):
    """The demo backend, with chosen operations answering what the test says. Details the
    window hands in are collected in .details."""

    def __init__(self, scenario="student", answers=None):
        super().__init__(scenario, now=NOW)
        self.answers = dict(answers or {})
        self.details = []
        self.asked = []

    def call(self, op, args=None, timeout=30.0):
        self.asked.append(op)
        if op in self.answers:
            a = self.answers[op]
            if isinstance(a, BaseException):
                raise a
            return a(args or {}) if callable(a) else a
        return super().call(op, args, timeout)

    def _detail(self, code, detail):
        self.details.append((code, detail))


class Window:
    """A stand-in for SettingsWindow: the real methods, background work done at once."""

    for _name in ("op", "_finish_bg", "_check_updates", "_install_update", "_tile_action", "_activate_key",
                  "_connect_cloud", "_save", "_load_models", "_test_server", "_test_provider", "_mark_all",
                  "_check_target", "_send_feedback", "_on_snapshot", "_disconnect_cloud"):
        locals()[_name] = getattr(app.SettingsWindow, _name)
    del _name

    def __init__(self, backend, key=KEY):
        self.backend, self.key, self.demo = backend, key, True
        self.snap = backend.snapshot()
        self.update_check, self.rendered, self.refreshed = None, None, 0
        for name in ("upd_status", "detail_status", "lic_status", "fb_status", "not_status", "tg_status",
                     "mode_status", "srv_status"):
            setattr(self, name, Status())
        for pid in app.PROVIDER_ORDER:
            setattr(self, f"form_{pid}", {"status": Status(), "mstatus": Status(), "model": Entry("gpt-5"),
                                          "url": Entry("https://ai.example.com/v1")})
        self.srv_url, self.srv_model, self.tg_entry = Entry(""), Entry(""), Entry("example.com")
        self.srv_kind = mock.Mock(value="ollama")
        self.fb_text, self.fb_contact, self.fb_attach = Buffer("It broke."), Entry(""), Entry("")
        self.fb_cat, self.fb_rating, self.fb_stars = mock.Mock(value="bug"), None, []

    def run_bg(self, fn, done=None):
        try:
            res = (True, fn())
        except Exception as exc:                                                   # noqa: BLE001
            res = (False, exc)
        self._finish_bg(done, res)

    def refresh(self, light=False):
        self.refreshed += 1

    def _after_refresh(self):
        pass

    def render(self):
        pass

    def _render_updates(self):
        # The demo's clock is NOW; a check that worked is stamped with the real clock.
        fresh = isinstance(self.update_check, dict) and "checked_at" in self.update_check
        self.rendered = app.update_view(self.snap, self.update_check, now=None if fresh else NOW)

    def ask_key(self, _title, _text, _button, on_key):
        on_key(self.key)

    def open_url(self, _url):
        return True


class TheWindowsActions(unittest.TestCase):
    def window(self, answers=None, scenario="student"):
        self.backend = Scripted(scenario, answers)
        return Window(self.backend)

    # --- Updates: "Last checked" ---------------------------------------------------------------
    def test_a_failed_check_does_not_read_last_checked_just_now(self):
        failed = {"available": False, "current": "1.3.2", "latest": None, "meta": None, "checked": False,
                  "code": "server_problem", "reason": upd.REASONS["server_problem"]}
        w = self.window({"update.check": failed})
        w._check_updates()
        self.assertNotIn("checked_at", w.update_check)
        self.assertNotEqual(w.rendered["checked"], "just now")
        self.assertEqual(w.rendered["checked"], "10 minutes ago")       # the last time that worked
        self.assertEqual(w.rendered["line"], upd.REASONS["server_problem"])

    def test_a_check_that_worked_reads_just_now(self):
        w = self.window()
        w._check_updates()
        self.assertEqual(w.rendered["checked"], "just now")
        self.assertTrue(w.rendered["available"])

    def test_a_time_the_service_sends_with_a_failed_check_is_not_believed(self):
        failed = {"available": False, "latest": None, "meta": None, "checked": False, "code": "offline",
                  "reason": "x", "checked_at": "2099-01-01T00:00:00Z"}
        w = self.window({"update.check": failed})
        w._check_updates()
        self.assertNotIn("checked_at", w.update_check)

    # --- Updates: "Install now" ----------------------------------------------------------------
    def test_install_now_says_only_what_is_true(self):
        """The service starts the updater and answers at once; no part of the OS tells the user
        later how it ended. So the sentence promises no message and says how to find out."""
        w = self.window()
        w._install_update()
        self.assertEqual(w.upd_status.kind, "good")
        plain(self, w.upd_status.text)
        self.assertNotIn("You will be told", w.upd_status.text)
        self.assertNotIn("is being downloaded", w.upd_status.text)
        self.assertIn("Check now", w.upd_status.text)

    def test_an_update_that_could_not_be_started(self):
        w = self.window({"update.apply": app.BackendError("failed", RAW[19])})
        w._install_update()
        self.assertEqual((w.upd_status.kind, w.upd_status.text), ("error", app.MSG_UPDATE_NOT_STARTED))
        w = self.window({"update.apply": {"started": False}})
        w._install_update()
        self.assertEqual((w.upd_status.kind, w.upd_status.text), ("error", app.MSG_UPDATE_NOT_STARTED))

    # --- Model size: Remove ---------------------------------------------------------------------
    def test_a_model_that_was_kept_is_not_called_removed(self):
        for reason in ("your AI settings use this model: choose another model under Settings > AI before "
                       "removing it", "the AI engine could not remove spectranox-4b:1.2.0: HTTP 500"):
            w = self.window({"models.remove": {"ok": False, "reason": reason, "model_id": "spectranox-4b"}})
            w._tile_action("remove", "spectranox-4b")
            self.assertEqual(w.detail_status.kind, "error")
            self.assertEqual(w.detail_status.text, app.MSG_NOT_REMOVED)
            self.assertNotIn("was removed", w.detail_status.text)
            plain(self, w.detail_status.text)

    def test_why_a_model_was_kept_is_told_by_its_code_with_the_pages_own_names(self):
        for code, sentence in app.NOT_REMOVED_SENTENCES.items():
            kind, said = app.remove_view({"ok": False, "code": code, "reason": RAW[6]})
            self.assertEqual((kind, said), ("error", sentence))
            plain(self, said)
            self.assertNotIn("Settings > AI", said)
        self.assertIn("under Model size", app.NOT_REMOVED_SENTENCES["in_use"])
        self.assertEqual(app.remove_view({"ok": False, "code": "new_code", "reason": RAW[6]})[1],
                         app.MSG_NOT_REMOVED)
        self.assertEqual(app.remove_view(None), ("error", app.MSG_NOT_REMOVED))

    def test_install_now_with_automatic_updates_switched_off(self):
        """The service refuses with the code auto_off: nothing is installed, and the page says so
        instead of "being downloaded"."""
        w = self.window({"update.apply": app.BackendError("auto_off", "x")})
        w._install_update()
        self.assertEqual(w.upd_status.kind, "error")
        self.assertEqual(w.upd_status.text, upd.REASONS["auto_off"])
        self.assertIn("nothing was installed", w.upd_status.text)

    def test_a_model_that_was_removed_is_called_removed(self):
        w = self.window({"models.remove": {"ok": True, "reason": "", "model_id": "spectranox-1-5b"}})
        w._tile_action("remove", "spectranox-1-5b")
        self.assertEqual((w.detail_status.kind, w.detail_status.text),
                         ("good", "The model was removed from this device."))
        w = self.window()                                          # the demo really removes it
        w._tile_action("remove", "spectranox-1-5b")
        self.assertEqual(w.detail_status.kind, "good")

    # --- License ---------------------------------------------------------------------------------
    def test_an_activation_that_could_not_be_saved_a_full_disk(self):
        w = self.window({"license.activate": {"ok": False, "code": "storage", "reason": RAW[9]}})
        w._activate_key()
        self.assertEqual(w.lic_status.kind, "error")
        self.assertEqual(w.lic_status.text, "Your key was accepted, but this computer could not save the "
                                            "activation. Restart the computer and try again.")
        plain(self, w.lic_status.text)

    def test_every_answer_to_a_license_key(self):
        for code in ("offline", "blocked", "denied", "format", "unknown", "revoked", "expired", "storage",
                     "server_problem", "not_set_up", "demo", "unknown_machine", "device_limit", "device_removed",
                     "device_blocked", "throttled", "", "never_heard_of"):
            for raw in RAW[:10]:
                kind, said = app.activation_view({"ok": False, "code": code, "reason": raw})
                self.assertEqual(kind, "error")
                plain(self, said, where=code)
        self.assertEqual(app.activation_view({"ok": False, "code": "never_heard_of", "reason": RAW[9]})[1],
                         app.MSG_NOT_ACTIVATED)
        self.assertEqual(app.activation_view({"ok": False, "code": "expired",
                                              "license": {"expires": "2026-03-31"}})[1],
                         "This license key expired on 31 Mar 2026.")
        self.assertEqual(app.activation_view({"ok": True, "code": "ok", "reason": "Activated."}),
                         ("good", "The license key was activated on this device."))
        self.assertEqual(app.activation_view(None)[0], "error")

    def test_a_cloud_sign_in_that_could_not_be_saved(self):
        w = self.window({"cloud.link": {"ok": False, "reason": RAW[10]}})
        w._connect_cloud(w.lic_status)
        self.assertEqual((w.lic_status.kind, w.lic_status.text), ("error", app.MSG_NOT_LINKED))
        plain(self, w.lic_status.text)
        w = self.window({"cloud.link": {"ok": True, "reason": RAW[10]}})
        w._connect_cloud(w.lic_status)
        self.assertEqual((w.lic_status.kind, w.lic_status.text),
                         ("good", "This device is now connected to Spectranox Cloud."))

    # --- Feedback --------------------------------------------------------------------------------
    def test_feedback_that_could_not_be_kept(self):
        w = self.window({"feedback.send": {"queued": False, "reason": RAW[13]}})
        w._send_feedback()
        self.assertEqual((w.fb_status.kind, w.fb_status.text), ("error", app.MSG_FEEDBACK_NOT_SAVED))
        self.assertEqual(w.fb_text.text, "It broke.")              # the words are kept, to send again
        w = self.window()
        w._send_feedback()
        self.assertEqual(w.fb_status.kind, "good")
        self.assertEqual(w.fb_text.text, "")

    # --- Any request ------------------------------------------------------------------------------
    def test_a_request_the_service_fails_shows_the_fixed_sentence_under_the_button(self):
        for raw in RAW:
            w = self.window({"settings.set": app.BackendError("internal", raw)})
            w._save({"mode": "online"}, w.mode_status)
            self.assertEqual((w.mode_status.kind, w.mode_status.text), ("error", app.MSG_TRY_AGAIN))

    def test_a_fault_of_python_in_the_backend_goes_to_roots_log_not_to_the_screen(self):
        fault = PermissionError(13, "Permission denied", "/var/lib/spectranox/control/state.json")
        w = self.window({"policy.check": fault})
        w._check_target()
        self.assertEqual((w.tg_status.kind, w.tg_status.text), ("error", app.MSG_TRY_AGAIN))
        self.assertEqual(len(self.backend.details), 1)
        code, detail = self.backend.details[0]
        self.assertEqual(code, "window")
        self.assertIn("policy.check", detail)
        self.assertIn("PermissionError", detail)
        self.assertIn("/var/lib/spectranox/control/state.json", detail)

    def test_an_address_that_is_not_accepted_says_what_an_address_looks_like(self):
        w = self.window({"settings.set": app.BackendError("bad_args", RAW[18])})
        w._save({"offline": {"server": {"base_url": "ftp:/x"}}}, w.srv_status)
        self.assertEqual(w.srv_status.text, app.MSG_ADDRESS)
        self.assertNotIn("the default is used", w.srv_status.text)        # nothing was saved, nothing "used"
        w._save({"offline": {"server": {"model": "x"}}}, w.srv_status)
        self.assertIn("nothing was saved", w.srv_status.text)

    def test_a_test_of_the_other_server_is_explained_by_what_was_typed(self):
        w = self.window()
        w._test_server()                                           # no address typed
        self.assertEqual(w.srv_status.text, "No address is set for the other AI server. Type its address "
                                            "under Engine.")
        w.srv_url.text = "http://192.168.1.20:11434"
        w._test_server()                                           # the demo refuses the connection
        self.assertEqual(w.srv_status.kind, "error")
        self.assertIn("under Engine", w.srv_status.text)
        plain(self, w.srv_status.text)

    def test_load_models_and_test_connection_failures(self):
        w = self.window({"ai.models": app.BackendError("network", "Could not reach the AI service at "
                                                                  "gw.spectranox.in; check the network")})
        w._load_models("spectranox")
        self.assertEqual(w.form_spectranox["mstatus"].text,
                         "Spectranox Cloud could not be reached. Check the internet connection and try again.")
        w = self.window({"ai.test": {"ok": False, "latency_ms": 31, "models": None, "code": "network",
                                     "detail": "Could not reach the AI service at gw.spectranox.in; check the "
                                               "network connection and the server address in AI settings."}})
        w._test_provider("spectranox")
        self.assertEqual(w.form_spectranox["status"].text,
                         "Spectranox Cloud could not be reached. Check the internet connection and try again.")
        w = self.window({"ai.test": {"ok": False, "code": "internal", "error": RAW[11],
                                     "fix": "Run 'spectranox-ai-settings reset' to go back to the default "
                                            "settings."}})
        w._test_provider("openai")
        self.assertEqual(w.form_openai["status"].text, "The connection test failed. Try again.")

    def test_marking_notices_as_read_when_the_service_fails(self):
        w = self.window({"notices.ack": app.BackendError("internal", RAW[4])})
        w._mark_all()
        self.assertEqual((w.not_status.kind, w.not_status.text), ("error", app.MSG_TRY_AGAIN))

    # --- What a terminal shows ---------------------------------------------------------------------
    def test_the_terminal_gets_plain_lines_and_root_gets_the_detail(self):
        w = self.window()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            w._on_snapshot(False, PermissionError(13, "Permission denied", "/var/lib/spectranox/settings/ai.json"))

            def broken(_ok, _value):
                raise KeyError("effective")
            w._finish_bg(broken, (True, 1))
        lines = err.getvalue().splitlines()
        self.assertEqual(lines, ["spectranox-settings: the settings could not be read. Try again.",
                                 "spectranox-settings: a part of the window could not be shown. Close the "
                                 "window and open it again."])
        for line in lines:
            plain(self, line, sentence=False)
        self.assertEqual([c for c, _d in self.backend.details], ["snapshot", "window"])
        self.assertIn("/var/lib/spectranox/settings/ai.json", self.backend.details[0][1])
        self.assertIn("KeyError", self.backend.details[1][1])

    def test_no_window_is_said_in_plain_words(self):
        err = io.StringIO()
        with mock.patch.object(app, "_import_gtk", side_effect=ImportError("No module named 'gi'")), \
                mock.patch.object(app, "keep_detail") as kept, contextlib.redirect_stderr(err), \
                mock.patch.dict(os.environ):
            os.environ.pop("SPECTRANOX_SETTINGS_DEMO", None)
            self.assertEqual(app.main(["spectranox-settings"]), 3)
        self.assertEqual(err.getvalue(), "spectranox-settings: the window could not be opened on this screen.\n")
        self.assertIn("No module named 'gi'", kept.call_args[0][2])
        err = io.StringIO()
        with mock.patch.object(app, "_import_gtk", side_effect=ImportError("x")), \
                mock.patch.object(app, "keep_detail") as kept, contextlib.redirect_stderr(err):
            app.main(["spectranox-settings", "--demo", "student"])
        kept.assert_not_called()                                   # the demo touches no socket

    def test_feedback_without_words(self):
        self.assertEqual(app.feedback_view({"queued": False, "code": "empty", "reason": RAW[13]}),
                         ("error", "Write a few words first."))
        self.assertEqual(app.feedback_view({"queued": False, "code": "failed", "reason": RAW[13]}),
                         ("error", app.MSG_FEEDBACK_NOT_SAVED))
        self.assertEqual(app.feedback_view(None), ("error", app.MSG_FEEDBACK_NOT_SAVED))


# =============================================================================
# 5. The views: what the pages show for a library's answer
# =============================================================================

class WhatThePagesShow(unittest.TestCase):
    def test_a_failed_download_never_shows_the_reason_it_was_given(self):
        for raw in RAW:
            jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "failed", "error": raw}]
            lines = app.detail_view(row(), ent(), jobs=jobs)["lines"]
            self.assertIn((app.MSG_JOB_FAILED, "error"), lines)
            for text, _kind in lines:
                plain(self, text)

    def test_a_failed_download_with_a_code_says_what_to_do(self):
        for code, sentence in app.JOB_FAILURE_SENTENCES.items():
            jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "failed", "code": code, "error": RAW[14]}]
            self.assertIn((sentence, "error"), app.detail_view(row(), ent(), jobs=jobs)["lines"], code)
        jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "failed", "code": "never_heard_of"}]
        self.assertIn((app.MSG_JOB_FAILED, "error"), app.detail_view(row(), ent(), jobs=jobs)["lines"])

    def test_a_hardware_check_that_failed(self):
        v = app.hardware_view({"ram_mb": 8192}, {"tier": None, "where": "none", "why": RAW[12], "per_tier": {}})
        self.assertEqual(v["recommendation"], "This computer could not be checked, so no model size is "
                                              "recommended. Choose one yourself.")
        plain(self, v["recommendation"])
        ok = app.hardware_view({"ram_mb": 8192}, {"tier": "4b", "why": "4B runs on the processor of this device"})
        self.assertEqual(ok["recommendation"], "Recommended: 4B runs on the processor of this device.")
        none = app.hardware_view({}, {"tier": None, "why": "No model your edition allows fits this machine"})
        self.assertEqual(none["recommendation"], "No model your edition allows fits this machine.")

    def test_a_hardware_check_that_says_by_its_code_that_it_did_not_work(self):
        v = app.hardware_view({}, {"tier": None, "where": "none", "code": "not_checked", "why": "whatever",
                                   "per_tier": {}})
        self.assertEqual(v["recommendation"], "This computer could not be checked, so no model size is "
                                              "recommended. Choose one yourself.")

    def test_every_code_of_the_real_model_manager_has_a_sentence_here(self):
        try:
            import spectranox_models as models
        except Exception:                                                          # noqa: BLE001
            self.skipTest("the model manager cannot be loaded here")
        table = getattr(models, "REASONS", None)
        if not isinstance(table, dict):
            self.skipTest("the model manager gives no table of codes")
        general = ("cancelled", "failed")                  # not a fault / the fixed sentence
        for code in table:
            if code in app.NOT_REMOVED_SENTENCES or code in general:
                continue
            self.assertIn(code, app.JOB_FAILURE_SENTENCES, code)
        for code in ("not_installed", "in_use", "is_default", "not_removed"):
            if code in table:
                self.assertIn(code, app.NOT_REMOVED_SENTENCES, code)

    def test_every_code_of_the_real_cloud_sign_in_has_a_sentence_here(self):
        try:
            import spectranox_ai_settings as ai
        except Exception:                                                          # noqa: BLE001
            self.skipTest("the AI settings cannot be loaded here")
        table = getattr(ai, "LINK_REASONS", None)
        if not isinstance(table, dict):
            self.skipTest("the AI settings give no table of codes")
        for code in table:
            if code != "linked":
                self.assertIn(code, app.CLOUD_LINK_SENTENCES, code)

    def test_remarks_of_a_library_that_carry_internals_are_left_out(self):
        bad = row(fit_reason="could not read /proc/meminfo: [Errno 13] Permission denied",
                  lock_reason="ent.max_tier is None", state="locked")
        for text, _kind in app.detail_view(bad, ent())["lines"]:
            plain(self, text)
        self.assertEqual(app.tile_view(bad, ent(), None, list(app.TIERS))["tooltip"], "")
        hw = {"gpus": [{"vendor": "nvidia", "name": "NVIDIA GeForce MX150", "accelerated": False,
                        "why": "nvidia-smi exited with rc=9 (/usr/bin/nvidia-smi)"}]}
        self.assertEqual(app.hardware_view(hw)["gpu_note"], "")
        good = row(fit_reason="Runs on the processor: needs 4.4 GB of memory, 5.6 GB is available for AI")
        self.assertIn(("Runs on the processor: needs 4.4 GB of memory, 5.6 GB is available for AI.", "info"),
                      app.detail_view(good, ent())["lines"])

    def test_the_screen_for_remarks_knows_the_marks_of_internals(self):
        for raw in RAW:
            self.assertTrue(app.looks_internal(raw), raw)
            self.assertEqual(app.shown(raw, "fallback"), "fallback")
        for fine in ("Runs on the graphics card: needs about 5.1 GB of graphics memory",
                     "Payment for this license is overdue", "Your Free Edition includes models up to 4B.",
                     "NVIDIA card found, but the NVIDIA driver is not installed, so AI runs on the processor",
                     "Security, yearly", "No graphics card is passed through to this virtual machine"):
            self.assertFalse(app.looks_internal(fine), fine)
            self.assertEqual(app.shown(fine), fine)

    def test_the_plan_row_shows_a_name_never_a_record(self):
        def plan_row(plan):
            snap = {"ent": ent(plan=plan), "state": {"license": {"present": True, "key_hash": "ab" * 16}},
                    "device_id": "3f9a6c21d07e4b58a1c2e9f4"}
            return dict(app.license_view(snap)["rows"])["Plan"]
        self.assertEqual(plan_row({"name": "Pro", "status": "active", "period_end": "2027-01-01"}), "Pro")
        self.assertEqual(plan_row({"status": "active", "period_end": "2027-01-01"}), "Not set")
        self.assertEqual(plan_row("Security, yearly"), "Security, yearly")
        self.assertEqual(plan_row(None), "Not set")
        self.assertEqual(plan_row(["x"]), "Not set")

        def devices(value):
            snap = {"ent": ent(max_devices=value), "state": {"license": {"present": True}}}
            return dict(app.license_view(snap)["rows"])["Devices allowed"]
        self.assertEqual([devices(v) for v in (2, "5", 0, None, True, {"max": 2}, "many")],
                         ["2", "5", "Not set", "Not set", "Not set", "Not set", "Not set"])
        for value in ({"name": "Pro", "status": "active"}, {"status": "active"}, "Security, yearly"):
            self.assertNotIn("{", plan_row(value))
            self.assertNotIn("status", plan_row(value))

    def test_the_license_row_shows_no_piece_of_the_key_hash(self):
        snap = {"ent": ent(), "state": {"license": {"present": True, "key_hash": "7c41d2a9e0b35f86c1d4a7e29b30f5c8"}},
                "device_id": "3f9a6c21d07e4b58a1c2e9f4"}
        rows = dict(app.license_view(snap)["rows"])
        self.assertEqual(rows["License"], "Activated on this device")
        self.assertNotIn("7c41d2a9", json.dumps(app.license_view(snap)))
        for title, value in rows.items():
            if title != "Device ID":                # shown on purpose: support asks for it
                plain(self, value, sentence=False, where=title)

    def test_a_license_reason_with_internals_is_left_out(self):
        snap = {"ent": ent(status="suspended", status_reason="HTTP 403 from /licenses/7c41d2a9.json"),
                "state": {"license": {"present": True}}}
        self.assertNotIn("Reason", dict(app.license_view(snap)["rows"]))
        snap["ent"]["status_reason"] = "payment is overdue"
        self.assertEqual(dict(app.license_view(snap)["rows"])["Reason"], "Payment is overdue.")

    def test_a_target_check_is_told_in_the_windows_own_words(self):
        c = app.check_result_view
        self.assertEqual(c([{"target": "a.com", "allowed": True, "reason": "the scope policy is open"}]),
                         ("a.com is allowed.", "good"))
        self.assertEqual(c([{"target": "b.gov.in", "allowed": False, "rule": "*.gov.in",
                             "reason": "b.gov.in is blocked by your license policy (rule: *.gov.in)"}]),
                         ("b.gov.in is blocked by a rule of your license (*.gov.in).", "error"))
        self.assertEqual(c([{"target": "c.org", "allowed": False, "rule": None, "reason": RAW[6]}],
                           {"mode": "allowlist"}),
                         ("c.org is blocked: it is not one of the targets your license permits.", "error"))
        self.assertEqual(c([{"target": "c.org", "allowed": False, "reason": RAW[6]}]),
                         ("c.org is blocked by your license.", "error"))
        self.assertEqual(c({"ok": False, "error": RAW[6]}), ("The target could not be checked. Try again.", "error"))
        for raw in RAW:
            for allowed in (True, False):
                text, _kind = c([{"target": "c.org", "allowed": allowed, "reason": raw}])
                plain(self, text, allow=("c.org",), sentence=False)     # it starts with what the user typed

    def test_the_footer_of_the_ai_page_for_what_the_library_really_answers(self):
        """describe() of the AI settings gives no code today: the window reads the snapshot itself."""
        demo = app.DemoBackend("student", now=NOW)
        snap = demo.snapshot()
        snap["settings"]["mode"] = "online"
        snap["settings"]["online"]["provider"] = "openai"
        d = {"ok": False, "provider": "openai", "error": "No OpenAI API key is saved.",
             "fix": "Save one under Settings > AI > Online, or run: spectranox-ai-settings key openai"}
        self.assertEqual(app.footer_view(d, snap),
                         ("No API key is saved for OpenAI. Paste your key under Online provider and press Save "
                          "key.", "error"))
        # The failure the audit quotes: an exception's name and a command as the only way out.
        d = {"ok": False, "error": RAW[11],
             "fix": "Run 'spectranox-ai-settings reset' to go back to the default settings."}
        snap = app.DemoBackend("enterprise", now=NOW).snapshot()
        self.assertEqual(app.footer_view(d, snap),
                         ("Spectranox AI cannot use the current settings. Choose again on this page where the "
                          "AI should run.", "error"))
        for raw in RAW:
            text, kind = app.footer_view({"ok": False, "error": raw, "fix": raw}, snap)
            self.assertEqual(kind, "error")
            plain(self, text)
        self.assertEqual(app.footer_view({"ok": False, "error": RAW[11]})[1], "error")      # no snapshot at all

    def test_the_windows_own_reading_of_the_snapshot(self):
        code = app.ai_problem_code
        self.assertEqual(code(app.DemoBackend("suspended", now=NOW).snapshot()), "license")
        snap = app.DemoBackend("student", now=NOW).snapshot()
        self.assertEqual(code(snap), "")
        snap["settings"]["offline"]["tier"] = "4b"
        self.assertEqual(code(snap), "not_installed")
        snap["settings"]["offline"]["tier"] = "24b"
        self.assertEqual(code(snap), "tier")
        snap["settings"]["offline"]["source"] = "local_server"
        self.assertEqual(code(snap), "address")
        snap["settings"].update(mode="online")
        self.assertEqual(code(snap), "cloud_link")
        snap["settings"]["online"]["provider"] = "custom"
        self.assertEqual(code(snap), "address")
        snap["settings"]["online"]["provider"] = "openai"
        self.assertEqual(code(snap), "key")
        self.assertEqual(code(None), "")
        # Every demo scenario: the demo's own code and the window's reading agree when the AI cannot run.
        for sc in app.SCENARIOS:
            s = app.DemoBackend(sc, now=NOW).snapshot()
            if not s["describe"]["ok"]:
                self.assertEqual(code(s), s["describe"]["code"], sc)

    def test_a_connection_test_is_told_by_its_code(self):
        t = app.test_result_view
        self.assertEqual(t({"ok": True, "latency_ms": 412, "models": 12, "detail": RAW[0]}),
                         ("Connected in 412 ms; 12 models available.", "good"))
        warned = ("Connected in 9 ms; 2 models available. The chosen model is not on that server.", "warn")
        self.assertEqual(t({"ok": True, "latency_ms": 9, "models": 2, "model_found": False}), warned)
        # Today the library says it only inside its remark: the warning is kept, in the window's words.
        today = {"ok": True, "latency_ms": 9, "models": 2, "code": None,
                 "detail": "Connected to gw.spectranox.in in 9 ms; 2 models available. The selected model "
                           "llama3.1:8b is not on that server."}
        self.assertEqual(t(today), warned)
        plain(self, t(today)[0])
        # Once the library gives the field, the field decides and the remark is not looked at.
        self.assertEqual(t(dict(today, model_found=True))[1], "good")
        self.assertEqual(t({"ok": False, "latency_ms": 5, "detail": RAW[6], "code": "auth"}, None, "openai"),
                         ("The provider did not accept the API key. Check the key and save it again.", "error"))
        self.assertEqual(t(None), ("The test gave no answer.", "error"))
        for raw in RAW:
            for code in ("auth", "network", "server", "config", "key", "address", "internal", "", "new_code"):
                for shape in ({"detail": raw, "latency_ms": 3}, {"error": raw, "fix": raw}, {"detail": raw}):
                    text, kind = t(dict(shape, ok=False, code=code), {"ent": ent()}, "custom")
                    self.assertEqual(kind, "error")
                    plain(self, text, where=f"{code}: {raw}")


# =============================================================================
# 6. About > Integrity, with the real check and real damage
# =============================================================================

class TheIntegrityLine(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.tmp / "root"
        (self.root / "usr").mkdir(parents=True)
        (self.root / "usr" / "tool").write_text("original\n", encoding="utf-8")
        self.manifest = self.tmp / "manifest.json"
        self.sig = self.tmp / "manifest.sig"
        self.key = self.tmp / "vendor.pem"
        digest = guard.sha256_file(self.root / "usr" / "tool")
        self.manifest.write_text(json.dumps({"files": {"usr/tool": digest}}), encoding="utf-8")

    def line(self):
        self.log = DetailLog(self, guard)
        result = guard.verify_integrity(self.root, self.manifest, self.sig, self.key)
        kind, text = app.integrity_view(result)
        plain(self, text, sentence=False)
        for piece in (str(self.tmp), "manifest", "openssl", "pkeyutl"):
            self.assertNotIn(piece, text)
        return kind, text, result

    def openssl(self, *args):
        import shutil
        import subprocess
        if not shutil.which("openssl"):
            self.skipTest("openssl is not installed here")
        done = subprocess.run(["openssl", *args], capture_output=True)
        if done.returncode != 0:
            self.skipTest("openssl could not make a test key")

    def test_the_list_of_files_is_missing(self):
        self.manifest.unlink()
        kind, text, result = self.line()
        self.assertEqual(result.get("code"), "list_missing")
        self.assertEqual((kind, text), ("warn", "Not verified: the vendor's list of system files is missing on "
                                                "this computer."))

    def test_a_list_of_files_that_cannot_be_read(self):
        self.manifest.write_text("<!doctype html>", encoding="utf-8")
        kind, text, result = self.line()
        self.assertEqual(result.get("code"), "list_unreadable")
        self.assertEqual((kind, text), ("warn", "Not verified: the vendor's list of system files cannot be read "
                                                "on this computer."))

    def test_a_missing_signature_is_a_check_that_could_not_be_done_not_a_mismatch(self):
        kind, text, result = self.line()
        self.assertFalse(result["signature_present"])
        self.assertEqual((kind, text), ("warn", "Not verified: the check could not be done on this computer."))
        self.assertNotIn("does not match", text)

    def test_a_signature_that_cannot_be_checked_is_not_called_a_wrong_one(self):
        self.sig.write_bytes(b"\x00" * 64)
        self.key.write_text("not a key\n", encoding="utf-8")       # the check itself cannot be done
        kind, text, result = self.line()
        self.assertTrue(result["signature_present"])
        self.assertFalse(result["signature_ok"])
        self.assertEqual(result.get("code"), "check_failed")
        self.assertEqual((kind, text), ("warn", "Not verified: the check could not be done on this computer."))
        self.assertNotIn("does not match", text)

    def test_a_signature_that_is_really_wrong_is_called_so(self):
        priv = self.tmp / "priv.pem"
        other = self.tmp / "other"
        other.write_bytes(b"something else")
        self.openssl("genpkey", "-algorithm", "ed25519", "-out", str(priv))
        self.openssl("pkey", "-in", str(priv), "-pubout", "-out", str(self.key))
        self.openssl("pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(other), "-out", str(self.sig))
        kind, text, result = self.line()
        self.assertEqual(result.get("code"), "signature_bad")
        self.assertEqual((kind, text), ("error", "Not verified: the vendor signature on the list of system "
                                                 "files does not match."))

    def test_an_answer_without_a_code_is_read_from_its_fields(self):
        """The answer of the check before it gave codes. Its reason is never compared or shown."""
        v = app.integrity_view
        old = {"ok": False, "signature_present": True, "signature_ok": False, "mismatches": [], "missing": [],
               "checked": 0, "reason": RAW[20]}
        self.assertEqual(v(old), ("error", "Not verified: the vendor signature on the list of system files "
                                           "could not be confirmed."))
        self.assertEqual(v(dict(old, signature_present=False, reason="manifest signature or public key missing")),
                         ("warn", app.MSG_INTEGRITY_NOT_DONE))
        self.assertEqual(v({"ok": False, "reason": "manifest unreadable: [Errno 2] No such file"}),
                         ("warn", app.MSG_INTEGRITY_NOT_DONE))
        self.assertEqual(v(dict(old, code="never_heard_of")), ("warn", app.MSG_INTEGRITY_NOT_DONE))

    def test_every_code_of_the_real_check_has_a_sentence_here(self):
        table = getattr(guard, "INTEGRITY_REASONS", None)
        if not isinstance(table, dict):
            self.skipTest("the check gives no table of codes")
        counted = ("ok", "files_changed", "files_changed_unsigned")      # told by the number of files
        for code in table:
            if code not in counted:
                self.assertIn(code, app.INTEGRITY_SENTENCES, code)

    def test_a_changed_file_shows_a_percentage_not_a_count(self):
        # Owner change 5: the share that match, never a count of files. Here the one file checked
        # was changed, so 0% match.
        (self.root / "usr" / "tool").write_text("changed\n", encoding="utf-8")
        kind, text, _result = self.line()
        self.assertEqual((kind, text), ("error", "Verified: 0% of files match the vendor signature"))

    def test_a_check_that_is_not_there_at_all(self):
        self.assertEqual(app.integrity_view(app.Backend().integrity()), ("warn", app.MSG_INTEGRITY_NOT_DONE))
        self.assertNotIn("not available", app.MSG_INTEGRITY_NOT_DONE)
        live = app.LiveBackend(mods={"spectranox_guard": None})
        self.assertEqual(app.integrity_view(live.integrity()), ("warn", app.MSG_INTEGRITY_NOT_DONE))
        self.assertEqual(app.integrity_view(None), ("error", "The check could not run."))
        for raw in RAW:
            for shape in ({"reason": raw}, {"reason": raw, "signature_present": True},
                          {"reason": raw, "signature_present": False, "checked": 3},
                          {"reason": raw, "code": "signature_bad"}, {"reason": raw, "code": "new_code"}):
                plain(self, app.integrity_view(dict(shape, ok=False))[1], sentence=False)

    def test_a_check_that_breaks_goes_to_roots_log(self):
        broken = mock.Mock()
        broken.verify_integrity.side_effect = PermissionError(13, "Permission denied", "/etc/spectranox/x")
        live = app.LiveBackend(mods={"spectranox_guard": broken})
        self.assertEqual(app.integrity_view(live.integrity()), ("warn", app.MSG_INTEGRITY_NOT_DONE))
        code, detail = broken.detail_log.call_args[0][1:3]
        self.assertEqual(code, "integrity")
        self.assertIn("/etc/spectranox/x", detail)


# =============================================================================
# 7. The live backend: codes travel, texts go to root's log
# =============================================================================

class Hub:
    """A stand-in for spectranox_control whose call() fails the way the real one does."""

    class ControlUnavailable(Exception):
        pass

    class ControlError(Exception):
        def __init__(self, code="error", message=""):
            super().__init__(message)
            self.code, self.message = code, message

    def __init__(self, root, fail=None):
        self.fail = fail
        self.MODELS_STATE_DIR = os.path.join(root, "models")
        self.STATE_PATH = os.path.join(root, "state.json")
        self.AI_SETTINGS_PATH = os.path.join(root, "ai.json")
        self.STATUS_PATH = os.path.join(root, "status.json")
        self.SOCKET_PATH = os.path.join(root, "control.sock")

    def call(self, op, args=None, timeout=15.0):
        if isinstance(self.fail, dict):
            if op in self.fail:
                raise self.fail[op]
        elif self.fail is not None:
            raise self.fail
        if op == "settings.get":
            return {"settings": copy.deepcopy(app.DEFAULT_SETTINGS), "secrets": {}, "describe": {"ok": True}}
        if op == "state":
            return {"license": {"status": "active"}, "entitlements": ent(), "policy": {"effective": {}}}
        return [] if op in ("tiers", "models.jobs", "notices.list") else {}

    def load_state(self):
        raise PermissionError(13, "Permission denied", "/var/lib/spectranox/control/state.json")

    def notices(self, _state):
        return []

    def endpoints(self, _state):
        return {}

    def vendor_config(self, _state):
        return {}

    def scope_policy(self, state):
        return {}


NOT_RUNNING = "the control service is not running (/run/spectranox/control/control.sock is missing)"


class TheLiveBackend(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.log = DetailLog(self, guard)

    def backend(self, fail=None):
        hub = Hub(self.tmp, fail)
        return app.LiveBackend(mods={"spectranox_control": hub, "spectranox_guard": guard,
                                     "spectranox_ai_settings": None, "spectranox_hardware": None,
                                     "spectranox_policy": None}), hub

    def failure(self, backend, op="settings.set"):
        with self.assertRaises(app.BackendError) as cm:
            backend.call(op, {})
        return cm.exception

    def test_a_service_that_is_not_there(self):
        backend, hub = self.backend()
        hub.fail = hub.ControlUnavailable(NOT_RUNNING)
        exc = self.failure(backend)
        self.assertEqual(exc.code, "unavailable")
        self.assertNotIn("control.sock", exc.message + str(exc))    # the error carries the code only
        self.assertEqual(app.error_message(exc, "settings.set"), app.MSG_NOT_REACHED)
        self.assertIn("control.sock is missing", self.log.text())   # the words are in root's log
        self.assertIn(" settings unavailable settings.set: ", self.log.text())

    def test_what_the_service_says_goes_to_roots_log_and_only_the_code_travels(self):
        for code, raw in (("internal", RAW[4]), ("unknown_op", RAW[5]), ("bad_args", RAW[18]),
                          ("failed", RAW[19]), ("timeout", "the settings.set request did not finish in 30 seconds")):
            self.log.clear()
            backend, hub = self.backend()
            hub.fail = hub.ControlError(code, raw)
            exc = self.failure(backend)
            self.assertEqual(exc.code, code)
            self.assertNotIn(raw, exc.message + str(exc) + repr(exc.args))
            plain(self, app.error_message(exc, "settings.set"))
            self.assertIn(raw, self.log.text())

    def test_the_services_unavailable_means_a_missing_part(self):
        backend, hub = self.backend()
        hub.fail = hub.ControlError("unavailable", "The model manager is not installed on this system")
        exc = self.failure(backend, "models.download")
        self.assertEqual(exc.code, "part_missing")
        self.assertTrue(backend.daemon)                              # the service did answer
        said = app.error_message(exc, "models.download")
        self.assertIn("missing", said)
        self.assertNotIn("reached", said)

    def test_the_same_detail_is_handed_in_once_a_minute_at_most(self):
        backend, hub = self.backend()
        hub.fail = hub.ControlUnavailable(NOT_RUNNING)
        for _ in range(5):
            self.failure(backend)
        self.assertEqual(len(self.log.lines()), 1)
        with mock.patch.object(app.time, "monotonic", return_value=app.time.monotonic() + 61):
            self.failure(backend)
        self.assertEqual(len(self.log.lines()), 2)

    def test_the_snapshot_holds_codes_and_no_text(self):
        for fail, code, banner in (
                (Hub.ControlUnavailable(NOT_RUNNING), "unavailable", "cannot be reached"),
                (Hub.ControlError("timeout", "the control service did not answer in time"), "timeout",
                 "did not answer in time"),
                (Hub.ControlError("denied", "this user may not use the control service"), "denied",
                 "may not change"),
                (Hub.ControlError("internal", RAW[4]), "internal", "could not be read")):
            backend, _hub = self.backend(fail)
            snap = backend.snapshot()
            self.assertFalse(snap["daemon"] or snap["writable"])
            self.assertEqual(snap["reason"], code)
            self.assertEqual(backend.reason, code)
            text = json.dumps([snap["reason"], snap["problems"]])
            for mark in MARKS + ("PermissionError", "state.json"):
                self.assertNotIn(mark, text)
            self.assertIn(banner, app.banner_view(snap))
            plain(self, app.banner_view(snap), sentence=False)
        # Only a service that could not be reached gets the "cannot be reached" banner.
        self.assertNotIn("cannot be reached", app.banner_view({"daemon": False, "reason": "timeout"}))
        self.assertNotIn("not running", app.banner_view({"daemon": False, "reason": "denied"}))
        self.assertEqual(app.banner_view({"daemon": True, "reason": ""}), "")
        self.assertEqual(app.banner_view(app.DemoBackend("nodaemon", now=NOW).snapshot()), app.DAEMON_DOWN_TEXT)

    def test_files_that_cannot_be_read_without_the_service(self):
        backend, _hub = self.backend(Hub.ControlUnavailable(NOT_RUNNING))
        snap = backend.snapshot()
        self.assertIn("state", snap["problems"])
        self.assertNotIn("PermissionError", json.dumps(snap["problems"]))
        self.assertIn("PermissionError", self.log.text())
        self.assertIn("/var/lib/spectranox/control/state.json", self.log.text())

    def test_a_running_service_with_one_part_that_fails(self):
        backend, hub = self.backend()
        hub.fail = {"hardware": hub.ControlError("internal", "the hardware request failed (KeyError)")}
        snap = backend.snapshot()
        self.assertTrue(snap["daemon"] and snap["writable"])
        self.assertEqual(snap["problems"], ["hardware"])
        self.assertEqual(snap["reason"], "")
        self.assertIn("the hardware request failed (KeyError)", self.log.text())

    def test_the_target_check_without_the_service(self):
        backend, hub = self.backend(Hub.ControlUnavailable(NOT_RUNNING))
        backend.mods["spectranox_policy"] = mock.Mock()
        backend.daemon = False
        exc = self.failure(backend, "policy.check")           # load_state() of the stand-in is refused
        self.assertEqual(exc.code, "local_check")
        self.assertEqual(app.error_message(exc, "policy.check"), app.MSG_TRY_AGAIN)
        self.assertIn("state.json", self.log.text())
        backend.mods["spectranox_policy"] = None
        self.assertEqual(self.failure(backend, "policy.check").code, "part_missing")

    def test_the_demo_hands_nothing_to_the_log(self):
        demo = app.DemoBackend("student", now=NOW)
        demo._detail("x", "y")
        app.keep_detail(None, "x", "y")
        self.assertEqual(self.log.text(), "")

    def test_keeping_a_detail_never_raises(self):
        broken = mock.Mock()
        broken.detail_log.side_effect = RuntimeError("no")
        app.keep_detail(broken, "x", "y")
        app.keep_detail(object(), "x", "y")


# =============================================================================
# 8. The source, and the demo
# =============================================================================

class TheSourceAndTheDemo(unittest.TestCase):
    def test_no_caught_exception_is_turned_into_text_outside_the_detail_log(self):
        src = APP_PATH.read_text(encoding="utf-8")
        self.assertEqual(exception_text_uses(src), [])
        for old in ("sys.stderr.write(f\"spectranox-settings: {type(exc)", "GTK 3 is not available",
                    "could not read the settings: {value}", "error_message(value))",
                    "The update is being downloaded and checked", "Ollama on this computer, at 127.0.0.1",
                    "or exc or \"The request failed\"", "not running, so nothing was changed"):
            self.assertNotIn(old, src, old)

    def test_the_engine_row_names_no_address(self):
        src = APP_PATH.read_text(encoding="utf-8")
        self.assertIn('"The AI engine built into this computer."', src)
        self.assertNotIn("127.0.0.1:11434", src)

    def test_what_the_demo_shows_in_every_scenario_is_plain(self):
        for sc in app.SCENARIOS:
            demo = app.DemoBackend(sc, now=NOW)
            snap = demo.snapshot()
            said = [app.footer_view(snap["describe"], snap)[0], app.banner_view(snap)]
            said += [app.update_view(snap, now=NOW)["line"]]
            if demo.daemon:
                said += [app.update_view(snap, demo.call("update.check"), now=NOW)["line"]]
                said += [app.activation_view(demo.call("license.activate", {"license_key": KEY}))[1]]
                said += [app.cloud_link_view(demo.call("cloud.link", {"license_key": "nope"}))[1]]
                said += [app.cloud_link_view(demo.call("cloud.link", {"license_key": KEY}))[1]]
                said += [app.update_started_view(demo.call("update.apply"))[1]]
            for r in snap["tiers"]:
                said += [t for t, _k in app.detail_view(r, snap["ent"], snap["endpoints"], snap["jobs"])["lines"]]
            hv = app.hardware_view(snap["hardware"], snap["recommend"], snap["tiers"])
            said += [hv["recommendation"], hv["gpu_note"], hv["storage"]]
            loaded = demo.plans(snap)
            pv = app.plans_view(snap, loaded, demo.plan_cards(loaded["plans"], snap))
            said += [pv["heading"], pv["now"], pv["ended"], pv["note"], pv["where"]]
            said += [c[k] for c in pv["cards"] for k in ("label", "price", "per", "button", "chip")]
            said += [x["text"] for c in pv["cards"] for x in c["lines"]]
            self.assertEqual(len(pv["cards"]), 3, sc)
            for text in said:
                if text:
                    self.assertEqual(problems_in(text), [], f"{sc}: {text}")

    def test_the_demo_answers_with_codes(self):
        demo = app.DemoBackend("student", now=NOW)
        check = demo.call("update.check")
        self.assertEqual((check["code"], check["checked"]), ("available", True))
        self.assertEqual(app.DemoBackend("security", now=NOW).call("update.check")["code"], "up_to_date")
        self.assertEqual(demo.call("license.activate", {"license_key": KEY})["code"], "demo")
        self.assertEqual(demo.call("cloud.link", {"license_key": "nope"})["code"], "format")
        self.assertTrue(demo.call("models.remove", {"id": "spectranox-1-5b"})["ok"])


# =============================================================================
# The review of the first fix round (2026-12-24): findings rv1-6, rv1-7 and the
# version number no computer can read (rv1-2) as the window meets it
# =============================================================================

# What a fault, a tool or the base system would put into a field (the reviewer's 22 strings).
HOSTILE = (
    "Traceback (most recent call last):\n  File \"/usr/local/lib/spectranox/spectranox_update.py\", line 12",
    "/etc/spectranox/guard.json", "HTTP Error 403: Forbidden", "https://db.spectranox.in/control/state.json",
    "Permission denied while opening the models folder", "permission denied", "Connection refused",
    "connection reset by peer", "timed out", "openssl verify failed", "Kali GNU/Linux", "Kali GNU/Linux Rolling",
    "OffSec tools are missing", "BackTrack", "7.2.15+kali-amd64", "No such file or directory",
    "KeyError: 'size'", "[Errno 28] No space left on device", "the server answered 404", "nft: command not found",
    "curl: (6) Could not resolve host", "Segmentation fault", "JSON decode failed at char 0",
    "TLS handshake failed", "certificate has expired", "systemctl start failed", "<b>bold</b>",
    "x" * 400, "9" * 5000,
)
HOSTILE_MARKS = MARKS + ("Traceback", "Permission", "permission", "refused", "reset by peer", "timed out",
                         "Kali", "kali", "OffSec", "BackTrack", "No such file", "answered 404", "command not found",
                         "resolve host", "Segmentation", "JSON", "TLS", "certificate", "systemctl", "<b>",
                         "x" * 301, "\u202e", "9" * 50, "Forbidden")


def texts_in(value):
    """Every text inside what a view function hands to the window."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from texts_in(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from texts_in(item)


class NamesThatComeWithTheData(unittest.TestCase):
    """rv1-7. The update channel, the notes of a release, the name of an edition, of a model
    size and of a provider, and version numbers were drawn as they came. They hold the vendor's
    signed data today; a faulty record must still not put the words of a fault, a path or the
    name of the base system on the screen."""

    def assertNothingHostile(self, view, where):
        for text in texts_in(view):
            for mark in HOSTILE_MARKS:
                self.assertNotIn(mark, text, f"{where}: {text[:120]!r}")

    def snap(self, **over):
        snap = app.DemoBackend("student", now=NOW).snapshot()
        snap.update(over)
        return snap

    def test_the_updates_page(self):
        for bad in HOSTILE:
            with self.subTest(bad=bad[:40]):
                snap = self.snap(os_version=bad)
                snap["ent"] = dict(snap["ent"], update_channel=bad)
                snap["tiers"] = [dict(row(label=bad, version=bad, installed_version=bad), update_available=True)]
                snap["state"] = dict(snap["state"], releases={bad: {"version": bad, "notes": bad},
                                                              "stable": {"version": "9.9.9", "notes": bad}})
                check = {"available": True, "code": "available", "latest": "9.9.9", "checked": True,
                         "meta": {"notes": bad, "mandatory": False}}
                for view in (app.update_view(snap, now=NOW), app.update_view(snap, check, now=NOW),
                             app.update_view(snap, dict(check, latest=bad), now=NOW)):
                    # Notes may be long (they are cut at 600 characters); nothing else may.
                    notes = view.pop("notes")
                    self.assertEqual(notes, "x" * 400 if bad == "x" * 400 and view["available"] else "")
                    self.assertNothingHostile(view, "the Updates page")
                    self.assertEqual(view["channel"], "Unknown")
                    self.assertEqual(view["current"], "Unknown")
                    shown_models = [(m["text"], m["sub"]) for m in view["models"]]
                    self.assertEqual(shown_models, [("4B model: a newer version is available", "")])

    def test_a_mark_that_turns_the_direction_of_the_text_is_never_drawn(self):
        turned = "stable\u202eelbats"
        snap = self.snap(os_version=turned)
        snap["ent"] = dict(snap["ent"], update_channel=turned, edition_label=turned)
        snap["tiers"] = [dict(row(label=turned, version=turned, installed_version=turned, lock_reason=turned,
                                  fit_reason=turned, state="locked"), update_available=True)]
        check = {"available": True, "code": "available", "latest": "9.9.9", "checked": True,
                 "meta": {"notes": "New.\u202e Faster\u200b downloads.", "mandatory": False}}
        view = app.update_view(snap, check, now=NOW)
        self.assertEqual((view["channel"], view["current"], view["notes"]),
                         ("Unknown", "Unknown", "New. Faster downloads."))
        views = (view, app.license_view(snap, now=NOW), app.tile_view(snap["tiers"][0], ent(), {}, snap["tiers"]),
                 app.detail_view(snap["tiers"][0], ent()))
        for one in views:
            for text in texts_in(one):
                self.assertNotIn("\u202e", text)
        self.assertEqual(app.shown("Payment\u202e is overdue"), "Payment is overdue")

    def test_the_updates_page_still_shows_what_is_plain(self):
        snap = self.snap(os_version="1.3.2")
        snap["ent"] = dict(snap["ent"], update_channel="early_access")
        snap["tiers"] = [dict(row(version="1.2.0", installed_version="1.1.0"), update_available=True)]
        notes = "Faster model downloads that resume after a lost connection.\nA clearer AI page."
        check = {"available": True, "code": "available", "latest": "1.4.0", "checked": True,
                 "meta": {"notes": notes, "mandatory": False}}
        view = app.update_view(snap, check, now=NOW)
        self.assertEqual((view["channel"], view["current"], view["notes"]), ("Early access", "1.3.2", notes))
        self.assertEqual(view["line"], "Spectranox Security OS 1.4.0 is ready to install.")
        self.assertEqual(view["models"], [{"tier": "4b", "model_id": "spectranox-4b",
                                           "text": "4B model: version 1.2.0 is available",
                                           "sub": "Installed: version 1.1.0"}])
        snap["ent"] = dict(snap["ent"], update_channel="stable")
        self.assertEqual(app.update_view(snap, now=NOW)["channel"], "Stable")
        self.assertEqual(app.plain_version("1.2.3.4"), "1.2.3.4")
        self.assertEqual(app.plain_version("2026.12~rc1"), "2026.12~rc1")

    def test_the_license_page_and_the_model_tiles(self):
        for bad in HOSTILE:
            with self.subTest(bad=bad[:40]):
                snap = self.snap()
                snap["ent"] = dict(snap["ent"], edition_label=bad)
                self.assertEqual(app.license_view(snap, now=NOW)["edition"], "Spectranox")
                tiers = [dict(row(label=bad, installed_version=bad, version=bad, state=state, lock_reason=bad,
                                  fit_reason=bad)) for state in ("installed", "update", "locked", "available")]
                editions = {"student": {"label": bad, "rank": 1, "max_tier": "4b"}}
                for r in tiers:
                    tile = app.tile_view(r, ent(), editions, tiers)
                    self.assertNothingHostile(tile, "a model tile")
                    self.assertEqual(tile["label"], "4B")
                    detail = app.detail_view(r, ent())
                    self.assertNothingHostile(detail, "the strip under the tiles")
                self.assertEqual(app.tile_view(tiers[0], ent(), editions, tiers)["status"], "Installed")
                self.assertIn(("A newer version of this model is available.", "warn"),
                              app.detail_view(tiers[1], ent())["lines"])
                self.assertEqual(app.tier_label("4b", [{"id": "4b", "label": bad}]), "4B")
                self.assertEqual(app.tier_label(bad, []), "Unnamed")
                self.assertEqual(app.edition_needed("4b", editions, tiers), "student")
                self.assertEqual(app.edition_needed("4b", {bad: {"label": bad, "rank": 1, "max_tier": "4b"}}, tiers),
                                 "")

    def test_the_about_page(self):
        for bad in HOSTILE:
            with self.subTest(bad=bad[:40]):
                view = app.about_view(self.snap(os_version=bad, device_id=bad), release=bad)
                # Owner change 5: the view gains a "released" field; a hostile date shows nothing.
                self.assertEqual(view, {"version": "Version unknown", "device": "Not available",
                                        "released": ""})
                rows = dict(app.license_view(self.snap(device_id=bad), now=NOW)["rows"])
                self.assertEqual(rows["Device ID"], "Not available")
        view = app.about_view(self.snap(os_version="1.3.2", device_id="3f9a6c21d07e4b58a1c2e9f4"),
                              release="2026-12-25")
        self.assertEqual(view, {"version": "Version 1.3.2", "device": "3f9a-6c21-d07e-4b58-a1c2-e9f4",
                                "released": "25 December 2026"})
        self.assertEqual(app.about_view(None),
                         {"version": "Version unknown", "device": "Not available", "released": ""})
        # The window draws the page from this view, and from nothing else of the snapshot.
        src = APP_PATH.read_text(encoding="utf-8")
        body = src[src.index("    def _render_about(self):"):src.index("    def _start_integrity(self):")]
        self.assertIn("about_view(self.snap, os_release_date())", body)
        self.assertNotIn(".get(", body)

    def test_the_provider_list(self):
        for bad in HOSTILE:
            with self.subTest(bad=bad[:40]):
                snap = self.snap(presets={pid: dict(p, label=bad) for pid, p in app.PROVIDER_PRESETS.items()})
                rows = app.provider_rows(snap)
                self.assertEqual([r["label"] for r in rows],
                                 [app.PROVIDER_PRESETS[pid]["label"] for pid in app.PROVIDER_ORDER])
        named = self.snap(presets=dict(app.PROVIDER_PRESETS, openai={"label": "OpenAI (company account)"}))
        self.assertIn("OpenAI (company account)", [r["label"] for r in app.provider_rows(named)])

    def test_a_remark_from_a_library_with_the_words_of_a_fault_is_left_out(self):
        for bad in HOSTILE:
            self.assertEqual(app.shown(bad, "fallback"), "fallback", bad[:60])
            self.assertEqual(app.plain_label(bad, "fallback"), "fallback", bad[:60])
            self.assertEqual(app.plain_version(bad), "", bad[:60])
            self.assertEqual(app.plain_notes(bad), "x" * 400 if bad == "x" * 400 else "", bad[:60])
        self.assertEqual(len(app.plain_notes("word " * 400)), 600)
        for good in ("Runs on the processor: needs 4.4 GB of memory, 5.6 GB is available for AI",
                     "Your Free Edition includes models up to 4B.", "Payment is overdue"):
            self.assertEqual(app.shown(good), good)
        for good in ("Free Edition", "Claude (Anthropic)", "Spectranox Cloud", "1.5B", "Security+ Edition"):
            self.assertEqual(app.plain_label(good), good)
        # The real remarks of the hardware check still pass.
        import spectranox_hardware as hw
        for name in dir(hw):
            if name.startswith("WHY_") and isinstance(getattr(hw, name), str):
                text = getattr(hw, name)
                self.assertEqual(bool(app._FAULT_WORDS_RE.search(text)) and not app._INTERNAL_RE.search(text),
                                 False, name)


class AVersionNumberNoComputerCanRead(unittest.TestCase):
    """rv1-2, in the window: a version of thousands of digits, or one written with signs that
    only count as digits, must not stop the page from being drawn."""

    def test_comparing_versions_never_raises(self):
        long = "9" * 5000
        for a, b in ((long, "1.0.0"), ("1.0.0", long), ("1." + long, "1.1"), ("\u00b2.0", "1.0"),
                     ("1.\u0663", "1.0"), ("", long), (None, None)):
            with self.subTest(a=str(a)[:12], b=str(b)[:12]):
                self.assertIn(app.version_newer(a, b), (True, False))
        self.assertEqual(app.version_tuple("1." + long), (1, 0))
        self.assertEqual(app.version_tuple("\u00b2.5"), (0, 5))
        self.assertTrue(app.version_newer("1.10.0", "1.9.9"))
        self.assertFalse(app.version_newer("1.9.9", "1.10.0"))

    def test_the_updates_page_is_drawn_with_such_a_release_in_the_list(self):
        snap = app.DemoBackend("student", now=NOW).snapshot()
        for version in ("9" * 5000, "\u00b2.0.0", "1." + "9" * 4301):
            snap["state"] = dict(snap["state"], releases={"stable": {"version": version, "notes": "New."}})
            view = app.update_view(snap, now=NOW)
            self.assertFalse(view["available"])
            self.assertEqual(problems_in(view["line"]), [])


class TestingAServerWithAValueThatIsNotAccepted(unittest.TestCase):
    """rv1-6. Settings > AI > another server, address "file:///etc/passwd", Test: the window said
    "That value was not accepted, so nothing was changed." It did not say which value, and a test
    changes nothing anyway."""

    def window(self, answers):
        self.backend = Scripted("student", answers)
        return Window(self.backend)

    def test_the_server_test_names_the_address(self):
        refused = app.BackendError("bad_args", "offline.server.base_url: must start with http:// or https://")
        w = self.window({"ai.test": refused})
        w.srv_url.set_text("file:///etc/passwd")
        w._test_server()
        self.assertEqual(w.srv_status.kind, "error")
        self.assertEqual(w.srv_status.text, "The test did not start because the address or the model name was not "
                                            "accepted. The address must start with https:// or http:// and name "
                                            "the server.")
        plain(self, w.srv_status.text, allow=("https://", "http://"))
        w = self.window({"ai.test": refused})
        w._test_provider("custom")
        self.assertEqual(w.form_custom["status"].text, app.MSG_TEST_ADDRESS)

    def test_a_provider_without_an_address_names_the_model(self):
        w = self.window({"ai.test": app.BackendError("bad_args", RAW[17])})
        w._test_provider("openai")
        self.assertEqual(w.form_openai["status"].text,
                         "The test did not start because the model name was not accepted. Check it and try again.")
        plain(self, w.form_openai["status"].text)

    def test_a_test_never_says_that_something_was_saved_or_changed(self):
        for provider in ("local_server", "custom", "openai", "anthropic", "spectranox", None):
            said = app.error_message(app.BackendError("bad_args", RAW[17]), "ai.test", provider=provider)
            for words in ("nothing was changed", "not saved", "nothing was saved", "That value was not accepted"):
                self.assertNotIn(words, said, provider)
        # Saving the same address keeps its own sentence.
        self.assertEqual(app.error_message(app.BackendError("bad_args"), "settings.set", field="address"),
                         app.MSG_ADDRESS)
        self.assertEqual(app.error_message(app.BackendError("bad_args"), "settings.set"),
                         app.OP_ERROR_SENTENCES[("settings.set", "bad_args")])


if __name__ == "__main__":
    unittest.main()
