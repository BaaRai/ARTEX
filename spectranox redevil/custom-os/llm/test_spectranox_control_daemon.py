#!/usr/bin/env python3
"""Tests for spectranox-control (the control service, its socket and its commands).

Everything runs in temp folders with the hub's path constants patched; the database
is mock-rtdb on loopback, Ollama is a small loopback fake, external commands go
through an injected runner. No outside host is contacted.
"""

import atexit
import contextlib
import copy
import http.server
import importlib.util
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

_SANDBOX = tempfile.mkdtemp(prefix="spx-daemon-env-")
atexit.register(shutil.rmtree, _SANDBOX, True)
for _name, _sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                    ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                    ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                    ("SPECTRANOX_CONTROL_RUN", "run")):
    os.environ[_name] = os.path.join(_SANDBOX, _sub)
os.environ["SPECTRANOX_GUARD_CONFIG"] = os.path.join(_SANDBOX, "no-guard-config.json")
os.environ["SPECTRANOX_OLLAMA_URL"] = "http://127.0.0.1:9"
for _name in ("SPECTRANOX_FIREBASE_URL", "SPECTRANOX_CONTROL_CONFIG", "SPECTRANOX_AI_LEGACY"):
    os.environ.pop(_name, None)


def _load(name: str, filename: str = None):
    if name in sys.modules:
        return sys.modules[name]
    path = filename or os.path.join(HERE, name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


guard = _load("spectranox_guard")
hub = _load("spectranox_control")
DAEMON_PATH = os.path.join(HERE, "spectranox-control.py")
dmod = _load("spectranox_control_daemon", DAEMON_PATH)
policy = _load("spectranox_policy")
settings = _load("spectranox_ai_settings")
models = _load("spectranox_models")
hardware = _load("spectranox_hardware")
providers = _load("spectranox_ai_providers")
update = _load("spectranox_update")
rtdb = _load("mock_rtdb", os.path.join(HERE, "..", "live-build", "scripts", "mock-rtdb.py"))

KH = "0123456789abcdef0123456789abcdef"
KH2 = "fedcba9876543210fedcba9876543210"
KEY = "ABCDE-FGHIJ-KLMNP-QRSTU-VWXY2"
HAS_UNIX = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED")


def wait_for(pred, timeout=8.0, step=0.05):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())


class FakeClock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.results = {}
        self.lock = threading.Lock()

    def __call__(self, argv, timeout, input_text=None):
        with self.lock:
            self.calls.append((list(argv), timeout, input_text))
        return self.results.get(tuple(argv), self.results.get(argv[0], (0, "", "")))

    def argvs(self):
        with self.lock:
            return [c[0] for c in self.calls]


class FakeOllama:
    """GET /api/tags and DELETE /api/delete on loopback."""

    def __init__(self, names=()):
        self.names = list(names)
        self.requests = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def _send(self, code, obj):
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                owner.requests.append(("GET", self.path))
                if self.path == "/api/tags":
                    self._send(200, {"models": [{"name": n, "size": 2 * 1024 * 1024,
                                                 "details": {"parameter_size": "4B"}} for n in owner.names]})
                else:
                    self._send(404, {"error": "not found"})

            def do_DELETE(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                owner.requests.append(("DELETE", self.path, body))
                if body.get("model") in owner.names:
                    owner.names.remove(body["model"])
                self._send(200, {})

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class Sandbox:
    """Temp folders, patched hub and guard constants, a daemon with injected parts."""

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def make_sandbox(self):
        self._td = tempfile.TemporaryDirectory(prefix="spx-daemon-")
        self.addCleanup(self._td.cleanup)
        r = self.root = self._td.name

        def d(*p):
            return os.path.join(r, *p)

        self.d = d
        for sub in ("etc", "lib", "guard", "run", "var"):
            os.makedirs(d(sub), exist_ok=True)
        consts = {
            "ETC_DIR": d("etc"), "LIB_DIR": d("lib"), "STATE_ROOT": d("var"),
            "CONTROL_DIR": d("var", "control"), "SETTINGS_DIR": d("var", "settings"),
            "MODELS_STATE_DIR": d("var", "models"), "RUN_DIR": d("run"),
            "BAKED_CONFIG_PATH": d("lib", "control.json"),
            "PUBLIC_CACHE": d("var", "control", "public.json"), "LICENSE_CACHE": d("var", "control", "license.json"),
            "STATE_PATH": d("var", "control", "state.json"), "REVS_PATH": d("var", "control", "revs.json"),
            "READ_PATH": d("var", "control", "notices-read.json"),
            "ACTIONS_DONE_PATH": d("var", "control", "actions-done.json"),
            "ERRORS_RATE_PATH": d("var", "control", "errors-rate.json"),
            "WEBSITE_CACHE": d("var", "control", "website.json"),
            "STATUS_PATH": d("run", "status.json"), "SOCKET_PATH": d("run", "control.sock"),
            "AI_SETTINGS_PATH": d("var", "settings", "ai.json"),
            "SECRETS_PATH": d("var", "settings", "secrets.json"),
        }
        for k, v in consts.items():
            self.patch(hub, k, hub._SPath(v))
        gconsts = {
            "ETC_DIR": Path(d("etc")), "VAR_DIR": Path(d("guard")), "RUN_DIR": Path(d("run")),
            "CONFIG_PATH": Path(d("etc", "guard.json")), "OS_VERSION_PATH": Path(d("etc", "version")),
            "LICENSE_STATE_PATH": Path(d("guard", "license.json")), "OUTBOX_DIR": Path(d("guard", "outbox")),
            "MACHINE_ID_CACHE": Path(d("run", "machine-id")),
        }
        for k, v in gconsts.items():
            self.patch(guard, k, v)
        with open(d("etc", "version"), "w", encoding="utf-8") as fh:
            fh.write("1.0.0\n")
        self.lic = {"status": "unlicensed", "activated": False, "reason": "no license activated"}
        self.gstate = None
        self.patch(guard, "license_status", lambda cfg=None: dict(self.lic))
        self.patch(guard, "load_license_state", lambda: copy.deepcopy(self.gstate))
        self.patch(guard, "machine_id", lambda: "a1b2c3d4e5f6a1b2c3d4e5f6")
        self.patch(guard, "is_live_boot", lambda: False)
        self.events = mock.Mock(return_value={"spooled": "x", "delivered": False})
        self.patch(guard, "report_event", self.events)
        self.flush = mock.Mock(return_value={"sent": 0})
        self.patch(guard, "flush_outbox", self.flush)
        env = mock.patch.dict(os.environ, {"SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:9",
                                             "SPECTRANOX_PLANS_API": "http://127.0.0.1:9/"})   # no real website
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("SPECTRANOX_FIREBASE_URL", None)
        self.clock = FakeClock()
        self.runner = FakeRunner()
        self.sleeps = []
        self.resolved = {"bad.example": ["203.0.113.9"]}
        self.daemon = dmod.Daemon(runner=self.runner, clock=self.clock, sleep=self.sleeps.append,
                                  rand=lambda: 0.5, resolver=lambda h: list(self.resolved.get(h, [])))
        self.addCleanup(self.daemon.stop.set)
        # The account part keeps the proof of a license under /var/lib: no test may write there.
        acct = dmod._optional("spectranox_account")
        if acct is not None:
            os.makedirs(d("account"), exist_ok=True)
            self.patch(acct, "STATE_DIR", Path(d("account")))
            self.patch(acct, "STATE_PATH", Path(d("account", "state.json")))
            self.patch(acct, "TOKEN_PATH", Path(d("account", "token")))
        site = dmod._optional("spectranox_website")       # the same for the secret of each user
        if site is not None:
            self.patch(site, "VAR_DIR", Path(d("website")))

    def write(self, path, obj):
        hub.write_json(path, obj)

    def activate(self, kh=KH):
        self.gstate = {"key_hash": kh}
        self.lic = {"status": "active", "activated": True, "reason": ""}

    def events_of(self, kind):
        return [c.args[1] for c in self.events.call_args_list if c.args and c.args[0] == kind]

    def use_db(self, seed=None):
        self.db, url = rtdb.start(0, seed)
        self.addCleanup(self.db.stop)
        os.environ["SPECTRANOX_FIREBASE_URL"] = url
        return url


class SandboxCase(Sandbox, unittest.TestCase):
    def setUp(self):
        self.make_sandbox()


@unittest.skipUnless(HAS_UNIX, "needs unix sockets with peer credentials")
class ServerCase(SandboxCase):
    def setUp(self):
        super().setUp()
        self.daemon.start_server()
        self.addCleanup(self.daemon.server.stop)

    def call(self, op, args=None, timeout=15.0):
        return hub.call(op, args if args is not None else {}, timeout=timeout)

    def code_of(self, op, args=None):
        with self.assertRaises(hub.ControlError) as cm:
            self.call(op, args)
        return cm.exception.code

    def raw(self, data: bytes, timeout=10.0) -> dict:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(hub.SOCKET_PATH))
            s.sendall(data)
            buf = b""
            while b"\n" not in buf:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf.split(b"\n", 1)[0])


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

class Helpers(unittest.TestCase):
    def test_backoff_doubles_from_the_minimum_to_the_maximum_with_twenty_percent_jitter(self):
        b = dmod.Backoff(5, 30, rand=lambda: 0.5)
        self.assertEqual([b.next() for _ in range(5)], [5.0, 10.0, 20.0, 30.0, 30.0])
        b.reset()
        self.assertEqual(b.next(), 5.0)
        self.assertAlmostEqual(dmod.Backoff(10, 10, rand=lambda: 0.0).next(), 8.0)
        self.assertAlmostEqual(dmod.Backoff(10, 10, rand=lambda: 1.0).next(), 12.0)

    def test_three_failed_streams_in_a_row_degrade_to_polling_for_thirty_minutes(self):
        h = dmod.StreamHealth(rand=lambda: 0.5)
        self.assertEqual(h.after_stream("error", False, 100.0, 5, 600), ("retry", 5.0))
        self.assertEqual(h.after_stream("server_error", False, 110.0, 5, 600), ("retry", 10.0))
        self.assertEqual(h.after_stream("idle", False, 120.0, 5, 600), ("degrade", 1800.0))
        self.assertTrue(h.degraded(120.0 + 1799))
        self.assertFalse(h.degraded(120.0 + 1800))
        self.assertEqual(h.failures, 0)

    def test_a_denied_or_4xx_or_cancelled_stream_degrades_at_once(self):
        # "refused" is the library's word for an answer in the 400s (hub.STREAM_RESULTS).
        for result in ("denied", "refused", "http:404", "http:401", "cancel"):
            h = dmod.StreamHealth(rand=lambda: 0.5)
            self.assertEqual(h.after_stream(result, False, 0.0)[0], "degrade", result)

    def test_a_stream_that_delivered_events_starts_counting_failures_again(self):
        h = dmod.StreamHealth(rand=lambda: 0.5)
        h.after_stream("error", False, 0.0)
        h.after_stream("error", False, 0.0)
        self.assertEqual(h.after_stream("error", True, 0.0), ("retry", 5.0))
        self.assertEqual(h.failures, 1)
        self.assertEqual(h.after_stream("stopped", False, 0.0), ("stopped", 0.0))

    def test_the_license_realtime_setting_overrides_the_vendor_config(self):
        st = {"license": {"config": {"realtime": "off"}}}
        self.assertEqual(dmod.realtime_mode(st, {"realtime": "stream"}), "off")
        self.assertEqual(dmod.realtime_mode({"license": {"config": {}}}, {"realtime": "poll"}), "poll")
        self.assertEqual(dmod.realtime_mode({"license": {}}, {"realtime": "bogus"}), "stream")
        self.assertTrue(dmod.wants_stream("license", "license"))
        self.assertFalse(dmod.wants_stream("public", "license"))
        self.assertFalse(dmod.wants_stream("public", "poll"))

    def test_the_default_runner_reports_a_missing_binary_and_a_timeout_without_raising(self):
        rc, _out, err = dmod.default_runner(["/nonexistent/spx-binary"], 5)
        self.assertEqual(rc, 127)
        self.assertIn("not found", err)
        rc, _out, _err = dmod.default_runner(["sleep", "5"], 0.3)
        self.assertEqual(rc, 124)
        rc, out, _err = dmod.default_runner(["cat"], 5, "hello")
        self.assertEqual((rc, out), (0, "hello"))

    def test_log_lines_never_carry_a_license_key_an_api_key_or_a_bearer(self):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            dmod.log("warning", f"key {KEY} api sk-abcdef1234567890 header Bearer abc.def token=xyz\nnext")
        line = err.getvalue()
        self.assertTrue(line.startswith("spectranox-control: WARNING "))
        for secret in (KEY, "sk-abcdef1234567890", "abc.def", "xyz"):
            self.assertNotIn(secret, line)
        self.assertEqual(line.count("\n"), 1)


# --------------------------------------------------------------------------- #
# Socket protocol
# --------------------------------------------------------------------------- #

class Protocol(ServerCase):
    def test_ping_answers_the_version_and_the_callers_uid(self):
        res = self.call("ping")
        self.assertEqual(res, {"version": dmod.VERSION, "uid": os.getuid()})

    def test_the_socket_is_world_writable(self):
        self.assertEqual(os.stat(str(hub.SOCKET_PATH)).st_mode & 0o777, 0o666)

    def test_a_stale_socket_file_is_removed_at_start(self):
        self.daemon.server.stop()
        with open(str(hub.SOCKET_PATH), "w") as fh:
            fh.write("stale")
        self.daemon.start_server()
        self.assertEqual(self.call("ping")["version"], dmod.VERSION)

    def test_stopping_the_server_removes_the_socket(self):
        self.daemon.server.stop()
        self.assertFalse(os.path.exists(str(hub.SOCKET_PATH)))
        with self.assertRaises(hub.ControlUnavailable):
            self.call("ping")

    def test_an_unknown_op_answers_unknown_op(self):
        self.assertEqual(self.code_of("no.such.op"), "unknown_op")
        self.assertEqual(self.code_of("../etc/passwd"), "unknown_op")

    def test_a_request_that_is_not_json_or_has_no_op_answers_bad_args(self):
        self.assertEqual(self.raw(b"this is not json\n")["code"], "bad_args")
        self.assertEqual(self.raw(b'["ping"]\n')["code"], "bad_args")
        self.assertEqual(self.raw(b'{"args": {}}\n')["code"], "bad_args")

    def test_args_that_are_not_an_object_answer_bad_args(self):
        self.assertEqual(self.code_of("ping", ["x"]), "bad_args")

    def test_a_request_larger_than_256_kib_answers_bad_args(self):
        data = b'{"op": "ping", "args": {"pad": "' + b"x" * (300 * 1024) + b'"}}\n'
        reply = self.raw(data)
        self.assertEqual(reply["ok"], False)
        self.assertEqual(reply["code"], "bad_args")
        self.assertEqual(reply["error"], "The request is too large.")

    def test_a_user_below_socket_min_uid_is_denied_and_root_and_users_from_1000_are_allowed(self):
        for uid, allowed in ((0, True), (1000, True), (1500, True), (999, False), (33, False)):
            with mock.patch.object(dmod, "peer_credentials", lambda conn, u=uid: (4242, u, u)):
                if allowed:
                    self.assertEqual(self.call("ping")["uid"], uid)
                else:
                    self.assertEqual(self.code_of("ping"), "denied")

    def test_socket_min_uid_comes_from_the_config(self):
        self.write(hub.BAKED_CONFIG_PATH, {"socket_min_uid": 2000})
        with mock.patch.object(dmod, "peer_credentials", lambda conn: (1, 1000, 1000)):
            self.assertEqual(self.code_of("ping"), "denied")

    def test_peer_credentials_reads_the_real_uid_of_the_client(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with a, b:
            pid, uid, _gid = dmod.peer_credentials(a)
        self.assertEqual((pid, uid), (os.getpid(), os.getuid()))

    def test_a_failing_operation_answers_internal_without_a_traceback(self):
        with mock.patch.object(hub, "entitlements", side_effect=RuntimeError("boom in /root/secret")):
            with self.assertRaises(hub.ControlError) as cm:
                self.call("entitlements")
        self.assertEqual(cm.exception.code, "internal")
        self.assertNotIn("Traceback", cm.exception.message)
        self.assertNotIn("/root/secret", cm.exception.message)

    def test_an_operation_that_runs_too_long_answers_timeout(self):
        def slow(*_a, **_k):
            time.sleep(1.0)
            return {}
        with mock.patch.object(dmod, "OP_TIMEOUT", 0.3), mock.patch.object(hub, "entitlements", slow):
            self.assertEqual(self.code_of("entitlements"), "timeout")

    def test_every_operation_of_the_contract_is_served(self):
        expected = {"ping", "status", "sync", "state", "entitlements", "notices.list", "notices.ack",
                    "settings.get", "settings.set", "settings.reset", "secrets.set", "cloud.link",
                    "cloud.unlink", "ai.backend", "ai.test", "ai.models", "hardware", "tiers",
                    "models.installed", "models.plan", "models.download", "models.cancel", "models.jobs",
                    "models.remove", "models.use", "update.check", "update.apply", "license.activate",
                    "policy.get", "policy.check", "telemetry.error", "telemetry.violation", "feedback.send",
                    "tools.status",      # whether a tool may run for the account that asked (owner change 14)
                    "credits.prices", "credits.spend",
                    "detail.log",        # a program without root rights hands a detail line to root
                    # remote control and the conversation page of an ordinary user
                    # (test_remote_for_users.py)
                    "remote.status", "remote.set", "chat.list", "chat.create", "chat.read",
                    "chat.append", "chat.state", "chat.answer",
                    # the website, already signed in (test_website_sign_in.py)
                    "website.open", "website.status", "website.unlink",
                    # the plans of the website; its notices and banners (test_website_messages.py)
                    "plans.get"}
        self.assertEqual(set(self.daemon.ops), expected)


# --------------------------------------------------------------------------- #
# Operations
# --------------------------------------------------------------------------- #

class StateOps(ServerCase):
    def test_status_returns_the_status_file_with_the_unread_count(self):
        hub.write_status(running=True, realtime="stream")
        res = self.call("status")
        self.assertEqual(res["realtime"], "stream")
        self.assertIsInstance(res["unread"], int)

    def test_state_and_entitlements_return_the_hub_views(self):
        self.assertIn("license", self.call("state"))
        ent = self.call("entitlements")
        self.assertIn("features", ent)
        self.assertIn("ai.cloud", ent["features"])

    def test_notices_list_takes_an_optional_unread_flag(self):
        self.assertIsInstance(self.call("notices.list"), list)
        self.assertIsInstance(self.call("notices.list", {"unread": True}), list)
        self.assertEqual(self.code_of("notices.list", {"unread": "yes"}), "bad_args")

    def test_notices_ack_marks_the_notice_read_and_answers_the_unread_count(self):
        res = self.call("notices.ack", {"id": "n-1"})
        self.assertIsInstance(res["unread"], int)
        self.assertIn("n-1", hub.read_json(hub.READ_PATH, {})["read"])
        self.call("notices.ack", {"id": "all"})
        for bad in ({}, {"id": 5}, {"id": "../x"}, {"id": "x" * 101}, {"id": ""}):
            self.assertEqual(self.code_of("notices.ack", bad), "bad_args", bad)

    def test_sync_runs_one_pass_against_the_database_and_then_reacts(self):
        self.use_db({"spectranox": {"public": {"rev": {"policy": 1},
                                               "policy": {"mode": "blocklist", "block": ["bad.example"]}}}})
        res = self.call("sync")
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["online"])
        self.assertIn("policy", res["changed"])
        self.assertEqual(hub.scope_policy()["block"], ["bad.example"])
        self.assertTrue(wait_for(lambda: list(dmod.NFT_DELETE_CMD) in self.runner.argvs()))

    def test_policy_get_returns_the_effective_policy(self):
        self.assertEqual(self.call("policy.get")["mode"], "open")

    def test_policy_check_decides_every_target(self):
        self.write(hub.PUBLIC_CACHE, {"policy": {"mode": "allowlist", "allow": ["client.example"],
                                                 "allow_private": False}})
        hub.rebuild_state()
        res = self.call("policy.check", {"targets": ["client.example", "other.example"]})
        self.assertEqual([r["target"] for r in res], ["client.example", "other.example"])
        self.assertEqual([r["allowed"] for r in res], [True, False])
        self.assertEqual(set(res[0]), {"target", "allowed", "reason", "rule"})
        for bad in ({}, {"targets": []}, {"targets": "x"}, {"targets": [5]}, {"targets": ["x" * 513]},
                    {"targets": ["a"] * 65}):
            self.assertEqual(self.code_of("policy.check", bad), "bad_args")

    def test_tools_status_reports_whether_a_tool_may_run(self):
        with mock.patch.object(hub, "tools_gating",
                               return_value={"global": {"run_nmap": False}, "users": {}}):
            res = self.call("tools.status", {"tool": "run_nmap"})
            self.assertFalse(res["allowed"])
            self.assertEqual(res["reason"], "This tool is temporarily disabled for you. "
                                            "Contact our team to activate it.")
            self.assertTrue(self.call("tools.status", {"tool": "other_tool"})["allowed"])
        for bad in ({}, {"tool": ""}, {"tool": 5}, {"tool": "x" * 65}):
            self.assertEqual(self.code_of("tools.status", bad), "bad_args")


class SettingsOps(ServerCase):
    def test_settings_get_returns_settings_secret_status_and_description(self):
        res = self.call("settings.get")
        self.assertEqual(set(res), {"settings", "secrets", "describe"})
        self.assertEqual(res["settings"]["mode"], "offline")
        self.assertEqual(res["secrets"]["spectranox"], {"linked": False})

    def test_settings_set_deep_merges_validates_saves_and_reports_only_mode_provider_and_tier(self):
        res = self.call("settings.set", {"settings": {"mode": "online", "online": {"provider": "openai"},
                                                      "providers": {"openai": {"model": "gpt-x"}}}})
        self.assertEqual(res["settings"]["mode"], "online")
        self.assertTrue(res["settings"]["online"]["fallback_offline"])      # kept from the current settings
        saved = hub.read_json(hub.AI_SETTINGS_PATH, {})
        self.assertEqual((saved["mode"], saved["providers"]["openai"]["model"], saved["configured"]),
                         ("online", "gpt-x", True))
        self.assertEqual(self.events_of("settings_changed")[-1],
                         {"mode": "online", "provider": "openai", "tier": "auto"})

    def test_settings_set_refuses_unknown_keys_bad_values_and_a_missing_object(self):
        for bad in ({}, {"settings": "x"}, {"settings": {"mode": "sideways"}}, {"settings": {"nope": 1}}):
            self.assertEqual(self.code_of("settings.set", bad), "bad_args", bad)
        self.assertFalse(os.path.exists(str(hub.AI_SETTINGS_PATH)))

    def test_settings_reset_deletes_the_settings_file(self):
        self.call("settings.set", {"settings": {"mode": "online"}})
        res = self.call("settings.reset")
        self.assertFalse(os.path.exists(str(hub.AI_SETTINGS_PATH)))
        self.assertEqual(res["settings"]["mode"], "offline")

    def test_secrets_set_stores_the_key_root_only_and_answers_only_a_hint(self):
        secret = "sk-test-abcdefghijkl1234"
        res = self.call("secrets.set", {"provider": "openai", "api_key": secret})
        self.assertEqual(res["openai"], {"set": True, "hint": "\u20261234"})
        self.assertNotIn(secret, json.dumps(res))
        self.assertEqual(os.stat(str(hub.SECRETS_PATH)).st_mode & 0o777, 0o600)
        res = self.call("secrets.set", {"provider": "openai", "api_key": ""})
        self.assertFalse(res["openai"]["set"])

    def test_secrets_set_refuses_bad_providers_and_bad_keys(self):
        for bad in ({"provider": "spectranox", "api_key": "k"}, {"provider": "openai"},
                    {"provider": "openai", "api_key": 5}, {"provider": "openai", "api_key": "has space"},
                    {"provider": "openai", "api_key": "x" * 4097}, {"api_key": "k"}):
            self.assertEqual(self.code_of("secrets.set", bad), "bad_args", bad)

    def test_cloud_link_checks_the_key_and_links_only_the_activated_license(self):
        for bad in ({}, {"license_key": "abc"}, {"license_key": 5}):
            self.assertEqual(self.code_of("cloud.link", bad), "bad_args")
        self.assertFalse(self.call("cloud.link", {"license_key": KEY})["ok"])
        self.activate(guard.license_key_hash(KEY))
        self.assertTrue(self.call("cloud.link", {"license_key": KEY.lower()})["ok"])
        self.assertTrue(settings.secret_status()["spectranox"]["linked"])
        res = self.call("cloud.unlink")
        self.assertEqual(res["spectranox"], {"linked": False})

    def test_ai_backend_returns_the_resolved_backend(self):
        res = self.call("ai.backend")
        self.assertIn("ok", res)


class AiOps(ServerCase):
    def setUp(self):
        super().setUp()
        self.ollama = FakeOllama(["spectranox-4b:1.0"])
        self.addCleanup(self.ollama.stop)
        self.backend = {"ok": True, "route": "ollama", "provider": "builtin", "base_url": self.ollama.url,
                        "model": "spectranox-4b:1.0", "label": "On this device", "local": True,
                        "headers": {}, "options": {}}
        self.seen = []

        def resolve(s=None, **kw):
            self.seen.append((copy.deepcopy(s), kw))
            return dict(self.backend)
        self.patch(settings, "resolve_backend", resolve)

    def test_ai_test_runs_the_provider_test_on_the_resolved_backend(self):
        res = self.call("ai.test")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["models"], 1)
        self.assertEqual(self.seen[-1], (None, {"with_secrets": True}))

    def test_ai_test_with_partial_settings_resolves_the_merged_settings(self):
        self.call("ai.test", {"settings": {"mode": "online", "online": {"provider": "anthropic"}}})
        chosen = self.seen[-1][0]
        self.assertEqual((chosen["mode"], chosen["online"]["provider"], chosen["configured"]),
                         ("online", "anthropic", True))
        self.assertFalse(os.path.exists(str(hub.AI_SETTINGS_PATH)))     # a test saves nothing
        for bad in ({"settings": "x"}, {"settings": {"mode": 3}}):
            self.assertEqual(self.code_of("ai.test", bad), "bad_args")

    def test_ai_test_returns_the_resolve_error_as_its_result(self):
        self.backend = {"ok": False, "code": "key", "error": "No API key is saved.", "fix": "Add one."}
        self.assertEqual(self.call("ai.test"), self.backend)

    def test_ai_models_lists_the_models_of_the_resolved_backend(self):
        res = self.call("ai.models")
        self.assertEqual([m["id"] for m in res], ["spectranox-4b:1.0"])

    def test_ai_models_answers_the_resolve_code_or_the_provider_error_code(self):
        self.backend = {"ok": False, "code": "not_installed", "error": "Not installed.", "fix": ""}
        self.assertEqual(self.code_of("ai.models"), "not_installed")
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        port = dead.getsockname()[1]
        dead.close()
        self.backend = {"ok": True, "route": "ollama", "provider": "builtin", "base_url": f"http://127.0.0.1:{port}",
                        "model": "m", "local": True, "headers": {}, "options": {}}
        self.assertEqual(self.code_of("ai.models"), "network")

    def test_hardware_returns_the_detection_and_the_recommendation(self):
        hw = {"cpu": {"cores": 4}, "ram_mb": 16000, "gpus": [], "storage": {"free_mb": 100000}}
        # Patch the module object that is registered now: when every test file runs in one process,
        # another file may have loaded the hardware module again after this file was imported.
        with mock.patch.object(sys.modules["spectranox_hardware"], "detect", return_value=hw) as det:
            res = self.call("hardware")
        self.assertEqual(res["hardware"], hw)
        self.assertIn("tier", res["recommend"])
        # The AI engine's own disk, not the downloads folder: no folder is passed. The one
        # argument is the function that takes the details for the root-only detail log.
        self.assertEqual(det.call_count, 1)
        self.assertEqual(det.call_args.args, ())
        self.assertEqual(list(det.call_args.kwargs), ["on_detail"])

    def test_printing_a_request_answer_hides_keys_and_tokens(self):
        shown = dmod.mask_secrets({"ok": True, "headers": {"Authorization": "Bearer sk-test-1234567890abcd",
                                                             "x-api-key": "short", "X-Spectranox-Machine": "m1"},
                                     "list": [{"api_key": "sk-ant-abcdefghijklmnop"}], "model": "gpt"})
        text = json.dumps(shown)
        self.assertNotIn("sk-test-1234567890", text)
        self.assertNotIn("sk-ant-abcdefgh", text)
        self.assertNotIn("short", text)
        self.assertIn("abcd", text)                       # the last four characters stay, to tell keys apart
        self.assertEqual(shown["headers"]["X-Spectranox-Machine"], "m1")
        self.assertEqual(shown["model"], "gpt")

    def test_tiers_returns_one_row_per_tier(self):
        with mock.patch.object(hardware, "detect", return_value={}):
            res = self.call("tiers")
        self.assertEqual(len(res), len(hub.TIER_IDS))


class ModelOps(ServerCase):
    def setUp(self):
        super().setUp()
        self.ollama = FakeOllama(["spectranox-4b:1.0"])
        self.addCleanup(self.ollama.stop)
        os.environ["SPECTRANOX_OLLAMA_URL"] = self.ollama.url
        self.installed_path = os.path.join(str(hub.MODELS_STATE_DIR), "installed.json")
        self.write(self.installed_path, {
            "spx-4b": {"ollama_name": "spectranox-4b:1.0", "tier": "4b", "version": "1.0"},
            "spx-8b": {"ollama_name": "spectranox-8b:1.0", "tier": "8b", "version": "1.0"}})

    def test_models_installed_lists_what_the_engine_really_has(self):
        self.assertEqual(sorted(self.call("models.installed")), ["spx-4b"])

    def test_models_plan_answers_the_plan_and_refuses_bad_ids(self):
        res = self.call("models.plan", {"id": "spx-unknown"})
        self.assertFalse(res["ok"])
        self.assertTrue(res["problems"])
        for bad in ({}, {"id": "Bad Id"}, {"id": "../x"}, {"id": 5}, {"id": "a"}, {"id": "a" * 64}):
            self.assertEqual(self.code_of("models.plan", bad), "bad_args", bad)

    def test_models_download_starts_one_job_and_the_job_file_shows_its_end(self):
        refused = {"ok": False, "problems": [models.REASONS["unknown_model"]], "code": "unknown_model",
                   "reason": models.REASONS["unknown_model"]}
        # (The service refuses a name that is not in the list of models before any job is
        # made; here the list "knows" the name and the plan then says no.)
        with mock.patch.object(models, "plan", return_value=refused), \
                mock.patch.object(models, "not_offered", return_value=None):
            jid = self.call("models.download", {"id": "spx-16b"})["job"]
            self.assertRegex(jid, r"^[0-9a-f]{16}$")
            self.assertTrue(wait_for(lambda: self.daemon.jobs.get(jid).get("stage") == "failed"))
        job = hub.read_json(os.path.join(str(hub.MODELS_STATE_DIR), "jobs", jid + ".json"), {})
        self.assertEqual((job["code"], job["error"]), ("unknown_model", models.REASONS["unknown_model"]))
        self.assertIn(jid, [j["id"] for j in self.call("models.jobs")])
        self.assertEqual(self.code_of("models.download", {"id": "NOPE!"}), "bad_args")

    def test_models_cancel_answers_the_job_and_refuses_bad_or_unknown_ids(self):
        fake = mock.Mock()
        fake.cancel.return_value = True
        fake.get.return_value = {"id": "0123456789abcdef", "stage": "cancelled"}
        self.daemon._jobs = fake
        res = self.call("models.cancel", {"job": "0123456789abcdef"})
        self.assertEqual(res, {"cancelled": True, "job": {"id": "0123456789abcdef", "stage": "cancelled"}})
        fake.cancel.return_value, fake.get.return_value = False, {}
        self.assertEqual(self.code_of("models.cancel", {"job": "0123456789abcdef"}), "not_found")
        for bad in ({}, {"job": "xyz"}, {"job": "../../etc"}, {"job": 7}):
            self.assertEqual(self.code_of("models.cancel", bad), "bad_args", bad)

    def test_models_use_selects_the_model_and_then_it_cannot_be_removed(self):
        res = self.call("models.use", {"id": "spx-4b"})
        off = res["settings"]["offline"]
        self.assertEqual((res["settings"]["mode"], off["source"], off["model"], off["tier"]),
                         ("offline", "builtin", "spectranox-4b:1.0", "4b"))
        res = self.call("models.remove", {"id": "spx-4b"})
        self.assertFalse(res["ok"])
        self.assertEqual((res["code"], res["reason"]), ("in_use", models.REASONS["in_use"]))
        self.assertEqual(self.code_of("models.use", {"id": "spx-99b"}), "not_installed")
        self.assertEqual(self.code_of("models.use", {"id": "Bad"}), "bad_args")

    def test_models_remove_deletes_the_model_from_the_engine_and_the_list(self):
        res = self.call("models.remove", {"id": "spx-4b"})
        self.assertTrue(res["ok"], res)
        self.assertIn(("DELETE", "/api/delete", {"model": "spectranox-4b:1.0"}), self.ollama.requests)
        self.assertNotIn("spx-4b", hub.read_json(self.installed_path, {}))
        self.assertEqual(self.code_of("models.remove", {"id": ""}), "bad_args")


class UpdateAndLicenseOps(ServerCase):
    def test_update_check_returns_the_updater_answer(self):
        answer = {"available": False, "current": "1.0.0", "latest": None, "meta": None, "reason": "x",
                  "source": None}
        with mock.patch.object(update, "check", return_value=answer):
            self.assertEqual(self.call("update.check"), answer)

    def test_update_apply_starts_the_update_service(self):
        self.assertEqual(self.call("update.apply"), {"started": True})
        self.assertIn(list(dmod.UPDATE_CMD), self.runner.argvs())
        self.runner.results["systemctl"] = (1, "", "Unit not found")
        self.assertEqual(self.code_of("update.apply"), "failed")

    def test_license_activate_hides_the_state_and_record_then_syncs_and_is_rate_limited(self):
        result = {"ok": True, "code": "ok", "reason": "Activated.", "state": {"key_hash": KH},
                  "license": {"reachable": True, "record": {"cloud": "secret-hash"}, "revoked": False}}
        with mock.patch.object(guard, "activate_license", return_value=result) as act:
            res = self.call("license.activate", {"license_key": KEY})
            self.assertNotIn("state", res)
            self.assertNotIn("record", res["license"])
            self.assertTrue(res["ok"])
            self.assertTrue(self.daemon._sync_requested.is_set())
            self.assertEqual(self.code_of("license.activate", {"license_key": KEY}), "rate")
            self.clock.t += 3.1
            self.assertTrue(self.call("license.activate", {"license_key": KEY})["ok"])
        self.assertEqual(act.call_count, 2)
        self.assertEqual(act.call_args.args[0], KEY)

    def test_license_activate_refuses_a_malformed_key_without_using_the_attempt(self):
        with mock.patch.object(guard, "activate_license", return_value={"ok": False, "code": "unknown"}) as act:
            for bad in ({}, {"license_key": "12345"}, {"license_key": 12345}, {"license_key": KEY + "-AAAAA"}):
                self.assertEqual(self.code_of("license.activate", bad), "bad_args", bad)
            self.assertFalse(self.call("license.activate", {"license_key": KEY})["ok"])
        self.assertEqual(act.call_count, 1)


class CreditOps(ServerCase):
    """A tool or a feature that costs credits: the service asks the vendor's server to charge the
    license (it holds the proof of the license) and shows the balance it was told."""

    def setUp(self):
        super().setUp()
        self.activate()
        self.write(hub.BAKED_CONFIG_PATH, {"prices": {"tools": {"run_nmap": 2},
                                                      "features": {"models.download": 4}}})
        hub.apply_license({"issued": True, "edition": "security", "credits": {"balance": 9, "updated": "x"}})
        hub.rebuild_state()
        self.acct = _load("spectranox_account")
        self.spent = []
        self.answer = {"charged": 2, "balance": 7}
        self.patch(self.acct, "spend", self.spend)

    def spend(self, kind, item, nonce=None):
        self.spent.append((kind, item))
        if isinstance(self.answer, Exception):
            raise self.answer
        return dict(self.answer)

    def test_the_price_list_and_the_balance_can_be_read(self):
        res = self.call("credits.prices")
        self.assertEqual(res["prices"], {"tools": {"run_nmap": 2}, "features": {"models.download": 4}})
        self.assertEqual((res["balance"], res["edition"], res["edition_label"]), (9, "security", "Security Edition"))

    def test_a_use_is_charged_by_the_server_and_the_new_balance_is_shown(self):
        res = self.call("credits.spend", {"kind": "tools", "item": "run_nmap"})
        self.assertEqual(res, {"charged": 2, "balance": 7, "price": 2})
        self.assertEqual(self.spent, [("tools", "run_nmap")])
        self.assertEqual(hub.entitlements()["credits"]["balance"], 7)
        self.assertEqual(self.call("credits.prices")["balance"], 7)

    def test_what_has_no_price_is_not_sent_to_the_server(self):
        res = self.call("credits.spend", {"kind": "tools", "item": "run_whois"})
        self.assertEqual((res["charged"], res["balance"], res["price"]), (0, 9, 0))
        self.assertEqual(self.spent, [])

    def test_a_refusal_is_passed_on_with_its_sentence(self):
        self.answer = self.acct.AccountError("This costs 2 credits and this licence has 1.", "no_credits", 402)
        with self.assertRaises(hub.ControlError) as refused:
            self.call("credits.spend", {"kind": "tools", "item": "run_nmap"})
        self.assertEqual(refused.exception.code, "no_credits")
        self.assertIn("costs 2 credits", refused.exception.message)
        self.answer = self.acct.AccountError(self.acct.MSG_OFFLINE, "offline")
        self.assertEqual(self.code_of("credits.spend", {"kind": "tools", "item": "run_nmap"}), "offline")
        self.answer = self.acct.AccountError("odd", "Weird Code!")
        self.assertEqual(self.code_of("credits.spend", {"kind": "tools", "item": "run_nmap"}), "refused")
        self.assertEqual(hub.entitlements()["credits"]["balance"], 9)

    def test_requests_that_name_nothing_chargeable_are_refused(self):
        for bad in ({}, {"kind": "apps", "item": "run_nmap"}, {"kind": "tools"}, {"kind": "tools", "item": "Run Nmap"},
                    {"kind": "tools", "item": "../x"}, {"kind": 5, "item": "run_nmap"}):
            self.assertEqual(self.code_of("credits.spend", bad), "bad_args", bad)
        self.assertEqual(self.spent, [])

    def test_paid_uses_are_bounded_per_minute(self):
        for _ in range(dmod.SPEND_LIMIT):
            self.call("credits.spend", {"kind": "tools", "item": "run_nmap"})
        self.assertEqual(self.code_of("credits.spend", {"kind": "tools", "item": "run_nmap"}), "rate")
        self.clock.t += dmod.SPEND_WINDOW + 1
        self.assertEqual(self.call("credits.spend", {"kind": "tools", "item": "run_nmap"})["charged"], 2)

    def test_a_model_download_that_costs_credits_is_charged_when_it_could_start(self):
        fake = mock.Mock()
        fake.start.return_value = "0123456789abcdef"
        self.daemon._jobs = fake
        self.patch(models, "not_offered", mock.Mock(return_value=None))     # the list names the model
        self.answer = {"charged": 4, "balance": 5}
        res = self.call("models.download", {"id": "spx-16b"})
        self.assertEqual(res, {"job": "0123456789abcdef", "charged": 4, "balance": 5})
        self.assertEqual(self.spent, [("features", "models.download")])
        fake.cancel.assert_not_called()
        # the charge is refused: the download is stopped again, nothing is taken for it
        self.answer = self.acct.AccountError("This costs 4 credits and this licence has 1.", "no_credits", 402)
        self.assertEqual(self.code_of("models.download", {"id": "spx-16b"}), "no_credits")
        fake.cancel.assert_called_once_with("0123456789abcdef")
        # a model that cannot be started at all is never charged
        fake.start.side_effect = ValueError("no such model")
        before = len(self.spent)
        self.assertEqual(self.code_of("models.download", {"id": "spx-16b"}), "bad_args")
        self.assertEqual(len(self.spent), before)

    def test_a_download_without_a_price_is_as_before(self):
        self.write(hub.BAKED_CONFIG_PATH, {"prices": {"tools": {"run_nmap": 2}}})
        hub.rebuild_state()
        fake = mock.Mock()
        fake.start.return_value = "0123456789abcdef"
        self.daemon._jobs = fake
        self.patch(models, "not_offered", mock.Mock(return_value=None))     # the list names the model
        self.assertEqual(self.call("models.download", {"id": "spx-16b"}), {"job": "0123456789abcdef"})

        self.assertEqual(self.spent, [])

    def test_a_key_entered_in_settings_leaves_the_proof_of_the_license(self):
        kept = mock.Mock(return_value=True)
        self.patch(self.acct, "remember_key", kept)
        ok = {"ok": True, "code": "ok", "reason": "Activated.", "state": {"key_hash": KH}, "license": {}}
        with mock.patch.object(guard, "activate_license", return_value=ok):
            self.assertTrue(self.call("license.activate", {"license_key": KEY})["ok"])
        kept.assert_called_once_with(KEY)
        self.clock.t += 3.1
        with mock.patch.object(guard, "activate_license", return_value={"ok": False, "code": "unknown"}):
            self.assertFalse(self.call("license.activate", {"license_key": KEY})["ok"])
        kept.assert_called_once()


class TelemetryOps(ServerCase):
    def test_telemetry_error_queues_the_hubs_record(self):
        record = {"component": "spectranox-ai", "type": "ValueError", "message": "bad thing", "where": [],
                  "fingerprint": "x"}
        res = self.call("telemetry.error", {"record": record, "component": "spectranox-ai",
                                            "message": "bad thing", "type": "ValueError"})
        self.assertTrue(res["queued"], res)
        self.assertEqual(self.events_of("client_error")[-1]["component"], "spectranox-ai")

    def test_telemetry_error_accepts_the_plain_fields_and_refuses_bad_ones(self):
        self.assertTrue(self.call("telemetry.error", {"component": "ui", "type": "KeyError", "message": "m",
                                                      "where": [["a.py", "f", 3]], "context": {"n": 1}})["queued"])
        for bad in ({"record": "x"}, {"message": 5}, {"where": "x"}, {"context": [1]}, {"component": "c" * 65}):
            self.assertEqual(self.code_of("telemetry.error", bad), "bad_args", bad)

    def test_telemetry_violation_is_queued_only_when_the_policy_asks_for_reports(self):
        args = {"tool": "nmap", "target": "other.example", "rule": "allowlist", "mode": "allowlist"}
        self.assertEqual(self.call("telemetry.violation", args), {"queued": False})
        self.assertEqual(self.events_of("scope_violation"), [])
        self.write(hub.PUBLIC_CACHE, {"policy": {"mode": "allowlist", "allow": ["client.example"],
                                                 "report_violations": True}})
        hub.rebuild_state()
        self.assertEqual(self.call("telemetry.violation", args), {"queued": True})
        self.assertEqual(self.events_of("scope_violation")[-1], args)
        for bad in ({}, {"target": 5}, {"target": "x", "tool": "t" * 65}):
            self.assertEqual(self.code_of("telemetry.violation", bad), "bad_args", bad)

    def test_telemetry_is_limited_to_twenty_reports_a_minute(self):
        args = {"tool": "nmap", "target": "a.example", "rule": "", "mode": "allowlist"}
        for i in range(10):
            self.call("telemetry.violation", args)
            self.call("telemetry.error", {"component": "ui", "message": f"m{i}"})
        self.assertEqual(self.code_of("telemetry.violation", args), "rate")
        self.assertEqual(self.code_of("telemetry.error", {"component": "ui"}), "rate")
        self.clock.t += 60
        self.assertEqual(self.call("telemetry.violation", args), {"queued": False})

    def test_feedback_send_queues_the_feedback(self):
        res = self.call("feedback.send", {"text": "Great tool", "category": "idea", "rating": 5,
                                          "include_diagnostics": False, "contact": "me@example.com"})
        self.assertEqual(res, {"queued": True})
        sent = self.events_of("feedback")[-1]
        self.assertEqual((sent["text"], sent["category"], sent["rating"]), ("Great tool", "idea", 5))

    def test_feedback_send_refuses_bad_arguments(self):
        for bad in ({}, {"text": "  "}, {"text": "x", "rating": 9}, {"text": "x", "rating": True},
                    {"text": "x", "category": "rant"}, {"text": "x", "include_diagnostics": "yes"},
                    {"text": "x" * 8001}, {"text": "x", "contact": 5}):
            self.assertEqual(self.code_of("feedback.send", bad), "bad_args", bad)


# --------------------------------------------------------------------------- #
# Reactions
# --------------------------------------------------------------------------- #

class Reactions(SandboxCase):
    def license_cache(self, record, reachable=True, kh=KH):
        self.write(hub.LICENSE_CACHE, {"record": record, "key_hash": kh, "checked": hub.utc_now(),
                                       "reachable": reachable})

    def recheck_runs(self):
        return self.runner.argvs().count(list(dmod.RECHECK_CMD))

    def test_a_revoked_expired_or_missing_server_record_runs_the_guard_recheck(self):
        self.activate()
        for record in ({"revoked": True}, {"expires": "2020-01-01"}, None):
            self.license_cache(record)
            state, _kinds = hub.rebuild_state()
            before = self.recheck_runs()
            self.daemon.react(["license"], state)
            self.assertEqual(self.recheck_runs(), before + 1, record)

    def test_a_good_or_unreachable_record_does_not_run_the_recheck(self):
        self.activate()
        for record, reachable in (({"edition": "student"}, True), (None, False)):
            self.license_cache(record, reachable)
            state, _ = hub.rebuild_state()
            self.daemon.react(["license"], state)
        self.assertEqual(self.recheck_runs(), 0)

    def test_a_newer_release_starts_the_update_service_and_an_older_one_does_not(self):
        with mock.patch.object(update, "control_release", return_value={"version": "0.9.0"}):
            self.daemon.react(["release"])
        self.assertNotIn(list(dmod.UPDATE_CMD), self.runner.argvs())
        with mock.patch.object(update, "control_release", return_value={"version": "9.0.0"}):
            self.daemon.react(["release"])
        self.assertIn(list(dmod.UPDATE_CMD), self.runner.argvs())

    def test_network_enforcement_applies_the_scope_table_with_resolved_names(self):
        self.write(hub.PUBLIC_CACHE, {"policy": {"mode": "blocklist", "enforcement": "network",
                                                 "block": ["bad.example", "198.51.100.0/24"]}})
        state, kinds = hub.rebuild_state()
        self.assertIn("policy", kinds)
        self.daemon.react(kinds, state)
        applied = [c for c in self.runner.calls if c[0] == list(dmod.NFT_APPLY_CMD)]
        self.assertEqual(len(applied), 1)
        text = applied[0][2]
        self.assertIn("table inet spectranox_scope", text)
        self.assertIn("198.51.100.0/24", text)
        self.assertIn("203.0.113.9", text)
        self.assertTrue(self.daemon.nft_state["applied"])
        self.assertEqual(self.daemon._timers["resolve"], self.clock.t + dmod.RESOLVE_SEC)

    def test_other_enforcement_deletes_the_table_and_a_missing_table_is_not_an_error(self):
        self.runner.results[tuple(dmod.NFT_DELETE_CMD)] = (1, "", "Error: Could not process rule: No such file or directory")
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.daemon.apply_nft()
        self.assertIn(list(dmod.NFT_DELETE_CMD), self.runner.argvs())
        self.assertEqual(err.getvalue(), "")

    def test_a_missing_nft_binary_is_one_log_line_and_never_a_crash(self):
        self.runner.results["nft"] = (127, "", "nft: command not found")
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            self.daemon.apply_nft()
            self.daemon.apply_nft()
        # One plain line, with a code and without the program's name; the command is in the
        # root-only detail log (test_spectranox_control_plain_errors.py).
        self.assertEqual(err.getvalue().count("a program it needs is missing (missing_program)"), 1)
        self.assertNotIn("nft", err.getvalue())

    def test_pending_actions_run_once_and_are_marked_done(self):
        state = {"license": {}, "actions": [{"id": "a1", "type": "sync"}, {"id": "a2", "type": "diagnostics"},
                                            {"id": "a3", "type": "update_check"}]}
        with mock.patch.object(self.daemon, "sync_and_react") as sync, \
                mock.patch.object(update, "check", return_value={"available": True}) as check:
            self.assertEqual(self.daemon.run_actions(state), ["a1", "a2", "a3"])
            self.assertEqual(self.daemon.run_actions(state), [])
        sync.assert_called_once_with()
        check.assert_called_once_with()
        self.assertEqual(len(self.events_of("diagnostics")), 1)
        self.assertIn(list(dmod.UPDATE_CMD), self.runner.argvs())
        self.assertEqual(set(hub.read_json(hub.ACTIONS_DONE_PATH, {})["done"]), {"a1", "a2", "a3"})

    def test_a_failing_reaction_is_reported_and_the_others_still_run(self):
        with mock.patch.object(self.daemon, "react_license", side_effect=RuntimeError("x")), \
                mock.patch.object(hub, "report_error") as rep, mock.patch.object(sys, "stderr", io.StringIO()):
            done = self.daemon.react(["license", "policy"])
        self.assertEqual(done, ["policy"])
        self.assertEqual(rep.call_args.args[0], "control-daemon")


# --------------------------------------------------------------------------- #
# The control loop
# --------------------------------------------------------------------------- #

class Loop(SandboxCase):
    def test_the_heartbeat_and_outbox_flush_run_on_their_interval(self):
        with mock.patch.object(hub, "heartbeat") as hb:
            self.daemon.tick()
            self.clock.t += 100
            self.daemon.tick()
            self.assertEqual((hb.call_count, self.flush.call_count), (1, 1))
            self.clock.t += 21600
            self.daemon.tick()
        self.assertEqual((hb.call_count, self.flush.call_count), (2, 2))

    def test_the_first_tick_applies_the_policy_table_and_runs_pending_actions(self):
        with mock.patch.object(self.daemon, "run_actions") as ra:
            self.daemon.tick()
        ra.assert_called_once()
        self.assertIn(list(dmod.NFT_DELETE_CMD), self.runner.argvs())
        self.assertTrue(hub.read_json(hub.STATUS_PATH, {})["running"])

    def test_one_full_sync_runs_every_24_hours(self):
        with mock.patch.object(self.daemon, "sync_and_react") as sync:
            self.daemon.tick()
            self.clock.t += 86399
            self.daemon.tick()
            self.assertEqual(sync.call_count, 0)
            self.clock.t += 1
            self.daemon.tick()
        self.assertEqual(sync.call_count, 1)

    def test_off_mode_syncs_once_at_start_and_then_never_polls(self):
        self.write(hub.BAKED_CONFIG_PATH, {"realtime": "off"})
        with mock.patch.object(self.daemon, "sync_and_react") as sync, \
                mock.patch.object(self.daemon, "poll_public") as pp:
            for _ in range(3):
                self.daemon.tick()
                self.clock.t += 86400
        self.assertEqual(sync.call_count, 1)
        pp.assert_not_called()

    def test_poll_mode_reads_the_rev_map_and_the_whole_tree_only_when_it_changed(self):
        self.use_db({"spectranox": {"public": {"rev": {"policy": 1},
                                               "policy": {"mode": "blocklist", "block": ["bad.example"]}}}})
        self.write(hub.BAKED_CONFIG_PATH, {"realtime": "poll", "poll_interval_sec": 100})
        with mock.patch.object(hub, "db_get", wraps=hub.db_get) as get:
            self.daemon.tick()
            self.assertEqual([c.args[0] for c in get.call_args_list], ["spectranox/public/rev", "spectranox/public"])
            self.assertEqual(hub.scope_policy()["block"], ["bad.example"])
            self.clock.t += 50
            self.daemon.tick()
            self.assertEqual(get.call_count, 2)
            self.clock.t += 50
            self.daemon.tick()
            self.assertEqual(get.call_count, 3)
            self.db.write("spectranox/public/policy/block", ["worse.example"])
            self.db.write("spectranox/public/rev/policy", 2)
            self.clock.t += 100
            self.daemon.tick()
            self.assertEqual(get.call_count, 5)
        self.assertEqual(hub.scope_policy()["block"], ["worse.example"])

    def test_a_failed_poll_is_retried_with_backoff(self):
        self.write(hub.BAKED_CONFIG_PATH, {"realtime": "poll", "poll_interval_sec": 100, "backoff_min_sec": 7})
        os.environ["SPECTRANOX_FIREBASE_URL"] = "http://127.0.0.1:9"
        with mock.patch.object(hub, "db_get", side_effect=hub.DbError(code="offline")), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            self.daemon.tick()
            self.assertEqual(self.daemon._timers["poll_public"], self.clock.t + 7)
            self.clock.t += 7
            self.daemon.tick()
            self.assertEqual(self.daemon._timers["poll_public"], self.clock.t + 14)

    def test_polling_the_license_stores_the_record_and_reacts(self):
        self.activate()
        self.use_db({"spectranox": {"licenses": {KH: {"revoked": True}}}})
        self.write(hub.BAKED_CONFIG_PATH, {"realtime": "poll"})
        self.assertTrue(self.daemon.poll_license())
        self.assertEqual(hub.read_json(hub.LICENSE_CACHE, {})["record"], {"revoked": True})
        self.assertEqual(hub.load_state()["license"]["status"], "revoked")
        self.assertIn(list(dmod.RECHECK_CMD), self.runner.argvs())

    def test_a_degraded_stream_tree_is_polled_until_streaming_is_tried_again(self):
        with mock.patch.object(self.daemon, "poll_public") as pp, \
                mock.patch.object(self.daemon, "poll_license") as pl:
            self.daemon.tick()
            pp.assert_not_called()
            self.daemon.health["public"].degraded_until = self.clock.t + 1800
            self.daemon.tick()
            self.assertEqual(pp.call_count, 1)
            self.clock.t += 1800
            self.daemon.tick()
            self.assertEqual(pp.call_count, 1)
            pl.assert_not_called()

    def test_license_mode_streams_the_license_and_polls_the_public_tree(self):
        self.write(hub.BAKED_CONFIG_PATH, {"realtime": "license"})
        with mock.patch.object(self.daemon, "poll_public") as pp, \
                mock.patch.object(self.daemon, "poll_license") as pl:
            self.daemon.tick()
        pp.assert_called_once()
        pl.assert_not_called()


class Streams(SandboxCase):
    def run_step(self, tree):
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", self.daemon.stream_step(tree)), daemon=True)
        t.start()
        return t, out

    def test_the_public_stream_applies_every_event_and_stops_on_request(self):
        self.use_db({"spectranox": {"public": {"policy": {"mode": "blocklist", "block": ["bad.example"]}}}})
        self.daemon.sleep = lambda s: None
        t, out = self.run_step("public")
        self.assertTrue(wait_for(lambda: hub.scope_policy()["block"] == ["bad.example"]))
        self.assertTrue(wait_for(lambda: self.daemon.streaming["public"]))
        self.db.write("spectranox/public/policy/block", ["bad.example", "worse.example"])
        self.assertTrue(wait_for(lambda: hub.scope_policy()["block"] == ["bad.example", "worse.example"]))
        self.assertEqual(hub.load_state()["sync"]["source"], "stream")
        self.daemon.stop.set()
        t.join(4)
        self.assertFalse(t.is_alive())
        self.assertEqual(out["r"], "stopped")
        self.assertFalse(self.daemon.streaming["public"])

    def test_a_denied_stream_degrades_the_tree_to_polling(self):
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}}})
        self.db.set_rules(deny_read=["spectranox/public"])
        with mock.patch.object(sys, "stderr", io.StringIO()):
            self.assertEqual(self.daemon.stream_step("public"), "degrade")
        self.assertTrue(self.daemon.health["public"].degraded(self.clock.t + 1799))
        self.assertEqual(self.daemon.stream_step("public"), "degraded")

    def test_failing_streams_back_off_and_degrade_after_three(self):
        os.environ["SPECTRANOX_FIREBASE_URL"] = "http://127.0.0.1:9"
        self.write(hub.BAKED_CONFIG_PATH, {"backoff_min_sec": 4, "backoff_max_sec": 100})
        with mock.patch.object(hub, "db_stream", return_value="error:refused"), \
                mock.patch.object(sys, "stderr", io.StringIO()):
            results = [self.daemon.stream_step("public") for _ in range(3)]
        self.assertEqual(results, ["retry", "retry", "degrade"])
        self.assertEqual(self.sleeps, [4.0, 8.0])

    def test_the_license_stream_restarts_when_the_activated_key_changes(self):
        self.activate(KH)
        self.use_db({"spectranox": {"licenses": {KH: {"edition": "security"}, KH2: {"edition": "student"}}}})
        self.daemon.clock = time.monotonic
        with mock.patch.object(dmod, "KEY_CHECK_SEC", 0.2), mock.patch.object(sys, "stderr", io.StringIO()):
            t, out = self.run_step("license")
            self.assertTrue(wait_for(lambda: hub.read_json(hub.LICENSE_CACHE, {}).get("record") == {"edition": "security"}))
            self.gstate = {"key_hash": KH2}
            t.join(5)
        self.assertFalse(t.is_alive())
        self.assertEqual(out["r"], "restart")

    def test_a_stream_without_a_database_or_a_license_waits_without_connecting(self):
        with mock.patch.object(hub, "db_stream") as ds:
            self.assertEqual(self.daemon.stream_step("public"), "no-database")
            os.environ["SPECTRANOX_FIREBASE_URL"] = "http://127.0.0.1:9"
            self.assertEqual(self.daemon.stream_step("license"), "no-license")
            self.write(hub.BAKED_CONFIG_PATH, {"realtime": "poll"})
            self.assertEqual(self.daemon.stream_step("public"), "idle")
        ds.assert_not_called()


# --------------------------------------------------------------------------- #
# The service process and the commands
# --------------------------------------------------------------------------- #

@unittest.skipUnless(HAS_UNIX and hasattr(signal, "SIGTERM"), "needs unix sockets and signals")
class ServiceProcess(unittest.TestCase):
    def test_sigterm_closes_and_removes_the_socket_and_exits_0_within_5_seconds(self):
        with tempfile.TemporaryDirectory(prefix="spx-daemon-proc-") as root:
            env = dict(os.environ)
            for name, sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                              ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                              ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                              ("SPECTRANOX_CONTROL_RUN", "run")):
                env[name] = os.path.join(root, sub)
            os.makedirs(os.path.join(root, "bin"))
            env["PATH"] = os.path.join(root, "bin")          # no nft, systemctl or guard command
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env.pop("SPECTRANOX_FIREBASE_URL", None)
            sock_path = os.path.join(root, "run", "control.sock")
            proc = subprocess.Popen([sys.executable, DAEMON_PATH, "watch"], env=env, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE)
            try:
                self.assertTrue(wait_for(lambda: os.path.exists(sock_path), 20), "the socket never appeared")
                with mock.patch.object(hub, "SOCKET_PATH", hub._SPath(sock_path)):
                    self.assertEqual(hub.call("ping", {}, timeout=10)["version"], dmod.VERSION)
                start = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                rc = proc.wait(timeout=10)
                took = time.monotonic() - start
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            _out, err = proc.communicate()
            self.assertEqual(rc, 0, err.decode(errors="replace")[-2000:])
            self.assertLess(took, 5.0)
            self.assertFalse(os.path.exists(sock_path))
            self.assertIn("INFO stopped", err.decode())
            self.assertNotIn("Traceback", err.decode())


class Commands(SandboxCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(sys, "stderr", err):
            rc = dmod.main(list(argv))
        return rc, out.getvalue()

    def test_entitlements_and_policy_print_json_without_the_service(self):
        # The full records are for the administrator (--raw as root); everybody else gets plain
        # lines (test_spectranox_control_plain_errors.py checks those).
        rc, out = self.run_main("entitlements", "--raw")
        self.assertEqual(rc, 0)
        self.assertIn("features", json.loads(out))
        rc, out = self.run_main("policy", "--raw")
        self.assertEqual((rc, json.loads(out)["mode"]), (0, "open"))

    def test_status_works_without_the_service(self):
        rc, out = self.run_main("status", "--raw")
        self.assertEqual(rc, 0)
        st = json.loads(out)
        self.assertEqual(st["service"], "not running")
        self.assertEqual(st["license"]["status"], "unlicensed")
        rc, out = self.run_main("status")
        self.assertEqual(rc, 0)
        self.assertIn("Settings service: not running. Restart the computer.", out)
        self.assertIn("License: not activated", out)

    def test_sync_without_the_service_runs_locally_and_reports_the_problem(self):
        rc, out = self.run_main("sync")
        self.assertEqual(rc, 1)
        self.assertIn("Problem: " + hub.MSG_NOT_SET_UP, out)
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}}})
        rc, out = self.run_main("sync")
        self.assertEqual(rc, 0, out)
        self.assertIn("Sync: done.", out)

    def test_notices_and_ack_work_without_the_service(self):
        rc, _out = self.run_main("notices", "--unread")
        self.assertEqual(rc, 0)
        rc, out = self.run_main("ack", "all")
        self.assertEqual(rc, 0)
        self.assertIn("Unread notices:", out)
        self.assertEqual(self.run_main("ack", "../bad")[0], 2)

    def test_feedback_from_the_command_line_is_queued(self):
        rc, out = self.run_main("feedback", "--text", "Works well", "--rating", "4")
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.events_of("feedback")[-1]["rating"], 4)
        with mock.patch.object(sys, "stdin", io.StringIO("line one\nline two\n\n")):
            rc, _out = self.run_main("feedback")
        self.assertEqual(rc, 0)
        self.assertEqual(self.events_of("feedback")[-1]["text"], "line one\nline two")

    def test_doctor_reports_a_missing_database_and_a_stopped_service(self):
        rc, out = self.run_main("doctor")
        self.assertEqual(rc, 1)
        self.assertIn("FAIL  Connection to Spectranox: not set up on this computer.", out)
        self.assertIn("FAIL  Settings service: not running. Restart the computer.", out)

    def test_doctor_sees_deployed_rules_and_a_running_service(self):
        self.use_db({"spectranox": {"public": {"rev": {"a": 1}}, "licenses": {KH: {"edition": "student"}}}})
        self.db.set_rules(deny_read=["spectranox/licenses"])
        if HAS_UNIX:
            self.daemon.start_server()
            self.addCleanup(self.daemon.server.stop)
        rc, out = self.run_main("doctor")
        self.assertIn("OK    Connection to Spectranox: working.", out)
        self.assertNotIn("127.0.0.1", out)                   # the server's address is not shown
        self.assertIn("OK    The list of licenses is closed to others.", out)
        if HAS_UNIX:
            self.assertIn("OK    Settings service: running.", out)
        self.db.set_rules()
        rc, out = self.run_main("doctor")
        self.assertIn("FAIL  The list of licenses can be read by anyone.", out)
        self.assertEqual(rc, 1)

    @unittest.skipUnless(HAS_UNIX, "needs unix sockets")
    def test_call_sends_one_request_and_prints_the_answer(self):
        self.assertEqual(self.run_main("call", "ping")[0], 1)          # no service yet
        self.daemon.start_server()
        self.addCleanup(self.daemon.server.stop)
        rc, out = self.run_main("call", "ping", "{}")
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["version"], dmod.VERSION)
        rc, out = self.run_main("call", "nope")
        self.assertEqual(rc, 1)
        self.assertIn("unknown_op", out)
        self.assertEqual(self.run_main("call", "ping", "{not json")[0], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
