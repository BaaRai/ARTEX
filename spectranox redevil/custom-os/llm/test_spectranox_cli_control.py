#!/usr/bin/env python3
"""Tests for the control-layer wiring in spectranox-cli.py and its two helper modules.

Covers: the default route staying exactly as before, the configured routes (Ollama on another
port, an OpenAI-compatible server, the Claude API) through the real provider module against
loopback fake servers, the offline fallback, the license gate, the vendor scope policy, the new
slash commands and entry point, and the six defects fixed in this step.

Every server is on 127.0.0.1; every state file lives in a temporary folder.
"""

from __future__ import annotations

import atexit
import contextlib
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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

# The runtime modules read their folders from the environment when they are first loaded.
# Point every folder at a private temporary tree before loading them, then restore the
# environment; each test patches the path constants again into its own folder.
_ROOT = tempfile.mkdtemp(prefix="spx-cli-control-")
atexit.register(shutil.rmtree, _ROOT, True)
_ENV_DIRS = {
    "SPECTRANOX_GUARD_ETC": "guard-etc", "SPECTRANOX_GUARD_VAR": "guard-var",
    "SPECTRANOX_GUARD_RUN": "guard-run", "SPECTRANOX_CONTROL_ETC": "control-etc",
    "SPECTRANOX_CONTROL_LIB": "control-lib", "SPECTRANOX_CONTROL_VAR": "control-var",
    "SPECTRANOX_CONTROL_RUN": "control-run",
}


def _load(name: str, filename: str | None = None):
    """Load a module by path; runtime modules are shared through sys.modules by their name."""
    if filename is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HERE / (filename or name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


_saved_env = {k: os.environ.get(k) for k in _ENV_DIRS}
try:
    for _key, _sub in _ENV_DIRS.items():
        os.environ[_key] = os.path.join(_ROOT, _sub)
    guard = _load("spectranox_guard")
    hub = _load("spectranox_control")
    aiset = _load("spectranox_ai_settings")
    prov = _load("spectranox_ai_providers")
    pol = _load("spectranox_policy")
    kali = _load("spectranox_kali_tools")
    osa = _load("spectranox_os_actions")
    cli = _load("spectranox_cli_under_control_test", "spectranox-cli.py")
    # What only an administrator of the OS may do is tested here as an administrator; who is one, and
    # what everybody else is refused, is tested in test_os_admin_role.py.
    cli.os_admin = lambda: True
finally:
    for _key, _value in _saved_env.items():
        if _value is None:
            os.environ.pop(_key, None)
        else:
            os.environ[_key] = _value

ALL_FEATURES = {"ai.offline": True, "ai.local_server": True, "ai.byo": True, "ai.cloud": True,
                "ai.cap_custom_local": False, "models.download": True}
OPEN_POLICY = {"mode": "open", "allow": [], "block": [], "allow_private": True,
               "enforcement": "ai", "report_violations": False, "note": "", "invalid": []}
MESSAGES = [{"role": "system", "content": "You are Spectranox Security AI."},
            {"role": "user", "content": "Say hello."}]


# --------------------------------------------------------------------------------------------
# A loopback server that answers like Ollama, an OpenAI-compatible server and the Claude API
# --------------------------------------------------------------------------------------------

class FakeAIServer:
    def __init__(self):
        self.requests: list[dict] = []
        self.tags = [{"name": "demo:latest", "details": {"parameter_size": "8.0B"}}]
        self.chat_status = 200
        self.stream_error = None
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, body, ctype="application/json"):
                data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _record(self, body):
                outer.requests.append({"method": self.command, "path": self.path,
                                       "headers": {k.lower(): v for k, v in self.headers.items()},
                                       "body": body})

            def do_GET(self):
                self._record(None)
                if self.path == "/api/tags":
                    self._send(200, {"models": outer.tags})
                elif self.path == "/api/version":
                    self._send(200, {"version": "0.9.0"})
                elif self.path == "/api/ps":
                    # deepseek-ctl status reads everything before it prints its first line
                    self._send(200, {"models": []})
                elif self.path.endswith("/models"):
                    self._send(200, {"data": [{"id": t["name"]} for t in outer.tags]})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                size = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(size) or b"{}")
                self._record(body)
                if outer.chat_status != 200:
                    self._send(outer.chat_status, {"error": {"message": "invalid key",
                                                             "type": "authentication_error"}})
                    return
                stream = bool(body.get("stream"))
                if self.path == "/api/chat":
                    if not stream:
                        self._send(200, {"model": body.get("model"), "done": True,
                                         "message": {"role": "assistant", "content": "Hello from Ollama"}})
                        return
                    if outer.stream_error:
                        lines = [{"error": outer.stream_error}]
                    else:
                        lines = [{"message": {"content": "Hello "}, "done": False},
                                 {"message": {"content": "from Ollama"}, "done": True}]
                    self._send(200, "".join(json.dumps(x) + "\n" for x in lines).encode("utf-8"),
                               "application/x-ndjson")
                elif self.path.endswith("/chat/completions"):
                    if not stream:
                        self._send(200, {"model": body.get("model"), "usage": {"prompt_tokens": 3,
                                                                               "completion_tokens": 4},
                                         "choices": [{"message": {"role": "assistant",
                                                                  "content": "Hello from OpenAI"},
                                                      "finish_reason": "stop"}]})
                        return
                    events = [{"choices": [{"delta": {"content": "Hello "}}]},
                              {"choices": [{"delta": {"content": "from OpenAI"}, "finish_reason": "stop"}]}]
                    text = "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"
                    self._send(200, text.encode("utf-8"), "text/event-stream")
                elif self.path == "/v1/messages":
                    self._send(200, {"type": "message", "model": body.get("model"), "role": "assistant",
                                     "content": [{"type": "text", "text": "Hello from Claude"}],
                                     "stop_reason": "end_turn",
                                     "usage": {"input_tokens": 3, "output_tokens": 4}})
                else:
                    self._send(404, {"error": "not found"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    def posts(self):
        return [r for r in self.requests if r["method"] == "POST"]


def _closed_port_url() -> str:
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


# --------------------------------------------------------------------------------------------
# Sandbox shared by every test
# --------------------------------------------------------------------------------------------

class Sandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for sub in ("control", "settings", "models", "run", "guard-etc", "guard-var", "guard-run", "lib"):
            (self.root / sub).mkdir()
        sp = hub._SPath
        patches = [
            (hub, "CONTROL_DIR", sp(str(self.root / "control"))),
            (hub, "SETTINGS_DIR", sp(str(self.root / "settings"))),
            (hub, "MODELS_STATE_DIR", sp(str(self.root / "models"))),
            (hub, "RUN_DIR", sp(str(self.root / "run"))),
            (hub, "LIB_DIR", sp(str(self.root / "lib"))),
            (hub, "BAKED_CONFIG_PATH", sp(str(self.root / "lib" / "control.json"))),
            (hub, "PUBLIC_CACHE", sp(str(self.root / "control" / "public.json"))),
            (hub, "LICENSE_CACHE", sp(str(self.root / "control" / "license.json"))),
            (hub, "STATE_PATH", sp(str(self.root / "control" / "state.json"))),
            (hub, "REVS_PATH", sp(str(self.root / "control" / "revs.json"))),
            (hub, "READ_PATH", sp(str(self.root / "control" / "notices-read.json"))),
            (hub, "ACTIONS_DONE_PATH", sp(str(self.root / "control" / "actions-done.json"))),
            (hub, "ERRORS_RATE_PATH", sp(str(self.root / "control" / "errors-rate.json"))),
            (hub, "STATUS_PATH", sp(str(self.root / "run" / "status.json"))),
            (hub, "SOCKET_PATH", sp(str(self.root / "run" / "control.sock"))),
            (hub, "AI_SETTINGS_PATH", sp(str(self.root / "settings" / "ai.json"))),
            (hub, "SECRETS_PATH", sp(str(self.root / "settings" / "secrets.json"))),
            (guard, "ETC_DIR", self.root / "guard-etc"),
            (guard, "CONFIG_PATH", self.root / "guard-etc" / "guard.json"),
            (guard, "OS_VERSION_PATH", self.root / "guard-etc" / "version"),
            (guard, "VAR_DIR", self.root / "guard-var"),
            (guard, "LICENSE_STATE_PATH", self.root / "guard-var" / "license.json"),
            (guard, "OUTBOX_DIR", self.root / "guard-var" / "outbox"),
            (guard, "REJECTED_DIR", self.root / "guard-var" / "rejected"),
            (guard, "STATE_PATH", self.root / "guard-var" / "state.json"),
            (guard, "RUN_DIR", self.root / "guard-run"),
            (guard, "MACHINE_ID_CACHE", self.root / "guard-run" / "machine-id"),
            (prov, "_sleep", lambda seconds: None),
            (cli, "read_active_tier", lambda: "7b"),
            (cli, "get_customization_manager", lambda: None),
        ]
        for obj, name, value in patches:
            self.enterContext(mock.patch.object(obj, name, value))
        self.enterContext(mock.patch.object(Path, "home", return_value=self.root))
        self.enterContext(mock.patch.dict(os.environ))
        for key in ("SPECTRANOX_AI_LEGACY", "OLLAMA_HOST", "SPECTRANOX_MODEL", "SPECTRANOX_FIREBASE_URL",
                    "SPECTRANOX_CONTROL_CONFIG", "SPECTRANOX_GUARD_CONFIG", "SPECTRANOX_ENGAGEMENT_HOSTS",
                    "DISPLAY", "WAYLAND_DISPLAY"):
            os.environ.pop(key, None)
        self.enterContext(mock.patch.object(cli, "_AI_BACKEND_CACHE", {}, create=True))
        self.enterContext(mock.patch.object(cli, "_AI_NOTES_SHOWN", set(), create=True))
        self.enterContext(mock.patch.object(cli, "_LOCAL_MODEL_SIZES", {}, create=True))

    # helpers ---------------------------------------------------------------------------------

    def server(self) -> FakeAIServer:
        srv = FakeAIServer()
        self.addCleanup(srv.stop)
        return srv

    def write_state(self, status="active", *, features=None, policy=None, blocked=False,
                    max_params_b=None):
        feats = dict(ALL_FEATURES)
        feats.update(features or {})
        ent = {"licensed": status == "active" and not blocked, "status": status,
               "status_reason": "", "edition": "security", "edition_label": "Security Edition",
               "edition_rank": 2, "max_tier": "24b", "max_params_b": max_params_b, "features": feats,
               "credits": {"balance": 120, "updated": None}, "expires": "2027-06-30T00:00:00Z",
               "plan": None, "max_devices": 1, "device_blocked": blocked,
               "kill": {"cloud": False, "downloads": False, "byo": False}, "min_version_ok": True,
               "update_channel": "stable", "diagnostics": "errors", "diagnostics_locked": False}
        state = {"schema": 1,
                 "license": {"present": True, "status": status, "edition": "security",
                             "device_blocked": blocked, "key_hash": "0" * 32},
                 "entitlements": ent,
                 "policy": {"global": {}, "license": {}, "effective": policy or dict(OPEN_POLICY)}}
        Path(str(hub.STATE_PATH)).write_text(json.dumps(state), encoding="utf-8")
        cli._AI_BACKEND_CACHE.clear()

    def write_settings(self, settings: dict):
        data = {"schema": 1, "configured": True}
        data.update(settings)
        Path(str(hub.AI_SETTINGS_PATH)).write_text(json.dumps(data), encoding="utf-8")
        cli._AI_BACKEND_CACHE.clear()

    def write_secrets(self, secrets: dict):
        Path(str(hub.SECRETS_PATH)).write_text(json.dumps(secrets), encoding="utf-8")
        cli._AI_BACKEND_CACHE.clear()

    def local_server_settings(self, url, model="demo", kind="ollama"):
        self.write_settings({"mode": "offline",
                             "offline": {"source": "local_server",
                                         "server": {"kind": kind, "base_url": url, "model": model}}})

    def openai_settings(self, url, *, fallback=False, offline_url=None):
        settings = {"mode": "online", "online": {"provider": "openai", "fallback_offline": fallback},
                    "providers": {"openai": {"base_url": url + "/v1", "model": "gpt-test"}}}
        if offline_url:
            settings["offline"] = {"source": "local_server",
                                   "server": {"kind": "ollama", "base_url": offline_url, "model": "demo"}}
        self.write_settings(settings)
        self.write_secrets({"openai": {"api_key": "sk-test-key-0000abcd"}})


def _printed(print_mock) -> str:
    return "\n".join(" ".join(str(a) for a in c.args) for c in print_mock.call_args_list)


# --------------------------------------------------------------------------------------------
# 14.4 The six defects
# --------------------------------------------------------------------------------------------

class TestDefects(Sandbox):
    def test_an_embedding_model_alone_is_not_chosen_as_the_chat_model(self):
        self.assertIsNone(cli.select_chat_model(["nomic-embed-text:latest"]))
        self.assertEqual(cli.select_chat_model(["nomic-embed-text:latest", "mistral:7b"]), "mistral:7b")

    def test_slash_model_with_a_name_that_is_not_installed_says_so_and_keeps_the_current_model(self):
        models = ["spectranox-security-ai:latest", "deepseek-r1:8b"]
        prompts = []

        def fake_input(prompt=""):
            prompts.append(prompt)
            return ["/model ghost-model", "/model", "/exit"][len(prompts) - 1]

        with mock.patch("builtins.input", side_effect=fake_input), \
                mock.patch.object(cli, "print_banner"), \
                mock.patch("builtins.print") as out:
            cli.run_interactive_session("http://127.0.0.1:9", "1", "deepseek-r1:8b", models)
        text = _printed(out)
        self.assertIn("ghost-model", text)
        self.assertIn("not found", text)
        self.assertNotIn("Switched active AI model", text)
        self.assertIn("Active model: deepseek-r1:8b", text)      # the prompt line itself names no model

    def test_dash_dash_model_with_a_name_that_is_not_installed_says_so(self):
        models = ["spectranox-security-ai:latest"]
        with mock.patch.object(cli, "detect_ollama", return_value=("http://127.0.0.1:9", models, "1")), \
                mock.patch.object(cli, "print_banner") as banner, \
                mock.patch("builtins.print") as out:
            rc = cli.main(["--policy", str(self.root / "policy.json"), "--model", "ghost-model", "status"])
        self.assertEqual(rc, 0)
        self.assertIn("ghost-model", _printed(out))
        self.assertIn("not found", _printed(out))
        banner.assert_called_once_with("http://127.0.0.1:9", "1", "spectranox-security-ai:latest", models)

    def test_the_tool_call_parser_never_produces_a_shortened_command(self):
        broken = '{"tool": "run_system_command", "command": "rm -rf ~/work/"old stuff"", "description": "clean"}'
        self.assertEqual(cli.parse_agent_tool_calls(broken), [])
        grep = '{"tool": "run_system_command", "command": "grep -r "password" /etc"}'
        self.assertEqual(cli.parse_agent_tool_calls(grep), [])
        good = '{"tool": "run_system_command", "command": "rm -rf ~/work/\\"old stuff\\""}'
        self.assertEqual(cli.parse_agent_tool_calls(good)[0]["command"], 'rm -rf ~/work/"old stuff"')

    def test_text_after_an_unclosed_think_block_is_reasoning_and_never_a_tool_call(self):
        cut = 'I will check.\n<think>Maybe {"tool": "run_system_command", "command": "id"} would help'
        self.assertEqual(cli.parse_agent_tool_calls(cut), [])
        self.assertEqual(cli.strip_think(cut), "I will check.")
        closed = '<think>plan</think>{"tool": "run_system_command", "command": "id"}'
        self.assertEqual(cli.parse_agent_tool_calls(closed)[0]["command"], "id")

    def test_an_error_line_in_the_ollama_stream_is_reported_as_a_request_error(self):
        srv = self.server()
        srv.stream_error = "model 'ghost' not found"
        with mock.patch("builtins.print"):
            with self.assertRaises(Exception) as caught:
                cli.stream_ollama_chat(srv.url, "ghost", MESSAGES)
        # The AI server's own words tell the case apart and are not shown.
        self.assertEqual(cli._ai_request_error(caught.exception), cli.MSG_AI_MODEL_MISSING)
        self.assertNotIn("ghost", cli._ai_request_error(caught.exception))

    @unittest.skipUnless(shutil.which("bash") and shutil.which("curl") and shutil.which("jq"),
                         "needs bash, curl and jq")
    def test_deepseek_ctl_uses_the_configured_host_when_the_environment_names_none(self):
        srv = self.server()
        srv.tags = []
        cfg = self.root / "os-config.env"
        cfg.write_text(f'OLLAMA_HOST_URL="{srv.url}"\n', encoding="utf-8")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.root),
               "OS_CONFIG_FILE": str(cfg), "NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"}
        proc = subprocess.run(["bash", str(HERE / "deepseek-ctl.sh"), "status"], env=env,
                              capture_output=True, text=True, timeout=60, check=False)
        # The address is no longer printed (the owner's rule of 2026-12-24, docs/ERROR-MESSAGES.md):
        # the proof is that the configured engine was asked, and that the status says it runs.
        self.assertIn("AI engine: running", proc.stdout, proc.stderr)
        self.assertIn("/api/version", [r["path"] for r in srv.requests])
        self.assertNotIn(srv.url, proc.stdout + proc.stderr)


# --------------------------------------------------------------------------------------------
# 14.1 / 14.2 Rule zero and the default route
# --------------------------------------------------------------------------------------------

class TestDefaultRoute(Sandbox):
    def expected_call(self):
        return mock.call("http://h:1/api/chat",
                         payload={"model": "m", "messages": MESSAGES, "stream": False,
                                  "options": {"temperature": 0.1, "num_ctx": 4096}},
                         timeout=180.0)

    def chat(self):
        with mock.patch.object(cli, "_http_json", return_value={"message": {"content": "ok"}}) as http:
            out = cli._ai_chat("http://h:1/", "m", MESSAGES, temperature=0.1, num_ctx=4096)
        self.assertEqual(out["message"]["content"], "ok")
        self.assertEqual(http.call_args_list, [self.expected_call()])

    def test_without_a_settings_file_the_model_call_is_exactly_todays_request(self):
        self.assertIsNone(cli._active_backend())
        self.chat()

    def test_the_legacy_switch_keeps_todays_request_even_with_settings_saved(self):
        srv = self.server()
        self.local_server_settings(srv.url)
        os.environ["SPECTRANOX_AI_LEGACY"] = "1"
        self.assertIsNone(cli._active_backend())
        self.chat()
        self.assertEqual(srv.requests, [])

    def test_a_missing_new_module_keeps_todays_request(self):
        srv = self.server()
        self.local_server_settings(srv.url)
        with mock.patch.dict(cli._LAZY_MODULES, {"spectranox_ai_settings": None,
                                                 "spectranox_ai_providers": None}):
            self.assertIsNone(cli._active_backend())
            self.chat()
            self.assertIsNone(cli._ai_gate_message())
        self.assertEqual(srv.requests, [])

    def test_a_broken_new_module_is_reported_as_missing_and_cached(self):
        with mock.patch.dict(cli._LAZY_MODULES, clear=True), \
                mock.patch.object(cli, "_load_sibling", side_effect=SyntaxError("broken")) as loader:
            self.assertIsNone(cli.get_ai_providers())
            self.assertIsNone(cli.get_ai_providers())
        self.assertEqual(loader.call_count, 1)

    def test_on_the_default_route_errors_are_plain_sentences(self):
        self.assertEqual(cli._ai_unavailable(None, answered=False), cli.MSG_AI_NOT_ANSWERING)
        self.assertEqual(cli._ai_unavailable("http://h:1"), cli.MSG_AI_NO_MODEL)
        self.assertEqual(cli._ai_request_error(TimeoutError()), cli.MSG_AI_TOO_SLOW)

    def test_the_banner_names_the_model_and_not_the_address_on_the_default_route(self):
        self.write_state("active")
        with mock.patch("builtins.print") as out:
            cli.print_banner("http://h:1", "1", "demo", ["demo"])
        self.assertIn("AI ready: demo", _printed(out))
        self.assertNotIn("http://h:1", _printed(out))
        self.assertNotIn("Security Edition", _printed(out))


# --------------------------------------------------------------------------------------------
# 14.2 Configured routes through the real provider module
# --------------------------------------------------------------------------------------------

class TestConfiguredRoutes(Sandbox):
    def test_a_local_ollama_server_on_another_port_is_probed_and_used(self):
        srv = self.server()
        self.write_state("active")
        self.local_server_settings(srv.url)
        url, models, ver = cli.detect_ollama(None)
        self.assertEqual((url, models, ver), (srv.url, ["demo:latest"], "0.9.0"))
        self.assertEqual(cli.select_chat_model(models), "demo:latest")
        with mock.patch.object(cli, "_http_json", side_effect=AssertionError("legacy path used")):
            reply = cli._ai_chat(url, "demo:latest", MESSAGES, temperature=0.05, num_ctx=2048)
        self.assertEqual(reply["message"]["content"], "Hello from Ollama")
        post = srv.posts()[-1]
        self.assertEqual(post["path"], "/api/chat")
        self.assertEqual(post["body"]["model"], "demo:latest")
        self.assertEqual(post["body"]["options"]["num_ctx"], 2048)
        with mock.patch("builtins.print") as out:
            text = cli.stream_ollama_chat(url, "demo:latest", MESSAGES)
        self.assertEqual(text, "Hello from Ollama")
        self.assertIn("Hello ", _printed(out))

    def test_an_explicit_host_that_differs_from_the_configured_route_keeps_todays_behaviour(self):
        srv = self.server()
        other = self.server()
        self.write_state("active")
        self.local_server_settings(srv.url)
        url, models, _ = cli.detect_ollama(other.url)
        self.assertEqual(url, other.url)
        with mock.patch.object(cli, "_http_json", return_value={"message": {"content": "x"}}) as http:
            cli._ai_chat(other.url, "demo", MESSAGES, temperature=0.1, num_ctx=10)
        self.assertEqual(http.call_args.args[0], other.url + "/api/chat")

    def test_an_openai_compatible_route_is_used_without_probing_and_with_the_saved_key(self):
        srv = self.server()
        self.write_state("active")
        self.openai_settings(srv.url)
        url, models, label = cli.detect_ollama(None)
        self.assertEqual(url, srv.url + "/v1")
        self.assertEqual(models, ["gpt-test"])
        self.assertIn("gpt-test", label)
        self.assertEqual(srv.requests, [])
        self.assertEqual(cli.select_chat_model(models), "gpt-test")
        reply = cli._ai_chat(url, "gpt-test", MESSAGES, temperature=0.05, num_ctx=2048)
        self.assertEqual(reply["message"]["content"], "Hello from OpenAI")
        post = srv.posts()[-1]
        self.assertEqual(post["path"], "/v1/chat/completions")
        self.assertEqual(post["headers"]["authorization"], "Bearer sk-test-key-0000abcd")
        self.assertEqual(post["body"]["model"], "gpt-test")
        with mock.patch("builtins.print") as out:
            text = cli.stream_ollama_chat(url, "gpt-test", MESSAGES)
        self.assertEqual(text, "Hello from OpenAI")
        self.assertIn("OpenAI", _printed(out))

    def test_the_chat_loop_keeps_an_online_route_between_turns_without_probing_it(self):
        srv = self.server()
        self.write_state("active")
        self.openai_settings(srv.url)
        url, models, ver = cli.detect_ollama(None)
        seen = []
        with mock.patch("builtins.input", side_effect=["hello", "/status", "hello again", "/exit"]), \
                mock.patch.object(cli, "print_banner"), mock.patch("builtins.print"), \
                mock.patch.object(cli, "run_agentic_turn", side_effect=lambda **kw: seen.append(kw) or []):
            cli.run_interactive_session(url, ver, "gpt-test", models)
        self.assertEqual([(s["ollama_url"], s["model"]) for s in seen], [(url, "gpt-test")] * 2)
        self.assertEqual(srv.requests, [])

    def test_a_claude_route_lifts_the_system_text_and_sends_the_key_header(self):
        srv = self.server()
        self.write_state("active")
        self.write_settings({"mode": "online", "online": {"provider": "anthropic", "fallback_offline": False},
                             "providers": {"anthropic": {"base_url": srv.url, "model": "claude-test"}}})
        self.write_secrets({"anthropic": {"api_key": "sk-ant-test-0000wxyz"}})
        url, models, _ = cli.detect_ollama(None)
        model = cli.select_chat_model(models)
        reply = cli._ai_chat(url, model, MESSAGES, temperature=0.05, num_ctx=2048)
        self.assertEqual(reply["message"]["content"], "Hello from Claude")
        post = srv.posts()[-1]
        self.assertEqual(post["path"], "/v1/messages")
        self.assertEqual(post["headers"]["x-api-key"], "sk-ant-test-0000wxyz")
        self.assertIn("You are Spectranox Security AI.", post["body"]["system"])
        self.assertEqual(post["body"]["messages"][0]["role"], "user")
        self.assertNotIn("temperature", post["body"])

    def test_a_rejected_key_gives_the_provider_sentence_and_never_a_traceback(self):
        srv = self.server()
        srv.chat_status = 401
        self.write_state("active")
        self.openai_settings(srv.url)
        url, models, _ = cli.detect_ollama(None)
        with self.assertRaises(prov.ProviderError) as caught:
            cli._ai_chat(url, "gpt-test", MESSAGES, temperature=0.05, num_ctx=2048)
        text = cli._ai_request_error(caught.exception)
        self.assertEqual(text, prov.error_text(caught.exception, cli._active_backend()))
        self.assertIn("API key", text)
        self.assertNotIn("sk-test-key", text)
        with mock.patch("builtins.print") as out:
            history = cli.run_agentic_turn("hello", [], url, "gpt-test")
        self.assertEqual(history, [])
        self.assertIn("API key", _printed(out))

    def test_a_backend_that_is_not_ready_prints_its_error_and_fix_once(self):
        self.write_state("active")
        self.write_settings({"mode": "online", "online": {"provider": "openai"},
                             "providers": {"openai": {"base_url": "http://127.0.0.1:9/v1", "model": "gpt-test"}}})
        with mock.patch("builtins.print") as out:
            self.assertEqual(cli.detect_ollama(None), (None, [], ""))
            self.assertEqual(cli.detect_ollama(None), (None, [], ""))
        text = _printed(out)
        self.assertEqual(text.count("No OpenAI API key is saved."), 1)
        self.assertIn("No OpenAI API key is saved.", cli._ai_unavailable(None))

    def test_the_settings_are_read_again_when_the_file_changes(self):
        srv = self.server()
        self.write_state("active")
        self.local_server_settings(srv.url, model="demo")
        self.assertEqual(cli._active_backend()["model"], "demo")
        path = Path(str(hub.AI_SETTINGS_PATH))
        path.write_text(path.read_text(encoding="utf-8").replace('"demo"', '"other"'), encoding="utf-8")
        st = os.stat(str(hub.AI_SETTINGS_PATH))
        os.utime(str(hub.AI_SETTINGS_PATH), ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        self.assertEqual(cli._active_backend()["model"], "other")

    def test_the_status_banner_shows_the_route_label_and_the_edition(self):
        srv = self.server()
        self.write_state("active")
        self.openai_settings(srv.url)
        with mock.patch("builtins.print") as out:
            cli.print_banner(srv.url + "/v1", "", "gpt-test", ["gpt-test"])
        text = _printed(out)
        self.assertIn("OpenAI: gpt-test", text)
        self.assertIn("Security Edition", text)

    def test_rag_and_the_desktop_planner_stay_on_the_local_ollama(self):
        srv = self.server()
        local = self.server()
        self.write_state("active")
        self.openai_settings(srv.url)
        with mock.patch.object(cli, "_detect_ollama_legacy", return_value=(local.url, ["x"], "1")):
            self.assertEqual(cli._local_ollama_url(srv.url + "/v1"), local.url)
        self.assertIs(cli._planner_detector(), cli.detect_local_ollama)

    def test_a_local_model_larger_than_the_edition_allows_is_replaced_by_the_largest_allowed(self):
        srv = self.server()
        srv.tags = [{"name": "big:latest", "details": {"parameter_size": "70B"}},
                    {"name": "mid:latest", "details": {"parameter_size": "4B"}},
                    {"name": "tiny:latest", "details": {"parameter_size": "1.5B"}}]
        self.write_state("active", features={"ai.cap_custom_local": True}, max_params_b=4.0)
        self.local_server_settings(srv.url, model="big:latest")
        url, models, _ = cli.detect_ollama(None)
        with mock.patch("builtins.print") as out:
            picked = cli.select_chat_model(models)
        self.assertEqual(picked, "mid:latest")
        self.assertIn("up to 4B", _printed(out))
        srv.tags = [{"name": "big:latest", "details": {"parameter_size": "70B"}}]
        cli._LOCAL_MODEL_SIZES.clear()
        with mock.patch("builtins.print") as out:
            self.assertIsNone(cli.select_chat_model(["big:latest"]))
        self.assertIn("up to 4B", _printed(out))


class TestSizeLimitOnTheDefaultRoute(Sandbox):
    """The edition's model-size limit belongs to the license: it holds before any setting is saved."""

    def tags(self, srv):
        srv.tags = [{"name": "deepseek-r1:8b", "details": {"parameter_size": "8.2B"}},
                    {"name": "spectranox-security-ai:latest", "details": {"parameter_size": "1.5B"}},
                    {"name": "nomic-embed-text:latest", "details": {"parameter_size": "137M"}}]

    def test_with_no_settings_saved_a_model_above_the_edition_limit_is_not_used(self):
        srv = self.server()
        self.tags(srv)
        self.write_state("active", features={"ai.cap_custom_local": True}, max_params_b=4.0)
        self.assertIsNone(cli._active_backend())                       # the default route
        url, models, _ = cli.detect_ollama(srv.url)
        self.assertEqual(url, srv.url)
        with mock.patch("builtins.print") as out:
            picked = cli.select_chat_model(models, requested="deepseek-r1:8b")
        self.assertEqual(picked, "spectranox-security-ai:latest")
        self.assertIn("up to 4B", _printed(out))
        # The legacy switch chooses the route only; it does not lift the limit either.
        os.environ["SPECTRANOX_AI_LEGACY"] = "1"
        with mock.patch("builtins.print"):
            self.assertEqual(cli.select_chat_model(models, requested="deepseek-r1:8b"),
                             "spectranox-security-ai:latest")

    def test_an_edition_that_allows_the_size_keeps_the_requested_model(self):
        srv = self.server()
        self.tags(srv)
        self.write_state("active", features={"ai.cap_custom_local": True}, max_params_b=24.0)
        _url, models, _ = cli.detect_ollama(srv.url)
        self.assertEqual(cli.select_chat_model(models, requested="deepseek-r1:8b"), "deepseek-r1:8b")

    def test_a_machine_without_the_control_state_keeps_todays_choice(self):
        srv = self.server()
        self.tags(srv)
        Path(str(hub.STATE_PATH)).unlink(missing_ok=True)
        _url, models, _ = cli.detect_ollama(srv.url)
        self.assertEqual(cli.select_chat_model(models, requested="deepseek-r1:8b"), "deepseek-r1:8b")


class TestOfflineFallback(Sandbox):
    def test_an_unreachable_online_model_falls_back_to_the_local_model_with_one_line(self):
        local = self.server()
        dead = _closed_port_url()
        self.write_state("active")
        self.openai_settings(dead, fallback=True, offline_url=local.url)
        url, models, _ = cli.detect_ollama(None)
        with mock.patch("builtins.print") as out:
            reply = cli._ai_chat(url, "gpt-test", MESSAGES, temperature=0.05, num_ctx=2048)
        self.assertEqual(reply["message"]["content"], "Hello from Ollama")
        text = _printed(out)
        self.assertEqual(text.count("Online model unavailable"), 1)
        self.assertIn("using the model on this device for this request", text)
        post = local.posts()[-1]
        self.assertEqual(post["body"]["model"], "demo:latest")
        self.assertEqual(post["body"]["options"], {"temperature": 0.05, "num_ctx": 2048})

    def test_the_stream_falls_back_too_when_nothing_was_received(self):
        local = self.server()
        self.write_state("active")
        self.openai_settings(_closed_port_url(), fallback=True, offline_url=local.url)
        url, _, _ = cli.detect_ollama(None)
        with mock.patch("builtins.print") as out:
            text = cli.stream_ollama_chat(url, "gpt-test", MESSAGES)
        self.assertEqual(text, "Hello from Ollama")
        self.assertIn("Online model unavailable", _printed(out))

    def test_without_the_fallback_setting_the_provider_error_is_raised(self):
        local = self.server()
        self.write_state("active")
        self.openai_settings(_closed_port_url(), fallback=False, offline_url=local.url)
        url, _, _ = cli.detect_ollama(None)
        with self.assertRaises(prov.ProviderError):
            cli._ai_chat(url, "gpt-test", MESSAGES, temperature=0.05, num_ctx=2048)
        self.assertEqual(local.requests, [])


# --------------------------------------------------------------------------------------------
# 14.1 The license gate
# --------------------------------------------------------------------------------------------

class TestLicenseGate(Sandbox):
    CASES = (("revoked", False, "revoked"), ("expired", False, "expired"),
             ("stale", False, "check its license"), ("suspended", False, "suspended"),
             ("active", True, "blocked"))

    def test_every_bad_status_stops_the_ai_with_one_plain_sentence(self):
        for status, blocked, word in self.CASES:
            with self.subTest(status=status, blocked=blocked):
                self.write_state(status, blocked=blocked)
                with mock.patch.object(cli, "probe_ollama", side_effect=AssertionError("probed")) as probe:
                    self.assertEqual(cli.detect_ollama(None), (None, [], ""))
                    self.assertEqual(cli.detect_ollama("http://127.0.0.1:9"), (None, [], ""))
                probe.assert_not_called()
                message = cli._ai_unavailable(None)
                self.assertIn(word, message)
                self.assertNotIn("Ollama", message)
                self.assertEqual(cli.probe_ollama("http://127.0.0.1:9"), (False, [], ""))

    def test_the_ask_command_prints_the_sentence_and_returns_ai_unavailable(self):
        self.write_state("revoked")
        with mock.patch("builtins.print") as out:
            rc = cli.main(["--policy", str(self.root / "policy.json"), "ask", "write", "a", "poem"])
        self.assertEqual(rc, 1)
        self.assertIn("revoked", _printed(out))

    def test_local_subcommands_keep_working_under_a_revoked_license(self):
        self.write_state("revoked")
        with mock.patch("builtins.print"):
            rc = cli.main(["--policy", str(self.root / "policy.json"), "guardrails", "show"])
        self.assertIn(rc, (0, None))

    def test_active_and_unlicensed_states_do_not_gate_and_the_legacy_switch_cannot_lift_the_gate(self):
        for status in ("active", "unlicensed"):
            self.write_state(status)
            self.assertIsNone(cli._ai_gate_message(), status)
        os.environ["SPECTRANOX_AI_LEGACY"] = "1"
        self.assertIsNone(cli._ai_gate_message())           # still nothing to say for a good license
        self.write_state("revoked")
        message = cli._ai_gate_message()
        self.assertIsNotNone(message)                        # a variable anyone can set does not undo a revoke
        self.assertIn("revoked", message)


class TestTrainingCapture(Sandbox):
    """Answers of another provider's model are never kept as training material."""

    def test_the_model_on_this_device_and_a_local_server_may_be_kept(self):
        self.assertTrue(cli._training_capture_allowed())                  # no settings: the default route
        srv = self.server()
        self.local_server_settings(srv.url)
        self.assertTrue(cli._training_capture_allowed())

    def test_answers_from_your_own_openai_or_claude_key_are_not_kept(self):
        srv = self.server()
        self.openai_settings(srv.url)
        self.assertFalse(cli._training_capture_allowed())
        self.write_settings({"mode": "online", "online": {"provider": "anthropic"},
                             "providers": {"anthropic": {"base_url": srv.url, "model": "claude-test"}}})
        self.write_secrets({"anthropic": {"api_key": "sk-ant-test-key-0000abcd"}})
        self.assertFalse(cli._training_capture_allowed())
        self.write_settings({"mode": "online", "online": {"provider": "custom"},
                             "providers": {"custom": {"base_url": "https://llm.example.test/v1", "model": "m",
                                                      "kind": "openai"}}})
        self.assertFalse(cli._training_capture_allowed())


# --------------------------------------------------------------------------------------------
# 14.3 The vendor scope policy
# --------------------------------------------------------------------------------------------

class TestVendorScope(Sandbox):
    def setUp(self):
        super().setUp()
        policy = pol.merge_policy({"mode": "allowlist", "allow": ["client.example"],
                                   "block": ["evil.example", "203.0.113.0/24"],
                                   "report_violations": True}, {})
        self.write_state("active", policy=policy)
        self.enterContext(mock.patch.object(cli, "_scope_resolver", return_value=lambda host: []))
        self.real_report = cli._report_scope_violation
        self.report = self.enterContext(mock.patch.object(cli, "_report_scope_violation"))
        self.gr = cli.GuardrailEngine(policy_path=self.root / "policy.json")
        self.enterContext(mock.patch.object(self.gr, "log_audit"))

    def assert_denied(self, tool, args, word):
        decision, reason = self.gr.evaluate_action(tool, args, initiator="ai")
        self.assertEqual(decision, "deny", reason)
        self.assertIn(word, reason)
        self.assertIn("license policy" if "blocked" in reason else "your license permits", reason)

    def test_a_recon_tool_aimed_at_a_blocked_host_is_denied_with_the_policy_sentence(self):
        self.assert_denied("run_nmap", {"target": "evil.example", "profile": "quick"}, "evil.example")
        self.report.assert_called_once()
        self.assertEqual(self.report.call_args.args[0], "run_nmap")

    def test_a_named_kali_tool_command_aimed_at_a_blocked_address_is_denied(self):
        self.assert_denied("run_spectranox_tool", {"name": "nmap", "command": "nmap -sV 203.0.113.7"},
                           "203.0.113.7")

    def test_a_shell_command_aimed_at_a_host_that_is_not_allowed_is_denied(self):
        self.assert_denied("run_system_command", {"command": "curl -s https://other.example/x"},
                           "other.example")

    def test_a_permitted_host_and_a_private_lab_address_pass_the_vendor_check(self):
        self.assertIsNone(cli._vendor_scope_decision("run_nmap", {"target": "client.example"}))
        self.assertIsNone(cli._vendor_scope_decision("run_nmap", {"target": "10.0.0.5"}))
        self.assertIsNone(cli._vendor_scope_decision(
            "run_system_command", {"command": "curl -s https://client.example/login"}))
        self.assertIsNone(cli._vendor_scope_decision("open_app", {"app": "wireshark"}))
        self.report.assert_not_called()

    def test_the_legacy_switch_does_not_loosen_the_vendor_policy(self):
        os.environ["SPECTRANOX_AI_LEGACY"] = "1"
        self.assert_denied("run_nmap", {"target": "evil.example"}, "evil.example")
        self.assert_denied("run_system_command", {"command": "curl -s https://other.example/x"}, "other.example")
        self.assertIsNone(cli._vendor_scope_decision("run_nmap", {"target": "client.example"}))

    def test_local_guardrail_edits_cannot_loosen_the_vendor_policy(self):
        with mock.patch("builtins.print"):
            cli.handle_guardrails_command(["preset", "lab"], self.gr)
            cli.handle_guardrails_command(["allow-domain", "evil.example"], self.gr)
        self.gr.policy.setdefault("network_scope", {})["allowed_targets"] = ["evil.example"]
        self.gr.policy.setdefault("meta", {})["enabled"] = False
        self.assertFalse(self.gr.enabled)
        self.assert_denied("run_nmap", {"target": "evil.example"}, "evil.example")
        with mock.patch("builtins.print"):
            allowed, reason = self.gr.authorize_action("run_nmap", {"target": "evil.example"},
                                                       initiator="user", auto_yes=True)
        self.assertFalse(allowed)
        self.assertIn("evil.example", reason)

    def test_an_open_policy_costs_nothing(self):
        self.write_state("active", policy=dict(OPEN_POLICY))
        with mock.patch.object(cli, "get_scope_policy", side_effect=AssertionError("policy module loaded")):
            self.assertIsNone(cli._vendor_scope_decision("run_nmap", {"target": "evil.example"}))
        Path(str(hub.STATE_PATH)).unlink()
        with mock.patch.object(cli, "get_scope_policy", side_effect=AssertionError("policy module loaded")):
            self.assertIsNone(cli._vendor_scope_decision("run_nmap", {"target": "evil.example"}))

    def test_reporting_a_violation_hands_it_to_the_daemon_and_never_raises(self):
        decision = pol.Decision(False, "x.example is blocked", "x.example", "x.example", "host")
        with mock.patch.object(hub, "call") as call:
            self.real_report("run_nmap", decision, {"mode": "blocklist"}).join(5)
        call.assert_called_once_with("telemetry.violation", {"tool": "run_nmap", "target": "x.example",
                                                             "rule": "x.example", "mode": "blocklist"},
                                     timeout=2.0)
        for error in (hub.ControlUnavailable("down"), RuntimeError("broken")):
            with mock.patch.object(hub, "call", side_effect=error), \
                    mock.patch.object(hub, "_is_root", return_value=False):
                self.real_report("run_nmap", decision, {"mode": "blocklist"}).join(5)

    def test_the_kali_tool_runner_refuses_a_command_aimed_at_a_blocked_host(self):
        with mock.patch.object(kali, "_vendor_scope_resolver", return_value=lambda host: []):
            res = kali.run_kali_tool(command="nmap -sV evil.example", dry_run=True)
            self.assertTrue(res.get("blocked"))
            self.assertIn("evil.example", res["error"])
            ok = kali.run_kali_tool(command="nmap -sV 10.0.0.5", dry_run=True)
        self.assertFalse(ok.get("blocked"), ok)

    def test_the_shell_runner_and_the_url_check_refuse_a_blocked_host(self):
        with mock.patch.object(osa, "_vendor_scope_resolver", return_value=lambda host: []):
            res = osa.run_guarded_system_command("curl -s https://evil.example/")
            self.assertTrue(res.get("blocked"))
            self.assertIn("evil.example", res["error"])
            ok, reason = osa.validate_public_http_url("https://evil.example/page")
        self.assertFalse(ok)
        self.assertIn("evil.example", reason)

    def test_the_helper_modules_behave_as_before_when_the_new_modules_are_missing(self):
        for mod in (kali, osa):
            with self.subTest(module=mod.__name__), \
                    mock.patch.object(mod, "_load_sibling", side_effect=ImportError("missing")):
                self.assertEqual(mod._vendor_scope_check("curl https://evil.example/"), (True, ""))
                self.assertEqual(mod._vendor_scope_check(["evil.example"]), (True, ""))


# --------------------------------------------------------------------------------------------
# 14.2 Slash commands and the guarded entry point
# --------------------------------------------------------------------------------------------

class TestCommandsAndEntryPoint(Sandbox):
    def session(self, *lines):
        inputs = list(lines) + ["/exit"]
        with mock.patch("builtins.input", side_effect=inputs), \
                mock.patch.object(cli, "print_banner"), \
                mock.patch("builtins.print") as out:
            cli.run_interactive_session("http://127.0.0.1:9", "1", "demo", ["demo"])
        return _printed(out)

    def test_slash_license_shows_edition_status_expiry_and_credits(self):
        self.write_state("active")
        text = self.session("/license")
        for word in ("Security Edition", "active", "2027-06-30", "120"):
            self.assertIn(word, text)

    def test_slash_feedback_queues_the_text_and_thanks_the_user(self):
        with mock.patch.object(hub, "send_feedback", return_value={"queued": True}) as send:
            text = self.session("/feedback the scan summary was great")
        send.assert_called_once_with("the scan summary was great")
        self.assertIn("Thank you. Your feedback was saved and will be sent.", text)

    def test_slash_settings_without_a_display_prints_the_settings_status(self):
        with mock.patch.object(cli.shutil, "which", side_effect=lambda n: "/usr/local/bin/" + n), \
                mock.patch.object(cli.subprocess, "run") as run, \
                mock.patch.object(cli.subprocess, "Popen") as popen:
            self.session("/settings")
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ["/usr/local/bin/spectranox-ai-settings", "status"])
        popen.assert_not_called()

    def test_slash_settings_with_a_display_opens_the_settings_app(self):
        os.environ["DISPLAY"] = ":0"
        with mock.patch.object(cli.shutil, "which", side_effect=lambda n: "/usr/local/bin/" + n), \
                mock.patch.object(cli.subprocess, "run") as run, \
                mock.patch.object(cli.subprocess, "Popen") as popen:
            self.session("/settings")
        popen.assert_called_once()
        self.assertEqual(popen.call_args.args[0][-1], "/usr/local/bin/spectranox-settings")
        run.assert_not_called()

    def test_help_lists_the_new_commands(self):
        text = self.session("/help")
        for word in ("/settings", "/license", "/feedback"):
            self.assertIn(word, text)

    def test_an_uncaught_error_is_reported_and_ends_in_one_plain_sentence(self):
        boom = ValueError("boom")
        err = io.StringIO()
        with mock.patch.object(cli, "main", side_effect=boom), contextlib.redirect_stderr(err), \
                mock.patch.object(hub, "report_error", return_value={"queued": True}) as report:
            self.assertEqual(cli._run_main_guarded([]), 1)
        report.assert_called_once_with("spectranox-cli", boom)
        self.assertIn(cli.MSG_STOPPED, err.getvalue())
        self.assertNotIn("boom", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_exit_and_interrupt_are_not_reported(self):
        for exc in (SystemExit(2), KeyboardInterrupt()):
            with mock.patch.object(cli, "main", side_effect=exc), \
                    mock.patch.object(hub, "report_error") as report:
                with self.assertRaises(type(exc)):
                    cli._run_main_guarded([])
            report.assert_not_called()

    def test_a_failing_report_changes_nothing_of_the_answer(self):
        err = io.StringIO()
        with mock.patch.object(cli, "main", side_effect=ValueError("boom")), contextlib.redirect_stderr(err), \
                mock.patch.object(hub, "report_error", side_effect=RuntimeError("report broke")):
            self.assertEqual(cli._run_main_guarded([]), 1)
        self.assertIn(cli.MSG_STOPPED, err.getvalue())
        self.assertNotIn("report broke", err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
