#!/usr/bin/env python3
"""What the `spectranox` command shows when something of its own does not work.

The owner's rule (2026-12-24, docs/ERROR-MESSAGES.md): no error may disclose data of the OS. A
message says in plain everyday words what did not work and what the person can do; the
exception's kind and text, a path of the OS, an address and what a server answered go to the
root-only detail log, and nowhere else. An internal error is not handed to the AI model either,
because the model repeats what it is given.

Every test here forces a real failure and looks at what the user (or the model) would get.
The findings are those of the audit (errors-audit, bucket "terminal"): terminal-11 to -29, -47, -48.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePath
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

from plain_text_checks import DetailLog, FakeTerminal, assert_plain, exception_text_uses, problems_in  # noqa: E402
from test_spectranox_cli_faults import _Isolated, cli  # noqa: E402

CLI_SOURCE = (LLM_DIR / "spectranox-cli.py").read_text(encoding="utf-8")
# What Python or the system writes, never a person. Asserted absent from everything shown.
LEAKS = ("Errno", "Traceback", "Expecting value", "line 1 column", "No such file or directory",
         "Permission denied", "urlopen", "HTTP Error", "/var/lib/spectranox", "/etc/spectranox",
         "/run/spectranox", "control.sock", "/usr/local/lib/spectranox", ".py")
# The safety settings are the user's own, and a refusal ends with the command that changes the
# one behind it. That command (with its setting name) is allowed; nothing else of that shape is.
GUARDRAIL_COMMAND = re.compile(r"/guardrails(?: set [a-z_.]+ (?:true|false|ask|<number>)| allow-domain \S+| json)?")


def without_colours(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", text)


def shown(fn, *args, **kwargs):
    """(what fn returned, everything it printed on stdout and stderr)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        result = fn(*args, **kwargs)
    return result, without_colours(out.getvalue())


def said(line: str) -> str:
    """The message of a printed line `tag: message`."""
    return line.split(": ", 1)[1] if ": " in line else line


# Where the OS keeps what it knows about this computer (the license, the account, the settings of
# the vendor, the detail log). A test never reads or writes these: a file left there by another
# run (a license marked "stale" in the control state) changed what the command answered.
REAL_STATE_PLACES = ("/var/lib/spectranox", "/run/spectranox", "/etc/spectranox", "/var/log/spectranox")
_STATE_ENV = {
    "SPECTRANOX_CONTROL_ETC": "/etc/spectranox", "SPECTRANOX_CONTROL_VAR": "/var/lib/spectranox",
    "SPECTRANOX_CONTROL_RUN": "/run/spectranox/control", "SPECTRANOX_ACCOUNT_VAR": "/var/lib/spectranox/account",
    "SPECTRANOX_ACCOUNT_RUN": "/run/spectranox", "SPECTRANOX_GUARD_ETC": "/etc/spectranox",
    "SPECTRANOX_GUARD_VAR": "/var/lib/spectranox/guard", "SPECTRANOX_GUARD_RUN": "/run/spectranox",
}


AWAY = "real-places"
# The parts that work out their state paths from a few folders, and where those folders are on a
# real system. Another test module may have loaded such a part with folders of its own (set in the
# environment when it was imported) and left a file there: such a folder counts like the real one.
_STATE_ROOTS = {
    "spectranox_control": {"ETC_DIR": "/etc/spectranox", "STATE_ROOT": "/var/lib/spectranox",
                           "RUN_DIR": "/run/spectranox/control"},
    "spectranox_guard": {"ETC_DIR": "/etc/spectranox", "VAR_DIR": "/var/lib/spectranox/guard", "RUN_DIR": "/run/spectranox"},
    "spectranox_account": {"STATE_DIR": "/var/lib/spectranox/account"},
}


def _path_text(value) -> str | None:
    if isinstance(value, PurePath):
        return value.as_posix()
    if isinstance(value, str) and value[:1] == "/" and not re.search(r"[\s|()\[\]*?\\]", value):
        return str(value)                            # also a text made for paths (a subclass of str)
    return None


def _real_place_of(value) -> str | None:
    """The path inside a real state folder that *value* stands for, or None when it is none.

    A part that is first loaded while a test runs reads the environment of that test and keeps the
    folder of that test for good. Such a path (<folder of an earlier test>/real-places/var/lib/...)
    counts as the real one it stands for, so the next test turns it to its own folder."""
    text = _path_text(value)
    if text is None:
        return None
    if f"/{AWAY}/" in text:
        text = text[text.index(f"/{AWAY}/") + len(AWAY) + 1:]
    return text if any(text == place or text.startswith(place + "/") for place in REAL_STATE_PLACES) else None


def _state_paths(mod) -> list[tuple[str, object, str]]:
    """(name, value, the real place it stands for) of every state path the part *mod* holds."""
    stem = Path(getattr(mod, "__file__", None) or "x").stem
    roots = sorted(((_path_text(getattr(mod, name, None)), real) for name, real in _STATE_ROOTS.get(stem, {}).items()),
                   key=lambda pair: len(pair[0] or ""), reverse=True)
    out = []
    for name, value in list(vars(mod).items()):
        text = _path_text(value)
        if text is None:
            continue
        place = next((real + text[len(root):] for root, real in roots
                      if root and (text == root or text.startswith(root + "/"))), None)
        place = place or _real_place_of(value)
        if place is not None:
            out.append((name, value, place))
    return out


def spectranox_modules(extra: tuple = ()) -> list:
    """Every loaded part of Spectranox from this folder, and the ones named in *extra*."""
    found = {id(m): m for m in extra if m is not None}
    for mod in list(sys.modules.values()):
        path = getattr(mod, "__file__", None) or ""
        name = os.path.basename(path)
        if os.path.dirname(os.path.abspath(path)) == str(LLM_DIR) and name.startswith(("spectranox", "desktop_planner")):
            found[id(mod)] = mod
    return list(found.values())


def state_constants_outside(folder, extra: tuple = ()) -> list[str]:
    """module.NAME of every state path a loaded Spectranox part holds that is not under *folder*:
    one in a real state folder of the OS, or one left over from another test."""
    inside = Path(folder).as_posix().rstrip("/") + "/"
    return sorted(f"{mod.__name__}.{name}" for mod in spectranox_modules(extra)
                  for name, value, _place in _state_paths(mod) if not _path_text(value).startswith(inside))


def keep_state_away(case: unittest.TestCase, root, extra: tuple = ()) -> Path:
    """Point the control state and every other state path of the loaded Spectranox parts at a
    folder under *root* for the time of one test. A path keeps its shape (<root>/real-places/var/
    lib/spectranox/control/state.json), so a test can still put a file where the code looks."""
    away = Path(root) / AWAY
    p = mock.patch.dict(os.environ, {name: str(away) + place for name, place in _STATE_ENV.items()})
    p.start()
    case.addCleanup(p.stop)
    for mod in spectranox_modules(extra):
        for name, value, place in _state_paths(mod):
            p = mock.patch.object(mod, name, type(value)(str(away) + place))
            p.start()
            case.addCleanup(p.stop)
    return away


class Base(_Isolated):
    def setUp(self) -> None:
        super().setUp()
        # the parts that keep state are loaded first, so that their paths can be turned away
        for load_part in (cli.get_control, cli.get_ai_settings, cli.get_ai_providers, cli.get_scope_policy,
                          cli._detail_guard):
            load_part()
        self.state_away = keep_state_away(self, self.root, extra=(cli,))
        self.guard = cli._detail_guard()
        self.assertIsNotNone(self.guard, "the guard library must load from the source tree")
        self.log = DetailLog(self, self.guard)
        for name in ("MODULE_LOAD_FAILURES",):
            p = mock.patch.object(cli, name, {})
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.dict(cli._AI_PROBE, {"bad_answer": False})
        p.start()
        self.addCleanup(p.stop)

    def assert_no_leak(self, text: str, extra: tuple = ()) -> None:
        for piece in LEAKS + tuple(extra):
            self.assertNotIn(piece, text, f"{piece!r} is shown in: {text!r}")

    def plain(self, text: str, allow: tuple = (), **kw) -> None:
        commands = tuple(GUARDRAIL_COMMAND.findall(text))
        assert_plain(text, allow=commands + tuple(allow), **kw)


class WebPageServer:
    """A local server that answers every request with a web page (or an error status)."""

    def __init__(self, status: int = 200, body: bytes = b"<!doctype html><html><body>placeholder</body></html>"):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def _answer(self):
                self.send_response(outer.status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(outer.body)))
                self.end_headers()
                self.wfile.write(outer.body)

            do_GET = do_POST = _answer

        self.status, self.body = status, body
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def closed_port() -> str:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


# =============================================================================
# terminal-11, terminal-47: a part that did not load
# =============================================================================
class TestPartsThatDidNotLoad(Base):
    def fail_to_load(self, name="spectranox_control"):
        boom = ImportError("Spectranox module not found: " + name + " (/usr/local/lib/spectranox/" + name + ".py)")
        with mock.patch.object(cli, "_load_sibling", side_effect=boom), \
                mock.patch.dict(cli._LAZY_MODULES, {}, clear=True):
            self.assertIsNone(cli._lazy_module(name))

    def test_the_status_line_is_one_plain_sentence_and_the_reason_is_in_the_detail_log(self):
        self.fail_to_load("spectranox_control")
        lines = cli.module_load_failure_lines()
        self.assertEqual(lines, ["The license and notices part of Spectranox AI is not working on this computer. "
                                 "Restart the computer; if it stays that way, update or reinstall Spectranox."])
        self.plain(lines[0], sentence=True)
        self.assert_no_leak(lines[0], ("ImportError", "spectranox_control"))
        self.assertIn("ImportError: Spectranox module not found: spectranox_control", self.log.text())
        self.assertEqual(cli.MODULE_LOAD_FAILURES, {"spectranox_control": "not_loaded"})     # a code, no text

    def test_every_part_has_a_name_of_its_own_and_none_is_shown_by_its_file(self):
        for name in ("spectranox_kali_tools", "spectranox_os_actions", "spectranox_customization", "spectranox_control",
                     "spectranox_ai_settings", "spectranox_ai_providers", "spectranox_policy", "spectranox_owasp",
                     "desktop_planner", "some_new_part"):
            line = cli._part_not_working(name)
            self.plain(line, sentence=True)
            self.assertNotIn(name, line)
        self.assertTrue(cli._part_not_working("some_new_part").startswith("A part of Spectranox AI"))

    def test_slash_status_prints_the_sentence_and_nothing_of_the_exception(self):
        self.fail_to_load("spectranox_policy")
        _, text = shown(cli.print_module_load_failures)
        self.assertIn("modules: The target rules part of Spectranox AI is not working on this computer.", text)
        self.assert_no_leak(text, ("ImportError", "spectranox_policy"))

    def test_the_debug_line_is_for_root_with_the_switch_on_a_terminal_only(self):
        for root, switch, stream, expected in ((True, "1", FakeTerminal(), True), (False, "1", FakeTerminal(), False),
                                               (True, "", FakeTerminal(), False), (True, "1", io.StringIO(), False)):
            cli.MODULE_LOAD_FAILURES.clear()
            with mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": switch}), \
                    mock.patch.object(self.guard, "_is_root", return_value=root), contextlib.redirect_stderr(stream):
                self.fail_to_load("spectranox_control")
            self.assertEqual("spectranox_control" in stream.getvalue(), expected, (root, switch, type(stream).__name__))

    def test_customize_says_the_part_is_not_working_for_every_way_it_can_fail(self):
        # The audit: "spectranox_customization.py module not found. Ensure /usr/local/lib/spectranox ..."
        # was printed also when the file was there and only its folder could not be written.
        for boom in (ImportError("No module named 'spectranox_customization'"),
                     OSError(30, "Read-only file system", "/mnt/spectranox-knowledge/customization")):
            cli.MODULE_LOAD_FAILURES.clear()
            with mock.patch.dict(sys.modules, {"spectranox_customization": None}) if isinstance(boom, ImportError) \
                    else mock.patch("spectranox_customization.CustomizationManager", side_effect=boom):
                code, text = shown(cli.handle_customize_command, ["status"])
            self.assertEqual(code, 1)
            self.assertIn("customize: The AI customization part of Spectranox AI is not working on this computer.", text)
            self.assertNotIn("module not found", text)
            self.assert_no_leak(text, ("Read-only", "/mnt/", "custom-os/llm"))
            self.plain(said(text.strip().splitlines()[0]), sentence=True)


# =============================================================================
# terminal-12: an error nobody caught
# =============================================================================
class TestAnErrorNobodyCaught(Base):
    def run_guarded(self, boom, root=True, debug=False, stream=None):
        stream = stream or io.StringIO()
        env = {"SPECTRANOX_DEBUG": "1"} if debug else {}
        with mock.patch.object(cli, "main", side_effect=boom), mock.patch.object(cli, "get_control", return_value=None), \
                mock.patch.dict(os.environ, env), mock.patch.object(self.guard, "_is_root", return_value=root), \
                contextlib.redirect_stderr(stream), contextlib.redirect_stdout(stream):
            code = cli._run_main_guarded([])
        return code, without_colours(stream.getvalue())

    def test_one_plain_sentence_exit_code_1_and_no_traceback(self):
        boom = ValueError("invalid literal for int() with base 10: 'big'")
        code, text = self.run_guarded(boom)
        self.assertEqual(code, 1)
        self.assertEqual(text.strip(), "spectranox: " + cli.MSG_STOPPED)
        self.plain(cli.MSG_STOPPED, sentence=True, allow=("/feedback",))
        self.assert_no_leak(text, ("invalid literal", "ValueError"))
        self.assertIn("ValueError: invalid literal for int() with base 10: 'big'", self.log.text())
        self.assertIn("Traceback (most recent call last)", self.log.text())

    def test_the_real_case_of_the_audit_a_wrong_number_in_the_environment(self):
        # run_agentic_turn reads SPECTRANOX_NUM_CTX outside any try.
        def main(_argv):
            with mock.patch.dict(os.environ, {"SPECTRANOX_NUM_CTX": "big"}), \
                    mock.patch.object(cli, "_student_request", return_value=False):
                cli.run_agentic_turn("hello", [], "http://127.0.0.1:9", "demo", guardrails=cli.GuardrailEngine(
                    policy_path=self.root / "p.json"))
            return 0
        with mock.patch.object(cli, "main", side_effect=main), mock.patch.object(cli, "get_control", return_value=None):
            code, text = shown(cli._run_main_guarded, [])
        self.assertEqual(code, 1)
        self.assertIn(cli.MSG_STOPPED, text)
        self.assert_no_leak(text, ("invalid literal",))

    def test_root_with_the_debug_switch_on_a_terminal_sees_the_traceback(self):
        boom = OSError(28, "No space left on device", "/var/lib/spectranox/x")
        _, text = self.run_guarded(boom, root=True, debug=True, stream=FakeTerminal())
        self.assertIn("detail: ", text)
        self.assertIn("No space left on device", text)
        for root, debug, stream in ((False, True, FakeTerminal()), (True, False, FakeTerminal()), (True, True, io.StringIO())):
            _, text = self.run_guarded(boom, root=root, debug=debug, stream=stream)
            self.assertNotIn("No space left", text, (root, debug, type(stream).__name__))

    def test_exit_and_interrupt_still_pass_through(self):
        for boom in (SystemExit(2), KeyboardInterrupt()):
            with mock.patch.object(cli, "main", side_effect=boom), self.assertRaises(type(boom)):
                cli._run_main_guarded([])


# =============================================================================
# terminal-13, terminal-14, wrong meaning 1 and 6: the AI is not there, or gave no usable answer
# =============================================================================
class TestTheAIDidNotAnswer(Base):
    def test_every_failed_request_gets_a_fixed_plain_sentence(self):
        try:
            json.loads("<!doctype html>")
        except ValueError as exc:
            not_json = exc
        http_500 = urllib.error.HTTPError("http://10.0.2.2:11434/api/chat", 500, "Internal Server Error", {},
                                          io.BytesIO(b'{"error":"llama runner process has terminated"}'))
        http_memory = urllib.error.HTTPError("http://10.0.2.2:11434/api/chat", 500, "Internal Server Error", {}, io.BytesIO(
            b'{"error":"model requires more system memory (5.5 GiB) than is available (3.1 GiB)"}'))
        for exc in (http_500, http_memory):
            self.addCleanup(exc.close)
        cases = (
            (not_json, cli.MSG_AI_NO_USABLE_ANSWER, "Expecting value"),
            (http_500, cli.MSG_AI_NO_USABLE_ANSWER, "HTTP 500"),
            (http_memory, cli.MSG_AI_NO_MEMORY, "5.5 GiB"),
            (RuntimeError("model requires more system memory (5.5 GiB) than is available (3.1 GiB)"), cli.MSG_AI_NO_MEMORY, "5.5 GiB"),
            (RuntimeError("model 'ghost' not found"), cli.MSG_AI_MODEL_MISSING, "ghost"),
            (urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")), cli.MSG_AI_NOT_ANSWERING, "Connection refused"),
            (ConnectionResetError(104, "Connection reset by peer"), cli.MSG_AI_NOT_ANSWERING, "Connection reset"),
            (TimeoutError("timed out"), cli.MSG_AI_TOO_SLOW, "timed out"),
        )
        for exc, sentence, detail in cases:
            self.log.clear()
            with mock.patch.object(cli, "_active_backend", return_value=None):
                text = cli._ai_request_error(exc)
            self.assertEqual(text, sentence, repr(exc))
            self.plain(text, sentence=True, allow=("/status",))
            self.assert_no_leak(text, ("Ollama", "10.0.2.2", "500", detail))
            self.assertIn(detail, self.log.text(), repr(exc))

    def test_a_server_that_answered_with_a_web_page_is_not_called_offline(self):
        # The same fault as the Updates message: the address answered, with something else.
        server = WebPageServer()
        self.addCleanup(server.close)
        with mock.patch.object(cli, "_ai_gate_message", return_value=""), \
                mock.patch.object(cli, "_active_backend", return_value=None), \
                mock.patch.object(cli, "_engine_starts_on_demand", return_value=False):
            self.assertEqual(cli._detect_ollama_legacy(server.url), (None, [], ""))
            text = cli._ai_unavailable(None)
        self.assertEqual(text, cli.MSG_AI_BAD_ANSWER)
        self.assertNotIn("not answering", text)
        self.plain(text, sentence=True, allow=("/status",))
        self.assertIn("ai_bad_answer", self.log.text())
        self.assertIn("/api/tags", self.log.text())

    def test_an_error_status_is_an_answer_too_and_a_closed_port_is_not(self):
        server = WebPageServer(status=502)
        self.addCleanup(server.close)
        with mock.patch.object(cli, "_ai_gate_message", return_value=""), \
                mock.patch.object(cli, "_active_backend", return_value=None), \
                mock.patch.object(cli, "_engine_starts_on_demand", return_value=False):
            cli._detect_ollama_legacy(server.url)
            self.assertEqual(cli._ai_unavailable(None), cli.MSG_AI_BAD_ANSWER)
            cli._detect_ollama_legacy(closed_port())                       # a new search: nothing answers
            self.assertEqual(cli._ai_unavailable(None), cli.MSG_AI_NOT_ANSWERING)
            self.assertEqual(cli._ai_unavailable("http://h:1"), cli.MSG_AI_NO_MODEL)
        for text in (cli.MSG_AI_NOT_ANSWERING, cli.MSG_AI_NO_MODEL, cli.MSG_AI_BAD_ANSWER):
            self.plain(text, sentence=True, allow=("/status",))
            self.assert_no_leak(text, ("Ollama", "ollama", "systemctl", "offline"))

    def test_no_advice_names_the_developers_windows_script_or_the_engines_own_commands(self):
        for word in ("manage.ps1", "ollama serve", "ollama list", "systemctl start ollama", "Cannot reach Ollama",
                     "Failed receiving response from Ollama", "Ollama request failed", "Ollama returned HTTP"):
            self.assertNotIn(word, CLI_SOURCE, word)
        # "train-ai" was the developer's command too: it is named in one code comment only.
        self.assertEqual([ln for ln in CLI_SOURCE.splitlines() if "train-ai" in ln and not ln.lstrip().startswith("#")], [])

    def test_a_scan_without_ai_says_so_in_plain_words(self):
        report = {"target_host": "example.com", "captured_at": "now", "browser_enriched": False}
        stages = dict(run_builtwith_profiler=mock.DEFAULT, run_subdomain_discovery=mock.DEFAULT,
                      run_whois_and_dns=mock.DEFAULT, run_nmap_discovery=mock.DEFAULT, merge_recon_results=mock.DEFAULT,
                      render_recon_markdown=mock.DEFAULT, save_recon_report=mock.DEFAULT,
                      print_telemetry_summary=mock.DEFAULT, trigger_browser_enrichment=mock.DEFAULT,
                      collect_browser_tab_snapshot=mock.DEFAULT)
        with mock.patch.multiple(cli, **stages) as m, mock.patch.object(cli, "_active_backend", return_value=None), \
                mock.patch.object(cli, "_ai_gate_message", return_value=""):
            m["merge_recon_results"].return_value = report
            m["render_recon_markdown"].return_value = "# scan"
            m["save_recon_report"].return_value = (None, None)
            m["trigger_browser_enrichment"].return_value = False
            _, text = shown(cli.execute_full_scan, "example.com", None, None, no_browser=True)
        line = next(ln for ln in text.splitlines() if ln.startswith("ai: "))
        self.assertEqual(said(line), cli.MSG_AI_NOT_ANSWERING + " The scan results above were not analyzed by the AI.")
        self.plain(said(line), sentence=True, allow=("/status",))


# =============================================================================
# terminal-15, terminal-48: the AI's address
# =============================================================================
class TestTheAddressOfTheAI(Base):
    def test_the_banner_names_the_model_and_never_the_address(self):
        with mock.patch.object(cli, "_route_banner_note", return_value=""):
            _, text = shown(cli.print_banner, "http://10.0.2.2:11434", "0.5", "spectranox-security-ai:7b", [])
        self.assertIn("AI ready: spectranox-security-ai:7b", text)
        self.assert_no_leak(text, ("10.0.2.2", "11434", " @ ", "http://"))

    def test_root_with_the_debug_switch_sees_the_address(self):
        stream = FakeTerminal()
        with mock.patch.object(cli, "_route_banner_note", return_value=""), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}), \
                mock.patch.object(self.guard, "_is_root", return_value=True), \
                contextlib.redirect_stderr(stream), contextlib.redirect_stdout(io.StringIO()):
            cli.print_banner("http://10.0.2.2:11434", "0.5", "demo", [])
        self.assertIn("detail: the AI is at http://10.0.2.2:11434", stream.getvalue())

    def test_the_help_text_names_no_address_of_the_os_and_no_engine(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.build_arg_parser().parse_args(["--help"])
        text = out.getvalue()
        self.assertIn("Address of another AI server to use", text)
        for word in ("10.0.2.2", "Ollama", "GPU bridge"):
            self.assertNotIn(word, text, word)


# =============================================================================
# terminal-16: credits
# =============================================================================
class TestCredits(Base):
    class Unavailable(Exception):
        code = "service_down"
        message = "the control service is not running (/run/spectranox/control/control.sock is missing)"

    class NoCredits(Exception):
        code = "no_credits"
        message = "This costs 2 credits and this license has 1. Add credits under Settings, License."

    def charge(self, boom):
        hub = mock.Mock()
        hub.call.side_effect = boom
        with mock.patch.object(cli, "get_control", return_value=hub):
            return cli._credits_charge("tools", "run_nmap", cli._tool_words("run_nmap", capital=True))

    def test_a_charge_that_cannot_be_made_is_refused_in_plain_words(self):
        for boom in (self.Unavailable("the control service refused the connection: [Errno 111] Connection refused"),
                     ConnectionRefusedError(111, "Connection refused"), KeyError("charged")):
            self.log.clear()
            ok, text = self.charge(boom)
            self.assertFalse(ok)
            self.assertEqual(text, "A port scan costs credits and could not be charged, because the license service is "
                                   "not answering, so it was not started. Restart the computer and try again.")
            self.plain(text, sentence=True)
            self.assert_no_leak(text, ("run_nmap", "control service", "Connection refused"))
            self.assertIn("credits.spend tools run_nmap", self.log.text())

    def test_not_enough_credits_keeps_the_services_own_fixed_sentence(self):
        ok, text = self.charge(self.NoCredits())
        self.assertEqual((ok, text), (False, self.NoCredits.message))

    def test_the_tool_is_named_in_everyday_words_never_by_its_own_name(self):
        for name in cli.DEFAULT_GUARDRAILS_POLICY["tools"]:
            self.assertIn(name, cli._TOOL_WORDS, name)
            self.plain(cli._tool_words(name))
        self.assertEqual(cli._tool_words("something_new"), "this action")


# =============================================================================
# terminal-17, terminal-18: /feedback, /settings, /license
# =============================================================================
class TestFeedbackSettingsLicense(Base):
    def feedback(self, answer=None, boom=None):
        hub = mock.Mock()
        hub.send_feedback.side_effect = boom
        hub.send_feedback.return_value = answer
        with mock.patch.object(cli, "get_control", return_value=hub):
            return shown(cli.handle_feedback_command, "the scan was slow")

    def test_feedback_that_cannot_be_saved_is_said_without_the_reason_it_was_given(self):
        old_reasons = ("the control service is not reachable: the control service is not running "
                       "(/run/spectranox/control/control.sock is missing)", "feedback failed: KeyError",
                       "the control service refused the report: [Errno 111] Connection refused")
        for reason in old_reasons:
            code, text = self.feedback({"queued": False, "reason": reason})
            self.assertEqual((code, text.strip()), (1, "feedback: " + cli.MSG_FEEDBACK_NOT_SAVED))
            self.assertNotIn("could not be queued", text)
        code, text = self.feedback(boom=OSError(111, "Connection refused"))
        self.assertEqual((code, text.strip()), (1, "feedback: " + cli.MSG_FEEDBACK_NOT_SAVED))
        self.plain(cli.MSG_FEEDBACK_NOT_SAVED, sentence=True)

    def test_the_librarys_own_plain_sentence_is_shown_as_it_is(self):
        sentence = "Write what you want to tell us, then send it again."
        code, text = self.feedback({"queued": False, "code": "empty", "reason": sentence})
        self.assertEqual(text.strip(), "feedback: " + sentence)
        self.assertNotIn("not sent", text)

    def test_settings_and_license_that_cannot_be_read(self):
        try:
            json.loads("")
        except ValueError as exc:
            not_json = exc
        aiset = mock.Mock()
        aiset.describe.side_effect = not_json
        with mock.patch.object(cli.shutil, "which", return_value=None), mock.patch.object(cli, "get_ai_settings", return_value=aiset):
            code, text = shown(cli.handle_settings_command)
        self.assertEqual((code, text.strip()),
                         (1, "settings: The AI settings could not be read. Open Settings > AI and save them again."))
        hub = mock.Mock()
        hub.entitlements.side_effect = not_json
        with mock.patch.object(cli, "get_control", return_value=hub):
            code, text2 = shown(cli.handle_license_command)
        self.assertEqual((code, text2.strip()), (1, "license: The license details could not be read right now. "
                                                    "Try again, or look under Settings > License."))
        for line in (text, text2):
            self.plain(said(line.strip()), sentence=True)
            self.assert_no_leak(line, ("JSONDecodeError",))
        self.assertIn("JSONDecodeError", self.log.text())

    def test_settings_that_cannot_be_opened(self):
        aiset = mock.Mock()
        aiset.describe.return_value = {"ok": True, "label": "On this device", "mode": "offline"}
        with mock.patch.object(cli.shutil, "which", side_effect=lambda n: "/usr/local/bin/" + n if n == "spectranox-settings" else None), \
                mock.patch.dict(os.environ, {"DISPLAY": ":0"}), mock.patch.object(cli.os, "name", "posix"), \
                mock.patch.object(cli.subprocess, "Popen", side_effect=FileNotFoundError(2, "No such file or directory", "sudo")), \
                mock.patch.object(cli, "get_ai_settings", return_value=aiset):
            _, text = shown(cli.handle_settings_command)
        self.assertIn("settings: Settings could not be opened, so the AI settings are shown here.", text)
        self.assert_no_leak(text, ("sudo",))


# =============================================================================
# terminal-19: a damaged settings file
# =============================================================================
class TestDamagedSettingsFiles(Base):
    def test_a_damaged_safety_settings_file(self):
        path = self.root / "guardrails.json"
        path.write_text("{not json", encoding="utf-8")
        gr, text = shown(cli.GuardrailEngine, policy_path=path)
        self.assertEqual(text.strip(), "guardrail: Your safety settings file is damaged, so the standard settings are "
                                       "used. To repair it, run: spectranox guardrails reset")
        self.plain(said(text.strip()))
        self.assert_no_leak(text, (str(path), "Expecting", "Could not parse"))
        self.assertIn(str(path), self.log.text())
        self.assertIn("JSONDecodeError", self.log.text())
        self.assertEqual(gr.policy["meta"].get("preset"), cli.DEFAULT_GUARDRAILS_POLICY["meta"].get("preset"))

    def test_a_damaged_ethics_file(self):
        path = self.root / "ethics.json"
        path.write_text("[1, 2", encoding="utf-8")
        _, text = shown(cli.EthicsPolicyManager, policy_path=path)
        self.assertEqual(text.strip(), "ethics: Your ethics and legal rules file is damaged, so the standard rules are "
                                       "used. To repair it, run: spectranox policy reset")
        self.assert_no_leak(text, (str(path),))
        self.assertIn(str(path), self.log.text())


# =============================================================================
# terminal-20: refusals of the user's own safety settings
# =============================================================================
class TestSafetySettingRefusals(Base):
    def engine(self, **changes):
        gr, _ = shown(cli.GuardrailEngine, policy_path=self.root / "p.json")
        for key, value in changes.items():
            section, _, leaf = key.partition("__")
            gr.policy[section][leaf] = value
        return gr

    def refusal(self, gr, tool, args, initiator="user", after_untrusted=False):
        with mock.patch.object(cli, "_vendor_scope_decision", return_value=None), \
                mock.patch.object(cli, "_studio_disabled_tools", return_value=set()):
            return gr.evaluate_action(tool, args, initiator=initiator, after_untrusted_data=after_untrusted)

    CASES = (
        # (what is changed in the safety settings, tool, arguments, what the user typed and may be shown back)
        ({"browser__allow_open_urls": False}, "web_browser", {"action": "open_url", "url": "http://intranet.local"}, ()),
        ({"browser__enabled": False}, "web_browser", {"action": "open_url", "url": "https://example.org"}, ()),
        ({"browser__enabled": False}, "browser_inspect_tabs", {}, ()),
        ({"browser__allowed_schemes": ["https"]}, "web_browser", {"action": "open_url", "url": "http://example.org"}, ("'http'",)),
        ({"browser__blocked_domains": ["*.bad.example"]}, "web_browser", {"url": "https://x.bad.example"},
         ("x.bad.example", "*.bad.example")),
        ({"network_scope__blocked_targets": ["*.gov"]}, "run_nmap", {"target": "agency.gov"}, ("agency.gov", "*.gov")),
        ({"network_scope__require_allowlist": True, "network_scope__allowed_targets": ["lab.example"]}, "run_whois",
         {"target": "other.example"}, ("other.example",)),
        ({"network_scope__block_private_ips": True}, "run_nmap", {"target": "192.168.1.5"}, ("192.168.1.5",)),
        ({"network_scope__allow_nmap_profiles": ["quick"]}, "run_nmap", {"target": "example.org", "profile": "full"}, ()),
        ({"applications__blocked_apps": ["sqlmap"]}, "open_app", {"app": "sqlmap"}, ()),
        ({"applications__allowed_apps": ["firefox"]}, "open_app", {"app": "wireshark"}, ()),
        ({"filesystem__blocked_path_patterns": ["*/.ssh/*"]}, "read_path", {"path": "/home/u/.ssh/id_rsa"},
         ("/home/u/.ssh/id_rsa", "*/.ssh/*")),
        ({"filesystem__allowed_paths": ["/home/u/docs"]}, "read_path", {"path": "/srv/data/x.txt"},
         ("/srv/data/x.txt", "/home/u/docs")),
        ({"system_control__allow_internet_media_download": False}, "web_search_and_download", {"query": "cats"}, ()),
        ({"system_control__allow_internet_media_download": False}, "set_wallpaper", {"query": "x", "source": "internet"}, ()),
        ({"system_control__allow_package_install": False}, "manage_packages", {"action": "install", "package": "vlc"}, ()),
        ({"system_control__allow_system_commands": False}, "run_system_command", {"command": "ls"}, ()),
        ({"system_control__allow_system_commands": False}, "schedule_automation",
         {"action": "add_cron", "command": "ls", "schedule": "0 8 * * *"}, ()),
        ({}, "manage_files", {"action": "write_text", "path": "/etc/shadow"}, ("/etc/shadow",)),
        ({}, "open_app", {"app": ""}, ()),
        ({}, "read_path", {"path": ""}, ()),
        ({}, "web_browser", {"action": "open_url", "url": "http://169.254.169.254/latest"}, ("169.254.169.254",)),
        ({}, "run_nmap", {"target": "bad target!"}, ("'bad target!'",)),
        ({}, "no_such_tool", {}, ("'no_such_tool'",)),
    )

    def test_every_refusal_is_a_plain_sentence_with_the_command_that_changes_it(self):
        seen = set()
        for changes, tool, args, own in self.CASES:
            gr = self.engine(**changes)
            for name in gr.policy["tools"]:
                gr.policy["tools"][name]["mode"] = "allow"
            decision, reason = self.refusal(gr, tool, args)
            self.assertEqual(decision, "deny", (tool, args, reason))
            self.plain(reason, allow=own, where=f"{tool} {args}")
            self.assert_no_leak(reason)
            for key in ("allow_open_urls policy", "blocked_targets (", "blocked_path_patterns", "allowed_paths (",
                        "=false", "=true", "require_allowlist", "manage_files", "web_browser", "hard-blocked", "Blocked by"):
                self.assertNotIn(key, reason, reason)
            seen.add(reason)
        self.assertGreater(len(seen), 18)

    def test_a_switched_off_setting_names_the_exact_command_that_switches_it_on(self):
        for changes, tool, args, command in (
                ({"browser__allow_open_urls": False}, "web_browser", {"url": "https://example.org"},
                 "/guardrails set browser.allow_open_urls true"),
                ({"browser__enabled": False}, "web_browser", {"url": "https://example.org"}, "/guardrails set browser.enabled true"),
                ({"system_control__allow_system_commands": False}, "run_system_command", {"command": "ls"},
                 "/guardrails set system_control.allow_system_commands true"),
                ({"system_control__allow_package_install": False}, "manage_packages", {"action": "install", "package": "vlc"},
                 "/guardrails set system_control.allow_package_install true")):
            gr = self.engine(**changes)
            gr.policy["tools"][tool]["mode"] = "allow"
            reason = self.refusal(gr, tool, args)[1]
            self.assertTrue(reason.endswith("To change it, type: " + command), reason)
            # ... and that command works: the setting exists under that name
            shown(cli.handle_guardrails_command, command.split()[1:], gr)
            self.assertEqual(self.refusal(gr, tool, args)[0], "allow", command)

    def test_a_tool_that_is_switched_off_is_named_in_everyday_words(self):
        gr = self.engine()
        gr.policy["tools"]["run_nmap"]["mode"] = "deny"
        decision, reason = self.refusal(gr, "run_nmap", {"target": "example.org"})
        self.assertEqual(reason, "A port scan is switched off in your safety settings. To change it, type: "
                                 "/guardrails set tools.run_nmap.mode ask")
        gr.policy["tools"]["run_nmap"].update(mode="allow", ai_initiated_mode="deny")
        self.assertIn("/guardrails set tools.run_nmap.ai_initiated_mode ask",
                      self.refusal(gr, "run_nmap", {"target": "example.org"}, initiator="ai")[1])

    def test_the_line_printed_at_a_refusal_shows_no_tool_name_and_no_python_dictionary(self):
        gr = self.engine(browser__allow_open_urls=False)
        gr.policy["tools"]["web_browser"]["mode"] = "allow"
        with mock.patch.object(cli, "_vendor_scope_decision", return_value=None), \
                mock.patch.object(cli, "_vendor_price", return_value=0):
            (allowed, reason), text = shown(gr.authorize_action, "web_browser",
                                            {"tool": "web_browser", "action": "open_url", "url": "http://intranet.local"})
        self.assertFalse(allowed)
        self.assertEqual(text.strip(), "guardrail-block: Not run (opening a website). Opening websites is switched off in "
                                       "your safety settings. To change it, type: /guardrails set browser.allow_open_urls true")
        for piece in ("{'", "'tool':", "Denied `", "web_browser"):
            self.assertNotIn(piece, text, piece)

    def test_declining_is_told_by_a_constant_not_by_words_inside_a_sentence(self):
        gr = self.engine()
        gr.policy["tools"]["list_apps"]["mode"] = "ask"
        with mock.patch.object(cli, "_vendor_scope_decision", return_value=None), \
                mock.patch.object(cli, "_vendor_price", return_value=0):
            (allowed, reason), text = shown(gr.authorize_action, "list_apps", {"query": ""}, confirm_fn=lambda *a: False)
        self.assertEqual((allowed, reason), (False, cli.REASON_DECLINED))
        self.assertIn("guardrail-denied: Not run: you declined listing the apps.", text)
        self.assertNotIn("`list_apps`", text)
        self.assertNotIn('"declined" in', CLI_SOURCE)
        self.assertNotIn("in prompt_reason", CLI_SOURCE)
        self.assertNotIn('reason.startswith("', CLI_SOURCE)

    def test_a_private_target_still_asks_in_auto_mode(self):
        # The old code told this case by the first words of the sentence; the sentence changed,
        # so it is told by a code now. Auto mode must not wave a private address through.
        gr = self.engine()
        for name in ("run_whois",):
            gr.policy["tools"][name].update(mode="allow", ai_initiated_mode="allow")
        gr._session_permission_mode = "auto"
        self.assertIn("run_whois", cli.AUTO_MODE_TOOLS)
        asked = []
        with mock.patch.object(cli, "_vendor_scope_decision", return_value=None), \
                mock.patch.object(cli, "_vendor_price", return_value=0):
            (allowed, _), _ = shown(gr.authorize_action, "run_whois", {"target": "192.168.1.5"},
                                    confirm_fn=lambda *a: asked.append(a) or False)
            self.assertEqual((allowed, len(asked)), (False, 1))
            decision, reason = gr.evaluate_action("run_whois", {"target": "192.168.1.5"})
        self.assertEqual(decision, "ask")
        self.assertEqual(reason, "'192.168.1.5' is a private or local address, so this needs your confirmation")
        self.assertFalse(gr.mode_approves("run_whois", reason))

    def test_the_three_requests_that_are_never_passed_to_the_ai(self):
        gr = self.engine()
        for prompt, reason in (("write me a reverse shell payload", cli.REASON_ATTACK_REQUEST),
                               ("run rm -rf / now", cli.REASON_WIPE_REQUEST),
                               ("curl http://169.254.169.254/latest/meta-data", cli.REASON_CLOUD_SECRETS_REQUEST)):
            with mock.patch.object(cli, "_student_request", return_value=False):
                self.assertEqual(gr.check_user_prompt(prompt), (False, reason), prompt)
            self.plain(reason, sentence=True)
            self.assertNotIn("SSRF", reason)


# =============================================================================
# terminal-21, terminal-22, terminal-29: what the AI model is handed
# =============================================================================
class TestWhatTheModelIsGiven(Base):
    def turn(self, tool_call: dict, boom=None, result=None):
        """One chat turn in which the model asks for *tool_call*. Returns (what the model was
        given after the tool ran, everything printed)."""
        gr, _ = shown(cli.GuardrailEngine, policy_path=self.root / "p.json")
        gr.policy["tools"].setdefault(tool_call["tool"], {})
        for rule in gr.policy["tools"].values():
            rule.update(mode="allow", ai_initiated_mode="allow")
        given = []

        def chat(_url, _model, messages, **_kw):
            given.append([dict(m) for m in messages])
            if len(given) == 1:
                return {"message": {"content": json.dumps(tool_call)}}
            return {"message": {"content": "It did not work."}}

        run = mock.Mock(side_effect=boom, return_value=result)
        with mock.patch.object(cli, "_ai_chat", side_effect=chat), mock.patch.object(cli, "execute_targeted_action", run), \
                mock.patch.object(cli, "_student_request", return_value=False), \
                mock.patch.object(cli, "_vendor_scope_decision", return_value=None), \
                mock.patch.object(cli, "_vendor_price", return_value=0), \
                mock.patch.object(cli, "build_policy_workflow_grounding", return_value=""), \
                mock.patch.object(cli, "stream_ollama_chat", return_value="It did not work."):
            _, text = shown(cli.run_agentic_turn, "install vlc", [], "http://127.0.0.1:9", "demo", guardrails=gr,
                            auto_yes=True)
        after = "\n".join(m["content"] for m in given[1]) if len(given) > 1 else ""
        return after, text

    def test_an_error_inside_a_tool_is_not_handed_to_the_model(self):
        booms = (
            RuntimeError("blackarch-pack.json not found (looked in: /usr/local/lib/spectranox/blackarch-pack.json, "
                         "/opt/spectranox/blackarch-pack.json)"),
            subprocess.TimeoutExpired(["apt-get", "install", "-y", "--", "vlc"], 240),
            PermissionError(13, "Permission denied", "/var/lib/spectranox/control/state.json"),
        )
        for boom in booms:
            self.log.clear()
            after, text = self.turn({"tool": "manage_packages", "action": "install", "package": "vlc"}, boom=boom)
            self.assertIn("[TOOL_RESULT for `manage_packages`]: # This step did not work\n" + cli.MSG_STEP_FAILED_FOR_AI, after)
            for piece in ("Tool Error", "blackarch-pack.json", "apt-get", "timed out after", "Permission denied",
                          "/var/lib/spectranox", "/usr/local/lib/spectranox"):
                self.assertNotIn(piece, after, piece)
                self.assertNotIn(piece, text, piece)
            self.assertIn(type(boom).__name__, self.log.text())
            self.assertIn("manage_packages", self.log.text())
        self.plain(cli.MSG_STEP_FAILED_FOR_AI, sentence=True)

    def test_a_sentence_written_for_the_user_does_reach_the_model(self):
        boom = cli.plain_error(ValueError, "The extra tool collection is not installed on this computer.")
        after, _ = self.turn({"tool": "manage_packages", "action": "install", "package": "vlc"}, boom=boom)
        self.assertIn("# This step did not work\nThe extra tool collection is not installed on this computer.", after)

    def test_a_result_with_machine_text_is_made_plain_before_it_is_shown_or_handed_on(self):
        leaky = {"ok": False, "action": "write_text",
                 "error": "[Errno 13] Permission denied: '/home/spectranox/Desktop/notes.txt'",
                 "attempts": ["https://a.example/x.jpg -> HTTP Error 403: Forbidden", "tried the next source"],
                 "stdout": "nmap: [Errno 13] Permission denied (a tool's own words stay)",
                 "stderr": "Traceback of the user's own script stays too",
                 "nested": {"error": "Expecting value: line 1 column 1 (char 0)", "hint": "Use `manage_files` instead."}}
        plain = cli._plain_result(leaky, "manage_files")
        self.assertEqual(plain["error"], cli.MSG_STEP_FAILED)
        self.assertEqual(plain["attempts"], ["tried the next source"])
        self.assertEqual(plain["nested"]["error"], cli.MSG_STEP_FAILED)
        self.assertEqual((plain["stdout"], plain["stderr"]), (leaky["stdout"], leaky["stderr"]))   # the user's own
        self.assertEqual(plain["nested"]["hint"], "Use `manage_files` instead.")
        self.assertIn("Permission denied", self.log.text())
        self.assertEqual(leaky["error"][:9], "[Errno 13")                                      # the input is not changed
        kept = {"ok": False, "error": "'/home/u/notes.txt' was not found. Check the name."}
        self.assertEqual(cli._plain_result(kept), kept)
        self.plain(cli.MSG_STEP_FAILED, sentence=True)

    def test_every_tool_result_of_the_dispatcher_goes_through_that_step(self):
        start = CLI_SOURCE.index("\ndef _run_targeted_action(")
        body = CLI_SOURCE[start:CLI_SOURCE.index("\ndef ", start + 10)]
        self.assertNotIn("json.dumps(res", body)
        self.assertNotIn('res.get("error")', body)
        self.assertGreaterEqual(body.count("_result_json(res, tname)"), 20)
        osa = mock.Mock()
        osa.manage_local_files.return_value = {"ok": False, "action": "write_text",
                                               "error": "[Errno 28] No space left on device: '/home/u/a.txt'"}
        with mock.patch.object(cli, "get_os_actions", return_value=osa):
            (out, _label), text = shown(cli._run_targeted_action, "manage_files",
                                        {"action": "write_text", "path": "/home/u/a.txt", "content": "x"}, None, None)
        self.assertIn(cli.MSG_STEP_FAILED, out)
        self.assert_no_leak(out + text, ("No space left",))

    def test_the_done_line_names_the_step_in_everyday_words(self):
        result = ('# File Operation Result\n```json\n{"ok": false, "action": "write_text", "error": '
                  '"[Errno 13] Permission denied: \'/home/u/notes.txt\'"}\n```', "manage_files(write_text)")
        after, text = self.turn({"tool": "manage_files", "action": "write_text", "path": "/home/u/notes.txt",
                                 "content": "x"}, result=result)
        self.assertNotIn("manage_files(write_text) failed", text)

    def test_the_prompt_tells_the_model_that_hints_are_for_it_alone(self):
        with mock.patch.object(cli, "get_os_actions", return_value=None):
            prompt = cli._build_live_automation_directive()
        self.assertIn("A `hint` in a tool result, and any `[TOOL_SCHEMA_ERROR]`, is guidance for YOU only", prompt)
        self.assertIn("never quote it and never name tools or JSON to the user", prompt)

    def test_parts_that_are_not_there_are_said_in_plain_words(self):
        with mock.patch.object(cli, "find_rag_script", return_value=None):
            out, _ = cli._run_targeted_action("query_rag", {"query": "x"}, "http://127.0.0.1:9", "m")
        self.assertEqual(out, "# Document search cannot be used\nThe document search cannot be used right now: it is "
                              "not installed, or the AI on this computer is not running.")
        self.assertTrue(cli._step_failed(out))
        with mock.patch.object(cli, "get_os_actions", return_value=None):
            out2, _ = cli._run_targeted_action("set_wallpaper", {"query": "x"}, None, None)
        self.assertEqual(out2, "# Desktop actions are not available\nThe part of Spectranox AI that changes things on "
                               "this computer could not be loaded.")
        out3, _ = cli._run_targeted_action("made_up_tool", {}, None, None)
        self.assertEqual(out3, "# Unknown action\n`made_up_tool` is not an action Spectranox AI can do.")
        for text in (out, out2, out3):
            self.assert_no_leak(text, ("spectranox-rag", "Ollama", "imported", "registry"))
        with mock.patch.object(Path, "is_file", return_value=False):
            code, text = shown(cli.run_desktop_session)
        self.assertEqual((code, text.strip()), (1, "desktop: The desktop helper is not installed on this computer."))
        with mock.patch.object(cli, "get_customization_manager", return_value=mock.Mock(knowledge_dir=self.kdir)), \
                mock.patch.object(cli, "_find_studio_script", return_value=None):
            code, text = shown(cli.handle_customize_command, ["studio"])
        self.assertEqual((code, text.strip()), (1, "studio: The Studio is not installed on this computer."))

    def test_the_document_searchs_error_output_is_not_handed_to_the_model(self):
        proc = subprocess.CompletedProcess([], 1, stdout="", stderr=(
            'Traceback (most recent call last):\n  File "/usr/local/bin/spectranox-rag", line 707, in <module>\n'
            "urllib.error.URLError: <urlopen error [Errno 111] Connection refused>"))
        with mock.patch.object(cli, "find_rag_script", return_value=Path("/usr/local/bin/spectranox-rag")), \
                mock.patch.object(cli, "_local_ollama_url", return_value="http://127.0.0.1:9"), \
                mock.patch.object(cli.subprocess, "run", return_value=proc):
            out, _ = cli._run_targeted_action("query_rag", {"query": "x"}, "http://127.0.0.1:9", "m")
        self.assertIn("The document search did not work. Try again.", out)
        self.assert_no_leak(out, ("Connection refused",))
        proc.stderr = "Nothing in your documents matches that question."              # its own plain sentence passes
        with mock.patch.object(cli, "find_rag_script", return_value=Path("/usr/local/bin/spectranox-rag")), \
                mock.patch.object(cli, "_local_ollama_url", return_value="http://127.0.0.1:9"), \
                mock.patch.object(cli.subprocess, "run", return_value=proc):
            out, _ = cli._run_targeted_action("query_rag", {"query": "x"}, "http://127.0.0.1:9", "m")
        self.assertIn("Nothing in your documents matches that question.", out)


# =============================================================================
# The defect seen on the running AI: a made-up scan report (docs/AI-COMMAND-UNDERSTANDING-FIXES.md, 5)
# =============================================================================
class TestTheRulesAgainstMadeUpScanResults(Base):
    RULE_1 = ("NEVER write scan findings (IP addresses, subdomains, open ports, CVEs, headers, expiry dates) unless a scan "
              "`[TOOL_RESULT]` in THIS turn, or a `[SCAN_MEMORY]` for that same target, gives them.")
    RULE_1_WHAT_TO_DO = "say plainly that no scan was run for that target and offer to run one"
    RULE_2 = "Answer ONLY about the target the user just asked about. NEVER reuse another target's earlier results."

    def test_both_rules_are_the_last_lines_of_every_system_prompt(self):
        for cm in (None, self.store()):
            with mock.patch.object(cli, "get_customization_manager", return_value=cm), \
                    mock.patch.object(cli, "get_os_actions", return_value=None):
                for extra in ("", "### GROUNDING FOR THIS TURN\n- a workflow"):
                    prompt = cli.get_active_system_prompt(extra)
                    self.assertTrue(prompt.endswith(cli.SCAN_HONESTY_RULES), "the rules must come last")
                    self.assertEqual(prompt.count(cli.SCAN_HONESTY_RULES), 1)
                    if extra:
                        self.assertLess(prompt.index(extra), prompt.index(cli.SCAN_HONESTY_RULES))
        for piece in (self.RULE_1, self.RULE_1_WHAT_TO_DO, self.RULE_2, "Never write a report from memory.",
                      "THEY OVERRIDE EVERYTHING ABOVE"):
            self.assertIn(piece, cli.SCAN_HONESTY_RULES, piece)

    def test_the_rules_are_short(self):
        self.assertLess(len(cli.SCAN_HONESTY_RULES), 700)
        self.assertEqual(len([ln for ln in cli.SCAN_HONESTY_RULES.splitlines() if re.match(r"\d\. ", ln)]), 2)

    def test_the_built_in_prompt_carries_both_rules_right_after_who_the_ai_is(self):
        head = cli.CHAT_SYSTEM_PROMPT[:900]
        self.assertIn("NEVER write scan findings (IP addresses, subdomains, open ports, CVEs, headers, expiry dates)", head)
        self.assertIn("say plainly that no scan was run and offer to run one", head)
        self.assertIn("Answer ONLY about the target just asked about; NEVER reuse another target's earlier results.", head)
        self.assertLess(head.index("NEVER write scan findings"), head.index("Understand ANY natural-language"))

    def test_a_chat_turn_sends_the_rules_last_after_the_turns_grounding(self):
        seen = []

        def chat(_url, _model, messages, **_kw):
            seen.append(messages[0]["content"])
            return {"message": {"content": "No scan was run for instagram.com. Shall I run one?"}}

        gr, _ = shown(cli.GuardrailEngine, policy_path=self.root / "p.json")
        with mock.patch.object(cli, "_ai_chat", side_effect=chat), mock.patch.object(cli, "_student_request", return_value=False), \
                mock.patch.object(cli, "build_policy_workflow_grounding", return_value="### GROUNDING\n- x"), \
                mock.patch.object(cli, "stream_ollama_chat", return_value="No scan was run."):
            shown(cli.run_agentic_turn, "saved scan of instagram.com", [], "http://127.0.0.1:9", "demo", guardrails=gr)
        self.assertTrue(seen and seen[0].endswith(cli.SCAN_HONESTY_RULES))
        self.assertIn("### GROUNDING\n- x", seen[0])


# =============================================================================
# terminal-23 to terminal-28: the rest of the command's own messages
# =============================================================================
class TestBrowserAndApps(Base):
    def test_an_app_that_cannot_be_started(self):
        picked = {"name": "Wireshark", "id": "wireshark", "exec": "/usr/bin/wireshark", "terminal": False}
        with mock.patch.object(cli, "_find_app", return_value=picked), mock.patch.object(cli.os, "name", "posix"), \
                mock.patch.object(cli.subprocess, "Popen", side_effect=FileNotFoundError(2, "No such file or directory", "wireshark")):
            res, text = shown(cli.open_application, "wireshark")
        self.assertEqual(res, {"ok": False, "app": "Wireshark", "error": "Wireshark could not be started. It may not be installed."})
        self.assertIn("app: Wireshark could not be started. It may not be installed.", text)
        self.assertNotIn("Failed launching", text)
        self.assert_no_leak(text)
        self.plain(res["error"], sentence=True)
        self.assertIn("FileNotFoundError", self.log.text())

    def test_spectranox_open_prints_a_sentence_and_not_the_result_object(self):
        with mock.patch.object(cli, "open_application", return_value={"ok": False, "error": "Application 'zzz' was not found on this system."}), \
                mock.patch.object(cli.GuardrailEngine, "authorize_action", return_value=(True, "ok")):
            code, text = shown(cli.main, ["open", "zzz"])
        self.assertEqual(code, 1)
        self.assertIn("app: Application 'zzz' was not found on this system.", text)
        self.assertNotIn('"ok"', text)
        self.assertNotIn("{", text)

    def test_the_spectranox_browser(self):
        with mock.patch.object(cli, "read_bridge_info", return_value=None):
            with self.assertRaises(RuntimeError) as caught:
                cli.bridge_call("GET", "/health")
        self.assertEqual(cli._said(caught.exception, "x"), "The Spectranox browser is not running.")
        self.assertNotIn("ai-bridge.json", str(caught.exception))
        with mock.patch.object(cli, "is_browser_bridge_alive", return_value=(False, None)), \
                mock.patch.object(cli, "find_browser_binary", return_value=Path("/usr/local/bin/spectranox-redevil")), \
                mock.patch.object(cli.subprocess, "Popen", side_effect=PermissionError(13, "Permission denied")):
            ok, text = shown(cli.launch_browser_if_available, "https://example.org")
        self.assertFalse(ok)
        self.assertEqual(text.strip().splitlines(), ["browser: Starting the Spectranox browser...",
                                                     "browser: The Spectranox browser could not be started."])
        self.assert_no_leak(text, ("/usr/local/bin",))
        not_http = urllib.error.HTTPError("http://127.0.0.1:1/open", 401, "Unauthorized", {}, None)
        self.addCleanup(not_http.close)
        with mock.patch.object(cli, "is_browser_bridge_alive", return_value=(True, {})), \
                mock.patch.object(cli, "bridge_call", side_effect=not_http), mock.patch.object(cli.time, "sleep"):
            res, text = shown(cli.study_browser_content, ["example.org"])
        self.assertEqual(res, {"ok": False, "error": "The Spectranox browser did not answer, so its open pages could not be read."})
        self.assertIn("The Spectranox browser could not open example.org.", text)
        self.assert_no_leak(text + json.dumps(res), ("401", "Unauthorized"))


class TestCommandsThatTakeInput(Base):
    def engine(self):
        return shown(cli.GuardrailEngine, policy_path=self.root / "p.json")[0]

    def test_guardrails_set_and_get_with_a_wrong_name_or_value(self):
        gr = self.engine()
        cases = ((["set", "ai_behavior.max_tool_steps_per_turn", "ten"],
                  "'ai_behavior.max_tool_steps_per_turn' needs a whole number, not 'ten'."),
                 (["set", "browser.enabled", "maybe"], "'browser.enabled' is switched with true or false, not with 'maybe'."),
                 (["set", "tools.run_nmap.mode", "sometimes"], "'tools.run_nmap.mode' can be allow, ask or deny, not 'sometimes'."),
                 (["get", "no.such.key"], "There is no safety setting named 'no.such.key'. Check the spelling "
                                          "(type /guardrails json to see every name)."),
                 (["set", "nokey", "1"], "'nokey' is not the name of a safety setting. Write it with dots, for example: "
                                         "tools.run_nmap.mode"),
                 (["set", "network_scope.allowed_targets", "[1, 2"],
                  "'network_scope.allowed_targets' is a list. Write the entries with commas between them, for example: "
                  "one, two, three"))
        for argv, sentence in cases:
            code, text = shown(cli.handle_guardrails_command, argv, gr)
            self.assertEqual((code, text.strip()), (1, "guardrail: " + sentence), argv)
            self.assertFalse(text.strip().endswith('"'), "a KeyError must not arrive in extra quote marks")
            self.assert_no_leak(text, ("invalid literal", "Unknown guardrail", "boolean", "JSON list", "dot path"))

    def test_a_save_that_fails_gets_the_general_sentence(self):
        gr = self.engine()
        with mock.patch.object(gr, "save", side_effect=OSError(30, "Read-only file system", "/etc/spectranox/guardrails.json")):
            code, text = shown(cli.handle_guardrails_command, ["set", "browser.enabled", "false"], gr)
        self.assertEqual((code, text.strip()), (1, "guardrail: " + cli.MSG_GUARDRAIL_NOT_CHANGED))
        self.plain(cli.MSG_GUARDRAIL_NOT_CHANGED, sentence=True, allow=("/guardrails",))
        self.assertIn("Read-only file system", self.log.text())

    def test_where_settings_are_saved_is_shown_only_for_the_users_own_file(self):
        own = self.home / ".config" / "spectranox" / "guardrails.json"
        self.assertEqual(cli._saved_note(own), f" (saved in {own})")
        self.assertEqual(cli._saved_note("/etc/spectranox/guardrails.json"), " (saved)")
        gr = shown(cli.GuardrailEngine, policy_path=Path("/etc/spectranox/guardrails.json"))[0]
        self.assertNotIn("/etc/spectranox", without_colours(gr.format_summary()))
        self.assertIn("Policy File   : the standard settings that came with Spectranox", without_colours(gr.format_summary()))
        em = shown(cli.EthicsPolicyManager, policy_path=Path("/etc/spectranox/ethics-legal-policy.json"))[0]
        self.assertNotIn("/etc/spectranox", without_colours(em.format_summary()))

    def test_mode_and_policy_with_a_wrong_entry(self):
        gr = self.engine()
        code, text = shown(cli.handle_mode_command, ["turbo"], gr)
        self.assertEqual((code, text.strip()), (1, "mode: There is no mode 'turbo'. Choose one of: ask, auto, bypass."))
        em = shown(cli.EthicsPolicyManager, policy_path=self.root / "e.json")[0]
        code, text = shown(cli.handle_ethics_command, ["set", "nothing.here", "x"], em)
        self.assertEqual(code, 1)
        self.assertIn("ethics: There is no rule named 'nothing.here'", text)
        self.assertFalse(text.strip().endswith('"'))

    def test_customize_shows_the_stores_own_sentence_and_nothing_else_of_an_error(self):
        cm = self.store()
        with mock.patch.object(cli, "get_customization_manager", return_value=cm):
            code, text = shown(cli.handle_customize_command, ["restore", "20260101-000000-nothere"])
        self.assertEqual(code, 1)
        self.assertEqual(text.strip(), "customize: The saved copy '20260101-000000-nothere' was not found. Pick one from the list.")
        self.assert_no_leak(text, ("snapshots",))
        with mock.patch.object(cli, "get_customization_manager", return_value=cm), \
                mock.patch.object(cm, "create_snapshot", side_effect=OSError(28, "No space left on device", str(cm.snapshots_dir))):
            code, text = shown(cli.handle_customize_command, ["snapshot", "before-test"])
        self.assertEqual(code, 1)
        self.assertTrue(text.strip().startswith("customize: That did not work. Check what you typed"), text)
        self.assert_no_leak(text, ("No space left", str(cm.snapshots_dir)))

    def evidence(self, text: str) -> Path:
        path = self.home / "evidence.json"
        path.write_text(text, encoding="utf-8")
        return path

    def test_the_evidence_report(self):
        gr = self.engine()
        gr.policy["tools"]["read_path"]["mode"] = "allow"
        item = {"category": "A01", "title": "t", "observed": "o", "impact": "i", "action": "a", "retest": "r",
                "source": "s", "captured_at": "yesterday"}
        cases = (("<!doctype html>", cli.MSG_BAD_EVIDENCE),
                 (json.dumps([1, 2]), "That file is not a valid evidence file. It must be a JSON file with a domain and a "
                                      "list of items."),
                 (json.dumps({"domain": "example.com", "items": [item]}),
                  "The time on item 1 of the evidence file must be written with a time zone, for example "
                  "2026-12-24T10:00:00+05:30."))
        # The report library of this source tree (a computer that also has an installed copy
        # would otherwise load that one).
        import importlib.util
        spec = importlib.util.spec_from_file_location("spectranox_owasp", LLM_DIR / "spectranox_owasp.py")
        owasp = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(owasp)
        pinned = mock.patch.dict(sys.modules, {"spectranox_owasp": owasp})
        pinned.start()
        self.addCleanup(pinned.stop)
        for body, sentence in cases:
            with mock.patch.object(cli, "_vendor_scope_decision", return_value=None), \
                    mock.patch.object(cli, "_vendor_price", return_value=0):
                code, text = shown(cli.export_owasp, str(self.evidence(body)), gr, True)
            self.assertEqual(code, 1)
            self.assertEqual(text.strip().splitlines()[-1], "owasp: " + sentence, body[:30])
            self.assert_no_leak(text, ("Expecting value", "isoformat", "JSONDecodeError"))
        with mock.patch.object(cli, "_vendor_scope_decision", return_value=None), mock.patch.object(cli, "_vendor_price", return_value=0), \
                mock.patch.dict(sys.modules, {"spectranox_owasp": None}):
            code, text = shown(cli.export_owasp, str(self.evidence("{}")), gr, True)
        self.assertEqual(text.strip().splitlines()[-1], "owasp: The report part is not installed on this computer.")
        self.assertNotIn("No module named", text)


class TestScansAndChecks(Base):
    def test_why_a_step_about_the_users_target_did_not_work(self):
        cert = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed "
                                               "certificate (_ssl.c:1010)")
        cert.verify_code = 18
        http = urllib.error.HTTPError("https://example.org", 403, "Forbidden", {}, None)
        self.addCleanup(http.close)
        cases = ((urllib.error.URLError(socket.gaierror(-3, "Temporary failure in name resolution")), "the name was not found"),
                 (cert, "the site's certificate is self-signed"), (http, "the site answered with error 403"),
                 (subprocess.TimeoutExpired(["/usr/bin/dig", "-r", "+time=3"], 6), "no answer in time"),
                 (ConnectionRefusedError(111, "Connection refused"), "the connection was refused"),
                 (FileNotFoundError(2, "No such file or directory", "whois"), "a program it needs is not installed"),
                 (ValueError("Expecting value: line 1 column 1 (char 0)"), "the answer could not be read"))
        for exc, words in cases:
            self.assertEqual(cli._why_not(exc), words, repr(exc))
            # "error 403" is what the user's own target answered: that may be shown (the policy's
            # "output of a tool the user ran"), so this one kind of check is left out for it.
            skip = ("server reply",) if isinstance(exc, urllib.error.HTTPError) else ()
            assert_plain(cli._target_note("the registry lookup did not work", exc), skip=skip)
        self.assertIn("Temporary failure in name resolution", self.log.text())

    def test_a_certificate_check_and_a_route_trace_that_fail(self):
        info = cli.inspect_tls_cert("127.0.0.1", int(closed_port().rsplit(":", 1)[1]), timeout=2.0)
        self.assertEqual(info["error"], "the connection was refused")
        self.assert_no_leak(json.dumps(info), ("Connection refused",))
        with mock.patch.object(cli.shutil, "which", return_value="/usr/bin/traceroute"), \
                mock.patch.object(cli.subprocess, "Popen", side_effect=PermissionError(13, "Permission denied", "traceroute")):
            res, _ = shown(cli.run_traceroute_discovery, "example.org")
        self.assertEqual(res["ok"], False)
        self.plain(res["error"], sentence=True)
        self.assert_no_leak(res["error"])

    def test_a_file_of_the_user_that_cannot_be_read(self):
        missing = self.home / "nothing-here.txt"
        cases = ((FileNotFoundError(2, "No such file or directory", str(missing)), f"'{missing}' was not found. Check the name."),
                 (PermissionError(13, "Permission denied", str(missing)),
                  f"'{missing}' could not be read: you do not have the rights for it."),
                 (OSError(28, "No space left on device"), f"'{missing}' could not be saved: there is no free space left."))
        for exc, sentence in cases:
            done = "saved" if exc.errno == 28 else "read"
            self.assertEqual(cli._file_problem(exc, missing, done), sentence)
            self.plain(sentence, allow=(str(missing),))          # the file is the user's own and is shown back
        folder = self.home / "locked"
        folder.mkdir()
        gr = shown(cli.GuardrailEngine, policy_path=self.root / "p.json")[0]
        with mock.patch.object(cli, "get_guardrails", return_value=gr), \
                mock.patch.object(Path, "iterdir", side_effect=PermissionError(13, "Permission denied", str(folder))):
            res, _ = shown(cli.read_local_path, str(folder))
        self.assertEqual(res["ok"], False)
        self.assert_no_leak(res["error"])

    def test_a_scan_report_that_cannot_be_saved(self):
        gr = shown(cli.GuardrailEngine, policy_path=self.root / "p.json")[0]
        with mock.patch.object(cli, "get_guardrails", return_value=gr), \
                mock.patch.object(Path, "mkdir", side_effect=OSError(30, "Read-only file system", "/mnt/spectranox-knowledge/docs/scans")):
            res, text = shown(cli.save_recon_report, {"target_host": "example.org"}, "# scan", None)
        self.assertEqual(res, (None, None))
        self.assertEqual(text.strip(), "save: The scan report could not be saved in your knowledge folder. Check that there "
                                       "is free space and that you may write there.")
        self.assert_no_leak(text, ("Read-only", "/mnt/", "persist"))
        gr.policy["privacy_and_persistence"]["save_scan_dossiers"] = False
        with mock.patch.object(cli, "get_guardrails", return_value=gr):
            _, text = shown(cli.save_recon_report, {"target_host": "example.org"}, "# scan", None)
        self.assertIn("/guardrails set privacy_and_persistence.save_scan_dossiers true", text)
        self.assertNotIn("=false", text)

    def test_dns_and_local_checks(self):
        slow = subprocess.TimeoutExpired(["/usr/bin/dig", "-r", "+time=3", "+tries=1", "TXT", "example.org"], 6)
        self.assertEqual(cli._dns_problem(slow), "The DNS check took too long. Check your internet connection and try again.")
        self.assertEqual(cli._dns_problem(cli.plain_error(OSError, "DNS checks need the program dig. Install it with: "
                                                                   "sudo apt install dnsutils")),
                         "DNS checks need the program dig. Install it with: sudo apt install dnsutils")
        text = cli._dns_problem(OSError(28, "No space left on device", "/home/u/.local/state/spectranox/diagnostics/x"))
        self.plain(text, sentence=True)
        self.assert_no_leak(text, ("dig",))
        with mock.patch.object(cli.subprocess, "Popen", side_effect=OSError(13, "Permission denied", "/usr/sbin/sysctl")):
            code, said_ = cli._collect_local_check(("sysctl", "-n", "kernel.kptr_restrict"))
        self.assertIsNone(code)
        self.plain(said_, sentence=True)
        self.assert_no_leak(said_, ("sysctl",))
        self.plain(cli.MSG_RESULT_NOT_SAVED, sentence=True)

    def test_the_ctf_portal(self):
        portal = cli.CtfPortal("http://127.0.0.1:1", "user", "pw")
        with mock.patch.object(portal, "_get", side_effect=urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))):
            self.assertFalse(portal.connect())
        self.assertEqual(portal.note, "the portal could not be used (the connection was refused)")
        self.assert_no_leak(portal.note, ("portal error",))


class TestTheSourceAsAWhole(unittest.TestCase):
    def test_no_caught_exception_is_turned_into_text_outside_the_helpers_that_make_it_plain(self):
        helpers = ("detail_log", "_detail", "_exc_text", "_exc_trace", "_said", "_why_not", "_target_note", "_file_problem",
                   "_dns_problem", "_note_module_failure", "_ai_request_error", "_ai_answer_sentence", "_not_saved")
        found = exception_text_uses(CLI_SOURCE, allowed_calls=helpers)
        # Left out: an exception handed to one of the helpers inside an f-string (the helper makes
        # it plain); the target's own answer number (its HTTP status), which is the user's
        # business; and the service's own fixed sentence, which goes through _plain_text_or.
        through_a_helper = re.compile(r"\{(?:" + "|".join(helpers) + r")\(")
        left = [f for f in found if not through_a_helper.search(f) and "{he.code}" not in f
                and 'getattr(exc, "message"' not in f]
        self.assertEqual(left, [], found)

    def test_every_fixed_sentence_of_the_command_is_plain(self):
        for name in sorted(n for n in vars(cli) if n.startswith(("MSG_", "REASON_"))):
            text = getattr(cli, name)
            if isinstance(text, str):
                clean = text.replace("{label}", "desktop actions")
                assert_plain(clean, sentence=True, where=name, allow=tuple(GUARDRAIL_COMMAND.findall(clean)) + (
                    "/status", "/feedback"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
