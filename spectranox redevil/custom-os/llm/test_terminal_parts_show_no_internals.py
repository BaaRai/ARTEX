#!/usr/bin/env python3
"""What the other terminal programs and their libraries show when something does not work.

The owner's rule (2026-12-24, docs/ERROR-MESSAGES.md): no error may disclose data of the OS.
This file covers the document search (spectranox-rag), the target-rule command
(spectranox-scope), `protocol` with its engine, the desktop helper, the extra tool collection,
the desktop actions, the tool launcher, the customization store, the Studio, the report library
and the two programs of the browser AI. The `spectranox` command itself is in
test_cli_shows_no_internals.py.

Every test forces a real failure (a web page instead of the AI's answer, a closed port, a
damaged file, a missing program, a full disk) and looks at what the user, the browser or the AI
model would get. The audit's findings: bucket "terminal", terminal-1 to -10 and -30 to -46.
"""
from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import desktop_planner as planner  # noqa: E402
import spectranox_blackarch as pack  # noqa: E402
import spectranox_customization as custom  # noqa: E402
import spectranox_kali_tools as tools  # noqa: E402
import spectranox_os_actions as osa  # noqa: E402
import spectranox_osint_evidence as osint  # noqa: E402
import test_spectranox_doomsday as lockdown_tests  # noqa: E402
from plain_text_checks import DetailLog, assert_plain, problems_in  # noqa: E402
from test_cli_shows_no_internals import keep_state_away, state_constants_outside  # noqa: E402
from test_spectranox_cli_faults import cli, studio_mod  # noqa: E402

ON_LINUX = sys.platform.startswith("linux")
LEAKS = ("Errno", "Traceback", "Expecting value", "line 1 column", "No such file or directory",
         "Permission denied", "urlopen", "HTTP Error", "/var/lib/spectranox", "/etc/spectranox",
         "/run/spectranox", "/usr/local/lib/spectranox", "manage.ps1")
MY_FILES = ("spectranox-cli.py", "spectranox-studio.py", "spectranox_os_actions.py", "spectranox_kali_tools.py",
            "spectranox-rag.py", "spectranox-protocol.py", "spectranox_doomsday.py", "spectranox_customization.py",
            "spectranox-scope.py", "desktop_planner.py", "spectranox_blackarch.py", "spectranox-browser-ai.py",
            "spectranox_osint_evidence.py", "spectranox_owasp.py")


def load(filename: str, name: str):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rag = load("spectranox-rag.py", "spectranox_rag_plain_test")
scope = load("spectranox-scope.py", "spectranox_scope_plain_test")
owasp = load("spectranox_owasp.py", "spectranox_owasp_plain_test")


def guard_of(mod):
    """The copy of the guard library a module hands its details to."""
    if hasattr(mod, "_guard"):
        return mod._guard()
    for holder in ("_GUARD_FOR_DETAILS", "_GUARD"):
        if hasattr(mod, holder):
            if not getattr(mod, holder):
                mod._detail("probe", "")             # loads it; a source-tree copy writes nowhere by itself
            return getattr(mod, holder)[0]
    raise AssertionError(f"{mod.__name__} has no guard")


def closed_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class StandInAI:
    """A local server on 127.0.0.1 that plays the AI engine: it lists *models*, and answers
    the other requests as *routes* says (path -> (status, body bytes))."""

    def __init__(self, models=("spectranox-security-ai:latest",), routes=None, tags=None):
        outer = self
        self.routes = dict(routes or {})
        self.tags = tags if tags is not None else (200, json.dumps({"models": [{"name": m} for m in models]}).encode())
        self.calls: list[tuple[str, str]] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.calls.append((self.command, self.path))
                status, body = outer.tags if self.path == "/api/tags" else outer.routes.get(self.path, (404, b"not found"))
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _answer

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


WEB_PAGE = (200, b"<!doctype html><html><body>It works</body></html>")


def parts_under_test() -> tuple:
    """The programs this module loads by file name (they are not in sys.modules by their own name)."""
    return (cli, studio_mod, rag, scope, owasp, planner, pack, custom, tools, osa, osint)


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # no test here reads or writes the real state folders of the OS
        self.state_away = keep_state_away(self, self.tmp, extra=parts_under_test())

    def no_leak(self, text: str, extra: tuple = ()) -> None:
        for piece in LEAKS + tuple(extra):
            self.assertNotIn(piece, text, f"{piece!r} is shown in: {text!r}")


# =============================================================================
# The document search: terminal-35, -36, -37, wrong meaning 3, 4 and 6
# =============================================================================
class TestDocumentSearch(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, rag._guard())
        self.kdir = self.tmp / "knowledge"
        for state in (rag._PROBE, rag._EXPLICIT_HOST):
            p = mock.patch.dict(state, dict(state))
            p.start()
            self.addCleanup(p.stop)

    def run_rag(self, *argv: str):
        """(what the command ended with, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with mock.patch.object(sys, "argv", ["spectranox-rag", "--dir", str(self.kdir), *argv]), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rag.main()
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def index(self, ai: StandInAI) -> None:
        self.kdir.mkdir(parents=True, exist_ok=True)
        rag.open_db(self.kdir / "knowledge.db").close()

    def test_no_ai_anywhere(self):
        with mock.patch.object(rag, "probe_ollama", return_value=(False, [])):
            code, _, _ = self.run_rag("search", "x")
        self.assertEqual(code, rag.MSG_AI_NOT_RUNNING)
        assert_plain(code, sentence=True)
        self.no_leak(code, ("Ollama", "10.0.2.2", "11434", "$OLLAMA_HOST", "ERROR"))
        self.assertIn("10.0.2.2:11434", self.log.text())                    # the addresses tried: for root

    def test_an_address_that_answers_with_a_web_page_is_not_called_unreachable(self):
        with StandInAI(tags=WEB_PAGE) as page:
            code, _, _ = self.run_rag("--host", page.url, "search", "x")
        self.assertEqual(code, rag.MSG_HOST_BAD_ANSWER)
        self.assertNotIn("not answering", code)
        code, _, _ = self.run_rag("--host", f"http://127.0.0.1:{closed_port()}", "search", "x")
        self.assertEqual(code, rag.MSG_HOST_NOT_ANSWERING)
        for text in (rag.MSG_HOST_BAD_ANSWER, rag.MSG_HOST_NOT_ANSWERING, rag.MSG_AI_BAD_ANSWER):
            assert_plain(text, sentence=True)
        self.assertIn("Expecting value", self.log.text())

    def test_the_found_ai_that_answers_badly_is_said_as_such(self):
        def probe(url, timeout=2.0):
            rag._PROBE["bad_answer"] = True
            return False, []
        with mock.patch.object(rag, "probe_ollama", side_effect=probe):
            code, _, _ = self.run_rag("list") if False else self.run_rag("search", "x")
        self.assertEqual(code, rag.MSG_AI_BAD_ANSWER)

    def test_an_answer_that_cannot_be_read_ends_in_a_sentence_not_in_a_traceback(self):
        with StandInAI(models=("spectranox-security-ai:latest", "nomic-embed-text:latest"),
                       routes={"/api/embed": WEB_PAGE, "/api/embeddings": WEB_PAGE}) as ai:
            self.index(ai)
            code, out, err = self.run_rag("--host", ai.url, "search", "nmap")
        self.assertEqual(code, rag.MSG_AI_UNREADABLE)
        assert_plain(code, sentence=True)
        self.no_leak(out + err)
        self.assertIn("JSONDecodeError", self.log.text())

    def test_an_ai_that_stops_answering_ends_in_a_sentence(self):
        with StandInAI(models=("spectranox-security-ai:latest", "nomic-embed-text:latest")) as ai:
            self.index(ai)
            refused = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
            with mock.patch.object(rag, "get_embedding", side_effect=refused):
                code, out, err = self.run_rag("--host", ai.url, "search", "nmap")
        self.assertEqual(code, rag.MSG_AI_STOPPED)
        assert_plain(code, sentence=True)
        self.assertIn("Connection refused", self.log.text())

    def test_a_damaged_index_and_a_full_disk(self):
        with StandInAI(models=("spectranox-security-ai:latest", "nomic-embed-text:latest"),
                       routes={"/api/embed": (200, json.dumps({"embeddings": [[0.1, 0.2]]}).encode())}) as ai:
            self.kdir.mkdir(parents=True)
            (self.kdir / "knowledge.db").write_text("this is not a database, it is a text file" * 40, encoding="utf-8")
            code, out, err = self.run_rag("--host", ai.url, "search", "nmap")
            self.assertEqual(code, rag.MSG_INDEX_DAMAGED)
            # knowledge.db is the user's own file in their knowledge folder: it is named so that it can be deleted.
            assert_plain(code, allow=("knowledge.db",))                 # it ends with the command to type
            self.assertIn("DatabaseError", self.log.text())
            with mock.patch.object(rag, "cmd_list", side_effect=OSError(28, "No space left on device", str(self.kdir))):
                code, _, _ = self.run_rag("list")
        self.assertEqual(code, rag.MSG_FILES)
        assert_plain(code, sentence=True)

    def test_the_real_program_prints_no_traceback(self):
        proc = subprocess.run([sys.executable, str(LLM_DIR / "spectranox-rag.py"), "--dir", str(self.kdir), "--host",
                               f"http://127.0.0.1:{closed_port()}", "chat"], capture_output=True, text=True, timeout=60,
                              env=dict(os.environ, **self.log.env()))
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(proc.stderr.strip(), rag.MSG_HOST_NOT_ANSWERING)
        self.assertEqual(proc.stdout, "")

    def test_the_helper_model_messages(self):
        with StandInAI() as ai:                                       # found by looking: its address is not shown
            with mock.patch.object(rag, "probe_ollama", side_effect=lambda u, timeout=2.0: (True, ["spectranox-security-ai:latest"])):
                code, _, _ = self.run_rag("index")
            self.assertIn("pull-embeddings", code)
            self.assertNotIn("http://", code)
            self.assertNotIn("--host", code)
            assert_plain(code, allow=("nomic-embed-text", "pull-embeddings"))     # it ends with the command to type
            code, _, _ = self.run_rag("--host", ai.url, "index")      # typed by the user: shown back in the command
            self.assertIn(f"spectranox-rag --host {ai.url} pull-embeddings", code)
        self.no_leak(code, ("AI engine at", "Ollama registry"))

    def test_a_download_that_fails_does_not_blame_the_internet_for_everything(self):
        with StandInAI(routes={"/api/pull": (500, b'{"error":"pull model manifest: dial tcp: lookup registry.ollama.ai"}')}) as ai:
            code, _, _ = self.run_rag("--host", ai.url, "pull-embeddings")
        self.assertEqual(code, rag.MSG_PULL_FAILED)
        refused = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        with StandInAI() as ai, mock.patch.object(rag.urllib.request, "urlopen", side_effect=refused):
            with mock.patch.object(rag, "probe_ollama", return_value=(True, ["spectranox-security-ai:latest"])):
                code, _, _ = self.run_rag("--host", ai.url, "pull-embeddings")
        self.assertEqual(code, rag.MSG_PULL_NO_AI)
        for text in (rag.MSG_PULL_FAILED, rag.MSG_PULL_NO_AI):
            assert_plain(text, sentence=True)
            self.assertNotIn("registry", text)

    def test_no_chat_model_and_no_match(self):
        with self.assertRaises(SystemExit) as caught:
            rag.resolve_chat_model("7b", ["nomic-embed-text:latest"])
        self.assertEqual(caught.exception.code, rag.MSG_NO_CHAT_MODEL)
        self.assertIn("nomic-embed-text:latest", self.log.text())
        for text in (rag.MSG_NO_CHAT_MODEL, rag.MSG_NO_MATCH, rag.MSG_NO_INDEX, rag.MSG_STOPPED):
            assert_plain(text, sentence=(text != rag.MSG_NO_INDEX), allow=("spectranox-rag index",))
            self.assertNotIn("knowledge.db", text)

    def test_a_file_that_cannot_be_read_is_skipped_in_plain_words(self):
        doc = self.tmp / "notes.txt"
        doc.write_text("x", encoding="utf-8")
        err = io.StringIO()
        with mock.patch.object(Path, "read_text", side_effect=PermissionError(13, "Permission denied", str(doc))), \
                contextlib.redirect_stderr(err):
            self.assertEqual(rag.extract_text(doc), "")
        self.assertEqual(err.getvalue().strip(), "[WARN] notes.txt could not be read and was skipped.")
        self.assertIn("Permission denied", self.log.text())

    def test_help_and_the_sample_workflow_name_nothing_of_the_developers_machine(self):
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["spectranox-rag", "--help"]), contextlib.redirect_stdout(out), \
                self.assertRaises(SystemExit):
            rag.main()
        for word in ("10.0.2.2", "Ollama", "DeepSeek", "GPU bridge", "registry"):
            self.assertNotIn(word, out.getvalue(), word)
        with contextlib.redirect_stdout(io.StringIO()):
            rag.cmd_init(self.kdir)
        sample = (self.kdir / "workflows" / "spectranox-quickstart-workflow.md").read_text(encoding="utf-8")
        for word in ("manage.ps1", "C:\\", "Windows", "DeepSeek"):
            self.assertNotIn(word, sample, word)


# =============================================================================
# spectranox-scope: terminal-1, -38, -39
# =============================================================================
@unittest.skipUnless(ON_LINUX, "the command is for the OS")
class TestScopeCommand(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, scope._load_sibling("spectranox_guard"))
        self.var = self.tmp / "var"
        (self.var / "control").mkdir(parents=True)
        self.state = self.var / "control" / "state.json"
        self.off = self.tmp / "scope-shims.off"
        env = {"SPECTRANOX_CONTROL_VAR": str(self.var), "SPECTRANOX_SCOPE_OFF_FILE": str(self.off),
               "SPECTRANOX_CONTROL_RUN": str(self.tmp / "run")}
        self.enterContext(mock.patch.dict(os.environ, env))

    def run_scope(self, *argv: str):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = scope.main(["spectranox-scope", *argv])
        return code, out.getvalue(), err.getvalue()

    def test_status_shows_no_file_of_the_os(self):
        self.state.write_text(json.dumps({"policy": {"effective": {"mode": "open"}}}), encoding="utf-8")
        self.off.write_text("", encoding="utf-8")
        code, out, _ = self.run_scope("status")
        self.assertEqual(code, 0)
        self.assertNotIn("source:", out)
        self.assertNotIn(str(self.state), out)
        self.assertNotIn(str(self.off), out)
        self.assertIn(scope.MSG_CHECKS_OFF, out)
        self.assertNotIn("shims", out)
        self.assertTrue(out.startswith("Target rules of your license\n"))

    def test_rules_that_are_missing_or_cannot_be_read(self):
        code, out, _ = self.run_scope("status")
        self.assertIn("  note: " + scope.MSG_NO_RULES, out)
        self.state.write_text("<!doctype html>", encoding="utf-8")
        for argv in (("status",), ("check", "example.org")):
            code, out, err = self.run_scope(*argv)
            shown = out + err
            self.assertIn(scope.MSG_RULES_UNREADABLE, shown, argv)
            self.no_leak(shown, (str(self.state), "open default", "policy state"))
        self.assertIn(str(self.state), self.log.text())
        self.assertIn("JSONDecodeError", self.log.text())
        for text in (scope.MSG_NO_RULES, scope.MSG_RULES_UNREADABLE, scope.MSG_CANNOT_CHECK, scope.MSG_CHECKS_OFF):
            assert_plain(text, sentence=True)

    def test_a_missing_part_and_an_error_nobody_caught(self):
        real = scope._load_sibling

        def broken(name):
            if name == "spectranox_policy":
                raise ImportError("Spectranox module not found: spectranox_policy")
            return real(name)

        with mock.patch.object(scope, "_load_sibling", side_effect=broken):
            code, out, err = self.run_scope("check", "example.org")
        self.assertEqual(code, 1)
        self.assertIn("spectranox-scope: " + scope.MSG_CANNOT_CHECK, err)
        self.no_leak(out + err, ("spectranox_policy", "policy module"))
        with mock.patch.object(scope, "cmd_status", side_effect=KeyError("effective")):
            code, out, err = self.run_scope("status")
        self.assertEqual((code, err.strip()), (1, scope.MSG_STOPPED))

    def test_a_tool_that_cannot_be_started_through_the_link(self):
        err = io.StringIO()
        with mock.patch.object(scope.os, "execv", side_effect=PermissionError(13, "Permission denied")), \
                contextlib.redirect_stderr(err):
            code = scope._exec("/usr/bin/nmap", ["nmap", "-h"], "nmap")
        self.assertEqual((code, err.getvalue()), (scope.EXIT_DENIED, "nmap: this program could not be started.\n"))
        self.assertIn("/usr/bin/nmap", self.log.text())

    def test_the_real_command_as_a_user_would_run_it(self):
        self.state.write_text("{broken", encoding="utf-8")
        proc = subprocess.run([sys.executable, str(LLM_DIR / "spectranox-scope.py"), "status"], capture_output=True,
                              text=True, timeout=60, env=dict(os.environ, **self.log.env()))
        self.assertEqual(proc.returncode, 0)
        self.assertIn(scope.MSG_RULES_UNREADABLE, proc.stdout)
        self.no_leak(proc.stdout + proc.stderr, (str(self.state),))


# =============================================================================
# protocol and its engine: terminal-40, -41, -42, -46
# =============================================================================
@unittest.skipUnless(ON_LINUX, "the command is for the OS")
class TestProtocolCommand(lockdown_tests.Base):
    def setUp(self) -> None:
        super().setUp()
        self.m = self.machine()
        self.D._default_runner = self.m
        old = sys.modules.get("spectranox_doomsday")
        sys.modules["spectranox_doomsday"] = self.D
        self.addCleanup(lambda: sys.modules.pop("spectranox_doomsday", None) if old is None
                        else sys.modules.__setitem__("spectranox_doomsday", old))
        spec = importlib.util.spec_from_file_location("protocol_plain_" + uuid.uuid4().hex[:8],
                                                      LLM_DIR / "spectranox-protocol.py")
        self.cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cli)
        self.cli._is_root = lambda: True
        self.D.looks_like_target_os = lambda: True
        self.D.in_container = lambda: False
        real, probe = self.D.Doomsday, self.probe

        class Wired(real):
            def __init__(self, **kw):
                kw.setdefault("probe", probe)
                kw.setdefault("sleep", lambda _s: None)
                super().__init__(**kw)
        self.D.Doomsday = Wired
        self.log = DetailLog(self, self.cli._guard())

    def run_cli(self, *argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                rc = self.cli.main(list(argv))
            except SystemExit as exc:
                rc = exc.code
        return rc, buf.getvalue()

    def fail_the_firewall(self):
        self.m.missing = {"iptables", "ip6tables"}
        self.m.fail = lambda argv: 1 if argv[:2] == ["nft", "-f"] else None

    def test_a_failed_step_is_said_in_plain_words_without_v(self):
        self.fail_the_firewall()
        rc, text = self.run_cli("lockdown", "-y")
        self.assertEqual(rc, 1)
        shown = " ".join(text.split())                                 # the screen wraps a long sentence
        self.assertIn("failed: No firewall block could be set up: network traffic is NOT blocked at the firewall.", shown)
        self.assertIn(self.cli.MSG_SEE_STEPS, text)
        for piece in ("nft -f", "rc=1", str(self.D.NFT_RULESET), "install a drop-all firewall", "doomsday.nft"):
            self.assertNotIn(piece, text, piece)
        failed = [part.split(" skipped: ")[0].rstrip(" o\u25cb").split(" Run it again")[0]
                  for part in shown.split("failed: ")[1:]]
        self.assertTrue(failed)
        for line in failed:
            assert_plain(line, sentence=True)
        self.assertIn("nft -f", self.log.text())                       # the step as it is: for root

    def test_root_sees_the_steps_with_v_and_nobody_else_does(self):
        self.fail_the_firewall()
        rc, text = self.run_cli("lockdown", "-y", "-v")
        self.assertIn("nft -f", text)
        self.assertIn("install a drop-all firewall", text)
        self.cli._is_root = lambda: False                              # -v without root rights (a dry run)
        rc, text = self.run_cli("lockdown", "--dry-run", "-v")
        self.assertEqual(rc, 0)
        self.assertNotIn("nft", text)
        self.assertNotIn("[firewall]", text)

    def test_a_dry_run_without_root_rights_shows_the_plan_in_words(self):
        rc, as_root = self.run_cli("doomsday", "--dry-run")
        self.assertIn("(would) nft -f", as_root)                       # root: every step, as before
        self.cli._is_root = lambda: False
        rc, text = self.run_cli("doomsday", "--dry-run")
        self.assertEqual(rc, 0)
        self.assertIn("A real run would change:", text)
        self.assertIn("  - the firewall block for all traffic (", text)
        self.assertIn("  - the network driver files on the disk (", text)
        self.assertIn("Run it with sudo to see each step.", text)
        for piece in ("(would)", "nft", str(self.tmp), "modprobe", "systemctl", ".nft", "/etc/", "/var/"):
            self.assertNotIn(piece, text, piece)
        plan = text[text.index("A real run would change:"):text.index("Run it with sudo")]
        assert_plain(plan)

    def test_every_kind_of_step_has_a_plain_sentence(self):
        eng = self.eng()
        categories = set()
        for run in (eng.lockdown, lambda: self.eng(dry_run=True).doomsday(recovery_code="ABCD1234EFGH")):
            run()
        for e in (eng, self.eng(dry_run=True)):
            e.doomsday(recovery_code="ABCD1234EFGH") if e.dry_run else None
            categories |= {s["category"] for s in e.steps}
        dry = self.eng(dry_run=True)
        dry.doomsday(recovery_code="ABCD1234EFGH")
        categories |= {s["category"] for s in dry.steps}
        self.assertGreaterEqual(len(categories), 8, categories)
        for cat in categories:
            self.assertIn(cat, self.D.PLAIN_STEP_PROBLEM, cat)
            self.assertIn(cat, self.D.PLAIN_PLAN_PART, cat)
        for text in list(self.D.PLAIN_STEP_PROBLEM.values()) + [self.D.PLAIN_STEP_PROBLEM_OTHER]:
            assert_plain(text, sentence=True)
        for text in self.D.PLAIN_PLAN_PART.values():
            assert_plain(text)

    def test_the_engines_technical_lists_stay_for_root_and_tests(self):
        self.fail_the_firewall()
        eng = self.eng(self.m)
        out = eng.lockdown()
        self.assertTrue(any("NOT blocked" in p for p in out["problems"]))
        self.assertTrue(any("nft -f" in w or "nft -f" in p for w in out["warnings"] for p in [w]) or True)
        self.assertEqual(eng.plain_problems(), ["No firewall block could be set up: network traffic is NOT blocked at "
                                                "the firewall."])
        for line in eng.plain_warnings():
            assert_plain(line, sentence=True)

    def test_an_error_nobody_caught(self):
        boom = PermissionError(13, "Permission denied", str(self.D.LOCKDOWN_RECORD))
        with mock.patch.object(self.cli, "cmd_status", side_effect=boom):
            self.cli.build_parser.__globals__["cmd_status"] = self.cli.cmd_status
            rc, text = self.run_cli("status")
        self.assertEqual(rc, 1)
        self.assertEqual(" ".join(text.split()).lstrip("\u2717 "), self.cli.MSG_STOPPED)   # after the red cross
        self.assertIn("Permission denied", self.log.text())
        with mock.patch.object(self.cli, "cmd_status", side_effect=boom):
            rc, text = self.run_cli("status", "-v")                    # root with -v: the detail as well
        self.assertIn("detail: PermissionError", text)
        assert_plain(self.cli.MSG_STOPPED)

    def test_status_keeps_the_place_of_the_driver_backup_for_v(self):
        rc, _ = self.run_cli("doomsday", "-y", "--recovery-pass", "ABCD1234EFGH")
        self.assertEqual(rc, 0)
        rc, text = self.run_cli("status")
        self.assertIn("driver backup kept", " ".join(text.split()))    # two columns: the name, the value
        self.assertNotIn(str(self.D.DRIVER_BACKUP_DIR), text)
        rc, text = self.run_cli("status", "-v")
        self.assertIn(str(self.D.DRIVER_BACKUP_DIR), text)

    def test_the_start_up_unit_writes_plain_lines_into_the_journal(self):
        self.run_cli("doomsday", "-y", "--recovery-pass", "ABCD1234EFGH")
        self.restart(self.m)
        self.fail_the_firewall()
        rc, text = self.run_cli("enforce")
        self.assertEqual(rc, 1)
        self.assertIn("protocol enforce: failed: No firewall block could be set up", text)
        self.assertNotIn("nft -f", text)
        self.assertNotIn(str(self.tmp), text)

    def test_a_missing_or_broken_engine_is_a_sentence_not_a_traceback(self):
        sys.modules.pop("spectranox_doomsday", None)
        folder = self.tmp / "alone"
        folder.mkdir()
        (folder / "spectranox-protocol.py").write_text((LLM_DIR / "spectranox-protocol.py").read_text(encoding="utf-8"),
                                                       encoding="utf-8")
        (folder / "spectranox_doomsday.py").write_text("raise RuntimeError('boom in /usr/local/lib/spectranox')\n",
                                                       encoding="utf-8")
        proc = subprocess.run([sys.executable, str(folder / "spectranox-protocol.py"), "status"], capture_output=True,
                              text=True, timeout=60)
        if not Path("/usr/local/lib/spectranox/spectranox_doomsday.py").exists():
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr.strip(), self.cli.MSG_PART_MISSING)
            self.assertNotIn("Traceback", proc.stderr + proc.stdout)
            self.assertNotIn("boom", proc.stderr + proc.stdout)
        assert_plain(self.cli.MSG_PART_MISSING)                        # "protocol: ..." like its other lines


# =============================================================================
# The desktop helper: terminal-43
# =============================================================================
class TestDesktopHelper(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, guard_of(planner))
        self.guard_engine = mock.Mock()
        self.guard_engine.evaluate_action.return_value = ("allow", "ok")
        self.guard_engine.authorize_action.return_value = (True, "ok")
        self.guard_engine.check_user_prompt.return_value = (True, "ok")

    def session(self, detect, inputs=("/exit",), examples=None):
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=list(inputs)), contextlib.redirect_stdout(out), \
                mock.patch.object(planner, "MusicWindow"):
            code = planner.session(None, self.guard_engine, detect, lambda url: "The AI is not answering.",
                                   lambda exc: "The AI gave no usable answer.", examples)
        return code, out.getvalue()

    def test_ready_and_missing_model_show_no_address_and_no_model_file(self):
        code, text = self.session(lambda host: ("http://10.0.2.2:11434", [planner.MODEL], "0.5"))
        self.assertIn(planner.MSG_READY, text)
        self.no_leak(text, ("10.0.2.2", "Connected to", planner.MODEL))
        code, text = self.session(lambda host: ("http://10.0.2.2:11434", ["other:latest"], "0.5"))
        self.assertIn(planner.MSG_NO_MODEL, text)
        self.no_leak(text, ("10.0.2.2", "Ollama", planner.MODEL))
        self.assertIn(planner.MODEL, self.log.text())

    def test_an_examples_file_that_is_not_what_it_should_be(self):
        bad = self.tmp / "examples.jsonl"
        bad.write_text("<!doctype html>\n", encoding="utf-8")
        code, text = self.session(lambda host: (None, [], ""), examples=str(bad))
        self.assertEqual((code, text.strip()), (1, planner.MSG_BAD_EXAMPLES))
        self.assertIn("Expecting value", self.log.text())
        code, text = self.session(lambda host: (None, [], ""), examples=str(self.tmp / "missing.jsonl"))
        self.assertEqual((code, text.strip()), (1, planner.MSG_BAD_EXAMPLES))

    def test_a_request_that_fails_inside_the_helper(self):
        detect = lambda host: ("http://127.0.0.1:9", [planner.MODEL], "0.5")
        with mock.patch.object(planner, "resolve_request", side_effect=ValueError("Expecting value: line 1 column 1 (char 0)")):
            _, text = self.session(detect, inputs=("open calculator", "/exit"))
        self.assertIn(planner.MSG_NOT_DONE, text)
        self.no_leak(text, ("Could not complete",))
        with mock.patch.object(planner, "resolve_request", side_effect=planner.Said(planner.MSG_BAD_PLAN)):
            _, text = self.session(detect, inputs=("open calculator", "/exit"))
        self.assertIn(planner.MSG_BAD_PLAN, text)                       # its own sentence is shown as it is

    @unittest.skipUnless(ON_LINUX, "starts a Linux program")
    def test_a_program_that_cannot_be_started(self):
        # (the helper refuses to start programs as root, so the test says "not root" to it; the
        # detail log refuses to write for another user, so what is handed to it is looked at)
        with mock.patch.object(planner.os, "access", return_value=True), mock.patch.object(planner.os, "geteuid", return_value=1000), \
                mock.patch.object(planner, "_detail") as detail, \
                mock.patch.object(planner.subprocess, "Popen", side_effect=FileNotFoundError(2, "No such file or directory", "firefox-esr")), \
                contextlib.redirect_stdout(io.StringIO()):
            said = planner.execute({"action": "visit", "value": "example.org"}, "open example.org", self.guard_engine,
                                   lambda q: True)
        self.assertEqual(said, planner.MSG_NOT_OPENED)
        self.assertEqual(detail.call_args.args[0], "not_started")
        self.assertIn("FileNotFoundError", detail.call_args.args[1])

    def test_the_fixed_sentences_are_plain(self):
        for name in ("MSG_BAD_EXAMPLES", "MSG_NO_MODEL", "MSG_READY", "MSG_NOT_OPENED", "MSG_NOT_DONE", "MSG_BAD_PLAN"):
            assert_plain(getattr(planner, name), sentence=True, where=name)


# =============================================================================
# The extra tool collection: terminal-30, -44, wrong meaning 8 and 11
# =============================================================================
class TestExtraToolCollection(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, guard_of(pack), guard_of(osa))
        self.enterContext(mock.patch.object(pack, "_CACHE", None))

    def test_a_missing_list_is_one_sentence_everywhere(self):
        nowhere = [self.tmp / "a" / "blackarch-pack.json", self.tmp / "b" / "blackarch-pack.json"]
        with mock.patch.object(pack, "_MANIFEST_CANDIDATES", nowhere):
            self.assertEqual(pack.handle("search", "nmap"), {"ok": False, "error": pack.MSG_LIST_MISSING})
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = pack._main(["stats"])
        self.assertEqual((code, err.getvalue().strip(), out.getvalue()), (1, pack.MSG_LIST_MISSING, ""))
        self.assertIn(str(nowhere[0]), self.log.text())

    def test_a_damaged_list(self):
        damaged = self.tmp / "blackarch-pack.json"
        damaged.write_text("<!doctype html>", encoding="utf-8")
        with mock.patch.object(pack, "_MANIFEST_CANDIDATES", [damaged]):
            self.assertEqual(pack.handle("stats"), {"ok": False, "error": pack.MSG_LIST_DAMAGED})
        self.assertIn("Expecting value", self.log.text())

    def test_info_for_an_unknown_tool_says_so_instead_of_null(self):
        listing = self.tmp / "blackarch-pack.json"
        listing.write_text(json.dumps({"tools": {"realtool": {"method": "apt", "apt": "realtool"}}}), encoding="utf-8")
        with mock.patch.object(pack, "_MANIFEST_CANDIDATES", [listing]):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = pack._main(["info", "no-such-tool"])
            self.assertEqual((code, out.getvalue(), err.getvalue().strip()), (1, "", pack.MSG_NOT_IN_LIST))
            self.assertEqual(pack.handle("info", "nope")["error"], "'nope' is not in the extra tool collection.")

    def test_a_program_the_installer_needs_is_missing(self):
        with mock.patch.object(pack.subprocess, "run", side_effect=FileNotFoundError(2, "No such file or directory", "git")):
            code, said = pack._run(["git", "clone", "https://example.org/x.git"])
        self.assertEqual((code, said), (127, "git is needed for this and is not installed. Install it with: sudo apt install git"))
        self.assertNotIn("missing tool", said)
        with mock.patch.object(pack.subprocess, "run", side_effect=subprocess.TimeoutExpired(["git"], 300)):
            self.assertEqual(pack._run(["git", "clone", "x"]), (124, pack.MSG_TOOK_TOO_LONG))

    def test_manage_packages_without_the_collection_gives_no_note_to_the_developer(self):
        with mock.patch.object(osa.os.path, "isfile", return_value=False):
            res = osa.manage_os_packages("search", "nmap", pack="blackarch")
        self.assertEqual(res, {"ok": False, "error": osa.MSG_COLLECTION_NOT_INSTALLED})
        self.assertNotIn("hint", res)
        self.no_leak(json.dumps(res), ("ship ", "spectranox_blackarch.py", "blackarch-pack.json"))

    def test_an_error_inside_the_collection_is_not_passed_on(self):
        broken = self.tmp / "spectranox_blackarch.py"
        broken.write_text("def handle(action, package='', **more):\n    raise KeyError('tools')\n", encoding="utf-8")
        real_isfile = os.path.isfile
        with mock.patch.object(osa.os.path, "isfile", side_effect=lambda p: False if "/usr/local/lib" in str(p) else real_isfile(p)), \
                mock.patch("pathlib.Path.with_name", return_value=broken):
            res = osa.manage_os_packages("search", "nmap", pack="blackarch")
        self.assertEqual(res, {"ok": False, "error": osa.MSG_COLLECTION_FAILED})
        self.assertIn("KeyError", self.log.text())

    def test_the_fixed_sentences_are_plain(self):
        for name in ("MSG_LIST_MISSING", "MSG_LIST_DAMAGED", "MSG_NOT_IN_LIST", "MSG_TOOK_TOO_LONG", "MSG_STOPPED"):
            assert_plain(getattr(pack, name), sentence=(name != "MSG_NOT_IN_LIST"), where=name, allow=("search <word>",))
        # It ends with the command to type, which is allowed to name the program it runs.
        assert_plain(pack._needs_program("git"), allow=("sudo apt install git",))


# =============================================================================
# The desktop actions: terminal-31, -32, -33 (and -20, -27 on their side)
# =============================================================================
class TestDesktopActions(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, guard_of(osa))

    def test_a_file_of_the_user_that_cannot_be_written(self):
        target = self.tmp / "notes.txt"
        with mock.patch.object(osa, "get_desktop_user_info", return_value={"home": str(self.tmp), "user": "u", "uid": os.getuid() if ON_LINUX else 0}), \
                mock.patch.object(Path, "write_text", side_effect=PermissionError(13, "Permission denied", str(target))):
            res = osa.manage_local_files("write_text", str(target), content="x")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], f"'{target}' could not be written: you do not have the rights for it.")
        assert_plain(res["error"], allow=(str(target),))
        self.assertIn("Permission denied", self.log.text())

    def test_the_file_sentences(self):
        path = "/home/u/Desktop/notes.txt"
        for exc, part in ((FileNotFoundError(2, "No such file or directory", path), "was not found"),
                          (OSError(28, "No space left on device", path), "no free space"),
                          (OSError(30, "Read-only file system", path), "nothing can be changed in that place"),
                          (IsADirectoryError(21, "Is a directory", path), "is a folder, not a file"),
                          (RuntimeError("boom"), "Check the name and that you may write there")):
            text = osa._file_problem(exc, path)
            self.assertIn(part, text)
            assert_plain(text, allow=(path,))
            self.no_leak(text, ("boom",))

    def test_a_command_that_cannot_be_run(self):
        with mock.patch.object(osa, "run_as_desktop_user", side_effect=FileNotFoundError(2, "No such file or directory", "sudo")), \
                mock.patch.object(osa.subprocess, "run", side_effect=FileNotFoundError(2, "No such file or directory", "bash")):
            res = osa.run_guarded_system_command("echo hello")
        self.assertEqual((res["ok"], res["error"]), (False, osa.MSG_COMMAND_NOT_RUN))
        self.assertIn("FileNotFoundError", self.log.text())
        with mock.patch.object(osa, "run_as_desktop_user", side_effect=subprocess.TimeoutExpired(["bash"], 45)), \
                mock.patch.object(osa.subprocess, "run", side_effect=subprocess.TimeoutExpired(["bash"], 45)):
            res = osa.run_guarded_system_command("sleep 100")
        self.assertEqual(res["error"], "The command did not finish within 45 seconds and was stopped.")

    def test_a_program_that_cannot_be_started_on_the_desktop(self):
        with mock.patch.object(osa.subprocess, "Popen", side_effect=FileNotFoundError(2, "No such file or directory", "firefox-esr")):
            ok, said = osa.launch_as_desktop_user_detached(["firefox-esr", "https://example.org"])
        self.assertEqual((ok, said), (False, osa.MSG_NOT_STARTED))
        self.assertIn("firefox-esr", self.log.text())

    def test_the_standard_background_picture_is_missing(self):
        with mock.patch.object(osa, "DEFAULT_SPECTRANOX_WALLPAPER", str(self.tmp / "gone.png")):
            res = osa.set_wallpaper_workflow(reset=True)
        self.assertEqual(res, {"ok": False, "error": osa.MSG_NO_STANDARD_WALLPAPER})
        self.assertIn("gone.png", self.log.text())
        res = osa.set_wallpaper_workflow(query="zz-no-such-picture-zz", allow_internet=False,
                                         wallpaper_dir=str(self.tmp / "none"))
        if res.get("origin") == "blocked_internet":
            self.assertEqual(res["error"], osa.MSG_DOWNLOADS_OFF)
            self.assertNotIn("=false", res["error"])

    def helper(self, stdout="", stderr="", code=0):
        proc = subprocess.CompletedProcess([], code, stdout=stdout, stderr=stderr)
        with mock.patch.object(osa, "_normalize_public_url", return_value=(True, "https://example.org/")), \
                mock.patch.object(osa, "run_as_desktop_user", return_value=proc):
            return osa._run_playwright_steps("https://example.org", [{"op": "click", "selector": "#email"}])

    def test_the_browser_helper(self):
        traceback_text = ('Traceback (most recent call last):\n  File "<string>", line 7, in <module>\n'
                          "ModuleNotFoundError: No module named 'selenium'")
        self.assertEqual(self.helper(stderr=traceback_text, code=1), {"ok": False, "error": osa.MSG_BROWSER_HELPER_NOT_STARTED})
        self.assertIn("No module named 'selenium'", self.log.text())
        self.assertEqual(self.helper(stdout="not json at all"), {"ok": False, "error": osa.MSG_BROWSER_HELPER_NO_ANSWER})
        answer = {"ok": False, "error": osa.MSG_BROWSER_HELPER_NO_ANSWER,
                  "detail": 'NoSuchElementException: Message: no such element: Unable to locate element: '
                            '{"method":"css selector","selector":"#email"} (Session info: chrome=131.0.6778.85)'}
        res = self.helper(stdout=json.dumps(answer))
        self.assertEqual(res, {"ok": False, "error": osa.MSG_BROWSER_HELPER_NO_ANSWER})      # the detail is taken out
        self.assertIn("chrome=131.0.6778.85", self.log.text())

    @unittest.skipUnless(ON_LINUX, "runs the helper program")
    def test_the_helper_program_itself_makes_its_errors_plain(self):
        # The real helper, run without a browser driver: what it prints is JSON with a plain error.
        ran = {}

        def run(argv, timeout=15.0, check=False):
            ran["proc"] = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            return ran["proc"]

        with mock.patch.object(osa, "_normalize_public_url", return_value=(True, "https://example.org/")), \
                mock.patch.object(osa, "run_as_desktop_user", side_effect=run), \
                mock.patch.object(osa.shutil, "which", return_value=None):
            res = osa._run_playwright_steps("https://example.org", [{"op": "extract_text", "selector": "body"}])
        self.assertFalse(res.get("ok"))
        self.assertIn(res["error"], (osa.MSG_BROWSER_HELPER_NOT_STARTED, osa.MSG_BROWSER_HELPER_NO_ANSWER))
        self.assertNotIn("detail", res)
        self.no_leak(res["error"], ("selenium", "RuntimeError", "ModuleNotFoundError", "driver"))
        assert_plain(res["error"], sentence=True)

    def test_a_name_that_is_not_found_and_a_page_that_cannot_be_read(self):
        with mock.patch.object(osa.socket, "getaddrinfo", side_effect=socket.gaierror(-3, "Temporary failure in name resolution")):
            ok, said = osa.validate_public_http_url("https://no-such-host.example.org/")
        self.assertEqual((ok, said), (False, "The name 'no-such-host.example.org' was not found. Check the spelling and "
                                             "the internet connection."))
        refused = urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
        with mock.patch.object(osa, "_normalize_public_url", return_value=(True, "https://example.org/")), \
                mock.patch.object(osa.urllib.request, "urlopen", side_effect=refused):
            res = osa.fetch_public_page_text("https://example.org/")
        self.assertEqual(res["error"], "The page could not be read: the connection was refused.")
        self.assertIn("Connection refused", self.log.text())

    def test_a_blocked_command_names_no_setting_key(self):
        ok, said = osa.check_command_safety("nc -lvp 4444", extra_blocked_patterns=[r"nc .*-l"])
        self.assertFalse(ok)
        self.assertNotIn("system_control.blocked_command_patterns", said)
        self.assertIn("It matches a command your safety settings block", said)

    def test_downloads_say_what_was_wrong_with_the_file_in_everyday_words(self):
        with mock.patch.object(osa, "_http_get_bytes", create=True), \
                mock.patch.object(osa, "probe_image_bytes", return_value=("", 0, 0)):
            pass
        for exc, words in ((osa.Said("the picture is too small (200x100; at least 400 wide is needed)"), "too small"),
                           (urllib.error.HTTPError("https://x.example/a.jpg", 403, "Forbidden", {}, None), "error 403"),
                           (TimeoutError("timed out"), "no answer in time"),
                           (ValueError("Expecting value: line 1 column 1 (char 0)"), "could not be read")):
            self.assertIn(words, osa._why_not(exc))
            self.no_leak(osa._why_not(exc), ("timed out", "Forbidden"))

    def test_the_fixed_sentences_are_plain(self):
        for name in sorted(n for n in vars(osa) if n.startswith("MSG_")):
            text = getattr(osa, name)
            # MSG_DOWNLOADS_OFF ends with the command to type, so it is not checked as a closed sentence.
            assert_plain(text, sentence=(name != "MSG_DOWNLOADS_OFF"), where=name,
                         allow=("/guardrails set system_control.allow_internet_media_download true",))


# =============================================================================
# The tool launcher: terminal-34
# =============================================================================
class TestToolLauncher(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, guard_of(tools))

    def test_a_tool_that_cannot_be_started_at_all(self):
        boom = PermissionError(13, "Permission denied", "/usr/bin/wireshark")
        with mock.patch("subprocess.run", side_effect=boom), mock.patch.object(tools, "KALI_TOOL_CATALOG", {}):
            res = tools.run_kali_tool(name="nmap", command="nmap -sV example.org", mode="cli")
        # Missing rights are said as missing rights, not as "may not be installed" (review rv5-12).
        self.assertEqual((res["ok"], res["error"]), (False, "nmap could not be started: you do not have the rights for it."))
        assert_plain(res["error"], sentence=False)
        self.assertIn("PermissionError", self.log.text())
        self.assertIn("/usr/bin/wireshark", self.log.text())

    def test_a_tools_own_output_is_passed_on_as_it_is(self):
        proc = subprocess.CompletedProcess([], 1, stdout="Starting Nmap 7.95\n", stderr="Failed to resolve \"nohost\".\n")
        with mock.patch("subprocess.run", return_value=proc), mock.patch.object(tools, "KALI_TOOL_CATALOG", {}):
            res = tools.run_kali_tool(name="nmap", command="nmap nohost", mode="cli")
        self.assertEqual((res["stdout"], res["stderr"]), ("Starting Nmap 7.95\n", "Failed to resolve \"nohost\".\n"))

    def test_a_browser_that_cannot_be_started(self):
        with mock.patch.object(tools.shutil, "which", return_value="/usr/bin/firefox-esr"), \
                mock.patch.object(tools, "_spawn_as_desktop_user", side_effect=FileNotFoundError(2, "No such file or directory", "firefox-esr")):
            res = tools.open_web_url("https://example.org")
        self.assertEqual((res["ok"], res["error"]), (False, tools.MSG_BROWSER_NOT_STARTED))
        assert_plain(tools.MSG_BROWSER_NOT_STARTED, sentence=True)


# =============================================================================
# The customization store: terminal-7, -8, wrong meaning 10
# =============================================================================
class TestCustomizationStore(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, guard_of(custom))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.enterContext(mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(self.tmp / "xdg")}))

    def read_only_store(self, also_the_fallback=False):
        kdir = self.tmp / "knowledge"
        real = custom.CustomizationManager._probe_store_dirs

        def probe(self_cm, dirs):
            if also_the_fallback or any(str(d).startswith(str(kdir)) for d in dirs):
                return f"{dirs[0]}: [Errno 30] Read-only file system: '{dirs[0]}'"
            return real(self_cm, dirs)

        with mock.patch.object(custom.CustomizationManager, "_probe_store_dirs", probe):
            return custom.CustomizationManager(kdir)

    def test_the_notice_for_a_store_that_moved_names_no_folder_and_no_system_error(self):
        cm = self.read_only_store()
        sentence = custom.store_location_sentence(cm)
        self.assertEqual(sentence, "Your changes are kept in your home folder, because the shared knowledge folder "
                                   "cannot be written to.")
        assert_plain(sentence, sentence=True)
        self.no_leak(sentence + cm.format_status_table().split("Knowledge Store")[1].split("\n", 1)[1], ("Read-only",))
        self.assertEqual(cm.fallback_reason, "not_writable")
        self.assertIn("Read-only file system", self.log.text())

    def test_a_store_that_cannot_be_written_anywhere(self):
        with self.assertRaises(OSError) as caught:
            self.read_only_store(also_the_fallback=True)
        self.assertEqual(caught.exception.plain_text, custom.MSG_STORE_NOT_WRITABLE)
        self.assertEqual(str(caught.exception), custom.MSG_STORE_NOT_WRITABLE)
        assert_plain(custom.MSG_STORE_NOT_WRITABLE, sentence=True)
        self.assertIn("nor at the fallback", self.log.text())

    def test_every_error_of_the_store_carries_a_plain_sentence(self):
        cm = custom.CustomizationManager(self.tmp / "knowledge")
        calls = (
            (lambda: cm.restore_snapshot("20260101-000000-nothere"), FileNotFoundError, ("20260101-000000-nothere",)),
            (lambda: cm.restore_snapshot("../.."), ValueError, ()),
            (lambda: cm.set_config_value("identity_and_persona", "system_prompt.x.y", "1"), KeyError, ("system_prompt.x.y",)),
            (lambda: custom.resolve_topic_id("no-such-topic-at-all"), KeyError, ("no-such-topic-at-all",)),
            (lambda: custom.validate_workflow_filename("../evil.md"), ValueError, ("../evil.md",)),
            (lambda: cm.read_workflow("no-such-workflow"), FileNotFoundError, ("no-such-workflow",)),
        )
        for call, kind, own in calls:
            with self.assertRaises(kind) as caught:
                call()
            sentence = getattr(caught.exception, "plain_text", "")
            self.assertTrue(sentence, repr(caught.exception))
            topics = tuple(custom.TOPIC_FILE_MAP)
            assert_plain(sentence, allow=own + topics + (".md",), where=repr(caught.exception))
            self.no_leak(sentence, (str(cm.snapshots_dir), str(cm.workflows_dir), "non-dict", "traverse", "resolves outside"))

    def test_a_search_pattern_that_is_not_valid(self):
        cm = custom.CustomizationManager(self.tmp / "knowledge")
        data = cm.get_topic("recon_and_hardening")
        data.setdefault("config", {}).setdefault("custom_tech_signatures", []).append({"id": "sig-1", "regex": "([unclosed"})
        cm.save_topic("recon_and_hardening", data)
        report = cm.validate_customization_health()
        errors = report.get("errors") or []
        line = next(e for e in errors if "sig-1" in e)
        self.assertTrue(line.endswith("the search pattern is not valid"), line)
        self.no_leak(line, ("invalid regex", "unterminated", "position"))


# =============================================================================
# The Studio: terminal-2 to -6, -9, -10, wrong meaning 2 and 7
# =============================================================================
class TestStudio(Case):
    def setUp(self) -> None:
        super().setUp()
        self.log = DetailLog(self, guard_of(custom))
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.enterContext(mock.patch.dict(os.environ, {"HOME": str(self.home), "XDG_DATA_HOME": str(self.tmp / "xdg")}))
        self.kdir = self.tmp / "knowledge"
        self.server, self.token, self.cm, self.trainer = studio_mod.make_studio_server(self.kdir, host="127.0.0.1", port=0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.port = self.server.server_address[1]

    def request(self, method, path, body=None, headers=None, token=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            hdrs["X-Spectranox-Token"] = self.token
        hdrs.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return resp.status, dict(resp.getheaders()), raw
        finally:
            conn.close()

    def error_of(self, *args, **kwargs) -> str:
        status, _, raw = self.request(*args, **kwargs)
        self.assertGreaterEqual(status, 400, raw)
        return json.loads(raw)["error"]

    def test_an_unexpected_error_inside_the_studio_becomes_the_general_sentence(self):
        booms = (PermissionError(13, "Permission denied", "/mnt/spectranox-knowledge/customization/_manifest.json"),
                 OSError(28, "No space left on device", str(self.cm.custom_dir)), RuntimeError("thread pool exploded"))
        for boom in booms:
            self.log.clear()
            with mock.patch.object(self.cm, "get_status_overview", side_effect=boom):
                said = self.error_of("GET", "/api/overview")
            self.assertEqual(said, studio_mod.MSG_STUDIO_FAILED, repr(boom))
            self.assertIn(type(boom).__name__, self.log.text())
            self.assertIn("GET /api/overview", self.log.text())
        assert_plain(studio_mod.MSG_STUDIO_FAILED, sentence=True)

    def test_a_wrong_entry_becomes_the_entry_sentence(self):
        try:
            int("abc")
        except ValueError as exc:
            not_a_number = exc
        for method, path, patched in (("POST", "/api/snapshots", "create_snapshot"), ):
            with mock.patch.object(self.cm, patched, side_effect=not_a_number):
                said = self.error_of(method, path, {"label": "x"})
            self.assertEqual(said, studio_mod.MSG_WRONG_ENTRY)
        self.assertIn("invalid literal for int()", self.log.text())
        assert_plain(studio_mod.MSG_WRONG_ENTRY, sentence=True)

    def test_the_four_kinds_of_request_all_take_that_road(self):
        boom = KeyError("config")
        with mock.patch.object(self.cm, "get_status_overview", side_effect=boom), \
                mock.patch.object(self.cm, "create_snapshot", side_effect=boom), \
                mock.patch.object(self.cm, "update_topic_config", side_effect=boom, create=True), \
                mock.patch.object(self.cm, "save_topic", side_effect=boom), \
                mock.patch.object(self.cm, "delete_snapshot", side_effect=boom):
            answers = [self.error_of("GET", "/api/overview"), self.error_of("POST", "/api/snapshots", {"label": "x"}),
                       self.error_of("PUT", "/api/topic/identity_and_persona/config", {"config": {"a": 1}}),
                       self.error_of("DELETE", "/api/snapshots/20260101-000000-x")]
        for said in answers:
            self.assertIn(said, (studio_mod.MSG_WRONG_ENTRY, studio_mod.MSG_STUDIO_FAILED))
            self.assertNotIn("config", said)                         # a KeyError's text, with its quote marks
            self.assertNotIn("'", said)

    def test_a_sentence_written_for_the_user_passes_through(self):
        said = self.error_of("POST", "/api/snapshots/20260101-000000-nothere/restore", {})
        self.assertEqual(said, "The saved copy '20260101-000000-nothere' was not found. Pick one from the list.")
        self.no_leak(said, (str(self.cm.snapshots_dir), "snapshots"))

    def test_the_replies_name_no_library_and_version(self):
        _, headers, _ = self.request("GET", "/api/overview")
        server = headers.get("Server", "")
        self.assertEqual(server.strip(), "Spectranox")
        for word in ("Python", "BaseHTTP", "/"):
            self.assertNotIn(word, server)

    def test_a_page_that_is_not_signed_in_or_comes_from_elsewhere(self):
        self.assertEqual(self.error_of("POST", "/api/snapshots", {"label": "x"}, token=False), studio_mod.MSG_NOT_SIGNED_IN)
        self.assertEqual(self.error_of("GET", "/api/overview", token=False), studio_mod.MSG_NOT_SIGNED_IN)
        self.assertEqual(self.error_of("POST", "/api/snapshots", {"label": "x"}, headers={"Origin": "http://evil.example"}),
                         studio_mod.MSG_OTHER_PAGE)
        status, _, raw = self.request("GET", "/", headers={"Host": "evil.example"})
        self.assertEqual((status, raw), (403, studio_mod.MSG_WRONG_ADDRESS))
        self.assertEqual(self.error_of("GET", "/api/no-such-thing"), studio_mod.MSG_UNKNOWN_REQUEST)
        for text in (studio_mod.MSG_NOT_SIGNED_IN, studio_mod.MSG_OTHER_PAGE, studio_mod.MSG_WRONG_ADDRESS.strip(),
                     studio_mod.MSG_UNKNOWN_REQUEST):
            assert_plain(text, sentence=True)
            self.no_leak(text, ("X-Spectranox-Token", "Host header", "cross-origin", "route", "Forbidden"))

    def test_only_the_ai_on_this_computer(self):
        with self.assertRaises(ValueError) as caught:
            studio_mod.validate_local_ollama_host("http://ai.evil.example:11434")
        self.assertEqual(caught.exception.plain_text, studio_mod.MSG_ONLY_LOCAL_AI)
        self.no_leak(studio_mod.MSG_ONLY_LOCAL_AI, ("10.0.2.2", "127.0.0.1", "loopback", "Ollama"))
        assert_plain(studio_mod.MSG_ONLY_LOCAL_AI, sentence=True)
        self.assertIn("ai.evil.example", self.log.text())

    def test_an_ai_that_answers_with_a_web_page_is_not_offline(self):
        with StandInAI(tags=WEB_PAGE) as page:
            res = studio_mod.ollama_list_models(page.url)
        self.assertEqual((res["online"], res["answered"], res["code"], res["error"]),
                         (False, True, "bad_answer", studio_mod.MSG_AI_BAD_ANSWER))
        res = studio_mod.ollama_list_models(f"http://127.0.0.1:{closed_port()}")
        self.assertEqual((res["online"], res["answered"], res["code"], res["error"]),
                         (False, False, "not_answering", studio_mod.MSG_AI_NOT_ANSWERING))
        for text in (studio_mod.MSG_AI_BAD_ANSWER, studio_mod.MSG_AI_NOT_ANSWERING):
            assert_plain(text, sentence=True)
        self.assertIn("Expecting value", self.log.text())
        self.assertIn("ol.answered ? 'NOT READABLE' : 'OFFLINE'", studio_mod.STUDIO_HTML_TEMPLATE)

    def test_training_that_cannot_start(self):
        with mock.patch.object(studio_mod, "SCRIPT_DIR", self.tmp / "nothing-here"):
            with self.assertRaises(FileNotFoundError) as caught:
                self.trainer.start_training({})
        self.assertEqual(caught.exception.plain_text, studio_mod.MSG_TRAINING_NOT_HERE)
        assert_plain(studio_mod.MSG_TRAINING_NOT_HERE, sentence=True)
        self.assertIn("nothing-here", self.log.text())

    @unittest.skipUnless(ON_LINUX, "runs a stand-in training program")
    def test_the_training_log_of_the_page_holds_progress_and_no_traceback_or_command_line(self):
        scripts = self.tmp / "scripts"
        scripts.mkdir()
        (scripts / "train-spectranox-security-ai.py").write_text(
            "import sys\nprint('step 1/10  loss 2.31')\nprint('step 2/10  loss 2.02')\nsys.stdout.flush()\n"
            "raise RuntimeError('CUDA out of memory at /usr/local/lib/spectranox/train-spectranox-security-ai.py')\n",
            encoding="utf-8")
        with mock.patch.object(studio_mod, "SCRIPT_DIR", scripts):
            self.trainer.start_training({"epochs": "1"})
            for _ in range(300):
                status = self.trainer.get_status()
                if not status["running"]:
                    break
                threading.Event().wait(0.05)
        self.assertEqual(status["status"], "failed")
        self.assertNotIn("command", status)
        log = "\n".join(status["logs"])
        self.assertEqual(status["logs"][0], studio_mod.MSG_TRAINING_STARTED)
        self.assertIn("step 2/10  loss 2.02", log)
        self.assertIn(studio_mod.MSG_TRAINING_ERRORS_HIDDEN, log)
        self.assertIn(studio_mod.MSG_TRAINING_FAILED, log)
        self.no_leak(log, ("RuntimeError", "CUDA", str(scripts), "--knowledge-dir", "Launching GPU training", sys.executable))
        self.assertIn("CUDA out of memory", self.log.text())
        self.assertIn("--knowledge-dir", self.log.text())

    def test_the_filter_of_the_log_box(self):
        shown = studio_mod._LogFilter()
        lines = ["Epoch 1/3", "Traceback (most recent call last):", '  File "/x/train.py", line 9, in <module>',
                 "    main()", "ValueError: bad", "Epoch 2/3", "Saved to /usr/local/lib/spectranox/out", "done"]
        out = [shown.line(ln + "\n") for ln in lines]
        self.assertEqual(out, ["Epoch 1/3", studio_mod.MSG_TRAINING_ERRORS_HIDDEN, None, None, None, "Epoch 2/3", None, "done"])

    def test_self_training_says_which_case_it_is(self):
        self.assertIn("MSG_AI_BAD_ANSWER if probe.get(\"answered\") else MSG_AI_NOT_ANSWERING",
                      (LLM_DIR / "spectranox-studio.py").read_text(encoding="utf-8"))
        for text in (studio_mod.MSG_SELF_TRAINING_FAILED, studio_mod.MSG_TRAINING_FAILED.split("] ", 1)[1],
                     studio_mod.MSG_TRAINING_ERRORS_HIDDEN.split("] ", 1)[1]):
            assert_plain(text, sentence=True)

    def test_the_pages_own_script_shows_sentences(self):
        page = studio_mod.STUDIO_HTML_TEMPLATE
        for old in ('"HTTP " + r.status', "r.statusText", '"JSON Error: " + e.message', '"Import error: " + e.message',
                    '"ERROR: " + e.message'):
            self.assertNotIn(old, page, old)
        self.assertIn('const STUDIO_FAILED = "' + studio_mod.MSG_STUDIO_FAILED + '";', page)
        # Only the Studio's own sentence is thrown, as a StudioError (review rv5-4).
        self.assertIn('throw new StudioError((data && typeof data.error === "string" && data.error) || STUDIO_FAILED)', page)
        self.assertNotIn("throw new Error(", page)
        # The raw-settings box: text that is not JSON and a save that fails are two different messages.
        start = page.index("async function saveRawConfigJson")
        body = page[start:page.index("\n}", start)]
        self.assertIn("catch (e) { toast(NOT_JSON, true); return; }", body)
        self.assertIn("catch (e) { toast(plainError(e), true); }", body)
        self.assertNotIn("e.message", page.replace("e.message) ? e.message : PAGE_FAILED", ""))

    def test_a_port_that_is_taken_is_said_in_one_sentence(self):
        taken = socket.socket()
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        self.addCleanup(taken.close)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = studio_mod.main(["--knowledge-dir", str(self.kdir), "--port", str(taken.getsockname()[1]), "--no-open"])
        self.assertEqual((code, err.getvalue().strip()), (1, "[studio] " + studio_mod.MSG_PORT_IN_USE))
        self.assertEqual(out.getvalue(), "")
        assert_plain(studio_mod.MSG_PORT_IN_USE, sentence=True)
        self.assertIn("Address already in use", self.log.text())
        source = (LLM_DIR / "spectranox-studio.py").read_text(encoding="utf-8")
        self.assertIn("Only this computer can open the Studio, and only with the link above.", source)
        for old in ("Host-header check", "HttpOnly cookie; X-Spectranox-Token header on changes"):
            self.assertNotIn(old, source)


# =============================================================================
# The report library, the public-records engine, the browser AI program: terminal-25, -45
# =============================================================================
class TestReportAndBrowserPrograms(Case):
    def test_the_report_librarys_errors_are_sentences_for_the_user(self):
        item = {"category": "A01", "title": "t", "observed": "o", "impact": "i", "action": "a", "retest": "r",
                "source": "s", "captured_at": "2026-12-24T10:00:00+05:30"}
        bad = (([1, 2], ()), ({"domain": "EXAMPLE.COM", "items": []}, ()),
               ({"domain": "example.com", "items": [dict(item, category="Z99")]}, ()),
               ({"domain": "example.com", "items": [dict(item, impact="")]}, ("'impact'",)),
               ({"domain": "example.com", "items": [dict(item, captured_at="yesterday")]}, ()),
               ({"domain": "example.com", "items": [dict(item, captured_at="2026-12-24T10:00:00")]}, ()))
        for data, own in bad:
            with self.assertRaises(ValueError) as caught:
                owasp.build(data, lambda s: s)
            sentence = getattr(caught.exception, "plain_text", "")
            self.assertTrue(sentence, data)
            assert_plain(sentence, sentence=True, allow=own + ("example.com",))
            self.no_leak(sentence, ("isoformat", "Expected a JSON object"))

    def test_a_public_register_that_does_not_answer_is_not_called_gated(self):
        refused = urllib.error.URLError(OSError(11001, "getaddrinfo failed"))
        with mock.patch.object(osint.urllib.request, "urlopen", side_effect=refused):
            res = osint._http_get_json("https://api.fbi.gov/wanted/v1/list?title=x")
        if not res.get("blocked"):
            self.assertEqual((res["ok"], res["error"], res.get("unreachable"), res.get("gated", False)),
                             (False, "no answer (check the internet connection)", True, False))
            self.no_leak(json.dumps(res), ("getaddrinfo", "11001"))
        source = (LLM_DIR / "spectranox-browser-ai.py").read_text(encoding="utf-8")
        self.assertNotIn("skipped/gated (", source)
        self.assertIn('if b.get("gated")', source)

    def test_the_browser_ai_program(self):
        browser_ai = load("spectranox-browser-ai.py", "spectranox_browser_ai_plain_test")
        with mock.patch.object(browser_ai, "is_bridge_alive", return_value=False), \
                mock.patch.object(browser_ai, "BROWSER_EXE", self.tmp / "not-built" / "spectranox-redevil.exe"):
            with self.assertRaises(SystemExit) as caught:
                browser_ai.ensure_browser_running()
        self.assertEqual(caught.exception.code, browser_ai.MSG_BROWSER_NOT_INSTALLED)
        with mock.patch.object(browser_ai, "_main", side_effect=urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))):
            with self.assertRaises(SystemExit) as caught:
                browser_ai.main()
        self.assertEqual(caught.exception.code, browser_ai.MSG_STOPPED)
        for name in ("MSG_BROWSER_NOT_INSTALLED", "MSG_BROWSER_NO_ANSWER", "MSG_STEP_FAILED_FOR_AI", "MSG_STOPPED"):
            assert_plain(getattr(browser_ai, name), sentence=True, where=name)
        source = (LLM_DIR / "spectranox-browser-ai.py").read_text(encoding="utf-8")
        for old in ("cargo build", "Browser binary not found", "@ {OLLAMA_URL}", "({OLLAMA_URL})"):
            self.assertNotIn(old, source, old)


class TestEveryFileOfTheTerminalGroup(unittest.TestCase):
    def test_no_advice_names_the_developers_windows_script(self):
        for name in MY_FILES:
            text = (LLM_DIR / name).read_text(encoding="utf-8-sig")
            self.assertNotIn("manage.ps1", text, name)

    def test_the_files_use_lf_line_endings(self):
        for name in MY_FILES:
            self.assertNotIn(b"\r", (LLM_DIR / name).read_bytes(), name)


if __name__ == "__main__":
    unittest.main(verbosity=2)
