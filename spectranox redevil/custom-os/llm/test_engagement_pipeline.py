"""Tests for the autonomous engagement pipeline (recon -> enum -> candidates ->
HUMAN CHECKPOINT -> verification) in spectranox-cli.py.

The safety-critical promises under test:
  * actions are classified conservatively — anything unrecognized is 'exploit';
  * an exploit-class action is NEVER run before the human checkpoint;
  * the checkpoint gate is independent of --yes: with no operator reachable,
    nothing is verified (exploits never fire unattended);
  * the no-proof-no-finding rule: a finding is CONFIRMED only on real, new proof.
"""
from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))


def _load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load_mod("spectranox_cli_engage", "spectranox-cli.py")


class TestActionClassifier(unittest.TestCase):
    def test_passive_reads(self):
        for tc in (
            {"tool": "run_system_command", "command": "curl -sS -i http://t.local/"},
            {"tool": "run_spectranox_tool", "name": "whatweb", "command": "whatweb http://t.local"},
            {"tool": "run_system_command", "command": "curl http://t.local/robots.txt"},
            {"tool": "web_browser", "action": "automate_page", "steps": [{"op": "extract_forms"}, {"op": "extract_text", "selector": "body"}]},
            {"tool": "full_recon_scan", "target": "t.local"},
        ):
            self.assertEqual(cli._engage_classify(tc), "passive", tc)

    def test_active_enumeration(self):
        for tc in (
            {"tool": "run_spectranox_tool", "name": "gobuster", "command": "gobuster dir -u http://t.local -w w.txt"},
            {"tool": "run_spectranox_tool", "name": "nmap", "command": "nmap -sV t.local"},
            {"tool": "run_system_command", "command": "nikto -h http://t.local"},
            {"tool": "run_system_command", "command": "ffuf -u http://t.local/FUZZ -w w.txt"},
        ):
            self.assertEqual(cli._engage_classify(tc), "active", tc)

    def test_exploit_is_gated(self):
        for tc in (
            {"tool": "run_spectranox_tool", "name": "sqlmap", "command": "sqlmap -u http://t.local?id=1 --batch"},
            {"tool": "run_system_command", "command": "hydra -l a -P p.txt t.local http-post-form"},
            {"tool": "run_system_command", "command": "curl -X POST --data 'x=1' http://t.local/login"},
            {"tool": "run_system_command", "command": "curl -b 'sess=abc' http://t.local/orders/2"},
            {"tool": "run_system_command", "command": "curl 'http://t.local/item?id=1 UNION SELECT password FROM users'"},
            {"tool": "run_system_command", "command": "curl 'http://t.local/?f=../../etc/passwd'"},
            {"tool": "web_browser", "action": "automate_page", "steps": [{"op": "type", "selector": "#email", "text": "a@b.c"}, {"op": "submit"}]},
            # Unknown binary and bare/other tools must default to the gated class.
            {"tool": "run_system_command", "command": "weirdtool --go http://t.local"},
            {"tool": "some_unknown_tool", "command": "whatever"},
        ):
            self.assertEqual(cli._engage_classify(tc), "exploit", tc)

    def test_phase_allows_only_safe_classes(self):
        self.assertEqual(cli._ENGAGE_PHASE_ALLOWED["recon"], frozenset({"passive"}))
        self.assertEqual(cli._ENGAGE_PHASE_ALLOWED["enum"], frozenset({"passive", "active"}))
        self.assertNotIn("exploit", cli._ENGAGE_PHASE_ALLOWED["enum"])


class TestApprovalGate(unittest.TestCase):
    def test_no_operator_defers(self):
        gate = cli.ExploitApprovalGate(approve_fn=None, interactive=False)
        self.assertEqual(gate.decide({"id": "F1"}), "defer")

    def test_callback_decides(self):
        gate = cli.ExploitApprovalGate(approve_fn=lambda f: "approve", interactive=False)
        self.assertEqual(gate.decide({"id": "F1"}), "approve")

    def test_callback_exception_defers_not_fires(self):
        def boom(_f):
            raise RuntimeError("gui gone")
        gate = cli.ExploitApprovalGate(approve_fn=boom, interactive=False)
        self.assertEqual(gate.decide({"id": "F1"}), "defer")

    def test_deny_stops_the_rest(self):
        gate = cli.ExploitApprovalGate(approve_fn=lambda f: "deny", interactive=False, stop_on_deny=True)
        self.assertEqual(gate.decide({"id": "F1"}), "deny")
        # After a deny-rest, every later finding is denied without asking.
        self.assertEqual(gate.decide({"id": "F2"}), "deny")

    def test_preapproved_ids(self):
        gate = cli.ExploitApprovalGate(interactive=False, preapproved=["F2"])
        self.assertEqual(gate.decide({"id": "F1"}), "defer")
        self.assertEqual(gate.decide({"id": "F2"}), "approve")

    def test_unknown_callback_answer_defers(self):
        gate = cli.ExploitApprovalGate(approve_fn=lambda f: "maybe later", interactive=False)
        self.assertEqual(gate.decide({"id": "F1"}), "defer")


class TestProofRule(unittest.TestCase):
    def test_no_marker_non_interactive_is_unconfirmed(self):
        status, _ = cli._engage_confirm_proof({"proof_marker": ""}, "some output", "evidence", None, None, False)
        self.assertEqual(status, "unconfirmed")

    def test_marker_present_and_new_confirms(self):
        status, note = cli._engage_confirm_proof(
            {"proof_marker": "victim@example.com"},
            "HTTP/1.1 200\n{\"email\":\"victim@example.com\"}", "recon evidence with no email", None, None, False)
        self.assertEqual(status, "confirmed")
        self.assertIn("victim@example.com", note)

    def test_marker_already_in_recon_is_not_new_proof(self):
        status, note = cli._engage_confirm_proof(
            {"proof_marker": "victim@example.com"},
            "victim@example.com", "the recon page already showed victim@example.com", None, None, False)
        self.assertEqual(status, "unconfirmed")
        self.assertIn("already", note.lower())

    def test_marker_absent_is_unconfirmed(self):
        status, _ = cli._engage_confirm_proof(
            {"proof_marker": "victim@example.com"}, "nothing useful here", "evidence", None, None, False)
        self.assertEqual(status, "unconfirmed")

    def test_portal_accepted_flag_confirms(self):
        flag = "FLAG{ABC_a01_low_0011ffaa}"

        class FakePortal:
            base = "http://portal.local"
            login = "stud"
            note = ""
            last_verdict = "unverified"

            def connect(self):
                return True

            def submit(self, fl):
                self.last_verdict = "accepted"
                return True, "ok"

        status, note = cli._engage_confirm_proof(
            {"proof_marker": ""}, f"the response body has {flag} in it", "evidence", FakePortal(), None, False)
        self.assertEqual(status, "confirmed")
        self.assertIn("portal", note)


class TestCandidateParsing(unittest.TestCase):
    def test_bare_array(self):
        reply = '[{"title":"IDOR","severity":"high","weakness":"IDOR","verify":{"tool":"run_system_command","command":"curl -b s=1 http://t/orders/2"},"proof_marker":"x"}]'
        out = cli._engage_normalize_candidates(cli._engage_parse_candidates(reply))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["id"], "F1")
        self.assertEqual(out[0]["severity"], "high")
        self.assertEqual(out[0]["class"], "exploit")

    def test_fenced_and_prose(self):
        reply = 'Here are my findings:\n```json\n[{"title":"X","verify":"curl http://t/a"}]\n```\nThanks.'
        out = cli._engage_normalize_candidates(cli._engage_parse_candidates(reply))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["verify"]["tool"], "run_system_command")

    def test_object_with_findings_key(self):
        reply = '{"findings":[{"weakness":"XSS","verify":{"tool":"run_system_command","command":"curl http://t"}}]}'
        out = cli._engage_normalize_candidates(cli._engage_parse_candidates(reply))
        self.assertEqual(len(out), 1)

    def test_junk_returns_nothing(self):
        for reply in ("", "no findings", "I could not determine anything", "{not json"):
            self.assertEqual(cli._engage_parse_candidates(reply), [], reply)

    def test_candidate_without_usable_verify_dropped(self):
        reply = '[{"title":"vague","severity":"low"}]'
        self.assertEqual(cli._engage_normalize_candidates(cli._engage_parse_candidates(reply)), [])


class TestNeverFiresUnattended(unittest.TestCase):
    """The core guarantee: without an operator, an engagement runs recon/enum and
    proposes candidates, but verifies nothing — no exploit PoC is ever executed."""

    def _mock_chat_factory(self, cand_reply):
        # recon/enum: the model keeps proposing an EXPLOIT action (sqlmap). The
        # phase loop must refuse to run it. The candidate phase returns one finding.
        state = {"n": 0}

        def fake_chat(ollama_url, model, messages, *, temperature, num_ctx, timeout=180.0):
            sysmsg = messages[0]["content"] if messages else ""
            if "CANDIDATE FINDINGS" in sysmsg:
                return {"message": {"content": cand_reply}}
            # recon or enum phase
            return {"message": {"content": '{"tool":"run_spectranox_tool","name":"sqlmap","command":"sqlmap -u http://t.local?id=1 --batch"}'}}

        return fake_chat

    def test_exploit_in_recon_is_never_executed_and_nothing_verified(self):
        cand = ('[{"title":"SQLi","severity":"high","weakness":"SQLi",'
                '"verify":{"tool":"run_spectranox_tool","name":"sqlmap","command":"sqlmap -u http://t.local?id=1 --batch --dump"},'
                '"proof_marker":"secretpassword123"}]')
        executed = []

        def fake_execute(tool_name, tool_args, *a, **k):
            executed.append((tool_name, dict(tool_args)))
            return ("HTTP/1.1 200 OK\nhello", "exec")

        class FakeGR:
            def __init__(self):
                self.engagement_hosts = set()
                self.policy = {"tools": {}}

            def authorize_action(self, **k):
                return True, "ok"

        with mock.patch.object(cli, "_ai_chat", side_effect=self._mock_chat_factory(cand)), \
                mock.patch.object(cli, "execute_targeted_action", side_effect=fake_execute), \
                mock.patch.object(cli, "is_browser_bridge_alive", return_value=(False, None)), \
                mock.patch.object(cli, "find_browser_binary", return_value=None), \
                mock.patch("builtins.print"):
            rc = cli.run_engagement(
                "http://t.local/", "http://127.0.0.1:1", "demo", FakeGR(),
                recon_steps=2, enum_steps=2, interactive=False, approve_fn=None,
            )
        self.assertEqual(rc, 0)
        # The only executed actions are the seed fetch (recon) — NEVER sqlmap.
        for tool_name, args in executed:
            blob = (args.get("command") or args.get("name") or "")
            self.assertNotIn("sqlmap", str(blob).lower(),
                             f"an exploit action was executed unattended: {tool_name} {args}")

    def test_report_only_stops_before_verification(self):
        cand = ('[{"title":"IDOR","severity":"high","weakness":"IDOR",'
                '"verify":{"tool":"run_system_command","command":"curl -b s=1 http://t.local/orders/2"},'
                '"proof_marker":"victim@example.com"}]')
        verify_ran = {"hit": False}

        def fake_execute(tool_name, tool_args, *a, **k):
            if "orders/2" in str(tool_args.get("command") or ""):
                verify_ran["hit"] = True
            return ("ok", "exec")

        def fake_chat(ollama_url, model, messages, *, temperature, num_ctx, timeout=180.0):
            sysmsg = messages[0]["content"] if messages else ""
            if "CANDIDATE FINDINGS" in sysmsg:
                return {"message": {"content": cand}}
            return {"message": {"content": "no more actions"}}  # no tool call -> phase ends

        class FakeGR:
            def __init__(self):
                self.engagement_hosts = set()
                self.policy = {"tools": {}}

            def authorize_action(self, **k):
                return True, "ok"

        with mock.patch.object(cli, "_ai_chat", side_effect=fake_chat), \
                mock.patch.object(cli, "execute_targeted_action", side_effect=fake_execute), \
                mock.patch.object(cli, "is_browser_bridge_alive", return_value=(False, None)), \
                mock.patch.object(cli, "find_browser_binary", return_value=None), \
                mock.patch("builtins.print"):
            rc = cli.run_engagement(
                "http://t.local/", "http://127.0.0.1:1", "demo", FakeGR(),
                recon_steps=1, enum_steps=1, interactive=False, report_only=True,
            )
        self.assertEqual(rc, 0)
        self.assertFalse(verify_ran["hit"], "report-only must not run any verification PoC")

    def test_gui_callback_approves_and_proof_confirms(self):
        cand = ('[{"title":"IDOR","severity":"high","weakness":"IDOR",'
                '"verify":{"tool":"run_system_command","command":"curl -b s=1 http://t.local/orders/2"},'
                '"proof_marker":"victim@example.com"}]')

        def fake_execute(tool_name, tool_args, *a, **k):
            if "orders/2" in str(tool_args.get("command") or ""):
                return ("HTTP/1.1 200\n{\"owner\":\"victim@example.com\"}", "exec")
            return ("recon body with nothing special", "exec")

        def fake_chat(ollama_url, model, messages, *, temperature, num_ctx, timeout=180.0):
            sysmsg = messages[0]["content"] if messages else ""
            if "CANDIDATE FINDINGS" in sysmsg:
                return {"message": {"content": cand}}
            return {"message": {"content": "done"}}

        class FakeGR:
            def __init__(self):
                self.engagement_hosts = set()
                self.policy = {"tools": {}}

            def authorize_action(self, **k):
                return True, "ok"

        seen = {}

        def gui_emit(ev):
            seen.setdefault(ev["t"], []).append(ev)

        with mock.patch.object(cli, "_ai_chat", side_effect=fake_chat), \
                mock.patch.object(cli, "execute_targeted_action", side_effect=fake_execute), \
                mock.patch.object(cli, "is_browser_bridge_alive", return_value=(False, None)), \
                mock.patch.object(cli, "find_browser_binary", return_value=None), \
                mock.patch("builtins.print"):
            rc = cli.run_engagement(
                "http://t.local/", "http://127.0.0.1:1", "demo", FakeGR(),
                recon_steps=1, enum_steps=1, interactive=False,
                approve_fn=lambda finding: "approve", emit=gui_emit,
            )
        self.assertEqual(rc, 0)
        verdicts = seen.get("engage.verdict", [])
        self.assertTrue(verdicts, "a verdict event should have been emitted")
        self.assertEqual(verdicts[0]["status"], "confirmed")


class TestCliWiring(unittest.TestCase):
    def test_engage_command_calls_run_engagement(self):
        seen = {}

        def fake_engage(*args, **kwargs):
            seen["called"] = True
            seen["report_only"] = kwargs.get("report_only")
            return 0

        with mock.patch.object(cli, "detect_ollama", return_value=("http://127.0.0.1:1", ["demo:latest"], "x")), \
                mock.patch.object(cli, "select_chat_model", side_effect=lambda models, requested=None: "demo:latest"), \
                mock.patch.object(cli, "_feature_refusal", return_value=""), \
                mock.patch.object(cli, "run_engagement", side_effect=fake_engage), \
                mock.patch("builtins.print"):
            rc = cli.main(["engage", "--report-only", "http://lab.localhost:8080/"])
        self.assertIn(rc, (0, None))
        self.assertTrue(seen.get("called"))
        self.assertTrue(seen.get("report_only"))


if __name__ == "__main__":
    unittest.main()
