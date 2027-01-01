"""Tests for the Studio's live-engagement panel backend (EngagementJobManager).

These cover the event-stream parsing and the decision relay without launching a
real engagement: a line is fed in exactly as the reader thread would, and the
status snapshot the browser polls is checked.
"""
from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


studio = _load("sxstudio_panel", "spectranox-studio.py")


def _evline(event: dict) -> str:
    return studio._ENGAGE_EVENT_PREFIX + json.dumps(event) + "\n"


class _FakeStdin:
    def __init__(self):
        self.written = []

    def write(self, s):
        self.written.append(s)

    def flush(self):
        pass


class _FakeProc:
    def __init__(self):
        self.stdin = _FakeStdin()


class TestEventParsing(unittest.TestCase):
    def _mgr(self):
        return studio.EngagementJobManager(Path("/nonexistent/spectranox-cli.py"))

    def test_event_lines_build_the_status(self):
        m = self._mgr()
        m._handle_line(_evline({"t": "engage.roe", "roe": {"host": "t.local", "scope_hosts": ["t.local"]}}))
        m._handle_line(_evline({"t": "engage.phase", "phase": "recon"}))
        m._handle_line(_evline({"t": "engage.candidates", "findings": [
            {"id": "F1", "title": "IDOR", "severity": "high", "weakness": "IDOR"}]}))
        m._handle_line(_evline({"t": "engage.decision_needed", "id": "F1", "weakness": "IDOR",
                                "verify": {"tool": "run_system_command", "command": "curl http://t.local/orders/2"}}))
        st = m.get_status()
        self.assertEqual(st["phase"], "recon")
        self.assertEqual(st["roe"]["host"], "t.local")
        self.assertEqual(len(st["findings"]), 1)
        self.assertEqual(st["findings"][0]["id"], "F1")
        self.assertIsNotNone(st["needs_decision"])
        self.assertEqual(st["needs_decision"]["id"], "F1")

    def test_decision_event_clears_needs_decision(self):
        m = self._mgr()
        m._handle_line(_evline({"t": "engage.decision_needed", "id": "F1", "weakness": "IDOR"}))
        self.assertIsNotNone(m.get_status()["needs_decision"])
        m._handle_line(_evline({"t": "engage.decision", "id": "F1", "decision": "approve"}))
        st = m.get_status()
        self.assertIsNone(st["needs_decision"])
        self.assertEqual(st["decisions"]["F1"], "approve")

    def test_verdict_updates_finding_status(self):
        m = self._mgr()
        m._handle_line(_evline({"t": "engage.candidates", "findings": [{"id": "F1", "weakness": "IDOR"}]}))
        m._handle_line(_evline({"t": "engage.verdict", "id": "F1", "status": "confirmed", "note": "proved it"}))
        f = m.get_status()["findings"][0]
        self.assertEqual(f["status"], "confirmed")
        self.assertEqual(f["note"], "proved it")

    def test_graph_event_is_stored(self):
        m = self._mgr()
        m._handle_line(_evline({"t": "engage.graph", "nodes": 3, "frontier": ["[F1] IDOR"], "chain": "chain text"}))
        g = m.get_status()["graph"]
        self.assertEqual(g["frontier"], ["[F1] IDOR"])
        self.assertEqual(g["chain"], "chain text")

    def test_non_event_line_goes_to_logs(self):
        m = self._mgr()
        m._handle_line("just some human-readable output\n")
        self.assertIn("just some human-readable output", m.get_status()["logs"])

    def test_bad_event_json_is_ignored(self):
        m = self._mgr()
        m._handle_line(studio._ENGAGE_EVENT_PREFIX + "{not json\n")  # must not raise
        self.assertEqual(m.get_status()["findings"], [])


class TestDecisionRelay(unittest.TestCase):
    def setUp(self):
        self._orig_admin = studio.os_admin
        studio.os_admin = lambda: True

    def tearDown(self):
        studio.os_admin = self._orig_admin

    def _running_mgr(self):
        m = studio.EngagementJobManager(Path("/nonexistent/spectranox-cli.py"))
        m._proc = _FakeProc()
        m.state["running"] = True
        return m

    def test_decision_is_written_to_the_engagement(self):
        m = self._running_mgr()
        m.decide({"id": "F1", "decision": "approve"})
        written = "".join(m._proc.stdin.written)
        self.assertIn('"id": "F1"', written)
        self.assertIn('"decision": "approve"', written)
        self.assertTrue(written.endswith("\n"))

    def test_invalid_decision_is_refused(self):
        m = self._running_mgr()
        with self.assertRaises(Exception):
            m.decide({"id": "F1", "decision": "maybe"})

    def test_decide_with_no_running_engagement_is_refused(self):
        m = studio.EngagementJobManager(Path("/nonexistent/spectranox-cli.py"))
        with self.assertRaises(Exception):
            m.decide({"id": "F1", "decision": "approve"})


if __name__ == "__main__":
    unittest.main()
