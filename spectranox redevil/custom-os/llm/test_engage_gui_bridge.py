"""Tests for the engage GUI bridge in spectranox-cli.py.

The bridge streams events as marked JSON lines and takes the checkpoint decision
back over stdin. The safety promise: a decision is only ever returned for the
EXACT finding being asked about, and anything unexpected (window closed, garbage,
empty answer) returns 'defer' — which the gate treats as "do not fire".
"""
from __future__ import annotations

import importlib.util
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load("spectranox_cli_bridge", "spectranox-cli.py")


def _reader(lines):
    """A fake stdin readline() that yields the given lines then EOF ('')."""
    buf = list(lines)

    def readline():
        return buf.pop(0) if buf else ""
    return readline


class TestEmit(unittest.TestCase):
    def test_emit_writes_one_marked_json_line(self):
        out = io.StringIO()
        with redirect_stdout(out):
            cli._engage_gui_emit({"t": "engage.phase", "phase": "recon"})
        text = out.getvalue()
        self.assertTrue(text.startswith(cli._ENGAGE_EVENT_PREFIX))
        self.assertTrue(text.endswith("\n"))
        payload = json.loads(text[len(cli._ENGAGE_EVENT_PREFIX):])
        self.assertEqual(payload, {"t": "engage.phase", "phase": "recon"})


class TestApprover(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.emit = lambda ev: self.events.append(ev)

    def _approver(self, lines):
        return cli._engage_gui_make_approver(self.emit, read_line=_reader(lines))

    def test_matching_decision_is_returned_and_announced(self):
        fn = self._approver(['{"id":"F1","decision":"approve"}\n'])
        self.assertEqual(fn({"id": "F1", "title": "IDOR"}), "approve")
        # it announced the finding awaiting a decision
        kinds = [e.get("t") for e in self.events]
        self.assertIn("engage.decision_needed", kinds)
        dn = next(e for e in self.events if e["t"] == "engage.decision_needed")
        self.assertEqual(dn["id"], "F1")

    def test_eof_defers(self):
        fn = self._approver([])  # window gone -> EOF immediately
        self.assertEqual(fn({"id": "F1"}), "defer")

    def test_decision_for_another_finding_is_ignored(self):
        fn = self._approver(['{"id":"F2","decision":"deny"}\n',
                             '{"id":"F1","decision":"skip"}\n'])
        self.assertEqual(fn({"id": "F1"}), "skip")

    def test_garbage_then_valid(self):
        fn = self._approver(['not json at all\n', '{"id":"F1","decision":"deny"}\n'])
        self.assertEqual(fn({"id": "F1"}), "deny")

    def test_non_dict_json_is_skipped(self):
        fn = self._approver(['["x"]\n', '{"id":"F1","decision":"approve"}\n'])
        self.assertEqual(fn({"id": "F1"}), "approve")

    def test_empty_decision_defers(self):
        fn = self._approver(['{"id":"F1","decision":""}\n'])
        self.assertEqual(fn({"id": "F1"}), "defer")

    def test_blank_lines_are_skipped(self):
        fn = self._approver(['\n', '   \n', '{"id":"F1","decision":"approve"}\n'])
        self.assertEqual(fn({"id": "F1"}), "approve")


if __name__ == "__main__":
    unittest.main()
