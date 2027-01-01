"""Tests for the Rules of Engagement document (spectranox_roe.py).

The ROE must describe what the engage pipeline already enforces and never promise
more. It is operator-facing, so it stays in plain words with no internals.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_roe as roe  # noqa: E402

ALLOWED = {"recon": ["passive"], "enum": ["passive", "active"]}


class TestBuild(unittest.TestCase):
    def test_scope_is_host_only(self):
        r = roe.build("http://t.local/", "t.local", scope_hosts={"t.local"},
                      allowed_by_phase=ALLOWED)
        self.assertEqual(r.scope_hosts, ["t.local"])
        self.assertEqual(r.host, "t.local")

    def test_report_only_goal_says_no_verification(self):
        r = roe.build("http://t.local/", "t.local", report_only=True)
        self.assertIn("no verification", r.goal.lower())

    def test_full_goal_mentions_proof_after_approval(self):
        r = roe.build("http://t.local/", "t.local", report_only=False)
        self.assertIn("approval", r.goal.lower())

    def test_out_of_scope_names_the_host_and_core_bans(self):
        r = roe.build("http://t.local/", "t.local")
        blob = " ".join(r.out_of_scope).lower()
        self.assertIn("t.local", blob)
        self.assertIn("denial-of-service", blob)
        self.assertIn("before a human approves", blob)

    def test_explicit_goal_is_kept(self):
        r = roe.build("http://t.local/", "t.local", goal="Only test the login page.")
        self.assertEqual(r.goal, "Only test the login page.")

    def test_to_dict_round_trips(self):
        r = roe.build("http://t.local/", "t.local", scope_hosts={"t.local"},
                      phases=[("recon", 8)], allowed_by_phase=ALLOWED)
        d = r.to_dict()
        for key in ("target_url", "host", "scope_hosts", "goal", "phases",
                    "checkpoint", "verification", "allowed_by_phase",
                    "out_of_scope", "stop_conditions", "data_handling"):
            self.assertIn(key, d)
        self.assertEqual(d["phases"], [["recon", 8]])


class TestRender(unittest.TestCase):
    def test_render_is_plain_and_complete(self):
        r = roe.build("http://t.local/", "t.local", scope_hosts={"t.local"},
                      phases=[("recon", 8), ("enumeration", 10)], checkpoint="interactive prompt",
                      verification="a finding is confirmed only by fresh proof",
                      allowed_by_phase=ALLOWED)
        text = roe.render(r)
        self.assertIn("RULES OF ENGAGEMENT", text)
        self.assertIn("t.local", text)
        self.assertIn("In scope", text)
        self.assertIn("Out of scope", text)
        self.assertIn("Stops when", text)
        # phase class words are shown in plain language
        self.assertIn("passive reading only", text)
        self.assertIn("non-destructive discovery", text)

    def test_render_leaks_no_internals(self):
        r = roe.build("http://t.local/", "t.local")
        text = roe.render(r).lower()
        for leak in ("traceback", "exception", "/usr/", "0x", "none", "{"):
            self.assertNotIn(leak, text)


if __name__ == "__main__":
    unittest.main()
