"""Tests for engagement specialists (spectranox_specialists.py).

The specialist layer ADDS focus to a phase prompt; it must never remove a phase
rule or make a recon/enum prompt look like the candidate (analyst) phase — the
engage pipeline recognizes the candidate phase by the exact phrase
"CANDIDATE FINDINGS" in its system prompt, so that phrase must never appear in a
recon or enum specialist block.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_specialists as sp  # noqa: E402

MARKER = "CANDIDATE FINDINGS"  # the pipeline's phase marker


class TestSignals(unittest.TestCase):
    def test_api_detected(self):
        self.assertIn("api", sp.signals('{"openapi":"3.0.0","paths":{}}'))
        self.assertIn("api", sp.signals("GET /api/users returned application/json"))

    def test_auth_detected(self):
        self.assertIn("auth", sp.signals("POST /login set-cookie: session=abc"))
        self.assertIn("auth", sp.signals("response carried a JWT token"))

    def test_content_detected(self):
        self.assertIn("content", sp.signals("found /backup.bak and /.git/config"))
        self.assertIn("content", sp.signals("Index of / directory listing"))

    def test_none_on_plain_text(self):
        self.assertEqual(sp.signals("just a normal homepage with a welcome banner"), set())


class TestGuidance(unittest.TestCase):
    def test_recon_block(self):
        g = sp.guidance("recon")
        self.assertIn("RECON SPECIALIST", g)
        self.assertNotIn(MARKER, g)

    def test_enum_with_signals_adds_specialists(self):
        g = sp.guidance("enum", {"api", "auth"})
        self.assertIn("SURFACE SPECIALIST", g)
        self.assertIn("API SPECIALIST", g)
        self.assertIn("AUTH SPECIALIST", g)
        self.assertNotIn("CONTENT SPECIALIST", g)  # not signalled
        self.assertNotIn(MARKER, g)

    def test_enum_without_signals_is_surface_only(self):
        g = sp.guidance("enum")
        self.assertIn("SURFACE SPECIALIST", g)
        self.assertNotIn("API SPECIALIST", g)
        self.assertNotIn(MARKER, g)

    def test_candidates_is_analyst(self):
        g = sp.guidance("candidates")
        self.assertIn("FINDINGS ANALYST", g)

    def test_unknown_phase_is_empty(self):
        self.assertEqual(sp.guidance("exploit"), "")
        self.assertEqual(sp.guidance(""), "")


class TestCompose(unittest.TestCase):
    def test_compose_only_appends(self):
        base = "BASE RULES."
        out = sp.compose(base, "recon")
        self.assertTrue(out.startswith(base))
        self.assertGreater(len(out), len(base))

    def test_compose_unknown_phase_unchanged(self):
        base = "BASE RULES."
        self.assertEqual(sp.compose(base, "nope"), base)

    def test_recon_enum_never_carry_the_phase_marker(self):
        # Even if a (hypothetical) base had the marker, the appended text must not add it.
        for phase, sig in (("recon", set()), ("enum", {"api", "auth", "content"})):
            self.assertNotIn(MARKER, sp.guidance(phase, sig))

    def test_candidate_base_marker_is_preserved(self):
        base = "... produce a JSON array of CANDIDATE FINDINGS ..."
        out = sp.compose(base, "candidates")
        self.assertIn(MARKER, out)

    def test_recon_enum_reassert_non_destructive(self):
        # A specialist can only make the phase more careful: each block restates the limit.
        self.assertIn("do not", sp.guidance("recon").lower())
        enum = sp.guidance("enum", {"api", "auth", "content"}).lower()
        self.assertTrue("do not" in enum or "not " in enum)


if __name__ == "__main__":
    unittest.main()
