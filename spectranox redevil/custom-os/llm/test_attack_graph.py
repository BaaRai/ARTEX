"""Tests for the attack-chain graph (spectranox_attack_graph.py).

The graph must never overstate: a finding is a suspected lead on the frontier
until a proof confirms it, and only then does it become a confirmed link with the
access it proved. Deterministic and offline.
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_attack_graph as ag  # noqa: E402


def _finding(fid, weakness, status="", sev="high", verify=None, expected_flag=False):
    return {"id": fid, "weakness": weakness, "severity": sev, "status": status,
            "verify": verify or {"tool": "run_system_command", "command": f"curl http://t.local/{weakness}"},
            "expected_flag": expected_flag}


class TestBuild(unittest.TestCase):
    def test_target_and_endpoints_from_evidence(self):
        ev = "gobuster:\n/admin (Status: 200)\n/secret (Status: 403)\n/missing (Status: 404)\n"
        g = ag.from_engagement("t.local", "http://t.local/", ev, [])
        labels = [n.label for n in g.nodes.values() if n.kind == "endpoint"]
        self.assertTrue(any("/admin" in l for l in labels))
        self.assertTrue(any("/secret" in l for l in labels))
        self.assertFalse(any("/missing" in l for l in labels))  # 404s are skipped

    def test_open_finding_is_on_the_frontier(self):
        # An untested candidate (no status yet) is a genuine open lead.
        g = ag.from_engagement("t.local", "http://t.local/", "",
                               [_finding("F1", "IDOR")])
        self.assertTrue(any("IDOR" in x for x in g.frontier()))
        self.assertEqual(g.confirmed_chain(), [])

    def test_denied_or_disproven_findings_leave_the_frontier(self):
        # Operator-denied (reported-only) and tested-and-failed (unconfirmed) are settled.
        g = ag.from_engagement("t.local", "http://t.local/", "", [
            _finding("F1", "IDOR", status="reported-only"),
            _finding("F2", "XSS", status="unconfirmed"),
            _finding("F3", "SSRF", status="unverified"),  # deferred: still open
        ])
        front = " ".join(g.frontier())
        self.assertNotIn("IDOR", front)   # denied
        self.assertNotIn("XSS", front)    # tested, no proof
        self.assertIn("SSRF", front)      # still a lead
        text = g.render()
        self.assertIn("not verified", text)        # denied wording
        self.assertIn("tested, not confirmed", text)  # disproven wording

    def test_confirmed_finding_leaves_frontier_and_adds_access(self):
        g = ag.from_engagement("t.local", "http://t.local/", "",
                               [_finding("F1", "IDOR", status="confirmed")])
        self.assertEqual(g.frontier(), [])  # no longer a lead
        chain = " ".join(g.confirmed_chain()).lower()
        self.assertIn("idor", chain)
        access = [n for n in g.nodes.values() if n.kind == "access"]
        self.assertEqual(len(access), 1)
        self.assertIn("another user", access[0].label.lower())

    def test_confirmed_flag_adds_flag_node_and_is_shown(self):
        g = ag.from_engagement("t.local", "http://t.local/", "",
                               [_finding("F1", "SQLi", status="confirmed", expected_flag=True)])
        self.assertTrue(any(n.kind == "flag" for n in g.nodes.values()))
        # the rendered chain must descend past access to show the captured flag
        self.assertIn("flag captured", g.render())

    def test_endpoint_anchor_from_poc(self):
        f = _finding("F1", "IDOR", status="unconfirmed",
                     verify={"tool": "run_system_command", "command": "curl -b s=1 http://t.local/orders/2"})
        g = ag.from_engagement("t.local", "http://t.local/", "", [f])
        # the numeric id is collapsed and the endpoint is anchored under the target
        self.assertTrue(any(n.kind == "endpoint" and "/orders/{id}" in n.label for n in g.nodes.values()))


class TestRender(unittest.TestCase):
    def test_render_marks_confirmed_and_suspected(self):
        g = ag.from_engagement("t.local", "http://t.local/", "", [
            _finding("F1", "IDOR", status="confirmed"),
            _finding("F2", "XSS"),  # open, untested -> a suspected lead
        ])
        text = g.render()
        self.assertIn("ATTACK CHAIN", text)
        self.assertIn("CONFIRMED", text)
        self.assertIn("suspected", text)
        self.assertIn("Frontier", text)  # F2 is a lead
        self.assertIn("t.local", text)

    def test_render_no_findings(self):
        g = ag.from_engagement("t.local", "http://t.local/", "", [])
        self.assertIn("no findings yet", g.render().lower())

    def test_to_dict_shape(self):
        g = ag.from_engagement("t.local", "http://t.local/", "", [_finding("F1", "IDOR")])
        d = g.to_dict()
        for key in ("target_host", "target_url", "nodes", "edges", "frontier"):
            self.assertIn(key, d)
        self.assertTrue(all({"id", "kind", "label"} <= set(n) for n in d["nodes"]))
        self.assertTrue(all({"src", "dst", "technique", "status"} <= set(e) for e in d["edges"]))


if __name__ == "__main__":
    unittest.main()
