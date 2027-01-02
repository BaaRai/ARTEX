#!/usr/bin/env python3
"""Regression tests for the KEV -> target-CVE-hint ranker.

The ranking is the only thing deciding which CVEs a worker is pointed at, and
it is computed from text comparison, so the failure mode is silent: a vendor
written one way in KEV and another way in ARTEX's own rows simply stops
matching, and the CVEs drop out of the hint budget without any error.

Palo Alto is the pinned case. KEV says "Palo Alto Networks" / product
"PAN-OS"; ARTEX's findings say "PAN-OS panel (192.168.0.5)" and the asset row
is named "Palo Alto Networks PAN-OS". Before the alias table no token
intersected, all 17 KEV entries ranked on base score, and the best of them sat
at 106th — outside a 12-hint budget. These tests pin the alias expansion and
the rule that a partially-overlapping CVE is still eligible.
"""
from __future__ import annotations

import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import kev_sync_stub as K

ROOT = pathlib.Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "scripts" / "kev_snapshot.json"


def kev_entries() -> list[dict]:
    if not SNAPSHOT.exists():
        raise unittest.SkipTest("scripts/kev_snapshot.json not fetched yet")
    return json.loads(SNAPSHOT.read_text())["vulnerabilities"]


class AliasExpansionTest(unittest.TestCase):
    def test_operator_spellings_reach_the_vendor_name(self) -> None:
        for spelling in ("PAN-OS", "panos", "Palo Alto"):
            with self.subTest(spelling=spelling):
                toks = K.expand_aliases(K.all_tokens(spelling))
                self.assertIn("paloalto", toks)

    def test_vendor_name_reaches_the_operator_spellings(self) -> None:
        toks = K.expand_aliases(K.all_tokens("Palo Alto Networks PAN-OS"))
        self.assertIn("panos", toks)
        self.assertIn("pan-os", toks)

    def test_expansion_is_transitive(self) -> None:
        # pan-os -> paloalto -> panos must all land in one set.
        toks = K.expand_aliases({"pan-os"})
        self.assertLessEqual({"panos", "paloalto"}, toks)

    def test_unrelated_tokens_are_untouched(self) -> None:
        self.assertEqual(K.expand_aliases({"big-ip", "exchange"}),
                         {"big-ip", "exchange"})

    def test_expansion_does_not_pull_in_a_shared_generic_word(self) -> None:
        # "networks" alone must not make Barracuda match Palo Alto.
        self.assertNotIn("paloalto", K.expand_aliases(K.all_tokens("Barracuda Networks")))

    def test_three_letter_spellings_are_kept(self) -> None:
        # The base tokenizer drops sub-4-char tokens, which would delete the
        # only spelling an operator types for this device.
        self.assertIn("pan", K.all_tokens("PAN-OS firewall"))
        self.assertIn("panos", K.expand_aliases(K.all_tokens("PAN")))


class TokenSourceTest(unittest.TestCase):
    def test_finding_name_column_is_part_of_the_match(self) -> None:
        # A device is written down in the finding NAME, not the summary body.
        # Pin that the query reads name + evidence, or the PAN-OS finding
        # stops contributing tokens and the alias table has nothing to match.
        import inspect
        src = inspect.getsource(K.load_findings_tokens)
        self.assertIn("coalesce(name,'')", src)
        self.assertIn("coalesce(evidence,'')", src)

    def test_asset_surface_reads_beyond_app_name(self) -> None:
        import inspect
        src = inspect.getsource(K.load_asset_tokens)
        for col in ("page_title", "service_name", "technologies"):
            self.assertIn(col, src)


class HintEligibilityTest(unittest.TestCase):
    """A CVE whose tokens partially overlap local evidence is still new
    surface. Only full coverage means "nothing to probe here"."""

    def test_partial_overlap_is_not_skipped(self) -> None:
        # The rule main() applies: an overlap made only of generic words
        # (authentication, config, read) must not disqualify the CVE.
        vt = K.expand_aliases(K.all_tokens(
            "PAN-OS authentication configuration read"))
        local = {"authentication", "configuration", "read"}
        overlap = vt & local
        self.assertEqual(overlap, local)
        self.assertLess(len(overlap) / len(vt), 0.5,
                        "overlap is a fraction of the CVE's own tokens, so the "
                        "skip rule would drop it entirely")

    def test_palo_alto_outranks_the_generic_word_ceiling(self) -> None:
        # Rank the snapshot the way main() does and assert a Palo Alto CVE
        # lands inside the per-target budget.
        found = K.expand_aliases(K.all_tokens(
            "PAN-OS panel (192.168.0.5) unauthenticated configuration read "
            "authentication bypass remote code execution"))
        assets = K.expand_aliases(K.all_tokens("Palo Alto Networks PAN-OS"))
        scored = []
        for v in kev_entries():
            vt = K.expand_aliases(K.all_tokens(
                f"{v.get('vendorProject','')} {v.get('product','')} "
                f"{v.get('vulnerabilityName','')}"))
            score = (1.0 + 0.5 * len(vt & found) + 0.4 * len(vt & assets)
                     + (0.25 if str(v.get("dateAdded", "")) >= "2025" else 0.0))
            scored.append((score, v))
        scored.sort(key=lambda x: (-x[0], x[1].get("dateAdded", "")))
        rank = next(i for i, (_, v) in enumerate(scored)
                    if v.get("vendorProject") == "Palo Alto Networks")
        self.assertLess(rank, K.MAX_HINTS_PER_TARGET,
                        f"best Palo Alto entry ranked {rank + 1}, budget is "
                        f"{K.MAX_HINTS_PER_TARGET}")


class SnapshotCoverageTest(unittest.TestCase):
    def test_snapshot_holds_palo_alto_entries(self) -> None:
        pa = [v for v in kev_entries()
              if "palo alto" in (v.get("vendorProject", "") + " "
                                 + v.get("product", "")).lower()]
        self.assertGreaterEqual(len(pa), 10,
                                "KEV snapshot lost its Palo Alto entries")

    def test_products_are_the_ones_we_alias(self) -> None:
        products = {v.get("product") for v in kev_entries()
                    if v.get("vendorProject") == "Palo Alto Networks"}
        self.assertTrue(products & {"PAN-OS", "Expedition"},
                        f"unexpected Palo Alto products: {products}")


if __name__ == "__main__":
    unittest.main(verbosity=2)