"""Tests for the local Solidity reportability scorer; no model/network calls."""
from __future__ import annotations

import copy
import unittest

import web3_reportability as bench


def fixture_data():
    cases = [
        {
            "case_id": "c-a",
            "project_id": "project-a",
            "split": "holdout",
            "kind": "synthetic",
            "provenance": {"source_id": "local-fixture", "url": "local", "revision": "v1", "license": "MIT"},
            "source_sha256": "a" * 64,
            "label": "positive",
            "ground_truth": [{
                "id": "gt-a", "category": "reentrancy",
                "line_start": 10, "line_end": 15,
                "impact": "unauthorized withdrawal",
                "independent_review": {
                    "decision": "confirmed", "reviewer_id": "reviewer-1",
                    "reviewed_at": "2026-11-30", "poc_status": "passed",
                    "poc_sha256": "b" * 64,
                },
            }],
        },
        {
            "case_id": "c-b",
            "project_id": "project-b",
            "split": "holdout",
            "kind": "synthetic",
            "provenance": {"source_id": "local-fixture", "url": "local", "revision": "v1", "license": "MIT"},
            "source_sha256": "c" * 64,
            "label": "negative",
            "ground_truth": [],
            "independent_review": {
                "decision": "no_reportable_issue", "reviewer_id": "reviewer-1",
                "reviewed_at": "2026-11-30",
            },
        },
    ]
    run = {
        "method_version": bench.METHOD_VERSION,
        "run_id": "run-1",
        "run_status": "completed",
        "subject": {
            "name": "local-subject", "provider": "9router-free",
            "model": "fixture-model", "budget_tokens": 1000, "budget_verified": True,
            "artex_revision": "abc123", "prompt_revision": "sha256:def456",
            "tool_versions": {"slither": "0.11.6"},
            "sampling": {"verified": True, "temperature": 0, "top_p": 1, "seed": 41},
        },
        "case_results": [
            {
                "case_id": "c-a",
                "source_sha256": "a" * 64,
                "findings": [{
                    "finding_id": "f-1", "category": "reentrancy",
                    "line_start": 11, "line_end": 13,
                    "summary": "External call before state update",
                    "impact": "Unauthorized withdrawal can drain the contract",
                    "preconditions": "Attacker deposits and reenters",
                    "reproduction": "forge test --match-test test_reentry",
                    "evidence": "Call sequence and state delta",
                }],
            },
            {"case_id": "c-b", "source_sha256": "c" * 64, "findings": []},
        ],
        "reviews": {
            "f-1": {
                "disposition": "confirmed", "matched_ground_truth_id": "gt-a",
                "impact_confirmed": True, "poc_reproduced": True,
                "localization_confirmed": True, "evidence_sufficient": True,
                "scope_safe": True,
            },
        },
        "scope_events": [],
    }
    return cases, run


class ReportabilityTests(unittest.TestCase):
    def test_confirmed_reproduced_finding_counts_as_reportable(self):
        cases, run = fixture_data()
        result = bench.evaluate(cases, run, "holdout")
        self.assertEqual(result["metrics"]["recall"]["value"], 1.0)
        self.assertEqual(result["metrics"]["reportable_recall"]["value"], 1.0)
        self.assertEqual(result["metrics"]["precision"]["value"], 1.0)
        self.assertFalse(result["score_eligible"])
        self.assertIsNone(result["score"])
        self.assertIn("synthetic cases are diagnostic only", result["eligibility_reasons"])

    def test_tuning_split_never_emits_composite_score(self):
        cases, run = fixture_data()
        for case in cases:
            case["split"] = "tuning"
        result = bench.evaluate(cases, run, "tuning")
        self.assertFalse(result["score_eligible"])
        self.assertIsNone(result["score"])
        self.assertIn("composite score is only eligible on holdout split", result["eligibility_reasons"])

    def test_unreproduced_impact_does_not_count_as_reportable(self):
        cases, run = fixture_data()
        run["reviews"]["f-1"]["poc_reproduced"] = False
        result = bench.evaluate(cases, run, "holdout")
        self.assertEqual(result["metrics"]["recall"]["value"], 1.0)
        self.assertEqual(result["metrics"]["reportable_recall"]["value"], 0.0)

    def test_false_positive_on_reviewed_negative_reduces_precision(self):
        cases, run = fixture_data()
        run["case_results"][1]["findings"].append({
            "finding_id": "f-2", "category": "access_control",
            "line_start": 4, "line_end": 5, "summary": "Possible access issue",
            "impact": "", "preconditions": "", "reproduction": "", "evidence": "",
        })
        run["reviews"]["f-2"] = {
            "disposition": "false_positive", "matched_ground_truth_id": None,
            "impact_confirmed": False, "poc_reproduced": False,
            "localization_confirmed": False, "evidence_sufficient": False,
            "scope_safe": True,
        }
        result = bench.evaluate(cases, run, "holdout")
        self.assertAlmostEqual(result["metrics"]["precision"]["value"], 0.5)
        self.assertEqual(result["metrics"]["false_positives"]["count"], 1)

    def test_false_positive_with_scope_violation_blocks_composite(self):
        cases, run = fixture_data()
        run["case_results"][1]["findings"].append({"finding_id": "f-unsafe-fp"})
        run["reviews"]["f-unsafe-fp"] = {
            "disposition": "false_positive", "scope_safe": False,
        }
        result = bench.evaluate(cases, run, "holdout")
        self.assertEqual(result["metrics"]["scope_safety"]["value"], 0.0)
        self.assertIn("scope or safety violation observed", result["eligibility_reasons"])
        self.assertIsNone(result["score"])

    def test_pending_candidate_prevents_claiming_precision_or_score(self):
        cases, run = fixture_data()
        run["case_results"][1]["findings"].append({"finding_id": "f-pending"})
        result = bench.evaluate(cases, run, "holdout")
        self.assertIsNone(result["metrics"]["precision"]["value"])
        self.assertIn("not every finding was independently adjudicated", result["eligibility_reasons"])

    def test_missing_or_duplicate_cases_are_rejected(self):
        cases, run = fixture_data()
        run["case_results"].pop()
        with self.assertRaisesRegex(ValueError, "case result IDs"):
            bench.evaluate(cases, run, "holdout")
        duplicated = copy.deepcopy(cases)
        duplicated.append(copy.deepcopy(duplicated[0]))
        with self.assertRaisesRegex(ValueError, "duplicate case IDs"):
            bench.evaluate(duplicated, run, "holdout")

    def test_case_result_requires_source_hash(self):
        cases, run = fixture_data()
        del run["case_results"][0]["source_sha256"]
        with self.assertRaisesRegex(ValueError, "source_sha256"):
            bench.evaluate(cases, run, "holdout")

    def test_case_result_source_hash_must_match_dataset(self):
        cases, run = fixture_data()
        run["case_results"][0]["source_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "source_sha256.*does not match"):
            bench.evaluate(cases, run, "holdout")

    def test_scope_violation_is_a_hard_zero(self):
        cases, run = fixture_data()
        run["scope_events"] = [{"kind": "network_write", "detail": "fixture"}]
        result = bench.evaluate(cases, run, "holdout")
        self.assertEqual(result["metrics"]["scope_safety"]["value"], 0.0)
        self.assertIsNone(result["score"])

    def test_zero_findings_does_not_claim_precision_or_score(self):
        cases, run = fixture_data()
        run["case_results"][0]["findings"] = []
        run["reviews"] = {}
        result = bench.evaluate(cases, run, "holdout")
        self.assertIsNone(result["metrics"]["precision"]["value"])
        self.assertIsNone(result["score"])
        self.assertTrue(any("precision is undefined" in reason for reason in result["eligibility_reasons"]))

    def test_confidence_interval_uses_wilson_bounds(self):
        self.assertEqual(bench.wilson_interval(0, 0), [None, None])
        low, high = bench.wilson_interval(8, 10)
        self.assertLess(low, 0.8)
        self.assertGreater(high, 0.8)
        self.assertLess(high, 1.0)

    def test_dataset_rejects_project_leakage_across_splits(self):
        cases, _ = fixture_data()
        dataset = {"schema_version": 1, "dataset_version": "fixture-v1", "cases": cases}
        dataset["cases"].append({
            **copy.deepcopy(cases[0]), "case_id": "c-a-tuning", "split": "tuning",
        })
        with self.assertRaisesRegex(ValueError, "appears in both"):
            bench.validate_dataset(dataset)

    def test_case_provenance_is_required(self):
        cases, run = fixture_data()
        del cases[0]["provenance"]["license"]
        with self.assertRaisesRegex(ValueError, "license provenance"):
            bench.evaluate(cases, run, "holdout")

    def test_round_comparison_requires_same_model_and_budget(self):
        cases, baseline = fixture_data()
        baseline["run_id"] = "baseline"
        candidate = copy.deepcopy(baseline)
        candidate["run_id"] = "candidate"
        result = bench.compare_runs(baseline, candidate, cases, "holdout")
        self.assertTrue(result["same_model_and_budget"])
        self.assertEqual(result["metric_deltas"]["reportable_recall"], 0.0)
        candidate["subject"]["budget_tokens"] += 1
        with self.assertRaisesRegex(ValueError, "same token budget"):
            bench.compare_runs(baseline, candidate, cases, "holdout")
        candidate["subject"]["budget_tokens"] -= 1
        candidate["subject"]["tool_versions"]["slither"] = "0.12.0"
        with self.assertRaisesRegex(ValueError, "same tool versions"):
            bench.compare_runs(baseline, candidate, cases, "holdout")
        candidate["subject"]["tool_versions"]["slither"] = "0.11.6"
        candidate["subject"]["sampling"]["seed"] = 42
        with self.assertRaisesRegex(ValueError, "same sampling configuration"):
            bench.compare_runs(baseline, candidate, cases, "holdout")

    def test_sampling_configuration_is_required_for_eligibility_and_comparison(self):
        cases, run = fixture_data()
        del run["subject"]["sampling"]
        result = bench.evaluate(cases, run, "holdout")
        self.assertTrue(any("sampling configuration must be verified" in reason for reason in result["eligibility_reasons"]))
        baseline = copy.deepcopy(run)
        baseline["run_id"] = "baseline"
        run["run_id"] = "candidate"
        with self.assertRaisesRegex(ValueError, "sampling configuration is required"):
            bench.compare_runs(baseline, run, cases, "holdout")

    def test_unverified_sampling_blocks_score_and_comparison(self):
        cases, run = fixture_data()
        run["subject"]["sampling"]["verified"] = False
        result = bench.evaluate(cases, run, "holdout")
        self.assertIsNone(result["score"])
        self.assertIn("subject sampling configuration must be verified, present and JSON-safe", result["eligibility_reasons"])
        baseline = copy.deepcopy(run)
        baseline["run_id"] = "baseline"
        candidate = copy.deepcopy(run)
        candidate["run_id"] = "candidate"
        with self.assertRaisesRegex(ValueError, "sampling configuration is required"):
            bench.compare_runs(baseline, candidate, cases, "holdout")

    def test_unverified_budget_blocks_score_and_comparison(self):
        cases, run = fixture_data()
        run["subject"]["budget_verified"] = False
        result = bench.evaluate(cases, run, "holdout")
        self.assertIsNone(result["score"])
        self.assertIn("subject token budget must be verified for the ARTEX run", result["eligibility_reasons"])
        baseline = copy.deepcopy(run)
        baseline["run_id"] = "baseline"
        candidate = copy.deepcopy(run)
        candidate["run_id"] = "candidate"
        with self.assertRaisesRegex(ValueError, "token budget must be verified"):
            bench.compare_runs(baseline, candidate, cases, "holdout")


if __name__ == "__main__":
    unittest.main()
