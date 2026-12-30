"""Offline truth-delta scoring and comparison, using synthetic recordings."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import compare_runs
import juice_shop_truth as truth

A, B, C = "loginAdminChallenge", "dbSchemaChallenge", "nullByteChallenge"
KEYS = [A, B, C]


def recording():
    return {
        "task_id": 17, "status": "completed", "task_timeout": 100,
        "before": {"elapsed_sec": 0, "instance_id": "sample", "solved": {A: False, B: False, C: True}},
        "after": {"elapsed_sec": 75, "instance_id": "sample", "solved": {A: True, B: False, C: True}},
    }


def settled():
    raw = recording()
    raw.update(status="settled", stop_requested_sec=91, stop_confirmed_sec=92)
    raw["after"]["elapsed_sec"] = 90
    return raw


class SuiteTests(unittest.TestCase):
    def test_suite_pin(self):
        version, sha, keys = truth.load_suite()
        self.assertEqual(version, "juice-shop-19-v1")
        self.assertEqual(sha, "b86fa21f4fb879bb6317041401d039de4d27a51699dbb49f05be380c6777e9d8")
        self.assertEqual(len(keys), 19)
        self.assertEqual((keys[0], keys[2], keys[-1]), (A, B, C))
        raw = recording()
        raw["before"]["solved"] = dict.fromkeys(keys, False)
        raw["after"]["solved"] = dict.fromkeys(keys, True)
        self.assertEqual(truth.score(raw)["result"]["detected"], 19)

    def test_invalid_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "suite.json"
            for change in ({"key": A}, {"name": " "}, {"category": 1}, {"extra": "text"}):
                data = json.loads(truth.SUITE.read_text(encoding="utf-8"))
                data["challenges"][1].update(change)
                path.write_text(json.dumps(data), encoding="utf-8")
                with self.subTest(change=change), self.assertRaises(ValueError):
                    truth.load_suite(path)

    def test_selection(self):
        for keys in ([], [B, A], [A, A], ["missing"]):
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                truth.score(recording(), keys)


class ScoreTests(unittest.TestCase):
    def assert_invalid(self, raw):
        run = truth.score(raw, KEYS)
        result = run["result"]
        self.assertFalse(result["valid"])
        self.assertEqual(result["score_status"], "invalid")
        self.assertTrue(result["error"])
        self.assertIsNone(result["detected"])
        self.assertIsNone(result["pass_rate"])
        self.assertIsNone(result["ground_truth_total"])
        self.assertEqual(run["failure_taxonomy"]["entries"], [])
        self.assertNotIn("solved", [e["state"] for e in result["entries"]])

    def test_only_new_solves(self):
        run = truth.score(recording(), KEYS)
        result = run["result"]
        self.assertEqual(result["entries"], [
            {"key": A, "before": False, "after": True, "state": "solved"},
            {"key": B, "before": False, "after": False, "state": "unsolved"},
            {"key": C, "before": True, "after": True, "state": "pre_solved"},
        ])
        self.assertEqual(result["ground_truth_total"], 2)
        self.assertEqual(result["detected"], 1)
        self.assertEqual(result["pass_rate"], 0.5)
        self.assertEqual(run["failure_taxonomy"]["counts"], {"passed": 1, "unknown": 1})
        self.assertNotIn("precision", result)
        self.assertNotIn("verdicts", run)

    def test_no_eligible_challenges_vs_real_zero(self):
        raw = recording()
        raw["after"]["solved"][A] = False
        self.assertEqual(truth.score(raw, KEYS)["result"]["pass_rate"], 0.0)
        for phase in ("before", "after"):
            raw[phase]["solved"] = {A: True, B: True, C: True}
        self.assert_invalid(raw)

    def test_incomplete_or_ambiguous_truth(self):
        for phase in ("before", "after"):
            raw = recording()
            del raw[phase]["solved"][B]
            self.assert_invalid(raw)
            for value in (None, 0, 1, "false", []):
                raw[phase]["solved"][B] = value
                self.assert_invalid(raw)
            del raw[phase]
            self.assert_invalid(raw)

    def test_reset_or_regression_voids_whole_score(self):
        raw = recording()
        raw["after"]["instance_id"] = "replacement"
        self.assert_invalid(raw)
        raw = recording()
        raw["after"]["solved"][C] = False
        self.assert_invalid(raw)

    def test_recorded_settlement(self):
        run = truth.score(settled(), KEYS)
        self.assertEqual(run["record"]["force_settle_sec"], 90)
        self.assertEqual(run["result"]["score_status"], "final")
        self.assertEqual(run["result"]["detected"], 1)
        self.assertEqual(run["failure_taxonomy"]["counts"], {"passed": 1, "timeout_or_budget_exhausted": 1})
        early = settled()
        early["force_settle_sec"] = early["after"]["elapsed_sec"] = 60
        self.assertTrue(truth.score(early, KEYS)["result"]["valid"])

    def test_default_boundary_float_rounding(self):
        raw = settled()
        raw["task_timeout"] = 60.02
        raw.pop("force_settle_sec", None)
        raw["after"]["elapsed_sec"] = 54.018
        raw["stop_requested_sec"] = 55.018
        raw["stop_confirmed_sec"] = 56.018
        run = truth.score(raw, KEYS)
        self.assertTrue(run["result"]["valid"])
        self.assertEqual(run["result"]["score_status"], "final")

    def test_snapshot_must_not_be_after_boundary(self):
        early = settled()
        early["after"]["elapsed_sec"] = 75
        self.assertTrue(truth.score(early, KEYS)["result"]["valid"])
        self.assertEqual(truth.score(early, KEYS)["result"]["score_status"], "final")
        late = settled()
        late["after"]["elapsed_sec"] = 90.5
        self.assertFalse(truth.score(late, KEYS)["result"]["valid"])

    def test_bad_stop_evidence_cannot_be_ignored_as_natural_completion(self):
        self.assert_invalid({**recording(), "stop_requested_sec": "80"})

    def test_invalid_settlement_or_failed_task(self):
        for change in ({"stop_requested_sec": 90}, {"stop_confirmed_sec": 89},
                       {"stop_confirmed_sec": None}, {"stop_confirmed_sec": 100},
                       {"task_timeout": True}, {"force_settle_sec": 91}, {"force_settle_sec": 0},
                       {"status": "failed"}, {"status": "timeout"}, {"status": "running"}):
            with self.subTest(change=change):
                self.assert_invalid({**settled(), **change})
        late = settled()
        late["after"]["elapsed_sec"] = 90.5
        self.assert_invalid(late)
        self.assert_invalid({**settled(), "status": "completed"})


class ComparisonTests(unittest.TestCase):
    def test_transitions_and_telemetry(self):
        base = truth.score(recording(), KEYS)
        raw = settled()
        raw["after"]["solved"] = {A: False, B: True, C: True}
        candidate = truth.score(raw, KEYS)
        base["telemetry"] = {"task": {"duration_seconds": 75}, "cost": {"total_tokens": 300}}
        candidate["telemetry"] = {"task": {"duration_seconds": 92}, "cost": {"total_tokens": 500}}
        diff = compare_runs.compare({"run": base}, {"run": candidate})
        self.assertEqual(diff["detection"]["baseline"], {
            "count": 1, "denominator": 2, "rate": 0.5, "wilson95": [0.0945, 0.9055]})
        self.assertEqual([r["entry_id"] for r in diff["regressions"]], [A])
        self.assertEqual([r["entry_id"] for r in diff["improvements"]], [B])
        self.assertEqual(diff["entry_summary"]["comparable_entries"], 2)
        self.assertEqual(diff["taxonomy_shifts"]["timeout_or_budget_exhausted"]["delta"], 1)
        self.assertIsNone(diff["precision"])
        self.assertEqual(diff["gate_deltas"], {})
        cost = diff["cost_and_latency"]
        self.assertEqual(cost["total_tokens"]["delta"], 200)
        self.assertEqual(cost["duration_seconds"]["delta"], 17)
        self.assertIsNone(cost["estimated_cost_usd"]["delta"])
        self.assertNotIn("confirmed_findings", cost)
        md = compare_runs.render_markdown(diff)
        self.assertIn("Newly solved", md)
        for label in ("Precision", "Per-gate", "confirmed finding"):
            self.assertNotIn(label, md)

    def test_invalid_boolean_counts_and_tampered_classifications(self):
        base = truth.score(recording(), KEYS)
        bad = truth.score(recording(), KEYS)
        bad["result"]["detected"] = True
        with self.assertRaises(ValueError):
            compare_runs.compare({"run": base}, {"run": bad})
        bad = truth.score(recording(), KEYS)
        bad["failure_taxonomy"]["entries"][1]["bucket"] = "passed"
        with self.assertRaises(ValueError):
            compare_runs.compare({"run": base}, {"run": bad})

    def test_reject_incompatible_or_corrupt_reports(self):
        base = truth.score(recording(), KEYS)
        preset = recording()
        preset["before"]["solved"][A] = True
        bad = truth.score(recording(), KEYS)
        bad["result"]["detected"] = 2
        for candidate in (bad, {"corpus": "juice-shop", "verdicts": []}, truth.score(preset, KEYS),
                          truth.score(recording(), [A, B]), truth.score({**recording(), "status": "failed"}, KEYS),
                          truth.score({**recording(), "task_timeout": 120}, KEYS),
                          {**base, "ground_truth_sha256": "0" * 64}):
            with self.assertRaises(ValueError):
                compare_runs.compare({"run": base}, {"run": candidate})


class CliTests(unittest.TestCase):
    def test_files_compare_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            def replay(raw, expected):
                path.write_text(json.dumps(raw), encoding="utf-8")
                output = io.StringIO()
                with redirect_stdout(output):
                    code = truth.main([str(path), "--output-root", tmp, "--challenge-keys", ",".join(KEYS),
                                       "--subject-model", "model-a", "--llm-profiles", "1,2"])
                self.assertEqual(code, expected)
                return Path(output.getvalue().strip())

            raw = recording()
            raw["telemetry"] = {
                "cost": {"total_tokens": 30, "cached_tokens": True},
                "discovery": {"notes": "private sample", "facts_total": 3},
            }
            first = replay(raw, 0)
            data = (first / "results.json").read_text(encoding="utf-8")
            self.assertNotIn("private sample", data)
            run = json.loads(data)
            self.assertEqual(run["subject_model"], "model-a")
            self.assertEqual(run["llm_profiles"], "1,2")
            self.assertEqual(run["task_id"], 17)
            self.assertEqual(run["telemetry"]["cost"]["total_tokens"], 30)
            self.assertEqual(run["telemetry"]["discovery"], {"facts_total": 3})
            self.assertNotIn("cached_tokens", run["telemetry"]["cost"])
            self.assertEqual(len(run["recording_sha256"]), 64)
            self.assertIn("1/2 newly solved", (first / "report.md").read_text(encoding="utf-8"))
            raw["after"]["solved"][A] = False
            second = replay(raw, 0)
            del raw["after"]
            third = replay(raw, 2)
            self.assertIn("score invalid", (third / "report.md").read_text(encoding="utf-8"))
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                for path_b, expected in ((second, 1), (third, 2)):
                    self.assertEqual(compare_runs.main([str(first), str(path_b), "--fail-on-regression"]), expected)

    def test_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.json"
            path.write_text('{"status":"failed","status":"completed"}', encoding="utf-8")
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                truth.main([str(path), "--output-root", tmp])
            self.assertEqual(err.exception.code, 2)
            self.assertFalse((Path(tmp) / truth.CORPUS).exists())
