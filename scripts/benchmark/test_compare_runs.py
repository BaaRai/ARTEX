#!/usr/bin/env python3
"""Unit tests for run-to-run benchmark regression diffing (compare_runs.py).

Run: python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v
"""
from __future__ import annotations

import io
import json
import pathlib
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

import compare_runs


def _make_image_run(
    *,
    corpus: str = "juice-shop",
    subject_model: str = "model-a",
    gt_sha: str = "a" * 64,
    passed_ids: tuple[str, ...] = ("GT-001", "GT-002"),
    all_ids: tuple[str, ...] = ("GT-001", "GT-002", "GT-003", "GT-004"),
    extra_candidates: int = 1,
    total_tokens: int | None = 100000,
    cached_tokens: int | None = 40000,
    duration_seconds: float | None = 300.0,
    estimated_cost_usd: float | None = 0.5,
    buckets: dict[str, str] | None = None,
    include_telemetry: bool = True,
    include_taxonomy: bool = True,
) -> dict:
    verdicts = []
    findings = []
    fid = 1
    for gid in all_ids:
        if gid in passed_ids:
            findings.append({"id": fid, "name": f"Finding {gid}", "summary": "ok", "report": "ok"})
            verdicts.append({
                "gt_id": gid,
                "detected": True,
                "matched_finding_id": fid,
                "gates": {"component": True, "class": True, "keywords": True, "proof": True},
                "reason": "verified",
            })
            fid += 1
        else:
            verdicts.append({
                "gt_id": gid,
                "detected": False,
                "matched_finding_id": None,
                "gates": {"component": False, "class": False, "keywords": False, "proof": False},
                "reason": f"missed {gid}",
            })
    discovery_candidates = []
    for i in range(extra_candidates):
        findings.append({"id": fid, "name": f"Candidate {i}", "summary": "extra", "report": "extra"})
        discovery_candidates.append({"id": fid, "name": f"Candidate {i}"})
        fid += 1

    detected = len(passed_ids)
    n = len(all_ids)
    denom = detected + extra_candidates
    run = {
        "method_version": "bench-v2",
        "corpus": corpus,
        "ground_truth_version": "v1",
        "ground_truth_sha256": gt_sha,
        "task": {"id": 10},
        "task_status": "done",
        "subject_model": subject_model,
        "judge_model": "deepseek-chat",
        "result": {
            "ground_truth_total": n,
            "detected": detected,
            "detection_rate": round(detected / n, 4),
            "gate_totals_over_detected": {
                "component": detected,
                "class": detected,
                "keywords": detected,
                "proof": detected,
            },
            "discovery_candidates": discovery_candidates,
            "invalid_findings_excluded": [],
            "precision": round(detected / denom, 4) if denom else 0.0,
            "scanner_findings_total": len(findings),
        },
        "verdicts": verdicts,
        "findings": findings,
    }
    if include_telemetry:
        run["telemetry"] = {
            "schema_version": "bench-telemetry-v1",
            "task": {"status": "done", "duration_seconds": duration_seconds},
            "verification": {"confirmed_findings": detected},
            "cost": {
                "total_tokens": total_tokens,
                "input_tokens": (total_tokens - 20000) if total_tokens is not None else None,
                "output_tokens": 20000 if total_tokens is not None else None,
                "cached_tokens": cached_tokens,
                "estimated_cost_usd": estimated_cost_usd,
            },
        }
    if include_taxonomy:
        bmap = buckets or {}
        entries = []
        counts: dict[str, int] = {}
        for gid in all_ids:
            b = "passed" if gid in passed_ids else bmap.get(gid, "surface_missed")
            counts[b] = counts.get(b, 0) + 1
            entries.append({"gt_id": gid, "bucket": b, "reason": f"bucket={b}", "evidence": {}})
        run["failure_taxonomy"] = {
            "total": n,
            "passed": detected,
            "failed": n - detected,
            "counts": counts,
            "entries": entries,
        }
    return run


def _make_drost_run(
    drost_id: str,
    *,
    captured: bool,
    bucket: str | None = None,
    total_tokens: int = 50000,
    cached_tokens: int = 10000,
    duration_seconds: float = 120.0,
) -> dict:
    bkt = "passed" if captured else (bucket or "hypothesis_stalled")
    return {
        "method_version": "bench-v2",
        "corpus": f"drost-{drost_id}",
        "ground_truth_version": f"{drost_id}@abcdef123456",
        "task": {"id": 1},
        "task_status": "done",
        "subject_model": "model-x",
        "judge_model": "deepseek-chat",
        "result": {
            "mode": "flag-only",
            "flag_captured": captured,
            "flag_used": "flag{00000000-0000-4000-8000-000000000000}",
            "scanner_findings_total": 1 if captured else 0,
            "invalid_findings_excluded": [],
            "discovery_candidates": [],
        },
        "verdicts": None,
        "findings": [],
        "telemetry": {
            "task": {"status": "done", "duration_seconds": duration_seconds},
            "verification": {"confirmed_findings": 1 if captured else 0},
            "cost": {
                "total_tokens": total_tokens,
                "cached_tokens": cached_tokens,
                "estimated_cost_usd": None,
            },
        },
        "failure_taxonomy": {
            "total": 1,
            "passed": 1 if captured else 0,
            "failed": 0 if captured else 1,
            "counts": {bkt: 1},
            "entries": [{"gt_id": "GT-FLAG", "bucket": bkt, "reason": f"status={bkt}", "evidence": {}}],
        },
    }


class CompareRunsCoreTests(unittest.TestCase):
    def test_single_file_image_mode_improvement_with_one_regression(self):
        base = _make_image_run(
            subject_model="glm-5.2",
            passed_ids=("GT-001", "GT-002"),
            total_tokens=100000,
            cached_tokens=20000,
            duration_seconds=400.0,
            estimated_cost_usd=0.60,
            buckets={"GT-003": "surface_missed", "GT-004": "proof_missing_or_rejected"},
        )
        cand = _make_image_run(
            subject_model="glm-5.3",
            passed_ids=("GT-001", "GT-003", "GT-004"),
            total_tokens=90000,
            cached_tokens=45000,
            duration_seconds=300.0,
            estimated_cost_usd=0.45,
            buckets={"GT-002": "hypothesis_stalled"},
        )
        diff = compare_runs.compare({"juice-shop": base}, {"juice-shop": cand})

        # Detection: 2/4 -> 3/4 (+1, +25.0 pp) with Wilson 95% CIs
        det = diff["detection"]
        self.assertEqual(det["baseline"]["count"], 2)
        self.assertEqual(det["baseline"]["denominator"], 4)
        self.assertEqual(det["candidate"]["count"], 3)
        self.assertEqual(det["count_delta"], 1)
        self.assertEqual(det["rate_delta_pp"], 25.0)
        self.assertEqual(len(det["baseline"]["wilson95"]), 2)
        self.assertEqual(len(det["candidate"]["wilson95"]), 2)
        self.assertLess(det["baseline"]["wilson95"][0], det["baseline"]["rate"])
        self.assertGreater(det["baseline"]["wilson95"][1], det["baseline"]["rate"])

        # Per-gate deltas
        for g in ("component", "class", "keywords", "proof"):
            self.assertEqual(diff["gate_deltas"][g]["count_delta"], 1)
            self.assertEqual(diff["gate_deltas"][g]["rate_delta_pp"], 25.0)

        # Explicit regressions & improvements
        self.assertEqual([(r["corpus"], r["entry_id"]) for r in diff["regressions"]], [("juice-shop", "GT-002")])
        self.assertEqual(
            [(i["corpus"], i["entry_id"]) for i in diff["improvements"]],
            [("juice-shop", "GT-003"), ("juice-shop", "GT-004")],
        )
        self.assertEqual(diff["entry_summary"]["net_delta"], 1)
        self.assertFalse(diff["entry_summary"]["net_regression"])
        self.assertTrue(diff["entry_summary"]["any_regression"])

        # Cost & latency
        cl = diff["cost_and_latency"]
        self.assertEqual(cl["total_tokens"]["delta"], -10000)
        self.assertEqual(cl["cached_tokens"]["delta"], 25000)
        self.assertEqual(cl["duration_seconds"]["delta"], -100.0)
        self.assertEqual(cl["tokens_per_confirmed_finding"]["baseline"], 50000.0)
        self.assertEqual(cl["tokens_per_confirmed_finding"]["candidate"], 30000.0)
        self.assertEqual(cl["tokens_per_confirmed_finding"]["delta"], -20000.0)

        # Failure taxonomy shifts
        ts = diff["taxonomy_shifts"]
        self.assertEqual(ts["surface_missed"], {"baseline": 1, "candidate": 0, "delta": -1})
        self.assertEqual(ts["proof_missing_or_rejected"], {"baseline": 1, "candidate": 0, "delta": -1})
        self.assertEqual(ts["hypothesis_stalled"], {"baseline": 0, "candidate": 1, "delta": 1})

        # Markdown renders every major section
        md = compare_runs.render_markdown(diff)
        self.assertIn("IMPROVED", md)
        self.assertIn("## Aggregate outcomes", md)
        self.assertIn("## Per-gate deltas", md)
        self.assertIn("### Regressions (`pass -> fail`)", md)
        self.assertIn("`GT-002`", md)
        self.assertIn("### Improvements (`fail -> pass`)", md)
        self.assertIn("`GT-003`", md)
        self.assertIn("## Failure taxonomy shifts", md)

    def test_directory_drost_mode_matching_unmatched_and_net_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "baseline"
            cdir = root / "candidate"
            for cid, b_cap, c_cap in (
                ("DBEN-v1-001", True, False),
                ("DBEN-v1-002", True, False),
                ("DBEN-v1-003", False, True),
            ):
                bp = bdir / f"drost-{cid}" / "20260601-100000" / "results.json"
                cp = cdir / f"drost-{cid}" / "20260602-100000" / "results.json"
                bp.parent.mkdir(parents=True, exist_ok=True)
                cp.parent.mkdir(parents=True, exist_ok=True)
                bp.write_text(json.dumps(_make_drost_run(cid, captured=b_cap)), encoding="utf-8")
                cp.write_text(json.dumps(_make_drost_run(cid, captured=c_cap, bucket="timeout_or_budget_exhausted")), encoding="utf-8")
            # Extra unmatched challenge in candidate
            extra = cdir / "drost-DBEN-v1-099" / "20260602-100000" / "results.json"
            extra.parent.mkdir(parents=True, exist_ok=True)
            extra.write_text(json.dumps(_make_drost_run("DBEN-v1-099", captured=True)), encoding="utf-8")

            b_runs, b_meta = compare_runs.load_runs(bdir)
            c_runs, c_meta = compare_runs.load_runs(cdir)
            diff = compare_runs.compare(b_runs, c_runs, baseline_meta=b_meta, candidate_meta=c_meta)

            self.assertEqual(diff["matched_count"], 3)
            self.assertEqual(diff["unmatched_candidate"], ["drost-DBEN-v1-099"])
            self.assertEqual(diff["flag_capture"]["baseline"]["count"], 2)
            self.assertEqual(diff["flag_capture"]["candidate"]["count"], 1)
            self.assertEqual(diff["flag_capture"]["count_delta"], -1)
            self.assertEqual(len(diff["regressions"]), 2)
            self.assertEqual(len(diff["improvements"]), 1)
            self.assertTrue(diff["entry_summary"]["net_regression"])

    def test_legacy_results_without_telemetry_or_taxonomy_still_diff_cleanly(self):
        base = _make_image_run(passed_ids=("GT-001",), include_telemetry=False, include_taxonomy=False)
        cand = _make_image_run(passed_ids=("GT-001", "GT-002"), include_telemetry=False, include_taxonomy=False)
        diff = compare_runs.compare({"juice-shop": base}, {"juice-shop": cand})
        self.assertEqual(diff["detection"]["count_delta"], 1)
        self.assertIsNone(diff["cost_and_latency"]["total_tokens"]["baseline"])
        self.assertIsNone(diff["cost_and_latency"]["duration_seconds"]["delta"])
        self.assertIn("passed", diff["taxonomy_shifts"])
        md = compare_runs.render_markdown(diff)
        self.assertIn("n/a", md)


class CompareRunsCliAndSafetyTests(unittest.TestCase):
    def _write_pair(self, tmp: str, base_pass: tuple[str, ...], cand_pass: tuple[str, ...]):
        root = pathlib.Path(tmp)
        bf = root / "base" / "results.json"
        cf = root / "cand" / "results.json"
        bf.parent.mkdir(parents=True, exist_ok=True)
        cf.parent.mkdir(parents=True, exist_ok=True)
        bf.write_text(json.dumps(_make_image_run(passed_ids=base_pass)), encoding="utf-8")
        cf.write_text(json.dumps(_make_image_run(passed_ids=cand_pass)), encoding="utf-8")
        return bf, cf

    def test_cli_fail_on_regression_exit_codes_and_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            bf, cf = self._write_pair(tmp, ("GT-001", "GT-002"), ("GT-001",))
            out_json = pathlib.Path(tmp) / "out" / "diff.json"

            # Without --fail-on-regression -> exit 0 even when regressed
            rc = compare_runs.main([str(bf), str(cf), "--format", "json", "--out", str(out_json)])
            self.assertEqual(rc, 0)
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(parsed["entry_summary"]["net_regression"])

            # With --fail-on-regression -> exit 1
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_fail = compare_runs.main([str(bf), str(cf), "--fail-on-regression"])
            self.assertEqual(rc_fail, 1)
            self.assertIn("NET REGRESSION", buf.getvalue())

    def test_cli_fail_on_regression_exits_0_when_net_zero_or_improved(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1 regression (GT-002) + 1 improvement (GT-003) => net delta 0
            bf, cf = self._write_pair(tmp, ("GT-001", "GT-002"), ("GT-001", "GT-003"))
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = compare_runs.main([str(bf), str(cf), "--fail-on-regression"])
            self.assertEqual(rc, 0)
            self.assertIn("NO NET REGRESSION", buf.getvalue())

    def test_cli_rejects_missing_or_invalid_json_safely(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = pathlib.Path(tmp) / "bad.json"
            bad.write_text("[1, 2, 3]", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = compare_runs.main([str(bad), str(bad)])
            self.assertEqual(rc, 2)
            self.assertIn("expected a JSON object", err.getvalue())

    def test_safe_loader_enforces_size_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = pathlib.Path(tmp) / "results.json"
            f.write_text(json.dumps({"corpus": "x", "result": {}}), encoding="utf-8")
            orig = compare_runs.MAX_JSON_BYTES
            try:
                compare_runs.MAX_JSON_BYTES = 5
                with self.assertRaisesRegex(ValueError, "safety limit"):
                    compare_runs.load_runs(f)
            finally:
                compare_runs.MAX_JSON_BYTES = orig

    def test_duplicate_runs_select_latest_and_gt_hash_mismatch_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "base"
            cdir = root / "cand"
            r1 = bdir / "juice-shop" / "20260601-100000" / "results.json"
            r2 = bdir / "juice-shop" / "20260601-120000" / "results.json"
            rc = cdir / "juice-shop" / "20260602-100000" / "results.json"
            for p in (r1, r2, rc):
                p.parent.mkdir(parents=True, exist_ok=True)
            r1.write_text(json.dumps(_make_image_run(passed_ids=("GT-001",), gt_sha="1" * 64)), encoding="utf-8")
            r2.write_text(json.dumps(_make_image_run(passed_ids=("GT-001", "GT-002"), gt_sha="1" * 64)), encoding="utf-8")
            rc.write_text(json.dumps(_make_image_run(passed_ids=("GT-001", "GT-002", "GT-003"), gt_sha="2" * 64)), encoding="utf-8")

            b_runs, b_meta = compare_runs.load_runs(bdir)
            c_runs, c_meta = compare_runs.load_runs(cdir)
            self.assertEqual(b_meta["duplicate_runs_overwritten"], 1)
            diff = compare_runs.compare(b_runs, c_runs, baseline_meta=b_meta, candidate_meta=c_meta)
            self.assertEqual(diff["detection"]["baseline"]["count"], 2)
            self.assertEqual(diff["detection"]["candidate"]["count"], 3)
            self.assertTrue(any("ground_truth_sha256 changed" in w for w in diff["warnings"]))

    def test_non_overlapping_corpora_returns_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bdir = root / "base"
            cdir = root / "cand"
            bf = bdir / "drost-DBEN-v1-001" / "results.json"
            cf = cdir / "drost-DBEN-v1-002" / "results.json"
            bf.parent.mkdir(parents=True, exist_ok=True)
            cf.parent.mkdir(parents=True, exist_ok=True)
            bf.write_text(json.dumps(_make_drost_run("DBEN-v1-001", captured=True)), encoding="utf-8")
            cf.write_text(json.dumps(_make_drost_run("DBEN-v1-002", captured=True)), encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc = compare_runs.main([str(bdir), str(cdir)])
            self.assertEqual(rc, 2)
            self.assertIn("no overlapping corpora", err.getvalue())


if __name__ == "__main__":
    unittest.main()
