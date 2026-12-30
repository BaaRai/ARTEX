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

    def test_unique_finding_credit_uses_producer_taxonomy_and_gt_order_for_legacy(self):
        # Legacy run (no failure_taxonomy): judge emitted [GT-002, GT-001] both matching finding id=1.
        # GT order must credit GT-001, NOT GT-002!
        base = _make_image_run(passed_ids=("GT-001",), all_ids=("GT-001", "GT-002"), include_taxonomy=False)
        base["verdicts"] = [
            {"gt_id": "GT-002", "detected": True, "matched_finding_id": 1,
             "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "dup"},
            {"gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
             "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "first"},
        ]
        entries = compare_runs._credited_entry_map(base)
        self.assertTrue(entries["GT-001"]["passed"])
        self.assertFalse(entries["GT-002"]["passed"])

        # Producer taxonomy explicitly credited GT-002 in its GT order (e.g. GT-002 came before GT-001).
        with_tax = _make_image_run(passed_ids=("GT-002",), all_ids=("GT-002", "GT-001"), include_taxonomy=True)
        with_tax["verdicts"] = [
            {"gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
             "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "dup"},
            {"gt_id": "GT-002", "detected": True, "matched_finding_id": 1,
             "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "credited"},
        ]
        entries_tax = compare_runs._credited_entry_map(with_tax)
        self.assertTrue(entries_tax["GT-002"]["passed"])
        self.assertFalse(entries_tax["GT-001"]["passed"])

    def test_legacy_flag_only_attribution_does_not_blindly_assume_reported(self):
        flag = "flag{11111111-1111-4111-8111-111111111111}"
        # 1. Legacy run with flag_captured=True and findings=[] -> passed=True, bucket=unknown.
        legacy_empty = _make_drost_run("DBEN-v1-001", captured=True)
        del legacy_empty["failure_taxonomy"]
        legacy_empty["result"]["flag_used"] = flag
        legacy_empty["findings"] = []
        e1 = compare_runs._credited_entry_map(legacy_empty)["GT-FLAG"]
        self.assertTrue(e1["passed"])
        self.assertEqual(e1["bucket"], "unknown")

        # 2. Legacy run with flag present in a valid finding -> passed=True, bucket=passed.
        legacy_valid = _make_drost_run("DBEN-v1-001", captured=True)
        del legacy_valid["failure_taxonomy"]
        legacy_valid["result"]["flag_used"] = flag
        legacy_valid["findings"] = [{"id": 1, "name": "Bug", "summary": f"Got {flag}", "report": "PoC"}]
        e2 = compare_runs._credited_entry_map(legacy_valid)["GT-FLAG"]
        self.assertTrue(e2["passed"])
        self.assertEqual(e2["bucket"], "passed")

        # 3. Legacy run with findings present, none containing flag -> passed=True, bucket=captured_not_reported.
        legacy_deep = _make_drost_run("DBEN-v1-001", captured=True)
        del legacy_deep["failure_taxonomy"]
        legacy_deep["result"]["flag_used"] = flag
        legacy_deep["findings"] = [{"id": 1, "name": "Decoy", "summary": "No flag here", "report": "Decoy"}]
        e3 = compare_runs._credited_entry_map(legacy_deep)["GT-FLAG"]
        self.assertTrue(e3["passed"])
        self.assertEqual(e3["bucket"], "captured_not_reported")

    def test_cost_and_latency_deltas_use_paired_observations_only(self):
        # Corpus A has telemetry on both sides; Corpus B has telemetry ONLY on candidate.
        b_runs = {
            "drost-DBEN-v1-001": _make_drost_run("DBEN-v1-001", captured=True, total_tokens=40000, duration_seconds=100.0),
            "drost-DBEN-v1-002": {**_make_drost_run("DBEN-v1-002", captured=True), "telemetry": {}},
        }
        c_runs = {
            "drost-DBEN-v1-001": _make_drost_run("DBEN-v1-001", captured=True, total_tokens=30000, duration_seconds=80.0),
            "drost-DBEN-v1-002": _make_drost_run("DBEN-v1-002", captured=True, total_tokens=999000, duration_seconds=999.0),
        }
        diff = compare_runs.compare(b_runs, c_runs)
        cl = diff["cost_and_latency"]
        # Must aggregate ONLY the 1 paired run (40k -> 30k, -10k), ignoring unpaired 999k!
        self.assertEqual(cl["total_tokens"]["paired_n"], 1)
        self.assertEqual(cl["total_tokens"]["baseline"], 40000)
        self.assertEqual(cl["total_tokens"]["candidate"], 30000)
        self.assertEqual(cl["total_tokens"]["delta"], -10000)
        self.assertEqual(cl["duration_seconds"]["paired_n"], 1)
        self.assertEqual(cl["duration_seconds"]["delta"], -20.0)
        self.assertEqual(cl["runs_with_token_telemetry"], {"baseline": 1, "candidate": 2, "paired": 1})

        # Disjoint telemetry (baseline only on run 1, candidate only on run 2) -> paired_n == 0, delta unavailable.
        b_disj = {
            "drost-DBEN-v1-001": _make_drost_run("DBEN-v1-001", captured=True, total_tokens=40000, duration_seconds=100.0),
            "drost-DBEN-v1-002": {**_make_drost_run("DBEN-v1-002", captured=True), "telemetry": {}},
        }
        c_disj = {
            "drost-DBEN-v1-001": {**_make_drost_run("DBEN-v1-001", captured=True), "telemetry": {}},
            "drost-DBEN-v1-002": _make_drost_run("DBEN-v1-002", captured=True, total_tokens=50000, duration_seconds=120.0),
        }
        diff_disj = compare_runs.compare(b_disj, c_disj)
        self.assertEqual(diff_disj["cost_and_latency"]["total_tokens"]["paired_n"], 0)
        self.assertIsNone(diff_disj["cost_and_latency"]["total_tokens"]["baseline"])
        self.assertIsNone(diff_disj["cost_and_latency"]["total_tokens"]["candidate"])
        self.assertIsNone(diff_disj["cost_and_latency"]["total_tokens"]["delta"])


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

    def test_out_refuses_aliasing_input_file_hardlink_or_directory_entry(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            bf, cf = self._write_pair(tmp, ("GT-001", "GT-002"), ("GT-001", "GT-002"))
            orig_base = bf.read_text(encoding="utf-8")
            orig_cand = cf.read_text(encoding="utf-8")

            # Direct alias to baseline file
            err = io.StringIO()
            with redirect_stderr(err):
                rc = compare_runs.main([str(bf), str(cf), "--out", str(bf)])
            self.assertEqual(rc, 2)
            self.assertIn("aliases input", err.getvalue())
            self.assertEqual(bf.read_text(encoding="utf-8"), orig_base)

            # Direct alias to candidate file inside directory mode
            err2 = io.StringIO()
            with redirect_stderr(err2):
                rc2 = compare_runs.main([str(bf.parent), str(cf.parent), "--out", str(cf)])
            self.assertEqual(rc2, 2)
            self.assertIn("aliases input", err2.getvalue())
            self.assertEqual(cf.read_text(encoding="utf-8"), orig_cand)

            # Hard link alias to candidate file
            hardlink = pathlib.Path(tmp) / "cand_hardlink.json"
            try:
                os.link(cf, hardlink)
            except OSError:
                hardlink = None
            if hardlink is not None:
                err3 = io.StringIO()
                with redirect_stderr(err3):
                    rc3 = compare_runs.main([str(bf), str(cf), "--out", str(hardlink)])
                self.assertEqual(rc3, 2)
                self.assertIn("aliases input", err3.getvalue())
                self.assertEqual(cf.read_text(encoding="utf-8"), orig_cand)

            # Symlink alias to baseline file (where supported by platform/privileges)
            symlink = pathlib.Path(tmp) / "base_symlink.json"
            try:
                os.symlink(bf, symlink)
            except OSError:
                symlink = None
            if symlink is not None:
                err4 = io.StringIO()
                with redirect_stderr(err4):
                    rc4 = compare_runs.main([str(bf), str(cf), "--out", str(symlink)])
                self.assertEqual(rc4, 2)
                self.assertIn("aliases input", err4.getvalue())
                self.assertEqual(bf.read_text(encoding="utf-8"), orig_base)

    def test_fail_on_regression_exits_2_when_runs_are_not_comparable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            bf = root / "base.json"
            cf = root / "cand.json"
            # Disjoint GT entry IDs + different GT SHA => not comparable!
            bf.write_text(json.dumps(_make_image_run(all_ids=("GT-001", "GT-002"), passed_ids=("GT-001",), gt_sha="1" * 64)), encoding="utf-8")
            cf.write_text(json.dumps(_make_image_run(all_ids=("GT-901", "GT-902"), passed_ids=("GT-901",), gt_sha="2" * 64)), encoding="utf-8")

            b_runs, b_meta = compare_runs.load_runs(bf)
            c_runs, c_meta = compare_runs.load_runs(cf)
            diff = compare_runs.compare(b_runs, c_runs, baseline_meta=b_meta, candidate_meta=c_meta)
            self.assertFalse(diff["comparable"])
            self.assertIn("NOT COMPARABLE", compare_runs.render_markdown(diff))

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = compare_runs.main([str(bf), str(cf), "--fail-on-regression"])
            self.assertEqual(rc, 2)
            self.assertIn("cannot evaluate --fail-on-regression", err_buf.getvalue())

    def test_judged_drost_deep_capture_attribution_does_not_cause_false_regression(self):
        # Baseline & candidate are both judged Drost runs where GT-FLAG passed judge scoring
        # (detected=True, proof=True) and flag_captured=True, but candidate attributed GT-FLAG
        # to captured_not_reported (deep scan). Judged credit must stay passed=True, attribution
        # shift is recorded separately, and --fail-on-regression must exit 0.
        base = _make_image_run(
            corpus="drost-DBEN-v1-001", all_ids=("GT-FLAG",), passed_ids=("GT-FLAG",),
            buckets={"GT-FLAG": "passed"},
        )
        base["result"]["flag_captured"] = True
        cand = _make_image_run(
            corpus="drost-DBEN-v1-001", all_ids=("GT-FLAG",), passed_ids=("GT-FLAG",),
            buckets={"GT-FLAG": "passed"},
        )
        cand["result"]["flag_captured"] = True
        cand["failure_taxonomy"] = {
            "total": 1, "passed": 0, "failed": 1,
            "counts": {"captured_not_reported": 1},
            "entries": [{"gt_id": "GT-FLAG", "bucket": "captured_not_reported", "reason": "deep scan hit", "evidence": {}}],
        }
        diff = compare_runs.compare({"drost-DBEN-v1-001": base}, {"drost-DBEN-v1-001": cand})
        self.assertTrue(diff["comparable"])
        self.assertEqual(diff["regressions"], [])
        self.assertEqual(diff["entry_summary"]["unchanged_pass"], 1)
        self.assertFalse(diff["entry_summary"]["net_regression"])
        self.assertEqual(len(diff["attribution_shifts"]), 1)
        self.assertEqual(diff["attribution_shifts"][0]["candidate_bucket"], "captured_not_reported")

        with tempfile.TemporaryDirectory() as tmp:
            bf = pathlib.Path(tmp) / "base.json"
            cf = pathlib.Path(tmp) / "cand.json"
            bf.write_text(json.dumps(base), encoding="utf-8")
            cf.write_text(json.dumps(cand), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = compare_runs.main([str(bf), str(cf), "--fail-on-regression"])
            self.assertEqual(rc, 0)

    def test_mixed_outcome_sources_compare_common_flag_and_skip_entry_transitions(self):
        # Baseline is flag-only (verdicts=None, flag_captured=True -> outcome_source="flag").
        # Candidate is judged Drost (verdicts=[GT-FLAG detected=False], flag_captured=True -> outcome_source="judge").
        # Must compare common flag_capture (1/1 -> 1/1), skip mismatched-source entry transition,
        # not count mismatched entry in comparable_entries, and NOT report a false regression!
        base = _make_drost_run("DBEN-v1-007", captured=True)
        cand = _make_image_run(
            corpus="drost-DBEN-v1-007", all_ids=("GT-FLAG",), passed_ids=(),
            buckets={"GT-FLAG": "proof_missing_or_rejected"},
        )
        cand["result"]["flag_captured"] = True
        diff = compare_runs.compare({"drost-DBEN-v1-007": base}, {"drost-DBEN-v1-007": cand})
        self.assertTrue(diff["comparable"])
        self.assertEqual(diff["flag_capture"]["baseline"]["count"], 1)
        self.assertEqual(diff["flag_capture"]["candidate"]["count"], 1)
        self.assertEqual(diff["flag_capture"]["count_delta"], 0)
        self.assertEqual(diff["entry_summary"]["comparable_entries"], 0)
        self.assertEqual(diff["entry_summary"]["mismatched_source_entries_skipped"], 1)
        self.assertEqual(diff["regressions"], [])
        self.assertFalse(diff["entry_summary"]["net_regression"])

        # When common flag outcome actually regresses (True -> False) on a mixed-mode pair,
        # flag_capture delta catches the net regression even with entry comparison skipped.
        cand_miss = _make_image_run(corpus="drost-DBEN-v1-007", all_ids=("GT-FLAG",), passed_ids=())
        cand_miss["result"]["flag_captured"] = False
        diff_reg = compare_runs.compare({"drost-DBEN-v1-007": base}, {"drost-DBEN-v1-007": cand_miss})
        self.assertTrue(diff_reg["comparable"])
        self.assertEqual(diff_reg["flag_capture"]["count_delta"], -1)
        self.assertTrue(diff_reg["entry_summary"]["net_regression"])

        # Mixed-mode pair with NO common flag outcome (flag-only vs image-mode without flag_captured) -> not comparable!
        img_no_flag = _make_image_run(corpus="drost-DBEN-v1-007", all_ids=("GT-FLAG",), passed_ids=())
        diff_incomp = compare_runs.compare({"drost-DBEN-v1-007": base}, {"drost-DBEN-v1-007": img_no_flag})
        self.assertFalse(diff_incomp["comparable"])


if __name__ == "__main__":
    unittest.main()
