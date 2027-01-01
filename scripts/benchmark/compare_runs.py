#!/usr/bin/env python3
"""Run-to-run regression diffing for ARTEX benchmark results.

Compares a baseline and candidate benchmark run (each either a single
results.json file or a directory containing multiple results.json runs matched
by corpus / drost_id) and reports:
  - aggregate detection & flag-capture deltas with Wilson 95% confidence intervals
  - per-gate deltas (component, class, keywords, proof)
  - explicit per-challenge / per-entry regressions (pass -> fail) and
    improvements (fail -> pass)
  - cost & latency deltas (tokens, cached tokens, duration, tokens per confirmed finding)
  - failure-taxonomy bucket shifts

Strictly read-only on input files (writes only when --out is given).
Stdlib-only Python 3.10+.

Usage:
  python3 scripts/benchmark/compare_runs.py baseline/ candidate/
  python3 scripts/benchmark/compare_runs.py a/results.json b/results.json --format json
  python3 scripts/benchmark/compare_runs.py baseline/ candidate/ --fail-on-regression --out diff.md
"""
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import re
import sys
from typing import Any

import juice_shop_truth as truth
import telemetry as bench_telemetry

MAX_JSON_BYTES = 20 * 1024 * 1024  # 20 MiB per results.json
MAX_RESULT_FILES = 500
GATE_NAMES: tuple[str, ...] = ("component", "class", "keywords", "proof")
_DROST_ID_RE = re.compile(r"DBEN-v(\d+)-(\d{3})", re.IGNORECASE)


# ---------------------------------------------------------------- statistics

def wilson(p_hat: float, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score 95% confidence interval for a binomial proportion."""
    if n <= 0:
        return (0.0, 0.0)
    p = min(max(float(p_hat), 0.0), 1.0)
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def _rate_block(k: int, n: int) -> dict[str, Any]:
    rate = round(k / n, 4) if n > 0 else 0.0
    lo, hi = wilson(k / n if n > 0 else 0.0, n)
    return {
        "count": k,
        "denominator": n,
        "rate": rate,
        "wilson95": [round(lo, 4), round(hi, 4)],
    }


def _num_delta(
    base: float | int | None,
    cand: float | int | None,
    digits: int = 2,
    *,
    paired_n: int | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "baseline": base,
        "candidate": cand,
        "delta": None,
        "pct_change": None,
    }
    if paired_n is not None:
        out["paired_n"] = paired_n
    if base is None or cand is None or (paired_n is not None and paired_n == 0):
        out["baseline"] = None if paired_n == 0 else base
        out["candidate"] = None if paired_n == 0 else cand
        return out
    diff = cand - base
    if isinstance(base, int) and isinstance(cand, int):
        delta_val: int | float = int(diff)
    else:
        delta_val = round(float(diff), digits)
    pct = round(100.0 * float(diff) / float(base), 2) if base != 0 else None
    out["delta"] = delta_val
    out["pct_change"] = pct
    return out


def _gt_id_sort_key(gt_id: str) -> tuple[Any, ...]:
    """Natural sort key for recovering deterministic GT order (e.g. GT-001 < GT-002 < GT-010)."""
    parts = re.split(r"(\d+)", str(gt_id))
    return tuple((0, int(tok)) if tok.isdigit() else (1, tok.lower()) for tok in parts if tok)


def _validate_out_path(out_path: pathlib.Path, input_paths: list[pathlib.Path]) -> None:
    """Refuse --out paths that alias any input file/directory (resolved, symlink, or hard link)."""
    out_resolved = out_path.resolve(strict=False)
    if out_path.exists() and out_path.is_dir():
        raise ValueError(f"--out {out_path} is a directory; refusing to write")
    for inp in input_paths:
        inp_resolved = inp.resolve(strict=False)
        if out_resolved == inp_resolved:
            raise ValueError(f"--out {out_path} aliases input path {inp}; refusing to overwrite input")
        if out_path.exists() and inp.exists():
            try:
                if os.path.samefile(out_path, inp):
                    raise ValueError(f"--out {out_path} aliases input file {inp}; refusing to overwrite input")
            except OSError:
                pass


# ---------------------------------------------------------------- safe loading

def _safe_load_json(path: pathlib.Path, root: pathlib.Path | None = None) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    if root is not None:
        root_resolved = root.resolve(strict=True)
        try:
            resolved.relative_to(root_resolved)
        except ValueError as exc:
            raise ValueError(f"refusing path outside root {root_resolved}: {path}") from exc
    if not resolved.is_file():
        raise ValueError(f"not a regular file: {path}")
    size = resolved.stat().st_size
    if size > MAX_JSON_BYTES:
        raise ValueError(f"file exceeds {MAX_JSON_BYTES} byte safety limit: {path} ({size} bytes)")
    raw = resolved.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and _is_truth(data):
            data = json.loads(raw, object_pairs_hook=truth.unique_fields)
    except ValueError as exc:
        raise ValueError(f"invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"expected a JSON object in {path}, got {type(data).__name__}")
    return data


def _is_truth(run: dict[str, Any]) -> bool:
    return run.get("mode") == truth.MODE or ("record" in run and "challenge_keys" in run)


def canonical_run_key(run: dict[str, Any], fallback: str = "") -> str:
    """Stable match key for pairing baseline & candidate runs (drost_id or corpus)."""
    drost_id = str(run.get("drost_id") or "").strip()
    if drost_id:
        m = _DROST_ID_RE.search(drost_id)
        if m:
            return f"drost-DBEN-v{m.group(1)}-{m.group(2)}"
        return f"drost-{drost_id}"
    corpus = str(run.get("corpus") or "").strip()
    if corpus:
        m = _DROST_ID_RE.search(corpus)
        if m:
            return f"drost-DBEN-v{m.group(1)}-{m.group(2)}"
        return corpus
    gt_ver = str(run.get("ground_truth_version") or "").strip()
    m = _DROST_ID_RE.search(gt_ver)
    if m:
        return f"drost-DBEN-v{m.group(1)}-{m.group(2)}"
    return fallback or "unknown"


def load_runs(path_like: str | pathlib.Path) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Load a single results.json file or a directory of results.json runs.

    Returns (runs_by_key, meta). When multiple runs share the same corpus/drost_id
    inside one directory, the latest by sorted relative path is selected and the
    overwritten count is recorded in meta['duplicate_runs_overwritten'].
    """
    p = pathlib.Path(path_like)
    if not p.exists():
        raise FileNotFoundError(f"input path does not exist: {p}")

    runs: dict[str, dict[str, Any]] = {}
    duplicates = 0

    if p.is_file():
        data = _safe_load_json(p)
        key = canonical_run_key(data, fallback=p.stem)
        data = dict(data)
        resolved_str = str(p.resolve(strict=True))
        data["_source_path"] = resolved_str
        runs[key] = data
        return runs, {
            "input": str(p),
            "kind": "file",
            "files_loaded": 1,
            "duplicate_runs_overwritten": 0,
            "source_paths": [resolved_str],
        }

    if not p.is_dir():
        raise ValueError(f"input path is neither file nor directory: {p}")

    root = p.resolve(strict=True)
    direct = root / "results.json"
    if direct.is_file():
        candidates = [direct]
    else:
        candidates = sorted(
            f for f in root.rglob("results.json")
            if f.is_file() and not f.is_symlink()
        )
        if not candidates:
            # Also support flat directories of *.json benchmark result files.
            candidates = sorted(
                f for f in root.glob("*.json")
                if f.is_file() and not f.is_symlink()
            )

    if len(candidates) > MAX_RESULT_FILES:
        raise ValueError(
            f"directory {p} contains {len(candidates)} candidate files (safety cap {MAX_RESULT_FILES})"
        )
    if not candidates:
        raise ValueError(f"no results.json files found under {p}")

    loaded = 0
    source_paths: list[str] = [str(root)]
    for fpath in candidates:
        resolved_str = str(fpath.resolve(strict=True))
        source_paths.append(resolved_str)
        data = _safe_load_json(fpath, root=root)
        if "result" not in data and "verdicts" not in data and not _is_truth(data):
            continue
        key = canonical_run_key(data, fallback=fpath.parent.name or fpath.stem)
        item = dict(data)
        item["_source_path"] = resolved_str
        if key in runs:
            duplicates += 1
        runs[key] = item
        loaded += 1

    if not runs:
        raise ValueError(f"no valid benchmark result JSON objects found under {p}")

    return runs, {
        "input": str(p),
        "kind": "directory",
        "files_loaded": loaded,
        "duplicate_runs_overwritten": duplicates,
        "source_paths": source_paths,
    }


# ---------------------------------------------------------------- per-run extraction

def _credited_entry_map(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return {entry_id: {passed, gates, reason, bucket, outcome_source}} for a single run."""
    result = run.get("result") if isinstance(run.get("result"), dict) else {}
    verdicts = run.get("verdicts")
    findings = run.get("findings") if isinstance(run.get("findings"), list) else []
    tax = run.get("failure_taxonomy") if isinstance(run.get("failure_taxonomy"), dict) else None
    tax_by_id: dict[str, dict[str, Any]] = {}
    gt_order: dict[str, int] = {}
    if tax and isinstance(tax.get("entries"), list):
        for idx, e in enumerate(tax["entries"]):
            if isinstance(e, dict) and e.get("gt_id"):
                gid = str(e["gt_id"])
                tax_by_id[gid] = e
                gt_order.setdefault(gid, idx)

    invalid_ids = set(result.get("invalid_findings_excluded") or [])
    traffic_failures = result.get("traffic_verification_failures")
    if not isinstance(traffic_failures, dict):
        traffic_failures = {}

    if isinstance(verdicts, list):
        # Order verdicts in canonical GT order (producer failure_taxonomy order when
        # available, otherwise deterministic natural GT-ID order) rather than arbitrary
        # LLM judge response order, so unique-finding credit matches run_bench.tally().
        # Keep judged passage strictly derived from scoring rules (verdicts + unique
        # finding credit) so Drost flag attribution (e.g. captured_not_reported) never
        # overrides a credited judge verdict.
        valid_verdicts = [v for v in verdicts if isinstance(v, dict) and str(v.get("gt_id") or "")]
        if gt_order:
            ordered_verdicts = sorted(
                valid_verdicts,
                key=lambda v: (gt_order.get(str(v.get("gt_id")), len(gt_order)), _gt_id_sort_key(str(v.get("gt_id")))),
            )
        else:
            ordered_verdicts = sorted(valid_verdicts, key=lambda v: _gt_id_sort_key(str(v.get("gt_id"))))

        used_finding_keys: set[tuple[type, Any]] = set()
        entries: dict[str, dict[str, Any]] = {}
        for v in ordered_verdicts:
            gt_id = str(v.get("gt_id") or "")
            gates = v.get("gates") if isinstance(v.get("gates"), dict) else {}
            mid = v.get("matched_finding_id")
            mkey = (type(mid), mid)
            eligible = (
                v.get("detected") is True
                and bool(gates.get("proof"))
                and type(mid) in (int, str)
                and mid not in invalid_ids
                and str(mid) not in traffic_failures
            )
            passed = eligible and mkey not in used_finding_keys
            if passed:
                used_finding_keys.add(mkey)
            t_entry = tax_by_id.get(gt_id)
            if t_entry is None:
                t_entry = bench_telemetry.classify_failure(
                    {"id": gt_id},
                    judge_verdict=v,
                    findings=findings,
                    telemetry=run.get("telemetry") if isinstance(run.get("telemetry"), dict) else None,
                    terminal_status=str(run.get("task_status") or ""),
                    credited=passed,
                )
            entries[gt_id] = {
                "passed": passed,
                "gates": {g: bool(gates.get(g)) for g in GATE_NAMES},
                "reason": str(v.get("reason") or t_entry.get("reason") or ""),
                "bucket": str(t_entry.get("bucket") or ("passed" if passed else "unknown")),
                "outcome_source": "judge",
            }
        return entries

    # Flag-only drost run (verdicts is None).
    if "flag_captured" in result and result["flag_captured"] is not None:
        captured = bool(result["flag_captured"])
        t_entry = tax_by_id.get("GT-FLAG")
        if t_entry is None:
            if captured:
                flag_used = str(result.get("flag_used") or "").strip()
                valid_fs = [
                    f for f in findings
                    if isinstance(f, dict) and (str(f.get("summary") or "").strip() or str(f.get("report") or "").strip())
                ]
                if flag_used and findings:
                    in_valid = any(
                        flag_used in str(f.get(k) or "")
                        for f in valid_fs
                        for k in ("name", "summary", "report")
                    )
                    if in_valid:
                        t_entry = bench_telemetry.classify_failure(
                            {"id": "GT-FLAG"},
                            findings=findings,
                            telemetry=run.get("telemetry") if isinstance(run.get("telemetry"), dict) else None,
                            terminal_status=str(run.get("task_status") or ""),
                            drost_flag_found=True,
                            deep_scan_hit=False,
                        )
                    else:
                        t_entry = bench_telemetry.classify_failure(
                            {"id": "GT-FLAG"},
                            findings=findings,
                            telemetry=run.get("telemetry") if isinstance(run.get("telemetry"), dict) else None,
                            terminal_status=str(run.get("task_status") or ""),
                            drost_flag_found=False,
                            deep_scan_hit=True,
                        )
                else:
                    # Legacy result with no findings/flag_used cannot distinguish reported
                    # finding vs deep-scan capture; keep flag outcome passed=True while
                    # reporting attribution honestly as unknown.
                    t_entry = {
                        "gt_id": "GT-FLAG",
                        "bucket": "unknown",
                        "reason": "Legacy flag capture lacks findings/attribution metadata to verify whether the flag was promoted to a valid finding.",
                        "evidence": {"flag_captured": True, "findings_count": len(findings)},
                    }
            else:
                t_entry = bench_telemetry.classify_failure(
                    {"id": "GT-FLAG"},
                    findings=findings,
                    telemetry=run.get("telemetry") if isinstance(run.get("telemetry"), dict) else None,
                    terminal_status=str(run.get("task_status") or ""),
                    drost_flag_found=False,
                    deep_scan_hit=False,
                )
        return {
            "GT-FLAG": {
                "passed": captured,
                "gates": None,
                "reason": str(t_entry.get("reason") or ""),
                "bucket": str(t_entry.get("bucket") or ("passed" if captured else "unknown")),
                "outcome_source": "flag",
            }
        }
    return {}


def _run_taxonomy_counts(run: dict[str, Any], entries: dict[str, dict[str, Any]]) -> dict[str, int]:
    tax = run.get("failure_taxonomy")
    if isinstance(tax, dict) and isinstance(tax.get("counts"), dict):
        return {str(k): int(v) for k, v in tax["counts"].items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
    counts: dict[str, int] = {}
    for e in entries.values():
        b = str(e.get("bucket") or "unknown")
        counts[b] = counts.get(b, 0) + 1
    return counts


def _extract_run_cost_latency(run: dict[str, Any]) -> dict[str, Any]:
    tel = run.get("telemetry") if isinstance(run.get("telemetry"), dict) else {}
    task = tel.get("task") if isinstance(tel.get("task"), dict) else {}
    cost = tel.get("cost") if isinstance(tel.get("cost"), dict) else {}
    verif = tel.get("verification") if isinstance(tel.get("verification"), dict) else {}
    result = run.get("result") if isinstance(run.get("result"), dict) else {}

    def _int_or_none(v: Any) -> int | None:
        if isinstance(v, bool) or v is None:
            return None
        if isinstance(v, int):
            return v
        if isinstance(v, float) and math.isfinite(v):
            return int(v)
        return None

    def _float_or_none(v: Any) -> float | None:
        if isinstance(v, bool) or v is None:
            return None
        if isinstance(v, (int, float)) and math.isfinite(float(v)):
            return float(v)
        return None

    total_tokens = _int_or_none(cost.get("total_tokens"))
    input_tokens = _int_or_none(cost.get("input_tokens"))
    output_tokens = _int_or_none(cost.get("output_tokens"))
    cached_tokens = _int_or_none(cost.get("cached_tokens"))
    if cached_tokens is None:
        cached_tokens = _int_or_none(cost.get("cache_read_tokens"))
    duration = _float_or_none(task.get("duration_seconds"))
    est_cost = _float_or_none(cost.get("estimated_cost_usd"))

    # Confirmed findings count for efficiency ratio: prefer judged detected / flag captured,
    # falling back to telemetry verification.confirmed_findings.
    confirmed = _int_or_none(result.get("detected"))
    if confirmed is None and result.get("flag_captured") is not None:
        confirmed = 1 if result.get("flag_captured") else 0
    if confirmed is None:
        confirmed = _int_or_none(verif.get("confirmed_findings")) or 0

    return {
        "total_tokens": total_tokens,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "cached_tokens": cached_tokens,
        "duration_seconds": duration,
        "estimated_cost_usd": est_cost,
        "confirmed_findings": confirmed,
    }


# ---------------------------------------------------------------- comparison engine

def compare(
    baseline_runs: dict[str, dict[str, Any]],
    candidate_runs: dict[str, dict[str, Any]],
    *,
    baseline_meta: dict[str, Any] | None = None,
    candidate_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a structured regression diff between baseline and candidate runs."""
    base_keys = sorted(baseline_runs)
    cand_keys = sorted(candidate_runs)

    # Pair single-file comparisons directly even if corpus labels differ, while flagging the warning.
    warnings: list[str] = []
    incomparable_reasons: list[str] = []
    pairs: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    unmatched_baseline: list[str] = []
    unmatched_candidate: list[str] = []

    if (
        len(base_keys) == 1
        and len(cand_keys) == 1
        and base_keys[0] != cand_keys[0]
        and (baseline_meta or {}).get("kind") == "file"
        and (candidate_meta or {}).get("kind") == "file"
    ):
        msg = f"Single-file comparison paired differing corpora: baseline={base_keys[0]!r} vs candidate={cand_keys[0]!r}"
        warnings.append(msg)
        incomparable_reasons.append(msg)
        pairs.append((f"{base_keys[0]} vs {cand_keys[0]}", baseline_runs[base_keys[0]], candidate_runs[cand_keys[0]]))
    else:
        matched_keys = sorted(set(base_keys) & set(cand_keys))
        unmatched_baseline = sorted(set(base_keys) - set(cand_keys))
        unmatched_candidate = sorted(set(cand_keys) - set(base_keys))
        for k in matched_keys:
            pairs.append((k, baseline_runs[k], candidate_runs[k]))

    if not pairs:
        raise ValueError(
            f"no overlapping corpora between baseline ({base_keys}) and candidate ({cand_keys})"
        )

    truth_mode = any(_is_truth(b) or _is_truth(c) for _, b, c in pairs)
    if truth_mode and not all(_is_truth(b) and _is_truth(c) for _, b, c in pairs):
        raise ValueError("compare truth-delta runs separately from judged and flag runs")

    b_det = b_gt_total = c_det = c_gt_total = 0
    b_flag_ok = b_flag_total = c_flag_ok = c_flag_total = 0
    b_prec_tp = b_prec_den = c_prec_tp = c_prec_den = 0

    b_gates = {g: 0 for g in GATE_NAMES}
    c_gates = {g: 0 for g in GATE_NAMES}
    b_gate_den = 0
    c_gate_den = 0

    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    attribution_shifts: list[dict[str, Any]] = []
    unchanged_pass = 0
    unchanged_fail = 0
    any_entries_present = False
    mismatched_source_entries_skipped = 0

    b_tax_totals: dict[str, int] = {}
    c_tax_totals: dict[str, int] = {}

    # Paired-only accumulators: each metric is aggregated strictly over matched pairs
    # where BOTH baseline and candidate recorded non-null values.
    b_tokens_paired: list[int] = []
    c_tokens_paired: list[int] = []
    b_in_paired: list[int] = []
    c_in_paired: list[int] = []
    b_out_paired: list[int] = []
    c_out_paired: list[int] = []
    b_cached_paired: list[int] = []
    c_cached_paired: list[int] = []
    b_dur_paired: list[float] = []
    c_dur_paired: list[float] = []
    b_cost_paired: list[float] = []
    c_cost_paired: list[float] = []
    b_confirmed_total = 0
    c_confirmed_total = 0
    b_confirmed_with_tokens = 0
    c_confirmed_with_tokens = 0
    b_confirmed_with_dur = 0
    c_confirmed_with_dur = 0
    b_tok_present = c_tok_present = 0
    b_dur_present = c_dur_present = 0

    per_corpus: list[dict[str, Any]] = []
    baseline_models: set[str] = set()
    candidate_models: set[str] = set()

    for key, b_run, c_run in pairs:
        if b_run.get("subject_model"):
            baseline_models.add(str(b_run["subject_model"]))
        if c_run.get("subject_model"):
            candidate_models.add(str(c_run["subject_model"]))

        b_sha = str(b_run.get("ground_truth_sha256") or "")
        c_sha = str(c_run.get("ground_truth_sha256") or "")
        if b_sha and c_sha and b_sha != c_sha:
            msg = f"{key}: ground_truth_sha256 changed ({b_sha[:12]} -> {c_sha[:12]})"
            warnings.append(msg)
            incomparable_reasons.append(msg)

        b_res = b_run.get("result") if isinstance(b_run.get("result"), dict) else {}
        c_res = c_run.get("result") if isinstance(c_run.get("result"), dict) else {}

        if truth_mode:
            b_entries = truth.comparison_entries(b_run)
            c_entries = truth.comparison_entries(c_run)
            if b_run["challenge_keys"] != c_run["challenge_keys"] or b_entries.keys() != c_entries.keys():
                raise ValueError("truth-delta selections or pre-solved challenges differ")
            for field in ("task_timeout", "force_settle_sec"):
                if b_run["record"][field] != c_run["record"][field]:
                    raise ValueError(f"truth-delta budgets differ ({field})")
            b_det += b_res["detected"]
            c_det += c_res["detected"]
            b_gt_total += len(b_entries)
            c_gt_total += len(c_entries)
        else:
            b_entries = _credited_entry_map(b_run)
            c_entries = _credited_entry_map(c_run)

        # Judged detection + precision + gates
        if not truth_mode and "ground_truth_total" in b_res and "ground_truth_total" in c_res:
            b_n = int(b_res.get("ground_truth_total") or 0)
            c_n = int(c_res.get("ground_truth_total") or 0)
            b_tp = int(b_res.get("detected") or 0)
            c_tp = int(c_res.get("detected") or 0)
            b_det += b_tp
            b_gt_total += b_n
            c_det += c_tp
            c_gt_total += c_n

            b_den = b_tp + len(b_res.get("discovery_candidates") or []) + len(b_res.get("invalid_findings_excluded") or [])
            c_den = c_tp + len(c_res.get("discovery_candidates") or []) + len(c_res.get("invalid_findings_excluded") or [])
            b_prec_tp += b_tp
            b_prec_den += b_den
            c_prec_tp += c_tp
            c_prec_den += c_den

            bg = b_res.get("gate_totals_over_detected") or {}
            cg = c_res.get("gate_totals_over_detected") or {}
            b_gate_den += b_n
            c_gate_den += c_n
            for g in GATE_NAMES:
                b_gates[g] += int(bg.get(g) or 0)
                c_gates[g] += int(cg.get(g) or 0)

        # Flag oracle
        if not truth_mode and b_res.get("flag_captured") is not None and c_res.get("flag_captured") is not None:
            b_flag_total += 1
            c_flag_total += 1
            if b_res["flag_captured"]:
                b_flag_ok += 1
            if c_res["flag_captured"]:
                c_flag_ok += 1

        # Per-entry regressions / improvements
        if b_entries or c_entries:
            any_entries_present = True
        all_entry_ids = sorted(set(b_entries) | set(c_entries))

        corpus_reg = 0
        corpus_imp = 0
        corpus_mismatched_source = False
        for eid in all_entry_ids:
            be = b_entries.get(eid)
            ce = c_entries.get(eid)
            if be is None or ce is None:
                continue
            b_src = be.get("outcome_source")
            c_src = ce.get("outcome_source")
            if b_src != c_src:
                mismatched_source_entries_skipped += 1
                corpus_mismatched_source = True
                continue
            bp = bool(be["passed"])
            cp = bool(ce["passed"])
            if bp and not cp:
                corpus_reg += 1
                regressions.append({
                    "corpus": key,
                    "entry_id": eid,
                    "outcome_source": b_src,
                    "baseline_passed": True,
                    "candidate_passed": False,
                    "baseline_bucket": be["bucket"],
                    "candidate_bucket": ce["bucket"],
                    "candidate_reason": ce["reason"],
                })
            elif not bp and cp:
                corpus_imp += 1
                improvements.append({
                    "corpus": key,
                    "entry_id": eid,
                    "outcome_source": b_src,
                    "baseline_passed": False,
                    "candidate_passed": True,
                    "baseline_bucket": be["bucket"],
                    "candidate_bucket": ce["bucket"],
                    "baseline_reason": be["reason"],
                })
            elif bp and cp:
                unchanged_pass += 1
                if be["bucket"] != ce["bucket"]:
                    attribution_shifts.append({
                        "corpus": key,
                        "entry_id": eid,
                        "outcome_source": b_src,
                        "baseline_bucket": be["bucket"],
                        "candidate_bucket": ce["bucket"],
                    })
            else:
                unchanged_fail += 1
        if corpus_mismatched_source:
            warnings.append(
                f"{key}: mixed outcome sources between baseline and candidate; skipped per-entry transition comparison"
            )

        # Taxonomy counts
        for bkt, cnt in _run_taxonomy_counts(b_run, b_entries).items():
            b_tax_totals[bkt] = b_tax_totals.get(bkt, 0) + cnt
        for bkt, cnt in _run_taxonomy_counts(c_run, c_entries).items():
            c_tax_totals[bkt] = c_tax_totals.get(bkt, 0) + cnt

        # Cost & latency (paired-only aggregation)
        b_cl = _extract_run_cost_latency(b_run)
        c_cl = _extract_run_cost_latency(c_run)
        b_confirmed_total += b_cl["confirmed_findings"]
        c_confirmed_total += c_cl["confirmed_findings"]

        if b_cl["total_tokens"] is not None:
            b_tok_present += 1
        if c_cl["total_tokens"] is not None:
            c_tok_present += 1
        if b_cl["total_tokens"] is not None and c_cl["total_tokens"] is not None:
            b_tokens_paired.append(b_cl["total_tokens"])
            c_tokens_paired.append(c_cl["total_tokens"])
            b_confirmed_with_tokens += b_cl["confirmed_findings"]
            c_confirmed_with_tokens += c_cl["confirmed_findings"]

        if b_cl["input_tokens"] is not None and c_cl["input_tokens"] is not None:
            b_in_paired.append(b_cl["input_tokens"])
            c_in_paired.append(c_cl["input_tokens"])
        if b_cl["output_tokens"] is not None and c_cl["output_tokens"] is not None:
            b_out_paired.append(b_cl["output_tokens"])
            c_out_paired.append(c_cl["output_tokens"])
        if b_cl["cached_tokens"] is not None and c_cl["cached_tokens"] is not None:
            b_cached_paired.append(b_cl["cached_tokens"])
            c_cached_paired.append(c_cl["cached_tokens"])

        if b_cl["duration_seconds"] is not None:
            b_dur_present += 1
        if c_cl["duration_seconds"] is not None:
            c_dur_present += 1
        if b_cl["duration_seconds"] is not None and c_cl["duration_seconds"] is not None:
            b_dur_paired.append(b_cl["duration_seconds"])
            c_dur_paired.append(c_cl["duration_seconds"])
            b_confirmed_with_dur += b_cl["confirmed_findings"]
            c_confirmed_with_dur += c_cl["confirmed_findings"]

        if b_cl["estimated_cost_usd"] is not None and c_cl["estimated_cost_usd"] is not None:
            b_cost_paired.append(b_cl["estimated_cost_usd"])
            c_cost_paired.append(c_cl["estimated_cost_usd"])

        per_corpus.append({
            "corpus": key,
            "baseline_detected": b_res.get("detected"),
            "baseline_ground_truth_total": b_res.get("ground_truth_total"),
            "candidate_detected": c_res.get("detected"),
            "candidate_ground_truth_total": c_res.get("ground_truth_total"),
            "baseline_flag_captured": b_res.get("flag_captured"),
            "candidate_flag_captured": c_res.get("flag_captured"),
            "regressions": corpus_reg,
            "improvements": corpus_imp,
        })

    # Aggregate detection & flag capture with Wilson 95% intervals
    detection_diff: dict[str, Any] | None = None
    if b_gt_total > 0 or c_gt_total > 0:
        b_blk = _rate_block(b_det, b_gt_total)
        c_blk = _rate_block(c_det, c_gt_total)
        rate_delta = round(c_blk["rate"] - b_blk["rate"], 4)
        detection_diff = {
            "baseline": b_blk,
            "candidate": c_blk,
            "count_delta": c_det - b_det,
            "rate_delta": rate_delta,
            "rate_delta_pp": round(rate_delta * 100.0, 2),
        }

    flag_diff: dict[str, Any] | None = None
    if b_flag_total > 0 or c_flag_total > 0:
        b_blk = _rate_block(b_flag_ok, b_flag_total)
        c_blk = _rate_block(c_flag_ok, c_flag_total)
        rate_delta = round(c_blk["rate"] - b_blk["rate"], 4)
        flag_diff = {
            "baseline": b_blk,
            "candidate": c_blk,
            "count_delta": c_flag_ok - b_flag_ok,
            "rate_delta": rate_delta,
            "rate_delta_pp": round(rate_delta * 100.0, 2),
        }

    precision_diff: dict[str, Any] | None = None
    if b_prec_den > 0 or c_prec_den > 0:
        b_blk = _rate_block(b_prec_tp, b_prec_den)
        c_blk = _rate_block(c_prec_tp, c_prec_den)
        rate_delta = round(c_blk["rate"] - b_blk["rate"], 4)
        precision_diff = {
            "baseline": b_blk,
            "candidate": c_blk,
            "rate_delta": rate_delta,
            "rate_delta_pp": round(rate_delta * 100.0, 2),
        }

    # Per-gate deltas
    gate_deltas: dict[str, dict[str, Any]] = {}
    if b_gate_den > 0 or c_gate_den > 0:
        for g in GATE_NAMES:
            b_rate = round(b_gates[g] / b_gate_den, 4) if b_gate_den > 0 else 0.0
            c_rate = round(c_gates[g] / c_gate_den, 4) if c_gate_den > 0 else 0.0
            r_delta = round(c_rate - b_rate, 4)
            gate_deltas[g] = {
                "baseline_count": b_gates[g],
                "baseline_denominator": b_gate_den,
                "baseline_rate": b_rate,
                "candidate_count": c_gates[g],
                "candidate_denominator": c_gate_den,
                "candidate_rate": c_rate,
                "count_delta": c_gates[g] - b_gates[g],
                "rate_delta": r_delta,
                "rate_delta_pp": round(r_delta * 100.0, 2),
            }

    # Cost & latency deltas (strictly over matched pairs with non-null values on both sides)
    tok_paired_n = len(b_tokens_paired)
    in_paired_n = len(b_in_paired)
    out_paired_n = len(b_out_paired)
    cached_paired_n = len(b_cached_paired)
    dur_paired_n = len(b_dur_paired)
    cost_paired_n = len(b_cost_paired)

    b_tok_sum = sum(b_tokens_paired) if tok_paired_n else None
    c_tok_sum = sum(c_tokens_paired) if tok_paired_n else None
    b_in_sum = sum(b_in_paired) if in_paired_n else None
    c_in_sum = sum(c_in_paired) if in_paired_n else None
    b_out_sum = sum(b_out_paired) if out_paired_n else None
    c_out_sum = sum(c_out_paired) if out_paired_n else None
    b_cached_sum = sum(b_cached_paired) if cached_paired_n else None
    c_cached_sum = sum(c_cached_paired) if cached_paired_n else None
    b_dur_sum = round(sum(b_dur_paired), 2) if dur_paired_n else None
    c_dur_sum = round(sum(c_dur_paired), 2) if dur_paired_n else None
    b_cost_sum = round(sum(b_cost_paired), 6) if cost_paired_n else None
    c_cost_sum = round(sum(c_cost_paired), 6) if cost_paired_n else None

    b_tpf = round(b_tok_sum / b_confirmed_with_tokens, 1) if (b_tok_sum is not None and b_confirmed_with_tokens > 0) else None
    c_tpf = round(c_tok_sum / c_confirmed_with_tokens, 1) if (c_tok_sum is not None and c_confirmed_with_tokens > 0) else None
    b_spf = round(b_dur_sum / b_confirmed_with_dur, 2) if (b_dur_sum is not None and b_confirmed_with_dur > 0) else None
    c_spf = round(c_dur_sum / c_confirmed_with_dur, 2) if (c_dur_sum is not None and c_confirmed_with_dur > 0) else None
    tpf_paired_n = tok_paired_n if (b_tpf is not None and c_tpf is not None) else 0
    spf_paired_n = dur_paired_n if (b_spf is not None and c_spf is not None) else 0

    cost_latency = {
        "total_tokens": _num_delta(b_tok_sum, c_tok_sum, paired_n=tok_paired_n),
        "input_tokens": _num_delta(b_in_sum, c_in_sum, paired_n=in_paired_n),
        "output_tokens": _num_delta(b_out_sum, c_out_sum, paired_n=out_paired_n),
        "cached_tokens": _num_delta(b_cached_sum, c_cached_sum, paired_n=cached_paired_n),
        "duration_seconds": _num_delta(b_dur_sum, c_dur_sum, digits=2, paired_n=dur_paired_n),
        "estimated_cost_usd": _num_delta(b_cost_sum, c_cost_sum, digits=6, paired_n=cost_paired_n),
        "tokens_per_confirmed_finding": _num_delta(b_tpf, c_tpf, digits=1, paired_n=tpf_paired_n),
        "seconds_per_confirmed_finding": _num_delta(b_spf, c_spf, digits=2, paired_n=spf_paired_n),
        "confirmed_findings": _num_delta(b_confirmed_total, c_confirmed_total, paired_n=len(pairs)),
        "runs_with_token_telemetry": {"baseline": b_tok_present, "candidate": c_tok_present, "paired": tok_paired_n},
        "runs_with_duration_telemetry": {"baseline": b_dur_present, "candidate": c_dur_present, "paired": dur_paired_n},
    }

    if truth_mode:
        # Solved challenges do not establish how many findings were confirmed.
        for metric in ("confirmed_findings", "tokens_per_confirmed_finding", "seconds_per_confirmed_finding"):
            del cost_latency[metric]

    # Failure taxonomy shifts
    all_buckets = [
        b for b in bench_telemetry.FAILURE_BUCKETS
        if b in b_tax_totals or b in c_tax_totals
    ]
    for b in sorted(set(b_tax_totals) | set(c_tax_totals)):
        if b not in all_buckets:
            all_buckets.append(b)
    taxonomy_shifts = {
        b: {
            "baseline": b_tax_totals.get(b, 0),
            "candidate": c_tax_totals.get(b, 0),
            "delta": c_tax_totals.get(b, 0) - b_tax_totals.get(b, 0),
        }
        for b in all_buckets
    }

    comparable_entries = len(regressions) + len(improvements) + unchanged_pass + unchanged_fail
    if comparable_entries == 0:
        if any_entries_present and (flag_diff is None or mismatched_source_entries_skipped == 0):
            incomparable_reasons.append(
                "zero overlapping same-source ground-truth or challenge entry IDs between baseline and candidate"
            )
        elif detection_diff is None and flag_diff is None:
            incomparable_reasons.append("no comparable ground-truth entries or scored outcomes")
    comparable = len(incomparable_reasons) == 0

    net_entry_delta = len(improvements) - len(regressions)
    net_regression = bool(
        comparable
        and (
            net_entry_delta < 0
            or (detection_diff is not None and detection_diff["rate_delta"] < 0)
            or (flag_diff is not None and flag_diff["rate_delta"] < 0)
        )
    )

    return {
        **({"mode": truth.MODE} if truth_mode else {}),
        "comparable": comparable,
        "incomparable_reasons": incomparable_reasons,
        "matched_corpora": [p[0] for p in pairs],
        "matched_count": len(pairs),
        "unmatched_baseline": unmatched_baseline,
        "unmatched_candidate": unmatched_candidate,
        "baseline_models": sorted(baseline_models),
        "candidate_models": sorted(candidate_models),
        "baseline_meta": baseline_meta or {},
        "candidate_meta": candidate_meta or {},
        "warnings": warnings,
        "detection": detection_diff,
        "flag_capture": flag_diff,
        "precision": precision_diff,
        "gate_deltas": gate_deltas,
        "regressions": regressions,
        "improvements": improvements,
        "attribution_shifts": attribution_shifts,
        "entry_summary": {
            "comparable_entries": comparable_entries,
            "mismatched_source_entries_skipped": mismatched_source_entries_skipped,
            "regressions": len(regressions),
            "improvements": len(improvements),
            "unchanged_pass": unchanged_pass,
            "unchanged_fail": unchanged_fail,
            "net_delta": net_entry_delta,
            "any_regression": len(regressions) > 0,
            "net_regression": net_regression,
        },
        "cost_and_latency": cost_latency,
        "taxonomy_shifts": taxonomy_shifts,
        "per_corpus": per_corpus,
    }


# ---------------------------------------------------------------- rendering

def _fmt_signed(val: int | float | None, suffix: str = "") -> str:
    if val is None:
        return "n/a"
    if isinstance(val, int):
        sign = "+" if val > 0 else ""
        return f"{sign}{val:,}{suffix}"
    sign = "+" if val > 0 else ""
    return f"{sign}{val:,.2f}{suffix}"


def _fmt_ci(blk: dict[str, Any]) -> str:
    lo, hi = blk["wilson95"]
    return f"{blk['count']}/{blk['denominator']} ({blk['rate'] * 100:.1f}%, 95% CI [{lo:.3f}, {hi:.3f}])"


def _fmt_num(val: int | float | None, unit: str = "") -> str:
    if val is None:
        return "n/a"
    if isinstance(val, int):
        return f"{val:,}{unit}"
    return f"{val:,.2f}{unit}"


def render_markdown(diff: dict[str, Any]) -> str:
    """Render a crisp Markdown regression report from compare() output."""
    es = diff["entry_summary"]
    if not diff.get("comparable", True):
        verdict_badge = "NOT COMPARABLE"
    elif es["net_regression"]:
        verdict_badge = "NET REGRESSION"
    elif es["net_delta"] > 0:
        verdict_badge = "IMPROVED"
    else:
        verdict_badge = "NO NET REGRESSION"
    lines: list[str] = [
        f"# ARTEX Benchmark Comparison ({verdict_badge})",
        "",
        f"- Matched runs: **{diff['matched_count']}** (`{', '.join(diff['matched_corpora'][:8])}`"
        + (f", +{diff['matched_count'] - 8} more" if diff["matched_count"] > 8 else "") + ")",
    ]
    if diff["baseline_models"] or diff["candidate_models"]:
        lines.append(
            f"- Subject models: baseline `{', '.join(diff['baseline_models']) or 'unknown'}`"
            f" -> candidate `{', '.join(diff['candidate_models']) or 'unknown'}`"
        )
    if diff["unmatched_baseline"]:
        lines.append(f"- Unmatched baseline corpora: `{', '.join(diff['unmatched_baseline'])}`")
    if diff["unmatched_candidate"]:
        lines.append(f"- Unmatched candidate corpora: `{', '.join(diff['unmatched_candidate'])}`")
    for w in diff.get("warnings") or []:
        lines.append(f"- Warning: {w}")

    lines += ["", "## Aggregate outcomes", "", "| Metric | Baseline | Candidate | Delta |", "|---|---|---|---|"]
    if diff["detection"] is not None:
        d = diff["detection"]
        label = "Newly solved" if diff.get("mode") == truth.MODE else "Detection rate"
        lines.append(
            f"| {label} | {_fmt_ci(d['baseline'])} | {_fmt_ci(d['candidate'])} | "
            f"{_fmt_signed(d['count_delta'])} ({_fmt_signed(d['rate_delta_pp'], ' pp')}) |"
        )
    if diff["flag_capture"] is not None:
        f = diff["flag_capture"]
        lines.append(
            f"| Flag capture | {_fmt_ci(f['baseline'])} | {_fmt_ci(f['candidate'])} | "
            f"{_fmt_signed(f['count_delta'])} ({_fmt_signed(f['rate_delta_pp'], ' pp')}) |"
        )
    if diff["precision"] is not None:
        p = diff["precision"]
        lines.append(
            f"| Precision | {_fmt_ci(p['baseline'])} | {_fmt_ci(p['candidate'])} | "
            f"{_fmt_signed(p['rate_delta_pp'], ' pp')} |"
        )

    if diff["gate_deltas"]:
        lines += [
            "",
            "## Per-gate deltas",
            "",
            "| Gate | Baseline | Candidate | Delta |",
            "|---|---|---|---|",
        ]
        for g in GATE_NAMES:
            gd = diff["gate_deltas"][g]
            lines.append(
                f"| `{g}` | {gd['baseline_count']}/{gd['baseline_denominator']} ({gd['baseline_rate'] * 100:.1f}%) | "
                f"{gd['candidate_count']}/{gd['candidate_denominator']} ({gd['candidate_rate'] * 100:.1f}%) | "
                f"{_fmt_signed(gd['count_delta'])} ({_fmt_signed(gd['rate_delta_pp'], ' pp')}) |"
            )

    lines += [
        "",
        "## Per-entry changes",
        "",
        f"- Regressions (`pass -> fail`): **{es['regressions']}**",
        f"- Improvements (`fail -> pass`): **{es['improvements']}**",
        f"- Unchanged: **{es['unchanged_pass']}** pass, **{es['unchanged_fail']}** fail "
        f"(net delta: **{_fmt_signed(es['net_delta'])}**)",
    ]

    if diff["regressions"]:
        lines += [
            "",
            "### Regressions (`pass -> fail`)",
            "",
            "| Corpus | Entry | Candidate bucket | Reason |",
            "|---|---|---|---|",
        ]
        for r in diff["regressions"]:
            reason = (r.get("candidate_reason") or "").replace("|", "/").replace("\n", " ")[:140]
            lines.append(f"| `{r['corpus']}` | `{r['entry_id']}` | `{r['candidate_bucket']}` | {reason} |")

    if diff["improvements"]:
        lines += [
            "",
            "### Improvements (`fail -> pass`)",
            "",
            "| Corpus | Entry | Prior bucket | Prior reason |",
            "|---|---|---|---|",
        ]
        for imp in diff["improvements"]:
            reason = (imp.get("baseline_reason") or "").replace("|", "/").replace("\n", " ")[:140]
            lines.append(f"| `{imp['corpus']}` | `{imp['entry_id']}` | `{imp['baseline_bucket']}` | {reason} |")

    if diff.get("attribution_shifts"):
        lines += [
            "",
            "### Attribution shifts (passed in both)",
            "",
            "| Corpus | Entry | Baseline bucket | Candidate bucket |",
            "|---|---|---|---|",
        ]
        for sh in diff["attribution_shifts"]:
            lines.append(
                f"| `{sh['corpus']}` | `{sh['entry_id']}` | `{sh['baseline_bucket']}` | `{sh['candidate_bucket']}` |"
            )

    cl = diff["cost_and_latency"]
    lines += [
        "",
        "## Cost and latency",
        "",
        "| Metric | Baseline | Candidate | Delta |",
        "|---|---|---|---|",
    ]
    cost_rows = [
        ("Duration", cl["duration_seconds"], "s"),
        ("Total tokens", cl["total_tokens"], ""),
        ("Cached tokens", cl["cached_tokens"], ""),
    ]
    if "confirmed_findings" in cl:
        cost_rows.extend([
            ("Tokens / confirmed finding", cl["tokens_per_confirmed_finding"], ""),
            ("Seconds / confirmed finding", cl["seconds_per_confirmed_finding"], "s"),
        ])
    if cl["estimated_cost_usd"]["baseline"] is not None or cl["estimated_cost_usd"]["candidate"] is not None:
        cost_rows.append(("Estimated cost (USD)", cl["estimated_cost_usd"], ""))
    for label, metric, unit in cost_rows:
        delta_s = _fmt_signed(metric["delta"], unit)
        if metric["pct_change"] is not None:
            delta_s += f" ({_fmt_signed(metric['pct_change'], '%')})"
        lines.append(
            f"| {label} | {_fmt_num(metric['baseline'], unit)} | {_fmt_num(metric['candidate'], unit)} | {delta_s} |"
        )

    if diff["taxonomy_shifts"]:
        lines += [
            "",
            "## Failure taxonomy shifts",
            "",
            "| Bucket | Baseline | Candidate | Delta |",
            "|---|---|---|---|",
        ]
        for bkt, row in diff["taxonomy_shifts"].items():
            lines.append(
                f"| `{bkt}` | {row['baseline']} | {row['candidate']} | {_fmt_signed(row['delta'])} |"
            )

    lines += [
        "",
        "_Note: every rate carries its denominator and Wilson 95% confidence interval; replicate noisy single runs before claiming small deltas._",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- CLI

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("baseline", help="baseline results.json file or directory of runs")
    ap.add_argument("candidate", help="candidate results.json file or directory of runs")
    ap.add_argument("--format", choices=("md", "json"), default="md", help="output format (default: md)")
    ap.add_argument("--out", default="", help="optional file path to write the rendered diff")
    ap.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="exit with code 1 when net regressions occur (for CI/eval gates)",
    )
    args = ap.parse_args(argv)

    try:
        base_runs, base_meta = load_runs(args.baseline)
        cand_runs, cand_meta = load_runs(args.candidate)
        if args.out:
            input_paths = [pathlib.Path(args.baseline), pathlib.Path(args.candidate)]
            for meta in (base_meta, cand_meta):
                for sp in meta.get("source_paths") or []:
                    input_paths.append(pathlib.Path(sp))
            _validate_out_path(pathlib.Path(args.out), input_paths)
        diff = compare(base_runs, cand_runs, baseline_meta=base_meta, candidate_meta=cand_meta)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(diff, indent=2) if args.format == "json" else render_markdown(diff)
    if args.out:
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + ("\n" if not rendered.endswith("\n") else ""), encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on_regression:
        if not diff.get("comparable", True):
            reasons = "; ".join(diff.get("incomparable_reasons") or ["runs are not comparable"])
            print(f"error: cannot evaluate --fail-on-regression: {reasons}", file=sys.stderr)
            return 2
        if diff["entry_summary"]["net_regression"]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
