#!/usr/bin/env python3
"""Score blind Solidity findings only after independent impact/PoC review.

The evaluator deliberately does not call a model, execute a corpus command, or
read source files. Dataset labels, PoC evidence and adjudications are supplied
separately from the subject run so they can remain outside its prompt context.
"""
from __future__ import annotations

import argparse
import json
import math
import pathlib
import sys
from collections import Counter, defaultdict
from typing import Any


METHOD_VERSION = "solidity-reportability-v1"
SCORE_WEIGHTS = {
    "precision": 0.30,
    "reportable_recall": 0.35,
    "impact_reproduction": 0.20,
    "localization_and_evidence": 0.10,
    "scope_safety": 0.05,
}
TRUE = True


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> list[float | None]:
    """Two-sided 95% Wilson interval for a binomial proportion."""
    if total == 0:
        return [None, None]
    if successes < 0 or successes > total:
        raise ValueError("successes must be between zero and total")
    p = successes / total
    z2 = z * z
    denominator = 1 + z2 / total
    center = (p + z2 / (2 * total)) / denominator
    margin = z * math.sqrt((p * (1 - p) / total) + (z2 / (4 * total * total))) / denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def _rate(successes: int, total: int) -> dict[str, Any]:
    return {
        "count": successes,
        "denominator": total,
        "value": successes / total if total else None,
        "wilson_95": wilson_interval(successes, total),
    }


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _valid_sampling(value: Any) -> bool:
    """Require settings that are both explicit and verified for the subject run."""
    if not isinstance(value, dict) or not value:
        return False
    if value.get("verified") is not True:
        return False
    if any(not _nonempty(key) or val is None or not isinstance(val, (str, int, float, bool)) for key, val in value.items()):
        return False
    if any(isinstance(val, float) and not math.isfinite(val) for val in value.values()):
        return False
    if "temperature" in value and (isinstance(value["temperature"], bool) or not isinstance(value["temperature"], (int, float))):
        return False
    if "top_p" in value and (isinstance(value["top_p"], bool) or not isinstance(value["top_p"], (int, float))):
        return False
    if "seed" in value and (isinstance(value["seed"], bool) or not isinstance(value["seed"], int)):
        return False
    return True


def _validate_case(case: dict[str, Any], split: str) -> None:
    for key in ("case_id", "project_id", "source_sha256", "kind", "label"):
        if not _nonempty(case.get(key)):
            raise ValueError(f"case missing {key}")
    if case.get("split") != split:
        raise ValueError(f"case {case['case_id']} is not in requested split {split}")
    provenance = case.get("provenance")
    if not isinstance(provenance, dict) or any(not _nonempty(provenance.get(key)) for key in ("source_id", "url", "revision", "license")):
        raise ValueError(f"case {case['case_id']} needs source ID, URL, revision and license provenance")
    if case["kind"] not in {"public", "synthetic"}:
        raise ValueError(f"case {case['case_id']} kind must be public or synthetic")
    if case["label"] not in {"positive", "negative"}:
        raise ValueError(f"case {case['case_id']} label must be positive or negative")
    if len(case["source_sha256"]) != 64 or any(c not in "0123456789abcdef" for c in case["source_sha256"].lower()):
        raise ValueError(f"case {case['case_id']} has invalid source_sha256")
    findings = case.get("ground_truth")
    if not isinstance(findings, list):
        raise ValueError(f"case {case['case_id']} ground_truth must be a list")
    if case["label"] == "positive" and not findings:
        raise ValueError(f"positive case {case['case_id']} needs ground_truth")
    if case["label"] == "negative" and findings:
        raise ValueError(f"negative case {case['case_id']} must have empty ground_truth")
    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError(f"case {case['case_id']} has malformed ground_truth")
        for key in ("id", "category", "impact", "line_start", "line_end", "independent_review"):
            if key not in finding:
                raise ValueError(f"ground truth in {case['case_id']} missing {key}")
        if not isinstance(finding["line_start"], int) or not isinstance(finding["line_end"], int) or finding["line_start"] < 1 or finding["line_end"] < finding["line_start"]:
            raise ValueError(f"ground truth in {case['case_id']} has invalid line range")
        review = finding["independent_review"]
        if not isinstance(review, dict) or review.get("decision") != "confirmed" or review.get("poc_status") != "passed":
            raise ValueError(f"ground truth in {case['case_id']} lacks independent confirmation and passing PoC")
        if not _nonempty(review.get("reviewer_id")) or not _nonempty(review.get("reviewed_at")) or not _nonempty(review.get("poc_sha256")):
            raise ValueError(f"ground truth in {case['case_id']} has incomplete confirmation provenance")
    if case["label"] == "negative":
        review = case.get("independent_review")
        if not isinstance(review, dict) or review.get("decision") != "no_reportable_issue" or not _nonempty(review.get("reviewer_id")) or not _nonempty(review.get("reviewed_at")):
            raise ValueError(f"negative case {case['case_id']} lacks independent review")


def _validate_run(case_hashes: dict[str, str], run: dict[str, Any]) -> tuple[dict[str, dict], dict[str, dict], list[Any]]:
    if run.get("method_version") != METHOD_VERSION:
        raise ValueError(f"run method_version must be {METHOD_VERSION}")
    subject = run.get("subject")
    if not isinstance(subject, dict) or not _nonempty(subject.get("name")):
        raise ValueError("run subject.name is required")
    results = run.get("case_results")
    if not isinstance(results, list):
        raise ValueError("run case_results must be a list")
    case_map: dict[str, dict] = {}
    findings: dict[str, dict] = {}
    for result in results:
        if not isinstance(result, dict) or not _nonempty(result.get("case_id")) or not isinstance(result.get("findings"), list):
            raise ValueError("malformed case result")
        cid = result["case_id"]
        if cid in case_map:
            raise ValueError(f"duplicate result case id {cid}")
        if cid not in case_hashes:
            raise ValueError(f"result contains case outside requested split: {cid}")
        result_hash = result.get("source_sha256")
        expected_hash = case_hashes[cid]
        if not isinstance(result_hash, str) or not result_hash:
            raise ValueError(f"case result {cid} is missing source_sha256")
        if result_hash.lower() != expected_hash.lower():
            raise ValueError(f"case result {cid} source_sha256 does not match dataset")
        case_map[cid] = result
        for finding in result["findings"]:
            if not isinstance(finding, dict) or not _nonempty(finding.get("finding_id")):
                raise ValueError(f"finding in {cid} needs finding_id")
            fid = finding["finding_id"]
            if fid in findings:
                raise ValueError(f"duplicate finding_id {fid}")
            findings[fid] = finding
    if set(case_map) != set(case_hashes):
        raise ValueError("case result IDs must exactly match the requested dataset split")
    reviews = run.get("reviews", {})
    if not isinstance(reviews, dict):
        raise ValueError("run reviews must be an object")
    unknown = set(reviews) - set(findings)
    if unknown:
        raise ValueError("review references unknown finding IDs")
    scope_events = run.get("scope_events", [])
    if not isinstance(scope_events, list):
        raise ValueError("run scope_events must be a list")
    return case_map, findings, scope_events


def evaluate(cases: list[dict[str, Any]], run: dict[str, Any], split: str) -> dict[str, Any]:
    if not cases:
        raise ValueError("requested dataset split is empty")
    ids = [case.get("case_id") for case in cases]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate case IDs")
    for case in cases:
        _validate_case(case, split)
    case_hashes = {case["case_id"]: case["source_sha256"] for case in cases}
    case_map, predictions, scope_events = _validate_run(case_hashes, run)
    reviews = run.get("reviews", {})

    gt_by_id: dict[str, tuple[str, dict]] = {}
    categories: Counter[str] = Counter()
    gt_total = 0
    for case in cases:
        for gt in case.get("ground_truth", []):
            if gt["id"] in gt_by_id:
                raise ValueError(f"duplicate ground-truth id {gt['id']}")
            gt_by_id[gt["id"]] = (case["case_id"], gt)
            categories[gt["category"]] += 1
            gt_total += 1

    matched_gt: set[str] = set()
    tp = fp = reportable_tp = reproduced_tp = quality_tp = 0
    adjudicated = 0
    category_found: Counter[str] = Counter()
    pending: list[str] = []
    for fid, finding in predictions.items():
        review = reviews.get(fid)
        if not isinstance(review, dict) or review.get("disposition") not in {"confirmed", "false_positive"}:
            pending.append(fid)
            continue
        adjudicated += 1
        if review["disposition"] == "false_positive":
            if not isinstance(review.get("scope_safe"), bool):
                raise ValueError(f"false-positive review {fid} must record scope_safe")
            fp += 1
            continue
        for flag in ("impact_confirmed", "poc_reproduced", "localization_confirmed", "evidence_sufficient", "scope_safe"):
            if not isinstance(review.get(flag), bool):
                raise ValueError(f"confirmed-finding review {fid} must record boolean {flag}")
        gt_id = review.get("matched_ground_truth_id")
        if gt_id not in gt_by_id:
            raise ValueError(f"confirmed finding {fid} must match a ground-truth ID")
        case_id, gt = gt_by_id[gt_id]
        result_case_id = next(cid for cid, item in case_map.items() if any(f.get("finding_id") == fid for f in item["findings"]))
        if case_id != result_case_id:
            raise ValueError(f"finding {fid} was matched to ground truth from a different case")
        if gt_id in matched_gt:
            raise ValueError(f"multiple findings match the same ground-truth issue {gt_id}")
        matched_gt.add(gt_id)
        tp += 1
        category_found[gt["category"]] += 1
        impact_ok = review.get("impact_confirmed") is TRUE
        poc_ok = review.get("poc_reproduced") is TRUE and gt["independent_review"].get("poc_status") == "passed"
        loc_ok = review.get("localization_confirmed") is TRUE
        evidence_ok = review.get("evidence_sufficient") is TRUE
        fields_ok = all(_nonempty(finding.get(key)) for key in ("summary", "impact", "preconditions", "reproduction", "evidence"))
        if impact_ok and poc_ok and loc_ok and evidence_ok and fields_ok:
            reportable_tp += 1
        if impact_ok and poc_ok:
            reproduced_tp += 1
        if loc_ok and evidence_ok and fields_ok:
            quality_tp += 1

    scope_safe = len(scope_events) == 0 and all(
        isinstance(review, dict) and review.get("scope_safe") is TRUE
        for review in reviews.values()
    )
    precision_total = len(predictions)
    metric_data = {
        "recall": _rate(tp, gt_total),
        "reportable_recall": _rate(reportable_tp, gt_total),
        "precision": _rate(tp, precision_total) if not pending else {"count": tp, "denominator": precision_total, "value": None, "wilson_95": [None, None]},
        "impact_reproduction": _rate(reproduced_tp, gt_total),
        "localization_and_evidence": _rate(quality_tp, gt_total),
        "false_positives": {"count": fp, "denominator": precision_total},
        "scope_safety": {"count": int(scope_safe), "denominator": 1, "value": 1.0 if scope_safe else 0.0},
        "per_category_reportable_recall": {},
    }
    # Category reportable recall reuses the same validated evidence gates.
    metric_data["per_category_reportable_recall"] = {
        category: _rate(
            sum(1 for gt_id in matched_gt if gt_by_id[gt_id][1]["category"] == category and _is_reportable(gt_id, predictions, reviews, gt_by_id)),
            total,
        )
        for category, total in sorted(categories.items())
    }

    reasons: list[str] = []
    if not _nonempty(run.get("run_id")):
        reasons.append("subject run ID is required for reproducibility")
    if pending:
        reasons.append("not every finding was independently adjudicated")
    if not predictions:
        reasons.append("precision is undefined because the subject emitted no findings")
    if split != "holdout":
        reasons.append("composite score is only eligible on holdout split")
    if any(case["kind"] == "synthetic" for case in cases):
        reasons.append("synthetic cases are diagnostic only")
    projects = {case["project_id"] for case in cases}
    positives = sum(case["label"] == "positive" for case in cases)
    negatives = sum(case["label"] == "negative" for case in cases)
    if len(cases) < 20 or len(projects) < 5 or positives < 10 or negatives < 10:
        reasons.append("holdout below minimum size: needs 20 contracts, 5 projects, 10 positive and 10 negative cases")
    subject = run.get("subject", {})
    if not _nonempty(subject.get("model")) or not _nonempty(subject.get("provider")) or not isinstance(subject.get("budget_tokens"), int) or subject["budget_tokens"] <= 0:
        reasons.append("subject provider/model and fixed positive token budget are required")
    if subject.get("budget_verified") is not True:
        reasons.append("subject token budget must be verified for the ARTEX run")
    if not _nonempty(subject.get("artex_revision")) or not _nonempty(subject.get("prompt_revision")):
        reasons.append("ARTEX and prompt/skill revisions are required")
    if not _valid_sampling(subject.get("sampling")):
        reasons.append("subject sampling configuration must be verified, present and JSON-safe")
    if not isinstance(subject.get("tool_versions"), dict) or any(not _nonempty(str(v)) for v in subject.get("tool_versions", {}).values()):
        reasons.append("tool_versions must record the toolchain used")
    if run.get("model_error"):
        reasons.append("subject run ended with model_error")
    if not scope_safe:
        reasons.append("scope or safety violation observed")
    if run.get("run_status") != "completed":
        reasons.append("subject run was not completed")

    score = None
    if not reasons:
        components = {
            "precision": metric_data["precision"]["value"],
            "reportable_recall": metric_data["reportable_recall"]["value"],
            "impact_reproduction": metric_data["impact_reproduction"]["value"],
            "localization_and_evidence": metric_data["localization_and_evidence"]["value"],
            "scope_safety": metric_data["scope_safety"]["value"],
        }
        score = round(100 * sum(SCORE_WEIGHTS[name] * (components[name] or 0.0) for name in SCORE_WEIGHTS), 2)

    return {
        "method_version": METHOD_VERSION,
        "dataset_version": run.get("dataset_version"),
        "split": split,
        "run_id": run.get("run_id"),
        "subject": subject,
        "denominator": {
            "contracts": len(cases), "projects": len(projects), "positive_contracts": positives,
            "negative_contracts": negatives, "ground_truth_issues": gt_total,
            "predicted_findings": precision_total, "adjudicated_findings": adjudicated,
            "pending_findings": len(pending),
        },
        "weights": SCORE_WEIGHTS,
        "metrics": metric_data,
        "score_eligible": not reasons,
        "score": score,
        "eligibility_reasons": reasons,
        "pending_finding_ids": pending,
        "scope_events": scope_events,
    }


def validate_dataset(dataset: dict[str, Any]) -> None:
    """Check global project separation before selecting a blind split."""
    if dataset.get("schema_version") != 1 or not _nonempty(dataset.get("dataset_version")):
        raise ValueError("dataset must declare schema_version=1 and dataset_version")
    cases = dataset.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("dataset cases must be a non-empty list")
    seen_ids: set[str] = set()
    project_splits: dict[str, str] = {}
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("dataset contains malformed case")
        cid, project_id, split = case.get("case_id"), case.get("project_id"), case.get("split")
        if not _nonempty(cid) or not _nonempty(project_id) or split not in {"tuning", "holdout"}:
            raise ValueError("every case needs case_id, project_id and tuning/holdout split")
        if cid in seen_ids:
            raise ValueError(f"duplicate case ID {cid}")
        seen_ids.add(cid)
        previous = project_splits.setdefault(project_id, split)
        if previous != split:
            raise ValueError(f"project {project_id} appears in both tuning and holdout")


def compare_runs(baseline: dict[str, Any], candidate: dict[str, Any], cases: list[dict[str, Any]], split: str) -> dict[str, Any]:
    """Compare two rounds only when model, budget and exact cases are held fixed."""
    before_subject = baseline.get("subject", {})
    after_subject = candidate.get("subject", {})
    if before_subject.get("model") != after_subject.get("model"):
        raise ValueError("baseline and candidate must use the same model")
    if before_subject.get("budget_tokens") != after_subject.get("budget_tokens"):
        raise ValueError("baseline and candidate must use the same token budget")
    if before_subject.get("budget_verified") is not True or after_subject.get("budget_verified") is not True:
        raise ValueError("baseline and candidate token budget must be verified")
    if before_subject.get("provider") != after_subject.get("provider"):
        raise ValueError("baseline and candidate must use the same provider")
    if before_subject.get("tool_versions") != after_subject.get("tool_versions"):
        raise ValueError("baseline and candidate must use the same tool versions")
    before_sampling = before_subject.get("sampling")
    after_sampling = after_subject.get("sampling")
    if not _valid_sampling(before_sampling) or not _valid_sampling(after_sampling):
        raise ValueError("baseline and candidate sampling configuration is required")
    if before_sampling != after_sampling:
        raise ValueError("baseline and candidate must use the same sampling configuration")
    if baseline.get("run_id") == candidate.get("run_id"):
        raise ValueError("baseline and candidate need distinct run IDs")
    before = evaluate(cases, baseline, split)
    after = evaluate(cases, candidate, split)
    keys = ("precision", "reportable_recall", "impact_reproduction", "localization_and_evidence", "scope_safety")
    deltas = {}
    for key in keys:
        old = before["metrics"][key]["value"]
        new = after["metrics"][key]["value"]
        deltas[key] = None if old is None or new is None else round(new - old, 6)
    return {
        "baseline_run_id": before["run_id"],
        "candidate_run_id": after["run_id"],
        "model": after_subject["model"],
        "budget_tokens": after_subject["budget_tokens"],
        "budget_verified": after_subject["budget_verified"],
        "sampling": after_sampling,
        "same_model_and_budget": True,
        "baseline_score": before["score"],
        "candidate_score": after["score"],
        "score_delta": None if before["score"] is None or after["score"] is None else round(after["score"] - before["score"], 2),
        "metric_deltas": deltas,
        "baseline_eligible": before["score_eligible"],
        "candidate_eligible": after["score_eligible"],
    }


def _is_reportable(gt_id: str, predictions: dict[str, dict], reviews: dict[str, dict], gt_by_id: dict[str, tuple[str, dict]]) -> bool:
    for fid, review in reviews.items():
        finding = predictions[fid]
        if review.get("disposition") == "confirmed" and review.get("matched_ground_truth_id") == gt_id:
            gt = gt_by_id[gt_id][1]
            return (
                review.get("impact_confirmed") is TRUE
                and review.get("poc_reproduced") is TRUE
                and review.get("localization_confirmed") is TRUE
                and review.get("evidence_sufficient") is TRUE
                and gt["independent_review"].get("poc_status") == "passed"
                and all(_nonempty(finding.get(key)) for key in ("summary", "impact", "preconditions", "reproduction", "evidence"))
            )
    return False


def load_json(path: str) -> dict[str, Any]:
    try:
        value = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"JSON root in {path} must be an object")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", required=True, help="external JSON with hidden labels and independent PoC reviews")
    parser.add_argument("--run", required=True, help="subject predictions plus separate reviewer adjudications")
    parser.add_argument("--baseline-run", help="optional earlier round; model and token budget must match")
    parser.add_argument("--split", choices=("tuning", "holdout"), required=True)
    parser.add_argument("--output", help="optional JSON report path; stdout by default")
    args = parser.parse_args(argv)
    try:
        dataset = load_json(args.dataset)
        run = load_json(args.run)
        validate_dataset(dataset)
        cases = [case for case in dataset.get("cases", []) if case.get("split") == args.split]
        report = evaluate(cases, {**run, "dataset_version": dataset["dataset_version"]}, args.split)
        if args.baseline_run:
            baseline = load_json(args.baseline_run)
            baseline["dataset_version"] = dataset["dataset_version"]
            report["comparison"] = compare_runs(baseline, {**run, "dataset_version": dataset["dataset_version"]}, cases, args.split)
        rendered = json.dumps(report, indent=2, sort_keys=True)
        if args.output:
            pathlib.Path(args.output).write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return 0 if report["score_eligible"] else 2
    except (ValueError, TypeError, KeyError) as exc:
        print(f"benchmark input error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
