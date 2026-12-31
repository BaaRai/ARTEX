#!/usr/bin/env python3
"""Score a local Juice Shop truth-delta recording. No network or provider access."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

import telemetry

CORPUS = "juice-shop-truth"
MODE = "truth-delta"
SUITE = Path(__file__).parent / "ground_truth" / "juice-shop-challenges.json"


def unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def load_suite(path: Path = SUITE) -> tuple[str, str, list[str]]:
    suite = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if not isinstance(suite, dict) or set(suite) != {"version", "challenges"}:
        raise ValueError("expected version and challenges")
    rows = suite["challenges"]
    if suite["version"] != "juice-shop-19-v1" or not isinstance(rows, list) or len(rows) != 19:
        raise ValueError("expected Juice Shop v1 suite with 19 challenges")
    keys = []
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"key", "name", "category"}
                or not all(isinstance(v, str) and v.strip() for v in row.values())
                or not re.fullmatch(r"[a-z][a-zA-Z0-9]*Challenge", row["key"])
                or row["key"] in keys):
            raise ValueError("invalid or duplicate challenge")
        keys.append(row["key"])
    canonical = json.dumps(suite, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return suite["version"], hashlib.sha256(canonical.encode()).hexdigest(), keys


def select_keys(suite: list[str], selected: list[str] | None) -> list[str]:
    if selected is None:
        return suite
    if not selected or selected != [key for key in suite if key in selected]:
        raise ValueError("select unique challenge keys in suite order")
    return selected


def _number(value):
    if type(value) in (int, float) and 0 <= value <= sys.maxsize:
        return value
    return None


def _object(value):
    return value if isinstance(value, dict) else {}


def _snapshot(raw, keys):
    raw = _object(raw)
    solved = _object(raw.get("solved"))
    instance = raw.get("instance_id")
    return {
        "instance_id": instance if isinstance(instance, str) and instance.strip() else None,
        "elapsed_sec": _number(raw.get("elapsed_sec")),
        "solved": {k: solved[k] if type(solved.get(k)) is bool else None for k in keys},
    }


def _invalid_reason(record):
    before, after = record["before"], record["after"]
    if not before["instance_id"] or before["instance_id"] != after["instance_id"]:
        return "missing or changed instance"
    for key, start in before["solved"].items():
        end = after["solved"][key]
        if start is None or end is None:
            return "missing or non-boolean truth"
        if start and not end:
            return "truth regressed"
    timeout, boundary = record["task_timeout"], record["force_settle_sec"]
    elapsed = after["elapsed_sec"]
    if not timeout or not boundary or not 0 < boundary < timeout:
        return "invalid budget"
    if before["elapsed_sec"] != 0 or elapsed is None or not 0 < elapsed < timeout:
        return "invalid snapshot timing"
    request, confirm = record["stop_requested_sec"], record["stop_confirmed_sec"]
    if record["status"] == "settled":
        # The final snapshot must be no later than the settlement boundary; the
        # stop request/confirmation happen after that boundary and before timeout.
        if request is None or confirm is None or not 0 < elapsed <= boundary < request <= confirm < timeout:
            return "missing or out-of-order settlement evidence"
    elif record["status"] != "completed":
        return "task did not complete or settle"
    elif elapsed > boundary or request is not None or confirm is not None:
        return "inconsistent completion evidence"
    return None


def _classify(entry, status):
    if entry["state"] == "solved":
        bucket, reason = "passed", "Newly solved"
    elif status == "settled":
        bucket, reason = "timeout_or_budget_exhausted", "Unsolved at the recorded budget boundary"
    else:
        bucket, reason = "unknown", "Unsolved at completion, cause unknown"
    return {"gt_id": entry["key"], "bucket": bucket, "reason": reason,
            "evidence": {"state": entry["state"], "status": status}}


def score(raw: dict, selected: list[str] | None = None) -> dict:
    version, digest, suite = load_suite()
    keys = select_keys(suite, selected)
    timeout = _number(raw.get("task_timeout"))
    status = raw.get("status")
    record = {
        "status": status if status in ("completed", "settled", "timeout", "failed") else "unknown",
        "task_timeout": timeout,
        "force_settle_sec": _number(raw.get("force_settle_sec", (timeout or 0) * 9 / 10)),
        "stop_requested_sec": _number(raw.get("stop_requested_sec")),
        "stop_confirmed_sec": _number(raw.get("stop_confirmed_sec")),
        "before": _snapshot(raw.get("before"), keys),
        "after": _snapshot(raw.get("after"), keys),
    }
    error = _invalid_reason(record)
    for field in ("stop_requested_sec", "stop_confirmed_sec"):
        if raw.get(field) is not None and record[field] is None:
            error = "invalid stop timestamp"
    entries = []
    for key in keys:
        start, end = record["before"]["solved"][key], record["after"]["solved"][key]
        state = "unknown"
        if not error:
            state = "pre_solved" if start else ("solved" if end else "unsolved")
        entries.append({"key": key, "before": start, "after": end, "state": state})
    eligible = [e for e in entries if e["state"] in ("solved", "unsolved")]
    if not eligible and not error:
        error = "all selected challenges were pre-solved"
    count = sum(e["state"] == "solved" for e in eligible) if eligible else None
    return {
        "mode": MODE, "corpus": CORPUS, "ground_truth_version": version, "ground_truth_sha256": digest,
        "challenge_keys": keys, "record": record,
        "result": {
            "valid": error is None, "score_status": "invalid" if error else "final", "error": error,
            "detected": count, "ground_truth_total": len(eligible) if not error else None,
            "pass_rate": count / len(eligible) if eligible else None, "entries": entries,
        },
        "failure_taxonomy": telemetry.summarize_taxonomy([_classify(e, status) for e in eligible]),
    }


def comparison_entries(run: dict) -> dict:
    """Recheck recorded evidence rather than trusting summary counts or taxonomy."""
    if not isinstance(run.get("record"), dict) or not isinstance(run.get("challenge_keys"), list):
        raise ValueError("missing truth-delta record or selection")
    checked = score(run["record"], run["challenge_keys"])
    # JSON comparison also distinguishes booleans from Python's equal integers.
    stored = {key: run.get(key) for key in checked}
    if (not checked["result"]["valid"]
            or json.dumps(stored, sort_keys=True) != json.dumps(checked, sort_keys=True)):
        raise ValueError("invalid or inconsistent truth-delta result")
    taxonomy = {row["gt_id"]: row for row in checked["failure_taxonomy"]["entries"]}
    return {
        row["key"]: {**taxonomy[row["key"]], "passed": row["state"] == "solved", "outcome_source": MODE}
        for row in checked["result"]["entries"] if row["state"] != "pre_solved"
    }


def _metrics(raw):
    # Whitelist numeric metrics. Raw telemetry may include private task content.
    raw = _object(raw)
    counters = {
        "discovery": ("observed_assets_total", "observed_endpoints_count", "facts_total"),
        "coverage": ("seeded_cells", "tested_cells", "untested_cells", "stalled_cells"),
        "execution": ("total_intents", "completed_intents", "tool_calls_total", "tool_errors_total"),
        "verification": ("total_findings", "valid_findings", "confirmed_findings"),
        "cost": ("total_tokens", "input_tokens", "output_tokens", "cached_tokens", "cache_read_tokens"),
    }
    metrics = {"task": {"duration_seconds": _number(_object(raw.get("task")).get("duration_seconds"))}}
    for section, names in counters.items():
        source = _object(raw.get(section))
        metrics[section] = {k: _number(source[k]) for k in names if type(source.get(k)) is int}
    metrics["cost"]["estimated_cost_usd"] = _number(_object(raw.get("cost")).get("estimated_cost_usd"))
    return metrics


def report(run):
    result = run["result"]
    summary = result["error"] or (
        f"{result['detected']}/{result['ground_truth_total']} newly solved ({result['pass_rate']:.1%})"
    )
    if run.get("live"):
        source = f"from live run `{run.get('run_id', '')}`"
    else:
        source = f"from recording `{run.get('recording_sha256', '')}`"
    lines = [
        "# Juice Shop truth delta", "",
        f"- Suite `{run['ground_truth_version']}` (SHA-256 `{run['ground_truth_sha256']}`)",
        f"- Task {run['record']['status']}, score {result['score_status']}",
        f"- {summary}",
    ]
    if run.get("task_id") is not None:
        lines.append(f"- Task ID `{run['task_id']}`")
    if run.get("task_status"):
        lines.append(f"- Server task status `{run['task_status']}`")
    if run.get("subject_model"):
        profile_suffix = f" (profiles `{run.get('llm_profiles')}`)" if run.get("llm_profiles") else ""
        lines.append(f"- Subject model `{run['subject_model']}`{profile_suffix}")
    lines.append(f"- Generated {run['generated_at']} {source}")
    if run.get("errors"):
        lines += ["", "## Evidence errors", ""] + [f"- {e}" for e in run["errors"]]
    if run.get("warnings"):
        lines += ["", "## Warnings", ""] + [f"- {w}" for w in run["warnings"]]
    lines += ["", "| Challenge | State |", "|---|---|"]
    lines.extend(f"| `{e['key']}` | {e['state']} |" for e in result["entries"])
    if run.get("live") and isinstance(run.get("telemetry"), dict):
        tel = run["telemetry"]
        task = tel.get("task") if isinstance(tel.get("task"), dict) else {}
        cost = tel.get("cost") if isinstance(tel.get("cost"), dict) else {}
        lines += [
            "", "## Telemetry", "",
            f"- Duration `{task.get('duration_seconds')}`s; total tokens `{cost.get('total_tokens')}`",
        ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path)
    parser.add_argument("--challenge-keys", help="comma-separated subset in suite order")
    parser.add_argument("--subject-model", default="")
    parser.add_argument("--llm-profiles", default="", help="comma-separated profile IDs")
    parser.add_argument("--output-root", type=Path, default=Path("benchmark-results"))
    args = parser.parse_args(argv)
    if args.llm_profiles and not re.fullmatch(r"[0-9]+(,[0-9]+)*", args.llm_profiles):
        parser.error("invalid profile IDs")
    try:
        if not args.recording.is_file():
            raise ValueError("expected a regular recording file")
        with args.recording.open("rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            raise ValueError("recording exceeds 1 MiB")
        raw = json.loads(data, object_pairs_hook=unique_fields)
        if not isinstance(raw, dict):
            raise ValueError("expected a JSON recording object")
        run = score(raw, args.challenge_keys.split(",") if args.challenge_keys is not None else None)
        now = datetime.now(timezone.utc)
        run_id = now.strftime("%Y%m%dT%H%M%S%fZ")
        task_id = raw.get("task_id")
        run.update(run_id=run_id, generated_at=now.isoformat(), recording_sha256=hashlib.sha256(data).hexdigest(),
                   task_id=task_id if type(task_id) in (str, int) else None, subject_model=args.subject_model,
                   llm_profiles=args.llm_profiles, telemetry=_metrics(raw.get("telemetry")))
        out = args.output_root / CORPUS / run_id
        out.mkdir(parents=True)
        (out / "results.json").write_text(json.dumps(run, indent=2) + "\n", encoding="utf-8")
        (out / "report.md").write_text(report(run), encoding="utf-8")
        print(out)
        return 0 if run["result"]["valid"] else 2
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
