#!/usr/bin/env python3
"""Print ARTEX token usage per agent role from GET /api/llm/context/summary.

Usage:
  ARTEX_URL=http://localhost:8787 ARTEX_TOKEN=<jwt> \
    python3 scripts/benchmark/token_report.py [--task <id>] [--days 1] [--json]

Run it once on a fixed task before a change and once after, and paste both
tables into docs/perf-baseline.md. Stdlib only; read-only.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request

SHARE_KEYS = ("system_static", "system_dynamic", "tools", "messages_user", "messages_assistant", "tool_result_subset")


def fetch_summary(base_url: str, token: str, days: int, task: str | None) -> dict:
    query = {"days": str(days)}
    if task:
        query["task"] = task
    url = base_url.rstrip("/") + "/api/llm/context/summary?" + urllib.parse.urlencode(query)
    req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - operator-supplied URL
        return json.load(resp)


def render(summary: dict) -> str:
    if not summary.get("enabled", True):
        return "Context telemetry is off (ARTEX_CONTEXT_TELEMETRY=0); nothing to report."
    rows = summary.get("by_worker_model") or []
    if not rows:
        return "No LLM calls recorded for this window."
    head = "| role | model | calls | input tokens | output tokens | cache read % | p90 input | tools % | tool results % |"
    lines = [head, "|" + " --- |" * 9]
    tot_in = tot_out = tot_calls = 0
    for r in sorted(rows, key=lambda r: -int(r.get("input_tokens_total", 0))):
        shares = r.get("shares") or {}
        lines.append("| {} | {} | {} | {:,} | {:,} | {:.0%} | {:,.0f} | {:.0%} | {:.0%} |".format(
            r.get("worker") or "(unknown)", r.get("model") or "(unknown)", r.get("calls", 0),
            int(r.get("input_tokens_total", 0)), int(r.get("output_tokens_total", 0)),
            float(r.get("cache_read_ratio", 0) or 0), float(r.get("input_p90", 0) or 0),
            float(shares.get("tools", 0) or 0), float(shares.get("tool_result_subset", 0) or 0)))
        tot_in += int(r.get("input_tokens_total", 0))
        tot_out += int(r.get("output_tokens_total", 0))
        tot_calls += int(r.get("calls", 0))
    lines.append("")
    lines.append(f"Total: {tot_calls} calls, {tot_in:,} input tokens, {tot_out:,} output tokens")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--task", help="limit to one task id")
    ap.add_argument("--days", type=int, default=1)
    ap.add_argument("--json", action="store_true", help="print the raw summary")
    args = ap.parse_args(argv)
    base, token = os.environ.get("ARTEX_URL", "http://localhost:8787"), os.environ.get("ARTEX_TOKEN", "")
    if not token:
        print("Set ARTEX_TOKEN to an admin JWT (copy it from the browser's Authorization header).", file=sys.stderr)
        return 2
    summary = fetch_summary(base, token, args.days, args.task)
    print(json.dumps(summary, indent=2) if args.json else render(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
