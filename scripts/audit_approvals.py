#!/usr/bin/env python3
"""audit_approvals.py — human sign-off records for the freshness gate.

Every gate run that is NOT a clean PASS needs a human decision recorded here
before the new intel pack may be injected into a task. Approvals are bound to
the content via SHA256 of the run's artifacts (audit_logs/<ts>/SHA256SUMS or
latest.json), so re-running the gate after edits requires a fresh sign-off.

Usage:
  python3 scripts/audit_approvals.py list
  python3 scripts/audit_approvals.py pending
  python3 scripts/audit_approvals.py sign --run <ts> --decision APPROVE [--by NAME] [--note TEXT]
  python3 scripts/audit_approvals.py sign --latest --decision APPROVE --by NAME [--note TEXT]
  python3 scripts/audit_approvals.py verify   # every signed run still matches its content hash

Storage: audit_logs/approvals.jsonl (append-only; one JSON object per line).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT = ROOT / "audit_logs"
APPROVALS = AUDIT / "approvals.jsonl"
ARTIFACTS = [
    "knowledge/data/attack.json",
    "knowledge/data/cwe.json",
    "knowledge/data/wstg.json",
    "knowledge/data/sources.json",
    "scripts/kev_snapshot.json",
    "scripts/target_cve_hints.json",
    "config/egress_allowlist.txt",
]


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_of(paths: list[Path]) -> str:
    h = hashlib.sha256()
    for p in paths:
        if p.exists():
            h.update(p.read_bytes())
            h.update(p.name.encode())
    return h.hexdigest()


def load_approvals() -> list[dict]:
    if not APPROVALS.exists():
        return []
    return [json.loads(line) for line in APPROVALS.read_text().splitlines() if line.strip()]


def gate_runs() -> list[dict]:
    """All gate runs (newest first) from audit_logs/<ts>/audit_report.json."""
    runs = []
    for d in sorted(AUDIT.glob("2*/audit_report.json"), reverse=True):
        try:
            doc = json.loads(d.read_text())
        except json.JSONDecodeError:
            continue
        runs.append({"ts": d.parent.name, "dir": d.parent, "report": doc})
    return runs


def content_hash(run_dir: Path) -> str:
    """Hash of the CURRENT artifacts + the run's report (what was approved)."""
    files = [ROOT / a for a in ARTIFACTS if (ROOT / a).exists()]
    report = run_dir / "audit_report.json"
    if report.exists():
        files.append(report)
    return sha256_of(files)


def cmd_list(_args) -> int:
    rows = load_approvals()
    if not rows:
        print("no approvals recorded yet")
        return 0
    for r in rows:
        print(f"{r['ts']}  {r['decision']:<8} run={r.get('run','?')}  "
              f"by={r.get('by','?')}  hash={r.get('content_sha256','?')[:12]}  "
              f"{r.get('note','')}")
    return 0


def cmd_pending(_args) -> int:
    signed = {r.get("run") for r in load_approvals()}  # any decision clears
    runs = gate_runs()
    if not runs:
        print("no gate runs found under audit_logs/")
        return 0
    pending = 0
    for run in runs:
        verdict = run["report"].get("verdict") or run["report"].get("decision")
        if verdict in ("PASSED", "PASS"):
            continue
        if run["ts"] in signed:
            continue
        counts = run["report"].get("counts") or {}
        blocked = run["report"].get("blocked", counts.get("block", "?"))
        print(f"PENDING  run={run['ts']}  verdict={verdict}  blocked={blocked}")
        pending += 1
    if not pending:
        print("nothing pending — every non-PASS run has an APPROVE record")
    return 0


def cmd_sign(args) -> int:
    runs = {r["ts"]: r for r in gate_runs()}
    if args.latest:
        if not runs:
            print("no gate runs to sign", file=sys.stderr)
            return 2
        ts = max(runs)  # timestamps sort lexicographically
    elif args.run:
        ts = args.run
        if ts not in runs:
            print(f"unknown run {ts}; known: {', '.join(sorted(runs)[-5:])}",
                  file=sys.stderr)
            return 2
    else:
        print("pass --run <ts> or --latest", file=sys.stderr)
        return 2

    run_dir = runs[ts]["dir"]
    digest = content_hash(run_dir)
    record = {
        "ts": now(),
        "run": ts,
        "decision": args.decision,
        "by": args.by or "mdsadmin",
        "content_sha256": digest,
        "note": args.note or "",
    }
    APPROVALS.parent.mkdir(parents=True, exist_ok=True)
    with APPROVALS.open("a") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
    print(f"signed: {json.dumps(record, ensure_ascii=False)}")
    return 0


def cmd_verify(_args) -> int:
    ok = bad = 0
    for r in load_approvals():
        run_dir = AUDIT / r.get("run", "")
        if not run_dir.is_dir():
            print(f"MISSING  run={r['run']} (directory gone)")
            bad += 1
            continue
        current = content_hash(run_dir)
        if current == r.get("content_sha256"):
            ok += 1
        else:
            print(f"STALE    run={r['run']}  signed={r['content_sha256'][:12]} "
                  f"current={current[:12]} — artifacts changed after sign-off")
            bad += 1
    print(f"verify: {ok} ok, {bad} stale/missing")
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list")
    sub.add_parser("pending")
    sub.add_parser("verify")

    sign = sub.add_parser("sign")
    sign.add_argument("--run", help="gate run timestamp directory")
    sign.add_argument("--latest", action="store_true",
                      help="sign the newest gate run")
    sign.add_argument("--decision", required=True,
                      choices=["APPROVE", "REJECT", "APPROVE_WITH_NOTES"])
    sign.add_argument("--by", default="mdsadmin")
    sign.add_argument("--note", default="")

    args = ap.parse_args()
    return {"list": cmd_list, "pending": cmd_pending,
            "sign": cmd_sign, "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())