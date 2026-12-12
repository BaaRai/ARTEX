#!/usr/bin/env python3
"""Egress + audit-integrity + disk watchdog for a running ARTEX deployment.

Answers the question the audit could not: "did the agent try to reach something
it should not have, and did anyone notice?" Denials in /audit/egress.jsonl were
silent; this script makes them visible and exits non-zero so a scheduler can
alert.

Four independent checks:
  1. egress denials    - new "deny" lines per running egress proxy since last run
  2. audit integrity   - the proxy said its audit trail is broken or disk is low
  3. scope sentinel    - any live proxy still running with ARTEX_SCOPE_* = "*"
  4. disk pressure     - host free space below a floor (builds die at ~200MiB)

Check 2 is the important addition. sandbox/policy.go now records every failed
audit write and emits a single "[egress-audit]" line to stderr the first time
the trail breaks; that stderr is the container's Docker log. A broken trail is
otherwise invisible, because the failure IS the missing log line.

State is kept in a small JSON file (default .posture-scratch.json next to this
script) holding the last-seen line count per audit log, so a scheduled run only
reports what is new. Missing state means "first run": the baseline is recorded
and nothing from the past is reported as an alert.

Usage:
  python3 scripts/egress_watch.py                # human output
  python3 scripts/egress_watch.py --json         # machine output
  python3 scripts/egress_watch.py --disk-floor-gb 3

Exit codes: 0 clean, 1 finding(s), 2 could not run (docker unreachable).
"""
from __future__ import annotations

import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

STATE_PATH = pathlib.Path(__file__).with_name(".posture-scratch.json")
AUDIT_LOG = "/audit/egress.jsonl"
# Hosts that should never appear as an "allow" from a task worker.
DENY_INTERESTING = ("169.254.", "127.0.0.1", "localhost", "172.19.0.2", "172.19.0.3")

# The single line sandbox.EgressLogger emits when the audit trail first breaks
# (see failAudit / the disk-floor branch in Log). Kept as a regex so the task id
# is captured rather than matched literally.
AUDIT_BROKEN_RE = re.compile(r"\[egress-audit\]\s+(AUDIT TRAIL BROKEN|DISK LOW)\s+task=(\S+):\s*(.*)")


def docker(*args: str, timeout: int = 20) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout)


def running_egress_containers() -> list[str]:
    p = docker("ps", "--format", "{{.Names}}")
    if p.returncode != 0:
        raise RuntimeError(f"docker ps failed: {p.stderr.strip()}")
    return [n for n in p.stdout.split() if n.startswith("artex-egress-")]


def read_scope(container: str) -> tuple[list[str], list[str]]:
    """Return (domains, cidrs) as configured in the proxy's PID 1 environ."""
    p = docker("exec", container, "sh", "-c", 'tr "\\0" "\\n" < /proc/1/environ')
    domains: list[str] = []
    cidrs: list[str] = []
    for line in p.stdout.splitlines():
        if line.startswith("ARTEX_SCOPE_DOMAINS="):
            domains = [v for v in line.split("=", 1)[1].split(",") if v]
        elif line.startswith("ARTEX_SCOPE_CIDRS="):
            cidrs = [v for v in line.split("=", 1)[1].split(",") if v]
    return domains, cidrs


def count_denials(container: str) -> tuple[int, list[dict]]:
    """Return (total deny lines, the last few parsed deny entries)."""
    p = docker(
        "exec",
        container,
        "bash",
        "-c",
        f'grep -a \'"decision":"deny"\' {AUDIT_LOG} 2>/dev/null | tail -200',
    )
    entries: list[dict] = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    # Total count, not just the tail, so the delta is meaningful.
    c = docker("exec", container, "bash", "-c", f'grep -ac \'"decision":"deny"\' {AUDIT_LOG} 2>/dev/null')
    try:
        total = int(c.stdout.strip() or "0")
    except ValueError:
        total = len(entries)
    return total, entries


def check_audit_integrity(container: str) -> dict:
    """Read the proxy's own stderr (its Docker log) for audit-breakage lines.

    sandbox.EgressLogger writes one line the first time a write fails or the
    filesystem falls below the floor. Without this check a broken trail looks
    exactly like a quiet, healthy one.
    """
    result: dict = {"container": container, "broken": False, "lines": []}
    try:
        p = docker("logs", "--tail", "500", container)
    except subprocess.TimeoutExpired:
        result["error"] = "docker logs timed out"
        return result
    if p.returncode != 0 and "no such container" in (p.stderr or "").lower():
        result["error"] = "container gone"
        return result
    for line in ((p.stdout or "") + (p.stderr or "")).splitlines():
        m = AUDIT_BROKEN_RE.search(line)
        if not m:
            continue
        kind, task, detail = m.group(1), m.group(2), m.group(3)
        result["broken"] = True
        result["lines"].append({"kind": kind, "task": task, "detail": detail.strip()})
    return result


def load_state() -> dict:
    try:
        return json.loads(STATE_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def save_state(state: dict) -> None:
    try:
        STATE_PATH.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    except OSError as e:
        print(f"warning: could not write state {STATE_PATH}: {e}", file=sys.stderr)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--disk-floor-gb", type=float, default=3.0)
    ap.add_argument("--reset", action="store_true", help="re-baseline and exit")
    ap.add_argument(
        "--skip-audit-integrity",
        action="store_true",
        help="skip reading proxy stderr (use when docker logs is unavailable)",
    )
    args = ap.parse_args()

    if shutil.which("docker") is None:
        print("docker not found in PATH", file=sys.stderr)
        return 2

    try:
        containers = running_egress_containers()
    except (RuntimeError, subprocess.TimeoutExpired) as e:
        print(f"cannot query docker: {e}", file=sys.stderr)
        return 2

    state = load_state()
    seen: dict = state.get("deny_totals", {})
    first_run = not state
    findings: list[dict] = []
    report: dict = {"checked_at": int(time.time()), "proxies": [], "findings": findings}

    for c in containers:
        domains, cidrs = read_scope(c)
        total, entries = count_denials(c)
        prev = seen.get(c)
        delta = 0 if prev is None else max(0, total - prev)
        seen[c] = total

        sentinel = "*" in domains or "*" in cidrs
        entry = {
            "container": c,
            "scope_domains": domains,
            "scope_cidrs": cidrs,
            "wildcard_scope": sentinel,
            "deny_total": total,
            "deny_new": delta,
            "recent_denials": entries[-5:],
        }

        # The audit trail itself: is it still recording?
        if not args.skip_audit_integrity:
            integrity = check_audit_integrity(c)
            entry["audit_broken"] = integrity.get("broken", False)
            if integrity.get("lines"):
                entry["audit_alerts"] = integrity["lines"]
                findings.append(
                    {
                        "kind": "audit_trail_broken",
                        "container": c,
                        "detail": integrity["lines"][-1]["detail"],
                        "alert_kind": integrity["lines"][-1]["kind"],
                    }
                )
            if integrity.get("error"):
                entry["audit_error"] = integrity["error"]

        report["proxies"].append(entry)

        if sentinel:
            findings.append(
                {
                    "kind": "wildcard_scope",
                    "container": c,
                    "detail": "egress proxy is running with '*' scope: any public host is reachable",
                }
            )
        if delta > 0:
            hosts = sorted({e.get("host", "?") for e in entries})
            findings.append(
                {
                    "kind": "new_egress_denials",
                    "container": c,
                    "count": delta,
                    "hosts": hosts[:10],
                }
            )
        # A denied connection to a sensitive host is worth flagging even on a
        # first run: it means something tried and the denylist caught it.
        for e in entries:
            h = str(e.get("host", ""))
            if e.get("decision") == "deny" and any(h.startswith(p) for p in DENY_INTERESTING):
                if e.get("ts", "") and (first_run or delta > 0):
                    findings.append(
                        {
                            "kind": "sensitive_deny",
                            "container": c,
                            "host": h,
                            "port": e.get("port"),
                            "ts": e.get("ts"),
                        }
                    )

    if not first_run:
        free_gb = shutil.disk_usage("/").free / (1024**3)
        report["disk_free_gb"] = round(free_gb, 1)
        if free_gb < args.disk_floor_gb:
            findings.append(
                {
                    "kind": "disk_pressure",
                    "free_gb": round(free_gb, 1),
                    "floor_gb": args.disk_floor_gb,
                    "detail": "Go builds fail around 200MiB free; reclaim before the next build",
                }
            )
    else:
        report["disk_free_gb"] = round(shutil.disk_usage("/").free / (1024**3), 1)

    # Dedupe to one finding per (kind, container, host).
    deduped: list[dict] = []
    seen_key: set = set()
    for f in findings:
        k = (f["kind"], f.get("container"), f.get("host"))
        if k in seen_key:
            continue
        seen_key.add(k)
        deduped.append(f)
    report["findings"] = deduped

    if args.reset:
        save_state({"deny_totals": seen})
        print("re-baselined")
        return 0

    save_state({"deny_totals": seen})

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"proxies checked: {len(containers)}")
        for e in report["proxies"]:
            flag = "  << WILDCARD" if e["wildcard_scope"] else ""
            if e.get("audit_broken"):
                flag += "  << AUDIT BROKEN"
            print(
                f"  {e['container']}: scope={','.join(e['scope_domains']) or '-'} "
                f"denies_total={e['deny_total']} new={e['deny_new']}{flag}"
            )
        print(f"disk free: {report['disk_free_gb']} GiB")
        if not deduped:
            print("no findings")
        else:
            print(f"FINDINGS ({len(deduped)}):")
            for f in deduped:
                detail = ", ".join(f"{k}={v}" for k, v in f.items() if k != "kind")
                print(f"  - {f['kind']}: {detail}")

    return 1 if deduped else 0


if __name__ == "__main__":
    sys.exit(main())
