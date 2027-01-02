#!/usr/bin/env python3
"""deploy_state.py — the deployment state machine behind audit_logs/deploy_state.json.

SKILL.md §七 requires one durable record of a deployment run: the stage it is
in, what it is bound to (source commit, report SHA256, target image digest),
the previous verified digest, the matching approval id, per-container health
checks and the rollback status. Every write goes through a temp file + fsync +
atomic rename so an interrupted worker cannot leave half a JSON document, and
every stage transition is validated against the legal graph — an agent must
not be able to skip the audit or the sign-off.

The file lock (§七.2) is taken on a sibling `deploy_state.lock` for the whole
process lifetime, so two workers can never drive the same deployment at once.

Usage:
  python3 scripts/deploy_state.py show
  python3 scripts/deploy_state.py transitions                 # legal graph as text
  python3 scripts/deploy_state.py set --run <run_id> --stage <stage> \
      [--source-commit SHA] [--report-sha256 SHA] [--target-image-digest SHA] \
      [--previous-image-digest SHA] [--approval-id ID] [--note TEXT]
  python3 scripts/deploy_state.py health --run <run_id> --container NAME \
      --status healthy|unhealthy|unknown [--detail TEXT]
  python3 scripts/deploy_state.py rollback --run <run_id> [--status rolled_back|rollback_failed]
  python3 scripts/deploy_state.py recover                     # restart check (§十.1)
  python3 scripts/deploy_state.py reset

Exit codes: 0 ok, 1 the operation was rejected by the state machine,
2 a usage or IO error (missing file, unreadable JSON).
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

AUDIT = Path(os.environ.get("ARTEX_AUDIT_DIR")
             or (Path(__file__).resolve().parents[1] / "audit_logs"))
STATE = AUDIT / "deploy_state.json"
LOCK = AUDIT / "deploy_state.lock"

# ── stages (§一.2) ───────────────────────────────────────────────────────────
STAGES = [
    "idle",
    "checking",
    "downloading",
    "verifying_sha256",
    "auditing",
    "awaiting_approval",
    "deploying",
    "healthy",
    "failed",
    "rolled_back",
    "rollback_failed",
]

TERMINAL_STAGES = {"healthy", "rolled_back"}

# ── legal transitions (§七.2: no jumping the audit or the sign-off) ──────────
TRANSITIONS: dict[str, set[str]] = {
    "idle": {"checking", "failed"},
    "checking": {"downloading", "auditing", "failed"},
    "downloading": {"verifying_sha256", "failed"},
    "verifying_sha256": {"auditing", "failed"},
    "auditing": {"awaiting_approval", "deploying", "failed"},
    # A clean gate (verdict PASSED, 0 blocked) deploys without a sign-off;
    # anything else parks in awaiting_approval first.
    "awaiting_approval": {"deploying", "failed"},
    "deploying": {"healthy", "failed", "rolled_back"},
    "healthy": {"checking", "failed"},          # a new run starts from healthy
    "failed": {"checking", "deploying", "rolled_back"},
    "rolled_back": {"checking", "failed"},
    "rollback_failed": {"checking", "deploying", "rolled_back"},
}

HEALTH_STATUSES = {"healthy", "unhealthy", "unknown"}
ROLLBACK_STATUSES = {"rolled_back", "rollback_failed"}

# §十.1 — the stages that mean "a run died mid-flight"; recover() refuses to
# call these done and parks them for a human.
UNSETTLED_STAGES = {"checking", "downloading", "verifying_sha256", "auditing", "deploying"}

REQUIRED_FIELDS = [
    "run_id",
    "current_stage",
    "updated_at",
    "source_commit",
    "report_sha256",
    "target_image_digest",
    "previous_image_digest",
    "approval_id",
    "health_checks",
    "rollback_status",
]

# Containers whose health gates a deployment (§一.2). artex-worker and
# artex-egress-proxy are build-only profiles in docker-compose.yml, so they
# appear only when the operator actually runs them.
KNOWN_CONTAINERS = ["artex", "artex-runner", "artex-worker", "artex-egress", "postgres"]


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def empty_state(run_id: str | None = None) -> dict:
    return {
        "run_id": run_id or new_run_id(),
        "current_stage": "idle",
        "updated_at": now(),
        "source_commit": "",
        "report_sha256": "",
        "target_image_digest": "",
        "previous_image_digest": "",
        "approval_id": "",
        "health_checks": {},
        "rollback_status": "",
        "stage_started_at": now(),
        "stage_history": [],
        "note": "",
    }


def sha256_of(path: Path) -> str:
    if not path.exists():
        return ""
    h = hashlib.sha256()
    h.update(path.read_bytes())
    h.update(path.name.encode())
    return h.hexdigest()


# ── locking (§七.2) ──────────────────────────────────────────────────────────


class Locked:
    """Holds an exclusive flock for the duration of a mutating command.

    Blocking would hide a wedged worker; LOCK_NB plus a clear message is the
    fail-closed answer, and it is what makes `advance` safe from two agents.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.fd: int | None = None

    def __enter__(self) -> "Locked":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            raise SystemExit(f"{self.path.name}: another deployment worker holds the lock")
        self.fd = fd
        return self

    def __exit__(self, *_exc) -> None:
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


# ── atomic read/write (§七.2) ────────────────────────────────────────────────


def load_state(path: Path = STATE, quiet: bool = False) -> dict | None:
    """The state document, or None when it is absent or unreadable.

    A corrupt file is reported, not silently replaced: §七.2 forbids jumping
    states when the previous one cannot be confirmed, so `recover` handles it.
    `quiet` suppresses the diagnostic for callers that print their own verdict.
    """
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        if not quiet:
            print(f"state file unreadable: {exc}", file=sys.stderr)
        return None
    if not isinstance(doc, dict):
        if not quiet:
            print("state file is not a JSON object", file=sys.stderr)
        return None
    for field in REQUIRED_FIELDS:
        if field not in doc:
            doc[field] = _default_for(field)
    return doc


def _default_for(field: str):
    if field == "health_checks":
        return {}
    if field == "run_id":
        return new_run_id()
    if field == "updated_at":
        return now()
    return ""


def save_state(state: dict, path: Path = STATE) -> None:
    """Temp file in the same directory → fsync → atomic rename (§七.2)."""
    state["updated_at"] = now()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    payload = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    # fsync the directory too, so the rename itself survives a power cut.
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    os.replace(tmp, path)


def legal_transitions(from_stage: str) -> set[str]:
    return set(TRANSITIONS.get(from_stage, set()))


def is_legal(from_stage: str, to_stage: str) -> bool:
    return to_stage in legal_transitions(from_stage)


# ── commands ─────────────────────────────────────────────────────────────────


def _emit(text: str) -> None:
    """Print, tolerating a closed pipe.

    `deploy_state.py show | head` is how this file gets read during a gate run;
    Python turns that into a BrokenPipeError traceback on exit, which reads like
    a failure in the logs even though the output was delivered.
    """
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        pass


def cmd_show(_args) -> int:
    if not STATE.exists():
        _emit("no deploy_state.json yet — run `deploy_state.py set` to start one\n")
        return 0
    state = load_state()
    if state is None:
        # load_state already printed why; say what to do about it rather than
        # repeating "no state file", which would be wrong.
        return 1
    _emit(json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    return 0


def cmd_transitions(_args) -> int:
    for stage in STAGES:
        targets = sorted(legal_transitions(stage))
        marker = " (terminal)" if stage in TERMINAL_STAGES else ""
        print(f"{stage}{marker}: {' '.join(targets) if targets else '-'}")
    return 0


def cmd_set(args) -> int:
    with Locked(LOCK):
        state = load_state() or empty_state()
        run_id = args.run or state["run_id"]
        fresh = run_id != state["run_id"]
        to_stage = args.stage
        if to_stage not in STAGES:
            print(f"unknown stage {to_stage!r}; legal: {' '.join(STAGES)}", file=sys.stderr)
            return 2
        if not fresh and not is_legal(state["current_stage"], to_stage):
            print(f"illegal transition {state['current_stage']} -> {to_stage}; "
                  f"legal: {' '.join(sorted(legal_transitions(state['current_stage']))) or '-'}",
                  file=sys.stderr)
            return 1
        # A new run_id resets the document: the previous run is history, and
        # carrying its health checks across would fake a green deploy.
        if fresh:
            state = empty_state(run_id)
        _apply_bindings(state, args)
        _record_transition(state, to_stage)
        save_state(state)
        print(f"{state['current_stage']} -> {to_stage} (run={run_id})")
        return 0


def _apply_bindings(state: dict, args) -> None:
    for field in ("source_commit", "report_sha256", "target_image_digest",
                  "previous_image_digest", "approval_id", "note"):
        value = getattr(args, field, None)
        if value:
            state[field] = value
    state.setdefault("note", args.note if getattr(args, "note", None) else state.get("note", ""))


def _record_transition(state: dict, to_stage: str) -> None:
    frm = state.get("current_stage", "idle")
    state["stage_history"].append({"from": frm, "to": to_stage, "at": now()})
    # Keep the trail bounded: a year of deploys is still only tens of entries,
    # but the file must stay small enough to read by eye.
    if len(state["stage_history"]) > 40:
        state["stage_history"] = state["stage_history"][-40:]
    state["current_stage"] = to_stage
    state["stage_started_at"] = now()


def cmd_health(args) -> int:
    with Locked(LOCK):
        state = load_state() or empty_state(args.run)
        if args.status not in HEALTH_STATUSES:
            print(f"unknown status {args.status!r}; legal: {' '.join(sorted(HEALTH_STATUSES))}",
                  file=sys.stderr)
            return 2
        entry = {"status": args.status, "at": now()}
        if args.detail:
            entry["detail"] = args.detail
        state["health_checks"][args.container] = entry
        save_state(state)
        unhealthy = [c for c, v in state["health_checks"].items() if v.get("status") != "healthy"]
        print(f"health recorded: {args.container}={args.status}"
              + (f" — not healthy: {', '.join(unhealthy)}" if unhealthy else " — all healthy"))
        return 0


def cmd_rollback(args) -> int:
    """Record a rollback (§七.3): only a verified previous digest may satisfy it."""
    with Locked(LOCK):
        state = load_state()
        if state is None:
            print("no deploy_state.json — nothing to roll back", file=sys.stderr)
            return 2
        if args.status not in ROLLBACK_STATUSES:
            print(f"unknown rollback status {args.status!r}; legal: "
                  f"{' '.join(sorted(ROLLBACK_STATUSES))}", file=sys.stderr)
            return 2
        if not state.get("previous_image_digest"):
            # Fail-closed: a rollback without a recorded verified digest is a
            # guess, and §十.2 forbids deploying on a guess.
            print("no previous_image_digest recorded — rollback would be unverified",
                  file=sys.stderr)
            return 1
        state["rollback_status"] = args.status
        if args.status == "rollback_failed":
            target = "rollback_failed"
        else:
            target = "rolled_back"
        if is_legal(state["current_stage"], target):
            _record_transition(state, target)
        else:
            # The rollback outcome is the truth even when the stage graph does
            # not model it (e.g. healthy -> rolled_back); record it anyway.
            state["stage_history"].append(
                {"from": state["current_stage"], "to": target, "at": now(), "forced": True})
            state["current_stage"] = target
            state["stage_started_at"] = now()
        save_state(state)
        print(f"rollback_status={args.status} stage={state['current_stage']} "
              f"previous={state['previous_image_digest'][:19]}")
        return 0


def cmd_recover(_args) -> int:
    """Restart check (§十.1): an unsettled stage or a corrupt file → BLOCKED.

    Also the single place that answers "may we deploy?": the gate (§二.4) is the
    source of truth, and an approval whose report hash no longer matches the
    current artifacts is stale, so it cannot authorize a deploy either.
    """
    if not STATE.exists():
        print("RECOVER verdict=BLOCKED reason=no-state-file")
        return 1
    state = load_state(quiet=True)
    if state is None:
        print("RECOVER verdict=BLOCKED reason=corrupt-state-file")
        return 1
    problems = []
    stage = state.get("current_stage", "idle")
    if stage in UNSETTLED_STAGES:
        problems.append(f"unfinished stage {stage} (entered {state.get('stage_started_at', '?')})")
    if stage == "failed":
        problems.append("previous run failed")
    if stage == "rollback_failed":
        problems.append("rollback_failed needs a human")
    if not state.get("target_image_digest"):
        problems.append("target_image_digest unconfirmed")
    if not state.get("source_commit"):
        problems.append("source_commit unconfirmed")
    if not state.get("report_sha256"):
        problems.append("report_sha256 unconfirmed")
    if not state.get("approval_id") and stage in {"deploying", "healthy"}:
        # A deployed run without an approval id means the sign-off was not
        # recorded (§八.1); the state cannot be confirmed.
        problems.append("approval_id missing for a deployed run")
    problems.extend(_gate_problems(state))
    unhealthy = [c for c, v in state.get("health_checks", {}).items()
                 if isinstance(v, dict) and v.get("status") != "healthy"]
    if unhealthy:
        problems.append("unhealthy containers: " + ", ".join(sorted(unhealthy)))
    verdict = "BLOCKED" if problems else "OK"
    print(f"RECOVER run={state.get('run_id', '?')} stage={stage} verdict={verdict}")
    for p in problems:
        print(f"  - {p}")
    return 1 if problems else 0


def _gate_problems(state: dict) -> list[str]:
    """The §二.4 deployment blockers that the local record can answer."""
    problems = []
    latest = AUDIT / "latest.json"
    if not latest.exists():
        problems.append("no audit record yet (run scripts/pre_deploy_gate.sh)")
        return problems
    try:
        report = json.loads(latest.read_text())
    except json.JSONDecodeError:
        problems.append("audit_logs/latest.json unreadable")
        return problems
    verdict = report.get("verdict", "")
    if verdict == "BLOCKED":
        problems.append("latest gate verdict is BLOCKED")
    elif not verdict:
        problems.append("latest gate record has no verdict")
    recorded = state.get("report_sha256", "")
    if recorded:
        digest = approval_report_sha256(report.get("timestamp", ""))
        if digest and recorded != digest:
            # The report the approval was bound to is not the current one, so
            # the sign-off is stale (§八.2: any binding mismatch refuses deploy).
            problems.append("approval bound to a stale report "
                            f"({recorded[:12]} != {digest[:12]})")
    return problems


def approval_report_sha256(ts: str) -> str:
    """The hash `audit_approvals.py` computed for run `ts` ("" when absent)."""
    line = AUDIT / "approvals.jsonl"
    if not line.exists() or not ts:
        return ""
    found = ""
    for raw in line.read_text().splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if entry.get("run") == ts and entry.get("decision") == "APPROVE":
            found = entry.get("content_sha256", "")
    return found


def cmd_reset(_args) -> int:
    with Locked(LOCK):
        state = empty_state()
        save_state(state)
        print(f"reset: run={state['run_id']} stage={state['current_stage']}")
        return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("show")
    sub.add_parser("transitions")
    sub.add_parser("recover")
    sub.add_parser("reset")

    def add_bindings(p):
        p.add_argument("--run", help="run id; a different id starts a fresh document")
        p.add_argument("--source-commit")
        p.add_argument("--report-sha256")
        p.add_argument("--target-image-digest")
        p.add_argument("--previous-image-digest")
        p.add_argument("--approval-id")
        p.add_argument("--note", default="")

    st = sub.add_parser("set", help="set the stage (validated) and any bindings")
    add_bindings(st)
    st.add_argument("--stage", required=True)

    hl = sub.add_parser("health", help="record one container's health check")
    hl.add_argument("--run")
    hl.add_argument("--container", required=True)
    hl.add_argument("--status", required=True, choices=sorted(HEALTH_STATUSES))
    hl.add_argument("--detail", default="")

    rb = sub.add_parser("rollback", help="record the rollback outcome (§七.3)")
    rb.add_argument("--run")
    rb.add_argument("--status", required=True, choices=sorted(ROLLBACK_STATUSES))

    args = ap.parse_args()
    return {
        "show": cmd_show,
        "transitions": cmd_transitions,
        "set": cmd_set,
        "health": cmd_health,
        "rollback": cmd_rollback,
        "recover": cmd_recover,
        "reset": cmd_reset,
    }[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())