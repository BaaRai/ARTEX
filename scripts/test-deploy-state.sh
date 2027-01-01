#!/usr/bin/env bash
# test-deploy-state.sh — tests for scripts/deploy_state.py (SKILL.md §七).
#
# Every case runs against a throwaway audit_logs tree (ARTEX_AUDIT_DIR), so the
# real deployment record is never touched. The cases pin the four rules the
# state machine exists to enforce: the legal transition graph, the atomic
# temp+rename write, the process lock, and the restart check.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PY=python3
SCRIPT="scripts/deploy_state.py"
pass=0 fail=0
ok(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
# A case is a single string evaluated with `bash -c`: the status is captured
# before the message so `printf` inside `ok`/`bad` cannot mask it, and the
# pipeline's status is `grep`'s rather than the last command's.
check(){ local desc="$1" cmd="$2" rc=0; export STATE work; bash -c "$cmd" || rc=$?; if [ "$rc" -eq 0 ]; then ok "$desc"; else bad "$desc (rc=$rc)"; fi; }

work="$(mktemp -d)"
export work
cleanup(){ rm -rf "$work"; }
trap cleanup EXIT
# Exported so the `bash -c` sub-shell that runs each case inherits it too.
export ARTEX_AUDIT_DIR="$work/audit_logs"
run(){ export ARTEX_AUDIT_DIR="$ARTEX_AUDIT_DIR"; "$PY" "$SCRIPT" "$@"; }
export -f run
export PY SCRIPT
STATE="$work/audit_logs/deploy_state.json"
export STATE

printf '== deploy_state.py\n'

# ── the legal graph ──────────────────────────────────────────────────────────
check "transitions lists every stage" \
  '[ "$(run transitions | grep -c "^[a-z_]*")" = "11" ]'
check "no stage may skip auditing to deploying from idle" \
  '! run transitions | grep "^idle:" | grep -q deploying'
check "rollback_failed can be retried" \
  'run transitions | grep "^rollback_failed:" | grep -q rolled_back'

# ── legal walk + illegal skip ────────────────────────────────────────────────
run set --run t1 --stage checking --source-commit c1 --report-sha256 h1 >/dev/null
check "legal set persists the stage" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin)[\"current_stage\"])")" = "checking" ]'
check "illegal transition exits 1" \
  'run set --run t1 --stage deploying >/dev/null 2>&1; [ $? -eq 1 ]'
check "illegal transition leaves the state untouched" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin)[\"current_stage\"])")" = "checking" ]'

run set --run t1 --stage auditing >/dev/null
run set --run t1 --stage deploying --target-image-digest sha256:t \
  --previous-image-digest sha256:p --approval-id A1 >/dev/null
run health --container artex --status healthy >/dev/null
run set --run t1 --stage healthy >/dev/null
check "full legal walk reaches healthy" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin)[\"current_stage\"])")" = "healthy" ]'
# recover also reads the gate record (§二.4), which the throwaway tree does not
# have yet — that is the next cases. Give it a passed one the state is bound to:
# the run's report_sha256 is `h1`, so the matching APPROVE carries that hash.
mkdir -p "$work/audit_logs"
printf '{"timestamp":"t1","verdict":"PASSED","blocked":0,"findings":[]}\n' > "$work/audit_logs/latest.json"
printf '{"ts":"2027-01-01T00:00:00Z","run":"t1","decision":"APPROVE","by":"tester","content_sha256":"h1"}\n' \
  > "$work/audit_logs/approvals.jsonl"
check "recover reports OK for a settled healthy run" \
  'run recover | grep -q "verdict=OK"'
# A run whose approval binds a different report hash is stale: the artifacts
# moved on after the sign-off (§八.2), so the deploy is refused.
run set --run t8 --stage checking --report-sha256 h8 >/dev/null
check "a mismatched approval hash blocks the deploy" \
  'run set --run t8 --stage auditing >/dev/null; run set --run t8 --stage deploying --approval-id A8 --target-image-digest sha256:t --previous-image-digest sha256:p >/dev/null; run recover | grep -q "stale report"'
check "a BLOCKED gate blocks the deploy" \
  'printf "%s\n" "{\"timestamp\":\"t1\",\"verdict\":\"BLOCKED\",\"blocked\":2,\"findings\":[]}" > "$ARTEX_AUDIT_DIR/latest.json"; run recover | grep -q "verdict is BLOCKED"'
printf '{"timestamp":"t1","verdict":"PASSED","blocked":0,"findings":[]}\n' > "$work/audit_logs/latest.json"

# ── bindings survive within a run; a new run_id resets the document ──────────
check "bindings recorded for the current run" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin)[\"approval_id\"])")" = "A8" ]'
run set --run t2 --stage checking >/dev/null
check "new run_id resets health_checks" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin).get(\"health_checks\"))")" = "{}" ]'
check "new run_id resets bindings" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin)[\"source_commit\"])")" = "" ]'
check "new run_id resets the approval" \
  '[ "$(run show | '"$PY"' -c "import json,sys;print(json.load(sys.stdin)[\"approval_id\"])")" = "" ]'

# ── rollback (§七.3) ─────────────────────────────────────────────────────────
run set --run t3 --stage deploying --previous-image-digest sha256:p >/dev/null
check "rollback with a verified digest succeeds" \
  'run rollback --run t3 --status rolled_back >/dev/null 2>&1'
run reset >/dev/null
check "rollback without a previous digest is refused" \
  'run set --run t4 --stage deploying >/dev/null 2>&1; run rollback --run t4 --status rolled_back >/dev/null 2>&1; [ $? -eq 1 ]'
run set --run t5 --stage deploying --previous-image-digest sha256:p >/dev/null
check "rollback_failed lands on rollback_failed" \
  'run rollback --run t5 --status rollback_failed >/dev/null 2>&1; run show | grep -q rollback_failed'
check "rollback_failed is reported by recover" \
  'run recover | grep -q "rollback_failed needs a human"'

# ── health check bookkeeping ─────────────────────────────────────────────────
run reset >/dev/null
run health --container artex --status healthy >/dev/null
run health --container postgres --status unhealthy --detail timeout >/dev/null
check "unhealthy container is recorded" \
  'run show | grep -q "\"postgres\": {"'
check "recover blocks on an unhealthy container" \
  'run recover | grep -q "unhealthy containers"'

# ── corrupt state file (§七.2 / §十.2) ───────────────────────────────────────
echo '{ not json' > "$STATE"
check "corrupt state file → recover BLOCKED" \
  'run recover >/dev/null 2>&1; [ $? -eq 1 ]'
check "corrupt state file → show explains itself" \
  'run show 2>&1 | grep -q unreadable'

# ── atomic write: no leftover temp files, valid JSON after every write ───────
run reset >/dev/null
check "no temp files left behind" \
  '[ -z "$(find "$work/audit_logs" -name "*.tmp" -print -quit)" ]'
check "state file is valid JSON after a reset" \
  "$PY -c 'import json,sys;json.load(open(sys.argv[1]))' '$STATE'"
check "lock file exists next to the state file" \
  '[ -f "$work/audit_logs/deploy_state.lock" ]'

# ── the lock actually excludes a second worker ───────────────────────────────
run set --run t6 --stage checking >/dev/null
# The lock test drives a nested Python process, so it runs directly rather than
# through the `bash -c` helper.
rc=0
"$PY" - "$SCRIPT" "$work/audit_logs" <<'PYEOF' || rc=$?
import fcntl, os, subprocess, sys
script, audit = sys.argv[1], sys.argv[2]
lock = os.path.join(audit, "deploy_state.lock")
fd = os.open(lock, os.O_RDWR | os.O_CREAT, 0o644)
fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
env = dict(os.environ, ARTEX_AUDIT_DIR=audit)
proc = subprocess.run([sys.executable, script, "set", "--run", "t7", "--stage", "auditing"],
                      env=env, capture_output=True, text=True)
os.close(fd)
sys.exit(0 if proc.returncode != 0 and "holds the lock" in proc.stderr else 1)
PYEOF
if [ "$rc" -eq 0 ]; then ok "second writer is refused while the lock is held"; else bad "second writer is refused while the lock is held (rc=$rc)"; fi

printf '\ndeploy_state: %s pass, %s fail\n' "$pass" "$fail"
[ "$fail" -eq 0 ]