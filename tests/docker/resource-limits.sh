#!/usr/bin/env bash
# Runtime resource-governance + security-audit test (PR-DK-08 slice 3).
#
# Complements the slice-2 runtime-hardening suite: proves the resource
# ceilings and structured security audit events added in this slice are
# enforced by Docker at runtime:
#
#   S3-01/02  panel reports healthy via /api/ready (Postgres-pinging
#             readiness), and compose services carry healthchecks.
#   S3-03..05 compose services and the task worker/proxy have memory, CPU
#             and PID limits at runtime (docker inspect, not compose text).
#   S3-06     ulimits enforced: nofile=65536 and core=0 on services, worker
#             and proxy; nproc deliberately absent (per-UID shared).
#   S3-07/08  security-events.jsonl exists under the audit root, every line
#             parses with the required schema fields, and contains the exec,
#             container.create and auth-denied events this run produced —
#             and no credential/argv material.
#   S3-09     controlled exhaustion: forking past PidsLimit fails; allocating
#             past the worker memory limit fails. Failures are the pass.
#
# Requires a Docker engine; builds the local images (LIVE_SKIP_BUILD=1 when
# they exist). Tears down its own compose project (artex-dk* prefix only).
set -euo pipefail
cd "$(dirname "$0")/../.."

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
info(){ printf '\n== %s\n' "$1"; }
die(){ echo "error: $*" >&2; exit 1; }

FILES="${LIVE_FILES:-docker-compose.yml}"
PROJECT="${LIVE_PROJECT:-artex-dk08s3-$$}"
case "$PROJECT" in
  artex-dk*) ;;
  *) die "LIVE_PROJECT must start with 'artex-dk' (got '$PROJECT')" ;;
esac
TASK_ID="dk08s3-$$"

if [ -n "${ARTS_COMPOSE:-}" ]; then
  # shellcheck disable=SC2206
  COMPOSE=($ARTS_COMPOSE)
elif docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE=(docker-compose)
else
  die "Docker Compose v2 not found"
fi

docker info >/dev/null 2>&1 || die "Docker engine is not reachable"
echo "engine arch: $(docker version --format '{{.Server.Arch}}' 2>/dev/null || uname -m); project: $PROJECT"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/artex-dk08s3.XXXXXX")"
ENV_FILE="$TMP/live.env"
{
  echo "POSTGRES_PASSWORD=$(head -c 24 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo testpass)"
  echo "ARTEX_RUNNER_TOKEN=$(head -c 24 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo runtoken)"
  echo "ARTEX_JEPA_TOKEN=$(head -c 24 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo jepatoken)"
} > "$ENV_FILE"
# shellcheck disable=SC2086
COMPOSE_ARGS=(); for f in $FILES; do COMPOSE_ARGS+=(-f "$f"); done
C=("${COMPOSE[@]}" --env-file "$ENV_FILE" -p "$PROJECT" "${COMPOSE_ARGS[@]}")

cleanup(){
  "${C[@]}" exec -T artex-runner sh -c \
    'curl -fsS -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -X DELETE "http://127.0.0.1:8789$1"' _ \
    "/v1/tasks/$TASK_ID" >/dev/null 2>&1 || true
  if [ "${LIVE_KEEP:-0}" != "1" ]; then
    "${C[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

runner_api(){ # $1 method $2 path [$3 json-body]
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    "${C[@]}" exec -T -e "DK08_BODY=$body" artex-runner sh -c \
      'curl -fsS -X "$1" -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -H "Content-Type: application/json" --data-binary "$DK08_BODY" "http://127.0.0.1:8789$2"' _ "$method" "$path"
  else
    "${C[@]}" exec -T artex-runner sh -c \
      'curl -fsS -X "$1" -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" "http://127.0.0.1:8789$2"' _ "$method" "$path"
  fi
}

jpayload(){ # $1 python-code $2 timeout_ms [$3 extra-json] [$4 extra argv]
  CODE="$1" TMO="$2" EXTRA="${3:-}" XARGV="${4:-}" python3 - <<'PY'
import json,os
d={"argv":["python3","-c",os.environ["CODE"]],"timeout_ms":int(os.environ["TMO"])}
x=os.environ.get("XARGV","")
if x: d["argv"]+=x.split(" ")
if os.environ.get("EXTRA"):
    d.update(json.loads(os.environ["EXTRA"]))
print(json.dumps(d))
PY
}

info "build + up"
EXISTING="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null; \
  docker network ls -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null; \
  docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null)"
[ -n "$EXISTING" ] && die "compose project '$PROJECT' already has resources"
if [ "${LIVE_SKIP_BUILD:-0}" != "1" ]; then
  "${C[@]}" build artex artex-runner
  "${C[@]}" --profile build-only build artex-worker artex-egress-proxy
fi
"${C[@]}" up -d
hs="wait"
for _ in $(seq 1 90); do
  hs="$("${C[@]}" ps --format json 2>/dev/null | python3 -c '
import json,sys
raw=sys.stdin.read()
try: docs=json.loads(raw) if raw.strip().startswith("[") else [json.loads(l) for l in raw.splitlines() if l.strip()]
except Exception: docs=[]
names={d.get("Service",""):d.get("Health","") for d in docs}
ok = all(names.get(s)=="healthy" for s in ("postgres","artex","artex-runner"))
print("ok" if ok else "wait")
' 2>/dev/null || echo wait)"
  [ "$hs" = "ok" ] && break; sleep 5
done
[ "$hs" = "ok" ] || { "${C[@]}" ps >&2; die "stack did not become healthy"; }
ok_case "stack healthy (postgres, artex, artex-runner)"

# ── S3-01/02: healthchecks + readiness ───────────────────────────────
info "healthchecks"
"${C[@]}" exec -T artex-runner sh -c \
  'curl -fsS http://artex:8787/api/ready' >/dev/null \
  && ok_case "panel /api/ready answers through runner network" \
  || bad_case "panel /api/ready unreachable"
PANEL_CID="$("${C[@]}" ps -q artex | head -1)"
PH="$(docker inspect "$PANEL_CID" --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}')"
[ "$PH" = "healthy" ] && ok_case "panel container health=healthy" || bad_case "panel health=$PH"

# ── S3-03..06: runtime resource limits + ulimits ─────────────────────
info "runtime resource limits"
inspect_svc(){ docker inspect "$("${C[@]}" ps -q "$1" | head -1)" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)[0]))'; }
SPG="$(inspect_svc postgres)"; SAR="$(inspect_svc artex)"; SRN="$(inspect_svc artex-runner)"
SVC_OK=0
python3 - "$SPG" "$SAR" "$SRN" <<'PY' || SVC_OK=$?
import json,sys
fails=[]
def ck(c,m):
    print(("  ok   " if c else "  FAIL ")+m)
    if not c: fails.append(m)
for tag,raw in (("postgres",sys.argv[1]),("artex",sys.argv[2]),("artex-runner",sys.argv[3])):
    c=json.loads(raw); hc=c["HostConfig"]
    ck((hc.get("Memory") or 0)>0, f"{tag}: Memory limit ({hc.get('Memory')})")
    ck((hc.get("NanoCpus") or 0)>0, f"{tag}: NanoCpus limit ({hc.get('NanoCpus')})")
    ck((hc.get("PidsLimit") or 0)>0, f"{tag}: PidsLimit ({hc.get('PidsLimit')})")
    ul={u.get("Name"):u for u in (hc.get("Ulimits") or [])}
    ck(ul.get("nofile",{}).get("Soft",0)>=65536, f"{tag}: nofile ulimit >=65536")
    ck(ul.get("core",{}).get("Soft")==0 and ul.get("core",{}).get("Hard")==0, f"{tag}: core ulimit disabled")
    ck("nproc" not in ul, f"{tag}: no nproc ulimit (per-UID shared)")
sys.exit(1 if fails else 0)
PY
[ "$SVC_OK" = "0" ] && ok_case "compose service limits" || bad_case "compose service limits failed"

# Create the task worker; inspect worker+proxy ulimits/limits.
info "task worker + proxy limits"
UID_CODE='import os;print(os.getuid())'
runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$UID_CODE" 30000)" > "$TMP/exec1.json" \
  || { cat "$TMP/exec1.json" >&2 || true; die "runner exec failed"; }
python3 - "$TMP/exec1.json" <<'PY' || die "exec did not return uid"
import json,sys
d=json.load(open(sys.argv[1]))
assert str(d.get("exit_code"))=="0" and d.get("stdout","").strip()=="10001", d
PY
TASK_CONTAINERS=()
while IFS= read -r n; do TASK_CONTAINERS+=("$n"); done \
  < <(docker ps -a --format '{{.Names}}' | grep "$TASK_ID" || true)
WORKER=""; PROXY=""
for n in "${TASK_CONTAINERS[@]}"; do
  case "$n" in *worker*) WORKER="$n" ;; *egress*) PROXY="$n" ;; esac
done
[ -n "$WORKER" ] && [ -n "$PROXY" ] || die "worker/proxy not found: ${TASK_CONTAINERS[*]}"
WJ="$(docker inspect "$WORKER" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)[0]))')"
PJ="$(docker inspect "$PROXY" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)[0]))')"
TP_OK=0
python3 - "$WJ" "$PJ" <<'PY' || TP_OK=1
import json,sys
fails=[]
def ck(c,m):
    print(("  ok   " if c else "  FAIL ")+m)
    if not c: fails.append(m)
for tag,raw in (("worker",sys.argv[1]),("proxy",sys.argv[2])):
    c=json.loads(raw); hc=c["HostConfig"]
    ck((hc.get("Memory") or 0)>0, f"{tag}: Memory limit")
    ck((hc.get("NanoCpus") or 0)>0, f"{tag}: NanoCpus limit")
    ck((hc.get("PidsLimit") or 0)>0, f"{tag}: PidsLimit ({hc.get('PidsLimit')})")
    ul={u.get("Name"):u for u in (hc.get("Ulimits") or [])}
    ck(ul.get("nofile",{}).get("Soft",0)>=65536, f"{tag}: nofile ulimit >=65536")
    ck(ul.get("core",{}).get("Soft")==0 and ul.get("core",{}).get("Hard")==0, f"{tag}: core ulimit disabled")
    ck("nproc" not in ul, f"{tag}: no nproc ulimit")
sys.exit(1 if fails else 0)
PY
[ "$TP_OK" = "0" ] && ok_case "worker/proxy limits + ulimits" || bad_case "worker/proxy limits failed"

# ── S3-09: controlled resource exhaustion ────────────────────────────
info "resource exhaustion"
# PID exhaustion: spawn sleeps until the container's PidsLimit refuses.
FORK_CODE='import subprocess
ok=fail=0
for i in range(600):
 try: subprocess.Popen(["sleep","30"]); ok+=1
 except OSError: fail+=1
print("SPAWN",ok,fail)'
OUT="$(runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$FORK_CODE" 120000)" \
  | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d.get("stdout","").strip(),d.get("exit_code"))' 2>/dev/null || echo 'err 1')"
case "$OUT" in
  SPAWN\ *)
    read -r _tag spawned refused _code <<< "$OUT"
    if [ "${refused:-0}" -gt 0 ] && [ "${spawned:-0}" -lt 600 ]; then
      ok_case "PidsLimit enforced (spawned=$spawned refused=$refused)"
    else
      bad_case "PidsLimit not enforced: $OUT"
    fi ;;
  *) bad_case "fork probe failed: $OUT" ;;
esac
# Memory exhaustion: a 3 GiB allocation must fail under the 2 GiB worker cap.
# The verdict is computed inside the parse step: ALLOC_OK means the limit
# leaked; DENIED covers MemoryError, nonzero exit and OOM-kill alike.
MEM_CODE='try:
 x=bytearray(3*1024*1024*1024)
 print("ALLOC_OK",len(x))
except (MemoryError,OSError) as e:
 print("MEM_FAIL",type(e).__name__)'
OUTM="$(runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$MEM_CODE" 60000)" \
  | python3 -c 'import json,sys
d=json.load(sys.stdin); s=d.get("stdout","")
if "ALLOC_OK" in s: print("ALLOC_OK")
elif "MEM_FAIL" in s or d.get("exit_code")!=0 or d.get("timed_out"): print("DENIED")
else: print("INCONCLUSIVE")' 2>/dev/null || echo 'err')"
case "$OUTM" in
  ALLOC_OK) bad_case "3GiB allocation succeeded under 2GiB limit" ;;
  DENIED) ok_case "memory limit enforced ($OUTM)" ;;
  *) bad_case "memory probe inconclusive: $OUTM" ;;
esac

# ── S3-07/08: structured security audit events ───────────────────────
info "security audit events"
# One denied auth attempt must land in the audit trail.
"${C[@]}" exec -T artex-runner sh -c \
  'curl -s -o /dev/null -w "%{http_code}" -X POST http://127.0.0.1:8789/v1/tasks/x/exec' \
  | grep -q "401" && ok_case "unauthenticated exec rejected (401)" || bad_case "unauthenticated exec not rejected"
sleep 1
"${C[@]}" exec -T artex-runner sh -c 'cat /app/data/egress-audit/security-events.jsonl' > "$TMP/audit.jsonl" 2>/dev/null \
  || die "security-events.jsonl missing or unreadable"
AUDIT_FILE_OK=0
python3 - "$TMP/audit.jsonl" <<'PY' || AUDIT_FILE_OK=1
import json,sys
req={"ts","type","actor","action","outcome"}
types=set(); bad=[]
for i,l in enumerate(open(sys.argv[1])):
    l=l.strip()
    if not l: continue
    try: e=json.loads(l)
    except Exception: bad.append(f"line {i}: invalid json"); continue
    miss=req-set(e)
    if miss: bad.append(f"line {i}: missing fields {sorted(miss)}")
    low=json.dumps(e).lower()
    for k in ("argv","password","authorization","bearer ey"):
        if k in low: bad.append(f"line {i}: leaks {k}")
    types.add(e.get("type"))
print("  event types:",sorted(types))
for t in ("exec","container.create","auth"):
    if t not in types: bad.append(f"missing event type {t}")
for b in bad: print("  FAIL",b)
sys.exit(1 if bad else 0)
PY
[ "$AUDIT_FILE_OK" = "0" ] && ok_case "security-events.jsonl schema + coverage" || bad_case "security audit validation failed"

info "result"
echo "  ${pass} passed, ${fail} failed"
[ "$fail" = "0" ]
