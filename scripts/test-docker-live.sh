#!/usr/bin/env bash
# Live deployment smoke test (PR-DK-07, DK07-03/05/06/07/08).
#
# Brings the real stack up against the host's Docker engine and verifies what
# `compose config` cannot: images build for this architecture, containers
# start in order, healthchecks pass, the engine socket stays with the runner,
# and the panel answers /api/health. Run it on each platform you intend to
# support — see docs/PLATFORMS.md for the matrix and required engine versions.
#
# This does NOT run a first-task execution: that needs LLM credentials. Treat
# a green run here as "deployment works", not "tasks work".
#
# Environment:
#   ARTS_COMPOSE   compose command override (default: docker compose)
#   LIVE_FILES     compose files, space separated
#                  (default: docker-compose.yml; desktop:
#                   "docker-compose.yml docker-compose.desktop.yml")
#   LIVE_PROJECT   compose project name (default: artex-dktest-<pid>)
#   LIVE_PORT      panel port to poll (default: 8787 — the compose file's
#                  published port; change only if you override the port mapping)
#   LIVE_SKIP_BUILD=1  skip `compose build` (images must already exist)
#   LIVE_KEEP=1    leave the stack running afterwards
set -euo pipefail
cd "$(dirname "$0")/.."

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
info(){ printf '\n== %s\n' "$1"; }
die(){ echo "error: $*" >&2; exit 1; }

FILES="${LIVE_FILES:-docker-compose.yml}"
PROJECT="${LIVE_PROJECT:-artex-dktest-$$}"
PANEL_PORT="${LIVE_PORT:-8787}"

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

ARCH="$(docker version --format '{{.Server.Arch}}' 2>/dev/null || uname -m)"
ENGINE="$(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
echo "engine: ${ENGINE} (${ARCH}); compose: ${COMPOSE[*]}"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/artex-live-test.XXXXXX")"
ENV_FILE="$TMP/live.env"
# Fresh credentials per run; --env-file keeps the checkout's .env untouched.
{
  echo "POSTGRES_PASSWORD=$(head -c 24 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo testpass)"
  echo "ARTEX_RUNNER_TOKEN=$(head -c 24 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo runtoken)"
  echo "ARTEX_JEPA_TOKEN=$(head -c 24 /dev/urandom 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo jepatoken)"
} > "$ENV_FILE"
# shellcheck disable=SC2086 # LIVE_FILES is intentionally a word list
COMPOSE_ARGS=(); for f in $FILES; do COMPOSE_ARGS+=(-f "$f"); done
C=("${COMPOSE[@]}" --env-file "$ENV_FILE" -p "$PROJECT" "${COMPOSE_ARGS[@]}")

cleanup(){
  if [ "${LIVE_KEEP:-0}" != "1" ]; then
    "${C[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

info "build images ($ARCH)"
if [ "${LIVE_SKIP_BUILD:-0}" = "1" ]; then
  echo "  (skipped)"
else
  "${C[@]}" build artex artex-runner
  "${C[@]}" --profile build-only build artex-worker artex-egress-proxy
fi
ok_case "images built for $ARCH"

info "compose up"
"${C[@]}" up -d
ok_case "stack started under project $PROJECT"

info "wait for health"
healthy=0
for _ in $(seq 1 60); do
  hs="$("${C[@]}" ps --format json 2>/dev/null | python3 -c '
import json,sys
raw=sys.stdin.read()
try:
  docs=json.loads(raw) if raw.strip().startswith("[") else [json.loads(l) for l in raw.splitlines() if l.strip()]
except Exception:
  docs=[]
names={d.get("Service",""):d.get("Health","") for d in docs}
bad=[s for s,h in names.items() if h not in ("healthy","")]
print("ok" if names.get("artex")=="healthy" and names.get("artex-runner")=="healthy" and not bad else "wait")
' 2>/dev/null || echo wait)"
  if [ "$hs" = "ok" ]; then healthy=1; break; fi
  sleep 5
done
[ "$healthy" = "1" ] || { "${C[@]}" ps >&2; "${C[@]}" logs --tail 50 artex artex-runner >&2 || true; bad_case "services did not become healthy"; exit 1; }
ok_case "postgres, artex and artex-runner healthy"

info "panel API"
curl -fsS --max-time 10 "http://127.0.0.1:${PANEL_PORT}/api/health" >/dev/null \
  && ok_case "GET /api/health on :${PANEL_PORT}" \
  || bad_case "GET /api/health on :${PANEL_PORT}"

info "engine socket isolation"
holders="$("${C[@]}" ps -q | xargs docker inspect --format '{{.Name}} {{range .Mounts}}{{.Source}}|{{end}}' 2>/dev/null \
  | grep 'docker\.sock' | awk '{print $1}' | tr -d '/' | sort -u || true)"
[ "$holders" = "${PROJECT}-artex-runner" ] \
  && ok_case "only ${PROJECT}-artex-runner mounts docker.sock" \
  || bad_case "docker.sock mounted by: ${holders:-none}"

info "mount semantics"
# The runner's workspace mount must be backed by the SAME storage as the
# panel's /app/data: bind+"/tasks" suffix, or the same named volume (the
# desktop overlay mounts the volume's tasks subpath).
mount_info() { # $1 service $2 container path -> "type|source"
  local cid
  cid="$("${C[@]}" ps -q "$1")"
  [ -n "$cid" ] || return 0
  docker inspect "$cid" --format \
    "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{.Type}}|{{if .Name}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}" 2>/dev/null || true
}
panel_data="$(mount_info artex /app/data)"
runner_ws="$(mount_info artex-runner /app/data/tasks)"
runner_audit="$(mount_info artex-runner /app/data/egress-audit)"
consistent=0
case "$panel_data" in
  bind\|*) p="${panel_data#bind|}"; r="${runner_ws#bind|}"
    [ "$r" = "$p/tasks" ] && [ "${runner_audit#bind|}" = "$p/egress-audit" ] && consistent=1 ;;
  volume\|*) p="${panel_data#volume|}"; r="${runner_ws#volume|}"
    [ "$r" = "$p" ] && [ "${runner_audit#volume|}" = "$p" ] && consistent=1 ;;
esac
[ "$consistent" = "1" ] \
  && ok_case "runner workspace/audit share the panel's /app/data backing" \
  || bad_case "runner mounts ($runner_ws, $runner_audit) diverge from panel data ($panel_data)"

# Prove it bidirectionally: a file written through the runner's view of the
# task dir must be visible through the panel's, and vice versa. This is the
# check that catches a same-name-but-different-backing regression.
probe="dk07-probe-$$"
"${C[@]}" exec -T -u root artex-runner sh -c "printf probe > /app/data/tasks/$probe" 2>/dev/null \
  && "${C[@]}" exec -T -u root artex sh -c "test \"\$(cat /app/data/tasks/$probe)\" = probe" 2>/dev/null \
  && ok_case "runner→panel task-dir write is visible to the panel" \
  || bad_case "file written via runner /app/data/tasks not visible to panel"
"${C[@]}" exec -T -u root artex sh -c "printf probe > /app/data/egress-audit/$probe" 2>/dev/null \
  && "${C[@]}" exec -T -u root artex-runner sh -c "test \"\$(cat /app/data/egress-audit/$probe)\" = probe" 2>/dev/null \
  && ok_case "panel→runner audit-dir write is visible to the runner" \
  || bad_case "file written via panel /app/data/egress-audit not visible to runner"
"${C[@]}" exec -T artex-runner rm -f "/app/data/tasks/$probe" "/app/data/egress-audit/$probe" >/dev/null 2>&1 || true
"${C[@]}" exec -T artex rm -f "/app/data/tasks/$probe" "/app/data/egress-audit/$probe" >/dev/null 2>&1 || true

info "result"
if [ "${LIVE_KEEP:-0}" = "1" ]; then
  echo "  ${pass} passed, ${fail} failed — stack kept as project $PROJECT"
else
  echo "  ${pass} passed, ${fail} failed — project $PROJECT torn down"
fi
[ "$fail" = "0" ]
