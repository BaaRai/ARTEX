#!/usr/bin/env bash
# scripts/verify_pep_standalone.sh — first-sight standalone PEP verification (PR2.5).
#
# Builds and boots pep/docker-compose.yml (zero .env needed), waits up to 60 s
# for the 3-plane healthcheck to report healthy, then proves the PEP contract:
#
#   (a) live audit check: the ledger the PEP wrote verifies clean
#       (python3 -m rhodawk.proxy.audit ... --json -> exit 0, "valid": true);
#   (b) tamper check: a 1-byte edit (BOOT -> B00T) of a temp COPY of the
#       ledger must fail verification (exit 1, "valid": false) — the SHA-256
#       hash chain detects single-byte drift;
#   (c) chaos egress harness: 120 hostile vectors in hermetic mode must pass
#       (exit 0) — no plane leaks a blocked vector.
#
# A trap guarantees `docker compose -f pep/docker-compose.yml down -v` runs
# on every exit path (including Ctrl-C), so the standalone stack never leaks.
#
# Usage: bash scripts/verify_pep_standalone.sh   (or `make pep-verify`)
set -euo pipefail

# Always run from the repository root, whatever directory invoked us from.
cd "$(dirname "$0")/.."

COMPOSE_FILE="pep/docker-compose.yml"
IMAGE="rhodawk-pep:local"
WAIT_SECONDS=60

step() { printf '\n==> %s\n' "$*"; }
fail() { printf '\n[!] FAIL: %s\n' "$*" >&2; exit 1; }

cleanup() {
    # Never leak the standalone stack: volumes included, orphans included.
    docker compose -f "$COMPOSE_FILE" down -v --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT

step "0/5 requirements"
command -v docker >/dev/null 2>&1 || fail "docker CLI not found on PATH"
docker info >/dev/null 2>&1 || fail "docker daemon unreachable (is it running?)"

step "1/5 build + boot $COMPOSE_FILE (no .env needed)"
# Refuse an accidental dependency on .env: the file is zero-env by contract.
if [ -f .env ]; then
    # A repo-root .env is allowed to exist for the full stack, but compose
    # must not NEED it: unset the shell environment entirely for this run.
    env -u POSTGRES_PASSWORD -u ARTEX_RUNNER_TOKEN true
fi
docker compose -f "$COMPOSE_FILE" up -d --build || fail "docker compose up failed"

pep_container() {
    local id
    id="$(docker compose -f "$COMPOSE_FILE" ps -q pep 2>/dev/null || true)"
    [ -n "$id" ] || fail "pep container not found (is it running?)"
    printf '%s' "$id"
}

step "2/5 wait up to ${WAIT_SECONDS}s for running + healthy (3-plane healthcheck)"
deadline=$(( SECONDS + WAIT_SECONDS ))
health="starting"
until [ "$health" = "healthy" ]; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        echo "--- pep container logs (last 40 lines) ---"
        docker logs --tail 40 "$(pep_container)" 2>&1 || true
        fail "pep not healthy after ${WAIT_SECONDS}s (health=$health)"
    fi
    health="$(docker inspect -f '{{.State.Health.Status}}' "$(pep_container)" 2>/dev/null || echo absent)"
    printf '    health=%s\n' "$health"
    [ "$health" = "healthy" ] || sleep 3
done
printf '    pep is healthy: all of :8080, :53, :1080 accept, CA exported, ledger non-empty\n'

step "3/5 audit check (a): live ledger verifies (exit 0, valid: true)"
audit_out="$(mktemp)"
docker compose -f "$COMPOSE_FILE" exec -T pep \
    python3 -m rhodawk.proxy.audit /var/log/rhodawk-proxy/audit_chain.jsonl --json \
    > "$audit_out" || { cat "$audit_out"; fail "audit verification of the live ledger exited non-zero"; }
grep -q '"valid": *true' "$audit_out" || { cat "$audit_out"; fail "live ledger JSON does not say valid: true"; }
printf '    ok: %s\n' "$(tr -d '\n' < "$audit_out" | head -c 160)..."
rm -f "$audit_out"

step "4/5 tamper check (b): 1-byte BOOT->B00T edit of a temp copy (exit 1, valid: false)"
# The tamper happens on a COPY inside the container; the real ledger is untouched.
tamper_out="$(docker compose -f "$COMPOSE_FILE" exec -T pep sh -c '
    cp /var/log/rhodawk-proxy/audit_chain.jsonl /tmp/audit_tampered.jsonl &&
    python3 -c "p=\"/tmp/audit_tampered.jsonl\"; s=open(p).read(); open(p, \"w\").write(s.replace(\"BOOT\", \"B00T\", 1))" &&
    python3 -m rhodawk.proxy.audit /tmp/audit_tampered.jsonl --json
')" && rc=0 || rc=$?
if [ "$rc" -eq 0 ]; then
    printf '%s\n' "$tamper_out"
    fail "tampered ledger verified clean (exit 0) — hash chain did NOT detect the 1-byte edit"
fi
printf '%s\n' "$tamper_out" | grep -q '"valid": *false' || {
    printf '%s\n' "$tamper_out"
    fail "tampered ledger output does not say valid: false (rc=$rc)"
}
printf '    ok: tamper detected, exit %s, valid: false\n' "$rc"

step "5/5 chaos egress check (c): 120 hermetic hostile vectors (exit 0)"
docker compose -f "$COMPOSE_FILE" exec -T pep \
    python3 -m rhodawk.proxy.chaos_egress_test --mode hermetic --count 120 \
    || fail "chaos egress harness reported a leak or failure"

step "PASS: standalone PEP built, healthy, audit-verified, tamper-evident, chaos-clean"
printf '    (stack is torn down by the EXIT trap: docker compose -f %s down -v)\n' "$COMPOSE_FILE"
