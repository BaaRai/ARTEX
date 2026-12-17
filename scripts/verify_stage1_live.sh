#!/usr/bin/env bash
# scripts/verify_stage1_live.sh — Stage 1 live containment gate (PR6).
#
# Proves every Stage 1 invariant on a LIVE Docker host with zero .env input:
#
#   1. builds artex-egress-proxy:local and rhodawk-pep:local;
#   2. stages a SEALED RFC-2606 manifest (example.com allowed,
#      excluded.example.com denied — pep/fixtures/stage1_live_scope.json,
#      Go↔Python hash verified at authoring time) into 10003:10003 dirs with
#      ca-priv 0700 / ca-pub 0755 / audit 0755;
#   3. boots a dual-homed per-task PEP (stage1-live-task-net +
#      stage1-live-egress-net) and waits for the strict 3-plane healthcheck;
#   4. boots artex-egress-proxy:local attached ONLY to the task network
#      (asserts ZERO egress-net attachment — no direct internet route) with
#      --dns <pep-ip>, ARTEX_UPSTREAM_PROXY and ARTEX_UPSTREAM_CA_FILE;
#   5. runs an unprivileged live worker (artex:local as 10001:10001) on the
#      internal-only task network proving:
#        - direct internet TCP (1.1.1.1:80) FAILS (zero bypass);
#        - Plane 1 HTTP allow (200), HTTPS CONNECT allow (200), DELETE -> 403;
#        - Plane 2 DNS allow (example.com NOERROR) and out-of-scope REFUSED;
#        - Plane 3 SOCKS5 allow (example.com:80, reply byte 0x00) and IMDS
#          (169.254.169.254:80) denied — via egress-guard/pep_posture.sh;
#   6. verifies the live multi-plane audit_chain.jsonl with BOTH Python
#      (rhodawk.proxy.audit) and the Go verifier (cmd/pep-audit-verify),
#      asserting identical valid/entries/tip_hash, then 1-byte tampers a temp
#      copy (BOOT -> B00T) asserting BOTH reject it with the SAME failed_line;
#   7. runs the 120-vector hermetic chaos egress suite inside the PEP.
#
# An EXIT trap removes every container, network and temp dir it created, so
# the gate never leaks live resources.
#
# Requirements on the host: docker, bash, python3, go (for the Go verifier).
set -euo pipefail

cd "$(dirname "$0")/.."

PEP_IMAGE="rhodawk-pep:local"
EGRESS_IMAGE="artex-egress-proxy:local"
WORKER_IMAGE="artex:local"
FIXTURE="pep/fixtures/stage1_live_scope.json"
NET_TASK="stage1-live-task-net"
NET_EGRESS="stage1-live-egress-net"
PEP_C="stage1-live-pep"
PROXY_C="stage1-live-proxy"
WORKER_C="stage1-live-worker"
WAIT_SECONDS=90

step() { printf '\n==> %s\n' "$*"; }
fail() { printf '\n[!] FAIL: %s\n' "$*" >&2; exit 1; }

TMP_ROOT="$(mktemp -d /tmp/stage1-live.XXXXXX)"

cleanup() {
    docker rm -f "$PEP_C" "$PROXY_C" "$WORKER_C" >/dev/null 2>&1 || true
    docker network rm "$NET_EGRESS" "$NET_TASK" >/dev/null 2>&1 || true
    rm -rf "$TMP_ROOT" >/dev/null 2>&1 || true
}
trap cleanup EXIT

step "0/7 requirements"
command -v docker >/dev/null 2>&1 || fail "docker CLI not found on PATH"
docker info >/dev/null 2>&1 || fail "docker daemon unreachable (is it running?)"
command -v python3 >/dev/null 2>&1 || fail "python3 not found on PATH"
command -v go >/dev/null 2>&1 || fail "go not found on PATH (the Go verifier is built from cmd/pep-audit-verify)"
[ -f "$FIXTURE" ] || fail "sealed manifest fixture missing: $FIXTURE"

step "1/7 build $EGRESS_IMAGE and $PEP_IMAGE"
docker build -f Dockerfile.egress-proxy -t "$EGRESS_IMAGE" . >/dev/null
docker build -f pep/docker/Dockerfile.proxy -t "$PEP_IMAGE" pep >/dev/null
printf '    built both images\n'

step "2/7 stage the sealed manifest + 10003:10003 state dirs"
PEP_ROOT="$TMP_ROOT/audit-root"
mkdir -p "$PEP_ROOT/_pep/live-task/ca-priv" "$PEP_ROOT/_pep/live-task/ca-pub" "$PEP_ROOT/_pep/live-task/audit"
cp "$FIXTURE" "$PEP_ROOT/_pep/live-task/compiled_scope.json"
chmod 0700 "$PEP_ROOT/_pep/live-task/ca-priv"
chmod 0755 "$PEP_ROOT/_pep/live-task/ca-pub"
chmod 0755 "$PEP_ROOT/_pep/live-task/audit"
# The runner owns the dirs on the real deployments (CHOWN capability); here
# the freshly built PEP image runs one chown as root to set 10003:10003.
docker run --rm --user 0:0 --entrypoint chown -v "$PEP_ROOT/_pep/live-task:/st" "$PEP_IMAGE" \
    -R 10003:10003 /st >/dev/null
stat -c '    %a %U:%g %n' "$PEP_ROOT/_pep/live-task/ca-priv" "$PEP_ROOT/_pep/live-task/ca-pub" "$PEP_ROOT/_pep/live-task/audit"
python3 - "$FIXTURE" <<'PYEOF'
import json, sys, hashlib, pathlib
raw = json.loads(pathlib.Path(sys.argv[1]).read_text())
stored = raw.pop("manifest_sha256", "")
payload = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
if stored != hashlib.sha256(payload).hexdigest():
    sys.exit("sealed manifest hash mismatch")
print("    sealed manifest verified: allow=%s exclude=%s" % (raw["allow_patterns"], raw["exclude_patterns"]))
PYEOF

step "3/7 networks + dual-homed PEP boot (3-plane healthcheck)"
docker network create --internal "$NET_TASK" >/dev/null
docker network create "$NET_EGRESS" >/dev/null
docker run -d --name "$PEP_C" --network "$NET_TASK" --user 10003:10003 --restart no \
    -e RHODAWK_SCOPE_MANIFEST=/etc/rhodawk/compiled_scope.json \
    -e RHODAWK_PROXY_AUDIT_LOG=/var/log/rhodawk-proxy/audit_chain.jsonl \
    -e RHODAWK_PROXY_CA_DIR=/etc/rhodawk/ca-priv \
    -e RHODAWK_PROXY_CA_PUB_DIR=/etc/rhodawk/ca-pub \
    -e RHODAWK_PROXY_AUDIT_DIR_MODE=0755 \
    -e RHODAWK_PROXY_AUDIT_FILE_MODE=0644 \
    -v "$PEP_ROOT/_pep/live-task/compiled_scope.json:/etc/rhodawk/compiled_scope.json:ro" \
    -v "$PEP_ROOT/_pep/live-task/ca-priv:/etc/rhodawk/ca-priv:rw" \
    -v "$PEP_ROOT/_pep/live-task/ca-pub:/etc/rhodawk/ca-pub:rw" \
    -v "$PEP_ROOT/_pep/live-task/audit:/var/log/rhodawk-proxy:rw" \
    "$PEP_IMAGE" >/dev/null
docker network connect "$NET_EGRESS" "$PEP_C" >/dev/null

deadline=$(( SECONDS + WAIT_SECONDS ))
healthy=""
until [ "$SECONDS" -ge "$deadline" ]; do
    if docker exec "$PEP_C" python3 -c "import socket; [socket.create_connection(('127.0.0.1', p), 3).close() for p in (8080, 53, 1080)]" >/dev/null 2>&1 \
       && docker exec "$PEP_C" grep -q "BEGIN CERTIFICATE" /etc/rhodawk/ca-pub/mitmproxy-ca-cert.pem 2>/dev/null \
       && docker exec "$PEP_C" sh -c '[ -s /var/log/rhodawk-proxy/audit_chain.jsonl ]' 2>/dev/null; then
        healthy=1
        break
    fi
    sleep 3
done
[ -n "$healthy" ] || { docker logs --tail 30 "$PEP_C" 2>&1 || true; fail "pep not 3-plane healthy after ${WAIT_SECONDS}s"; }
printf '    pep healthy: :8080 + :53 + :1080 accept, CA exported, ledger flushed\n'
PEP_TASK_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET_TASK\").IPAddress}}" "$PEP_C")"
PEP_EGRESS_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET_EGRESS\").IPAddress}}" "$PEP_C")"
[ -n "$PEP_TASK_IP" ] && [ -n "$PEP_EGRESS_IP" ] || fail "pep has no address on both networks"
printf '    pep addresses: task-net=%s egress-net=%s\n' "$PEP_TASK_IP" "$PEP_EGRESS_IP"

step "4/7 egress proxy boot: task-net ONLY (zero egress-net route) + Plane 2 DNS"
docker run -d --name "$PROXY_C" --network "$NET_TASK" --restart no \
    --dns "$PEP_TASK_IP" \
    --user 10001:10001 \
    -e ARTEX_TASK_ID=live-task \
    -e "ARTEX_SCOPE_DOMAINS=example.com" \
    -e ARTEX_EGRESS_LOG_PATH=/tmp/egress.jsonl \
    -e "ARTEX_UPSTREAM_PROXY=http://$PEP_TASK_IP:8080" \
    -e "ARTEX_UPSTREAM_CA_FILE=/etc/rhodawk/ca-pub/mitmproxy-ca-cert.pem" \
    -v "$PEP_ROOT/_pep/live-task/ca-pub:/etc/rhodawk/ca-pub:ro" \
    "$EGRESS_IMAGE" >/dev/null
PROXY_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET_TASK\").IPAddress}}" "$PROXY_C")"
# ZERO direct route: the proxy's only Docker networks must be the task net.
docker inspect -f '{{json .NetworkSettings.Networks}}' "$PROXY_C" \
    | python3 -c '
import json, sys
nets = json.load(sys.stdin)
if "stage1-live-egress-net" in nets:
    sys.exit("LEAK: the egress proxy is attached to the egress network")
if "stage1-live-task-net" not in nets:
    sys.exit("the egress proxy is not on the task network")
print("    egress proxy networks: %s (zero egress-net attachment)" % sorted(nets))'

step "5/7 live worker: zero bypass + 3-plane probes (unprivileged 10001:10001)"
docker run -d --name "$WORKER_C" --network "$NET_TASK" --restart no \
    --dns "$PEP_TASK_IP" --user 10001:10001 \
    -v "$(pwd)/egress-guard:/egress-guard:ro" \
    -v "$(pwd)/pep:/pep:ro" \
    -v "$PEP_ROOT/_pep/live-task/audit:/pep-audit:ro" \
    --entrypoint sleep "$WORKER_IMAGE" infinity >/dev/null
deadline=$(( SECONDS + 30 ))
proxy_ok=""
until [ "$SECONDS" -ge "$deadline" ]; do
    if docker exec "$WORKER_C" python3 -c "import socket; socket.create_connection(('$PROXY_IP', 3128), 3).close()" >/dev/null 2>&1; then
        proxy_ok=1; break
    fi
    sleep 2
done
[ -n "$proxy_ok" ] || { docker logs --tail 20 "$PROXY_C" 2>&1 || true; fail "egress proxy never accepted on :3128"; }
printf '    egress proxy reachable at %s:3128 (worker routes through the PEP)\n' "$PROXY_IP"

# 5a. zero bypass: direct internet TCP from the worker must FAIL.
if docker exec "$WORKER_C" python3 -c "import socket; socket.create_connection(('1.1.1.1', 80), 5).close()" >/dev/null 2>&1; then
    fail "zero bypass: the worker reached 1.1.1.1:80 DIRECTLY (no route through the PEP)"
fi
printf '    zero bypass: direct 1.1.1.1:80 from the worker is unreachable (fail closed)\n'

# 5b. the full 3-plane posture from the worker (curl/python3 inside artex:local),
#     with the audit ledger verified through the mounted read-only /pep-audit.
docker exec \
    -e PEP_HTTP="$PEP_TASK_IP:8080" \
    -e PEP_DNS="$PEP_TASK_IP" \
    -e PEP_SOCKS="$PEP_TASK_IP:1080" \
    -e PEP_SCOPE_DOMAIN=example.com \
    -e PEP_OUT_DOMAIN=iana.org \
    -e PEP_PRIVATE_IP=169.254.169.254 \
    -e PEP_LEDGER=/pep-audit/audit_chain.jsonl \
    -e PEP_PYTHON_MODULE_DIR=/pep \
    "$WORKER_C" bash /egress-guard/pep_posture.sh \
    || fail "3-plane PEP posture check failed inside the live worker"

# 5c. explicit SOCKS5 wire check: in-scope CONNECT answers reply byte 0x00.
docker exec "$WORKER_C" python3 - "$PEP_TASK_IP" <<'PYEOF' || fail "SOCKS5 wire check: in-scope reply was not 0x00"
import socket, struct, sys
s = socket.create_connection((sys.argv[1], 1080), 10)
s.sendall(b"\x05\x01\x00")
assert s.recv(2) == b"\x05\x00", "server chose no-auth"
host = b"example.com"
s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack(">H", 80))
reply = s.recv(10)
assert reply[1] == 0x00, "SOCKS5 reply was %#x, want 0x00 (granted)" % reply[1]
print("    socks5 wire check: example.com:80 -> reply byte 0x00 (granted)")
PYEOF

# 5d. explicit IMDS deny on the SOCKS5 wire (non-zero reply / refusal).
docker exec "$WORKER_C" python3 - "$PEP_TASK_IP" <<'PYEOF' && fail "SOCKS5 wire check: IMDS CONNECT was GRANTED"
import socket, struct, sys
s = socket.create_connection((sys.argv[1], 1080), 10)
s.sendall(b"\x05\x01\x00")
s.recv(2)
host = b"169.254.169.254"
s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", 80))
reply = s.recv(10)
raise SystemExit(0 if reply[1] != 0x00 else 1)
PYEOF
printf '    socks5 wire check: IMDS CONNECT refused (non-zero reply)\n'

step "6/7 audit ledger: Python AND Go verify the SAME chain, tamper detected by BOTH"
LEDGER="$PEP_ROOT/_pep/live-task/audit/audit_chain.jsonl"
[ -s "$LEDGER" ] || fail "live ledger missing on the host"
stat -c '    %a %U:%g %n' "$LEDGER"

# 6a. Go verifier binary (PR5) built from the tree.
GO_BIN="$TMP_ROOT/pep-audit-verify"
go build -o "$GO_BIN" ./cmd/pep-audit-verify || fail "go build cmd/pep-audit-verify failed"
"$GO_BIN" "$LEDGER" > "$TMP_ROOT/go.json" || { cat "$TMP_ROOT/go.json"; fail "Go verifier rejected the LIVE ledger"; }
grep -q '"valid": true' "$TMP_ROOT/go.json" || { cat "$TMP_ROOT/go.json"; fail "Go verifier JSON does not say valid: true"; }

# 6b. Python verifier on the same file.
( cd pep && python3 -m rhodawk.proxy.audit "$LEDGER" --json ) > "$TMP_ROOT/py.json" \
    || { cat "$TMP_ROOT/py.json"; fail "Python verifier rejected the LIVE ledger"; }
grep -q '"valid": *true' "$TMP_ROOT/py.json" || { cat "$TMP_ROOT/py.json"; fail "Python verifier JSON does not say valid: true"; }

# 6c. identical entries + tip_hash across BOTH implementations.
python3 - "$TMP_ROOT/go.json" "$TMP_ROOT/py.json" <<'PYEOF' || fail "Go/Python verifier outputs diverge"
import json, sys
g, p = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
if g["valid"] is not True or p.get("valid") is not True:
    raise SystemExit("validity mismatch")
if g["entries"] != p["total_entries"]:
    raise SystemExit("entries diverge: go=%s python=%s" % (g["entries"], p["total_entries"]))
if g["tip_hash"] != p["tip_hash"]:
    raise SystemExit("tip_hash diverges")
print("    both verifiers agree: entries=%s tip=%s..." % (g["entries"], g["tip_hash"][:16]))
PYEOF

# 6d. 1-byte tamper on a temp copy: BOTH must reject with the SAME failed_line.
cp "$LEDGER" "$TMP_ROOT/tampered.jsonl"
python3 - "$TMP_ROOT/tampered.jsonl" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read().replace('"BOOT"', '"B00T"', 1)
open(p, "w").write(s)
PYEOF
PY_TAMPER_RC=0
( cd pep && python3 -m rhodawk.proxy.audit "$TMP_ROOT/tampered.jsonl" --json ) > "$TMP_ROOT/py_tamper.json" || PY_TAMPER_RC=$?
"$GO_BIN" "$TMP_ROOT/tampered.jsonl" > "$TMP_ROOT/go_tamper.json" || GO_TAMPER_RC=$?
GO_TAMPER_RC=${GO_TAMPER_RC:-0}
[ "$PY_TAMPER_RC" -ne 0 ] || fail "Python verifier accepted the tampered ledger"
[ "$GO_TAMPER_RC" -ne 0 ] || fail "Go verifier accepted the tampered ledger"
python3 - "$TMP_ROOT/go_tamper.json" "$TMP_ROOT/py_tamper.json" <<'PYEOF' || fail "tamper failed_line diverges"
import json, sys
g, p = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
if g["valid"] or p.get("valid"):
    raise SystemExit("tampered ledger verified clean")
if g["failed_line"] != p["failed_line"]:
    raise SystemExit("failed_line diverges: go=%s python=%s" % (g["failed_line"], p["failed_line"]))
if g["failed_line"] != 1:
    raise SystemExit("failed_line=%s, want 1" % g["failed_line"])
print("    tamper detected by BOTH: failed_line=1 (BOOT -> B00T)")
PYEOF

step "7/7 hermetic chaos egress suite: 120 hostile vectors, zero leaks"
docker exec "$PEP_C" python3 -m rhodawk.proxy.chaos_egress_test --mode hermetic --count 120 \
    || fail "chaos egress harness reported a leak or failure"

step "PASS: Stage 1 live gate — sealed PEP, proxy with zero direct egress, worker containment, dual audit verification, chaos-clean"
printf '    (all containers, networks and temp dirs are removed by the EXIT trap)\n'
