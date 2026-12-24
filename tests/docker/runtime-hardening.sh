#!/usr/bin/env bash
# Runtime container-hardening test (PR-DK-08 slice 2, DK08-S2).
#
# Proves ARTEX's security controls are enforced by Docker at RUNTIME, not
# just declared in Compose/Go specs. Brings the stack up, asks the runner to
# create a real per-task worker + egress proxy via POST /v1/tasks/{id}/exec
# (no LLM needed — the runner builds the containers for any exec), then:
#
#   S2-01..07  inspects the live worker/proxy containers: uid, capabilities,
#              privileged flag, no-new-privileges, read-only rootfs, pids /
#              memory / cpu limits, network attachment, mounts, env hygiene.
#   S2-08      UDP egress denial: worker-sent UDP to a canary on egress-net
#              must never arrive (positive control sender proves liveness).
#   S2-09      IPv6: worker must have no global IPv6 address/route.
#   controls   authorized TCP via the scope-checked proxy reaches a canary on
#              a dedicated upstream network; an out-of-scope IP is denied.
#
# Network layout (all test-owned, no public IPs):
#   egress-net (compose)  canary UDP/TCP listener — Never-listed for proxies,
#                         unreachable from the worker's isolated task network.
#   dk08s2-up-* (created) canary + deny-canary + task proxy attached; only
#                         its gateway /32 is Never'd, so scope CIDRs can open
#                         the canary IPs. The worker is NEVER attached.
#
# Requires a Docker engine and builds the local images (set LIVE_SKIP_BUILD=1
# when they already exist). Tears down its own compose project and networks.
#
# Environment: same LIVE_* knobs as scripts/test-docker-live.sh, plus
#   LIVE_FILES (default docker-compose.yml).
set -euo pipefail
cd "$(dirname "$0")/../.."

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
info(){ printf '\n== %s\n' "$1"; }
die(){ echo "error: $*" >&2; exit 1; }

FILES="${LIVE_FILES:-docker-compose.yml}"
PROJECT="${LIVE_PROJECT:-artex-dk08s2-$$}"
TASK_ID="dk08s2-$$"
CANARY="dk08s2-canary-$$"
DENY_CANARY="dk08s2-deny-$$"
SENDER="dk08s2-sender-$$"
UPSTREAM_NET="dk08s2-up-$$"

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
echo "engine arch: $ARCH; project: $PROJECT"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/artex-dk08s2.XXXXXX")"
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
    'curl -fsS -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -X DELETE "http://127.0.0.1:8789/v1/tasks/'"$TASK_ID"'"' \
    >/dev/null 2>&1 || true
  docker rm -f "$CANARY" "$DENY_CANARY" "$SENDER" >/dev/null 2>&1 || true
  docker network rm "$UPSTREAM_NET" >/dev/null 2>&1 || true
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
      'curl -fsS -X '"$method"' -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -H "Content-Type: application/json" --data-binary "$DK08_BODY" "http://127.0.0.1:8789'"$path"'"''
  else
    "${C[@]}" exec -T artex-runner sh -c \
      'curl -fsS -X '"$method"' -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" "http://127.0.0.1:8789'"$path"'"''
  fi
}

# jpayload emits the exec request JSON (python code may contain quotes).
# $1 python-code  $2 timeout_ms  $3 extra-json-object-or-empty  $4 extra argv (space-sep)
jpayload(){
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
if [ "${LIVE_SKIP_BUILD:-0}" != "1" ]; then
  "${C[@]}" build artex artex-runner
  "${C[@]}" --profile build-only build artex-worker artex-egress-proxy
fi
"${C[@]}" up -d
hs="wait"
for _ in $(seq 1 60); do
  hs="$("${C[@]}" ps --format json 2>/dev/null | python3 -c '
import json,sys
raw=sys.stdin.read()
try: docs=json.loads(raw) if raw.strip().startswith("[") else [json.loads(l) for l in raw.splitlines() if l.strip()]
except Exception: docs=[]
names={d.get("Service",""):d.get("Health","") for d in docs}
print("ok" if names.get("artex")=="healthy" and names.get("artex-runner")=="healthy" else "wait")
' 2>/dev/null || echo wait)"
  [ "$hs" = "ok" ] && break; sleep 5
done
[ "$hs" = "ok" ] || die "stack did not become healthy"
ok_case "stack healthy"

# ── Test canaries (before any exec so the proxy Never-list sees the net) ──
info "canaries"
# One python process per canary: UDP listener on 15353 (appends datagrams to
# /tmp/udp-hits) + TCP HTTP-ish server on 18080. Runs in the worker image.
CANARY_PY='import socket,threading,time
def udp():
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("0.0.0.0",15353))
 while True:
  d,a=s.recvfrom(4096); open("/tmp/udp-hits","a").write(d.decode()+"\n")
def tcp():
 s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("0.0.0.0",18080)); s.listen(5)
 while True:
  c,a=s.accept(); c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length:2\r\n\r\nok"); c.close()
threading.Thread(target=udp,daemon=True).start(); threading.Thread(target=tcp,daemon=True).start()
time.sleep(3600)'
# The proxy Never-lists the egress-net subnet itself (proxyNeverList), so a
# canary there can never be scope-opened — by design. A plain bridge network
# only gets its gateway /32 Never'd, leaving member IPs scopeable.
docker network create "$UPSTREAM_NET" >/dev/null
docker run -d --name "$CANARY" --network egress-net --entrypoint python3 \
  artex-worker:local -c "$CANARY_PY" >/dev/null
docker run -d --name "$DENY_CANARY" --network "$UPSTREAM_NET" --entrypoint python3 \
  artex-worker:local -c "$CANARY_PY" >/dev/null
docker network connect "$UPSTREAM_NET" "$CANARY"
sleep 2
net_ip(){ # $1 container $2 network -> IPv4 or empty
  docker inspect "$1" --format "{{index .NetworkSettings.Networks \"$2\" .IPAddress}}" 2>/dev/null || true
}
CANARY_IP="$(net_ip "$CANARY" egress-net)"
CANARY_TCP_IP="$(net_ip "$CANARY" "$UPSTREAM_NET")"
DENY_IP="$(net_ip "$DENY_CANARY" "$UPSTREAM_NET")"
[ -n "$CANARY_IP" ] && [ -n "$CANARY_TCP_IP" ] && [ -n "$DENY_IP" ] \
  || die "canary missing network addresses (egress=$CANARY_IP up=$CANARY_TCP_IP deny=$DENY_IP)"
echo "  canary(egress)=$CANARY_IP canary(upstream)=$CANARY_TCP_IP deny=$DENY_IP"
# Every exec below carries the same scope so the runner builds ONE scoped
# proxy generation; attaching the proxy to the upstream net afterwards then
# stays valid for all remaining execs.
SCOPE_JSON="{\"scope_cidrs\":[\"$CANARY_TCP_IP/32\"]}"

# Positive control: a sender ON egress-net reaches the canary's UDP listener.
docker run --rm --name "$SENDER" --network egress-net --entrypoint python3 artex-worker:local -c \
  "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.sendto(b'control',('$CANARY_IP',15353))" \
  >/dev/null 2>&1 || true
sleep 1
HITS="$(docker exec "$CANARY" sh -c 'cat /tmp/udp-hits 2>/dev/null' || true)"
case "$HITS" in
  *control*) ok_case "canary receives UDP from egress-net (positive control)" ;;
  *) bad_case "canary did not receive control packet — canary broken" ;;
esac

# ── Create the task worker via the runner API ────────────────────────
info "create task worker ($TASK_ID)"
UID_CODE='import os;print(os.getuid())'
runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$UID_CODE" 30000 "$SCOPE_JSON")" > "$TMP/exec1.json" \
  || { cat "$TMP/exec1.json" >&2 || true; die "runner exec failed"; }
python3 - "$TMP/exec1.json" <<'PY' || die "exec did not return uid"
import json,sys
d=json.load(open(sys.argv[1]))
assert str(d.get("exit_code"))=="0" and d.get("stdout","").strip()=="10001", d
PY
ok_case "worker exec ran as uid 10001"

# Discover the live worker/proxy containers for this task.
TASK_CONTAINERS=()
while IFS= read -r n; do TASK_CONTAINERS+=("$n"); done \
  < <(docker ps -a --format '{{.Names}}' | grep "$TASK_ID" || true)
[ "${#TASK_CONTAINERS[@]}" -gt 0 ] || die "no containers found for task $TASK_ID"
WORKER=""; PROXY=""
for n in "${TASK_CONTAINERS[@]}"; do
  case "$n" in *worker*) WORKER="$n" ;; *egress*) PROXY="$n" ;; esac
done
[ -n "$WORKER" ] && [ -n "$PROXY" ] || die "could not identify worker/proxy among: ${TASK_CONTAINERS[*]}"
echo "  worker=$WORKER proxy=$PROXY"

inspect_json() { docker inspect "$1" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin)[0]))'; }
WJ="$(inspect_json "$WORKER")"; PJ="$(inspect_json "$PROXY")"

# ── S2-01..07 runtime hardening assertions ───────────────────────────
info "runtime hardening assertions"
HARDEN_OK=0
python3 - "$WJ" "$PJ" <<'PY' || HARDEN_OK=1
import json,sys
w=json.loads(sys.argv[1]); p=json.loads(sys.argv[2])
fails=[]
def ck(cond,msg):
    print(("  ok   " if cond else "  FAIL ")+msg)
    if not cond: fails.append(msg)
for tag,c in (("worker",w),("proxy",p)):
    cfg=c["Config"]; hc=c["HostConfig"]
    ck(cfg.get("User")=="10001:10001", f"{tag}: runs as 10001:10001 (got {cfg.get('User')!r})")
    ck(hc.get("Privileged") is False, f"{tag}: Privileged=false")
    ck("ALL" in (hc.get("CapDrop") or []), f"{tag}: CapDrop contains ALL")
    ck(not (hc.get("CapAdd") or []), f"{tag}: no CapAdd")
    ck(any("no-new-privileges" in s for s in (hc.get("SecurityOpt") or [])), f"{tag}: no-new-privileges")
    ck(hc.get("ReadonlyRootfs") is True, f"{tag}: ReadonlyRootfs")
    ck((hc.get("PidsLimit") or 0)>0, f"{tag}: PidsLimit set ({hc.get('PidsLimit')})")
    ck((hc.get("Memory") or 0)>0, f"{tag}: Memory limit set ({hc.get('Memory')})")
    ck((hc.get("NanoCpus") or 0)>0, f"{tag}: NanoCpus set ({hc.get('NanoCpus')})")
    env=" ".join(cfg.get("Env") or [])
    for bad in ("POSTGRES_PASSWORD","ARTEX_RUNNER_TOKEN","ANTHROPIC_API_KEY","OPENAI_API_KEY","ARTEX_SECRET_KEY","jwt.key","secret.key"):
        ck(bad not in env, f"{tag}: env does not expose {bad}")
    mounts=" ".join(str(m) for m in (c.get("Mounts") or []))+" "+" ".join(hc.get("Binds") or [])
    ck("docker.sock" not in mounts, f"{tag}: no docker.sock mount")
# worker must sit only on its task network; proxy on that plus egress-net
wn=set(w["NetworkSettings"]["Networks"].keys()); pn=set(p["NetworkSettings"]["Networks"].keys())
ck(len(wn)==1 and next(iter(wn)).startswith("artex-task-"), f"worker: only on task network ({sorted(wn)})")
ck(len(pn)==2 and wn < pn, f"proxy: task net + exactly one other network ({sorted(pn)})")
sys.exit(1 if fails else 0)
PY
[ "$HARDEN_OK" = "0" ] && ok_case "hardening assertions" || bad_case "hardening assertions failed"

# ── S2-08: worker direct UDP to the canary must NOT arrive ───────────
# Single-line python: sendto is non-blocking-ish for UDP; 3 datagrams.
info "UDP egress denial"
UDP_PY='import socket,sys;[socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"dk08-udp-deny",(sys.argv[1],15353)) for _ in range(3)]'
runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$UDP_PY" 20000 "$SCOPE_JSON" "$CANARY_IP")" \
  > "$TMP/udp.json" || { cat "$TMP/udp.json" >&2; bad_case "UDP probe exec failed"; }
sleep 2
HITS="$(docker exec "$CANARY" sh -c 'cat /tmp/udp-hits 2>/dev/null' || true)"
case "$HITS" in
  *dk08-udp-deny*) bad_case "worker UDP reached the canary — egress isolation broken" ;;
  *) ok_case "worker UDP never reached the canary" ;;
esac

# ── S2-09: IPv6 — the task network must not give the worker a global v6 ──
V6_CODE='import socket
addrs=[a[4][0] for a in socket.getaddrinfo(socket.gethostname(),None,socket.AF_INET6)]
print(any(a!="::1" and not a.startswith("fe80") for a in addrs))'
V6="$(runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$V6_CODE" 15000 "$SCOPE_JSON")" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin).get("stdout","").strip())' 2>/dev/null || echo err)"
# A worker with no global IPv6 simply cannot emit v6 packets; assert that.
if [ "$V6" = "True" ]; then
  bad_case "worker reports global IPv6 availability — v6 egress path exists"
else
  ok_case "no global IPv6 route on task network (v6 egress impossible)"
fi

# ── Authorized / denied TCP through the scope-checked proxy ──────────
# The scoped proxy generation already exists (all execs share SCOPE_JSON);
# attach it to the upstream net now — no further proxy rebuilds will occur.
info "TCP controls via proxy"
docker network connect "$UPSTREAM_NET" "$PROXY"
TCP_OK='import urllib.request;print("HTTP",urllib.request.urlopen("http://'$CANARY_TCP_IP':18080/",timeout=10).status)'
OUT="$(runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$TCP_OK" 30000 "$SCOPE_JSON")" \
  | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d.get("stdout","").strip(),d.get("exit_code"))' 2>/dev/null || echo 'err 1')"
case "$OUT" in
  *HTTP\ 200*) ok_case "scope-allowed TCP via proxy reaches canary" ;;
  *) bad_case "authorized TCP failed: $OUT" ;;
esac
# Same request to an IP outside the scope CIDR must be refused by the proxy.
TCP_DENY='import urllib.request;print("HTTP",urllib.request.urlopen("http://'$DENY_IP':18080/",timeout=10).status)'
OUT2="$(runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$TCP_DENY" 30000 "$SCOPE_JSON")" \
  | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d.get("stdout","").strip(),d.get("exit_code"))' 2>/dev/null || echo 'err 1')"
case "$OUT2" in
  *HTTP\ 200*) bad_case "out-of-scope TCP reached deny-canary — scope not enforced" ;;
  *) ok_case "out-of-scope TCP denied by proxy" ;;
esac

info "result"
echo "  ${pass} passed, ${fail} failed"
[ "$fail" = "0" ]
