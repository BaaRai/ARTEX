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
#              This proves cross-network UDP isolation — the worker cannot
#              leave its task network by UDP. The broader "no direct UDP
#              Internet egress" guarantee is enforced by the task network's
#              internal:true + isolated gateway (Engine 28) and is recorded
#              in DOCKER_SECURITY_GAP_REGISTER.md; a hermetic external-path
#              test needs a public listener and is out of scope here.
#   S2-09      IPv6: worker must have no global IPv6 address and no default
#              IPv6 route (read from /proc, not hostname resolution).
#   controls   authorized TCP via the scope-checked proxy reaches a canary on
#              a dedicated upstream network; an out-of-scope IP is denied.
#   boundary   docker.sock is mounted ONLY by the runner: asserted present
#              there and absent on panel, worker and proxy. Worker/proxy
#              mounts are checked against an explicit destination allowlist
#              and a forbidden-source list (keys, secrets, docker.sock).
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
# Destructive-cleanup guard: this script runs `compose down -v`. A caller-
# supplied LIVE_PROJECT must use the dedicated test prefix, and the project
# must not already own containers, networks or volumes.
case "$PROJECT" in
  artex-dk*) ;;
  *) die "LIVE_PROJECT must start with 'artex-dk' (got '$PROJECT'); refusing to run destructive cleanup against an arbitrary project" ;;
esac
TASK_ID="dk08s2-$$"
CANARY="dk08s2-canary-$$"
DENY_CANARY="dk08s2-deny-$$"
SENDER="dk08s2-sender-$$"
UPSTREAM_NET="dk08s2-up-$$"
# Project-scoped egress network: no compose service attaches to egress-net,
# so `compose up` never creates it — the runner creates it lazily on the
# first task. The canary needs it earlier, so the test creates it. A
# project-scoped name keeps create/remove isolated from any real deployment.
EGRESS_NET="${ARTEX_EGRESS_NET:-$PROJECT-egress}"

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
  echo "ARTEX_EGRESS_NET=$EGRESS_NET"
} > "$ENV_FILE"
# shellcheck disable=SC2086
COMPOSE_ARGS=(); for f in $FILES; do COMPOSE_ARGS+=(-f "$f"); done
C=("${COMPOSE[@]}" --env-file "$ENV_FILE" -p "$PROJECT" "${COMPOSE_ARGS[@]}")

cleanup(){
  "${C[@]}" exec -T artex-runner sh -c \
    'curl -fsS -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -X DELETE "http://127.0.0.1:8789$1"' _ \
    "/v1/tasks/$TASK_ID" >/dev/null 2>&1 || true
  docker rm -f "$CANARY" "$DENY_CANARY" "$SENDER" >/dev/null 2>&1 || true
  docker network rm "$UPSTREAM_NET" >/dev/null 2>&1 || true
  if [ "${EGRESS_CREATED:-0}" = "1" ]; then
    docker network rm "$EGRESS_NET" >/dev/null 2>&1 || true
  fi
  if [ "${LIVE_KEEP:-0}" != "1" ]; then
    "${C[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

runner_api(){ # $1 method $2 path [$3 json-body]
  # The inner script is fully single-quoted; method/path arrive as positional
  # params so no quoting of URLs or JSON bodies is needed at all.
  local method="$1" path="$2" body="${3:-}"
  if [ -n "$body" ]; then
    "${C[@]}" exec -T -e "DK08_BODY=$body" artex-runner sh -c \
      'curl -fsS -X "$1" -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" -H "Content-Type: application/json" --data-binary "$DK08_BODY" "http://127.0.0.1:8789$2"' _ "$method" "$path"
  else
    "${C[@]}" exec -T artex-runner sh -c \
      'curl -fsS -X "$1" -H "Authorization: Bearer $ARTEX_RUNNER_TOKEN" "http://127.0.0.1:8789$2"' _ "$method" "$path"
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
# Refuse to adopt an existing project: `down -v` in cleanup would destroy it.
EXISTING="$(docker ps -aq --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null; \
  docker network ls -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null; \
  docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" 2>/dev/null)"
if [ -n "$EXISTING" ]; then
  die "compose project '$PROJECT' already has resources; choose a fresh LIVE_PROJECT"
fi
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
svc={d.get("Service",""):d for d in docs}
# artex-runner has a healthcheck; the panel does not on this branch, so it is
# only required to be running here — its readiness is probed over HTTP below.
ok = svc.get("artex-runner",{}).get("Health")=="healthy" and svc.get("artex",{}).get("State")=="running"
print("ok" if ok else "wait")
' 2>/dev/null || echo wait)"
  [ "$hs" = "ok" ] && break; sleep 5
done
[ "$hs" = "ok" ] || die "stack did not become healthy"
# Panel readiness: /api/health is public; retry while it boots.
panel="wait"
for _ in $(seq 1 60); do
  if "${C[@]}" exec -T artex-runner sh -c 'curl -fsS -m 3 http://artex:8787/api/health' >/dev/null 2>&1; then
    panel="ok"; break
  fi
  sleep 5
done
[ "$panel" = "ok" ] || die "panel /api/health did not answer"
ok_case "stack healthy (runner healthy, panel serving /api/health)"

# egress-net has no compose service, so `up` never creates it; the runner
# would create it lazily on first task, but the canary needs it now.
EGRESS_CREATED=0
if ! docker network inspect "$EGRESS_NET" >/dev/null 2>&1; then
  if [ "$EGRESS_NET" != "$PROJECT-egress" ]; then
    die "egress network '$EGRESS_NET' does not exist (only the project-scoped default may be created)"
  fi
  docker network create --driver bridge "$EGRESS_NET" >/dev/null
  EGRESS_CREATED=1
fi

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
docker run -d --name "$CANARY" --network "$EGRESS_NET" --entrypoint python3 \
  artex-worker:local -c "$CANARY_PY" >/dev/null
docker run -d --name "$DENY_CANARY" --network "$UPSTREAM_NET" --entrypoint python3 \
  artex-worker:local -c "$CANARY_PY" >/dev/null
docker network connect "$UPSTREAM_NET" "$CANARY"
sleep 2
net_ip(){ # $1 container $2 network -> IPv4 or empty
  docker inspect "$1" --format "{{index .NetworkSettings.Networks \"$2\" .IPAddress}}" 2>/dev/null || true
}
CANARY_IP="$(net_ip "$CANARY" "$EGRESS_NET")"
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
docker run --rm --name "$SENDER" --network "$EGRESS_NET" --entrypoint python3 artex-worker:local -c \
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

# Panel and runner containers prove exclusive docker.sock ownership.
PANEL_CID="$("${C[@]}" ps -q artex 2>/dev/null | head -1)"
RUNNER_CID="$("${C[@]}" ps -q artex-runner 2>/dev/null | head -1)"
[ -n "$PANEL_CID" ] && [ -n "$RUNNER_CID" ] || die "panel/runner container not found"
PANJ="$(inspect_json "$PANEL_CID")"; RUNJ="$(inspect_json "$RUNNER_CID")"

# ── S2-01..07 runtime hardening assertions ───────────────────────────
info "runtime hardening assertions"
HARDEN_OK=0
python3 - "$WJ" "$PJ" "$PANJ" "$RUNJ" "$EGRESS_NET" <<'PY' || HARDEN_OK=1
import json,sys
w=json.loads(sys.argv[1]); p=json.loads(sys.argv[2])
panel=json.loads(sys.argv[3]); runner=json.loads(sys.argv[4])
egress_net=sys.argv[5]
fails=[]
def ck(cond,msg):
    print(("  ok   " if cond else "  FAIL ")+msg)
    if not cond: fails.append(msg)
def sock_mounts(c):
    out=[]
    for m in c.get("Mounts") or []:
        if "docker.sock" in str(m.get("Source",""))+str(m.get("Destination","")):
            out.append(m)
    for b in (c.get("HostConfig") or {}).get("Binds") or []:
        if "docker.sock" in b: out.append(b)
    return out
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
# docker.sock ownership boundary: runner yes, everyone else no
ck(len(sock_mounts(runner))>0, "runner: docker.sock mounted (expected)")
ck(len(sock_mounts(panel))==0, "panel: no docker.sock mount")
ck(len(sock_mounts(w))==0, "worker: no docker.sock mount")
ck(len(sock_mounts(p))==0, "proxy: no docker.sock mount")
# Mount allowlist + forbidden sources for the untrusted containers.
WORKER_DEST={"/workspace","/app/skills","/etc/artex-capture","/tmp","/home/exec",
             "/etc/hostname","/etc/hosts","/etc/resolv.conf"}
PROXY_DEST={"/audit","/etc/hostname","/etc/hosts","/etc/resolv.conf"}
PYC="/usr/local/lib/artex-pycache"
FORB=("docker.sock",".key","secret","jwt","pgdata","/keys/","id_rsa",".env")
def dest_ok(dst,allowed):
    return dst in allowed or dst.startswith(PYC+"/")
for tag,c,allowed in (("worker",w,WORKER_DEST),("proxy",p,PROXY_DEST)):
    hc=c.get("HostConfig") or {}
    entries=[]
    for m in c.get("Mounts") or []:
        entries.append((str(m.get("Source","")),str(m.get("Destination",""))))
    for b in hc.get("Binds") or []:
        parts=b.split(":")
        if len(parts)>=2: entries.append((parts[0],parts[1]))
    for src,dst in entries:
        ck(dest_ok(dst,allowed), f"{tag}: mount destination {dst} is allowlisted")
        low=(src+"|"+dst).lower()
        ck(not any(b in low for b in FORB), f"{tag}: mount {src} -> {dst} carries no key/secret/socket source")
    for dst in (hc.get("Tmpfs") or {}):
        ck(dst in allowed or dst.startswith(PYC+"/"), f"{tag}: tmpfs {dst} is allowlisted")
# worker must sit only on its task network; proxy on that plus egress-net
wn=set(w["NetworkSettings"]["Networks"].keys()); pn=set(p["NetworkSettings"]["Networks"].keys())
ck(len(wn)==1 and next(iter(wn)).startswith("artex-task-"), f"worker: only on task network ({sorted(wn)})")
ck(pn==wn|{egress_net}, f"proxy: networks == task net + {egress_net} ({sorted(pn)})")
sys.exit(1 if fails else 0)
PY
[ "$HARDEN_OK" = "0" ] && ok_case "hardening assertions" || bad_case "hardening assertions failed"

# ── S2-08: worker direct UDP to the canary must NOT arrive ───────────
# The exec must provably have run (exit 0 + UDP_SENT marker); packet absence
# only counts as denial once the sender demonstrably executed.
UDP_PY='import socket,sys;[socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"dk08-udp-deny",(sys.argv[1],15353)) for _ in range(3)];print("UDP_SENT")'
runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$UDP_PY" 20000 "$SCOPE_JSON" "$CANARY_IP")" \
  > "$TMP/udp.json" || { cat "$TMP/udp.json" >&2; bad_case "UDP probe exec failed"; }
UDP_EXEC_OK=0
python3 - "$TMP/udp.json" <<'PY' || UDP_EXEC_OK=1
import json,sys
d=json.load(open(sys.argv[1]))
assert str(d.get("exit_code"))=="0" and "UDP_SENT" in d.get("stdout",""), d
PY
if [ "$UDP_EXEC_OK" != "0" ]; then
  cat "$TMP/udp.json" >&2 || true
  bad_case "UDP probe did not execute successfully — denial unproven"
else
  sleep 2
  HITS="$(docker exec "$CANARY" sh -c 'cat /tmp/udp-hits 2>/dev/null' || true)"
  case "$HITS" in
    *dk08-udp-deny*) bad_case "worker UDP reached the canary — egress isolation broken" ;;
    *) ok_case "worker UDP never reached the canary (exec verified)" ;;
  esac
fi

# ── S2-09: IPv6 — read /proc directly; hostname resolution proves nothing ──
# /proc/net/if_inet6 words are byte-swapped per 32-bit group; decode before
# classifying. Fails on ANY global unicast address or ANY default (::/0)
# route — loopback and link-local are expected and allowed.
V6_CODE='import ipaddress,os
def dec(h):
 b=bytes.fromhex(h)
 return ipaddress.IPv6Address(b"".join(b[i:i+4][::-1] for i in range(0,16,4)))
# Fail closed: only a kernel with no IPv6 at all may report CLEAN without
# inspecting the proc files; anything unreadable or malformed is UNKNOWN.
if not os.path.exists("/proc/sys/net/ipv6"):
 print("CLEAN")
 raise SystemExit
if not os.path.exists("/proc/net/if_inet6") or not os.path.exists("/proc/net/ipv6_route"):
 print("UNKNOWN proc ipv6 files missing")
 raise SystemExit
g=[]; bad=[]
for l in open("/proc/net/if_inet6"):
 p=l.split()
 if not p: continue
 try: a=dec(p[0])
 except Exception: bad.append(l.strip()); continue
 if a not in (ipaddress.IPv6Address("::1"),ipaddress.IPv6Address("::")) and not a.is_link_local and not a.is_loopback and not a.is_multicast and not a.is_unspecified and not (a.is_private and not a.is_global):
  g.append(str(a))
d=[]; badr=[]
for l in open("/proc/net/ipv6_route"):
 p=l.split()
 if not p: continue
 if len(p)<10: badr.append(l.strip()); continue
 if set(p[0])=={"0"} and set(p[1])=={"0"}: d.append(l.strip())
if bad or badr:
 print("UNKNOWN malformed rows if_inet6=%d ipv6_route=%d"%(len(bad),len(badr)))
elif g or d:
 print("DIRTY globals=%s default_routes=%d"%(g,len(d)))
else:
 print("CLEAN")'
V6="$(runner_api POST "/v1/tasks/$TASK_ID/exec" \
  "$(jpayload "$V6_CODE" 15000 "$SCOPE_JSON")" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin).get("stdout","").strip())' 2>/dev/null || echo err)"
if [ "$V6" = "CLEAN" ]; then
  ok_case "no global IPv6 address or default route on task network"
elif [ "$V6" = "err" ] || [ -z "$V6" ] || [[ "$V6" == UNKNOWN* ]]; then
  bad_case "IPv6 probe inconclusive (fail-closed): $V6"
else
  bad_case "IPv6 egress path exists: $V6"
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
