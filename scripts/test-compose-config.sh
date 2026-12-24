#!/usr/bin/env bash
# Compose configuration matrix test (PR-DK-07, DK07-02).
#
# Runs `docker compose config --format json` for every documented Compose file
# combination and asserts the resolved configuration — no Docker daemon needed.
# This catches overlay merge mistakes, mount-type regressions (bind vs named
# volume), security-boundary drift (which service may hold the engine socket),
# network isolation and healthcheck/depends_on wiring before any image is
# built. It does NOT prove a platform runs the stack; see docs/PLATFORMS.md
# for the live-verification matrix.
#
# Usage: scripts/test-compose-config.sh
set -euo pipefail
cd "$(dirname "$0")/.."

pass=0 fail=0 skip=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
skip_case(){ skip=$((skip+1)); printf '  skip %s\n' "$1"; }
info(){ printf '\n== %s\n' "$1"; }

command -v docker >/dev/null 2>&1 || { echo "docker CLI not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 not found" >&2; exit 1; }

# docker compose v2 (plugin or standalone); compose v1 cannot produce --format json.
# ARTEX_COMPOSE overrides the command (e.g. a newer standalone binary when the
# Docker Desktop-bundled plugin predates volume subpath support).
if [ -n "${ARTEX_COMPOSE:-}" ]; then
  # shellcheck disable=SC2206
  COMPOSE=($ARTEX_COMPOSE)
elif docker compose version >/dev/null 2>&1; then
  COMPOSE=(docker compose)
elif command -v docker-compose >/dev/null 2>&1 && docker-compose version 2>/dev/null | grep -q '2\.'; then
  COMPOSE=(docker-compose)
else
  echo "Docker Compose v2 not found" >&2; exit 1
fi
COMPOSE_VERSION="$("${COMPOSE[@]}" version --short 2>/dev/null || "${COMPOSE[@]}" version 2>/dev/null | awk '{print $NF}')"
# Reduce to major.minor for comparisons ("2.23.3-desktop.2" -> "2.23").
COMPOSE_VERSION="$(printf '%s' "$COMPOSE_VERSION" | grep -oE '[0-9]+\.[0-9]+' | head -1 || true)"
echo "compose: ${COMPOSE[*]} (${COMPOSE_VERSION:-unknown})"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/artex-compose-test.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

# Required interpolations across all overlays (.env.example documents them).
ENV_FILE="$TMP/test.env"
cat > "$ENV_FILE" <<'EOF'
POSTGRES_PASSWORD=test-password
ARTEX_RUNNER_TOKEN=test-runner-token
ARTEX_JEPA_TOKEN=test-jepa-token
EOF

# name|compose files|minimum compose version (empty = any v2). The desktop
# overlay mounts volume subpaths (Engine 26+/Compose 2.26+), so its combos
# carry the same floor.
COMBOS=(
  "base|docker-compose.yml|"
  "desktop|docker-compose.yml docker-compose.desktop.yml|2.26"
  "desktop-orbstack|docker-compose.yml docker-compose.desktop.yml docker-compose.orbstack.yml|2.26"
  "selinux|docker-compose.yml docker-compose.selinux.yml|"
  "ghidra|docker-compose.yml docker-compose.ghidra.yml|"
  "jepa|docker-compose.yml docker-compose.jepa.yml|"
  "sandbox-compat|docker-compose.yml docker-compose.sandbox.yml|"
  "egress|docker-compose.yml docker-compose.egress.yml|"
  "ghcr|docker-compose.ghcr.yml|"
  "ghcr-desktop|docker-compose.ghcr.yml docker-compose.desktop.yml|2.26"
  "ghcr-jepa|docker-compose.ghcr.yml docker-compose.jepa.yml|"
)

compose_at_least(){ # $1 min "2.26" -> 0 if COMPOSE_VERSION >= min
  local min="$1" have
  have="$COMPOSE_VERSION"
  [ -n "$have" ] || return 1
  awk -v a="$min" -v b="$have" 'BEGIN{
    split(a,x,"."); split(b,y,".");
    exit !(y[1] > x[1] || (y[1] == x[1] && y[2] >= x[2]));
  }'
}

FAILED_COMBOS=()
for entry in "${COMBOS[@]}"; do
  name="${entry%%|*}"; rest="${entry#*|}"; files="${rest%%|*}"; min="${rest##*|}"
  info "$name: $files"
  if [ -n "$min" ] && ! compose_at_least "$min"; then
    skip_case "$name (needs Compose >= $min for volume subpath mounts; have ${COMPOSE_VERSION:-unknown})"
    continue
  fi
  args=()
  for f in $files; do args+=(-f "$f"); done
  # Enable every profile so build-only/train/fetch services appear in the
  # resolved config; assertions check the ones that must exist.
  if ! "${COMPOSE[@]}" --env-file "$ENV_FILE" --profile build-only --profile train --profile fetch \
      "${args[@]}" config --format json > "$TMP/$name.json" 2> "$TMP/$name.err"; then
    bad_case "$name: compose config failed"
    sed 's/^/      /' "$TMP/$name.err" >&2
    FAILED_COMBOS+=("$name")
    continue
  fi
  ok_case "$name resolves"
done

# ── Assertions over the resolved configs ──────────────────────────────
info "assertions"
python3 - "$TMP" <<'PY'
import json, os, sys, glob

tmp = sys.argv[1]
failed = []

def load(name):
    p = os.path.join(tmp, name + ".json")
    if not os.path.exists(p):
        return None
    try:
        with open(p) as f:
            return json.load(f)
    except json.JSONDecodeError:
        return None  # config failed; already reported as FAIL

def check(cond, msg):
    if cond:
        print(f"  ok   {msg}")
    else:
        print(f"  FAIL {msg}")
        failed.append(msg)

def services(cfg):
    return cfg.get("services", {})

def mounts(svc):
    return svc.get("volumes") or []

def mount_for(svc, target):
    for m in mounts(svc):
        if m.get("target") == target:
            return m
    return None

def sock_holders(cfg):
    out = []
    for name, svc in services(cfg).items():
        for m in mounts(svc):
            src = str(m.get("source", ""))
            if "docker.sock" in src:
                out.append(name)
    return out

def net_names(svc):
    n = svc.get("networks")
    if isinstance(n, dict):
        return set(n.keys())
    return set(n or [])

def bind_rel(src, cfgdir):
    # Normalize a bind source to a project-relative path for comparison.
    src = os.path.normpath(src)
    if src.startswith(cfgdir + os.sep):
        return src[len(cfgdir) + 1:]
    return src

PROJ = os.path.realpath(".")

def storage_key(cfg, svc_name, target):
    """Return ('bind', relpath) or ('volume', name) or ('volume-sub', name, subpath)."""
    m = mount_for(services(cfg).get(svc_name, {}), target)
    if not m:
        return None
    if m.get("type") == "bind":
        return ("bind", bind_rel(m.get("source", ""), PROJ))
    if m.get("type") == "volume":
        sub = (m.get("volume") or {}).get("subpath")
        if sub:
            return ("volume-sub", m.get("source"), sub)
        return ("volume", m.get("source"))
    return (m.get("type"), m.get("source"))

def parent_key(cfg, svc_name, target, leaf):
    """Storage key of the parent dir backing <target>/<leaf>-style mounts."""
    k = storage_key(cfg, svc_name, target)
    if not k:
        return None
    if k[0] == "bind":
        assert k[1].endswith("/" + leaf) or k[1] == leaf, f"{svc_name}{target} bind {k[1]} does not end with {leaf}"
        return ("bind", os.path.dirname(k[1]) if "/" in k[1] else ".")
    if k[0] == "volume-sub":
        assert k[2] == leaf, f"{svc_name}{target} subpath {k[2]} != {leaf}"
        return ("volume", k[1])
    return None

STACK = ["base", "desktop", "selinux", "ghidra", "jepa", "sandbox-compat", "egress",
         "ghcr", "ghcr-desktop", "ghcr-jepa"]

for name in STACK:
    cfg = load(name)
    if cfg is None:
        continue  # combo was skipped (old compose) or already reported
    svcs = services(cfg)
    print(f"-- {name}")

    # Required services for the panel+runner stack.
    for s in ("postgres", "artex", "artex-runner"):
        check(s in svcs, f"{name}: service '{s}' present")
    if "artex" not in svcs:
        continue
    for s in ("artex-worker", "artex-egress-proxy"):
        check(s in svcs, f"{name}: build-only service '{s}' present")

    # Engine socket: only the runner may mount it.
    holders = sock_holders(cfg)
    check(holders == ["artex-runner"], f"{name}: docker.sock mounted only by artex-runner (got {holders})")

    # Runner hardening: drop ALL, add back only CHOWN, no-new-privileges.
    runner = svcs.get("artex-runner", {})
    check(runner.get("cap_drop") == ["ALL"], f"{name}: runner cap_drop ALL")
    check(runner.get("cap_add") == ["CHOWN"], f"{name}: runner cap_add is exactly [CHOWN]")
    check(any("no-new-privileges" in str(o) for o in (runner.get("security_opt") or [])),
          f"{name}: runner no-new-privileges")
    artex = svcs.get("artex", {})
    check(any("no-new-privileges" in str(o) for o in (artex.get("security_opt") or [])),
          f"{name}: artex no-new-privileges")

    # Healthchecks and startup ordering.
    for s in ("postgres", "artex-runner"):
        check(bool((svcs.get(s) or {}).get("healthcheck")), f"{name}: {s} has a healthcheck")
    deps = artex.get("depends_on") or {}
    for s in ("postgres", "artex-runner"):
        cond = (deps.get(s) or {}).get("condition") if isinstance(deps, dict) else None
        check(cond == "service_healthy", f"{name}: artex depends_on {s} service_healthy")

    # Published ports stay on loopback by default.
    bad_ports = [p for p in (artex.get("ports") or [])
                 if p.get("host_ip") not in (None, "", "127.0.0.1", "::1")]
    check(not bad_ports, f"{name}: artex publishes only on loopback (bad: {bad_ports})")

    # Network isolation.
    nets = cfg.get("networks") or {}
    check((nets.get("runner-net") or {}).get("internal") is True, f"{name}: runner-net internal")
    check((nets.get("capture-net") or {}).get("internal") is True, f"{name}: capture-net internal")
    an, rn = net_names(artex), net_names(runner)
    check({"runner-net", "capture-net"} <= an, f"{name}: artex on runner-net+capture-net ({sorted(an)})")
    check(rn == {"runner-net"}, f"{name}: artex-runner only on runner-net ({sorted(rn)})")
    pg_nets = net_names(svcs.get("postgres", {}))
    check("runner-net" not in pg_nets and "capture-net" not in pg_nets,
          f"{name}: postgres not on runner/capture nets ({sorted(pg_nets)})")

    # Restart policy on long-running services.
    for s in ("postgres", "artex", "artex-runner"):
        check((svcs.get(s) or {}).get("restart") == "unless-stopped",
              f"{name}: {s} restart unless-stopped")

    # ── Mount semantics ──
    desktop = name in ("desktop", "desktop-orbstack", "ghcr-desktop")
    selinux = name == "selinux"
    for target in ("/app/data", "/app/keys", "/app/skills"):
        m = mount_for(artex, target)
        if not m:
            # GHCR images bake /app/skills into the image; no mount is correct there.
            if name.startswith("ghcr") and target == "/app/skills":
                continue
            check(False, f"{name}: artex mounts {target}")
            continue
        if desktop:
            check(m.get("type") == "volume" and m.get("source") in ("data", "keys", "skills"),
                  f"{name}: artex {target} is named volume (got {m.get('type')}:{m.get('source')})")
        else:
            check(m.get("type") == "bind", f"{name}: artex {target} is a host bind (got {m.get('type')})")
            if selinux:
                want = {"/app/data": "Z", "/app/keys": "Z", "/app/skills": "z"}[target]
                got = ((m.get("bind") or {}).get("selinux"))
                check(got == want, f"{name}: artex {target} selinux label {got} (want {want})")

    # ── Storage consistency: runner workspace/audit must be the SAME backing
    # store as the panel's /app/data, or sandboxed tasks see an empty dir. ──
    panel_data = storage_key(cfg, "artex", "/app/data")
    for target, leaf in (("/app/data/tasks", "tasks"), ("/app/data/egress-audit", "egress-audit")):
        pk = parent_key(cfg, "artex-runner", target, leaf)
        check(pk is not None and pk == panel_data,
              f"{name}: runner {target} shares panel /app/data backing "
              f"(panel={panel_data} runner={pk})")

    # Skills reach workers read-only through the runner.
    sm = mount_for(runner, "/app/skills")
    if name.startswith("ghcr") and not desktop:
        check(sm is None, f"{name}: ghcr runner has no skills mount (image-baked)")
    else:
        check(sm is not None and "ro" in str(sm.get("bind", {})) + str(sm.get("volume", {})) + str(sm.get("read_only", ""))
              or (sm or {}).get("read_only") is True or ":ro" in str(sm),
              f"{name}: runner /app/skills mounted read-only")

# orbstack extras
cfg = load("desktop-orbstack")
if cfg is not None:
    print("-- desktop-orbstack (extras)")
    check("artex-data-init" in services(cfg), "desktop-orbstack: artex-data-init service present")
    init = services(cfg).get("artex-data-init", {})
    check(init.get("network_mode") == "none", "desktop-orbstack: data-init has no network")
    check((services(cfg).get("artex-runner", {}).get("depends_on") or {}).get("artex-data-init", {}).get("condition")
          == "service_completed_successfully", "desktop-orbstack: runner waits for data-init")

print()
if failed:
    print(f"{len(failed)} assertion(s) failed")
    sys.exit(1)
print("all assertions passed")
PY
