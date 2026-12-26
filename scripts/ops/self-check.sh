#!/usr/bin/env bash
# Offline enterprise-hardening self-check for an ARTEX checkout.
#
# Runs without Docker, PostgreSQL or a running ARTEX. It verifies that the
# operational scripts parse, that the containment configuration is present and
# consistent, and prints the worker filesystem policy (Landlock).
#
# Usage:
#   scripts/ops/self-check.sh [--with-docker]
#
#   --with-docker  also run the egress-guard self-test, which needs Docker,
#                  NET_ADMIN/NET_RAW and builds the egress-guard image. It runs
#                  in the container's own network namespace and does not touch
#                  the host firewall (see egress-guard/selftest.sh).
#
# Exit: 0 all checks passed, 1 at least one check failed, 2 usage error.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

WITH_DOCKER=0
while [ $# -gt 0 ]; do
  case "$1" in
    --with-docker) WITH_DOCKER=1; shift ;;
    -h|--help) sed -n '2,16p' "$0" | sed -E 's/^# ?//'; exit 0 ;;
    *) echo "self-check.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done

pass=0
failures=()
ok()   { echo "PASS: $1"; pass=$((pass + 1)); }
fail() { echo "FAIL: $1"; failures+=("$1"); }
skip() { echo "SKIP: $1"; }

# 1. Operational scripts parse and answer --help without side effects.
for s in scripts/backup.sh scripts/rotate-secrets.sh egress-guard/selftest.sh \
         egress-guard/entrypoint.sh scripts/ops/export-intercept-audit.sh scripts/ops/self-check.sh; do
  if [ ! -f "$s" ]; then
    fail "$s is missing"
  elif bash -n "$s" 2>/dev/null; then
    ok "bash -n $s"
  else
    fail "bash -n $s"
  fi
done

if command -v shellcheck >/dev/null 2>&1; then
  for s in scripts/ops/self-check.sh scripts/ops/export-intercept-audit.sh scripts/ops/test-ops-self-check.sh; do
    if shellcheck -S warning "$s"; then ok "shellcheck $s"; else fail "shellcheck $s"; fi
  done
else
  skip "shellcheck not installed"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# --help must exit 0 and must not create anything in the working tree.
before="$(ls -A)"
for s in scripts/backup.sh scripts/rotate-secrets.sh scripts/ops/export-intercept-audit.sh; do
  if (cd "$tmp" && bash "$OLDPWD/$s" --help >"$tmp/help.out" 2>&1) && [ -s "$tmp/help.out" ]; then
    ok "$s --help"
  else
    fail "$s --help"
  fi
done
if [ "$(ls -A)" = "$before" ]; then ok "--help created no files"; else fail "--help created files"; fi

# Invalid arguments must be rejected with a non-zero exit.
for s in scripts/backup.sh scripts/rotate-secrets.sh scripts/ops/export-intercept-audit.sh; do
  if bash "$s" --definitely-not-an-option >/dev/null 2>&1; then
    fail "$s accepted an unknown option"
  else
    ok "$s rejects an unknown option"
  fi
done

# 2. Compose files: parse offline and check the containment services exist.
if command -v python3 >/dev/null 2>&1 && python3 -c 'import yaml' 2>/dev/null; then
  if python3 - <<'PY'
import sys, yaml
problems = []
def load(p):
    try:
        with open(p, encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except Exception as exc:  # noqa: BLE001
        problems.append(f"{p}: {exc}")
        return {}
base = load("docker-compose.yml")
sandbox = load("docker-compose.sandbox.yml")
egress = load("docker-compose.egress.yml")
bs = set((base.get("services") or {}))
for svc in ("artex", "artex-runner", "artex-worker", "artex-egress-proxy", "postgres"):
    if svc not in bs:
        problems.append(f"docker-compose.yml lacks service {svc}")
env = ((base.get("services") or {}).get("artex") or {}).get("environment") or {}
if isinstance(env, list):
    env = dict(e.split("=", 1) if "=" in e else (e, "") for e in env)
sb = str(env.get("ARTEX_SANDBOX", ""))
if "required" not in sb:
    problems.append(f"docker-compose.yml artex ARTEX_SANDBOX default is {sb!r}, expected required")
extra = set((sandbox.get("services") or {})) - bs
if extra:
    problems.append(f"docker-compose.sandbox.yml adds services not in base: {sorted(extra)}")
if "egress-guard" not in set((egress.get("services") or {})):
    problems.append("docker-compose.egress.yml lacks service egress-guard")
for p in problems:
    print("  " + p)
sys.exit(1 if problems else 0)
PY
  then
    ok "compose files parse; sandbox services in base compose; ARTEX_SANDBOX default required; egress overlay defines egress-guard"
  else
    fail "compose containment check"
  fi
else
  skip "python3 with PyYAML not available; compose files not parsed"
fi

# 3. Landlock: print the compiled worker policy and check its invariants.
if command -v go >/dev/null 2>&1; then
  if go run ./cmd/artex-ops-check >"$tmp/ll.txt" 2>"$tmp/ll.err"; then
    ok "landlock worker policy invariants"
  else
    fail "landlock worker policy invariants"
  fi
  sed 's/^/    /' "$tmp/ll.txt"
  [ -s "$tmp/ll.err" ] && sed 's/^/    /' "$tmp/ll.err"
else
  skip "go not installed; landlock policy not dumped"
fi

# 4. Optional: live egress-guard self-test.
if [ "$WITH_DOCKER" = 1 ]; then
  if ! command -v docker >/dev/null 2>&1; then
    fail "--with-docker requested but docker is not installed"
  elif docker build -q -t artex-egress-guard:local ./egress-guard >/dev/null \
    && docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW \
         -v "$PWD/egress-guard/selftest.sh:/selftest.sh:ro" \
         --entrypoint bash artex-egress-guard:local /selftest.sh; then
    ok "egress-guard self-test"
  else
    fail "egress-guard self-test"
  fi
else
  skip "egress-guard live self-test (pass --with-docker)"
fi

echo
if [ ${#failures[@]} -eq 0 ]; then
  echo "ops self-check: $pass passed, 0 failed"
  exit 0
fi
echo "ops self-check: $pass passed, ${#failures[@]} failed:"
for f in "${failures[@]}"; do echo "  - $f"; done
exit 1
