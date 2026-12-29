# !/usr/bin/env bash
# Regression test: docker mode must read .env as data, never run it as shell.
# Needs no Docker or database: a stand-in `docker` records what it receives.
#
# Usage: bash scripts/test-reset-password-env.sh [path/to/reset-password.sh]
set -uo pipefail

SCRIPT="${1:-$(cd "$(dirname "$0")/.." && pwd)/reset-password.sh}"
[[ -f "$SCRIPT" ]] || { echo "script not found: $SCRIPT" >&2; exit 2; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/bin"
cp "$SCRIPT" "$TMP/reset-password.sh"
cat > "$TMP/bin/docker" <<'EOF'
#!/bin/sh
case "$*" in *version*) exit 0 ;; esac
cat >/dev/null
printf '%s' "${PGPASSWORD-}" > "$SEEN"
EOF
chmod +x "$TMP/bin/docker"

failed=0

# check NAME ENV_LINE EXPECTED_DB_PASSWORD
check() {
  local name="$1" rc=0 got
  printf '%s\n' "$2" > "$TMP/.env"
  rm -f "$TMP/seen" "$TMP/executed"
  (
    cd "$TMP" || exit 1
    unset POSTGRES_USER POSTGRES_DB POSTGRES_PASSWORD PGPASSWORD PGDATABASE
    PATH="$TMP/bin:$PATH" SEEN="$TMP/seen" bash ./reset-password.sh \
      -m docker --exec docker -p 'New-Passphrase-1' -y </dev/null
  ) > "$TMP/out" 2>&1 || rc=$?
  got="$(cat "$TMP/seen" 2>/dev/null)"

  if [[ $rc -eq 0 && -f "$TMP/seen" && "$got" == "$3" && ! -e "$TMP/executed" ]]; then
    echo "PASS: $name"
  else
    echo "FAIL: $name (exit=$rc, password=[$got])"
    [[ -e "$TMP/executed" ]] && echo "      a command from .env was executed"
    sed 's/^/      /' "$TMP/out"
    failed=1
  fi
}

check "password containing &"   'POSTGRES_PASSWORD=abc&def123456' 'abc&def123456'
check "unrelated value, spaces" 'ARTEX_NOTE=my home server'       ''
check "command substitution"    'ARTEX_NOTE=$(touch executed)'    ''
check "single-quoted dollar"    "POSTGRES_PASSWORD='pa\$word'"    'pa$word'
check "CRLF line ending"        $'POSTGRES_PASSWORD=secret123\r' 'secret123'

exit "$failed"
