#!/usr/bin/env bash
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

# review NAME EXPECTED_EXIT_OK EXPECTED_TEXT [VAR=VALUE...]
# Runs against the .env already written; checks the status and the output.
review() {
  local name="$1" ok="$2" want="$3" rc=0
  shift 3
  rm -f "$TMP/seen"
  (
    cd "$TMP" || exit 1
    unset POSTGRES_USER POSTGRES_DB POSTGRES_PASSWORD PGPASSWORD PGDATABASE
    env PATH="$TMP/bin:$PATH" SEEN="$TMP/seen" "$@" bash ./reset-password.sh \
      -m docker --exec docker -p 'New-Passphrase-1' -y </dev/null
  ) > "$TMP/out" 2>&1 || rc=$?
  if [[ $((rc == 0)) -eq $ok ]] && grep -qF -- "$want" "$TMP/out"; then
    echo "PASS: $name"
  else
    echo "FAIL: $name (exit=$rc)"
    sed 's/^/      /' "$TMP/out"
    failed=1
  fi
}

printf 'POSTGRES_DB=fromfile\n' > "$TMP/.env"
review "empty override skips .env" 1 '-d artex ' POSTGRES_DB=

printf 'NOTE="first\nPOSTGRES_USER=injected\nlast"\n' > "$TMP/.env"
review "text inside a multiline value is ignored" 1 '-U artex '

printf "NOTE='first\nPOSTGRES_USER=injected\nlast'\nPOSTGRES_USER=real\n" > "$TMP/.env"
review "assignment after a multiline value is read" 1 '-U real '

printf 'NOTE="never closed\nPOSTGRES_USER=injected\n' > "$TMP/.env"
review "unterminated quote is refused" 0 'cannot read POSTGRES_USER'

: > "$TMP/.env"
review "trailing newline in the password is kept" 1 'target:' POSTGRES_PASSWORD=$'pw\n'
printf 'pw\n' | cmp -s - "$TMP/seen" || { echo "FAIL: the newline was dropped"; failed=1; }

printf 'POSTGRES_USER=real\n' > "$TMP/.env"
chmod 000 "$TMP/.env"
if [[ -r "$TMP/.env" ]]; then
  echo "SKIP: unreadable .env (this user can read any file)"
else
  review "unreadable .env is refused" 0 'cannot read POSTGRES_USER'
fi
chmod 600 "$TMP/.env"

for key in POSTGRES_USER POSTGRES_DB; do
  flag='-U'; [[ $key == POSTGRES_DB ]] && flag='-d'
  for line in "$key: real" "export $key : real"; do
    printf '%s\n' "$line" > "$TMP/.env"
    review "colon record: $line" 1 "$flag real "
  done
  printf '%s:real\n' "$key" > "$TMP/.env"
  review "colon without space is refused: $key" 0 "cannot read $key"
done
check "colon record: password" 'POSTGRES_PASSWORD: secret123' 'secret123'
printf 'POSTGRES_PASSWORD:secret123\n' > "$TMP/.env"
review "colon without space is refused: password" 0 'cannot read POSTGRES_PASSWORD'

for eol in $'\n' $'\r\n'; do
  label=LF; [[ $eol == $'\n' ]] || label=CRLF
  for pair in 'POSTGRES_DB -d' 'POSTGRES_USER -U'; do
    read -r key flag <<<"$pair"
    printf '\xef\xbb\xbf%s=staging%s' "$key" "$eol" > "$TMP/.env"
    review "BOM before $key ($label)" 1 "$flag staging "
  done
  check "BOM before POSTGRES_PASSWORD ($label)" \
    $'\xef\xbb\xbfPOSTGRES_PASSWORD=secret123'"${eol%$'\n'}" 'secret123'
done

check 'unquoted $$ is a literal $'       'POSTGRES_PASSWORD=pa$$word'     'pa$word'
check 'double-quoted $$ is a literal $'  'POSTGRES_PASSWORD="pa$$word"'   'pa$word'
check 'single-quoted $$ is kept'         "POSTGRES_PASSWORD='pa\$\$word'" 'pa$$word'
check '$$ before braces is literal'      'POSTGRES_PASSWORD=$${NAME}'     '${NAME}'
for line in 'POSTGRES_PASSWORD=${NAME}' 'POSTGRES_PASSWORD=$$${NAME}' 'POSTGRES_PASSWORD="$NAME"'; do
  printf '%s\n' "$line" > "$TMP/.env"
  review "interpolation is refused: $line" 0 'cannot read POSTGRES_PASSWORD'
done

exit "$failed"
