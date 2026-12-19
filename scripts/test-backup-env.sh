#!/usr/bin/env bash
# Regression tests for safe .env parsing in scripts/backup.sh (no Docker required).
set -euo pipefail
cd "$(dirname "$0")/.."

TMP_ROOT=$(mktemp -d)
trap 'rm -rf "$TMP_ROOT"' EXIT

mkdir -p "$TMP_ROOT/scripts" "$TMP_ROOT/bin"
cp scripts/backup.sh "$TMP_ROOT/scripts/backup.sh"

# Stub docker so we can capture the exact pg_dump arguments.
cat > "$TMP_ROOT/bin/docker" <<'STUB'
#!/usr/bin/env bash
if [ "${1:-}" = "compose" ] && [ "${2:-}" = "version" ]; then
  echo "Docker Compose version v2.29.0"
  exit 0
fi
printf '%s\n' "$*" > "$DOCKER_ARGS_LOG"
printf '%s\n' '-- fixture dump'
STUB
chmod +x "$TMP_ROOT/bin/docker"

# 1. Hostile/Compose-syntax .env must not execute commands, fail on $UNSET, or corrupt $$.
cat > "$TMP_ROOT/.env" <<'ENV'
# comment line
UNRELATED_CMD=$(touch pwned)
UNRELATED_SPACE=hello world
UNRELATED_VAR=$MISSING_ENV_VAR
POSTGRES_USER="artex$$user"
export POSTGRES_DB=artex$$db # inline comment
ENV

env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args1" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out1"

if [ -e "$TMP_ROOT/pwned" ]; then
  echo "FAIL: command substitution in .env was executed" >&2
  exit 1
fi
got1=$(cat "$TMP_ROOT/args1")
want1='compose exec -T postgres pg_dump -U artex$user artex$db'
if [ "$got1" != "$want1" ]; then
  echo "FAIL: unexpected docker args: got [$got1], want [$want1]" >&2
  exit 1
fi

# 2. Single-quoted values stay literal without $$ unescaping.
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER='raw$$user'
POSTGRES_DB='raw$$db'
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args2" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out2"
got2=$(cat "$TMP_ROOT/args2")
want2='compose exec -T postgres pg_dump -U raw$$user raw$$db'
if [ "$got2" != "$want2" ]; then
  echo "FAIL: single-quoted value mismatch: got [$got2], want [$want2]" >&2
  exit 1
fi

# 3. Existing environment variables take precedence over .env (Docker Compose behavior).
POSTGRES_USER="envuser" POSTGRES_DB="envdb" \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args3" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out3"
got3=$(cat "$TMP_ROOT/args3")
want3='compose exec -T postgres pg_dump -U envuser envdb'
if [ "$got3" != "$want3" ]; then
  echo "FAIL: env precedence mismatch: got [$got3], want [$want3]" >&2
  exit 1
fi

# 4. Tab after export, quoted values with trailing comments, \\ and \", and Compose ${VAR} refs.
cat > "$TMP_ROOT/.env" <<'ENV'
export	POSTGRES_USER="a\\b" # backslash user
POSTGRES_DB="${POSTGRES_USER}" # follow user
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args4" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out4"
got4=$(cat "$TMP_ROOT/args4")
want4='compose exec -T postgres pg_dump -U a\b a\b'
if [ "$got4" != "$want4" ]; then
  echo "FAIL: tab/quote/escape/ref mismatch: got [$got4], want [$want4]" >&2
  exit 1
fi

# 5. Single-quoted values with trailing comment stay literal (no ${VAR} expansion).
cat > "$TMP_ROOT/.env" <<'ENV'
POSTGRES_USER='custom' # inline comment
POSTGRES_DB='${POSTGRES_USER}'   
ENV
env -u POSTGRES_USER -u POSTGRES_DB \
  PATH="$TMP_ROOT/bin:$PATH" \
  DOCKER_ARGS_LOG="$TMP_ROOT/args5" \
  bash "$TMP_ROOT/scripts/backup.sh" --output-dir "$TMP_ROOT/out5"
got5=$(cat "$TMP_ROOT/args5")
want5='compose exec -T postgres pg_dump -U custom ${POSTGRES_USER}'
if [ "$got5" != "$want5" ]; then
  echo "FAIL: single-quoted comment/literal mismatch: got [$got5], want [$want5]" >&2
  exit 1
fi

echo "PASS: backup.sh parses .env safely without executing it"
