#!/usr/bin/env bash
# Exercise restore-drill.sh's refusals without touching a database.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

# A psql that records every call: the guards must fire before it runs, because
# step 1 of the drill drops and recreates the scratch database.
cat >"$tmp/bin/psql" <<'STUB'
#!/usr/bin/env bash
echo "psql $*" >>"$PSQL_CALLS"
exit 0
STUB
chmod +x "$tmp/bin/psql"
export PATH="$tmp/bin:$PATH"
export PSQL_CALLS="$tmp/calls"
: >"$PSQL_CALLS"

dsn='postgres://artex@db.invalid:5432/artex?sslmode=disable'
: >"$tmp/empty.sql"
printf 'select 1;\n' >"$tmp/dump.sql"

run() { # expected exit status, then drill arguments
  local want=$1 got=0
  shift
  ./scripts/restore-drill.sh "$@" >"$tmp/out" 2>&1 || got=$?
  if [ "$got" -ne "$want" ]; then
    echo "FAILED: exit $got, want $want: $*"
    sed 's/^/    /' "$tmp/out"
    exit 1
  fi
}

run 2 --dump "$tmp/missing.sql" --dsn "$dsn"
grep -Fq 'dump not found' "$tmp/out"

# An empty file restores trivially, so step 2 would otherwise pass it.
run 2 --dump "$tmp/empty.sql" --dsn "$dsn"
grep -Fq 'dump is empty' "$tmp/out"

# --scratch-db naming the live database would drop it.
run 2 --dump "$tmp/dump.sql" --dsn "$dsn" --scratch-db artex
grep -Fq 'must not be the DSN database (artex)' "$tmp/out"

run 2 --dump "$tmp/dump.sql" --dsn "$dsn" --scratch-db 'Bad-Name'
grep -Fq 'must be [a-z0-9_]' "$tmp/out"

if [ -s "$PSQL_CALLS" ]; then
  echo "FAILED: a guard let psql run"
  sed 's/^/    /' "$PSQL_CALLS"
  exit 1
fi

# A distinct name does reach psql, so the guard is not blocking everything.
./scripts/restore-drill.sh --dump "$tmp/dump.sql" --dsn "$dsn" --scratch-db artex_drill_t >"$tmp/out" 2>&1 || true
grep -Fq 'artex_drill_t' "$PSQL_CALLS"

echo 'ok: drill refuses missing and empty dumps, the live database name, and bad names'
