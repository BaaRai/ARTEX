#!/usr/bin/env bash
# Exercise backup publication and rotation without a running Compose stack.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"/{bin,scripts,data}
cp scripts/backup.sh "$tmp/scripts/"
cd "$tmp"
export OUT="$PWD/backup files"
REAL_GZIP=$(command -v gzip)
REAL_MV=$(command -v mv)
export REAL_GZIP REAL_MV
mkdir "$OUT"
echo "payload" > data/note
export PATH="$PWD/bin:$PATH"

cat > bin/date <<'STUB'
#!/usr/bin/env bash
echo 20260102T030405Z
STUB
cat > bin/docker <<'STUB'
#!/usr/bin/env bash
if [ "$*" = "compose version" ]; then
  # Start a competing run after the first process has checked the output path.
  if [ "${SCENARIO:-}" = overlap ]; then
    SCENARIO=peer bash scripts/backup.sh --output-dir "$OUT" >peer.log 2>&1 && touch peer-won
  fi
  exit 0
fi
echo "dump ${SCENARIO:-ok}"
[ "${SCENARIO:-}" != dump-error ]
STUB
cat > bin/gzip <<'STUB'
#!/usr/bin/env bash
if [ "${SCENARIO:-}" = corrupt-data ] && [ "$1" = -t ] && [[ "$2" == *.tar.gz ]]; then
  echo broken > "$2"
fi
if [ "${SCENARIO:-}" = corrupt ] && [ "$#" -eq 0 ]; then
  cat
else
  exec "$REAL_GZIP" "$@"
fi
STUB
cat > bin/mv <<'STUB'
#!/usr/bin/env bash
if [ "${SCENARIO:-}" = rename-error ] && [[ "$2" == *.sql.gz ]]; then
  exit 1
fi
exec "$REAL_MV" "$@"
STUB
chmod +x bin/*
db="$OUT/artex-db-20260102T030405Z.sql.gz"
data="$OUT/artex-data-20260102T030405Z.tar.gz"
old="$OUT/artex-db-20250101T000000Z.sql.gz"
echo previous | gzip > "$old"
touch -t 202501010000 "$old"

fail() { echo "FAIL: $*" >&2; exit 1; }
backup() { bash scripts/backup.sh --output-dir "$OUT" --keep 1 "$@"; }
expect_failure() {
  if backup "$@" >log 2>&1; then fail "unexpected backup success"; fi
  [ ! -e "$db" ] || fail "failed run published a dump"
  [ "$(gzip -dc "$old")" = previous ] || fail "previous backup lost"
}

SCENARIO=dump-error expect_failure
SCENARIO=corrupt expect_failure
mv data unavailable
expect_failure --with-data
[ ! -e "$data" ] || fail "failed tar was published"
mv unavailable data
SCENARIO=corrupt-data expect_failure --with-data
[ ! -e "$data" ] || fail "corrupt data archive was published"
SCENARIO=rename-error expect_failure --with-data
[ ! -e "$data" ] || fail "dump rename failure left a data archive"

echo existing > "$data"
expect_failure --with-data
[ "$(cat "$data")" = existing ] || fail "existing data archive overwritten"
rm "$data"

SCENARIO=overlap backup --with-data
[ -f peer.log ] || fail "competing backup was not attempted"
[ ! -e peer-won ] || fail "two runs published the same timestamp"
[ "$(gzip -dc "$db")" = "dump overlap" ] || fail "incorrect dump"
[ "$(tar -xOzf "$data" data/note)" = payload ] || fail "incorrect archive"
if [[ "$data" -nt "$db" || "$db" -nt "$data" ]]; then fail "rotation timestamps differ"; fi
[ ! -e "$old" ] || fail "successful run did not rotate the old dump"
[ "$(find "$OUT" -mindepth 1 | wc -l)" -eq 2 ] || fail "staging files left behind"
if backup >log 2>&1; then fail "existing dump accepted"; fi
[ "$(gzip -dc "$db")" = "dump overlap" ] || fail "existing dump overwritten"
echo "ok: backup publication and rotation"
