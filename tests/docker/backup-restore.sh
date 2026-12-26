#!/usr/bin/env bash
# Backup/restore round-trip test against the live deployment.
#
# Requires a running ARTEX stack (same prerequisite as smoke-test.sh) and
# writes only to a scratch backup dir plus a dedicated restore Compose
# project, which is torn down afterwards. The source deployment's data,
# keys and volumes are never modified except for a marker file that is
# removed during cleanup.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)/../.."

info() { printf '\033[36m[TEST]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[OK]\033[0m %s\n' "$*"; }
fail() { printf '\033[31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

for cmd in docker jq curl tar gzip; do
  command -v "$cmd" >/dev/null 2>&1 || fail "$cmd is required"
done
docker compose version >/dev/null 2>&1 || fail "docker compose (Compose v2) is required"
[ -f .env ] || fail ".env not found; deploy the stack first"
docker compose ps --format json 2>/dev/null | grep -q '"State":"running"' \
  || fail "ARTEX stack is not running; start it with: docker compose up -d"

PG_PASSWORD="$(grep '^POSTGRES_PASSWORD=' .env | head -1 | cut -d= -f2- | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'\$//")"
[ -n "$PG_PASSWORD" ] || fail "POSTGRES_PASSWORD not set in .env"

TEST_PROJECT="artex-bktest-$$"
HTTP_PORT="${TEST_HTTP_PORT:-18787}"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/artex-bktest.XXXXXX")"
RESTORE_DIR=""
MARKER=".backup-restore-test-marker"
SENTINEL=".artex-bktest-sentinel"

cleanup() {
  if [ -n "$RESTORE_DIR" ] && [ -d "$RESTORE_DIR" ]; then
    local rf
    local -a rc=()
    while IFS= read -r rf; do
      [ -n "$rf" ] && rc+=(-f "$RESTORE_DIR/$(basename "$rf")")
    done < <(jq -r '.compose.files[]?' "$TMP"/backups/artex-backup-*.json 2>/dev/null | sort -u)
    if [ "${#rc[@]}" -gt 0 ]; then
      docker compose -p "$TEST_PROJECT" "${rc[@]}" down -v >/dev/null 2>&1 || true
    fi
    rm -rf "$RESTORE_DIR"
  fi
  docker compose exec -T -u root artex rm -f "/app/data/$MARKER" "/app/data/$SENTINEL" \
    "/app/keys/$SENTINEL" >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# ── 1. Plant a marker inside the live data dir ────────────────────────
info "Test 1: plant a marker file in /app/data"
printf 'backup-restore-roundtrip\n' > "$TMP/marker"
docker compose cp "$TMP/marker" "artex:/app/data/$MARKER" >/dev/null
ok "marker planted"

# ── 2. Backup with data and keys ──────────────────────────────────────
info "Test 2: run scripts/backup.sh --with-data --with-keys"
scripts/backup.sh --with-data --with-keys --output-dir "$TMP/backups" >"$TMP/backup.log" 2>&1 \
  || { cat "$TMP/backup.log" >&2; fail "backup.sh failed"; }
tail -3 "$TMP/backup.log"

MANIFEST="$(ls -1t "$TMP"/backups/artex-backup-*.json | head -1)"
[ -n "$MANIFEST" ] || fail "no backup manifest written"
ok "manifest written: $(basename "$MANIFEST")"

DB_FILE="$(jq -r '.database.file' "$MANIFEST")"
DATA_FILE="$(jq -r '.data.file // empty' "$MANIFEST")"
KEYS_FILE="$(jq -r '.keys.file // empty' "$MANIFEST")"
DATA_TYPE="$(jq -r '.data.source.type // empty' "$MANIFEST")"
KEYS_TYPE="$(jq -r '.keys.source.type // empty' "$MANIFEST")"
[ -n "$DATA_FILE" ] || fail "manifest does not record a data artifact"
[ -n "$KEYS_FILE" ] || fail "manifest does not record a keys artifact"
ok "manifest records data ($DATA_TYPE) and keys ($KEYS_TYPE) artifacts"

for f in "$DB_FILE" "$DATA_FILE" "$KEYS_FILE"; do
  [ -f "$TMP/backups/$f" ] || fail "backup artifact missing: $f"
  gzip -t "$TMP/backups/$f" || fail "artifact failed integrity check: $f"
done
tar -tzf "$TMP/backups/$DATA_FILE" | grep -q "$MARKER" \
  || fail "data archive does not contain the planted marker"
ok "all artifacts present and pass integrity checks; marker is inside the data archive"

# ── 3. Reject a corrupt archive before touching Docker ────────────────
info "Test 3: restore rejects a corrupt archive"
cp -R "$TMP/backups" "$TMP/backups-corrupt"
CORRUPT_DATA="$(jq -r '.data.file' "$MANIFEST")"
printf 'X' | dd of="$TMP/backups-corrupt/$CORRUPT_DATA" bs=1 seek=64 count=1 conv=notrunc 2>/dev/null
if scripts/restore.sh --backup-dir "$TMP/backups-corrupt" --project "${TEST_PROJECT}-corrupt" \
     --password "$PG_PASSWORD" >"$TMP/corrupt.log" 2>&1; then
  fail "restore accepted a corrupt archive"
fi
grep -qi "integrity check" "$TMP/corrupt.log" || { cat "$TMP/corrupt.log" >&2; fail "unexpected failure mode"; }
ok "corrupt archive rejected before any Docker mutation"

# ── 4. Snapshot sentinels and checksums of the original state dirs ─────
# The sentinel is written AFTER the backup, so it must be absent from the
# restored deployment — its presence there would prove the restore aliased the
# original storage. Checksums are taken through the container so bind mounts
# and named volumes are covered uniformly and container-owned files stay
# readable.
info "Test 4: snapshot sentinels and checksums of original /app/data and /app/keys"
dir_checksum() { # $1 container path -> sha256 over sorted (name, content) hashes
  docker compose exec -T -u root artex sh -c \
    "cd '$1' && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum" \
    2>/dev/null | awk '{print $1}'
}
docker compose exec -T -u root artex sh -c "printf 'sentinel\n' > /app/data/$SENTINEL" \
  || fail "could not write sentinel into /app/data"
docker compose exec -T -u root artex sh -c "printf 'sentinel\n' > /app/keys/$SENTINEL" \
  || fail "could not write sentinel into /app/keys"
CHK_DATA="$(dir_checksum /app/data)"
CHK_KEYS="$(dir_checksum /app/keys)"
[ -n "$CHK_DATA" ] && [ -n "$CHK_KEYS" ] || fail "could not checksum the original state directories"
ok "original /app/data and /app/keys checksummed with sentinels planted"

# ── 5. Restore into a dedicated project ───────────────────────────────
info "Test 5: snapshot existing volumes, then restore into project $TEST_PROJECT on port $HTTP_PORT"
docker volume ls --format '{{.Name}}' | sort > "$TMP/volumes-before"
scripts/restore.sh --backup-dir "$TMP/backups" --project "$TEST_PROJECT" \
  --http-port "$HTTP_PORT" --password "$PG_PASSWORD" >"$TMP/restore.log" 2>&1 \
  || { cat "$TMP/restore.log" >&2; fail "restore.sh failed"; }
tail -5 "$TMP/restore.log"

RESTORE_DIR="$(grep 'restore directory:' "$TMP/restore.log" | awk '{print $NF}')"
[ -n "$RESTORE_DIR" ] && [ -d "$RESTORE_DIR" ] || fail "could not determine restore directory"
ok "restored stack directory: $RESTORE_DIR"

RESTORE_COMPOSE=(docker compose -p "$TEST_PROJECT")
while IFS= read -r rf; do
  [ -n "$rf" ] && RESTORE_COMPOSE+=(-f "$RESTORE_DIR/$(basename "$rf")")
done < <(jq -r '.compose.files[]' "$MANIFEST")

# ── 5. Verify the restored stack ──────────────────────────────────────
info "Test 5: verify restored panel health"
HEALTHY=0
for _ in $(seq 1 30); do
  if curl -fsS --max-time 5 "http://127.0.0.1:$HTTP_PORT/api/health" 2>/dev/null | grep -q '"ok":true'; then
    HEALTHY=1
    break
  fi
  sleep 2
done
[ "$HEALTHY" -eq 1 ] || { "${RESTORE_COMPOSE[@]}" logs --tail 40 artex >&2 || true; fail "restored panel did not become healthy"; }
ok "restored panel is healthy on :$HTTP_PORT"

# ── 6. Verify mount isolation and volume preservation ─────────────────
info "Test 6: verify the restore did not reuse original mounts or volumes"
ARTEX_CID="$("${RESTORE_COMPOSE[@]}" ps -q artex | head -1)"
[ -n "$ARTEX_CID" ] || fail "restored artex container not found"
MOUNTS="$(docker inspect "$ARTEX_CID" --format '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}}{{"\n"}}{{end}}')"

check_mount() { # $1 container path, $2 manifest source type, $3 original source name/path, $4 label
  local dest="$1" mtype="$2" msrc_expect="$3" label="$4" line mt ms
  line="$(printf '%s\n' "$MOUNTS" | grep -- "-> $dest\$" | head -1)"
  [ -n "$line" ] || fail "no mount found for $dest in the restored artex container"
  mt="$(printf '%s' "$line" | awk '{print $1}')"
  ms="$(printf '%s' "$line" | sed 's/^[^ ]* //; s/ -> .*$//')"
  case "$mtype" in
    named-volume)
      [ "$mt" = "volume" ] || fail "$label: expected a named-volume mount, got '$line'"
      [ "$ms" != "$msrc_expect" ] || fail "$label: restored mount still uses the original volume $msrc_expect"
      case "$ms" in
        "$TEST_PROJECT"*) ;;
        *) fail "$label: restored volume $ms is not namespaced to project $TEST_PROJECT" ;;
      esac
      ;;
    bind-mount)
      [ "$mt" = "bind" ] || fail "$label: expected a bind mount, got '$line'"
      case "$ms" in
        "$RESTORE_DIR"/*) ;;
        *) fail "$label: bind source $ms is outside the restore directory $RESTORE_DIR" ;;
      esac
      [ "$ms" != "$msrc_expect" ] || fail "$label: restored mount reuses the original host path $msrc_expect"
      ;;
    *) fail "$label: manifest has no usable source (type='$mtype')" ;;
  esac
  ok "$label mount is isolated ($mt $ms)"
}

check_mount /app/data "$DATA_TYPE" "$(jq -r '.data.source.name // .data.source.path // empty' "$MANIFEST")" "data/"
check_mount /app/keys "$KEYS_TYPE" "$(jq -r '.keys.source.name // .keys.source.path // empty' "$MANIFEST")" "keys/"

# down -v ran only against $TEST_PROJECT: every volume that existed before the
# restore must still exist, and every new volume must belong to the test project.
docker volume ls --format '{{.Name}}' | sort > "$TMP/volumes-after"
while IFS= read -r v; do
  [ -n "$v" ] || continue
  docker volume inspect "$v" >/dev/null 2>&1 || fail "pre-existing volume $v was removed by the restore"
done < "$TMP/volumes-before"
while IFS= read -r v; do
  [ -n "$v" ] || continue
  case "$v" in
    "$TEST_PROJECT"*) ;;
    *) fail "restore created unexpected volume $v outside project $TEST_PROJECT" ;;
  esac
done < <(comm -13 "$TMP/volumes-before" "$TMP/volumes-after")
ok "all pre-existing volumes intact; new volumes are namespaced to $TEST_PROJECT"

# Volume names surviving is not enough: a volume could be recreated empty. The
# checksums taken in Test 4 must still match, proving contents survived.
CHK_DATA_AFTER="$(dir_checksum /app/data)"
CHK_KEYS_AFTER="$(dir_checksum /app/keys)"
[ "$CHK_DATA_AFTER" = "$CHK_DATA" ] || fail "original /app/data contents changed during restore"
[ "$CHK_KEYS_AFTER" = "$CHK_KEYS" ] || fail "original /app/keys contents changed during restore"
ok "original /app/data and /app/keys contents are byte-identical after restore"

# The sentinel postdates the backup: finding it in the restored deployment
# would mean the restore mounted the original storage instead of a copy.
for d in /app/data /app/keys; do
  "${RESTORE_COMPOSE[@]}" exec -T artex sh -c "test ! -e $d/$SENTINEL" \
    || fail "restored $d contains the sentinel — restore aliased the original storage"
done
ok "restored deployment uses separate storage (no sentinel leakage)"

# ── 7. Verify restored content ────────────────────────────────────────
info "Test 7: verify restored data and database"
RESTORED_MARKER="$("${RESTORE_COMPOSE[@]}" exec -T artex cat "/app/data/$MARKER" 2>/dev/null || true)"
[ "$RESTORED_MARKER" = "backup-restore-roundtrip" ] \
  || fail "restored /app/data does not contain the marker (got: '$RESTORED_MARKER')"
ok "restored data/ contains the marker file"

DB_USER="$(jq -r '.database.user' "$MANIFEST")"
DB_NAME="$(jq -r '.database.name' "$MANIFEST")"
"${RESTORE_COMPOSE[@]}" exec -T postgres psql -U "$DB_USER" -d "$DB_NAME" -c 'select 1' >/dev/null 2>&1 \
  || fail "restored PostgreSQL is not answering queries"
ok "restored PostgreSQL answers queries"

# ── 8. Verify the source deployment is untouched ──────────────────────
info "Test 8: verify the original deployment still runs"
docker compose ps --format json 2>/dev/null | grep -q '"State":"running"' \
  || fail "original stack stopped running"
docker compose exec -T artex cat "/app/data/$MARKER" 2>/dev/null | grep -q 'backup-restore-roundtrip' \
  || fail "marker missing from the original deployment"
if [ "$DATA_TYPE" = "named-volume" ]; then
  DATA_VOL="$(jq -r '.data.source.name' "$MANIFEST")"
  docker volume inspect "$DATA_VOL" >/dev/null 2>&1 || fail "original named volume $DATA_VOL is gone"
fi
ok "original deployment and its volumes are intact"

info "All backup/restore tests passed"
