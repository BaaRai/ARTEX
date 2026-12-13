#!/usr/bin/env bash
# Restore a dump into a scratch database and verify it.
#
# Usage:
#   scripts/restore-drill.sh --dump backups/artex-db-<ts>.sql.gz
#   scripts/restore-drill.sh --dump dump.sql.gz --dsn 'postgres://user@host:5432/postgres?sslmode=disable'
#
# Without --dsn the drill talks to the postgres compose service, like backup.sh.
# With --dsn it uses a local psql (set PSQL=/path/to/psql when it is not on PATH)
# and the scratch database is derived from the DSN's server.
#
# Checks, in order:
#   1. the dump's SHA-256 is recorded
#   2. the restore applies cleanly (ON_ERROR_STOP), so no partial schema
#   3. schema_migrations matches db/migrations/*.sql by version AND checksum
#   4. core table row counts are reported
#   5. the isolation matrix survives the round trip: the verifier cannot scan or
#      create findings, and the swarm cannot create findings
#
# The scratch database is dropped at the end unless --keep is given.
# Exit status: 0 every check passed, 1 a check failed, 2 usage error.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,24p' "$0" | sed -E 's/^# ?//'; }

DUMP=""
DSN=""
SCRATCH=""
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --dump) DUMP="${2:?--dump needs a file}"; shift 2 ;;
    --dsn) DSN="${2:?--dsn needs a URL}"; shift 2 ;;
    --scratch-db) SCRATCH="${2:?--scratch-db needs a name}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
[ -n "$DUMP" ] || { echo "--dump is required" >&2; usage >&2; exit 2; }
[ -f "$DUMP" ] || { echo "dump not found: $DUMP" >&2; exit 2; }
# An empty file restores trivially and would pass step 2, so reject it here.
[ -s "$DUMP" ] || { echo "dump is empty: $DUMP" >&2; exit 2; }

PSQL="${PSQL:-psql}"
SCRATCH="${SCRATCH:-artex_drill_$(date +%Y%m%d%H%M%S)}"
case "$SCRATCH" in (*[!a-z0-9_]*) echo "--scratch-db must be [a-z0-9_]" >&2; exit 2 ;; esac

FAIL=0
pass() { printf 'PASS  %s\n' "$1"; }
fail() { printf 'FAIL  %s\n' "$1"; FAIL=1; }
note() { printf '      %s\n' "$1"; }

if [ -n "$DSN" ]; then
  base="${DSN%%\?*}"
  query=""
  case "$DSN" in (*\?*) query="?${DSN#*\?}" ;; esac
  server="${base%/*}"
  ADMIN_DSN="$server/postgres$query"
  SCRATCH_DSN="$server/$SCRATCH$query"
fi

# Step 1 drops and recreates $SCRATCH, so it must never name the database the
# drill is pointed at: --scratch-db artex against the live DSN would destroy it.
if [ -n "$DSN" ]; then
  dsn_db="${base##*/}"
  if [ -n "$dsn_db" ] && [ "$SCRATCH" = "$dsn_db" ]; then
    echo "--scratch-db must not be the DSN database ($dsn_db)" >&2
    exit 2
  fi
else
  stack_db=$(docker compose exec -T postgres printenv POSTGRES_DB 2>/dev/null | tr -d '\r\n' || true)
  if [ -n "${stack_db:-}" ] && [ "$SCRATCH" = "$stack_db" ]; then
    echo "--scratch-db must not be the stack database ($stack_db)" >&2
    exit 2
  fi
fi

# admin_sql runs against the maintenance database, sql against the scratch one.
admin_sql() {
  if [ -n "$DSN" ]; then
    "$PSQL" "$ADMIN_DSN" -v ON_ERROR_STOP=1 -tA -c "$1"
  else
    docker compose exec -T postgres sh -c \
      'exec psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -tA -c "$1"' _ "$1"
  fi
}
sql() {
  if [ -n "$DSN" ]; then
    "$PSQL" "$SCRATCH_DSN" -v ON_ERROR_STOP=1 -tA -c "$1"
  else
    docker compose exec -T postgres sh -c \
      'exec psql -U "$POSTGRES_USER" -d "$1" -v ON_ERROR_STOP=1 -tA -c "$2"' _ "$SCRATCH" "$1"
  fi
}

cleanup() {
  if [ "$KEEP" -eq 0 ]; then
    admin_sql "DROP DATABASE IF EXISTS \"$SCRATCH\" WITH (FORCE)" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

echo "restore drill"
echo "  dump      $DUMP"
echo "  scratch   $SCRATCH"
if [ -n "$DSN" ]; then echo "  target    ${SCRATCH_DSN%%\?*}"; else echo "  target    docker compose postgres"; fi
digest=$(sha256sum "$DUMP" | cut -d' ' -f1)
echo "  sha256    $digest"
echo

echo "1. create scratch database"
admin_sql "DROP DATABASE IF EXISTS \"$SCRATCH\" WITH (FORCE)" >/dev/null
admin_sql "CREATE DATABASE \"$SCRATCH\"" >/dev/null
pass "scratch database created"

echo "2. restore"
if [ -n "$DSN" ]; then
  if [ "${DUMP##*.}" = "gz" ]; then
    gunzip -c "$DUMP" | "$PSQL" "$SCRATCH_DSN" -v ON_ERROR_STOP=1 -q >/dev/null
  else
    "$PSQL" "$SCRATCH_DSN" -v ON_ERROR_STOP=1 -q <"$DUMP" >/dev/null
  fi
else
  if [ "${DUMP##*.}" = "gz" ]; then
    gunzip -c "$DUMP" | docker compose exec -T postgres sh -c \
      'exec psql -U "$POSTGRES_USER" -d "$1" -v ON_ERROR_STOP=1 -q' _ "$SCRATCH" >/dev/null
  else
    docker compose exec -T postgres sh -c \
      'exec psql -U "$POSTGRES_USER" -d "$1" -v ON_ERROR_STOP=1 -q' _ "$SCRATCH" <"$DUMP" >/dev/null
  fi
fi
pass "restore applied with ON_ERROR_STOP"

echo "3. migrations match the repository"
expected=$(for f in db/migrations/*.sql; do
  b=$(basename "$f"); v=${b%%_*}
  printf '%d %s %s\n' "$((10#$v))" "$b" "$(sha256sum "$f" | cut -d' ' -f1)"
done | sort -n)
actual=$(sql "SELECT version||' '||COALESCE(name,'')||' '||COALESCE(checksum,'') FROM schema_migrations ORDER BY version")
applied=$(printf '%s\n' "$actual" | grep -c . || true)
total=$(printf '%s\n' "$expected" | grep -c . || true)
mismatch=0
while read -r v n c; do
  [ -z "${v:-}" ] && continue
  if ! grep -qx "$v $n $c" <<<"$expected"; then
    fail "migration $v ($n) does not match db/migrations (checksum or name)"
    mismatch=1
  fi
done <<<"$actual"
[ "$mismatch" -eq 0 ] && pass "$applied applied migrations match db/migrations by version and checksum"
if [ "$total" -gt "$applied" ]; then
  note "$((total - applied)) migration(s) in the repository are newer than this dump (expected for an older backup)"
fi
maxapplied=$(sql "SELECT COALESCE(max(version),0) FROM schema_migrations")
gap=$(sql "SELECT count(*) FROM generate_series(1,$maxapplied) g WHERE NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version=g)")
[ "$gap" = "0" ] && pass "migration versions are contiguous 1..$maxapplied" || fail "$gap migration version(s) missing below $maxapplied"

echo "4. core tables"
# to_regclass cannot guard the count: Postgres resolves the FROM clause while
# parsing, so a missing table errors even inside a CASE. Ask first, count second.
missing=""
for t in agents tools tasks findings users; do
  [ "$(sql "SELECT to_regclass('public.$t') IS NOT NULL")" = "t" ] || missing="$missing $t"
done
if [ -z "$missing" ]; then
  pass "required tables present: agents tools tasks findings users"
else
  fail "required table(s) absent from the restore:$missing"
fi
for t in agents agent_prompts agent_skill_visibility tools tasks findings users companies traffic_evidence_snapshots llm_records; do
  if [ "$(sql "SELECT to_regclass('public.$t') IS NOT NULL")" = "t" ]; then
    v=$(sql "SELECT count(*) FROM $t")
  else
    v="absent"
  fi
  printf '  %-28s %s\n' "$t" "$v"
done

echo "5. isolation matrix"
seeded=$(sql "SELECT count(*) FROM agents WHERE key='verifier'")
if [ "$seeded" = "0" ]; then
  note "roster not seeded in this dump: isolation check skipped"
else
  # Network reach is task-scoped and ambient, so the enforceable separation is
  # the server-side tool surface: who may create findings, and who may
  # manufacture the evidence a finding rests on.
  leak=$(sql "SELECT COALESCE(string_agg(key,','),'') FROM tools WHERE agents ? 'verifier' AND key IN ('report_finding','bind_finding_traffic','ingest_scan_output','ingest_bbot')")
  [ -z "$leak" ] && pass "verifier cannot create findings or bind evidence" || fail "verifier holds $leak"
  swarm=$(sql "SELECT COALESCE(string_agg(key,','),'') FROM tools WHERE agents ? 'pentest_swarm' AND key IN ('report_finding','bind_finding_traffic')")
  [ -z "$swarm" ] && pass "swarm cannot create findings" || fail "swarm holds $swarm"
  # A role that cannot reach its own tools is silently crippled, which a
  # count-only check would never notice.
  for pair in "verifier:get_finding_traffic" "reporter:update_finding_report" "reporter:bind_finding_traffic" "retester:get_finding_retest_context" "retester:record_finding_retest_result"; do
    a=${pair%%:*}; t=${pair##*:}
    have=$(sql "SELECT count(*) FROM tools WHERE key='$t' AND agents ? '$a'")
    [ "$have" = "1" ] && pass "$a can reach $t" || fail "$a is missing $t"
  done
  n=$(sql "SELECT count(*) FROM agents WHERE builtin=false")
  note "$n roster agent(s) restored"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "VERDICT: PASS — the dump restores into a scratch database and verifies"
else
  echo "VERDICT: FAIL — do not rely on this dump"
fi
[ "$KEEP" -eq 1 ] && echo "scratch database kept: $SCRATCH"
exit "$FAIL"
