#!/usr/bin/env bash
# Offline tests for scripts/ops/self-check.sh and
# scripts/ops/export-intercept-audit.sh. Needs neither Docker nor PostgreSQL.
#
# Exit: 0 all tests passed, 1 otherwise.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

fails=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; fails=$((fails + 1)); }
expect_exit() { # expect_exit WANT DESC CMD...
  local want="$1" desc="$2" got
  shift 2
  "$@" >/dev/null 2>&1
  got=$?
  if [ "$got" = "$want" ]; then pass "$desc (exit $got)"; else fail "$desc (exit $got, want $want)"; fi
}

expect_exit 0 "self-check passes on this checkout" bash scripts/ops/self-check.sh
expect_exit 0 "self-check --help" bash scripts/ops/self-check.sh --help
expect_exit 2 "self-check rejects unknown argument" bash scripts/ops/self-check.sh --bogus

# A broken operational script must make the self-check fail.
tmp="$(mktemp -d)"
trap 'cp "$tmp/backup.sh.orig" scripts/backup.sh 2>/dev/null; rm -rf "$tmp"' EXIT
cp scripts/backup.sh "$tmp/backup.sh.orig"
printf 'if [ ; then\n' >> scripts/backup.sh
if bash scripts/ops/self-check.sh >"$tmp/broken.out" 2>&1; then
  fail "self-check fails when backup.sh has a syntax error"
else
  if grep -q 'FAIL: bash -n scripts/backup.sh' "$tmp/broken.out"; then
    pass "self-check fails when backup.sh has a syntax error"
  else
    fail "self-check failed but did not name backup.sh"
  fi
fi
cp "$tmp/backup.sh.orig" scripts/backup.sh
bash -n scripts/backup.sh || fail "backup.sh was not restored"

expect_exit 0 "export --help" bash scripts/ops/export-intercept-audit.sh --help
expect_exit 2 "export rejects unknown argument" bash scripts/ops/export-intercept-audit.sh --bogus
expect_exit 2 "export --since without value" bash scripts/ops/export-intercept-audit.sh --since

q="$(bash scripts/ops/export-intercept-audit.sh --print-query)"
if grep -q 'default_transaction_read_only = on' <<<"$q" && grep -q "ip.status <> 'pending'" <<<"$q" \
   && ! grep -qiE '\b(insert|update|delete|drop|alter|truncate)\b' <<<"$q"; then
  pass "printed query is read-only and skips pending rows"
else
  fail "printed query is not read-only or includes pending rows"
fi
q="$(bash scripts/ops/export-intercept-audit.sh --print-query --include-pending --task "7' OR '1'='1" --since 2026-01-01)"
if ! grep -q "status <> 'pending'" <<<"$q" && grep -q "ip.task_id = :'task'" <<<"$q" \
   && ! grep -q "OR '1'" <<<"$q" && grep -q "created_at >= :'since'::timestamptz" <<<"$q"; then
  pass "filters use psql variables, values are not spliced into SQL"
else
  fail "filter handling"
fi

# Without a reachable database the export fails and leaves no output file.
if PGHOST="$tmp/nonexistent" PGPORT=1 PGDATABASE=none ARTEX_PG_DSN='' \
     bash scripts/ops/export-intercept-audit.sh --output "$tmp/out.jsonl" >/dev/null 2>&1; then
  fail "export succeeded without a database"
else
  if [ -e "$tmp/out.jsonl" ] || ls "$tmp"/out.jsonl.* >/dev/null 2>&1; then
    fail "failed export left an output file"
  else
    pass "failed export exits non-zero and leaves no output file"
  fi
fi

echo
if [ "$fails" -eq 0 ]; then echo "ops tests: all passed"; exit 0; fi
echo "ops tests: $fails failed"
exit 1
