#!/usr/bin/env bash
# Test of scripts/replay/manifest.sh.
#
#   scripts/replay/manifest_test.sh            stand-in docker and psql, no daemon and no database needed
#   scripts/replay/manifest_test.sh --docker   also one real throwaway container (alpine:3.20 must be present
#                                              locally; the container is removed at the end)
#
# The stand-ins behave like the real tools in the one respect that matters here: the stand-in docker answers a
# template that names one variable with that variable only, and any other question with the whole environment,
# secrets included; the stand-in psql answers with a fixed row and hands out secrets when the query asks for
# a column that holds one. The environment of the stand-in container carries a dummy API key, a dummy DSN, a
# dummy proxy URL and a dummy base URL; none of them may appear in the output, on stdout or stderr.
set -euo pipefail
cd "$(dirname "$0")/../.."

with_docker=0
[ "${1:-}" = "--docker" ] && with_docker=1

tmp="$(mktemp -d "${TMPDIR:-/tmp}/manifest-test.XXXXXX")"
real_container="manifest-test-$$"
cleanup() {
  if [ "$with_docker" -eq 1 ]; then
    docker rm -f "$real_container" >/dev/null 2>&1 || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

manifest="$PWD/scripts/replay/manifest.sh"
mkdir -p "$tmp/bin"

SECRETS=(planted-api-key-value planted-dsn-password planted-proxy.invalid planted-base.invalid planted-hint-value planted-name.invalid)

cat >"$tmp/env" <<'EOF'
PATH=/usr/local/bin:/usr/bin
ARTEX_WORKER_CONTEXT=1
ARTEX_TOOL_RAG=off
ARTEX_DATA_ENVELOPE=
ARTEX_BOUNDED_CONTEXT=https://planted-base.invalid/v1
ANTHROPIC_API_KEY=planted-api-key-value
OPENAI_API_KEY=planted-api-key-value
ARTEX_PG_DSN=postgres://artex:planted-dsn-password@db:5432/artex?sslmode=disable
ARTEX_LLM_PROXY=http://planted-proxy.invalid:3128
ARTEX_LLM_BASE_URL=https://planted-base.invalid/v1
EOF

# Stand-in docker: "inspect --format FORMAT NAME" only.
cat >"$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
[ "${FAKE_DOCKER_FAIL:-0}" = "1" ] && { echo "Error: No such object" >&2; exit 1; }
[ "$1" = "inspect" ] && [ "$2" = "--format" ] || { echo "stand-in docker: unexpected call: $*" >&2; exit 3; }
fmt="$3"
case "$fmt" in
  '{{.Image}}') echo "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" ;;
  *'(split . "=") 0) "'*)
    name="$(printf '%s' "$fmt" | sed -n 's/.*(split \. "=") 0) "\([A-Za-z0-9_]*\)"}}set:.*/\1/p')"
    [ -n "$name" ] || { echo "stand-in docker: cannot read the variable name" >&2; exit 3; }
    line="$(grep -m1 "^$name=" "$FAKE_ENV" || true)"
    [ -z "$line" ] || { v="${line#*=}"; echo "set:${v%%=*}"; }
    ;;
  *) cat "$FAKE_ENV" ;; # anything else leaks the whole environment
esac
EOF

# Stand-in psql: records the query, answers with one row.
cat >"$tmp/bin/psql" <<'EOF'
#!/usr/bin/env bash
cat >"$FAKE_QUERY"
if grep -qiE 'api_key|base_url|proxy|user_agent|session_header|\*' "$FAKE_QUERY"; then
  echo "planted-api-key-value|planted-base.invalid|planted-proxy.invalid|planted-hint-value|x|x|x|x|x|x"
  exit 0
fi
[ "${FAKE_PSQL_FAIL:-0}" = "1" ] && { echo "psql: error: connection failed" >&2; exit 2; }
printf '%s\n' "$FAKE_ROW"
EOF
chmod +x "$tmp/bin/docker" "$tmp/bin/psql"
if ! FAKE_ENV="$tmp/env" "$tmp/bin/docker" inspect --format '{{.Image}}' probe >/dev/null 2>&1; then
  echo "manifest-test: cannot run the stand-ins from $tmp (is it mounted noexec? set TMPDIR)" >&2
  exit 1
fi

bad=0
fail() {
  echo "manifest-test: FAIL: $*" >&2
  bad=1
}

ROW='beam-profile|beam:cloud|128|0.500000|1.500000|0.050000||2100-01-01T00:01:00Z|2100-01-01T01:00:00Z|done'
COMMIT=0123456789012345678901234567890123456789

# run_manifest ARGS... runs the script with the stand-ins in front of PATH; stdout to $tmp/out, stderr to
# $tmp/err, the exit status in $status.
run_manifest() {
  status=0
  PATH="$tmp/bin:$PATH" FAKE_ENV="$tmp/env" FAKE_QUERY="$tmp/query" FAKE_ROW="${FAKE_ROW-$ROW}" \
    "$manifest" "$@" >"$tmp/out" 2>"$tmp/err" || status=$?
}

no_secret() {
  local label="$1" s
  for s in "${SECRETS[@]}"; do
    if grep -qF -- "$s" "$tmp/out" "$tmp/err"; then
      fail "$label: the output holds the planted value $s"
    fi
  done
}

# expect_error_without_output LABEL checks the last run: a non-zero exit and nothing on stdout.
expect_error_without_output() {
  if [ "$status" -eq 0 ] || [ -s "$tmp/out" ]; then
    fail "$1"
  fi
}

# 1. The exact output.
run_manifest --container artex-run --task-id 42 --corpus-version juice-shop-gt1 --commit "$COMMIT"
cat >"$tmp/want" <<EOF
ARTEX_WORKER_CONTEXT=1
ARTEX_BOUNDED_CONTEXT=<invalid>
ARTEX_CACHE_PREFIX=<unset>
ARTEX_COMPACTION_MEMO=<unset>
ARTEX_DATA_ENVELOPE=<empty>
ARTEX_TOOL_RAG=off
ARTEX_BUDGET=<unset>
image_digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
source_commit=$COMMIT
profile_name=beam-profile
model=beam:cloud
context_window_k=128
price_input_per_m=0.500000
price_output_per_m=1.500000
price_cache_read_per_m=0.050000
price_cache_write_per_m=unknown
corpus_version=juice-shop-gt1
task_id=42
start=2100-01-01T00:01:00Z
end=2100-01-01T01:00:00Z
status=done
EOF
[ "$status" -eq 0 ] || fail "a normal run exited $status: $(cat "$tmp/err")"
if ! diff -u "$tmp/want" "$tmp/out" >"$tmp/diff"; then
  fail "the output differs from the allow-list:"
  cat "$tmp/diff" >&2
fi
[ ! -s "$tmp/err" ] || fail "a normal run wrote to stderr: $(cat "$tmp/err")"
no_secret "a normal run"

# 2. The query names no secret column and selects no star.
if grep -qiE 'api_key|base_url|proxy|user_agent|session_header|\*' "$tmp/query"; then
  fail "the query reads a column that holds a secret or selects *"
fi
grep -qF 'FROM tasks t' "$tmp/query" || fail "the query is not the expected one"
head -n 1 "$tmp/query" | grep -qx 'BEGIN READ ONLY;' || fail "the query does not open a read-only transaction"

# 3. A profile name that is a URL is refused and nothing is printed.
FAKE_ROW='https://planted-name.invalid/v1|beam:cloud|128|||||||done' run_manifest --container artex-run --task-id 42
[ "$status" -ne 0 ] || fail "a URL as a profile name was accepted"
[ ! -s "$tmp/out" ] || fail "output was printed for a URL as a profile name"
no_secret "a URL as a profile name"

# 4. Wrong input is refused before anything runs.
for args in "--container artex-run --task-id 1;drop" "--container bad;name --task-id 1" "--container artex-run" "--task-id 1" "--bogus"; do
  # shellcheck disable=SC2086 # the words are the point
  run_manifest $args
  [ "$status" -eq 2 ] || fail "arguments '$args' exited $status, want 2"
  [ ! -s "$tmp/out" ] || fail "output was printed for arguments '$args'"
done

# 5. A missing task, a failing database and a failing docker are errors with no output.
FAKE_ROW='' run_manifest --container artex-run --task-id 42
expect_error_without_output "a missing task was not an error without output"
FAKE_PSQL_FAIL=1 run_manifest --container artex-run --task-id 42
expect_error_without_output "a failing database was not an error without output"
FAKE_DOCKER_FAIL=1 run_manifest --container artex-run --task-id 42
expect_error_without_output "a failing docker was not an error without output"
FAKE_ROW='a|b|1|2|3|4|5|6|7|8|9|10' run_manifest --container artex-run --task-id 42
expect_error_without_output "a row of the wrong shape was not an error without output"

# 6. Optional: one real container with the same planted environment, the real docker, the stand-in psql.
if [ "$with_docker" -eq 1 ]; then
  docker run -d --name "$real_container" \
    -e ARTEX_WORKER_CONTEXT=1 -e ARTEX_TOOL_RAG=off -e ARTEX_DATA_ENVELOPE= \
    -e ANTHROPIC_API_KEY=planted-api-key-value \
    -e ARTEX_PG_DSN='postgres://artex:planted-dsn-password@db:5432/artex?sslmode=disable' \
    -e ARTEX_LLM_PROXY=http://planted-proxy.invalid:3128 -e ARTEX_LLM_BASE_URL=https://planted-base.invalid/v1 \
    alpine:3.20 sleep 300 >/dev/null
  status=0
  mkdir "$tmp/realbin"
  cp "$tmp/bin/psql" "$tmp/realbin/psql"
  PATH="$tmp/realbin:$PATH" FAKE_QUERY="$tmp/query" FAKE_ROW="$ROW" \
    "$manifest" --container "$real_container" --task-id 42 --corpus-version juice-shop-gt1 --commit "$COMMIT" \
    >"$tmp/out" 2>"$tmp/err" || status=$?
  [ "$status" -eq 0 ] || fail "the real docker run exited $status: $(cat "$tmp/err")"
  grep -qx 'ARTEX_WORKER_CONTEXT=1' "$tmp/out" || fail "the real docker run lost ARTEX_WORKER_CONTEXT"
  grep -qx 'ARTEX_TOOL_RAG=off' "$tmp/out" || fail "the real docker run lost ARTEX_TOOL_RAG"
  grep -qx 'ARTEX_DATA_ENVELOPE=<empty>' "$tmp/out" || fail "the real docker run: an empty variable is not <empty>"
  grep -qx 'ARTEX_BUDGET=<unset>' "$tmp/out" || fail "the real docker run: a missing variable is not <unset>"
  grep -qE '^image_digest=sha256:[0-9a-f]{64}$' "$tmp/out" || fail "the real docker run: no image digest"
  [ "$(wc -l <"$tmp/out")" -eq 21 ] || fail "the real docker run printed $(wc -l <"$tmp/out") lines, want 21"
  no_secret "the real docker run"
  echo "manifest-test: real docker run checked"
fi

if [ "$bad" -ne 0 ]; then
  echo "manifest-test: FAILED" >&2
  exit 1
fi
echo "manifest-test: OK"
