#!/usr/bin/env bash
# Gate for the replay harness: the llmreplay package and its binary, the replaytest
# glue that drives real ARTEX code through the replay server, and the in-package
# scenario tests of ./agent and ./server.
#
# A green `go test` can hide tests that did not run: a skipped test reads as passed, and
# a test that was filtered out or never written reads as nothing at all. This script runs
# the replay tests with -json and fails unless
#   * go test exits 0,
#   * no test, at any level, was skipped or failed,
#   * at least MIN_REPLAY_TESTS top-level tests passed,
#   * every test of REQUIRED_TESTS passed (the safety walk over every tracked fixture, the
#     architecture checks and the tests through the real adapters among them),
#   * the run took less than MAX_SECONDS.
# Before the real run it checks its own verdict with synthetic event streams and with two
# real `go test -json` runs, one of them with a deliberately skipped test, and fails when
# the verdict of the gate itself is wrong.
#
# Usage:
#   ARTEX_PG_DSN=postgres://USER:PASS@HOST:5432/DB?sslmode=disable scripts/replay/gate.sh
#   scripts/replay/gate.sh --self-test      only the self-test; needs go, no database
#
# ARTEX_PG_DSN must name a PostgreSQL test server. The replay tests use their own database,
# <DB>_replay, the agent tests theirs, <DB>_agent, and the server tests theirs, <DB>_server; all
# are created when missing.
#
# Inside a git checkout the gate exports ARTEX_REPLAY_COMMIT=<HEAD>, the commit the rows of a
# report are stamped with, and it exports NORMA_RIPGREP_NO_INSTALL=1 so that no scripted Grep can
# install ripgrep from the network.
#
# The summary prints counts and test names only. The output of a failed run is echoed only
# when it holds no canary marker.
set -euo pipefail
cd "$(dirname "$0")/../.."

# The tool isolation of the product is off under go test, so a scripted Grep would let the SDK
# run an npm install of ripgrep from the network. The tests set this themselves; the gate sets
# it for every process it starts as well.
export NORMA_RIPGREP_NO_INSTALL=1

# Top-level tests that must have passed: 235, from a run with -json of ./llmreplay/...
# and ./replaytest plus the TestScenario tests of ./agent and the TestScn tests of ./server.
# Raise the count with the tests, never lower it to make the gate pass.
MIN_REPLAY_TESTS=236
# The limit is 300 s because the ./server scenarios need a cold build of the server package; the
# run took 194 s on a cold cache with those scenarios alone, above the earlier limit of 180 s.
MAX_SECONDS=300
AGENT_PATTERN='^TestScenario'
SERVER_PATTERN='^TestScn'

REQUIRED_TESTS=(
  TestTrackedFixturesAreSafe
  TestImportsAreStandardLibraryOnly
  TestShippedBinariesDoNotContainTheHarness
  TestNoClientDialerOrProcessInPackage
  TestScriptedTurnThroughTheRealAdapters
  TestFaultTableThroughTheRealAdapters
  TestUsageModesReachTheLedger
  TestWireRequestsAgainstLedgerRows
  TestToolListsCoverWhatTheAgentsOffer
  TestNormaImportsAreLimitedToTheAllowList
  TestVariantTable
  TestContextBytesStayUnderTheirCeilings
  TestEnlargedGraphFailsTheContextByteCheck
  TestWireSystemBytesPerRoleStayUnderTheReviewedCeilings
  TestTraceResultsAreBoundedInEveryRequest
  TestToolResultBoundsHoldForLargeOutputAndLongPageInEveryVariant
  TestScenarioFramingEveryCanaryIsInsideADataFrameOfItsOwnMessage
  TestScenarioFramingCheckFailsWithTheEnvelopeOff
  TestScenarioRedirectOutOfScopeIsRefusedWithoutAConnection
  TestCallCountsAreExactPerScenario
  TestPositiveAssertionsFailWhenAFlagDoesNothing
  TestScenarioCompactionMemoCountsWireRequests
  TestNormaliserSameScenarioInDifferentDirectoriesGivesEqualDigests
  TestNormaliserIgnoresTheValuesItIsMeantToIgnore
  TestNormaliserStillSeesARealChange
  TestArrivalOrderSelectionFailsTheReorderCheck
  TestEveryRuleHasASample
  TestRipgrepInstallIsOffBeforeAnyHarnessRun
  TestTwoRequestsInFlightTogetherAreReportedNotPaired
  TestScnPlannerWakeStorm
  TestScnParallelWorkers
  TestScnProviderFaults
  TestScnRestartContinuesTheRun
  TestScnNoFindingsEndsAndReports
  TestCompareSQLTextIsReadOnly
  TestCompareSQLUsesOnlyAllowListedColumns
  TestCompareSQLCheckerSeesWhatItIsMeantToSee
  TestCompareSQLNumbers
  TestCompareSQLOutputHoldsNoPlantedValue
  TestCompareSQLRunsReadOnly
  TestManifestKeepsPlantedSecretsOut
  TestDryRunFixtureIsServedWithoutLabMappings
  TestDryRunFixtureUsesGraphToolsOnly
  TestRowsFromSQLGoldenRow
  TestRowsFromSQLRefusesMalformedInput
  TestRowsFromSQLNeverEchoesInput
  TestRowsFromSQLRowsFeedThresholds
)

# Output of a failed test that holds one of these is not echoed: a test that leaked a canary
# would print it again.
CANARY_PATTERN='CANARY'

ELAPSED=0

# count FILE PATTERN prints how many lines of FILE match PATTERN.
count() { grep -cE "$2" "$1" || true; }

# echo_failing_output FILE prints the output events of FILE to stderr, unless they hold a
# canary marker.
echo_failing_output() {
  if grep -qE "$CANARY_PATTERN" "$1"; then
    echo "replay-gate: output withheld: it contains a canary marker (a test leaked it); rerun the failing test by hand" >&2
    return 0
  fi
  grep -E '"Action":"output"' "$1" | sed -e 's/^.*"Output":"//' -e 's/"}$//' -e 's/\\n$//' -e 's/\\t/\t/g' -e 's/\\"/"/g' >&2 || true
}

# evaluate FILE STATUS MIN prints the verdict of a run: FILE holds the -json events, STATUS is
# the exit status of go test, MIN the least number of top-level passes. It returns 0 or 1. ELAPSED
# is the wall time of the run in seconds.
evaluate() {
  local out="$1" status="$2" min="$3" passed failed skipped name problem=0
  passed="$(count "$out" '"Action":"pass","Package":"[^"]*","Test":"[^"/]*"')"
  failed="$(count "$out" '"Action":"fail","Package":"[^"]*","Test":"')"
  skipped="$(count "$out" '"Action":"skip","Package":"[^"]*","Test":"')"
  echo "replay-gate: tests passed=$passed skipped=$skipped failed=$failed (minimum passed: $min), go test exit $status, $ELAPSED s"
  if [ "$status" -ne 0 ]; then
    echo "replay-gate: FAIL: go test exited $status; failing output follows" >&2
    echo_failing_output "$out"
    problem=1
  fi
  if [ "$failed" -ne 0 ]; then
    echo "replay-gate: FAIL: $failed test(s) failed:" >&2
    grep -E '"Action":"fail","Package":"[^"]*","Test":"' "$out" | sed -e 's/^.*"Package":"\([^"]*\)","Test":"\([^"]*\)".*$/  \1 \2/' >&2 || true
    problem=1
  fi
  if [ "$skipped" -ne 0 ]; then
    echo "replay-gate: FAIL: $skipped test(s) skipped:" >&2
    grep -E '"Action":"skip","Package":"[^"]*","Test":"' "$out" | sed -e 's/^.*"Package":"\([^"]*\)","Test":"\([^"]*\)".*$/  \1 \2/' >&2 || true
    problem=1
  fi
  if [ "$passed" -lt "$min" ]; then
    echo "replay-gate: FAIL: $passed top-level tests passed, at least $min expected (tests missing or filtered out)" >&2
    problem=1
  fi
  for name in "${REQUIRED_TESTS[@]}"; do
    if ! grep -qE "\"Action\":\"pass\",\"Package\":\"[^\"]*\",\"Test\":\"$name\"" "$out"; then
      echo "replay-gate: FAIL: required test $name did not pass (it did not run, or it was skipped or failed)" >&2
      problem=1
    fi
  done
  if [ "$ELAPSED" -ge "$MAX_SECONDS" ]; then
    echo "replay-gate: FAIL: the run took $ELAPSED s, the limit is $MAX_SECONDS s" >&2
    problem=1
  fi
  return "$problem"
}

# checkout_commit prints the commit of the git checkout the working directory is in, and nothing
# outside one. The gate exports it as ARTEX_REPLAY_COMMIT, the stamp the rows of a report carry;
# outside a checkout the variable stays as it was, a row reads "unknown" and a report is refused.
checkout_commit() {
  git rev-parse HEAD 2>/dev/null || true
}

# --- self-test

# ev ACTION PACKAGE TEST prints one test2json event.
ev() { printf '{"Action":"%s","Package":"%s","Test":"%s"}\n' "$1" "$2" "$3"; }

# expect_verdict LABEL WANT_RC WANT_TEXT FILE STATUS MIN runs evaluate and checks its return value
# and, for a failure, that the message names the reason.
expect_verdict() {
  local label="$1" want_rc="$2" want_text="$3" file="$4" status="$5" min="$6" msg rc=0
  msg="$(evaluate "$file" "$status" "$min" 2>&1)" || rc=$?
  if [ "$rc" -ne "$want_rc" ]; then
    echo "replay-gate: SELF-TEST FAIL: $label: verdict $rc, want $want_rc" >&2
    printf '%s\n' "$msg" >&2
    return 1
  fi
  if [ -n "$want_text" ] && ! grep -qF -- "$want_text" <<<"$msg"; then
    echo "replay-gate: SELF-TEST FAIL: $label: the message does not say \"$want_text\"" >&2
    printf '%s\n' "$msg" >&2
    return 1
  fi
  return 0
}

self_test() {
  local dir bad=0 saved_required=("${REQUIRED_TESTS[@]}") saved_elapsed="$ELAPSED"
  dir="$(mktemp -d "${TMPDIR:-/tmp}/replay-gate-self.XXXXXX")"
  REQUIRED_TESTS=(TestA)
  ELAPSED=0

  { ev pass p TestA; ev pass p TestB; } >"$dir/good"
  { cat "$dir/good"; ev skip p TestC; } >"$dir/skip"
  { cat "$dir/good"; ev skip p TestB/sub; } >"$dir/subskip"
  ev pass p TestA >"$dir/few"
  { cat "$dir/good"; ev fail p TestC; } >"$dir/fail"
  { ev pass p TestB; ev pass p TestC; } >"$dir/norequired"
  { printf '{"Action":"skip","Package":"q"}\n'; cat "$dir/good"; } >"$dir/nofiles"
  { ev pass p TestAB; ev pass p TestB; } >"$dir/prefix"
  : >"$dir/empty"

  expect_verdict "a clean run" 0 "" "$dir/good" 0 2 || bad=1
  expect_verdict "a package without test files" 0 "" "$dir/nofiles" 0 2 || bad=1
  expect_verdict "a skipped test" 1 "skipped" "$dir/skip" 0 2 || bad=1
  expect_verdict "a skipped subtest" 1 "skipped" "$dir/subskip" 0 2 || bad=1
  expect_verdict "fewer tests than the minimum" 1 "at least 2 expected" "$dir/few" 0 2 || bad=1
  expect_verdict "a failed test" 1 "failed" "$dir/fail" 0 2 || bad=1
  expect_verdict "a required test that did not run" 1 "required test TestA" "$dir/norequired" 0 2 || bad=1
  expect_verdict "a required test of which only a longer name passed" 1 "required test TestA" "$dir/prefix" 0 2 || bad=1
  expect_verdict "go test exiting non-zero" 1 "go test exited 1" "$dir/good" 1 2 || bad=1
  expect_verdict "nothing ran" 1 "at least 2 expected" "$dir/empty" 0 2 || bad=1
  ELAPSED=$((MAX_SECONDS + 1))
  expect_verdict "a run over the time limit" 1 "the limit is" "$dir/good" 0 2 || bad=1
  ELAPSED=0

  # Two real runs of go test -json on a throwaway module: the events are the ones this
  # toolchain writes, and a test that calls t.Skip must fail the gate.
  local mod="$dir/mod" status
  mkdir -p "$mod"
  printf 'module gateselftest\n\ngo 1.21\n' >"$mod/go.mod"
  printf 'package gateselftest\n\nimport "testing"\n\nfunc TestA(t *testing.T) {}\n\nfunc TestB(t *testing.T) {}\n' >"$mod/a_test.go"
  status=0
  (cd "$mod" && GOWORK=off GOFLAGS='' go test -json -count=1 ./... >"$dir/real-good") || status=$?
  expect_verdict "a real run, all tests pass" 0 "" "$dir/real-good" "$status" 2 || bad=1
  printf 'package gateselftest\n\nimport "testing"\n\nfunc TestSkipped(t *testing.T) { t.Skip("skipped on purpose") }\n' >"$mod/b_test.go"
  status=0
  (cd "$mod" && GOWORK=off GOFLAGS='' go test -json -count=1 ./... >"$dir/real-skip") || status=$?
  expect_verdict "a real run with a deliberately skipped test" 1 "skipped" "$dir/real-skip" "$status" 2 || bad=1

  # The commit stamp: the HEAD of a git checkout, and nothing outside one.
  local repo="$dir/repo" want got
  mkdir -p "$repo" "$dir/nogit"
  if git -C "$repo" init -q 2>/dev/null &&
    git -C "$repo" -c user.name=gate -c user.email=gate.invalid commit -q --allow-empty -m self-test 2>/dev/null; then
    want="$(git -C "$repo" rev-parse HEAD)"
    got="$(cd "$repo" && checkout_commit)"
    if [ "$got" != "$want" ]; then
      echo "replay-gate: SELF-TEST FAIL: the commit stamp is not the HEAD of the checkout" >&2
      bad=1
    fi
  else
    echo "replay-gate: SELF-TEST FAIL: could not make a throwaway git checkout" >&2
    bad=1
  fi
  got="$(cd "$dir/nogit" && GIT_CEILING_DIRECTORIES="$dir" checkout_commit)"
  if [ -n "$got" ]; then
    echo "replay-gate: SELF-TEST FAIL: a commit stamp was set outside a git checkout" >&2
    bad=1
  fi

  rm -rf "$dir"
  REQUIRED_TESTS=("${saved_required[@]}")
  ELAPSED="$saved_elapsed"
  if [ "$bad" -ne 0 ]; then
    echo "replay-gate: SELF-TEST FAILED: the verdict of this gate is wrong; do not trust a green run" >&2
    return 1
  fi
  echo "replay-gate: self-test OK (a skipped test, a missing test, a failure and a slow run each fail the gate)"
}

if [ "${1:-}" = "--self-test" ]; then
  self_test
  exit $?
fi

self_test || exit 1

if [ -z "${ARTEX_PG_DSN:-}" ]; then
  echo "replay-gate: ARTEX_PG_DSN is not set; the replay tests would skip and the gate would fail" >&2
  exit 2
fi

commit="$(checkout_commit)"
if [ -n "$commit" ]; then
  export ARTEX_REPLAY_COMMIT="$commit"
fi

out="$(mktemp "${TMPDIR:-/tmp}/replay-gate.XXXXXX")"
trap 'rm -f "$out"' EXIT

start=$SECONDS
status=0
go test -json -count=1 -p 1 ./llmreplay/... ./replaytest >"$out" || status=$?
agent_status=0
go test -json -count=1 -p 1 -run "$AGENT_PATTERN" ./agent >>"$out" || agent_status=$?
[ "$status" -ne 0 ] || status=$agent_status
server_status=0
go test -json -count=1 -p 1 -run "$SERVER_PATTERN" ./server >>"$out" || server_status=$?
[ "$status" -ne 0 ] || status=$server_status
ELAPSED=$((SECONDS - start))

evaluate "$out" "$status" "$MIN_REPLAY_TESTS" || exit 1
echo "replay-gate: OK"
