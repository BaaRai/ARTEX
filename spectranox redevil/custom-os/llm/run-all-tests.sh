#!/usr/bin/env bash
# Runs every test file of this folder in a process of its own and adds the results up.
#   run-all-tests.sh [LOG]
# Why one process a file: several files check the state of the whole interpreter (which
# modules are loaded, what the environment holds) and fail when another file has run before
# them in the same process. Run together on 2026-12-30 the folder showed 181 failures; run a
# file at a time, the same files pass. A release is judged by this run, not by "pytest ." .
set -u
cd "$(dirname "${BASH_SOURCE[0]}")"
LOG="${1:-/tmp/spectranox-all-tests.log}"
: > "$LOG"
passed=0; failed=0; skipped=0; bad=()
for f in test_*.py; do
  out="$(python3 -m pytest -q --tb=line -p no:cacheprovider "$f" 2>&1)"; rc=$?
  last="$(printf '%s\n' "$out" | tail -n 1)"
  p="$(grep -o '[0-9]* passed' <<< "$last" | grep -o '[0-9]*' || true)"; x="$(grep -o '[0-9]* failed' <<< "$last" | grep -o '[0-9]*' || true)"
  e="$(grep -o '[0-9]* error' <<< "$last" | grep -o '[0-9]*' || true)"; s="$(grep -o '[0-9]* skipped' <<< "$last" | grep -o '[0-9]*' || true)"
  passed=$((passed + ${p:-0})); failed=$((failed + ${x:-0} + ${e:-0})); skipped=$((skipped + ${s:-0}))
  printf '%-52s %s\n' "$f" "$last" >> "$LOG"
  if [[ $rc -ne 0 && $rc -ne 5 ]]; then bad+=("$f"); printf '%s\n' "$out" | grep -E '^(FAILED|ERROR)' | sed 's/^/    /' >> "$LOG"; fi
done
{
  echo
  echo "TOTAL: ${passed} passed, ${failed} failed, ${skipped} skipped, in $(ls test_*.py | wc -l) files"
  if [[ ${#bad[@]} -gt 0 ]]; then echo "files with failures: ${bad[*]}"; fi
} >> "$LOG"
tail -n 3 "$LOG"
[[ ${#bad[@]} -eq 0 ]]
