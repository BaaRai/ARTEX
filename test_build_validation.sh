#!/usr/bin/env bash
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/build.hardened.sh"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cp "$script" "$tmp/build.sh"
cd "$tmp"
pass=0
run_case() {
  local name="$1" expected="$2"; shift 2
  local status=0
  env ARTEX_BUILD_VERSION=1.2.3 "$@" bash ./build.sh --validate-only >"$tmp/result.log" 2>&1 || status=$?
  if { [ "$expected" = pass ] && [ "$status" -eq 0 ]; } || { [ "$expected" = fail ] && [ "$status" -ne 0 ]; }; then
    printf 'PASS %s\n' "$name"; pass=$((pass+1))
  else
    printf 'FAIL %s (exit %s)\n' "$name" "$status"; cat "$tmp/result.log"; exit 1
  fi
}
run_case valid-default pass
run_case valid-release pass ARTEX_TARGETS=linux/amd64,darwin/arm64
run_case valid-prerelease pass ARTEX_BUILD_VERSION=v1.2.3-rc.1
run_case valid-relative-path pass ARTEX_OUTPUT_DIR=dist/build
run_case valid-revision pass ARTEX_REVISION=abcdef0123456789
run_case reject-spaces-version fail ARTEX_BUILD_VERSION='1.2 -X evil'
run_case reject-slash-version fail ARTEX_BUILD_VERSION=../../evil
run_case reject-invalid-revision fail ARTEX_REVISION=not-a-hash
run_case reject-outside-path fail ARTEX_OUTPUT_DIR=../outside
run_case reject-absolute-outside fail ARTEX_PACKAGE_DIR=/tmp/outside
run_case reject-project-root fail ARTEX_OUTPUT_DIR=.
run_case reject-output-escape fail ARTEX_OUTPUT=../binary
run_case reject-invalid-target fail ARTEX_TARGETS=linux/unknown
run_case reject-target-injection fail ARTEX_TARGETS='linux/amd64,windows/amd64;echo'
run_case reject-invalid-package-flag fail ARTEX_PACKAGE=2
mkdir -p "$tmp/real"; ln -s /tmp "$tmp/link"
run_case reject-symlink-escape fail ARTEX_OUTPUT_DIR=link/out
printf '%s tests passed\n' "$pass"
