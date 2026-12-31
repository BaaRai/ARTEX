#!/usr/bin/env bash
# DOCKER_HOST_OS is assigned here and read by the sourced function.
# shellcheck disable=SC2034
# Tests for use_desktop_overlay in install.sh. The function and its helpers are
# sourced and run in a temporary directory, so no engine and no checkout file is
# touched.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

eval "$(sed -n '/^ok(){/p; /^warn(){/p; /^set_env(){/,/^}/p; /^use_desktop_overlay(){/,/^}/p' install.sh)"

# expect NAME OS WANT [ENV_LINE] [KEY_FILE]: run on OS with a .env that already
# holds ENV_LINE and, if named, a file in ./keys. WANT is every COMPOSE_FILE line
# .env must hold afterwards; the other lines must survive.
expect(){
  local name="$1" want="$3" got rc
  DOCKER_HOST_OS="$2"
  rm -rf "$work/case"
  mkdir -p "$work/case/keys"
  printf '%s\n' 'POSTGRES_PASSWORD=keep-me' ${4:+"$4"} > "$work/case/.env"
  [ -z "${5:-}" ] || : > "$work/case/keys/$5"
  (cd "$work/case" && use_desktop_overlay) >/dev/null 2>&1
  rc=$?
  got="$(grep COMPOSE_FILE "$work/case/.env")"
  if [ "$rc" -eq 0 ] && [ "$got" = "$want" ] && grep -qx 'POSTGRES_PASSWORD=keep-me' "$work/case/.env"; then
    ok_case "$name"
  else
    bad_case "$name (exit status $rc, got: $got)"
  fi
}

mac="COMPOSE_FILE='docker-compose.yml:docker-compose.desktop.yml'"
windows="COMPOSE_FILE='docker-compose.yml;docker-compose.desktop.yml'"
custom='COMPOSE_FILE=docker-compose.yml:custom.yml'

expect "macOS: overlay with ':'" Darwin "$mac"
expect "Windows (Git Bash): overlay with ';'" MINGW64_NT-10.0-26100 "$windows"
expect "Windows (MSYS): overlay with ';'" MSYS_NT-10.0-26100 "$windows"
expect "Linux: no overlay" Linux ""
expect "macOS: rerun changes nothing" Darwin "$mac" "$mac"
expect "macOS: existing selection kept" Darwin "$custom" "$custom"
expect "macOS: existing keys, no overlay" Darwin "" "" secret.key

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
