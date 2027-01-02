#!/usr/bin/env bash
# Tests egress-guard/report.sh with a fake journalctl, on a copy of the script in
# a temp dir so the real lists and dnsmasq log are not read.
set -euo pipefail

report="$(cd "$(dirname "$0")/.." && pwd)/egress-guard/report.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/guard/lists" "$tmp/guard/logs"
cp "$report" "$tmp/guard/report.sh"
echo 'allowed.example' > "$tmp/guard/lists/base-domains.txt"
: > "$tmp/guard/lists/scope-domains.txt"

# Prints $KLOG. Like the real one, it exits 1 when --since is not a date, when it
# can open no journal, and when -g matches nothing, checked in that order. A user
# who can open only their own journal gets exit 0 and a hint, which -q hides.
# broken.log fails part way through a full read, but not the -n 1 probe.
# corrupt.log fails on every read. With nofiles.log there is no journal at all,
# which is exit 0 and a notice that -q hides.
cat > "$tmp/bin/journalctl" <<'EOS'
#!/usr/bin/env bash
pattern="" quiet="" probe=""
while [ $# -gt 0 ]; do
  case "$1" in
    -q) quiet=1; shift ;;
    -n) probe=1; shift 2 ;;
    -g) pattern="$2"; shift 2 ;;
    --since) [ "$2" != nonsense ] || { echo "Failed to parse timestamp: $2" >&2; exit 1; }; shift 2 ;;
    --version) echo "systemd 257"; exit 0 ;;
    *) shift ;;
  esac
done
if [ ! -r "$KLOG" ]; then echo "No journal files were opened due to insufficient permissions." >&2; exit 1; fi
if [ "${KLOG##*/}" = own.log ] && [ -z "$quiet" ]; then echo "Hint: You are currently not seeing messages from other users and the system." >&2; fi
if [ "${KLOG##*/}" = nofiles.log ] && [ -z "$quiet" ]; then echo "No journal files were found." >&2; fi
if [ "${KLOG##*/}" = corrupt.log ]; then echo "Failed to seek to tail: Bad message" >&2; exit 1; fi
if [ -n "$pattern" ]; then grep -e "$pattern" "$KLOG"; else cat "$KLOG"; fi
if [ "${KLOG##*/}" = broken.log ] && [ -z "$probe" ]; then echo "Failed to iterate through journal: Bad message" >&2; exit 1; fi
EOS
chmod +x "$tmp/bin/journalctl"

# The real grep, except that with GREP_FAILS set the search for flagged lines
# prints what it found and then exits 2, as grep does on a read or write error.
cat > "$tmp/bin/grep" <<EOS
#!/usr/bin/env bash
if [ -n "\${GREP_FAILS:-}" ] && [[ "\$*" == *ARTEX-EGRESS* ]]; then
  "$(command -v grep)" "\$@"
  echo "grep: write error" >&2
  exit 2
fi
exec "$(command -v grep)" "\$@"
EOS
chmod +x "$tmp/bin/grep"

fail=0
run() {
  code=0
  out=$(PATH="$tmp/bin:$PATH" KLOG="$tmp/$1" bash "$tmp/guard/report.sh" "${@:2}" 2>&1) || code=$?
}
expect() { # name, wanted exit code, wanted text, unwanted text
  if [ "$code" -ne "$2" ] || [[ "$out" != *"$3"* ]] || { [ -n "$4" ] && [[ "$out" == *"$4"* ]]; }; then
    printf 'FAIL %s (exit %s)\n%s\n' "$1" "$code" "$out" >&2
    fail=1
  else
    echo "ok $1"
  fi
}

boot='Dec 22 10:00:00 host kernel: Linux version 6.12'
echo "$boot" > "$tmp/quiet.log"
: > "$tmp/empty.log"
: > "$tmp/own.log"
: > "$tmp/corrupt.log"
: > "$tmp/nofiles.log"
echo "$boot" > "$tmp/broken.log"
{
  echo "$boot"
  echo 'Dec 22 10:00:01 host kernel: ARTEX-EGRESS-enforce IN=br0 OUT=eth0 SRC=172.30.0.2 DST=203.0.113.7 LEN=60 PROTO=TCP SPT=40000 DPT=443 SYN'
} > "$tmp/flagged.log"

run quiet.log
expect "readable log without flagged connections" 0 '(none)' 'cannot read kernel log'
run empty.log
expect "readable log without entries" 0 '(none)' 'cannot read kernel log'
run own.log
expect "only the user's own journal is readable" 0 'cannot read kernel log' '(none)'
run missing.log
expect "unreadable log" 0 'cannot read kernel log' '(none)'
run broken.log
expect "a read that fails part way stops the report" 1 'Bad message' '(none)'
run corrupt.log
expect "a journal error is not reported as missing access" 1 'Failed to seek to tail: Bad message' 'cannot read kernel log'
run nofiles.log
expect "a host without a journal is not reported as missing access" 0 'No journal files were found.' 'cannot read kernel log'
expect "a host without a journal is not reported as quiet" 0 'No journal files were found.' '(none)'
GREP_FAILS=1 run quiet.log
expect "a failed search stops the report" 1 'grep: write error' '(none)'
GREP_FAILS=1 run flagged.log
expect "a failed search with flagged lines stops the report" 1 'grep: write error' 'Resolved names'
run quiet.log nonsense
expect "invalid since" 1 'Failed to parse timestamp: nonsense' '(none)'
run missing.log nonsense
expect "invalid since with an unreadable log" 1 'Failed to parse timestamp: nonsense' 'cannot read kernel log'
run own.log nonsense
expect "invalid since with only the user's own journal" 1 'Failed to parse timestamp: nonsense' 'cannot read kernel log'

cat > "$tmp/guard/logs/dnsmasq.log" <<'EOS'
Dec 22 10:00:00 dnsmasq[1]: query[A] www.blocked.example from 172.30.0.2
Dec 22 10:00:00 dnsmasq[1]: reply www.blocked.example is 203.0.113.7
EOS
run flagged.log
expect "flagged connection is listed with its name" 0 '203.0.113.7      TCP   443    www.blocked.example' '(none)'
expect "name outside the allowlist is listed" 0 '1  www.blocked.example' ''

echo 'Dec 22 10:00:00 dnsmasq[1]: query[A] api.allowed.example from 172.30.0.2' > "$tmp/guard/logs/dnsmasq.log"
run flagged.log
expect "exit code when the last name is allowlisted" 0 'Resolved names' 'api.allowed.example'

exit "$fail"
