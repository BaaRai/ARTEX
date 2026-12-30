#!/usr/bin/env bash
# =============================================================================
# test-activation-gate.sh
#
# Tests the start-up gate (/usr/local/bin/spectranox-activate-screen) exactly as
# apply-guard.sh installs it: which page of the license screen it opens
# (license, account, password reset), when it opens none, and that it always
# hands over to the desktop.
#
# It installs the guard and control layers into a scratch root with the real
# installer scripts, then runs the installed gate in a private mount namespace
# where stand-ins take the place of the guard command, the account command,
# nmcli and xinit. Nothing outside the scratch folder is changed: the bind
# mounts exist only inside each test's own namespace.
#
# Run inside the privileged kali-builder container:  bash test-activation-gate.sh
# =============================================================================
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LB_DIR="$(cd "$HERE/.." && pwd)"
LLM_DIR="${LLM_DIR:-$(cd "$LB_DIR/../llm" && pwd)}"
WORK="$(mktemp -d /tmp/spx-gate-test.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
ROOT="$WORK/root"; S="$WORK/state"; BIN="$WORK/bin"
mkdir -p "$ROOT" "$S" "$BIN"
FAILS=0

echo "== installing into a scratch root with the real installer"
if ! bash <(sed 's/\r$//' "$HERE/apply-guard.sh") "$ROOT" "$LLM_DIR" "$LB_DIR" >"$WORK/install.log" 2>&1; then
  cat "$WORK/install.log"; echo "FAIL  the installer failed"; exit 1
fi
tail -2 "$WORK/install.log"
GATE="$ROOT/usr/local/bin/spectranox-activate-screen"
SESSION="$ROOT/usr/local/lib/spectranox/activation-session"
for f in "$GATE" "$SESSION" "$ROOT/usr/local/bin/spectranox-account" \
         "$ROOT/usr/local/lib/spectranox/spectranox_account.py"; do
  if [[ -s "$f" ]]; then echo "  PASS  installed: ${f#"$ROOT"}"; else echo "  FAIL  not installed: ${f#"$ROOT"}"; FAILS=$((FAILS + 1)); fi
done
[[ -d "$ROOT/var/lib/spectranox/account" ]] && echo "  PASS  the account's state folder exists" || { echo "  FAIL  no account state folder"; FAILS=$((FAILS + 1)); }
for f in "$GATE" "$SESSION"; do
  if sh -n "$f" 2>"$WORK/syntax.log"; then echo "  PASS  sh -n ${f##*/}"; else cat "$WORK/syntax.log"; echo "  FAIL  sh -n ${f##*/}"; FAILS=$((FAILS + 1)); fi
  if command -v dash >/dev/null && ! dash -n "$f" 2>"$WORK/syntax.log"; then cat "$WORK/syntax.log"; echo "  FAIL  dash -n ${f##*/}"; FAILS=$((FAILS + 1)); fi
done
grep -q 'spectranox-activation --account' "$SESSION" && grep -q 'spectranox-activation --recover' "$SESSION" \
  && echo "  PASS  the session passes the page on to the screen" || { echo "  FAIL  the session does not pass the page on"; FAILS=$((FAILS + 1)); }

# ---- stand-ins --------------------------------------------------------------
cat > "$BIN/spectranox-guard" <<EOF
#!/bin/sh
echo "guard \$*" >> "$S/calls"
case "\$1" in
  gate-needed) [ -f "$S/activated" ] && exit 1; exit "\$(cat "$S/gate")" ;;
  restore) if [ "\$(cat "$S/restore")" = 0 ]; then touch "$S/activated"; exit 0; fi; exit 1 ;;
  is-activated) [ -f "$S/activated" ] ;;
  *) exit 0 ;;
esac
EOF
cat > "$BIN/spectranox-account" <<EOF
#!/bin/sh
echo "account \$*" >> "$S/calls"
case "\$*" in
  "needed --ask") exit "\$(cat "$S/needed_ask")" ;;
  needed) exit "\$(cat "$S/needed")" ;;
esac
exit 0
EOF
cat > "$BIN/nmcli" <<EOF
#!/bin/sh
cat "$S/net"
EOF
cat > "$BIN/xinit" <<EOF
#!/bin/sh
echo "xinit mode=\${SPECTRANOX_SCREEN_MODE:-unset} \$1" >> "$S/calls"
[ -f "$S/screen_activates" ] && touch "$S/activated"
exit 0
EOF
for name in plymouth chvt openvt; do printf '#!/bin/sh\nexit 1\n' > "$BIN/$name"; done
chmod 0755 "$BIN"/*

# run NAME: the installed gate, in its own mount namespace, with the stand-ins in place
run() {
  : > "$S/calls"
  mkdir -p "$S/var-account" "$S/log"
  timeout 40 unshare -m sh -c '
    S="$1"; BIN="$2"; GATE="$3"; HAVE_ACCOUNT="$4"
    mount --make-rprivate / 2>/dev/null
    mkdir -p /var/lib/spectranox/account /usr/local/lib/spectranox
    mount --bind "$S/var-account" /var/lib/spectranox/account
    mount --bind "$S/log" /var/log
    mount --bind "$S/cmdline" /proc/cmdline
    mkdir -p "$S/ulb"; cp "$BIN/spectranox-guard" "$S/ulb/"; rm -f "$S/ulb/spectranox-account"
    [ "$HAVE_ACCOUNT" = yes ] && cp "$BIN/spectranox-account" "$S/ulb/"
    mount --bind "$S/ulb" /usr/local/bin
    PATH="$BIN:/usr/sbin:/usr/bin:/sbin:/bin" sh "$GATE"
  ' gate "$S" "$BIN" "$GATE" "${HAVE_ACCOUNT:-yes}"
  echo "$?" > "$S/exit"
}

# set-up: activated(yes/no) registered(yes/no) needed needed_ask net restore cmdline
setup() {
  rm -f "$S/activated" "$S/screen_activates"; rm -rf "$S/var-account"; mkdir -p "$S/var-account"
  [[ "$1" == yes ]] && touch "$S/activated"
  echo "$([[ "$1" == yes ]] && echo 1 || echo 0)" > "$S/gate"
  [[ "$2" == yes ]] && echo '{"registered": true, "email_hint": "a@x"}' > "$S/var-account/state.json"
  echo "$3" > "$S/needed"; echo "$4" > "$S/needed_ask"; echo "$5" > "$S/net"; echo "$6" > "$S/restore"
  echo "BOOT_IMAGE=/live/vmlinuz boot=live components quiet splash $7" > "$S/cmdline"
  touch "$S/screen_activates"
}

expect() {   # WHAT  PATTERN-that-must-be-in-calls ("-" for none)  PATTERN-that-must-not ("-" for none)
  local what="$1" must="$2" mustnot="$3" ok=1
  [[ "$(cat "$S/exit")" == 0 ]] || ok=0
  if [[ "$must" != "-" ]] && ! grep -Eq -- "$must" "$S/calls"; then ok=0; fi
  if [[ "$mustnot" != "-" ]] && grep -Eq -- "$mustnot" "$S/calls"; then ok=0; fi
  if [[ "$ok" == 1 ]]; then echo "  PASS  $what"
  else echo "  FAIL  $what   (exit $(cat "$S/exit"); calls: $(tr '\n' ';' < "$S/calls"))"; FAILS=$((FAILS + 1)); fi
}

echo "== an activated machine"
setup yes yes 0 0 connected 0 ""; run
expect "registered: straight to the desktop, nothing is asked or started" "guard gate-needed" "xinit|account "
setup yes no 1 0 connected 0 ""; run
expect "no account service is known: straight to the desktop" "account needed" "xinit|needed --ask"
setup yes no 0 0 connected 0 ""; run
expect "no account yet, online: the account page" "xinit mode=account" "mode=activate|mode=recover"
[[ "$(grep -c '^xinit' "$S/calls")" == 1 ]] && echo "  PASS  the account page is offered once" || { echo "  FAIL  the account page was started $(grep -c '^xinit' "$S/calls") times"; FAILS=$((FAILS + 1)); }
setup yes no 0 0 disconnected 0 ""; run
expect "no account yet, offline: straight to the desktop" "account needed" "xinit|needed --ask"
setup yes no 0 1 connected 0 ""; run
expect "the account service says it has one (or does not answer): straight to the desktop" "needed --ask" "xinit"
setup yes yes 0 0 connected 0 "spectranox-recover"; run
expect "spectranox-recover on the kernel command line: the password page" "xinit mode=recover" "mode=activate|mode=account"
setup yes yes 0 0 disconnected 0 "spectranox-recover"; run
expect "the same without a connection (the page has its own network step)" "xinit mode=recover" "mode=activate"
setup yes yes 0 0 connected 0 "xspectranox-recover spectranox-recovery=1"; run
expect "a look-alike word on the command line asks for nothing" "guard gate-needed" "xinit"

echo "== a machine that is not activated"
setup no no 0 0 disconnected 1 ""; run
expect "offline: the license screen" "xinit mode=activate" "restore|mode=account"
setup no no 0 0 connected 1 ""; run
expect "online, the license server does not know it: the license screen" "guard restore" "mode=account|mode=recover"
grep -q "xinit mode=activate" "$S/calls" && echo "  PASS  ... and it opens on the license page" || { echo "  FAIL  no license page"; FAILS=$((FAILS + 1)); }
setup no no 0 0 connected 0 ""; run
expect "the license server knows it, no account yet: the account page" "xinit mode=account" "mode=activate"
setup no no 0 1 connected 0 ""; run
expect "the license server and the account service know it: straight to the desktop" "needed --ask" "xinit"
setup no no 0 1 connected 0 "spectranox-recover"; run
expect "restored, and a password reset was asked for: the password page" "xinit mode=recover" "mode=activate"

echo "== an image without the account command"
HAVE_ACCOUNT=no
setup yes no 0 0 connected 0 "spectranox-recover"; run
expect "activated: straight to the desktop" "guard gate-needed" "xinit|account "
setup no no 0 0 connected 0 ""; run
expect "restored by the license server: straight to the desktop" "guard restore" "xinit|account "
setup no no 0 0 disconnected 1 ""; run
expect "not activated: the license screen as before" "xinit mode=activate" "account "
unset HAVE_ACCOUNT

echo
if [[ "$FAILS" -eq 0 ]]; then echo "all gate checks passed"; else echo "$FAILS gate check(s) FAILED"; fi
exit "$(( FAILS > 0 ))"
