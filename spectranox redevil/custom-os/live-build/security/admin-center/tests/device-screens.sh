#!/usr/bin/env bash
# =============================================================================
# The device's account pages, tried the way a person uses them.
#
#   device-screens.sh OUT_DIR [WxH] [flow ...]
#
# Runs on Linux with Xvfb, GTK 3, the Inter font and ImageMagick's `import` (the
# kali-builder container has them). It starts the device lab (device_lab.py: a
# stand-in licence database and the real Admin Center on loopback, throwaway
# key), runs the REAL licence screen as its own process against it, drives it
# with real keyboard and mouse input (xinput.py), saves a picture of each page
# into OUT_DIR and checks what happened on the server and on the "machine".
#
# Flows (all of them when none is named):
#   register   licence -> "Create your account" -> account made, system password set
#   recover    "Reset your password" with a code that was sent
#   support    the same with a recovery code an administrator issued
#   restored   a machine the licence server and the account service already know
#   keyagain   an activated machine without the proof of its licence
#   later      the account service cannot be reached: "Do this later"
#   nodelivery no e-mail or SMS is set up: only support can give a code
#   website    people register on the website: the machine takes the key and asks
#              nothing more; a forgotten password is reset with a code from the
#              website's account page
#
# Nothing here touches the real database, an outside host or this machine's own
# passwords (chpasswd is a stand-in that records the call).
# =============================================================================
set -uo pipefail

OUT="${1:?usage: device-screens.sh OUT_DIR [WxH] [flow ...]}"
SIZE="${2:-1920x1080}"
shift; shift 2>/dev/null || true
FLOWS=("$@")
[[ ${#FLOWS[@]} -eq 0 ]] && FLOWS=(register recover support restored keyagain later nodelivery website)

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CUSTOM_OS="$(cd "$HERE/../../../.." && pwd)"
SCREEN="$CUSTOM_OS/live-build/home-ui/spectranox-activation.py"
LLM="$CUSTOM_OS/llm"
LAB="${LAB:-/tmp/spx-device-lab}"
DISP="${DISP:-:79}"
PORT=8780; DBPORT=8781
EMAIL="asha.rao@example.com"; PHONE="+919876543210"
PASS1="Lab-Machine-Pass-7"; PASS2="Second-Machine-Pass-8"; PASS3="Third-Machine-Pass-9"
mkdir -p "$OUT"
FAILS=0
XVFB_PID=""; LAB_PID=""; APP_PID=""

say()  { printf '%s\n' "$*"; }
pass() { say "  PASS  $*"; }
fail() { say "  FAIL  $*"; FAILS=$((FAILS + 1)); }
check() { local what="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
xin()  { DISPLAY="$DISP" python3 "$HERE/xinput.py" --design "$SIZE" "$@"; }
shot() { sleep "${2:-0.5}"; import -display "$DISP" -window root "$OUT/$1.png" && say "  shot  $1.png"; }
lab()  { python3 "$HERE/device_lab.py" "$@"; }
dev()  { env $(cat "$LAB/device.env") "$@"; }

start_x() {
  Xvfb "$DISP" -screen 0 "${SIZE}x24" -nolisten tcp >/tmp/spx-device-xvfb.log 2>&1 &
  XVFB_PID=$!
  sleep 1.5
}

start_lab() {            # [--no-delivery]
  stop_lab
  : > /tmp/spx-device-lab.log
  python3 "$HERE/device_lab.py" serve "$LAB" --port "$PORT" --db-port "$DBPORT" "$@" >/tmp/spx-device-lab.log 2>&1 &
  LAB_PID=$!
  for _ in $(seq 1 100); do grep -q '^ready' /tmp/spx-device-lab.log && return 0; sleep 0.2; done
  say "the lab did not start:"; cat /tmp/spx-device-lab.log; exit 1
}

stop_lab() {
  if [[ -n "$LAB_PID" ]]; then
    kill "$LAB_PID" 2>/dev/null
    for _ in $(seq 1 25); do kill -0 "$LAB_PID" 2>/dev/null || break; sleep 0.2; done
    kill -9 "$LAB_PID" 2>/dev/null
    wait "$LAB_PID" 2>/dev/null
  fi
  LAB_PID=""
}

start_app() {            # [--account|--recover]
  : > "$LAB/app.log"; rm -f "$LAB/app.exit"
  ( dev env DISPLAY="$DISP" NO_AT_BRIDGE=1 SPECTRANOX_ACTIVATION_DEBUG=1 \
      python3 "$SCREEN" "$@" >"$LAB/app.log" 2>&1; echo "$?" > "$LAB/app.exit" ) &
  APP_PID=$!
}

wait_log() {             # PATTERN [seconds]: until the screen has printed it
  local n=$(( ${2:-15} * 5 ))
  for _ in $(seq 1 "$n"); do grep -q -- "$1" "$LAB/app.log" 2>/dev/null && return 0; sleep 0.2; done
  say "  (waited in vain for: $1)"; tail -5 "$LAB/app.log" | sed 's/^/      /'
  return 1
}

wait_exit() {            # [seconds]: until the screen has closed; prints its exit status
  local n=$(( ${1:-15} * 5 ))
  for _ in $(seq 1 "$n"); do [[ -s "$LAB/app.exit" ]] && { cat "$LAB/app.exit"; return 0; }; sleep 0.2; done
  echo "still-running"; kill "$APP_PID" 2>/dev/null; pkill -f "spectranox-activation.py" 2>/dev/null
  return 1
}

cleanup() {
  [[ -n "$APP_PID" ]] && kill "$APP_PID" 2>/dev/null
  pkill -f "spectranox-activation.py" 2>/dev/null
  stop_lab
  [[ -n "$XVFB_PID" ]] && kill "$XVFB_PID" 2>/dev/null && wait "$XVFB_PID" 2>/dev/null
  return 0
}
trap cleanup EXIT

clear_field() {          # X Y N: click into a field (design pixels) and delete up to N characters
  xin dclick "$1" "$2" key End
  for _ in $(seq 1 "$3"); do xin key BackSpace; done
}

activate_by_command() {  # a machine that is activated but was never asked for an account
  dev python3 "$LLM/spectranox-guard.py" activate "$(cat "$LAB/license.key")" >/dev/null 2>&1
}

remember_key_by_command() {   # what the licence screen does once the key is verified
  dev python3 - "$LLM" "$(cat "$LAB/license.key")" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("spectranox_account", sys.argv[1] + "/spectranox_account.py")
acct = importlib.util.module_from_spec(spec); sys.modules["spectranox_account"] = acct; spec.loader.exec_module(acct)
acct.refresh_settings()
acct.remember_key(sys.argv[2])
PY
}

register_by_command() {  # the same steps without the screen, for flows that start registered
  activate_by_command
  dev python3 - "$LLM" "$(cat "$LAB/license.key")" "$EMAIL" "$PHONE" "$PASS1" <<'PY'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("spectranox_account", sys.argv[1] + "/spectranox_account.py")
acct = importlib.util.module_from_spec(spec); sys.modules["spectranox_account"] = acct; spec.loader.exec_module(acct)
acct.refresh_settings()
print(acct.register(sys.argv[3], sys.argv[4], sys.argv[5], license_key=sys.argv[2]))
PY
}

# ----------------------------------------------------------------------------- flows
flow_register() {
  say "== register: licence, then the account"
  start_lab
  start_app
  wait_log "PAGE license" 20
  shot 01-license 1
  xin type "$(cat "$LAB/license.key")" key Return
  check "the account page follows the licence" wait_log "PAGE account" 20
  wait_log "ACCOUNT good 'License verified.'" 5
  shot 02-account-empty 0.8
  xin key Return
  check "an empty form is refused in words" wait_log "ACCOUNT error 'Enter a valid e-mail address.'" 5
  shot 03-account-missing 0.4
  xin type "$EMAIL" key Tab type "98765" key Tab type "$PASS1" key Tab type "different" key Return
  check "a phone number without country code is refused" wait_log "country code" 5
  shot 04-account-phone-error 0.4
  # the phone field has the keyboard now: put the full number in
  xin key BackSpace key BackSpace key BackSpace key BackSpace key BackSpace type "$PHONE" key Return
  check "two different passwords are refused" wait_log "The two passwords are not the same." 5
  shot 05-account-mismatch 0.4
  xin dclick 488 808
  shot 06-account-passwords-shown 0.5
  xin dclick 488 808
  # the keyboard is back in the second password field (where the refusal put it): retype it
  for _ in $(seq 1 9); do xin key BackSpace; done
  xin type "$PASS1"
  shot 07-account-filled 0.4
  xin key Return
  check "the account is created" wait_log "ACCOUNT done 'Account created." 20
  shot 08-account-created 0.2
  local code; code="$(wait_exit 15)"
  [[ "$code" == 0 ]] && pass "the screen closes with status 0" || fail "the screen closed with status $code"
  check "the system password was set for the desktop user" grep -q "^spectranox chars=${#PASS1}$" "$LAB/chpasswd.log"
  check "the console knows the account of this machine" bash -c "python3 '$HERE/device_lab.py' account '$LAB' | grep -q '$EMAIL'"
  check "the machine remembers it is registered" bash -c "env \$(cat '$LAB/device.env') python3 '$LLM/spectranox-account.py' needed; [ \$? -eq 1 ]"
  check "the licence key itself is not kept on the machine" bash -c "! grep -r -q \"\$(cat '$LAB/license.key')\" '$LAB/device/account'"
}

flow_recover() {
  say "== recover: a forgotten password, with a code that was sent"
  [[ -f "$LAB/device/account/state.json" ]] || { start_lab; register_by_command >/dev/null; }
  : > "$LAB/chpasswd.log"
  start_app --recover
  wait_log "PAGE recover" 20
  wait_log "ACCOUNT info ''" 10
  shot 09-recover 0.6
  # somebody who only knows other details learns nothing and nothing is sent
  local before; before="$(ls "$LAB/outbox" | wc -l)"
  xin type "someone.else@example.com" key Tab type "+911234567890" key Return
  check "wrong details get the same answer" wait_log "PAGE recover_code" 15
  shot 10-code-after-wrong-details 0.6
  [[ "$(ls "$LAB/outbox" | wc -l)" == "$before" ]] && pass "no code is sent for wrong details" || fail "a code was sent for wrong details"
  xin dclick 105 878                # Back
  sleep 0.8
  # the fields still hold the wrong details: clear them and enter the right ones
  clear_field 400 474 30; xin type "$EMAIL"
  clear_field 400 568 16; xin type "$PHONE"
  shot 11-recover-filled 0.4
  xin key Return
  sleep 2.5
  [[ "$(ls "$LAB/outbox" | wc -l)" -gt "$before" ]] && pass "a code is sent to the registered address and number" || fail "no code was sent"
  shot 12-code 0.3
  xin type "000000" key Return
  check "a wrong code is refused" wait_log "That code is not right" 10
  shot 13-code-wrong 0.4
  for _ in $(seq 1 6); do xin key BackSpace; done
  xin type "$(lab code "$LAB")" key Return
  check "the right code opens the new-password page" wait_log "PAGE recover_new" 15
  shot 14-new-password 0.6
  xin type "short" key Tab type "short" key Return
  check "a short password is refused" wait_log "Use at least 8 characters." 5
  shot 15-new-password-short 0.4
  clear_field 400 474 6; xin type "$PASS2"
  clear_field 400 568 6; xin type "$PASS2"
  xin dclick 488 714
  shot 16-new-password-shown 0.5
  xin dclick 488 714
  xin dclick 488 650
  check "the password is changed" wait_log "ACCOUNT done 'Password changed." 20
  shot 17-recovered 0.2
  local code; code="$(wait_exit 15)"
  [[ "$code" == 0 ]] && pass "the screen closes with status 0" || fail "the screen closed with status $code"
  check "the system password was set again" grep -q "^spectranox chars=${#PASS2}$" "$LAB/chpasswd.log"
}

flow_support() {
  say "== support: a recovery code an administrator issued"
  [[ -f "$LAB/device/account/state.json" ]] || { start_lab; register_by_command >/dev/null; }
  : > "$LAB/chpasswd.log"
  start_app --recover
  wait_log "PAGE recover" 20
  wait_log "ACCOUNT info ''" 10
  xin dclick 488 714
  check "the link opens the code page" wait_log "PAGE recover_code" 10
  shot 18-code-from-support 0.6
  xin type "$(lab support-code "$LAB")"
  shot 19-code-from-support-typed 0.4
  xin key Return
  check "the administrator's code opens the new-password page" wait_log "PAGE recover_new" 15
  xin type "$PASS3" key Tab type "$PASS3" key Return
  check "the password is changed" wait_log "ACCOUNT done 'Password changed." 20
  local code; code="$(wait_exit 15)"
  [[ "$code" == 0 ]] && pass "the screen closes with status 0" || fail "the screen closed with status $code"
  check "the system password was set" grep -q "^spectranox chars=${#PASS3}$" "$LAB/chpasswd.log"
}

flow_restored() {
  say "== restored: a machine both servers already know"
  [[ -f "$LAB/device/account/state.json" ]] || { start_lab; register_by_command >/dev/null; }
  lab forget "$LAB" >/dev/null
  start_app
  check "the licence server recognises the machine" wait_log "PAGE license" 20
  local code; code="$(wait_exit 25)"
  [[ "$code" == 0 ]] && pass "it goes on to the desktop without asking anything" || fail "the screen closed with status $code"
  grep -q "PAGE account" "$LAB/app.log" && fail "the account page was shown to a registered machine" || pass "the account page is not shown again"
}

flow_keyagain() {
  say "== keyagain: activated before accounts existed (no proof of the licence on the machine)"
  start_lab
  activate_by_command
  check "the machine is activated and has no account" bash -c "env \$(cat '$LAB/device.env') python3 '$LLM/spectranox-account.py' needed --ask"
  start_app --account
  check "the key is asked for once more" wait_log "PAGE license" 25
  shot 20-key-again 0.8
  xin type "$(cat "$LAB/other.key")" key Return
  check "another licence's key is refused" wait_log "not the license key this system was activated with" 5
  shot 21-key-again-wrong 0.3
  for _ in $(seq 1 29); do xin key BackSpace; done
  xin type "$(cat "$LAB/license.key")" key Return
  check "the right key opens the account form" wait_log "PAGE account" 10
  shot 22-account-after-key 0.6
  xin type "$EMAIL" key Tab type "$PHONE" key Tab type "$PASS1" key Tab type "$PASS1" key Return
  check "the account is created" wait_log "ACCOUNT done 'Account created." 20
  local code; code="$(wait_exit 15)"
  [[ "$code" == 0 ]] && pass "the screen closes with status 0" || fail "the screen closed with status $code"
}

flow_later() {
  say "== later: the account service cannot be reached"
  start_lab
  activate_by_command
  remember_key_by_command
  stop_lab                          # the servers are gone; the machine still knows where they were
  start_app --account
  check "with no connection the network page comes first" wait_log "PAGE network" 30
  shot 23-network-first 1.5
  xin dclick 580 792
  check "the account page says the service cannot be reached" wait_log "ACCOUNT error 'The account service could not be reached" 10
  shot 24-account-unreachable 0.4
  xin type "$EMAIL" key Tab type "$PHONE" key Tab type "$PASS1" key Tab type "$PASS1" key Return
  check "creating it is refused in words" wait_log "could not be reached" 25
  shot 25-account-later 0.4
  xin dclick 600 808
  local code; code="$(wait_exit 10)"
  [[ "$code" == 0 ]] && pass "\"Do this later\" lets the desktop start" || fail "the screen closed with status $code"
  check "the machine remembers the question for the next start" test -f "$LAB/device/run/account-later"
  check "it does not ask again before then" bash -c "env \$(cat '$LAB/device.env') python3 '$LLM/spectranox-account.py' needed; [ \$? -eq 1 ]"
}

flow_nodelivery() {
  say "== nodelivery: no e-mail or SMS is set up"
  start_lab --no-delivery
  register_by_command >/dev/null
  : > "$LAB/chpasswd.log"
  start_app --recover
  check "the code page comes at once" wait_log "PAGE recover_code" 25
  shot 26-code-only-support 0.8
  xin type "$(lab support-code "$LAB")" key Return
  check "the administrator's code opens the new-password page" wait_log "PAGE recover_new" 15
  xin type "$PASS2" key Tab type "$PASS2" key Return
  check "the password is changed" wait_log "ACCOUNT done 'Password changed." 20
  local code; code="$(wait_exit 15)"
  [[ "$code" == 0 ]] && pass "the screen closes with status 0" || fail "the screen closed with status $code"
}

flow_website() {
  say "== website: people register on the website, the machine only takes the key"
  start_lab --site
  : > "$LAB/chpasswd.log"
  start_app
  wait_log "PAGE license" 20
  xin dclick 488 714                     # "Where do I find my key?"
  check "the help page opens" wait_log "PAGE help" 10
  shot 27-help-website 0.8
  xin key Escape
  wait_log "PAGE license" 10
  xin type "$(cat "$LAB/license.key")" key Return
  local code; code="$(wait_exit 30)"
  [[ "$code" == 0 ]] && pass "after the key the desktop starts (status 0)" || fail "the screen closed with status $code"
  grep -q "PAGE account" "$LAB/app.log" && fail "the account page was shown although accounts are made on the website" \
    || pass "no account page is shown on the machine"
  check "the machine remembers that it need not ask" bash -c "env \$(cat '$LAB/device.env') python3 '$LLM/spectranox-account.py' needed; [ \$? -eq 1 ]"
  # the person registered on the website and owns this licence; they forgot the system password
  check "the licence is given to the person's website account" lab site-own "$LAB"
  start_app --recover
  check "the reset page opens for a machine without an on-device account" wait_log "PAGE recover" 25
  wait_log "ACCOUNT info ''" 10
  shot 28-recover-website 0.6
  xin dclick 488 714
  check "the link opens the code page" wait_log "PAGE recover_code" 10
  shot 29-code-website 0.6
  xin type "$(lab site-code "$LAB")" key Return
  check "the code from the website's account page is accepted" wait_log "PAGE recover_new" 15
  xin type "$PASS2" key Tab type "$PASS2" key Return
  check "the password is changed" wait_log "ACCOUNT done 'Password changed." 20
  code="$(wait_exit 15)"
  [[ "$code" == 0 ]] && pass "the screen closes with status 0" || fail "the screen closed with status $code"
  check "the system password was set" grep -q "^spectranox chars=${#PASS2}$" "$LAB/chpasswd.log"
}

start_x
for flow in "${FLOWS[@]}"; do
  "flow_${flow}" || true
  pkill -f "spectranox-activation.py" 2>/dev/null
done
say
if [[ "$FAILS" -eq 0 ]]; then say "all checks passed"; else say "$FAILS check(s) FAILED"; fi
exit "$(( FAILS > 0 ))"
