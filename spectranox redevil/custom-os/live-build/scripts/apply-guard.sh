#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# apply-guard.sh ROOT [LLM_DIR] [LIVE_BUILD_DIR]
# -----------------------------------------------------------------------------
# Installs the Spectranox Guard layer into an unpacked OS root:
#   * the guard runtime, the `spectranox-guard` and `spectranox-update` commands
#   * the activation screen and the gate that shows it between the boot
#     animation and the desktop
#   * /etc/spectranox/guard.json (always taken from the source tree)
#   * the start-up integrity check, the license re-check and the delivery of
#     queued telemetry whenever the network comes up
#
# It does not build or sign the integrity manifest: sign-manifest.sh does that
# afterwards, with the vendor private key, which is never copied into the image.
#
# Boot order this sets up:
#   boot animation (spectranox-plymouth-complete)
#     -> spectranox-activation  (only when this machine is not activated, has no
#        user account yet, or `spectranox-recover` on the kernel command line
#        asks for the "Reset your password" page)
#     -> display manager -> desktop
# LightDM is what normally takes the boot animation down, so the activation
# gate must not wait for the animation to end: it orders itself after the
# animation's "complete" unit and takes the animation down itself.
# =============================================================================

ROOT="${1:?usage: apply-guard.sh ROOT [LLM_DIR] [LIVE_BUILD_DIR]}"
ROOT="${ROOT%/}"
LLM_DIR="${2:-/workspace/llm}"
LB_DIR="${3:-/workspace/live-build}"

strip_cr() { sed 's/\r$//' "$1"; }
need() { [[ -f "$1" ]] || { echo "  [guard] ERROR: missing source file $1" >&2; exit 1; }; }

for f in "$LLM_DIR/spectranox_guard.py" "$LLM_DIR/spectranox-guard.py" \
         "$LLM_DIR/spectranox_update.py" "$LLM_DIR/spectranox-update.py" \
         "$LB_DIR/home-ui/spectranox-activation.py" "$LB_DIR/security/guard.json" \
         "$LB_DIR/home-ui/activation/background.png" "$LB_DIR/home-ui/activation/wordmark.png" \
         "$LB_DIR/home-ui/activation/shield.png"; do
  need "$f"
done

echo "  [guard] installing into ${ROOT:-/}"
SYSD="${ROOT}/etc/systemd/system"
install -d "${ROOT}/usr/local/lib/spectranox" "${ROOT}/usr/local/bin" "${ROOT}/usr/bin" \
           "${ROOT}/usr/local/share/spectranox-activation" \
           "${ROOT}/etc/spectranox" "${ROOT}/var/lib/spectranox/guard/outbox" \
           "$SYSD" "$SYSD/multi-user.target.wants" "$SYSD/graphical.target.wants" \
           "$SYSD/timers.target.wants" "$SYSD/display-manager.service.d" \
           "${ROOT}/etc/NetworkManager/dispatcher.d"
chmod 0700 "${ROOT}/var/lib/spectranox/guard" "${ROOT}/var/lib/spectranox/guard/outbox"

# --- runtime, commands, activation screen ----------------------------------- #
strip_cr "$LLM_DIR/spectranox_guard.py"  > "${ROOT}/usr/local/lib/spectranox/spectranox_guard.py"
strip_cr "$LLM_DIR/spectranox_update.py" > "${ROOT}/usr/local/lib/spectranox/spectranox_update.py"
strip_cr "$LLM_DIR/spectranox-guard.py"  > "${ROOT}/usr/local/bin/spectranox-guard"
strip_cr "$LLM_DIR/spectranox-update.py" > "${ROOT}/usr/local/bin/spectranox-update"
strip_cr "$LB_DIR/home-ui/spectranox-activation.py" > "${ROOT}/usr/local/lib/spectranox/spectranox-activation.py"
chmod 0644 "${ROOT}/usr/local/lib/spectranox/spectranox_guard.py" "${ROOT}/usr/local/lib/spectranox/spectranox_update.py"
chmod 0755 "${ROOT}/usr/local/bin/spectranox-guard" "${ROOT}/usr/local/bin/spectranox-update" \
           "${ROOT}/usr/local/lib/spectranox/spectranox-activation.py"
ln -sf /usr/local/lib/spectranox/spectranox-activation.py "${ROOT}/usr/local/bin/spectranox-activation"
# The screen's artwork: the owner's background, the wordmark and the shield.
# (The design picture it was measured from, home-ui/activation-design/, stays in the source.)
install -m 0644 "$LB_DIR/home-ui/activation/background.png" "$LB_DIR/home-ui/activation/wordmark.png" \
                "$LB_DIR/home-ui/activation/shield.png" "${ROOT}/usr/local/share/spectranox-activation/"
ln -sf /usr/local/bin/spectranox-guard  "${ROOT}/usr/bin/spectranox-guard"
ln -sf /usr/local/bin/spectranox-update "${ROOT}/usr/bin/spectranox-update"

# --- configuration: the source tree is the truth (it is signed with the rest) #
strip_cr "$LB_DIR/security/guard.json" > "${ROOT}/etc/spectranox/guard.json"
chmod 0644 "${ROOT}/etc/spectranox/guard.json"

# --- the website: what the OS names as its home, documentation and support --- #
python3 - "${ROOT:-/}" "$LB_DIR/security/guard.json" <<'OSRELEASE'
import json
import sys
from pathlib import Path

root, cfg = Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
want = {"HOME_URL": cfg.get("site_url"), "DOCUMENTATION_URL": cfg.get("docs_url"),
        "SUPPORT_URL": cfg.get("support_url"), "BUG_REPORT_URL": cfg.get("support_url"),
        "PRIVACY_POLICY_URL": cfg.get("privacy_url")}
for rel in ("etc/os-release", "usr/lib/os-release"):
    path = root / rel
    if path.is_symlink() or not path.is_file():      # one of the two is often a link to the other
        continue
    lines = [line for line in path.read_text(encoding="utf-8").splitlines()
             if line.split("=", 1)[0] not in want]
    lines += [f'{key}="{value}"' for key, value in want.items() if value]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
OSRELEASE
# The OS version the updater compares against. Changed by updates, so not signed.
[[ -f "${ROOT}/etc/spectranox/version" ]] || echo "1.0.0" > "${ROOT}/etc/spectranox/version"
# An earlier build shipped a marker file that nothing read.
if [[ -f "${ROOT}/etc/spectranox/.spectranox-source-tripwire" ]]; then
  unlink "${ROOT}/etc/spectranox/.spectranox-source-tripwire"
fi

# --- what xinit runs: the activation screen on a bare X server --------------- #
cat > "${ROOT}/usr/local/lib/spectranox/activation-session" <<'EOF'
#!/bin/sh
# Runs as the only client of a bare X server (no window manager).
command -v xsetroot >/dev/null 2>&1 && xsetroot -solid '#00020e' -cursor_name left_ptr
command -v xset >/dev/null 2>&1 && xset s off -dpms 2>/dev/null
# In a VirtualBox machine: share the clipboard with the host, so a key copied on
# the host can be pasted here. Nothing else starts it before the desktop does.
# It leaves by itself when this X server closes.
if command -v VBoxClient >/dev/null 2>&1 && grep -qi virtualbox /sys/class/dmi/id/product_name 2>/dev/null; then
  VBoxClient --clipboard >/dev/null 2>&1 || true
fi
# X is up on the animation's console: the animation can go now. Its last frame
# stays on screen until the license screen draws over it.
if command -v plymouth >/dev/null 2>&1 && plymouth --ping 2>/dev/null; then
  plymouth quit --retain-splash 2>/dev/null || true
fi
# What the screen is for this time (spectranox-activate-screen says): the
# license, the account of an activated machine, or a forgotten password.
case "${SPECTRANOX_SCREEN_MODE:-}" in
  account) exec /usr/local/bin/spectranox-activation --account ;;
  recover) exec /usr/local/bin/spectranox-activation --recover ;;
esac
exec /usr/local/bin/spectranox-activation
EOF
chmod 0755 "${ROOT}/usr/local/lib/spectranox/activation-session"

# --- the gate: holds the desktop back until this machine is activated -------- #
cat > "${ROOT}/usr/local/bin/spectranox-activate-screen" <<'EOF'
#!/bin/sh
# Started after the boot animation and before the display manager.
# Leaves at once when there is nothing to ask: the machine is activated (or
# activation is switched off, or `spectranox-noactivate` is on the kernel
# command line), it has its user account, and no password reset was asked for.
G=/usr/local/bin/spectranox-guard
A=/usr/local/bin/spectranox-account
LOG=/var/log/spectranox-activation.log
# The log takes whatever the license screen and its X server print, also the text of a
# fault: only root may read it. It is made, or narrowed if an earlier start left it open
# to everyone, before the first line is written. (The mask is set for this one step only:
# files this script's programs make for every user keep their rights.)
( umask 077; : >>"$LOG" ) 2>/dev/null || true
chmod 600 "$LOG" 2>/dev/null || true
note() { echo "--- $(date -u +%FT%TZ) $*" >>"$LOG"; }

# Up to 6 seconds for a connection that is coming up. 0 when there is one.
wait_online() {
  i=0
  while [ "$i" -lt 6 ]; do
    case "$(nmcli -t -f STATE general 2>/dev/null || true)" in
      connected*) return 0 ;;
      connecting*) i=$((i + 1)); sleep 1 ;;
      *) return 1 ;;
    esac
  done
  return 1
}

# The user's account (e-mail, phone, password): what resets a forgotten system
# password. An image without the account command skips all of it, and none of
# it can hold the desktop back.
account_missing() {      # "ask": the account service decides; without it, only what this machine remembers
  [ -x "$A" ] || return 1
  grep -qs '"registered": true' /var/lib/spectranox/account/state.json && return 1
  if [ "${1:-}" != ask ]; then
    "$A" needed >/dev/null 2>&1
  elif command -v timeout >/dev/null 2>&1; then
    timeout 15 "$A" needed --ask >/dev/null 2>&1
  else
    "$A" needed --ask >/dev/null 2>&1
  fi
}
recover_asked() {        # `spectranox-recover` on the kernel command line: a forgotten password
  [ -x "$A" ] && grep -Eqs '(^|[[:space:]])spectranox-recover([[:space:]]|$)' /proc/cmdline
}
# The machine is activated: is anything else to ask before the desktop?
# "$1" = online when a connection is known to be up.
after_license() {
  if recover_asked; then
    MODE=recover
    note "a password reset was asked for (spectranox-recover)"
    return 0
  fi
  if [ "${1:-}" = online ]; then
    if account_missing ask; then MODE=account; fi
  elif account_missing && wait_online && account_missing ask; then
    MODE=account
  fi
  [ "$MODE" = account ] || exit 0
  note "this machine has no user account yet"
}

MODE=activate            # which page the screen opens with: activate, account or recover
# 0: the license screen must show. 1: it is not needed. Anything else: the question could not
# be asked (a part of Spectranox is missing or damaged). That is noted for root; what follows
# is as before: only 0 shows the screen.
needed=0
$G gate-needed || needed=$?
case "$needed" in
  0|1) ;;
  *) note "the license could not be checked on this computer (a part is missing or damaged)" ;;
esac
if [ "$needed" -eq 0 ]; then
  note "this machine is not activated"
  # A machine the license server already knows needs no license screen at all.
  # Ask the server quietly while the animation's last frame is still up, but only
  # over a connection that exists: with none, go straight to the screen (it asks
  # again by itself when a connection appears) instead of leaving the last frame
  # frozen.
  if wait_online; then
    note "online: asking the license server whether it knows this machine"
    if $G restore >>"$LOG" 2>&1; then after_license online; fi
  fi
else
  after_license
fi

switch_to_7() {
  # Never wait on it: a console that will not let go must not hang the start-up.
  command -v chvt >/dev/null 2>&1 || return 0
  if command -v timeout >/dev/null 2>&1; then timeout 3 chvt 7 2>/dev/null; else chvt 7 2>/dev/null; fi
  return 0
}

text_mode() {
  # The graphical screen cannot be shown: ask on a text console instead.
  if command -v plymouth >/dev/null 2>&1 && plymouth --ping 2>/dev/null; then plymouth quit 2>/dev/null; fi
  if command -v openvt >/dev/null 2>&1; then
    openvt -c 9 -s -w -f -- $G activate-tty
  else
    command -v chvt >/dev/null 2>&1 && chvt 9
    setsid sh -c "exec $G activate-tty </dev/tty9 >/dev/tty9 2>&1"
  fi
}

failures=0
while :; do
  if command -v xinit >/dev/null 2>&1 && [ "$failures" -lt 3 ]; then
    # Which console X takes. The kernel ignores every request to switch away
    # from a console that is frozen on a picture, which is exactly the state
    # the boot animation leaves behind: an X server told to use another console
    # then waits forever (found on a real boot). So X starts on the console the
    # animation is already on, and no switch is needed.
    VT=7
    if command -v plymouth >/dev/null 2>&1 && plymouth --ping 2>/dev/null; then
      active="$(cat /sys/class/tty/tty0/active 2>/dev/null || true)"
      case "$active" in tty[1-9]|tty[1-9][0-9]) VT="${active#tty}" ;; esac
      plymouth deactivate 2>/dev/null   # lets go of the screen, keeps its last frame up
    else
      $G console-text                   # no animation: make sure the console can switch
    fi
    case "$MODE" in
      activate) note "starting the license screen on console ${VT}" ;;
      *) note "starting the license screen on console ${VT} (${MODE} page)" ;;
    esac
    # Wipe what the console has written on it (kernel messages from the start-up):
    # it would show for a moment when the screen closes.
    printf '\033[2J\033[H' > "/dev/tty${VT}" 2>/dev/null || true
    SPECTRANOX_SCREEN_MODE="$MODE" \
      xinit /usr/local/lib/spectranox/activation-session -- :8 "vt${VT}" -nolisten tcp >>"$LOG" 2>&1
    failures=$((failures + 1))          # it only returns without activation when it failed
    # Straight to an empty console, where the display manager will start; then,
    # however X ended, make sure the console can switch at all.
    switch_to_7
    $G console-text
  elif [ "$MODE" = activate ]; then
    note "text-mode activation"
    text_mode
    failures=0
  fi
  if [ "$MODE" != activate ]; then
    # The account and password pages are offered once per start. Whatever came
    # of them, an activated machine goes on to its desktop.
    note "${MODE} page closed: handing over to the desktop"
    switch_to_7
    exit 0
  fi
  if $G is-activated || ! $G gate-needed; then
    note "activated: handing over to the desktop"
    switch_to_7                         # in case the first try was refused
    exit 0
  fi
  sleep 2
done
EOF
chmod 0755 "${ROOT}/usr/local/bin/spectranox-activate-screen"

# --- units ------------------------------------------------------------------- #
cat > "$SYSD/spectranox-guard-gate.service" <<'EOF'
[Unit]
Description=Spectranox start-up check
Before=display-manager.service spectranox-activation.service spectranox-guard-locked.service

[Service]
Type=oneshot
RemainAfterExit=yes
# Never touches the network; anything to report is queued for later.
ExecStart=/usr/local/bin/spectranox-guard boot --gate
SuccessExitStatus=0 1
TimeoutStartSec=90

[Install]
WantedBy=multi-user.target
EOF

cat > "$SYSD/spectranox-activation.service" <<'EOF'
[Unit]
Description=Spectranox license screen
# After the animation has played to its end; never after plymouth-quit-wait,
# which only finishes once a display manager has taken the animation down.
After=spectranox-guard-gate.service spectranox-plymouth-complete.service systemd-user-sessions.service dbus.service NetworkManager.service
Wants=NetworkManager.service
Before=display-manager.service
ConditionPathExists=!/run/spectranox-guard-locked

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/spectranox-activate-screen
TimeoutStartSec=infinity

[Install]
WantedBy=graphical.target
EOF

cat > "$SYSD/spectranox-guard-locked.service" <<'EOF'
[Unit]
Description=Spectranox start-up notice
ConditionPathExists=/run/spectranox-guard-locked
After=spectranox-guard-gate.service spectranox-plymouth-complete.service

[Service]
Type=oneshot
ExecStart=/usr/local/bin/spectranox-guard lock-notice

[Install]
WantedBy=multi-user.target
EOF

cat > "$SYSD/spectranox-regate.service" <<'EOF'
[Unit]
Description=Spectranox license screen (again)

[Service]
Type=oneshot
TimeoutStartSec=infinity
ExecStart=/bin/systemctl stop display-manager.service
ExecStart=/bin/systemctl restart spectranox-activation.service
ExecStart=/bin/systemctl start display-manager.service
EOF

# The display manager waits for the gate and stays down while access is locked.
# Written for the alias and for the unit it points to, so it applies either way.
DM_DROPIN='[Unit]
ConditionPathExists=!/run/spectranox-guard-locked
After=spectranox-guard-gate.service spectranox-activation.service
'
printf '%s' "$DM_DROPIN" > "$SYSD/display-manager.service.d/10-spectranox-guard.conf"

# The text consoles wait as well. A live system logs its user in on the first
# console by itself; without this that shell would be there, one key press
# away, while the license screen is still asking for a key.
for unit in getty@.service autovt@.service; do
  install -d "$SYSD/${unit}.d"
  cat > "$SYSD/${unit}.d/10-spectranox-guard.conf" <<'EOF'
[Unit]
After=spectranox-activation.service
EOF
done
DM_UNIT=""
if [[ -L "$SYSD/display-manager.service" ]]; then
  DM_UNIT="$(basename "$(readlink "$SYSD/display-manager.service")")"
fi
if [[ -n "$DM_UNIT" && "$DM_UNIT" == *.service && "$DM_UNIT" != "display-manager.service" ]]; then
  install -d "$SYSD/${DM_UNIT}.d"
  printf '%s' "$DM_DROPIN" > "$SYSD/${DM_UNIT}.d/10-spectranox-guard.conf"
fi

# When the network comes up: deliver what is queued and re-check the license.
# Each of the three units below has its own name, so that root can tell them apart.
cat > "$SYSD/spectranox-guard-online.service" <<'EOF'
[Unit]
Description=Spectranox check after connecting
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/spectranox-guard recheck

[Install]
WantedBy=multi-user.target
EOF

cat > "$SYSD/spectranox-guard-flush.service" <<'EOF'
[Unit]
Description=Spectranox regular background check

[Service]
Type=oneshot
ExecStart=/usr/local/bin/spectranox-guard recheck
EOF

cat > "$SYSD/spectranox-guard-flush.timer" <<'EOF'
[Unit]
Description=Spectranox background check timer

[Timer]
OnBootSec=2min
OnUnitActiveSec=30min

[Install]
WantedBy=timers.target
EOF

cat > "${ROOT}/etc/NetworkManager/dispatcher.d/90-spectranox-guard" <<'EOF'
#!/bin/sh
# A connection came up: send queued Spectranox Guard reports, re-check the license.
case "$2" in
  up|vpn-up|connectivity-change|dhcp4-change|dhcp6-change)
    /usr/local/bin/spectranox-guard recheck >/dev/null 2>&1 &
    ;;
esac
exit 0
EOF
chmod 0755 "${ROOT}/etc/NetworkManager/dispatcher.d/90-spectranox-guard"

cat > "$SYSD/spectranox-update.service" <<'EOF'
[Unit]
Description=Spectranox update check
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/spectranox-update apply
# 75 = the update service could not be reached (no network). That is not a failure of
# the machine: without this line every start without a network left a failed unit.
# 76 = the update service answered, but not with an update list. That is a fault on the
# vendor's side, not of this machine: the vendor gets a report, and the timer asks again.
# These are UNIT_SUCCESS_EXIT_CODES of the command; a test keeps the two lists the same.
SuccessExitStatus=75 76
EOF

cat > "$SYSD/spectranox-update.timer" <<'EOF'
[Unit]
Description=Spectranox update check

[Timer]
OnBootSec=3min
OnUnitActiveSec=12h

[Install]
WantedBy=timers.target
EOF

# --- enable ------------------------------------------------------------------ #
# Links left by an earlier layout of these units.
for stale in "$SYSD/graphical.target.wants/spectranox-guard-gate.service" \
             "$SYSD/network-online.target.wants/spectranox-guard-online.service"; do
  if [[ -L "$stale" ]]; then unlink "$stale"; fi
done
ln -sf ../spectranox-guard-gate.service   "$SYSD/multi-user.target.wants/spectranox-guard-gate.service"
ln -sf ../spectranox-guard-locked.service "$SYSD/multi-user.target.wants/spectranox-guard-locked.service"
ln -sf ../spectranox-guard-online.service "$SYSD/multi-user.target.wants/spectranox-guard-online.service"
ln -sf ../spectranox-activation.service   "$SYSD/graphical.target.wants/spectranox-activation.service"
ln -sf ../spectranox-guard-flush.timer    "$SYSD/timers.target.wants/spectranox-guard-flush.timer"
ln -sf ../spectranox-update.timer         "$SYSD/timers.target.wants/spectranox-update.timer"

# --- the control layer (AI settings, remote control plane, target policy) ------ #
# Part of every guarded image; it must be in place before the manifest is signed.
bash <(sed 's/\r$//' "$LB_DIR/scripts/apply-control.sh") "${ROOT:-/}" "$LLM_DIR" "$LB_DIR"

echo "  [guard] installed (display manager unit: ${DM_UNIT:-display-manager.service})"
