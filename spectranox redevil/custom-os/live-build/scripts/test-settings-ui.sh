#!/usr/bin/env bash
set -uo pipefail

# =============================================================================
# Pictures of the Spectranox Settings app and the notice toast, drawn by the
# real OS image: an overlay of the ISO's squashfs (nothing is written to the
# ISO), with the image's own XFCE session on a virtual display.
#
#   test-settings-ui.sh open [ISO]            overlay of the ISO at /lb-work/aiset/ui/root
#   test-settings-ui.sh install               put the current tree's guard, control
#                                             layer and shell into the overlay
#   test-settings-ui.sh start [WxH]           start the XFCE session (default 1672x941)
#   test-settings-ui.sh run 'command'         run a command inside the session
#   test-settings-ui.sh app PAGE SCENARIO [more arguments]
#                                             start the Settings app in demo mode
#                                             (PAGE license shows the three plans under the
#                                             license, no server needed; PAGE plans opens the
#                                             same page with the plans at the top. SCENARIO
#                                             expired is a license that has run out.
#                                             PLANS_STATE=not_available|offline|server_problem
#                                             in front of the command shows the page as it is
#                                             when the website gives no plans, PLANS_STATE=loading
#                                             while the plans are on their way.
#                                             PAGE cover shows the Cover page; COVER_STATE=
#                                             off|covered|locked|stale in front of the command
#                                             chooses its state, with nothing switched on.
#                                             PAGE privacy has the Remote control section;
#                                             REMOTE_STATE=off|on|connecting|account|license|
#                                             unreachable|no_access|unavailable chooses its state)
#   test-settings-ui.sh shot OUT.png          picture of the whole screen
#   test-settings-ui.sh quit-app              close the Settings app
#   test-settings-ui.sh root 'command'        run a command as root in the overlay
#   test-settings-ui.sh stop                  stop the session
#   test-settings-ui.sh close                 unmount and delete the overlay
#
# Run inside the privileged kali-builder container. It keeps to itself: its own
# folder (/lb-work/aiset/ui) and its own display (:91). The license-screen and
# home-screen tests use /lb-work/screen-test and displays :77 and :78.
#
# The ISO is only read. While the overlay is open a watcher closes it at once if
# an ISO job starts (unsquashfs / mksquashfs), so a bake never finds the image busy.
# =============================================================================

CMD="${1:?open|install|start|run|app|shot|quit-app|root|stop|close}"
BASE="/lb-work/aiset/ui"
ROOT="${BASE}/root"
STATE="${BASE}/state"
DISP=":91"
USER_NAME="spectranox"
SCRIPTS="/workspace/live-build/scripts"

iso_job_running() {
  # A process that has ended but was never collected keeps its name in /proc for as
  # long as the container runs (its PID 1 is "sleep infinity" and collects nothing).
  # Only a process that still has a program is a running job: readlink of its exe
  # fails for an ended one.
  local comm
  for comm in /proc/[0-9]*/comm; do
    case "$(cat "$comm" 2>/dev/null)" in
      mksquashfs|unsquashfs) readlink "${comm%/comm}/exe" >/dev/null 2>&1 && return 0 ;;
    esac
  done
  return 1
}

need_root() {
  mountpoint -q "$ROOT" || { echo "ERROR: no overlay. Run: test-settings-ui.sh open" >&2; exit 1; }
}

mount_all() {
  mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc"
  mountpoint -q "$ROOT/sys" || mount -t sysfs sys "$ROOT/sys"
  mountpoint -q "$ROOT/dev" || mount --bind /dev "$ROOT/dev"
  mountpoint -q "$ROOT/dev/pts" || mount -t devpts devpts "$ROOT/dev/pts"
  mountpoint -q "$ROOT/dev/shm" || mount -t tmpfs tmpfs "$ROOT/dev/shm"
  mountpoint -q "$ROOT/tmp" || mount -t tmpfs tmpfs "$ROOT/tmp"
  mountpoint -q "$ROOT/run" || mount -t tmpfs tmpfs "$ROOT/run"
  mkdir -p "$ROOT/run/dbus" "$ROOT/run/user/1000"
  chroot "$ROOT" chown 1000:1000 /run/user/1000 2>/dev/null || true
  chmod 700 "$ROOT/run/user/1000"
}

in_session() {
  chroot "$ROOT" su - "$USER_NAME" -s /bin/bash -c \
    "export DISPLAY=$DISP XDG_RUNTIME_DIR=/run/user/1000; [ -f /tmp/aiset-dbus ] && . /tmp/aiset-dbus; $1"
}

stop_session() {
  # Every process whose root is this overlay belongs to this test.
  local proc _try
  for _try in 1 2 3; do
    for proc in /proc/[0-9]*; do
      if [ "$(readlink "$proc/root" 2>/dev/null)" = "$ROOT" ]; then kill -9 "${proc#/proc/}" 2>/dev/null; fi
    done
    sleep 1
  done
}

unmount_all() {
  # Deepest mount points first.
  local m
  grep " ${BASE}/" /proc/mounts | awk '{print $2}' | sort -r | while read -r m; do
    umount "$m" 2>/dev/null || umount -l "$m" 2>/dev/null
  done
}

close_all() {
  if [ -f "$STATE/watch.pid" ]; then
    local w; w="$(cat "$STATE/watch.pid" 2>/dev/null)"
    [ -n "$w" ] && [ "$w" != "$$" ] && kill "$w" 2>/dev/null
  fi
  mountpoint -q "$ROOT" && stop_session
  unmount_all
  if grep -q " ${BASE}/" /proc/mounts; then
    echo "ERROR: something under $BASE is still mounted" >&2
    return 1
  fi
  find "$BASE" -xdev -mindepth 1 -delete 2>/dev/null
  rmdir "$BASE" 2>/dev/null
  rmdir /lb-work/aiset 2>/dev/null
  command -v fstrim >/dev/null && fstrim /lb-work 2>/dev/null
  return 0
}

case "$CMD" in
  open)
    ISO="${2:-/build/output/spectranox-1.0-amd64.iso}"
    [ -f "$ISO" ] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }
    if iso_job_running; then echo "ERROR: an ISO job is running; not opening the image" >&2; exit 1; fi
    mkdir -p "$BASE"/{iso,sq,up,wk,root,state}
    if mountpoint -q "$ROOT"; then echo "ROOT=$ROOT (already open)"; exit 0; fi
    mountpoint -q "$BASE/iso" || mount -o loop,ro "$ISO" "$BASE/iso" || exit 1
    if ! mountpoint -q "$BASE/sq"; then
      if command -v squashfuse >/dev/null; then squashfuse "$BASE/iso/live/filesystem.squashfs" "$BASE/sq" || exit 1
      else mount -t squashfs -o loop,ro "$BASE/iso/live/filesystem.squashfs" "$BASE/sq" || exit 1; fi
    fi
    mount -t overlay overlay -o "lowerdir=$BASE/sq,upperdir=$BASE/up,workdir=$BASE/wk" "$ROOT" || exit 1
    # Let go of the image the moment an ISO job starts.
    nohup bash -c "
      while mountpoint -q '$ROOT'; do
        for c in /proc/[0-9]*/comm; do
          case \"\$(cat \"\$c\" 2>/dev/null)\" in mksquashfs|unsquashfs)
            readlink \"\${c%/comm}/exe\" >/dev/null 2>&1 || continue
            echo \"\$(date -u +%FT%TZ) ISO job seen: closing the overlay\" >> /lb-work/aiset-ui-watch.log
            bash '$SCRIPTS/test-settings-ui.sh' close >> /lb-work/aiset-ui-watch.log 2>&1
            exit 0 ;;
          esac
        done
        sleep 4
      done" >/dev/null 2>&1 &
    echo "$!" > "$STATE/watch.pid"
    echo "ROOT=$ROOT"
    ;;

  install)
    need_root
    # What a real build does, in the same order: guard (which installs the
    # control layer too), then the home screen. The manifest is not signed here.
    bash <(sed 's/\r$//' "$SCRIPTS/apply-guard.sh") "$ROOT" /workspace/llm /workspace/live-build || exit 1
    if [ -f "$SCRIPTS/apply-control.sh" ] && ! grep -q "apply-control.sh" "$SCRIPTS/apply-guard.sh"; then
      bash <(sed 's/\r$//' "$SCRIPTS/apply-control.sh") "$ROOT" /workspace/llm /workspace/live-build || exit 1
    fi
    bash <(sed 's/\r$//' "$SCRIPTS/apply-home-ui.sh") "$ROOT" /workspace/live-build/home-ui || exit 1
    # The test must never reach an outside address.
    python3 - "$ROOT/etc/spectranox/guard.json" <<'BLANK'
import json, sys
path = sys.argv[1]
cfg = json.load(open(path, encoding="utf-8"))
cfg.update(firebase_db_url="", update_url="", site_url="", auto_update=False, require_activation=False)
json.dump(cfg, open(path, "w", encoding="utf-8"), indent=2)
BLANK
    echo "installed into $ROOT"
    ;;

  start)
    need_root
    SIZE="${2:-1672x941}"
    mount_all
    if ! chroot "$ROOT" id "$USER_NAME" >/dev/null 2>&1; then
      chroot "$ROOT" useradd -m -u 1000 -s /bin/bash "$USER_NAME"
    fi
    stop_session
    rm -f "$ROOT/tmp/.X91-lock" "$ROOT/tmp/aiset-dbus"
    chroot "$ROOT" su - "$USER_NAME" -s /bin/bash -c "
      export XDG_RUNTIME_DIR=/run/user/1000
      nohup Xvfb $DISP -screen 0 ${SIZE}x24 -nolisten tcp +extension Composite +extension RENDER >/tmp/xvfb.log 2>&1 &
      sleep 2
      export DISPLAY=$DISP
      dbus-daemon --session --fork --print-address > /tmp/dbus-addr
      echo \"export DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus-addr)\" > /tmp/aiset-dbus
      . /tmp/aiset-dbus
      nohup startxfce4 >/tmp/xfce.log 2>&1 &
    "
    sleep "${SETTINGS_UI_WAIT:-14}"
    ;;

  run)
    need_root
    in_session "${2:?command}"
    ;;

  root)
    need_root
    chroot "$ROOT" /bin/bash -c "${2:?command}"
    ;;

  app)
    need_root
    PAGE="${2:?page}"; SCENARIO="${3:?scenario}"; shift 3
    # Two calls on purpose: the pattern must not appear in the command line of the
    # shell that runs pkill, or pkill would end that shell too.
    in_session "pkill -u $USER_NAME -f 'spectranox-setting[s]' 2>/dev/null; true"
    sleep 0.5
    case "${PLANS_STATE:-}" in ""|offline|server_problem|not_available|loading) ;; *)
      echo "ERROR: PLANS_STATE must be offline, server_problem, not_available or loading" >&2; exit 2 ;; esac
    case "${COVER_STATE:-}" in ""|off|covered|locked|stale) ;; *)
      echo "ERROR: COVER_STATE must be off, covered, locked or stale" >&2; exit 2 ;; esac
    case "${REMOTE_STATE:-}" in ""|off|on|connecting|account|license|unreachable|no_access|unavailable) ;; *)
      echo "ERROR: REMOTE_STATE is not one of the states of the stand-in" >&2; exit 2 ;; esac
    in_session "SPECTRANOX_COVER_STATE='${COVER_STATE:-}' SPECTRANOX_REMOTE_STATE='${REMOTE_STATE:-}' SPECTRANOX_PLANS_STATE='${PLANS_STATE:-}' SPECTRANOX_SETTINGS_DEMO='$SCENARIO' nohup python3 /usr/local/lib/spectranox/spectranox-settings.py \
      --page '$PAGE' --demo '$SCENARIO' $* >/tmp/settings.log 2>&1 &"
    sleep "${SETTINGS_APP_WAIT:-4}"
    ;;

  quit-app)
    need_root
    in_session "pkill -u $USER_NAME -f 'spectranox-setting[s]' 2>/dev/null; true"
    ;;

  shot)
    need_root
    OUT="${2:?output png}"
    in_session "import -window root /tmp/shot.png" && cp "$ROOT/tmp/shot.png" "$OUT" && echo "saved $OUT"
    ;;

  stop)
    mountpoint -q "$ROOT" && stop_session
    ;;

  close)
    close_all && echo "closed"
    ;;

  *)
    echo "unknown command: $CMD" >&2
    exit 2
    ;;
esac
