#!/usr/bin/env bash
set -uo pipefail

# =============================================================================
# Off-screen test of the Spectranox home screen: boots the real XFCE session of
# an unpacked (or overlay-mounted) OS rootfs inside Xvfb and saves a screenshot.
#
#   test-home-ui.sh start ROOT [WIDTHxHEIGHT]   start (or restart) the session
#   test-home-ui.sh shot  ROOT OUT.png          screenshot the whole screen
#   test-home-ui.sh run   ROOT 'command'        run a command inside the session
#   test-home-ui.sh stop  ROOT                  stop the session
#   test-home-ui.sh demo  ROOT                  restart only the home screen with the fixed
#                                               values of the reference picture (17:42, Monday)
#   test-home-ui.sh lights ROOT [cover=covered|locked|stale|off|none] [remote=on|waiting|off]
#                                               set what the top bar's two lights read, inside
#                                               the test system only (its own /run); the shell
#                                               shows it within 5 seconds
#
# Run inside the privileged kali-builder container.
# =============================================================================

CMD="${1:?start|shot|run|stop|demo|lights}"
ROOT="${2:?rootfs path}"
DISP=":77"
USER_NAME="spectranox"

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
    "export DISPLAY=$DISP XDG_RUNTIME_DIR=/run/user/1000; [ -f /tmp/home-ui-dbus ] && . /tmp/home-ui-dbus; $1"
}

stop_session() {
  # every process that lives inside this rootfs belongs to the test session
  for _try in 1 2 3; do
    for proc in /proc/[0-9]*; do
      if [ "$(readlink "$proc/root" 2>/dev/null)" = "$ROOT" ]; then kill -9 "${proc#/proc/}" 2>/dev/null; fi
    done
    sleep 1
  done
}

case "$CMD" in
  start)
    SIZE="${3:-1672x941}"
    mount_all
    if ! chroot "$ROOT" id "$USER_NAME" >/dev/null 2>&1; then
      chroot "$ROOT" useradd -m -u 1000 -s /bin/bash "$USER_NAME"
    fi
    stop_session
    rm -f "$ROOT/tmp/.X77-lock" "$ROOT/tmp/home-ui-dbus"
    chroot "$ROOT" su - "$USER_NAME" -s /bin/bash -c "
      export XDG_RUNTIME_DIR=/run/user/1000
      nohup Xvfb $DISP -screen 0 ${SIZE}x24 -nolisten tcp +extension Composite +extension RENDER >/tmp/xvfb.log 2>&1 &
      sleep 2
      export DISPLAY=$DISP
      dbus-daemon --session --fork --print-address > /tmp/dbus-addr
      echo \"export DBUS_SESSION_BUS_ADDRESS=\$(cat /tmp/dbus-addr)\" > /tmp/home-ui-dbus
      . /tmp/home-ui-dbus
      nohup startxfce4 >/tmp/xfce.log 2>&1 &
    "
    sleep "${HOME_UI_WAIT:-14}"
    ;;
  shot)
    OUT="${3:?output png}"
    in_session "import -window root /tmp/shot.png" && cp "$ROOT/tmp/shot.png" "$OUT"
    ;;
  run)
    in_session "${3:?command}"
    ;;
  stop)
    stop_session
    ;;
  demo)
    # the patterns are anchored at the start, so they never match the shell that runs them
    in_session "pkill -f '^/bin/sh /usr/local/bin/spectranox-shell'; sleep 0.5; pkill -f '^python3 /usr/local/share/spectranox-shell/shell.py'; sleep 1.5; SPECTRANOX_SHELL_DEMO=1 nohup python3 /usr/local/share/spectranox-shell/shell.py >/tmp/home-ui-demo.log 2>&1 & sleep ${HOME_UI_DEMO_WAIT:-7}"
    ;;
  lights)
    # Stand-in state files for pictures. Never on a running system: its real cover state is not ours to write.
    REAL="$(readlink -f "$ROOT")"
    if [ -z "$REAL" ] || [ "$REAL" = "/" ] || ! mountpoint -q "$REAL/run"; then
      echo "[test-home-ui] lights: '$ROOT' is not a started test system (see 'start'); nothing written" >&2
      exit 2
    fi
    COVER_FILE="$REAL/run/spectranox/opsec-indicator.json"
    REMOTE_FILE="$REAL/run/user/1000/spectranox/remote-link.json"
    NOW="$(date +%s)"
    shift 2
    for arg in "$@"; do
      case "$arg" in
        cover=covered|cover=locked|cover=stale|cover=off)
          mkdir -p "$REAL/run/spectranox"
          chmod 755 "$REAL/run/spectranox"
          STATE="${arg#cover=}"; CHECKED="$NOW"
          [ "$STATE" = stale ] && { STATE=covered; CHECKED=$((NOW - 3600)); }
          [ "$STATE" = off ] && STATE=exposed
          printf '{"state": "%s", "mode": "tor", "checked": %s}\n' "$STATE" "$CHECKED" > "$COVER_FILE.tmp"
          chmod 644 "$COVER_FILE.tmp"
          mv "$COVER_FILE.tmp" "$COVER_FILE"
          ;;
        cover=none)
          rm -f "$COVER_FILE"
          rm -f "$REAL/home/$USER_NAME/.local/state/spectranox/cover-light-seen"
          ;;
        remote=on|remote=waiting)
          mkdir -p "$(dirname "$REMOTE_FILE")"
          ONLINE=true; [ "$arg" = remote=waiting ] && ONLINE=false
          printf '{"on": true, "online": %s, "updated": %s}\n' "$ONLINE" "$NOW" > "$REMOTE_FILE.tmp"
          chmod 600 "$REMOTE_FILE.tmp"
          mv "$REMOTE_FILE.tmp" "$REMOTE_FILE"
          chroot "$REAL" chown -R 1000:1000 /run/user/1000/spectranox
          ;;
        remote=off)
          rm -f "$REMOTE_FILE"
          ;;
        *)
          echo "[test-home-ui] lights: '$arg' is not one of cover=covered|locked|stale|off|none, remote=on|waiting|off" >&2
          exit 2
          ;;
      esac
    done
    ;;
esac
