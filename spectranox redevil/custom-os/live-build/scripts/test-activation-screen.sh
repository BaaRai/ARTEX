#!/usr/bin/env bash
set -uo pipefail

# =============================================================================
# Off-screen test of the Spectranox activation screen. Runs the real screen from
# an overlay-mounted OS root on a bare X server (no window manager, as at boot),
# against a local stand-in for the license server, and saves screenshots.
#
#   test-activation-screen.sh open [ISO]             makes ROOT: a throwaway overlay of the ISO's system
#   test-activation-screen.sh setup ROOT             mounts + current sources into ROOT
#   test-activation-screen.sh start ROOT [WxH] [offline] [ENV=VALUE ...]
#   test-activation-screen.sh shot  OUT.png
#   test-activation-screen.sh do    ROOT 'xdotool ...'    drive it (keys, clicks)
#   test-activation-screen.sh ctl   '{"delay":3}'         change what the server answers
#   test-activation-screen.sh dump                         what the screen sent to the server
#   test-activation-screen.sh stop  ROOT
#   test-activation-screen.sh close                  stops everything and removes the overlay
#
# Run inside the privileged kali-builder container. ROOT is an overlay over the
# ISO's squashfs (squashfuse + overlay), never the image itself: `open` makes it
# at /lb-work/screen-test/root and `close` removes it again. Nothing is written
# to the ISO.
# =============================================================================

CMD="${1:?open|setup|start|shot|do|ctl|dump|stop|close}"
BASE="/lb-work/screen-test"
DISP=":78"
PORT=18080
STATE="${BASE}/state"
CTL="${STATE}/control.json"
mkdir -p "$STATE"

kill_pidfile() {
  local f="$1"
  [[ -f "$f" ]] || return 0
  local pid; pid="$(cat "$f" 2>/dev/null)"
  [[ -n "$pid" ]] && kill "$pid" 2>/dev/null
  : > "$f"
}

case "$CMD" in
  open)
    ISO="${2:-/build/output/spectranox-1.0-amd64.iso}"
    [[ -f "$ISO" ]] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }
    mkdir -p "$BASE"/{iso,sq,up,wk,root}
    mountpoint -q "$BASE/root" && { echo "ROOT=$BASE/root (already open)"; exit 0; }
    mountpoint -q "$BASE/iso" || mount -o loop,ro "$ISO" "$BASE/iso"
    if ! mountpoint -q "$BASE/sq"; then
      if command -v squashfuse >/dev/null; then squashfuse "$BASE/iso/live/filesystem.squashfs" "$BASE/sq"
      else mount -t squashfs -o loop,ro "$BASE/iso/live/filesystem.squashfs" "$BASE/sq"; fi
    fi
    mount -t overlay overlay -o "lowerdir=$BASE/sq,upperdir=$BASE/up,workdir=$BASE/wk" "$BASE/root"
    echo "ROOT=$BASE/root"
    ;;
  close)
    bash "$0" stop "$BASE/root" >/dev/null 2>&1
    for m in "$BASE/root/tmp/.X11-unix" "$BASE/root/dev" "$BASE/root/sys" "$BASE/root/proc" "$BASE/root" "$BASE/sq" "$BASE/iso"; do
      mountpoint -q "$m" 2>/dev/null && { umount "$m" 2>/dev/null || umount -l "$m"; }
    done
    if grep -q " $BASE/" /proc/mounts; then echo "ERROR: something under $BASE is still mounted" >&2; exit 1; fi
    find "$BASE" -xdev -mindepth 1 -delete 2>/dev/null; rmdir "$BASE" 2>/dev/null
    command -v fstrim >/dev/null && fstrim /lb-work 2>/dev/null
    echo "closed"
    ;;
  setup)
    ROOT="${2:?rootfs path}"
    mountpoint -q "$ROOT/proc" || mount -t proc proc "$ROOT/proc"
    mountpoint -q "$ROOT/sys" || mount -t sysfs sys "$ROOT/sys"
    mountpoint -q "$ROOT/dev" || mount --bind /dev "$ROOT/dev"
    mkdir -p "$ROOT/tmp/.X11-unix" /tmp/.X11-unix
    mountpoint -q "$ROOT/tmp/.X11-unix" || mount --bind /tmp/.X11-unix "$ROOT/tmp/.X11-unix"
    install -d "$ROOT/usr/local/lib/spectranox" "$ROOT/etc/spectranox" "$ROOT/opt/spx-test"
    sed 's/\r$//' /workspace/llm/spectranox_guard.py > "$ROOT/usr/local/lib/spectranox/spectranox_guard.py"
    sed 's/\r$//' /workspace/live-build/home-ui/spectranox-activation.py \
      > "$ROOT/usr/local/lib/spectranox/spectranox-activation.py"
    # The plans pages of the screen: the plans library and the addresses it asks. Point the screen
    # at a stand-in with SPECTRANOX_PLANS_API=http://127.0.0.1:PORT/... as an ENV=VALUE of `start`.
    for lib in spectranox_plans.py spectranox_control.py; do
      [[ -f "/workspace/llm/$lib" ]] && sed 's/\r$//' "/workspace/llm/$lib" > "$ROOT/usr/local/lib/spectranox/$lib"
    done
    # The shipped settings, minus every outside address the screen could probe:
    # a test talks to the stand-in server on this machine and to nothing else.
    python3 - /workspace/live-build/security/guard.json "$ROOT/etc/spectranox/guard.json" <<'CFG'
import json, sys
cfg = json.load(open(sys.argv[1], encoding="utf-8"))
cfg.update(update_url="", site_url="", auto_update=False)
json.dump(cfg, open(sys.argv[2], "w", encoding="utf-8"), indent=2)
CFG
    install -d "$ROOT/usr/local/share/spectranox-activation"
    cp /workspace/live-build/home-ui/activation/*.png "$ROOT/usr/local/share/spectranox-activation/"
    # A stand-in for nmcli so the Wi-Fi chooser can be shown without a radio.
    cat > "$ROOT/opt/spx-test/nmcli" <<'EOF'
#!/bin/sh
case "$*" in
  *"DEVICE,TYPE,STATE device"*) printf 'eth0:ethernet:unavailable\nwlan0:wifi:disconnected\nlo:loopback:unmanaged\n' ;;
  *"wifi list"*) sleep 1; printf ' :Campus-Guest:82:--\n :Lab\\: Network 5G:71:WPA2\n :Office-5G:64:WPA2 WPA3\n :Hostel_Block_C:47:WPA2\n :JioFiber-2291:33:WPA2\n :AndroidAP:21:WPA2\n' ;;
  *"wifi connect"*) sleep 2
     case "$*" in *"password rightpass1"*|*"connect Campus-Guest") echo "Device 'wlan0' successfully activated." ;;
                  *) echo "Error: Connection activation failed: Secrets were required, but not provided." >&2; exit 4 ;; esac ;;
esac
EOF
    chmod 0755 "$ROOT/opt/spx-test/nmcli"
    echo "setup done"
    ;;
  start)
    ROOT="${2:?rootfs path}"; SIZE="${3:-1920x1080}"; MODE="${4:-online}"
    EXTRA=("${@:5}")
    bash "$0" stop "$ROOT" >/dev/null 2>&1
    [[ -f "$CTL" ]] || echo '{}' > "$CTL"
    nohup Xvfb "$DISP" -screen 0 "${SIZE}x24" -nolisten tcp >"${STATE}/xvfb.log" 2>&1 &
    echo $! > "${STATE}/xvfb.pid"
    nohup python3 /workspace/live-build/scripts/mock-license-server.py "$PORT" "$CTL" >"${STATE}/mock.log" 2>&1 &
    echo $! > "${STATE}/mock.pid"
    sleep 2
    mkdir -p "$ROOT/tmp/spx-var" "$ROOT/tmp/spx-run"
    # A fresh machine each time, unless KEEP_ID=1 keeps the same device id (and only that).
    if [[ "${KEEP_ID:-0}" == "1" ]]; then
      find "$ROOT/tmp/spx-var" "$ROOT/tmp/spx-run" -type f ! -name machine-id -delete 2>/dev/null
    else
      find "$ROOT/tmp/spx-var" "$ROOT/tmp/spx-run" -type f -delete 2>/dev/null
    fi
    : > "${STATE}/app.exit"
    RUNNER=(chroot "$ROOT")
    [[ "$MODE" == "offline" ]] && RUNNER=(unshare -n chroot "$ROOT")
    nohup "${RUNNER[@]}" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root DISPLAY="$DISP" NO_AT_BRIDGE=1 \
      SPECTRANOX_FIREBASE_URL="http://127.0.0.1:${PORT}" \
      SPECTRANOX_GUARD_VAR=/tmp/spx-var SPECTRANOX_GUARD_RUN=/tmp/spx-run \
      SPECTRANOX_NMCLI=/opt/spx-test/nmcli "${EXTRA[@]}" \
      sh -c 'python3 /usr/local/lib/spectranox/spectranox-activation.py; echo "exit=$?" > /tmp/spx-run/app.exit' \
      >"${STATE}/app.log" 2>&1 &
    echo $! > "${STATE}/app.pid"
    sleep "${ACTIVATION_WAIT:-3}"
    ;;
  shot)
    import -display "$DISP" -window root "${2:?output png}"
    ;;
  do)
    ROOT="${2:?rootfs path}"
    chroot "$ROOT" env DISPLAY="$DISP" HOME=/root sh -c "${3:?xdotool command}"
    ;;
  ctl)
    echo "${2:?json}" > "$CTL"
    ;;
  dump)
    python3 - "$PORT" <<'PY'
import json, sys, urllib.request
print(json.dumps(json.load(urllib.request.urlopen(f"http://127.0.0.1:{sys.argv[1]}/__dump")), indent=1))
PY
    ;;
  stop)
    kill_pidfile "${STATE}/app.pid"
    # the screen runs inside the chroot: end anything still living in that root
    ROOT="${2:-}"
    if [[ -n "$ROOT" ]]; then
      for proc in /proc/[0-9]*; do
        if [[ "$(readlink "$proc/root" 2>/dev/null)" == "$ROOT" ]]; then kill "${proc#/proc/}" 2>/dev/null; fi
      done
    fi
    kill_pidfile "${STATE}/mock.pid"
    kill_pidfile "${STATE}/xvfb.pid"
    sleep 1
    ;;
esac
