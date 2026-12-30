#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Install the unit that lets the Spectranox loading animation play to its end
# (ring -> shield -> SPECTRANOX SECURITY OS -> 100% SYSTEM READY) before LightDM
# ends Plymouth. It waits only for what is left of the animation, and not at all
# on nosplash / text / recovery boots or when the start took longer than it.
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"
[[ -z "$ROOT" ]] && ROOT=""

mkdir -p \
  "${ROOT}/usr/local/libexec" \
  "${ROOT}/etc/systemd/system/lightdm.service.d" \
  "${ROOT}/etc/systemd/system/plymouth-quit.service.d" \
  "${ROOT}/etc/systemd/system/graphical.target.wants"

cat > "${ROOT}/usr/local/libexec/spectranox-plymouth-wait.sh" <<'EOF'
#!/usr/bin/env bash
set -u

# The loading animation runs on a clock of its own and is over 12 seconds after it
# began (spectranox.script). This keeps the login screen back for whatever is left
# of that, and not a moment longer: a start that took longer than the animation is
# not held up at all. (The animation's clock stands still while a disk password is
# asked; that happens long before this runs.)
ANIM_SECS="${SPECTRANOX_ANIM_SECS:-13.0}"   # 12 s of animation + up to 1 s before plymouthd shows its first picture
HOLD_SECS="${SPECTRANOX_HOLD_SECS:-0.8}"    # the finished picture stays this long before the login screen
UNKNOWN_SECS="6.0"                          # waited when the start time of plymouthd cannot be read
PID_FILE="${SPECTRANOX_PLYMOUTH_PID_FILE:-/run/plymouth/pid}"

# Nothing to wait for without a splash (nosplash, text mode, recovery)
command -v plymouth >/dev/null 2>&1 || exit 0
plymouth --ping >/dev/null 2>&1 || exit 0

LEFT="$UNKNOWN_SECS"
if [[ -r "$PID_FILE" ]]; then
  PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [[ -n "$PID" && -r "/proc/${PID}/stat" ]]; then
    CLK_TCK="$(getconf CLK_TCK 2>/dev/null || echo 100)"
    START_TICKS="$(sed 's/^.*) //' "/proc/${PID}/stat" 2>/dev/null | awk '{print $20}' || true)"
    UP_NOW="$(awk '{print $1}' /proc/uptime 2>/dev/null || echo 0)"
    if [[ "$START_TICKS" =~ ^[0-9]+$ ]]; then
      LEFT="$(awk -v up="$UP_NOW" -v st="$START_TICKS" -v hz="$CLK_TCK" -v anim="$ANIM_SECS" \
        'BEGIN { left = anim - (up - (st / hz)); if (left < 0) left = 0; if (left > anim) left = anim; printf "%.1f", left }')"
    fi
  fi
fi

# The animation ended some time ago: its last picture has been on screen, go on.
[[ "$LEFT" == "0.0" ]] && exit 0

STEPS="$(awk -v left="$LEFT" 'BEGIN { printf "%d", (left / 0.2) + 1 }')"
while (( STEPS > 0 )); do
  plymouth --ping >/dev/null 2>&1 || exit 0
  sleep 0.2
  STEPS=$((STEPS - 1))
done
plymouth --ping >/dev/null 2>&1 && sleep "$HOLD_SECS" || true
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-plymouth-wait.sh"

cat > "${ROOT}/etc/systemd/system/spectranox-plymouth-complete.service" <<'EOF'
[Unit]
Description=Complete Spectranox Security OS Boot Sequence Before Desktop
DefaultDependencies=no
After=plymouth-start.service systemd-user-sessions.service
Before=lightdm.service plymouth-quit.service plymouth-quit-wait.service
ConditionKernelCommandLine=!nosplash
ConditionKernelCommandLine=!plymouth.enable=0
ConditionVirtualization=!container

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/spectranox-plymouth-wait.sh
TimeoutStartSec=25s
RemainAfterExit=yes

[Install]
WantedBy=graphical.target
EOF

ln -sf /etc/systemd/system/spectranox-plymouth-complete.service \
  "${ROOT}/etc/systemd/system/graphical.target.wants/spectranox-plymouth-complete.service"

cat > "${ROOT}/etc/systemd/system/lightdm.service.d/10-wait-spectranox-boot.conf" <<'EOF'
[Unit]
Wants=spectranox-plymouth-complete.service
After=spectranox-plymouth-complete.service
EOF

cat > "${ROOT}/etc/systemd/system/plymouth-quit.service.d/10-wait-spectranox-boot.conf" <<'EOF'
[Unit]
Wants=spectranox-plymouth-complete.service
After=spectranox-plymouth-complete.service
EOF

# =============================================================================
# No black screen between the loading animation and the desktop.
#
# Measured on a real boot (one processor, 1920x1080): the animation's last
# picture went away 25 seconds before the desktop showed, for three reasons.
#   1. LightDM only takes over from Plymouth when Plymouth is on a console it may
#      use itself. Plymouth is on console 1 and LightDM's lowest was 7, so it
#      ended Plymouth outright and started the display on the empty console 7.
#   2. On a machine without graphics acceleration the display server spent 8 of
#      its 10 seconds trying acceleration before giving it up.
#   3. The desktop then needs its own time to draw, on a black background.
# What is installed here:
#   1. LightDM may use console 1: it leaves the last picture up, starts the
#      display on that console and lets Plymouth go once the display is ready.
#      The text login of console 1 makes room for it (consoles 2 to 6 stay).
#   2. A start-up check that tells the display server not to try acceleration
#      where there is none to find (see spectranox-display-accel below).
#   3. The animation's last picture is put on the background of the screen the
#      moment the display is ready, and stays until the desktop draws over it
#      (spectranox-desktop-backdrop below).
# What is left after that, on a machine without graphics acceleration: the few
# seconds the display server itself keeps the screen black while it starts, and
# the few the desktop's background takes to load its wallpaper.
# =============================================================================
mkdir -p \
  "${ROOT}/etc/lightdm/lightdm.conf.d" \
  "${ROOT}/etc/systemd/system/multi-user.target.wants"

cat > "${ROOT}/etc/lightdm/lightdm.conf.d/50-spectranox-handover.conf" <<'EOF'
# Installed by install-plymouth-boot-sync.sh: no black screen between the loading
# animation and the desktop.
[LightDM]
minimum-vt=1

[Seat:*]
display-setup-script=/usr/local/libexec/spectranox-desktop-backdrop
EOF

cat > "${ROOT}/etc/systemd/system/lightdm.service.d/20-spectranox-console-1.conf" <<'EOF'
# LightDM starts the display on console 1, where the loading animation is.
# The text login of that console stops first (as it does under GDM).
[Unit]
Conflicts=getty@tty1.service
After=getty@tty1.service
EOF

cat > "${ROOT}/usr/local/libexec/spectranox-desktop-backdrop" <<'EOF'
#!/bin/sh
# Run by LightDM when the display is up and LightDM itself is connected to it,
# before anyone is logged in. Puts the loading animation's last picture on the
# background of the screen, where it stays until the desktop (or the login
# window) draws over it. Never waits and never fails: without it the screen is
# only black for longer.
#
# It must stay this simple. Two other ways were tried on real boots and given up:
#  - a window kept over everything until the desktop had drawn: the desktop's
#    background program does not load its wallpaper while it is covered, so the
#    black stretch only came later, and the desktop with it;
#  - asking the display whether it is up before LightDM is connected: a program
#    that connects and leaves while nothing else is connected makes the display
#    server start over, LightDM loses it and no desktop comes up at all.
IMG="${SPECTRANOX_BACKDROP:-/usr/share/spectranox/boot-last-picture.jpg}"
[ -r "$IMG" ] || exit 0
command -v display >/dev/null 2>&1 || exit 0
command -v xdpyinfo >/dev/null 2>&1 || exit 0
SIZE="$(xdpyinfo 2>/dev/null | awk '/dimensions:/ { print $2; exit }')"
case "$SIZE" in [1-9]*x[1-9]*) ;; *) exit 0 ;; esac
# The whole picture, centred on black, as the animation shows it. In the
# background: reading the picture must not hold up the login.
( timeout 20 display -resize "$SIZE" -background black -gravity center -extent "$SIZE" -window root "$IMG" >/dev/null 2>&1 & ) 2>/dev/null
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-desktop-backdrop"

cat > "${ROOT}/usr/local/libexec/spectranox-display-accel" <<'EOF'
#!/bin/sh
# Decides, at every start, whether the display server should try graphics
# acceleration. A display that has none (most virtual machines, a plain
# framebuffer) makes the server spend several seconds on a software stand-in
# that it then refuses. For those the rule below is written; for every other
# display it is taken away again, so a system carried to another machine
# (a USB stick with saved changes) is never left with the wrong one.
RULE="${SPECTRANOX_ACCEL_RULE:-/etc/X11/xorg.conf.d/20-spectranox-software-display.conf}"
DRM="${SPECTRANOX_DRM_DIR:-/sys/class/drm}"
STATE_DIR="${SPECTRANOX_STATE_DIR:-/run/spectranox}"
software=no
found=no
for card in "$DRM"/card[0-9]; do
  [ -e "$card/device/driver" ] || continue
  found=yes
  driver="$(basename "$(readlink -f "$card/device/driver")")"
  case "$driver" in
    bochs|bochs-drm|vboxvideo|hyperv_drm|simple-framebuffer|simpledrm|qxl|cirrus|cirrus-qemu|prlvid)
      software=yes ;;
    vmwgfx)
      # with 3D switched on in the virtual machine the driver names a real shader model
      if ${SPECTRANOX_DMESG:-dmesg} 2>/dev/null | grep -q 'vmwgfx.*Available shader model: Legacy'; then software=yes; else software=no; break; fi ;;
    virtio_gpu|virtio-pci)
      # QEMU/KVM/UTM without VirGL 3D reports missing virgl explicitly in kernel log
      if ${SPECTRANOX_DMESG:-dmesg} 2>/dev/null | grep -qiE 'virtio.*(virgl 3d acceleration not available|features:.*-virgl)'; then software=yes; else software=no; break; fi ;;
    *)
      software=no; break ;;     # a real graphics card (or one this does not know): leave it alone
  esac
done
[ "$found" = yes ] || software=no
if [ "$software" = yes ]; then
  mkdir -p "$(dirname "$RULE")" "$STATE_DIR"
  cat > "$RULE" <<'RULE_EOF'
# Written at start-up by spectranox-display-accel: this display has no graphics
# acceleration, so the display server does not spend time looking for it.
# Taken away again by the same check on a machine that has it.
Section "OutputClass"
    Identifier "Spectranox display without acceleration"
    MatchDriver "bochs|bochs-drm|vboxvideo|hyperv_drm|simple-framebuffer|simpledrm|qxl|cirrus|cirrus-qemu|vmwgfx|virtio_gpu|virtio-pci|prlvid"
    Driver "modesetting"
    Option "AccelMethod" "none"
EndSection
RULE_EOF
  : > "${STATE_DIR}/software-display"
  cat > "${STATE_DIR}/display.env" <<'ENV_EOF'
# Written at start-up by spectranox-display-accel for displays without 3D acceleration.
export WEBKIT_DISABLE_DMABUF_RENDERER=1
export LIBGL_ALWAYS_SOFTWARE=1
export ELECTRON_DISABLE_GPU=1
export GSK_RENDERER=cairo
export ZED_ALLOW_EMULATED_GPU=1
ENV_EOF
  _lvp="${SPECTRANOX_LVP_ICD:-/usr/share/vulkan/icd.d/lvp_icd.json}"
  if [ -r "$_lvp" ]; then
    printf 'export VK_DRIVER_FILES=%s\n' "$_lvp" >> "${STATE_DIR}/display.env"
  fi
  echo "display: no graphics acceleration here, the display server is told not to try it"
else
  if [ -f "$RULE" ]; then unlink "$RULE"; fi
  rm -f "${STATE_DIR}/software-display" "${STATE_DIR}/display.env" 2>/dev/null || true
  echo "display: left to find its own graphics acceleration"
fi
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-display-accel"

cat > "${ROOT}/etc/systemd/system/spectranox-display-accel.service" <<'EOF'
[Unit]
Description=Spectranox: tell the display server whether to try graphics acceleration
After=systemd-udev-settle.service systemd-modules-load.service local-fs.target
Before=display-manager.service lightdm.service spectranox-activation.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/libexec/spectranox-display-accel

[Install]
WantedBy=multi-user.target
EOF
ln -sf /etc/systemd/system/spectranox-display-accel.service \
  "${ROOT}/etc/systemd/system/multi-user.target.wants/spectranox-display-accel.service"

# =============================================================================
# On a machine with few processors, the desktop comes first.
#
# Measured on a real boot with one processor: while the display and the desktop
# were starting, the AI service was looking for graphics cards (9 s), the
# database was starting, and the pentest platform was setting up its database
# (10 s). Nobody can use any of them before the desktop is there. So on a machine
# with fewer than four processors they wait until the desktop has been up for a
# few seconds, or 45 seconds at most. With four or more processors, on a start
# without a desktop, and whenever anything is unclear, nothing waits.
# =============================================================================
cat > "${ROOT}/usr/local/libexec/spectranox-wait-for-desktop" <<'EOF'
#!/bin/sh
# Run before the start of a background service that is not needed for the desktop
# to come up. Always ends with success: it may only ever delay, never stop.
LONGEST="${SPECTRANOX_DESKTOP_WAIT_LONGEST:-45}"   # seconds, whatever happens
SETTLE="${SPECTRANOX_DESKTOP_WAIT_SETTLE:-8}"      # seconds the desktop's background has been running
FEW="${SPECTRANOX_DESKTOP_WAIT_BELOW:-4}"          # only with fewer processors than this
PROC="${SPECTRANOX_DESKTOP_WAIT_PROC:-/proc}"

count="$(nproc 2>/dev/null || echo 99)"
[ "$count" -lt "$FEW" ] 2>/dev/null || exit 0
# A start without a display manager on its way (text mode, rescue): nothing to wait for.
state="$(systemctl is-active display-manager.service 2>/dev/null)"
case "$state" in
  active|activating) ;;
  *) systemctl list-jobs --no-legend 2>/dev/null | grep -q -E 'lightdm\.service|display-manager\.service' || exit 0 ;;
esac

HZ="$(getconf CLK_TCK 2>/dev/null || echo 100)"
waited=0
while [ "$waited" -lt "$((LONGEST * 2))" ]; do
  for stat in "$PROC"/[0-9]*/stat; do
    read -r line < "$stat" 2>/dev/null || continue
    case "$line" in
      *"(xfdesktop) "[!ZX]*|*"(lightdm-gtk-gre) "[!ZX]*|*"(lightdm-gtk-greeter) "[!ZX]*)
        # How long has it been running? A desktop that has been up for a while is not
        # waited for at all: a service started later, on first use, starts at once.
        rest="${line##*) }"
        # shellcheck disable=SC2086
        set -- $rest
        started="${20:-}"
        read -r up _ < "$PROC/uptime" 2>/dev/null || up=""
        case "$started" in ''|*[!0-9]*) continue ;; esac
        age="$(awk -v up="$up" -v st="$started" -v hz="$HZ" 'BEGIN { printf "%d", up - st / hz }' 2>/dev/null || echo 0)"
        [ "${age:-0}" -ge "$SETTLE" ] && exit 0
        ;;
    esac
  done
  sleep 0.5
  waited=$((waited + 1))
done
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-wait-for-desktop"

# The services that wait. What is started after them (the pentest platform after
# the database and the AI service) waits with them by itself.
for unit in ollama.service "postgresql@.service"; do
  mkdir -p "${ROOT}/etc/systemd/system/${unit}.d"
  cat > "${ROOT}/etc/systemd/system/${unit}.d/10-spectranox-desktop-first.conf" <<'EOF'
# Installed by install-plymouth-boot-sync.sh: on a machine with few processors this
# service starts once the desktop is up (45 seconds at the most). "-": it never
# stops the service from starting.
[Service]
ExecStartPre=-/usr/local/libexec/spectranox-wait-for-desktop
EOF
done

echo "  [OK] Installed spectranox-plymouth-complete.service (the login screen waits for the end of the loading animation) and the hand-over to the desktop without a black screen"
