#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# The spectranox command starts quickly.   apply-fast-start.sh ROOT
# -----------------------------------------------------------------------------
# Installs the starter (home-ui/fast-start/spectranox-fast, which says what it
# does and why) as /usr/local/sbin/spectranox, makes its prepared copy of the
# command with the image's own Python where that can be run, and installs a
# timer that makes the copy again a minute after a start that finds it missing
# or out of date (after an update of the command, or in an image whose Python
# could not be run while it was built). Run after the command itself is in.
# Safe to run more than once. Without the command in ROOT it does nothing.
# =============================================================================
ROOT="${1:?usage: apply-fast-start.sh ROOT}"
ROOT="${ROOT%/}"
HOME_UI="${HOME_UI:-/workspace/live-build/home-ui}"
SRC="${HOME_UI}/fast-start/spectranox-fast"
[[ -f "$SRC" ]] || { echo "[fast-start] ERROR: missing ${SRC}" >&2; exit 1; }
if [[ ! -f "${ROOT}/usr/local/bin/spectranox" ]]; then
  echo "[fast-start] the spectranox command is not in ${ROOT:-/}: skipped"
  exit 0
fi
install -d "${ROOT}/usr/local/sbin" "${ROOT}/usr/local/lib/spectranox/fast" "${ROOT}/etc/systemd/system/timers.target.wants"
sed 's/\r$//' "$SRC" > "${ROOT}/usr/local/sbin/spectranox"
chown 0:0 "${ROOT}/usr/local/sbin/spectranox" "${ROOT}/usr/local/lib/spectranox/fast" 2>/dev/null || true
chmod 0755 "${ROOT}/usr/local/sbin/spectranox" "${ROOT}/usr/local/lib/spectranox/fast"

cat > "${ROOT}/etc/systemd/system/spectranox-fast-start.service" <<'UNIT'
[Unit]
Description=Spectranox: keep the command's prepared copy current
ConditionFileIsExecutable=/usr/local/sbin/spectranox

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
Environment=SPECTRANOX_FAST_BUILD=1
ExecStart=/usr/bin/python3 /usr/local/sbin/spectranox
UNIT
cat > "${ROOT}/etc/systemd/system/spectranox-fast-start.timer" <<'UNIT'
[Unit]
Description=Spectranox: look at the command's prepared copy a minute after the start

[Timer]
OnBootSec=90s
AccuracySec=30s

[Install]
WantedBy=timers.target
UNIT
ln -sf ../spectranox-fast-start.timer "${ROOT}/etc/systemd/system/timers.target.wants/spectranox-fast-start.timer"

made="not made here (the timer makes it at the first start)"
rm -f "${ROOT}/usr/local/lib/spectranox/fast/spectranox.code"
if [[ -n "$ROOT" && -x "${ROOT}/usr/bin/python3" ]] && command -v chroot >/dev/null 2>&1 && [[ "$(id -u)" == 0 ]]; then
  if chroot "$ROOT" /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin SPECTRANOX_FAST_BUILD=1 /usr/bin/python3 /usr/local/sbin/spectranox >/dev/null 2>&1 \
     && [[ -s "${ROOT}/usr/local/lib/spectranox/fast/spectranox.code" ]]; then
    made="made with the image's own Python ($(du -h "${ROOT}/usr/local/lib/spectranox/fast/spectranox.code" | awk '{print $1}'))"
  fi
  # what Python wrote beside it while it ran is not part of the image
  find "${ROOT}/usr/local/sbin" "${ROOT}/usr/local/lib/spectranox/fast" -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
elif [[ -z "$ROOT" ]] && [[ "$(id -u)" == 0 ]]; then
  SPECTRANOX_FAST_BUILD=1 /usr/bin/python3 /usr/local/sbin/spectranox >/dev/null 2>&1 && made="made"
fi
echo "[fast-start] installed /usr/local/sbin/spectranox and its timer; the prepared copy: ${made}"
