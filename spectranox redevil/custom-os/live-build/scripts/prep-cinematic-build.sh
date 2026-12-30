#!/usr/bin/env bash
set -euo pipefail

# Cleanly terminate any lingering build.sh / lb / dpkg processes from cancelled runs
echo "=== Terminating any lingering live-build processes ==="
for pat in "./build.sh --variant" "/usr/lib/live/build" "dpkg --status-fd" "apt-get --yes" "mksquashfs"; do
  pkill -9 -f "$pat" 2>/dev/null || true
done
sleep 2

# Unmount any lingering chroot mounts before cleaning
for m in /lb-work/live-build-config/chroot/dev/pts /lb-work/live-build-config/chroot/dev /lb-work/live-build-config/chroot/proc /lb-work/live-build-config/chroot/sys /lb-work/live-build-config/chroot/run; do
  if mountpoint -q "$m" 2>/dev/null; then
    umount -lf "$m" 2>/dev/null || true
  fi
done
rm -rf /lb-work/live-build-config/chroot /lb-work/live-build-config/binary /lb-work/live-build-config/.lock /tmp/cine-inspect

# Sync updated build-custom-os script
sed 's/\r$//' /workspace/live-build/scripts/build-iso.sh > /usr/local/bin/build-custom-os
chmod +x /usr/local/bin/build-custom-os

# Compile brand-new Spectranox-Cinematic-4K assets exclusively
python3 /workspace/live-build/scripts/build-branding-assets.py
