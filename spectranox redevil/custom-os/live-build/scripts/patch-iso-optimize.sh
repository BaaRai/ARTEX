#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Fast Surgical OS Optimization & Zero-Overlap Boot Patcher
# Applies:
#   1. systemd-zram-generator (zstd) + earlyoom inside live rootfs
#   2. Full anti-freeze kernel/sysctl/udev/systemd/Ollama/XFCE/tumbler tuning
#   3. Plymouth 1280x720 zero-scale fast-path + native chroot update-initramfs
#      (mapped to BOTH /live/initrd.img and /live/initrd.img-<kver>!)
#   4. Zero-overlap UEFI GRUB (1920x1080) & BIOS ISOLINUX (640x480) boot menus
#   5. Fast random-access SquashFS (zstd level 6, 256 KB blocks)
# =============================================================================

BASE_ISO="/base/spectranox-base.iso"
OUT_ISO="/build/output/spectranox-1.0-amd64.iso"
BRAND="/build/branding-compiled"
WORK="/lb-work/opt-patch"
SQ="${WORK}/squashfs-root"

if [[ ! -f "$BASE_ISO" ]]; then
  echo "ERROR: Missing base ISO at ${BASE_ISO}" >&2
  exit 1
fi

cleanup() {
  for m in "${SQ}/dev/pts" "${SQ}/dev" "${SQ}/proc" "${SQ}/sys" "${SQ}/run"; do
    mountpoint -q "$m" 2>/dev/null && umount -lf "$m" 2>/dev/null || true
  done
}
trap cleanup EXIT

if [[ "${REUSE_UNPACKED:-0}" == "1" && -f "${SQ}/etc/os-release" && -d "${SQ}/usr/share" ]]; then
  echo "=== [1-2/6] Reusing already-unpacked squashfs at ${SQ} ==="
else
  rm -rf "$WORK"
  mkdir -p "$WORK"

  echo "=== [1/6] Extracting filesystem.squashfs from base ISO onto native ext4 ==="
  xorriso -osirrox on -indev "$BASE_ISO" \
    -extract /live/filesystem.squashfs "${WORK}/old-filesystem.squashfs" >/dev/null 2>&1

  echo "=== [2/6] Unpacking squashfs into ${SQ} ==="
  unsquashfs -d "$SQ" "${WORK}/old-filesystem.squashfs" >/dev/null
  rm -f "${WORK}/old-filesystem.squashfs"
fi

echo "=== [3/6] Installing systemd-zram-generator & earlyoom inside chroot ==="
mount --bind /dev "${SQ}/dev"
mount --bind /dev/pts "${SQ}/dev/pts"
mount -t proc proc "${SQ}/proc"
mount -t sysfs sysfs "${SQ}/sys"

# Temporarily provide container DNS inside chroot without destroying symlinked resolv.conf
HAD_RESOLV_LINK=0
RESOLV_TARGET=""
if [[ -L "${SQ}/etc/resolv.conf" ]]; then
  HAD_RESOLV_LINK=1
  RESOLV_TARGET="$(readlink "${SQ}/etc/resolv.conf")"
  rm -f "${SQ}/etc/resolv.conf"
elif [[ -f "${SQ}/etc/resolv.conf" ]]; then
  cp -a "${SQ}/etc/resolv.conf" "${WORK}/orig-resolv.conf"
fi
cp /etc/resolv.conf "${SQ}/etc/resolv.conf"

chroot "$SQ" /bin/bash -c '
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
echo "deb http://kali.download/kali kali-rolling main contrib non-free non-free-firmware" > /tmp/kali-cdn.list
apt-get -o Dir::Etc::sourcelist=/tmp/kali-cdn.list -o Dir::Etc::sourceparts=- update -qq
apt-get -o Dir::Etc::sourcelist=/tmp/kali-cdn.list -o Dir::Etc::sourceparts=- install -y --no-install-recommends \
  systemd-zram-generator earlyoom pulseaudio-utils \
  mesa-va-drivers pipewire-alsa btrfs-progs xfsprogs unrar-free \
  irqbalance dbus-broker mesa-utils nvme-cli ethtool thermald
rm -f /tmp/kali-cdn.list
apt-get clean
rm -rf /var/lib/apt/lists/*
'

# Restore original resolv.conf cleanly
rm -f "${SQ}/etc/resolv.conf"
if [[ "$HAD_RESOLV_LINK" -eq 1 ]]; then
  ln -s "$RESOLV_TARGET" "${SQ}/etc/resolv.conf"
elif [[ -f "${WORK}/orig-resolv.conf" ]]; then
  mv "${WORK}/orig-resolv.conf" "${SQ}/etc/resolv.conf"
fi

echo "=== [4/6] Applying OS compatibility/speed tuning, deepseek-ctl, spectranox-rag, boot splash & rebuilding initrd.img ==="
sed 's/\r$//' /workspace/llm/deepseek-ctl.sh > "${SQ}/usr/local/bin/deepseek-ctl"
sed 's/\r$//' /workspace/llm/spectranox-rag.py > "${SQ}/usr/local/bin/spectranox-rag"
chmod 0755 "${SQ}/usr/local/bin/deepseek-ctl" "${SQ}/usr/local/bin/spectranox-rag"
bash /workspace/live-build/scripts/apply-hacker-terminal.sh "$SQ"
bash /workspace/live-build/scripts/apply-os-optimizations.sh "$SQ"

# Update installed-system GRUB splash inside squashfs too
if [[ -f "${BRAND}/boot/grub-splash.png" ]]; then
  mkdir -p "${SQ}/boot/grub"
  cp "${BRAND}/boot/grub-splash.png" "${SQ}/boot/grub/splash.png"
fi

# Rebuild initramfs so BOTH BIOS and UEFI boot the 360-frame fast-path Plymouth + zram + no-watchdog initrd
chroot "$SQ" update-initramfs -u -k all
touch "${SQ}/etc/.updated" "${SQ}/var/.updated"
NEW_INITRD="$(ls -t "${SQ}"/boot/initrd.img-* | head -n 1)"
echo "  Built optimized initrd: $(basename "$NEW_INITRD") ($(du -h "$NEW_INITRD" | awk '{print $1}'))"
cp "$NEW_INITRD" "${WORK}/new-initrd.img"

# Packages were installed above. The ISO carries a list of the packages in its
# squashfs (/live/filesystem.packages, what "dpkg-query -W" prints): write it again,
# or the ISO goes on naming the packages it had before this patch.
chroot "$SQ" dpkg-query -W -f='${binary:Package}\t${Version}\n' > "${WORK}/filesystem.packages"

cleanup

# Nothing a user sees names the base system (debrand_image.py, as patch-iso-packages.sh
# step 5 and build hook 0610 run it): what this patch copied in or changed is held to that
# too (a theme it names, a menu entry, a message), and the run stops if anything is left.
python3 /workspace/live-build/scripts/debrand_image.py "$SQ" /workspace/live-build/home-ui
# Updates never stop to ask about a package settings file nor fail (package_settings.py, as
# patch-iso-packages.sh step 5c runs it); before the guard signs its units. Stops if anything is left.
python3 -B /workspace/live-build/scripts/package_settings.py "$SQ"

# Last change to the root: the guard and its signed manifest (see guard-root.sh).
bash /workspace/live-build/security/guard-root.sh "$SQ"

# shellcheck source=build-params.sh
source <(sed 's/\r$//' /workspace/live-build/scripts/build-params.sh)
echo "=== [5/6] Repacking filesystem.squashfs (fast-decompression ${SPECTRANOX_SQUASHFS_COMP} L${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) ==="
spectranox_mksquashfs "$SQ" "${WORK}/new-filesystem.squashfs" >/dev/null
echo "  New squashfs size: $(du -h "${WORK}/new-filesystem.squashfs" | awk '{print $1}')"
rm -rf "$SQ"

echo "=== [6/6] Writing optimized hybrid BIOS+UEFI ISO with zero-overlap boot menus & fast kernel flags ==="
# Inject nowatchdog nmi_watchdog=0 zswap.enabled=0 into live BIOS & UEFI boot configs cleanly
xorriso -osirrox on -indev "$BASE_ISO" \
  -extract /boot/grub/grub.cfg "${WORK}/grub.cfg" \
  -extract /isolinux/live.cfg "${WORK}/live.cfg" >/dev/null 2>&1
for bcfg in "${WORK}/grub.cfg" "${WORK}/live.cfg"; do
  if ! grep -q "zswap.enabled=0" "$bcfg"; then
    sed -i 's/quiet splash/quiet splash nowatchdog nmi_watchdog=0 zswap.enabled=0/g' "$bcfg"
  fi
done

# Detect exact versioned initrd filename in /live (used by UEFI grub.cfg)
VER_INITRD_BASE="$(xorriso -indev "$BASE_ISO" -ls /live 2>/dev/null | tr -d "'" | grep -E '^initrd\.img-' | head -n 1 || true)"
VER_INITRD="${VER_INITRD_BASE:+/live/${VER_INITRD_BASE}}"
echo "  Mapping new initrd -> /live/initrd.img ${VER_INITRD:+and ${VER_INITRD}}"

MAP_ARGS=(
  -map "${WORK}/new-initrd.img" /live/initrd.img
  -map "${WORK}/new-filesystem.squashfs" /live/filesystem.squashfs
  -map "${WORK}/grub.cfg" /boot/grub/grub.cfg
  -map "${WORK}/live.cfg" /isolinux/live.cfg
  -map "${BRAND}/boot/grub-splash.png" /boot/grub/splash.png
  -map "${BRAND}/boot/grub-config.cfg" /boot/grub/config.cfg
  -map "${BRAND}/boot/grub-theme/theme.txt" /boot/grub/theme/theme.txt
  -map "${BRAND}/boot/grub-theme/select_w.png" /boot/grub/theme/select_w.png
  -map "${BRAND}/boot/grub-theme/select_c.png" /boot/grub/theme/select_c.png
  -map "${BRAND}/boot/grub-theme/select_e.png" /boot/grub/theme/select_e.png
  -map "${BRAND}/boot/isolinux-splash.png" /isolinux/splash.png
  -map "${BRAND}/boot/isolinux/stdmenu.cfg" /isolinux/stdmenu.cfg
  -map "${BRAND}/boot/isolinux/menu.cfg" /isolinux/menu.cfg
  -map "${BRAND}/boot/isolinux/isolinux.cfg" /isolinux/isolinux.cfg
)
if [[ -n "$VER_INITRD" ]]; then
  MAP_ARGS+=(-map "${WORK}/new-initrd.img" "$VER_INITRD")
fi
# The package list, where the ISO has one (finish-iso.sh then makes the checksum lists true).
LIVE_FILES="$(xorriso -indev "$BASE_ISO" -ls /live 2>/dev/null | tr -d "'" || true)"
if [[ -s "${WORK}/filesystem.packages" ]] && grep -q -x 'filesystem.packages' <<< "$LIVE_FILES"; then
  MAP_ARGS+=(-map "${WORK}/filesystem.packages" /live/filesystem.packages)
fi

xorriso -indev "$BASE_ISO" \
  -outdev "$OUT_ISO" \
  -boot_image any replay \
  -overwrite on \
  "${MAP_ARGS[@]}"

rm -rf "$WORK"
# Repairs the ISO's checksum lists, writes the .sha256/.sha512 files and signs the ISO.
bash /workspace/live-build/security/finish-iso.sh "$OUT_ISO"

echo "====================================================================="
echo "  DONE! Optimized Spectranox Security OS 1.0 ISO ready:"
echo "  ISO    : ${OUT_ISO} ($(du -h "$OUT_ISO" | awk '{print $1}'))"
echo "  SHA256 : $(cat "${OUT_ISO}.sha256")"
echo "====================================================================="
