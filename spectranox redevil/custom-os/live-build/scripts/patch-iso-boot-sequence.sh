#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Fast Surgical Boot-Sequence Patcher for Spectranox Security OS 1.0 ISO
# Replaces Plymouth theme + runs native chroot update-initramfs -u -k all +
# updates GRUB/ISOLINUX splashes & repacks hybrid BIOS+UEFI ISO via xorriso
# (-boot_image any replay) in ~7 minutes instead of a 55-minute full rebuild!
# =============================================================================

ISO_PATH="${ISO_PATH:-/build/output/spectranox-1.0-amd64.iso}"
OUT_ISO="${OUT_ISO:-$ISO_PATH}"
BRAND="/build/branding-compiled"
WORK="/lb-work/iso-patch"
SQ="${WORK}/squashfs-root"

if [[ ! -f "$ISO_PATH" ]]; then
  echo "ERROR: Missing base ISO at $ISO_PATH" >&2
  exit 1
fi
ANIMATION="${BOOT_ANIMATION:-/workspace/live-build/boot-animation/theme}"
if [[ ! -f "${ANIMATION}/spectranox.plymouth" ]]; then
  echo "ERROR: the loading animation is missing at ${ANIMATION}" >&2
  exit 1
fi

cleanup() {
  for m in "${SQ}/dev/pts" "${SQ}/dev" "${SQ}/proc" "${SQ}/sys" "${SQ}/run"; do
    mountpoint -q "$m" 2>/dev/null && umount -lf "$m" 2>/dev/null || true
  done
}
trap cleanup EXIT

rm -rf "$WORK"
mkdir -p "$WORK"

echo "=== [1/6] Extracting filesystem.squashfs from existing ISO onto native ext4 ==="
xorriso -osirrox on -indev "$ISO_PATH" \
  -extract /live/filesystem.squashfs "${WORK}/old-filesystem.squashfs" >/dev/null 2>&1

echo "=== [2/6] Unpacking squashfs into ${SQ} ==="
unsquashfs -d "$SQ" "${WORK}/old-filesystem.squashfs" >/dev/null
rm -f "${WORK}/old-filesystem.squashfs"

echo "=== [3/6] Installing the loading animation & systemd boot-sync guard ==="
if [[ -d "${SQ}/usr/share/plymouth/themes" ]]; then
  for d in "${SQ}"/usr/share/plymouth/themes/*; do
    [[ -e "$d" ]] || continue
    base="$(basename "$d")"
    case "$base" in
      details|text|default.plymouth|text.plymouth) ;;
      *) rm -rf "$d" ;;
    esac
  done
fi
mkdir -p "${SQ}/boot/grub"
# Replaces the theme folder as a whole (the 360 pictures of the earlier animation go).
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-boot-animation.sh) "$SQ" "$ANIMATION"
cp "${BRAND}/boot/grub-splash.png" "${SQ}/boot/grub/splash.png"
chmod -R a+rX "${SQ}/usr/share/plymouth/themes/spectranox"
# The branding folder is on a Windows drive, where every file reads as writable by
# everyone: rsync -a brought that along (spectranox.script was 0777 in the image).
chmod -R go-w "${SQ}/usr/share/plymouth/themes/spectranox"

# Install systemd completion guard so LightDM waits for the end of the animation
bash /workspace/live-build/scripts/install-plymouth-boot-sync.sh "$SQ"

echo "=== [4/6] Running native chroot update-initramfs -u -k all ==="
mount --bind /dev "${SQ}/dev"
mount --bind /dev/pts "${SQ}/dev/pts"
mount -t proc proc "${SQ}/proc"
mount -t sysfs sysfs "${SQ}/sys"

chroot "$SQ" /bin/sh -c '
set -eu
cat > /etc/plymouth/plymouthd.conf <<EOF
[Daemon]
Theme=spectranox
ShowDelay=0
DeviceTimeout=8
EOF
if [ -f /usr/share/plymouth/plymouthd.defaults ]; then
  sed -i "s/^Theme=.*/Theme=spectranox/" /usr/share/plymouth/plymouthd.defaults || true
  sed -i "s/^ShowDelay=.*/ShowDelay=0/" /usr/share/plymouth/plymouthd.defaults || true
fi
update-alternatives --install /usr/share/plymouth/themes/default.plymouth default.plymouth /usr/share/plymouth/themes/spectranox/spectranox.plymouth 200 || true
update-alternatives --set default.plymouth /usr/share/plymouth/themes/spectranox/spectranox.plymouth || true
plymouth-set-default-theme spectranox || true
update-initramfs -u -k all
'

NEW_INITRD="$(ls -t "${SQ}"/boot/initrd.img-* | head -n 1)"
NEW_INITRD_BASE="$(basename "$NEW_INITRD")"
echo "  Built new initrd: ${NEW_INITRD_BASE} ($(du -h "$NEW_INITRD" | awk '{print $1}'))"
cp "$NEW_INITRD" "${WORK}/new-initrd.img"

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
echo "=== [5/6] Repacking filesystem.squashfs (${SPECTRANOX_SQUASHFS_COMP} L${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) ==="
spectranox_mksquashfs "$SQ" "${WORK}/new-filesystem.squashfs" >/dev/null
echo "  New squashfs size: $(du -h "${WORK}/new-filesystem.squashfs" | awk '{print $1}')"
rm -rf "$SQ"

echo "=== [6/6] Rebuilding hybrid BIOS+UEFI ISO via xorriso (-boot_image any replay) ==="
# The initramfs under the kernel's name only where the ISO has that file: an ISO written
# since 2026-12-23 has /live/initrd.img only (its versioned copy names the base system).
VER_INITRD_ARGS=()
if xorriso -indev "$ISO_PATH" -ls /live 2>/dev/null | tr -d "'" | grep -q -x -F "${NEW_INITRD_BASE}"; then
  VER_INITRD_ARGS=(-map "${WORK}/new-initrd.img" "/live/${NEW_INITRD_BASE}")
fi
NEW_ISO="${OUT_ISO}.tmp"
rm -f "$NEW_ISO"
xorriso -indev "$ISO_PATH" \
  -outdev "$NEW_ISO" \
  -boot_image any replay \
  -overwrite on \
  -map "${WORK}/new-initrd.img" /live/initrd.img \
  "${VER_INITRD_ARGS[@]}" \
  -map "${WORK}/new-filesystem.squashfs" /live/filesystem.squashfs \
  -map "${BRAND}/boot/grub-splash.png" /boot/grub/splash.png \
  -map "${BRAND}/boot/isolinux-splash.png" /isolinux/splash.png

rm -f "${WORK}/new-initrd.img" "${WORK}/new-filesystem.squashfs"
mv -f "$NEW_ISO" "$OUT_ISO"
# Repairs the ISO's checksum lists, writes the .sha256/.sha512 files and signs the ISO.
bash /workspace/live-build/security/finish-iso.sh "$OUT_ISO"
rm -rf "$WORK"

echo "====================================================================="
echo "  SUCCESS! Patched ISO with the Spectranox loading animation:"
echo "  ISO    : ${OUT_ISO} ($(du -h "$OUT_ISO" | awk '{print $1}'))"
[[ -f "${OUT_ISO}.sha256" ]] && echo "  SHA256 : $(cat "${OUT_ISO}.sha256")"
echo "====================================================================="
