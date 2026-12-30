#!/usr/bin/env bash
set -euo pipefail

# Fast surgical desktop patcher: updates ONLY filesystem.squashfs (keeps verified
# 360-frame Blink initrd.img untouched!) and writes the updated hybrid BIOS+UEFI ISO.

BASE_ISO="${BASE_ISO:-/build/output/spectranox-1.0-amd64.iso}"
OUT_ISO="${OUT_ISO:-/build/output/spectranox-1.0-amd64.iso}"
TMP_ISO="${OUT_ISO}.tmp"
WORK="/lb-work/desk-patch"
SQ="${WORK}/squashfs-root"

rm -rf "$WORK"
mkdir -p "$WORK"

echo "=== [1/4] Extracting filesystem.squashfs from base ISO onto native ext4 ==="
xorriso -osirrox on -indev "$BASE_ISO" \
  -extract /live/filesystem.squashfs "${WORK}/old-filesystem.squashfs" >/dev/null 2>&1

echo "=== [2/4] Unpacking squashfs ==="
unsquashfs -d "$SQ" "${WORK}/old-filesystem.squashfs" >/dev/null
rm -f "${WORK}/old-filesystem.squashfs"

echo "=== [3/4] Applying SkillsUprise above Favorites, Spectranox icons & responsive custom wallpaper pack ==="
bash /workspace/live-build/scripts/apply-desktop-branding.sh \
  "$SQ" \
  /build/branding-compiled/desktop-branding \
  /build/branding-compiled/whiskermenu/libwhiskermenu.so \
  /build/branding-compiled/wallpapers
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-home-ui.sh) "$SQ" /workspace/live-build/home-ui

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
echo "=== [4/4] Repacking filesystem.squashfs (${SPECTRANOX_SQUASHFS_COMP} L${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) & updating hybrid ISO ==="
spectranox_mksquashfs "$SQ" "${WORK}/new-filesystem.squashfs" >/dev/null
echo "  New squashfs size: $(du -h "${WORK}/new-filesystem.squashfs" | awk '{print $1}')"
rm -rf "$SQ"

rm -f "$TMP_ISO"
xorriso -indev "$BASE_ISO" \
  -outdev "$TMP_ISO" \
  -boot_image any replay \
  -overwrite on \
  -map "${WORK}/new-filesystem.squashfs" /live/filesystem.squashfs

mv -f "$TMP_ISO" "$OUT_ISO"
rm -rf "$WORK"
# Repairs the ISO's checksum lists, writes the .sha256/.sha512 files and signs the ISO.
bash /workspace/live-build/security/finish-iso.sh "$OUT_ISO"
echo "=== DONE! Updated ISO written to ${OUT_ISO} ==="
