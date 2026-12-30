#!/usr/bin/env bash
set -euo pipefail

# Fast patcher for the Spectranox home screen (top bar, clock widget, dock): updates ONLY
# filesystem.squashfs inside the existing ISO. The new ISO is built on the Linux work volume
# and the previous ISO is kept there as a backup, because the output drive is usually too
# full to hold two ISOs side by side.

BASE_ISO="${BASE_ISO:-/build/output/spectranox-1.0-amd64.iso}"
OUT_ISO="${OUT_ISO:-/build/output/spectranox-1.0-amd64.iso}"
WORK="/lb-work/home-ui-patch"
BACKUP="/lb-work/iso-backup/$(basename "$OUT_ISO").before-home-ui"
SQ="${WORK}/squashfs-root"
NEW_ISO="${WORK}/new.iso"

rm -rf "$WORK"
mkdir -p "$WORK" "$(dirname "$BACKUP")"

echo "=== [1/5] Extracting filesystem.squashfs from base ISO ==="
xorriso -osirrox on -indev "$BASE_ISO" \
  -extract /live/filesystem.squashfs "${WORK}/old-filesystem.squashfs" >/dev/null 2>&1

echo "=== [2/5] Unpacking squashfs ==="
unsquashfs -d "$SQ" "${WORK}/old-filesystem.squashfs" >/dev/null
rm -f "${WORK}/old-filesystem.squashfs"

echo "=== [3/5] Installing the Spectranox home screen ==="
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-home-ui.sh) "$SQ" /workspace/live-build/home-ui
touch "${SQ}/etc/.updated" "${SQ}/var/.updated"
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
echo "=== [4/5] Repacking filesystem.squashfs (${SPECTRANOX_SQUASHFS_COMP} L${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) ==="
spectranox_mksquashfs "$SQ" "${WORK}/new-filesystem.squashfs" >/dev/null
echo "  New squashfs size: $(du -h "${WORK}/new-filesystem.squashfs" | awk '{print $1}')"
rm -rf "$SQ"

xorriso -indev "$BASE_ISO" \
  -outdev "$NEW_ISO" \
  -boot_image any replay \
  -overwrite on \
  -map "${WORK}/new-filesystem.squashfs" /live/filesystem.squashfs
rm -f "${WORK}/new-filesystem.squashfs"
NEW_SUM="$(sha256sum "$NEW_ISO" | awk '{print $1}')"

echo "=== [5/5] Backing up the previous ISO and writing the new one ==="
if [[ -f "$OUT_ISO" ]]; then
  cp -f "$OUT_ISO" "$BACKUP"
  echo "  Previous ISO kept at ${BACKUP}"
fi
cp -f "$NEW_ISO" "$OUT_ISO"
OUT_SUM="$(sha256sum "$OUT_ISO" | awk '{print $1}')"
if [[ "$NEW_SUM" != "$OUT_SUM" ]]; then
  echo "ERROR: the written ISO does not match the built one; the built ISO is still at ${NEW_ISO}" >&2
  exit 1
fi
rm -rf "$WORK"
# Repairs the ISO's checksum lists, writes the .sha256/.sha512 files and signs the ISO.
bash /workspace/live-build/security/finish-iso.sh "$OUT_ISO"
echo "=== DONE! Updated ISO written to ${OUT_ISO} ==="
