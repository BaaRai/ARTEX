#!/usr/bin/env bash
set -euo pipefail

# Surgical patcher: strips build-host-only settings from /etc/spectranox/os-config.env
# inside an existing ISO and writes a new, signed ISO. Changes ONLY filesystem.squashfs
# (one text file in it); nothing else in the image is touched, so there is no package
# drift. The integrity manifest does NOT cover os-config.env (sign-manifest.sh covers only
# guard.json + guard-public.pem in /etc/spectranox), so the existing signed manifest stays
# valid and the guard is NOT re-run.
#
# Removed (mirror of build hook 0300, which does this for a full build but the patch path
# skips): OS_PASSWORD (the build default, also the documented login), BUILD_ROOT and
# OLLAMA_MODELS_DIR (the build machine's C:\ paths) and their "Host Storage Paths" comment.
# OLLAMA_HOST_URL is normalised to the local engine.
#
# Env: BASE_ISO (in), OUT_ISO (out, may differ from BASE_ISO), KEYDIR (vendor key for signing).

BASE_ISO="${BASE_ISO:?set BASE_ISO to the input ISO}"
OUT_ISO="${OUT_ISO:?set OUT_ISO to the output ISO path}"
KEYDIR="${KEYDIR:-/build/keys}"
WORK="/lb-work/osconfig-patch"
SQ="${WORK}/squashfs-root"
NEW_ISO="${WORK}/new.iso"

rm -rf "$WORK"
mkdir -p "$WORK" "$(dirname "$OUT_ISO")"

echo "=== [1/6] Extracting filesystem.squashfs from base ISO ==="
xorriso -osirrox on -indev "$BASE_ISO" \
  -extract /live/filesystem.squashfs "${WORK}/old-filesystem.squashfs" >/dev/null 2>&1

echo "=== [2/6] Unpacking squashfs ==="
unsquashfs -d "$SQ" "${WORK}/old-filesystem.squashfs" >/dev/null
rm -f "${WORK}/old-filesystem.squashfs"

CFG="${SQ}/etc/spectranox/os-config.env"
[[ -f "$CFG" ]] || { echo "ERROR: $CFG not found in the image" >&2; exit 1; }

echo "=== [3/6] Before (the lines that must go) ==="
grep -nE '^[[:space:]]*(OS_PASSWORD|BUILD_ROOT|OLLAMA_MODELS_DIR)=|^# --- Host Storage Paths' "$CFG" || echo "  (none present already)"

echo "=== [4/6] Stripping build-host-only settings ==="
sed -i \
  -e 's|^OLLAMA_HOST_URL=.*|OLLAMA_HOST_URL="http://127.0.0.1:11434"|' \
  -e '/^[[:space:]]*OS_PASSWORD=/d' \
  -e '/^[[:space:]]*BUILD_ROOT=/d' \
  -e '/^[[:space:]]*OLLAMA_MODELS_DIR=/d' \
  -e '/^# --- Host Storage Paths/d' \
  "$CFG"

if grep -qnE '^[[:space:]]*(OS_PASSWORD|BUILD_ROOT|OLLAMA_MODELS_DIR)=|^# --- Host Storage Paths' "$CFG"; then
  echo "ERROR: a target line is still present after the strip" >&2; exit 1
fi
echo "  os-config.env now (identity + kept settings):"
sed -n '1,45p' "$CFG" | sed 's/^/    /'

# shellcheck source=build-params.sh
source <(sed 's/\r$//' /workspace/live-build/scripts/build-params.sh)
echo "=== [5/6] Repacking filesystem.squashfs (${SPECTRANOX_SQUASHFS_COMP} L${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) ==="
spectranox_mksquashfs "$SQ" "${WORK}/new-filesystem.squashfs" >/dev/null
echo "  New squashfs size: $(du -h "${WORK}/new-filesystem.squashfs" | awk '{print $1}')"
rm -rf "$SQ"

xorriso -indev "$BASE_ISO" \
  -outdev "$NEW_ISO" \
  -boot_image any replay \
  -overwrite on \
  -map "${WORK}/new-filesystem.squashfs" /live/filesystem.squashfs 2>&1 | grep -vE "UPDATE : Writing|^$" || true
rm -f "${WORK}/new-filesystem.squashfs"

# Confirm the new ISO kept both boot records before we keep it.
BOOT="$(xorriso -indev "$NEW_ISO" -report_el_torito plain 2>/dev/null || true)"
echo "$BOOT" | grep -q "BIOS" && echo "$BOOT" | grep -q "UEFI" \
  || { echo "ERROR: the rebuilt ISO lost a boot record; left at ${NEW_ISO}" >&2; exit 1; }

cp -f "$NEW_ISO" "$OUT_ISO"
rm -f "$NEW_ISO"

echo "=== [6/6] Repair the ISO's internal checksum lists and sign (vendor key) ==="
SECURITY=/workspace/live-build/security bash /workspace/live-build/security/finish-iso.sh "$OUT_ISO" "$KEYDIR"
echo "=== DONE: $OUT_ISO ==="
( cd "$(dirname "$OUT_ISO")" && ls -la "$(basename "$OUT_ISO")"* )
