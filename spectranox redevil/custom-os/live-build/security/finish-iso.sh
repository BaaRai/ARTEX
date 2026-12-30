#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# finish-iso.sh ISO [KEYDIR]
# -----------------------------------------------------------------------------
# The last step of every script that writes the ISO:
#   1. makes the ISO's own checksum lists (sha256sum.txt, md5sum.txt) true
#      again, rewriting the ISO only if an entry is stale
#   2. signs the ISO with the vendor key (sign-iso.sh)
#
# The ISO is rewritten on the work volume and checked before it replaces the
# one in the output folder (space-guard.sh, replace_iso: the previous ISO is
# kept beside it as <ISO>.previous when drive C: has room for two).
# Set SPECTRANOX_GUARD=false to skip signing (the lists are still repaired).
# Set SPECTRANOX_LISTS_VERIFIED=1 when the caller has just checked the lists
# against this very image, to go straight to signing.
# =============================================================================

ISO="${1:?usage: finish-iso.sh ISO [KEYDIR]}"
KEYDIR="${2:-${GUARD_KEYDIR:-/build/keys}}"
SECURITY="${SECURITY:-/workspace/live-build/security}"
WORK="/lb-work/finish-iso"
MNT="${WORK}/mnt"
NEW_ISO="${WORK}/new.iso"

# shellcheck source=space-guard.sh
source "${SECURITY}/space-guard.sh"

[[ -f "$ISO" ]] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }
mkdir -p "$WORK" "$MNT"
mountpoint -q "$MNT" && umount "$MNT"
find "$WORK" -mindepth 1 -maxdepth 1 ! -name mnt -delete 2>/dev/null || true
cleanup() {
  stop_space_watch
  mountpoint -q "$MNT" 2>/dev/null && umount "$MNT" 2>/dev/null
  trim_work
  true
}
trap cleanup EXIT
trap 'exit 143' TERM INT

echo "=== Checksum lists inside the ISO ==="
if [[ "${SPECTRANOX_LISTS_VERIFIED:-0}" == "1" ]]; then
  echo "  checked against this image a moment ago"
elif mount -o loop,ro "$ISO" "$MNT" 2>/dev/null; then
  LISTS=()
  for name in sha256sum.txt md5sum.txt; do
    if [[ -f "${MNT}/${name}" ]]; then cp "${MNT}/${name}" "${WORK}/${name}"; chmod 644 "${WORK}/${name}"; LISTS+=("${WORK}/${name}"); fi
  done
  STALE=0
  if [[ ${#LISTS[@]} -gt 0 ]]; then
    python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT" --check "${LISTS[@]}" || STALE=1
  fi
  if [[ "$STALE" == "1" ]]; then
    python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT" "${LISTS[@]}"
    umount "$MNT"
    MAPS=()
    for list in "${LISTS[@]}"; do MAPS+=(-map "$list" "/$(basename "$list")"); done
    echo "  rewriting the ISO with the corrected lists"
    trim_work
    require_host_room "$MIN_FREE_MB" "rewriting the ISO"
    start_space_watch
    xorriso -indev "$ISO" -outdev "$NEW_ISO" -boot_image any replay -overwrite on "${MAPS[@]}" 2>&1 \
      | grep -vE "UPDATE : Writing|^$" || true
    BOOT="$(xorriso -indev "$NEW_ISO" -report_el_torito plain 2>/dev/null || true)"
    echo "$BOOT" | grep -q "BIOS" && echo "$BOOT" | grep -q "UEFI" \
      || { echo "ERROR: the rewritten ISO lost a boot record; the ISO was left as it was" >&2; exit 1; }
    mount -o loop,ro "$NEW_ISO" "$MNT"
    for list in "${LISTS[@]}"; do cp "${MNT}/$(basename "$list")" "$list"; done
    python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT" --check "${LISTS[@]}" \
      || { echo "ERROR: the lists are still stale after the rewrite; the ISO was left as it was" >&2; exit 1; }
    umount "$MNT"
    replace_iso "$NEW_ISO" "$ISO"
    stop_space_watch
    echo "  lists corrected"
  else
    umount "$MNT"
    echo "  all entries match"
  fi
else
  echo "  NOTE: the ISO could not be mounted here, so its checksum lists were not checked"
fi

( cd "$(dirname "$ISO")" && sha256sum "$(basename "$ISO")" > "$(basename "$ISO").sha256" )
if [[ "${SPECTRANOX_GUARD:-true}" == "true" ]]; then
  bash "${SECURITY}/sign-iso.sh" "$ISO" "$KEYDIR"
else
  ( cd "$(dirname "$ISO")" && sha512sum "$(basename "$ISO")" > "$(basename "$ISO").sha512" )
  echo "=== ISO not signed (SPECTRANOX_GUARD=${SPECTRANOX_GUARD}) ==="
fi
