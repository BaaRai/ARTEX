#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# apply-guard-to-iso.sh [ISO] [KEYDIR]
# -----------------------------------------------------------------------------
# Puts the Spectranox Guard layer into a built ISO and signs the result:
#   1. unpacks /live/filesystem.squashfs (read straight from the mounted ISO)
#   2. installs the guard (apply-guard.sh) and signs the manifest (sign-manifest.sh)
#   3. repacks the squashfs and brings the ISO's own checksum lists up to date
#   4. writes the new ISO on the work volume and checks it there: boot records,
#      the squashfs byte for byte, every checksum entry, the guard's files
#   5. replaces the ISO in the output folder, confirms the copy, and signs it
#
# The output ISO is not touched before step 5, and step 5 never leaves the
# machine without a good image (space-guard.sh, replace_iso).
#
# Disk space: the work volume lives inside Docker's disk image on drive C:.
# This script frees what it deletes as it goes, refuses to start when C: is
# short, and stops by itself before C: fills (space-guard.sh explains why).
# The work volume holds, at the most, the unpacked system plus the new squashfs;
# the unpacked system is deleted before the new ISO is written.
#
# build-iso.sh runs this as its last stage. The patch-iso-*.sh scripts already
# have the squashfs unpacked, so they call guard-root.sh before repacking and
# finish-iso.sh after writing the ISO.
# Only one script may work on the ISO at a time; a second one waits its turn.
# =============================================================================

ISO="${1:-/build/output/spectranox-1.0-amd64.iso}"
KEYDIR="${2:-/build/keys}"
SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
SECURITY="${SECURITY:-/workspace/live-build/security}"
WORK="/lb-work/guard-patch"
SQ="${WORK}/squashfs-root"
NEW_SQ="${WORK}/new.squashfs"
NEW_ISO="${WORK}/new.iso"
MNT="${WORK}/mnt-old"
MNT_NEW="${WORK}/mnt-new"
PHASE="start"

# shellcheck source=space-guard.sh
source "${SECURITY}/space-guard.sh"
# shellcheck source=../scripts/build-params.sh
source <(sed 's/\r$//' "${SCRIPTS}/build-params.sh")

for t in xorriso unsquashfs mksquashfs openssl sha256sum md5sum flock; do
  command -v "$t" >/dev/null || { echo "ERROR: $t required" >&2; exit 1; }
done
[[ -f "$ISO" ]] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }

# One ISO job at a time.
exec 9>/lb-work/.iso-job.lock
if ! flock -n 9; then
  echo "Another ISO job is running; waiting for it to finish..."
  flock 9
fi

tidy() {
  local code=$?
  stop_space_watch
  for m in "$MNT_NEW" "$MNT"; do mountpoint -q "$m" 2>/dev/null && umount "$m" 2>/dev/null; done
  if (( code != 0 )); then
    echo "" >&2
    if [[ "$PHASE" == "replace" && -s "$NEW_ISO" ]]; then
      echo "Stopped while the ISO in the output folder was being replaced." >&2
      echo "The new image was fully checked and is kept at ${NEW_ISO}." >&2
      echo "When the cause is cleared, copy it over ${ISO} and run finish-iso.sh on it." >&2
      find "$WORK" -mindepth 1 ! -path "$NEW_ISO" -delete 2>/dev/null
    else
      echo "Stopped before the ISO in the output folder was touched: ${ISO} is unchanged." >&2
      find "$WORK" -mindepth 1 -delete 2>/dev/null
    fi
  fi
  trim_work
  exit "$code"
}
trap tidy EXIT
trap 'exit 143' TERM INT

# The work folder only ever holds this script's own files. Refuse to wipe it
# while something has one of them mounted (the space would not come back).
for m in "$MNT_NEW" "$MNT"; do mountpoint -q "$m" 2>/dev/null && umount "$m"; done
if [[ -d "$WORK" ]]; then
  while IFS= read -r f; do
    if losetup -j "$f" 2>/dev/null | grep -q .; then
      echo "ERROR: ${f} from an earlier run is still mounted somewhere. Unmount it, then run this again." >&2
      exit 1
    fi
  done < <(find "$WORK" -maxdepth 1 -type f \( -name '*.iso' -o -name '*.squashfs' \))
  find "$WORK" -mindepth 1 -delete
fi
mkdir -p "$WORK" "$MNT" "$MNT_NEW"

echo "=== [guard 1/6] Disk space, then opening the ISO ==="
trim_work
require_host_room "$MIN_FREE_MB" "starting the bake"
start_space_watch
PHASE="unpack"
mount -o loop,ro "$ISO" "$MNT"
[[ -s "${MNT}/live/filesystem.squashfs" ]] || { echo "ERROR: ${ISO} holds no /live/filesystem.squashfs" >&2; exit 1; }
LISTS=()
for name in sha256sum.txt md5sum.txt; do
  if [[ -s "${MNT}/${name}" ]]; then cp "${MNT}/${name}" "${WORK}/${name}"; chmod 644 "${WORK}/${name}"; LISTS+=("${WORK}/${name}"); fi
done

echo "=== [guard 2/6] Unpacking ==="
unsquashfs -d "$SQ" "${MNT}/live/filesystem.squashfs" >/dev/null

echo "=== [guard 3/6] Installing the guard and signing the manifest ==="
bash "${SCRIPTS}/apply-guard.sh" "$SQ"
bash "${SCRIPTS}/sign-manifest.sh" "$SQ" "$KEYDIR"
touch "${SQ}/etc/.updated" "${SQ}/var/.updated"

echo "=== [guard 4/6] Repacking (${SPECTRANOX_SQUASHFS_COMP} level ${SPECTRANOX_SQUASHFS_LEVEL}, ${SPECTRANOX_SQUASHFS_BLOCK}B blocks) ==="
PHASE="repack"
spectranox_mksquashfs "$SQ" "$NEW_SQ" >/dev/null
echo "  squashfs: $(du -h "$NEW_SQ" | awk '{print $1}')"
find "$SQ" -mindepth 1 -delete 2>/dev/null || true
trim_work                                   # the unpacked system is the biggest piece: give it back now

# The ISO lists a checksum for every file on it. Refresh the entries for the new
# squashfs and for anything else that is stale, so `sha256sum -c sha256sum.txt`
# passes on a genuine image.
MAPS=(-map "$NEW_SQ" /live/filesystem.squashfs)
if [[ ${#LISTS[@]} -gt 0 ]]; then
  python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT" \
    --override "./live/filesystem.squashfs=${NEW_SQ}" "${LISTS[@]}"
  for list in "${LISTS[@]}"; do MAPS+=(-map "$list" "/$(basename "$list")"); done
fi

echo "=== [guard 5/6] Writing and checking the new ISO ==="
PHASE="write"
xorriso -indev "$ISO" -outdev "$NEW_ISO" -boot_image any replay -overwrite on "${MAPS[@]}" 2>&1 \
  | grep -vE "UPDATE : Writing|^$" || true
[[ -s "$NEW_ISO" ]] || { echo "ERROR: xorriso produced no ISO" >&2; exit 1; }
umount "$MNT"

BOOT="$(xorriso -indev "$NEW_ISO" -report_el_torito plain 2>/dev/null || true)"
echo "$BOOT" | grep -q "BIOS" || { echo "ERROR: the new ISO lost its BIOS boot record" >&2; exit 1; }
echo "$BOOT" | grep -q "UEFI" || { echo "ERROR: the new ISO lost its UEFI boot record" >&2; exit 1; }
mount -o loop,ro "$NEW_ISO" "$MNT_NEW"
cmp -s "$NEW_SQ" "${MNT_NEW}/live/filesystem.squashfs" \
  || { echo "ERROR: the squashfs inside the new ISO is not the one just built" >&2; exit 1; }
if [[ ${#LISTS[@]} -gt 0 ]]; then
  CHECK=()
  for list in "${LISTS[@]}"; do CHECK+=("${MNT_NEW}/$(basename "$list")"); done
  python3 "${SECURITY}/iso-checksum-lists.py" --root "$MNT_NEW" --check "${CHECK[@]}" \
    || { echo "ERROR: the new ISO's checksum lists do not match its files" >&2; exit 1; }
fi
umount "$MNT_NEW"
for f in usr/local/bin/spectranox-guard usr/local/bin/spectranox-update \
         usr/local/lib/spectranox/spectranox-activation.py \
         usr/local/share/spectranox-activation/background.png \
         usr/local/share/spectranox-activation/wordmark.png \
         usr/local/share/spectranox-activation/shield.png \
         etc/spectranox/guard.json etc/spectranox/integrity-manifest.json.sig \
         etc/systemd/system/spectranox-activation.service; do
  unsquashfs -l "$NEW_SQ" "$f" 2>/dev/null | grep -q "/$f\$" || { echo "ERROR: $f is missing from the new image" >&2; exit 1; }
done
unlink "$NEW_SQ"
trim_work
echo "  new ISO: boot records intact, squashfs identical, checksum lists true, guard files present"

echo "=== [guard 6/6] Replacing the ISO and signing it ==="
PHASE="replace"
replace_iso "$NEW_ISO" "$ISO"
PHASE="sign"
stop_space_watch
find "$WORK" -mindepth 1 -delete 2>/dev/null || true
trim_work
# The lists were just checked against the finished image: go straight to signing.
SPECTRANOX_LISTS_VERIFIED=1 bash "${SECURITY}/finish-iso.sh" "$ISO" "$KEYDIR"
echo "=== Guard baked and ISO signed: ${ISO} ==="
