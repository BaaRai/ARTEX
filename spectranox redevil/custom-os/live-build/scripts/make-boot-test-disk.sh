#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# make-boot-test-disk.sh ISO OUT.img [SERVER_URL]
# -----------------------------------------------------------------------------
# For testing a change to the guard or the license screen on a REAL BOOT without
# rebuilding the ISO (which takes an hour and tens of gigabytes).
#
# Builds a small disk image labelled "persistence" that lays the current source
# tree's guard and license screen over the system inside ISO. Attach it to a
# virtual machine as a second disk, boot the ISO and pick
# "Live with USB persistence": the machine then starts with the current code.
#
# The settings on the disk point at SERVER_URL (default http://10.0.2.2:18081,
# which is this PC as a VirtualBox NAT guest sees it: run
# scripts/mock-license-server.py 18081 there) and at no outside address, so a
# test never reaches the real license database. The integrity manifest on the
# disk is signed with a throwaway key kept beside the work files, never with
# the vendor key.
#
# Run in the privileged kali-builder container. OUT.img is a raw image; for
# VirtualBox convert it:  VBoxManage convertfromraw OUT.img OUT.vdi --format VDI
# =============================================================================

ISO="${1:?usage: make-boot-test-disk.sh ISO OUT.img [SERVER_URL]}"
OUT="${2:?usage: make-boot-test-disk.sh ISO OUT.img [SERVER_URL]}"
SERVER="${3:-http://10.0.2.2:18081}"
SCRIPTS="${SCRIPTS:-/workspace/live-build/scripts}"
WORK="/lb-work/boot-test-disk"
IMG="${WORK}/persistence.img"

[[ -f "$ISO" ]] || { echo "ERROR: ISO not found: $ISO" >&2; exit 1; }
for t in mkfs.ext4 openssl python3; do command -v "$t" >/dev/null || { echo "ERROR: $t required" >&2; exit 1; }; done

undo() {
  for m in "$WORK/root" "$WORK/sq" "$WORK/p" "$WORK/iso"; do mountpoint -q "$m" 2>/dev/null && umount "$m" 2>/dev/null; done
  true
}
trap undo EXIT
mkdir -p "$WORK"/{iso,sq,p,root,keys}
undo
[[ -f "$IMG" ]] && unlink "$IMG"

mount -o loop,ro "$ISO" "$WORK/iso"
if command -v squashfuse >/dev/null; then
  squashfuse "$WORK/iso/live/filesystem.squashfs" "$WORK/sq"
else
  mount -t squashfs -o loop,ro "$WORK/iso/live/filesystem.squashfs" "$WORK/sq"
fi

truncate -s 1500M "$IMG"
mkfs.ext4 -q -F -L persistence "$IMG"
mount -o loop "$IMG" "$WORK/p"
mkdir -p "$WORK/p/rw" "$WORK/p/work"
echo "/ union" > "$WORK/p/persistence.conf"
mount -t overlay overlay -o "lowerdir=$WORK/sq,upperdir=$WORK/p/rw,workdir=$WORK/p/work" "$WORK/root"

bash "${SCRIPTS}/apply-guard.sh" "$WORK/root" | tail -1
python3 - "$WORK/root/etc/spectranox/guard.json" "$SERVER" <<'CFG'
import json, sys
path, server = sys.argv[1], sys.argv[2]
cfg = json.load(open(path, encoding="utf-8"))
cfg.update(firebase_db_url=server, update_url="", site_url="", auto_update=False)
with open(path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
print(f"  test settings: license server {server}; no other address is contacted")
CFG
SPECTRANOX_NEW_VENDOR_KEY=yes bash "${SCRIPTS}/sign-manifest.sh" "$WORK/root" "$WORK/keys" | tail -1

echo "  the disk carries $(cd "$WORK/p/rw" && find . -type f | wc -l) files, $(du -sh "$WORK/p/rw" | awk '{print $1}')"
undo
cp "$IMG" "$OUT"
unlink "$IMG"
echo "written: $OUT (label: persistence). Boot the ISO's \"Live with USB persistence\" entry with it attached."
