#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# build-light-initrd.sh <IN_INITRD> <OUT_INITRD_LIGHT>
# -----------------------------------------------------------------------------
# Produces /live/initrd-light.img for the "Spectranox (Light)" low-RAM boot
# entry from the image's zstd-19 /live/initrd.img.
#
# Non-boot heavy GPU/SmartNIC/SAN firmware is trimmed TOGETHER WITH its exact
# kernel modules (nouveau/nvidia, xe, netronome/nfp, cavium/liquidio, chelsio/cxgb4,
# qlogic/qed/qla2xxx, bnx2x, myri10ge, brocade/bfa, mellanox/infiniband, sound),
# and depmod regenerates modules.dep* cleanly.
#
# Strictly preserved:
#   - i915, amdgpu, radeon (both modules and firmware) + all VM/KMS DRM drivers
#   - cryptsetup + dm-crypt (encrypted persistence)
#   - Spectranox Plymouth boot splash (spectranox.script + PNG pieces)
#   - live-boot + rule 1 LVM live-disk protection (69-lvm.rules + spectranox-live-disks)
#   - all USB, SATA/AHCI, NVMe, SCSI, MMC, VirtIO, VBox, VMware, Hyper-V & 1/2.5GbE drivers
# =============================================================================

IN_INITRD="${1:?usage: build-light-initrd.sh IN_INITRD OUT_INITRD_LIGHT}"
OUT_INITRD="${2:?usage: build-light-initrd.sh IN_INITRD OUT_INITRD_LIGHT}"
SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || echo /workspace/live-build/scripts)"
PARAMS_SRC="${SCRIPTS_DIR}/build-params.sh"
if [[ ! -f "$PARAMS_SRC" && -f "/workspace/live-build/scripts/build-params.sh" ]]; then
  PARAMS_SRC="/workspace/live-build/scripts/build-params.sh"
fi
if [[ -f "$PARAMS_SRC" ]]; then
  # shellcheck source=build-params.sh
  source <(sed 's/\r$//' "$PARAMS_SRC")
fi
: "${SPECTRANOX_INITRD_LEVEL:=19}"

[[ -s "$IN_INITRD" ]] || { echo "ERROR: input initramfs not found: $IN_INITRD" >&2; exit 1; }
for tool in python3 cpio zstd depmod; do
  command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: required tool '$tool' not found" >&2; exit 1; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sx-light-initrd.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

python3 - "$IN_INITRD" "$WORK" <<'PY'
import os, subprocess, sys

in_path, work = sys.argv[1], sys.argv[2]
data = open(in_path, "rb").read()
segs = []
pos = 0
while data[pos:pos + 6] == b"070701":
    end = data.find(b"TRAILER!!!", pos)
    if end < 0:
        raise SystemExit("ERROR: truncated uncompressed cpio segment in initramfs")
    end += 10
    while end < len(data) and data[end] == 0:
        end += 1
    names = subprocess.run(["cpio", "-t", "--quiet"], input=data[pos:end], capture_output=True, check=True).stdout.decode("utf-8", "replace").splitlines()
    segs.append((pos, end, names))
    pos = end

decomp = None
for magic, cmd in ((b"\x28\xb5\x2f\xfd", ["zstd", "-dc"]), (b"\x1f\x8b\x08", ["gzip", "-dc"]), (b"\xfd7zXZ\x00", ["xz", "-dc"])):
    if data[pos:pos + len(magic)] == magic:
        decomp = cmd
        break
if decomp is None:
    raise SystemExit("ERROR: could not detect compressed main archive in initramfs")

# Separate leading microcode segments from any uncompressed kernel-modules cpio segment
ucode_end = 0
mod_segs = []
for s_start, s_end, names in segs:
    if any("lib/modules/" in n for n in names):
        mod_segs.append((s_start, s_end))
    elif not mod_segs:
        ucode_end = s_end
    else:
        raise SystemExit("ERROR: unexpected cpio segment ordering in initramfs")

with open(os.path.join(work, "ucode.cpio"), "wb") as fh:
    fh.write(data[:ucode_end])

main_dir = os.path.join(work, "main")
seg2_dir = os.path.join(work, "seg2")
os.makedirs(main_dir, exist_ok=True)
os.makedirs(seg2_dir, exist_ok=True)

raw_main = subprocess.run(decomp, input=data[pos:], capture_output=True, check=True).stdout
subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], input=raw_main, cwd=main_dir, check=True)

for s_start, s_end in mod_segs:
    subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames"], input=data[s_start:s_end], cwd=seg2_dir, check=True)

with open(os.path.join(work, "stats-before.txt"), "w", encoding="utf-8") as fh:
    fh.write(f"in_compressed_mib={len(data) / (1024 * 1024):.2f}\n")
    fh.write(f"in_main_raw_mib={len(raw_main) / (1024 * 1024):.2f}\n")
    fh.write(f"has_seg2={'1' if mod_segs else '0'}\n")
PY

# Locate kernel version inside unpacked initramfs
MOD_BASE=""
if [[ -d "$WORK/seg2/usr/lib/modules" ]]; then
  KVER="$(ls -1 "$WORK/seg2/usr/lib/modules" | head -n 1)"
  MOD_BASE="usr/lib/modules/${KVER}"
elif [[ -d "$WORK/main/usr/lib/modules" ]]; then
  KVER="$(ls -1 "$WORK/main/usr/lib/modules" | head -n 1)"
  MOD_BASE="usr/lib/modules/${KVER}"
else
  echo "ERROR: no usr/lib/modules/<kver> found in $IN_INITRD" >&2
  exit 1
fi

HAS_SEG2="$(sed -n 's/^has_seg2=//p' "$WORK/stats-before.txt")"
if [[ "$HAS_SEG2" == "1" && -d "$WORK/seg2/${MOD_BASE}/kernel" ]]; then
  mkdir -p "$WORK/main/${MOD_BASE}"
  mv "$WORK/seg2/${MOD_BASE}/kernel" "$WORK/main/${MOD_BASE}/kernel"
fi

KDRV="$WORK/main/${MOD_BASE}/kernel"
FWDIR="$WORK/main/usr/lib/firmware"

# Trim non-boot heavy GPU/SmartNIC/SAN firmware TOGETHER WITH their kernel modules.
# Keep i915, amdgpu, radeon, VM DRM drivers, cryptsetup/dm-crypt, Plymouth splash, and storage/1GbE.
rm -rf \
  "$KDRV/drivers/gpu/drm/nouveau"           "$FWDIR/nvidia" \
  "$KDRV/drivers/gpu/drm/xe"                "$FWDIR/xe" \
  "$KDRV/drivers/net/ethernet/netronome"    "$FWDIR/netronome" \
  "$KDRV/drivers/net/ethernet/cavium"       "$FWDIR/liquidio" \
  "$KDRV/drivers/net/ethernet/chelsio"      "$KDRV/drivers/scsi/csiostor" "$FWDIR/cxgb4" \
  "$KDRV/drivers/net/ethernet/qlogic"       "$KDRV/drivers/scsi/qla2xxx" "$KDRV/drivers/scsi/qedf" "$KDRV/drivers/scsi/qedi" "$FWDIR/qed" \
  "$KDRV/drivers/net/ethernet/broadcom/bnx2x" "$FWDIR/bnx2x" \
  "$KDRV/drivers/net/ethernet/myricom" \
  "$KDRV/drivers/net/ethernet/brocade"      "$KDRV/drivers/scsi/bfa" \
  "$KDRV/drivers/net/ethernet/mellanox"     "$KDRV/drivers/infiniband" "$FWDIR/mellanox" \
  "$KDRV/sound"
rm -f \
  "$FWDIR"/phanfw.bin "$FWDIR"/ql2*.bin \
  "$FWDIR"/myri10ge*.dat \
  "$FWDIR"/ct2fw-*.bin "$FWDIR"/ctfw-*.bin "$FWDIR"/cbfw-*.bin

# Verify kept graphics, crypto, splash, and live-boot components before depmod
for kept_dir in \
  "$KDRV/drivers/gpu/drm/i915" \
  "$KDRV/drivers/gpu/drm/amd/amdgpu" \
  "$KDRV/drivers/gpu/drm/radeon" \
  "$FWDIR/i915" \
  "$FWDIR/amdgpu" \
  "$FWDIR/radeon"; do
  [[ -d "$kept_dir" ]] || { echo "ERROR: required driver/firmware missing after light-initrd trim: $kept_dir" >&2; exit 1; }
done

# Regenerate clean module dependency maps with zero references to trimmed modules
depmod -a -b "$WORK/main" "$KVER"

# Restore Segment 2 split if input initramfs used an uncompressed modules segment
if [[ "$HAS_SEG2" == "1" ]]; then
  mkdir -p "$WORK/seg2/${MOD_BASE}"
  mv "$WORK/main/${MOD_BASE}/kernel" "$WORK/seg2/${MOD_BASE}/kernel"
  ( cd "$WORK/seg2" && find . | LC_ALL=C sort | cpio -o -H newc --quiet > "$WORK/seg2.cpio" )
  # Pad uncompressed cpio segment to 512-byte boundary for kernel initramfs parser
  python3 - "$WORK/seg2.cpio" <<'PY'
import os, sys
p = sys.argv[1]
rem = os.path.getsize(p) % 512
if rem:
    with open(p, "ab") as fh:
        fh.write(b"\x00" * (512 - rem))
PY
else
  : > "$WORK/seg2.cpio"
fi

( cd "$WORK/main" && find . | LC_ALL=C sort | cpio -o -H newc --quiet > "$WORK/main.cpio" )
MAIN_RAW_BYTES="$(stat -c %s "$WORK/main.cpio")"
zstd -"${SPECTRANOX_INITRD_LEVEL}" -T0 -q -f "$WORK/main.cpio" -o "$WORK/main.cpio.zst"
rm -f "$WORK/main.cpio"

mkdir -p "$(dirname "$OUT_INITRD")"
cat "$WORK/ucode.cpio" "$WORK/seg2.cpio" "$WORK/main.cpio.zst" > "${OUT_INITRD}.tmp"
chmod 0644 "${OUT_INITRD}.tmp"
mv -f "${OUT_INITRD}.tmp" "$OUT_INITRD"

# Validate built initrd-light.img with shared image-checks.sh
if [[ -f "${SCRIPTS_DIR}/image-checks.sh" ]]; then
  # shellcheck source=image-checks.sh
  source <(sed 's/\r$//' "${SCRIPTS_DIR}/image-checks.sh")
  list_initramfs "$OUT_INITRD" "$WORK/light.list"
  (( $(count_in '(^|/)scripts/live$' "$WORK/light.list") >= 1 )) \
    || { echo "ERROR: initrd-light.img lacks live-boot scripts/live" >&2; exit 1; }
  (( $(count_in 'plymouth/themes/spectranox/spectranox\.script$' "$WORK/light.list") >= 1 )) \
    || { echo "ERROR: initrd-light.img lacks Spectranox Plymouth splash" >&2; exit 1; }
  (( $(count_in '(^|/)s?bin/cryptsetup$' "$WORK/light.list") >= 1 )) \
    || { echo "ERROR: initrd-light.img lacks cryptsetup" >&2; exit 1; }
  (( $(count_in '/dm-crypt\.ko' "$WORK/light.list") >= 1 )) \
    || { echo "ERROR: initrd-light.img lacks dm-crypt" >&2; exit 1; }
  check_live_disks_rule "$OUT_INITRD" "$WORK/light.list" "$WORK/rule-check"
fi

OUT_BYTES="$(stat -c %s "$OUT_INITRD")"
IN_MIB="$(sed -n 's/^in_compressed_mib=//p' "$WORK/stats-before.txt")"
IN_RAW_MIB="$(sed -n 's/^in_main_raw_mib=//p' "$WORK/stats-before.txt")"
python3 - "$IN_MIB" "$IN_RAW_MIB" "$OUT_BYTES" "$MAIN_RAW_BYTES" <<'PY'
import sys
in_c, in_r = float(sys.argv[1]), float(sys.argv[2])
out_c = int(sys.argv[3]) / (1024 * 1024)
out_r = int(sys.argv[4]) / (1024 * 1024)
print(f"  [light-initrd] compressed: {in_c:.1f} MiB -> {out_c:.1f} MiB (-{in_c - out_c:.1f} MiB); "
      f"main archive raw: {in_r:.1f} MiB -> {out_r:.1f} MiB (-{in_r - out_r:.1f} MiB)")
PY
