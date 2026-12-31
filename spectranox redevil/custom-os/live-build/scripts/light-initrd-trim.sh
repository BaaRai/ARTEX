# What a light start-up file (initramfs) leaves out: one list, used by
#   build-light-initrd.sh            the "Spectranox (Light)" entry of the live image
#   (an installed system keeps the full file: it starts with 1 GB as it is, measured 2026-12-30)
# Sourced, not run (no "local" here, so plain sh can read it too). It stays with the build scripts.
#
# Left out, each driver TOGETHER WITH its firmware: graphics, network and storage
# cards that are never needed to reach the system on the disk (NVIDIA through
# nouveau, Intel Xe, data-centre network and fibre-channel cards, sound). They
# load a moment later from the system itself. A full start-up file is about
# 390 MB unpacked and a computer with 1 GB of memory cannot unpack it; without
# these it is about 185 MB.
# Kept: Intel i915, AMD, Radeon, every virtual-machine display, disks, USB,
# ordinary network cards, encryption, the loading animation.
#
#   spectranox_light_trim KERNEL_DIR FIRMWARE_DIR
#     KERNEL_DIR    .../lib/modules/<version>/kernel
#     FIRMWARE_DIR  .../lib/firmware
spectranox_light_trim() {
  KDRV="$1"; FWDIR="$2"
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
}
