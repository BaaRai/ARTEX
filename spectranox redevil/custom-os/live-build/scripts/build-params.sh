#!/usr/bin/env bash
# =============================================================================
# build-params.sh — Single source of truth for Spectranox OS image compression
# & SquashFS / initramfs build parameters across full and patch build paths.
# Change values here once so all build/patch scripts stay in lockstep.
# =============================================================================

: "${SPECTRANOX_SQUASHFS_COMP:=zstd}"
: "${SPECTRANOX_SQUASHFS_LEVEL:=6}"
: "${SPECTRANOX_SQUASHFS_BLOCK:=262144}"
SPECTRANOX_MKSQUASHFS_OPTS="-comp ${SPECTRANOX_SQUASHFS_COMP} -Xcompression-level ${SPECTRANOX_SQUASHFS_LEVEL} -b ${SPECTRANOX_SQUASHFS_BLOCK}"

: "${SPECTRANOX_INITRD_COMP:=zstd}"
: "${SPECTRANOX_INITRD_LEVEL:=19}"

spectranox_mksquashfs() {
  local src="${1:?spectranox_mksquashfs: missing source directory}"
  local dst="${2:?spectranox_mksquashfs: missing output squashfs path}"
  shift 2
  mksquashfs "$src" "$dst" \
    -comp "$SPECTRANOX_SQUASHFS_COMP" \
    -Xcompression-level "$SPECTRANOX_SQUASHFS_LEVEL" \
    -b "$SPECTRANOX_SQUASHFS_BLOCK" \
    -processors "$(nproc)" \
    -noappend "$@"
}
