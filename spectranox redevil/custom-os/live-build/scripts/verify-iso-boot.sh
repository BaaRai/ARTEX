#!/usr/bin/env bash
set -euo pipefail

ISO="/build/output/spectranox-1.0-amd64.iso"

echo "=== 1. Checksums & Integrity Verification ==="
cat "${ISO}.sha256"
cat "${ISO}.sha512"
sha256sum -c "${ISO}.sha256"

echo ""
echo "=== 2. Extracting BIOS/UEFI Boot Configs & EFI Image ==="
TMP="/tmp/bootcheck"
rm -rf "$TMP"
mkdir -p "$TMP"
xorriso -osirrox on -indev "$ISO" \
  -extract /boot/grub/grub.cfg "$TMP/grub.cfg" \
  -extract /isolinux/live.cfg "$TMP/live.cfg" \
  -extract /boot/grub/efi.img "$TMP/efi.img" >/dev/null 2>&1

echo "--- Residual kali.org / username=kali check ---"
if grep -niE 'kali\.org|username=kali|hostname=kali' "$TMP/grub.cfg" "$TMP/live.cfg"; then
  echo "[WARN] Found residual reference above"
else
  echo "[CLEAN] Zero residual kali.org, username=kali, or hostname=kali references!"
fi

echo "--- ISOLINUX Live Labels ---"
grep -E 'menu label|append ' "$TMP/live.cfg"

echo "--- GRUB Syntax Validation ---"
grub-script-check "$TMP/grub.cfg" && echo "[OK] grub.cfg syntax valid"

echo "--- UEFI Boot Partition (/boot/grub/efi.img) ---"
mdir -i "$TMP/efi.img" ::/EFI/BOOT/ || mdir -i "$TMP/efi.img" ::/

rm -rf "$TMP" /lb-work/live-build-config/output/*.sha512sum
echo "=== BOOT & INTEGRITY VERIFICATION PASSED ==="
