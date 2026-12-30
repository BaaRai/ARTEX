#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Fast pre-flight verification of Kali Docker, live-build toolchain, hooks & AI
# =============================================================================

echo "=== 1. Base Kali Rolling Environment ==="
grep -E '^(PRETTY_NAME|VERSION|ID)=' /etc/os-release || true
uname -a

echo ""
echo "=== 2. ISO Build Toolchain Check ==="
for tool in lb debootstrap mksquashfs xorriso grub-mkrescue git python3 curl jq; do
  if command -v "$tool" >/dev/null 2>&1; then
    printf "  [OK] %-14s -> %s\n" "$tool" "$(command -v "$tool")"
  else
    printf "  [MISSING] %s\n" "$tool"
    exit 1
  fi
done
echo "  live-build version: $(lb --version 2>/dev/null || echo unknown)"

echo ""
echo "=== 3. Build Storage Check (/build) ==="
df -h /build

echo ""
echo "=== 4. Hook & Script Syntax Validation ==="
bash -n /usr/local/bin/deepseek-ctl
bash -n /usr/local/bin/build-custom-os
for hook in /workspace/live-build/overlay/hooks/live/*; do
  sed 's/\r$//' "$hook" | sh -n
  echo "  [OK] $(basename "$hook")"
done

echo ""
echo "=== 5. Wallpaper & Boot Splash Generator Dry-Run ==="
TMP_ART="/tmp/spectranox-verify-art"
rm -rf "$TMP_ART"
# shellcheck disable=SC1090
source <(sed 's/\r$//' /workspace/os-config.env)
export OS_NAME OS_VERSION OS_CODENAME THEME_BG THEME_ACCENT THEME_ACCENT_ALT THEME_FG
python3 /workspace/live-build/scripts/generate-wallpaper.py \
  "$TMP_ART/wallpaper.png" "$TMP_ART/splash.png"
ls -lh "$TMP_ART/wallpaper.png" "$TMP_ART/splash.png"
rm -rf "$TMP_ART"

echo ""
echo "=== 6. Ollama + DeepSeek Multi-Tier API Check ==="
deepseek-ctl status
echo ""
deepseek-ctl list

echo ""
echo "ALL PRE-FLIGHT CHECKS PASSED. Ready to customize and run: build-custom-os"
