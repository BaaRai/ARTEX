#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq

# Install all updated Parrot core parity tools (now including ghidra, zaproxy, caido, firmware-mod-kit, etc.)
mapfile -t PARROT_PKGS < <(sed 's/\r$//' /workspace/live-build/package-lists/parrot-compat-core.list.chroot | grep -vE '^[[:space:]]*(#|$)')
# Install unified Kali default security/forensics/web/wireless/network tools (excluding XFCE desktop/lightdm inside Docker)
mapfile -t KALI_PKGS < <(sed 's/\r$//' /workspace/live-build/package-lists/spectranox-default.list.chroot | grep -vE '^[[:space:]]*(#|$|kali-desktop-|lightdm|xfce4|thunar|network-manager|nm-connection|gvfs|firefox-esr|papirus|fonts-|systemd-sysv)')

apt-get install -y --no-install-recommends "${PARROT_PKGS[@]}" "${KALI_PKGS[@]}"
apt-get clean
rm -rf /var/lib/apt/lists/*

echo "=== Updated Parity Summary ==="
python3 /workspace/live-build/scripts/check-parity-progress.py
