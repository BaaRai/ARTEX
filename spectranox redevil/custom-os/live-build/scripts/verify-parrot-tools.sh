#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Verify Installed Parrot OS Exclusive & Parity Tools Inside Kali Linux
# =============================================================================

echo "=== 1. Default User & Credential Verification ==="
id spectranox
getent passwd spectranox

echo ""
echo "=== 2. Parrot-Exclusive Packages (from official deb.parrot.sh/parrot) ==="
PARROT_PKGS=(
  anonsurf anonsurf-cli anonsurf-gui
  zulucrypt-cli zulucrypt-gui zulumount-cli zulumount-gui zulupolkit
  encryptpad bluez-hcidump s3backer rtlsdr-scanner rocket logseq
  codium zed afl++ readpe apktool
)
installed=0
missing=0
for pkg in "${PARROT_PKGS[@]}"; do
  ver="$(dpkg-query -W -f='${Status}\t${Version}\n' "$pkg" 2>/dev/null || true)"
  if echo "$ver" | grep -q "^install ok installed"; then
    v="$(echo "$ver" | awk -F'\t' '{print $2}')"
    printf "  [OK]      %-20s %s\n" "$pkg" "$v"
    installed=$((installed + 1))
  else
    printf "  [MISSING] %-20s\n" "$pkg"
    missing=$((missing + 1))
  fi
done
echo "Parrot-exclusive summary: ${installed} installed, ${missing} missing"

echo ""
echo "=== 3. Binary Smoke Tests ==="
for cmd in \
  "anonsurf --help" \
  "dnstool --help" \
  "zuluCrypt-cli --version" \
  "zuluMount-cli --version" \
  "encryptcli --help" \
  "hcidump --version" \
  "s3backer --version" \
  "codium --version --no-sandbox --user-data-dir=/tmp/codium-test" \
  "afl-fuzz -h" \
  "readpe --version" \
  "apktool --version" \
  "tor --version" \
  "nyx --version" \
  "mat2 --version" \
  "gocryptfs -version" \
  "cryfs --version" \
  "aws --version" \
  "rclone --version" \
  "candump -h" \
  "yara --version" \
  "rizin -v" \
  "lynis --version" \
  "nuclei -version" \
  "trufflehog --version" \
  "syft version" \
  "bettercap -version" \
  "chisel --version" \
  "gdb --version" \
  "nmap --version" \
  "tshark --version" \
  "binwalk --help" \
  "ffuf -V" \
  "gobuster version" \
  "nikto -Version" \
  "sqlmap --version" \
  "hydra -h" \
  "hashcat --version" \
  "mitmproxy --version" \
  "sslscan --version" \
  "wpscan --version" \
  "netexec --version" \
  "aircrack-ng --help" \
  "masscan --version" \
  "socat -V" \
  "theHarvester --help" \
  "cutter --version" \
  "zaproxy -version" \
  "caido --version"
do
  bin="${cmd%% *}"
  if command -v "$bin" >/dev/null 2>&1; then
    out="$($cmd 2>&1 | head -n 1 || true)"
    printf "  [RUN OK]  %-16s -> %s\n" "$bin" "${out:0:72}"
  else
    printf "  [ABSENT]  %-16s\n" "$bin"
  fi
done
