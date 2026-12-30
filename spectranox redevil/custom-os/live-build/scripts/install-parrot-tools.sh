#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Idempotent Parrot OS Tool Parity Installer for Kali Linux Docker & Live OS
# Installs:
#   Stage 1: Verified Parrot-exclusive .deb packages from deb.parrot.sh/parrot
#   Stage 2+3: All Parrot tools from parrot-compat-core.list.chroot
#   Optional --everything: Heavy GUI/suite tools from parrot-compat-extra.list.chroot
# =============================================================================

export DEBIAN_FRONTEND=noninteractive
PROFILE="${1:-core}"

echo "=== Refreshing Kali APT index ==="
apt-get update -qq

echo "=== Stage 1: Ensuring SHA256-verified Parrot-exclusive .debs ==="
if [[ ! -d /build/parrot-debs ]] || [[ -z "$(ls -A /build/parrot-debs/*.deb 2>/dev/null || true)" ]]; then
  python3 /workspace/live-build/scripts/resolve-parrot-debs.py
fi
apt-get install -y --no-install-recommends /build/parrot-debs/*.deb

echo "=== Stage 2+3: Installing Parrot OS Parity Core Packages ==="
mapfile -t CORE_PKGS < <(sed 's/\r$//' /workspace/live-build/package-lists/parrot-compat-core.list.chroot | grep -vE '^[[:space:]]*(#|$)')
apt-get install -y --no-install-recommends "${CORE_PKGS[@]}"

if [[ "$PROFILE" == "--everything" || "$PROFILE" == "everything" ]]; then
  echo "=== Stage 4 (Optional Heavy): Installing Parrot OS Parity Extra Packages ==="
  mapfile -t EXTRA_PKGS < <(sed 's/\r$//' /workspace/live-build/package-lists/parrot-compat-extra.list.chroot | grep -vE '^[[:space:]]*(#|$)')
  apt-get install -y --no-install-recommends "${EXTRA_PKGS[@]}"
fi

# Configure Tor ControlPort + AnonSurf defaults
if [[ -f /etc/tor/torrc ]]; then
  grep -q '^ControlPort 9051' /etc/tor/torrc || echo 'ControlPort 9051' >> /etc/tor/torrc
  grep -q '^CookieAuthentication 1' /etc/tor/torrc || echo 'CookieAuthentication 1' >> /etc/tor/torrc
fi

apt-get clean
rm -rf /var/lib/apt/lists/*
echo "=== Parrot OS Tool Parity Installation Complete ==="
