#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

echo "=== 1. Syncing updated build-custom-os and verify-os-builder ==="
sed 's/\r$//' /workspace/live-build/scripts/build-iso.sh > /usr/local/bin/build-custom-os
sed 's/\r$//' /workspace/live-build/scripts/verify-build-env.sh > /usr/local/bin/verify-os-builder
sed 's/\r$//' /workspace/llm/deepseek-ctl.sh > /usr/local/bin/deepseek-ctl
chmod +x /usr/local/bin/build-custom-os /usr/local/bin/verify-os-builder /usr/local/bin/deepseek-ctl

echo "=== 2. Checking Ollama Linux amd64 download URL ==="
for u in "https://ollama.com/download/ollama-linux-amd64.tar.zst" "https://ollama.com/download/ollama-linux-amd64.tgz" "https://github.com/ollama/ollama/releases/latest/download/ollama-linux-amd64.tar.zst" "https://github.com/ollama/ollama/releases/latest/download/ollama-linux-amd64.tgz"; do
  code="$(curl -sSLI -o /dev/null -w '%{http_code}' "$u" || echo 000)"
  echo "  $code -> $u"
done

echo "=== 3. Refreshing Kali APT index & validating combined ISO package lists ==="
apt-get update -qq
mapfile -t ALL_ISO_PKGS < <(
  cat /workspace/live-build/package-lists/spectranox-default.list.chroot \
      /workspace/live-build/package-lists/parrot-compat-core.list.chroot \
  | sed 's/\r$//' | grep -vE '^[[:space:]]*(#|$)' | sort -u
)
echo "  Testing ${#ALL_ISO_PKGS[@]} combined ISO packages via apt-get --simulate..."
apt-get install -s --no-install-recommends "${ALL_ISO_PKGS[@]}" >/tmp/iso-pkg-sim.log 2>&1
echo "  [OK] All ${#ALL_ISO_PKGS[@]} ISO packages resolve cleanly with zero conflicts!"

echo "=== 4. Installing Stage 3b additional Parrot OS CLI/auditing/reversing tools in Kali Docker ==="
EXTRA_CLI=(
  bpf-linker brutespray emailharvester ettercap-graphical eyewitness
  instaloader johnny linux-exploit-suggester mdbtools nmapsi4 pack
  padbuster parsero patchleaks rainbowcrack rcracki-mt redfang rfcat
  rizin-cutter sipp sipvicious sslsniff truecrack twofi xplico
)
apt-get install -y --no-install-recommends "${EXTRA_CLI[@]}"
apt-get clean
rm -rf /var/lib/apt/lists/*
echo "=== Stage 3b complete! ==="
