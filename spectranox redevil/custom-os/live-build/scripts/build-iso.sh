#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Spectranox OS Master ISO Builder (runs inside kali-os-builder container)
# Uses official Kali Linux live-build-config + custom Spectranox variant overlay
# =============================================================================

CONFIG_FILE="${OS_CONFIG_FILE:-/workspace/os-config.env}"
BUILD_DIR="${BUILD_DIR:-/build}"
# Use native Linux ext4 filesystem (/lb-work) for debootstrap/chroot/squashfs POSIX permissions & speed,
# while storing persistent outputs (.iso, .sha256, parrot-debs) on Windows /build (C:\SpectranoxOS-Build).
LB_WORK_DIR="${LB_WORK_DIR:-/lb-work}"
LB_REPO_DIR="${LB_WORK_DIR}/live-build-config"
OUTPUT_DIR="${BUILD_DIR}/output"
ARTIFACTS_DIR="${BUILD_DIR}/artifacts"
KALI_CDN_MIRROR="${KALI_CDN_MIRROR:-http://kali.download/kali}"

if [[ ! -f "$CONFIG_FILE" ]]; then
  echo "ERROR: Missing OS config file at $CONFIG_FILE" >&2
  exit 1
fi

# shellcheck disable=SC1090
source <(sed 's/\r$//' "$CONFIG_FILE")
# shellcheck source=build-params.sh
source <(sed 's/\r$//' /workspace/live-build/scripts/build-params.sh)
export MKSQUASHFS_OPTIONS="${SPECTRANOX_MKSQUASHFS_OPTS}"

OS_NAME="${OS_NAME:-Spectranox OS}"
OS_ID="${OS_ID:-spectranox}"
OS_VERSION="${OS_VERSION:-1.0}"
OS_CODENAME="${OS_CODENAME:-redevil}"
OS_ARCH="${OS_ARCH:-amd64}"
OS_DESKTOP="${OS_DESKTOP:-xfce}"
OS_PACKAGE_TIER="${OS_PACKAGE_TIER:-default}"
BUNDLE_OLLAMA_BINARY="${BUNDLE_OLLAMA_BINARY:-true}"
BUNDLE_OLLAMA_MODELS="${BUNDLE_OLLAMA_MODELS:-false}"

export OS_NAME OS_ID OS_PRETTY_NAME OS_VERSION OS_CODENAME OS_HOSTNAME \
       OS_USER OS_PASSWORD OS_SHELL THEME_BG THEME_ACCENT THEME_ACCENT_ALT THEME_FG

echo "====================================================================="
echo "  Building Standalone OS: ${OS_NAME} ${OS_VERSION} (${OS_CODENAME})"
echo "  Base: Kali Rolling (${OS_ARCH}) | Desktop: ${OS_DESKTOP} | Tier: ${OS_PACKAGE_TIER}"
echo "  User: ${OS_USER} / (configured) | Hostname: ${OS_HOSTNAME} | Parrot: ${OS_PARROT_PARITY:-core}"
echo "  Ext4 Work Dir : ${LB_WORK_DIR}"
echo "  Output Dir    : ${OUTPUT_DIR}"
echo "====================================================================="

# 1. Disk space guard on /build (requires >= 20 GB free for XFCE live ISO)
AVAIL_GB="$(df -BG --output=avail "$BUILD_DIR" | tail -n 1 | tr -dc '0-9')"
echo "[1/6] Available disk space on ${BUILD_DIR}: ${AVAIL_GB} GB"
if [[ -n "$AVAIL_GB" && "$AVAIL_GB" -lt 20 ]]; then
  echo "ERROR: At least 20 GB of free space is required on ${BUILD_DIR} (found ${AVAIL_GB} GB)." >&2
  echo "Free up space on your BUILD_ROOT drive or remove unused models with: deepseek-ctl rm <tier>" >&2
  exit 1
fi

mkdir -p "$LB_WORK_DIR" "$OUTPUT_DIR" "$ARTIFACTS_DIR"

# 2. Clone or update official Kali live-build-config
echo "[2/6] Syncing official Kali live-build-config into ${LB_REPO_DIR}..."
if [[ ! -d "$LB_REPO_DIR/.git" ]]; then
  git clone --depth 1 https://gitlab.com/kalilinux/build-scripts/live-build-config.git "$LB_REPO_DIR"
else
  git -C "$LB_REPO_DIR" fetch --depth 1 origin
  git -C "$LB_REPO_DIR" reset --hard origin/HEAD
fi

# 3. Assemble custom variant directory: kali-config/variant-spectranox
VARIANT_DIR="${LB_REPO_DIR}/kali-config/variant-spectranox"
echo "[3/6] Assembling custom variant overlay at ${VARIANT_DIR}..."
rm -rf "$VARIANT_DIR"
mkdir -p \
  "$VARIANT_DIR/package-lists" \
  "$VARIANT_DIR/hooks/live" \
  "$VARIANT_DIR/includes.chroot/etc/spectranox" \
  "$VARIANT_DIR/includes.chroot/usr/local/bin" \
  "$VARIANT_DIR/includes.chroot/usr/share/backgrounds/spectranox" \
  "$VARIANT_DIR/includes.binary"

# Copy package list matching OS_DESKTOP / OS_PACKAGE_TIER
if [[ "$OS_DESKTOP" == "minimal" || "$OS_PACKAGE_TIER" == "minimal" ]]; then
  cp /workspace/live-build/package-lists/spectranox-minimal.list.chroot \
     "$VARIANT_DIR/package-lists/spectranox.list.chroot"
else
  cp /workspace/live-build/package-lists/spectranox-default.list.chroot \
     "$VARIANT_DIR/package-lists/spectranox.list.chroot"
  if [[ "$OS_DESKTOP" == "kde" ]]; then
    sed -i 's/kali-desktop-xfce/kali-desktop-kde/g' "$VARIANT_DIR/package-lists/spectranox.list.chroot"
  elif [[ "$OS_DESKTOP" == "gnome" ]]; then
    sed -i 's/kali-desktop-xfce/kali-desktop-gnome/g' "$VARIANT_DIR/package-lists/spectranox.list.chroot"
  fi
  if [[ "$OS_PACKAGE_TIER" == "large" ]]; then
    echo "kali-linux-large" >> "$VARIANT_DIR/package-lists/spectranox.list.chroot"
  fi
fi

# Apply Parrot OS Tool Parity package lists + stage Parrot-exclusive .deb cache
OS_PARROT_PARITY="${OS_PARROT_PARITY:-core}"
if [[ "$OS_PARROT_PARITY" == "core" || "$OS_PARROT_PARITY" == "everything" ]]; then
  echo "  -> Including Parrot OS Parity package list (profile: ${OS_PARROT_PARITY})..."
  cp /workspace/live-build/package-lists/parrot-compat-core.list.chroot \
     "$VARIANT_DIR/package-lists/parrot-compat-core.list.chroot"
  if [[ "$OS_PARROT_PARITY" == "everything" ]]; then
    cp /workspace/live-build/package-lists/parrot-compat-extra.list.chroot \
       "$VARIANT_DIR/package-lists/parrot-compat-extra.list.chroot"
  fi

  # Ensure Parrot-exclusive .debs are cached under /build/parrot-debs and stage them
  if [[ ! -d "${BUILD_DIR}/parrot-debs" ]] || [[ -z "$(ls -A "${BUILD_DIR}/parrot-debs"/*.deb 2>/dev/null || true)" ]]; then
    echo "  -> Fetching SHA256-verified Parrot-exclusive .debs..."
    python3 /workspace/live-build/scripts/resolve-parrot-debs.py
  fi
  if [[ -d "${BUILD_DIR}/parrot-debs" ]] && [[ -n "$(ls -A "${BUILD_DIR}/parrot-debs"/*.deb 2>/dev/null || true)" ]]; then
    mkdir -p "$VARIANT_DIR/includes.chroot/opt/parrot-debs"
    cp "${BUILD_DIR}/parrot-debs"/*.deb "$VARIANT_DIR/includes.chroot/opt/parrot-debs/"
    echo "  -> Staged $(ls -1 "$VARIANT_DIR/includes.chroot/opt/parrot-debs"/*.deb | wc -l) verified Parrot-exclusive .deb packages."
  fi
fi

# Packs: extra package lists named in OS_PACKS (os-config.env), separated by spaces.
# Each name is the file live-build/package-lists/pack-<name>.list.chroot.
# The minimal tier takes none; an empty OS_PACKS means no pack.
OS_PACKS="${OS_PACKS-features forensics}"
if [[ "$OS_DESKTOP" != "minimal" && "$OS_PACKAGE_TIER" != "minimal" ]]; then
  for pack in $OS_PACKS; do
    pack_list="/workspace/live-build/package-lists/pack-${pack}.list.chroot"
    if [[ ! -f "$pack_list" ]]; then
      echo "ERROR: OS_PACKS names the pack '${pack}', but ${pack_list} does not exist." >&2
      exit 1
    fi
    sed 's/\r$//' "$pack_list" > "$VARIANT_DIR/package-lists/pack-${pack}.list.chroot"
    echo "  -> Including pack '${pack}' ($(grep -c -v -E '^[[:space:]]*(#|$)' "$pack_list") packages)..."
  done
fi

# APT rules: packages that must never come in, not even as a "recommended" extra of
# another package (live-build/apt/*.pref). live-build copies config/archives/*.pref into
# /etc/apt/preferences.d before it installs the first package and again into the finished
# system. (A name ending in .pref.chroot would be taken out again at the end of the build.)
mkdir -p "$VARIANT_DIR/archives"
for pref in /workspace/live-build/apt/*.pref; do
  [[ -f "$pref" ]] || continue
  sed 's/\r$//' "$pref" > "$VARIANT_DIR/archives/$(basename "$pref")"
  echo "  -> APT rule $(basename "$pref"): never install $(sed -n 's/^Package: //p' "$pref" | tr '\n' ' ')"
done

# Copy sanitized os-config.env & deepseek-ctl into chroot, plus boot metadata into binary stage
sed 's/\r$//' "$CONFIG_FILE" > "$VARIANT_DIR/includes.chroot/etc/spectranox/os-config.env"
sed 's/\r$//' /workspace/llm/guardrails.default.json > "$VARIANT_DIR/includes.chroot/etc/spectranox/guardrails.json"
sed 's/\r$//' /workspace/llm/ethics-legal-policy.default.json > "$VARIANT_DIR/includes.chroot/etc/spectranox/ethics-legal-policy.json"
# Owner changes 22 and 27: the AI's rules are not editable by an ordinary user. They and
# the folder that holds them install owned by root (includes.chroot is laid down as root)
# and writable only by root, so a user cannot change them to get past the limits.
chown 0:0 "$VARIANT_DIR/includes.chroot/etc/spectranox" \
          "$VARIANT_DIR/includes.chroot/etc/spectranox/guardrails.json" \
          "$VARIANT_DIR/includes.chroot/etc/spectranox/ethics-legal-policy.json"
chmod 0755 "$VARIANT_DIR/includes.chroot/etc/spectranox"
chmod 0644 "$VARIANT_DIR/includes.chroot/etc/spectranox/guardrails.json"
chmod 0644 "$VARIANT_DIR/includes.chroot/etc/spectranox/ethics-legal-policy.json"
mkdir -p "$VARIANT_DIR/includes.chroot/etc/spectranox/workflows"
for wf in /workspace/llm/workflows-default/*.md; do
  [[ -f "$wf" ]] && sed 's/\r$//' "$wf" > "$VARIANT_DIR/includes.chroot/etc/spectranox/workflows/$(basename "$wf")"
done
cat > "$VARIANT_DIR/includes.binary/spectranox-boot.env" <<EOF
OS_NAME="${OS_NAME}"
OS_VERSION="${OS_VERSION}"
OS_CODENAME="${OS_CODENAME}"
OS_USER="${OS_USER}"
OS_HOSTNAME="${OS_HOSTNAME}"
EOF
sed 's/\r$//' /workspace/llm/deepseek-ctl.sh > "$VARIANT_DIR/includes.chroot/usr/local/bin/deepseek-ctl"
chmod +x "$VARIANT_DIR/includes.chroot/usr/local/bin/deepseek-ctl"
sed 's/\r$//' /workspace/llm/spectranox-rag.py > "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox-rag"
chmod +x "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox-rag"
sed 's/\r$//' /workspace/llm/spectranox-cli.py > "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox"
chmod +x "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox"
mkdir -p "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox"
for pyf in desktop_planner.py spectranox_defaults.py spectranox_banner_art.py spectranox_customization.py spectranox_os_actions.py spectranox_kali_tools.py spectranox_teach.py spectranox_macros.py spectranox-defense.py spectranox_engage_state.py spectranox_tor_identity.py spectranox_opsec_switch.py spectranox_astrarex.py spectranox_owasp.py spectranox-studio.py generate-spectranox-dataset.py train-spectranox-security-ai.py build-spectranox-model.py; do
  sed 's/\r$//' "/workspace/llm/${pyf}" > "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/${pyf}"
done
# The defensive knowledge base (MITRE ATT&CK + CAPEC) that the defense_lookup tool reads.
mkdir -p "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/defense-knowledge"
sed 's/\r$//' /workspace/llm/defense-knowledge/defense-knowledge.json > "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/defense-knowledge/defense-knowledge.json"
# The `spectranox-macro` command runs a saved or preset automation (also how a scheduled job runs one).
chmod +x "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/spectranox_macros.py"
ln -sf /usr/local/lib/spectranox/spectranox_macros.py "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox-macro"
# `spectranox-defense "<attack>"` answers how to defend against it (the tool list names this command;
# until 2026-12-30 only the AI could reach it, the command itself was not there).
[[ -f "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/spectranox-defense.py" ]] && chmod +x "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/spectranox-defense.py"
ln -sf /usr/local/lib/spectranox/spectranox-defense.py "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox-defense"
# The extra tool collection: its engine and its list beside the other libraries. Nothing of
# the collection itself is installed; a tool comes in only when the user asks and confirms.
for part in spectranox_blackarch.py blackarch-pack.json; do
  sed 's/\r$//' "/workspace/llm/${part}" > "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/${part}"
done
chmod +x "$VARIANT_DIR/includes.chroot/usr/local/lib/spectranox/spectranox-studio.py"
ln -sf /usr/local/lib/spectranox/spectranox-studio.py "$VARIANT_DIR/includes.chroot/usr/local/bin/spectranox-studio"
mkdir -p "$VARIANT_DIR/includes.chroot/usr/bin"
ln -sf /usr/local/bin/spectranox-studio "$VARIANT_DIR/includes.chroot/usr/bin/spectranox-studio"
ln -sf /usr/local/bin/spectranox "$VARIANT_DIR/includes.chroot/usr/bin/spectranox"
ln -sf /usr/local/bin/spectranox-rag "$VARIANT_DIR/includes.chroot/usr/bin/spectranox-rag"
ln -sf /usr/local/bin/deepseek-ctl "$VARIANT_DIR/includes.chroot/usr/bin/spectranox-ai"
ln -sf /usr/local/bin/deepseek-ctl "$VARIANT_DIR/includes.chroot/usr/bin/deepseek-ctl"

# Bake ARTEX v0.7.2 (github.com/BaaRai/ARTEX) + PostgreSQL bootstrap + Ollama bridge + desktop launcher
bash <(sed 's/\r$//' /workspace/live-build/scripts/install-artex.sh) "$VARIANT_DIR/includes.chroot"

# Patch official Kali live-build-config hardcoded 'kali/kali' credentials -> OS_USER / OS_PASSWORD
echo "  -> Patching Kali live-build-config defaults to user=${OS_USER}, password=(configured), hostname=${OS_HOSTNAME}..."
if [[ -f "${LB_REPO_DIR}/kali-config/common/bootloaders/syslinux_common/live.cfg.in" ]]; then
  sed -i "s/username=kali/username=${OS_USER}/g; s/hostname=kali/hostname=${OS_HOSTNAME}/g" \
    "${LB_REPO_DIR}/kali-config/common/bootloaders/syslinux_common/live.cfg.in"
fi

if [[ -f "${LB_REPO_DIR}/auto/config" ]]; then
  if ! grep -q "username=${OS_USER}" "${LB_REPO_DIR}/auto/config"; then
    sed -i "s|--bootappend-live \"boot=live components|--bootappend-live \"boot=live components username=${OS_USER} hostname=${OS_HOSTNAME} nowatchdog nmi_watchdog=0 zswap.enabled=0|g" \
      "${LB_REPO_DIR}/auto/config"
    sed -i "s|--bootappend-live-failsafe \"boot=live components|--bootappend-live-failsafe \"boot=live components username=${OS_USER} hostname=${OS_HOSTNAME}|g" \
      "${LB_REPO_DIR}/auto/config"
  fi
  # Rebrand ISO9660 volume label, application, and publisher metadata
  sed -i "s|--iso-application \"Kali Linux\"|--iso-application \"${OS_NAME}\"|g" "${LB_REPO_DIR}/auto/config"
  sed -i "s|--iso-publisher \"Kali\"|--iso-publisher \"${OS_NAME}\"|g" "${LB_REPO_DIR}/auto/config"
  sed -i "s|--iso-volume \"Kali Live\"|--iso-volume \"${OS_NAME} ${OS_VERSION}\"|g" "${LB_REPO_DIR}/auto/config"
fi

# Override common kali.conf so LIVE_USERNAME & LIVE_HOSTNAME are always OS_USER / OS_HOSTNAME
mkdir -p "${LB_REPO_DIR}/kali-config/common/includes.chroot/etc/live/config.conf.d"
cat > "${LB_REPO_DIR}/kali-config/common/includes.chroot/etc/live/config.conf.d/kali.conf" <<EOF
LIVE_HOSTNAME="${OS_HOSTNAME}"
LIVE_USERNAME="${OS_USER}"
LIVE_USER_FULLNAME="${OS_NAME} User"
LIVE_USER_DEFAULT_GROUPS="adm dialout cdrom floppy sudo audio dip video plugdev users netdev bluetooth scanner wireshark"
EOF

# Override Kali's 0031-kali-user-setup so live-boot configures OS_USER with OS_PASSWORD (never hardcoded kali/kali)
mkdir -p "${LB_REPO_DIR}/kali-config/common/includes.chroot/usr/lib/live/config"
cat > "${LB_REPO_DIR}/kali-config/common/includes.chroot/usr/lib/live/config/0031-kali-user-setup" <<EOF
#!/bin/sh
if [ -e /var/lib/live/config/kali-user-setup ]; then
    exit 0
fi

TARGET_USER="${OS_USER}"
TARGET_PASS="${OS_PASSWORD}"
TARGET_SHELL="${OS_SHELL}"

if id "\${TARGET_USER}" >/dev/null 2>&1; then
    echo "\${TARGET_USER}:\${TARGET_PASS}" | chpasswd
    if [ -x "\${TARGET_SHELL}" ]; then
        chsh --shell "\${TARGET_SHELL}" "\${TARGET_USER}" || true
    fi
    addgroup --system kaboxer 2>/dev/null || true
    addgroup --system wireshark 2>/dev/null || true
    for grp in adm dialout kaboxer vboxsf wireshark sudo; do
        getent group "\$grp" >/dev/null 2>&1 && usermod -a -G "\$grp" "\${TARGET_USER}" || true
    done
fi

touch /var/lib/live/config/kali-user-setup
EOF
chmod +x "${LB_REPO_DIR}/kali-config/common/includes.chroot/usr/lib/live/config/0031-kali-user-setup"

# Installer answers: the hostname only. The installer asks for the account's full name, user
# name and password (the owner, 2026-12-23: no two installations share a password). Root stays
# locked and the new account gets sudo through the base system's own line in this file,
# "d-i passwd/root-login boolean false"; hook 0410 (debrand_iso.py) checks both installers.
# The hostname is given twice. netcfg/get_hostname answers the installer's question, but a name
# handed out by the network replaces that answer, and after a name the installer cannot use its
# network program puts the base system's name there. netcfg/hostname is the installer's own
# way to fix the name whatever the network says (debrand_iso.py adds it where it is missing).
PRESEED_FILE="${LB_REPO_DIR}/kali-config/common/includes.installer/preseed.cfg"
[[ -f "$PRESEED_FILE" ]] || { echo "ERROR: the installer answer file ${PRESEED_FILE} is missing" >&2; exit 1; }
grep -q '^d-i passwd/root-login boolean false' "$PRESEED_FILE" \
  || { echo "ERROR: ${PRESEED_FILE} no longer keeps root locked (passwd/root-login boolean false)" >&2; exit 1; }
cat >> "$PRESEED_FILE" <<EOF

# Spectranox OS hostname (the installer asks for the account's name and password)
d-i netcfg/get_hostname string ${OS_HOSTNAME}
d-i netcfg/hostname string ${OS_HOSTNAME}
EOF
# Two more answers (2026-12-31, both from real installations that stopped): the installer does
# not set up the network (debrand_iso.py NETWORK_SETUP_NOTE says why), and before its disk step
# it says so when the largest disk is too small (debrand_iso.py puts the program there).
cat >> "$PRESEED_FILE" <<'EOF'

d-i netcfg/enable boolean false
d-i partman/early_command string /usr/lib/spectranox/disk-size-check
# The boot loader goes onto the disk the system is on, without two questions about it.
d-i grub-installer/only_debian boolean true
d-i grub-installer/bootdev string default
EOF

# Copy hooks and ensure LF line endings + executable bits
for hook in /workspace/live-build/overlay/hooks/live/*; do
  base="$(basename "$hook")"
  sed 's/\r$//' "$hook" > "$VARIANT_DIR/hooks/live/$base"
  chmod +x "$VARIANT_DIR/hooks/live/$base"
done

# Optional: Stage Spectranox Redevil Linux binary if present
if [[ -f "${ARTIFACTS_DIR}/spectranox-redevil" ]]; then
  # Redevil uses the system WebKitGTK runtime on Linux.
  echo "libwebkit2gtk-4.1-0" >> "$VARIANT_DIR/package-lists/spectranox.list.chroot"
  mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-staging"
  cp "${ARTIFACTS_DIR}/spectranox-redevil" "$VARIANT_DIR/includes.chroot/opt/spectranox-staging/spectranox-redevil"
  chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-staging/spectranox-redevil"
  echo "  -> Staged Spectranox Redevil binary for ISO inclusion."
fi

# AstraREx (staged by stage-astrarex.sh): only files, so it goes straight into the system; says so when nothing is staged.
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-astrarex.sh) "$VARIANT_DIR/includes.chroot" "${ARTIFACTS_DIR}/astrarex"
# The quick starter of the spectranox command (its prepared copy is made by its timer at the first start).
bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-fast-start.sh) "$VARIANT_DIR/includes.chroot"

# The bug bounty set (top 50). Most tools come from the package lists; the rest
# (Go tools, Python tools) are built once into the artifacts folder and, with the
# project's own commands, laid into the system. Staging needs a network and Go;
# without them the own commands still go in and the apt tools still carry the set.
BUGBOUNTY_DIR="/workspace/live-build/bugbounty"
BUGBOUNTY_STAGE="${ARTIFACTS_DIR}/bugbounty"
if [[ -f "${BUGBOUNTY_DIR}/stage-go.sh" ]]; then
  echo "  -> Staging the bug bounty tools (Go, Python) into ${BUGBOUNTY_STAGE}..."
  mkdir -p "$BUGBOUNTY_STAGE"
  bash <(sed 's/\r$//' "${BUGBOUNTY_DIR}/stage-go.sh") "$BUGBOUNTY_STAGE" \
    || { echo "ERROR: the Go bug bounty tools could not be built" >&2; exit 1; }
  bash <(sed 's/\r$//' "${BUGBOUNTY_DIR}/stage-python.sh") "$BUGBOUNTY_STAGE" \
    || { echo "ERROR: the Python bug bounty tools could not be prepared" >&2; exit 1; }
fi
BUGBOUNTY_DIR="$BUGBOUNTY_DIR" bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-bugbounty-tools.sh) \
  "$VARIANT_DIR/includes.chroot" "$BUGBOUNTY_STAGE"

# Optional: Stage local Ollama models into ISO if explicitly enabled
if [[ "$BUNDLE_OLLAMA_MODELS" == "true" && -d /models/models ]]; then
  mkdir -p "$VARIANT_DIR/includes.chroot/var/lib/ollama/.ollama"
  if [[ -n "${BUNDLE_MODEL_TIERS:-}" ]]; then
    # Only the models of the listed tiers (and the blobs they use), not the whole store.
    echo "  -> Staging Ollama models for tiers '${BUNDLE_MODEL_TIERS}' into ISO (this will increase ISO size)..."
    python3 /workspace/live-build/scripts/stage-ollama-models.py /models/models \
      "$VARIANT_DIR/includes.chroot/var/lib/ollama/.ollama/models" --tiers "$BUNDLE_MODEL_TIERS"
  else
    echo "  -> BUNDLE_MODEL_TIERS is empty: staging the WHOLE Ollama model cache into ISO (every pulled model; this will increase ISO size)..."
    rsync -a /models/models "$VARIANT_DIR/includes.chroot/var/lib/ollama/.ollama/"
  fi
fi

# Rules every image meets once its packages are in (a live boot leaves the disks of
# the machine alone, ...): hook 0600 runs this file, and patch-iso-packages.sh runs the
# same file on a patched image. Staged whatever else is: an image without the
# branding kit holds lvm2 too.
mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop"
sed 's/\r$//' /workspace/live-build/scripts/apply-image-rules.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-image-rules.sh"
chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-image-rules.sh"
# Nothing a user sees names the base system (the owner, 2026-12-23): hook 0610 runs
# debrand_image.py in the chroot (menu, themes, browsers, terminal messages, an installed
# system's boot menu, and the apt hook that keeps it so), and hook 0410 runs
# debrand_iso.py on the ISO's own files. patch-iso-packages.sh runs the same two files.
# Its own folder: hook 0600 takes /opt/spectranox-desktop away before hook 0610 runs.
mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-names/debrand-assets"
sed 's/\r$//' /workspace/live-build/scripts/debrand_image.py > "$VARIANT_DIR/includes.chroot/opt/spectranox-names/debrand_image.py"
cp -r /workspace/live-build/home-ui/web /workspace/live-build/home-ui/activation \
  "$VARIANT_DIR/includes.chroot/opt/spectranox-names/debrand-assets/"
# Updates never stop to ask about a settings file the build changed, nor fail on what the
# build took out (package_settings.py): hook spectranox-package-settings.hook.chroot runs it
# after every other chroot hook (its name sorts after Kali's kali-hacks.chroot). It imports
# debrand_image.py from its own folder, so both are staged there.
mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-package-settings"
for f in package_settings.py debrand_image.py; do
  sed 's/\r$//' "/workspace/live-build/scripts/$f" > "$VARIANT_DIR/includes.chroot/opt/spectranox-package-settings/$f"
done

# 4. Install custom Spectranox boot sequence, Plymouth theme, GRUB/ISOLINUX splashes & 4K wallpapers
echo "[4/6] Staging custom Spectranox boot sequence & branding assets..."
BRAND_COMPILED="${BUILD_DIR}/branding-compiled"
if [[ ! -f "${BRAND_COMPILED}/plymouth/spectranox/spectranox.plymouth" ]] && [[ -f "${BUILD_DIR}/branding-kit/Spectranox-Blink-Part-2.tar.zst" ]]; then
  echo "  -> Compiling 360-frame Spectranox Blink boot sequence assets..."
  python3 /workspace/live-build/scripts/build-branding-assets.py
fi

if [[ -f "${BRAND_COMPILED}/plymouth/spectranox/spectranox.plymouth" ]]; then
  echo "  -> Installing the Spectranox loading animation (removing all Kali splashes)..."
  mkdir -p \
    "$VARIANT_DIR/includes.chroot/usr/share/plymouth" \
    "$VARIANT_DIR/includes.chroot/usr/share/backgrounds/spectranox" \
    "$VARIANT_DIR/includes.chroot/boot/grub"
  # The loading animation is the project's own folder (live-build/boot-animation/theme:
  # a script and a few pieces, 3 MB), no longer the 360 pictures of the branding kit.
  bash <(sed 's/\r$//' /workspace/live-build/scripts/apply-boot-animation.sh) "$VARIANT_DIR/includes.chroot" /workspace/live-build/boot-animation/theme
  rsync -a "${BRAND_COMPILED}/wallpapers/" "$VARIANT_DIR/includes.chroot/usr/share/backgrounds/spectranox/"
  if [[ -d "${BRAND_COMPILED}/desktop-branding" ]]; then
    rsync -a "${BRAND_COMPILED}/desktop-branding/" "$VARIANT_DIR/includes.chroot/"
  fi
  if [[ -f "${BRAND_COMPILED}/whiskermenu/libwhiskermenu.so" ]]; then
    mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop"
    cp "${BRAND_COMPILED}/whiskermenu/libwhiskermenu.so" "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/libwhiskermenu.so"
    sed 's/\r$//' /workspace/live-build/scripts/apply-desktop-branding.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-desktop-branding.sh"
    chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-desktop-branding.sh"
  fi
  mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop"
  sed 's/\r$//' /workspace/live-build/scripts/build-params.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/build-params.sh"
  sed 's/\r$//' /workspace/live-build/scripts/hw-thresholds.env > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/hw-thresholds.env"
  sed 's/\r$//' /workspace/live-build/scripts/apply-os-optimizations.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-os-optimizations.sh"
  sed 's/\r$//' /workspace/live-build/scripts/apply-hacker-terminal.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-hacker-terminal.sh"
  sed 's/\r$//' /workspace/live-build/scripts/apply-default-desktop-layout.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-default-desktop-layout.sh"
  sed 's/\r$//' /workspace/live-build/scripts/install-plymouth-boot-sync.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/install-plymouth-boot-sync.sh"
  sed 's/\r$//' /workspace/live-build/scripts/apply-on-demand-services.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-on-demand-services.sh"
  chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-on-demand-services.sh"
  sed 's/\r$//' /workspace/live-build/scripts/apply-home-ui.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-home-ui.sh"
  chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-home-ui.sh"
  mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/home-ui"
  cp /workspace/live-build/home-ui/spectranox-shell.py /workspace/live-build/home-ui/spectranox-shell "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/home-ui/"
  # The launchers of the Spectranox tools and the session start of the remote link: apply-home-ui.sh
  # installs every file of home-ui/launchers and stops when there is none.
  cp -r /workspace/live-build/home-ui/launchers "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/home-ui/"
  chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-os-optimizations.sh" "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-hacker-terminal.sh" "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-default-desktop-layout.sh" "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/install-plymouth-boot-sync.sh"
  # `protocol` superuser command (lockdown / doomsday): staged with its two engine
  # sources so hook 0600 can install it into the chroot (see apply-doomsday.sh).
  sed 's/\r$//' /workspace/live-build/scripts/apply-doomsday.sh > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-doomsday.sh"
  chmod +x "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/apply-doomsday.sh"
  mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/doomsday-src"
  sed 's/\r$//' /workspace/llm/spectranox_doomsday.py > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/doomsday-src/spectranox_doomsday.py"
  sed 's/\r$//' /workspace/llm/spectranox-protocol.py > "$VARIANT_DIR/includes.chroot/opt/spectranox-desktop/doomsday-src/spectranox-protocol.py"
  cp "${BRAND_COMPILED}/boot/grub-splash.png" "$VARIANT_DIR/includes.chroot/boot/grub/splash.png"
  cp "${BRAND_COMPILED}/boot/grub-splash.png" "$VARIANT_DIR/includes.binary/spectranox-grub-splash.png"
  cp "${BRAND_COMPILED}/boot/isolinux-splash.png" "$VARIANT_DIR/includes.binary/spectranox-isolinux-splash.png"

  # Directly overwrite Kali bootloader splashes & zero-overlap themes inside live-build-config
  if [[ -d "${LB_REPO_DIR}/kali-config/common/bootloaders/grub-pc" ]]; then
    cp "${BRAND_COMPILED}/boot/grub-splash.png" "${LB_REPO_DIR}/kali-config/common/bootloaders/grub-pc/splash.png"
    if [[ -d "${BRAND_COMPILED}/boot/grub-theme" ]]; then
      mkdir -p "${LB_REPO_DIR}/kali-config/common/bootloaders/grub-pc/theme"
      cp "${BRAND_COMPILED}/boot/grub-theme"/* "${LB_REPO_DIR}/kali-config/common/bootloaders/grub-pc/theme/"
      # The same theme for the boot menu of an installed system (hook 0610).
      mkdir -p "$VARIANT_DIR/includes.chroot/opt/spectranox-names/grub-theme"
      cp "${BRAND_COMPILED}/boot/grub-theme"/* "$VARIANT_DIR/includes.chroot/opt/spectranox-names/grub-theme/"
    fi
    if [[ -f "${BRAND_COMPILED}/boot/grub-config.cfg" ]]; then
      cp "${BRAND_COMPILED}/boot/grub-config.cfg" "${LB_REPO_DIR}/kali-config/common/bootloaders/grub-pc/config.cfg"
    fi
  fi
  if [[ -d "${LB_REPO_DIR}/kali-config/common/bootloaders/syslinux_common" ]]; then
    cp "${BRAND_COMPILED}/boot/isolinux-splash.png" "${LB_REPO_DIR}/kali-config/common/bootloaders/syslinux_common/splash.png"
    for f in stdmenu.cfg menu.cfg isolinux.cfg; do
      if [[ -f "${BRAND_COMPILED}/boot/isolinux/${f}" ]]; then
        cp "${BRAND_COMPILED}/boot/isolinux/${f}" "${LB_REPO_DIR}/kali-config/common/bootloaders/syslinux_common/${f}"
      fi
    done
  fi
else
  echo "  -> Branding kit not found; generating procedural wallpaper & splash..."
  echo "  -> WARNING: the Spectranox home screen, desktop layout, terminal theme, boot animation sync and"
  echo "     OS optimizations are staged together with the branding kit, so this image gets NONE of them."
  echo "     Put the kit in ${BUILD_DIR}/branding-kit and build again for a complete image."
  python3 /workspace/live-build/scripts/generate-wallpaper.py \
    "$VARIANT_DIR/includes.chroot/usr/share/backgrounds/spectranox/spectranox-wallpaper.png" \
    "$VARIANT_DIR/includes.binary/spectranox-isolinux-splash.png"
fi

# 5. Execute official live-build pipeline on native ext4 via fast Kali Cloudflare CDN
echo "[5/6] Running Kali live-build (--variant spectranox --arch ${OS_ARCH} --hostname ${OS_HOSTNAME} --mirror ${KALI_CDN_MIRROR})..."
cd "$LB_REPO_DIR"
./build.sh --variant spectranox --arch "$OS_ARCH" --hostname "$OS_HOSTNAME" --mirror "$KALI_CDN_MIRROR"

# 6. Collect final bootable ISO + SHA256 checksum & clean temporary chroot/binary scratch
echo "[6/6] Collecting built bootable ISO..."
BUILT_ISO="$(ls -t "${LB_REPO_DIR}"/output/*.iso "${LB_REPO_DIR}"/images/*.iso 2>/dev/null | head -n 1 || true)"
if [[ -z "$BUILT_ISO" || ! -f "$BUILT_ISO" ]]; then
  echo "ERROR: Build completed without producing an .iso file under ${LB_REPO_DIR}/output/ or images/" >&2
  exit 1
fi

# 6a. Rules 1 and 4 of apply-image-rules.sh, held against the image that was built.
#     Rule 1: a live boot from it must switch on no LVM volume group of the machine
#     it runs on. The initramfs hook of that rule only warns (it must never stop an
#     initramfs from being made), so the result is looked at here, before the ISO
#     goes to the output folder. Rule 4: no kernel file in /boot may be a hard link,
#     or an installation with /boot on its own partition loses the packaged file.
#     An installer remove list that names packages (hook 0450 empties it), and
#     packages needed by nothing (the installer's "autoremove" takes them out), stop
#     the ISO as well: a system installed from it would lack what the live one has.
# shellcheck source=image-checks.sh
source <(sed 's/\r$//' /workspace/live-build/scripts/image-checks.sh)
if ! check_built_iso "$BUILT_ISO" "${LB_REPO_DIR}/rule-check"; then
  echo "ERROR: the ISO that was built did not pass its checks (rules 1 and 4 of apply-image-rules.sh, the installer's" >&2
  echo "       remove list, what the installer's autoremove would take out, an ordinary account; see above)." >&2
  echo "       It was left at ${BUILT_ISO} and not put in the output folder." >&2
  exit 1
fi
echo "  live boot and the disks of the machine: ${LVM_NOTE}"
echo "  an installation with /boot on its own partition: ${BOOT_NOTE}"
echo "  the installer's remove list: ${REMOVE_NOTE}"
echo "  an installed system against the live one: ${INSTALL_NOTE}"
echo "  the installed system's account: ${ACCOUNT_NOTE}"

# 6a'. Spectranox's own programs, each by its path (image-checks.sh: product_files): the home
#      screen and its launchers, the AI command and its libraries, the cover switch, the extra
#      tool collection, the protocol command. A program that was written and never staged
#      stops the ISO here. Without the branding kit the home screen and the protocol command
#      are not staged at all (the warning of step 4), and the list is then only reported.
PARTS_MISSING="$(product_files_missing_of_iso "$BUILT_ISO" "${LB_REPO_DIR}/parts-check")" || {
  echo "ERROR: the ISO that was built could not be looked at for Spectranox's own programs. It was left at ${BUILT_ISO}." >&2
  exit 1
}
if [[ -n "$PARTS_MISSING" ]]; then
  if [[ -f "${BRAND_COMPILED}/plymouth/spectranox/spectranox.plymouth" ]]; then
    echo "ERROR: the ISO that was built lacks $(grep -c . <<< "$PARTS_MISSING") files of Spectranox's own programs:" >&2
    sed 's|^|         /|' <<< "$PARTS_MISSING" >&2
    echo "       It was left at ${BUILT_ISO} and not put in the output folder." >&2
    exit 1
  fi
  echo "  WARNING: built without the branding kit, the image lacks $(grep -c . <<< "$PARTS_MISSING") files of Spectranox's own programs:"
  sed 's|^|           /|' <<< "$PARTS_MISSING"
else
  echo "  Spectranox's own programs: all $(product_files | wc -l) files are in the image"
fi

FINAL_ISO="${OUTPUT_DIR}/${OS_ID}-${OS_VERSION}-${OS_ARCH}.iso"
mv -f "$BUILT_ISO" "$FINAL_ISO"
if [[ -f "${BUILT_ISO}.log" ]]; then
  mv -f "${BUILT_ISO}.log" "${FINAL_ISO}.build.log"
fi
sha256sum "$FINAL_ISO" > "${FINAL_ISO}.sha256"
sha512sum "$FINAL_ISO" > "${FINAL_ISO}.sha512"

# Reclaim ext4 scratch space after successful ISO export
rm -rf "${LB_REPO_DIR}/chroot" "${LB_REPO_DIR}/binary" "${LB_REPO_DIR}/cache/stages_rootfs" 2>/dev/null || true

# 6b. Bake the Spectranox Guard layer (license + signed integrity manifest +
#     tamper telemetry) into the squashfs and produce the detached ISO signature.
if [[ "${SPECTRANOX_GUARD:-true}" == "true" ]]; then
  echo "[6b] Baking Spectranox Guard (license/signing/tamper) and signing the ISO..."
  bash /workspace/live-build/security/apply-guard-to-iso.sh "$FINAL_ISO" "${GUARD_KEYDIR:-/build/keys}"
  # The guard step installs the control layer too (scope and permitted targets, Settings,
  # the conversation page, the remote link, the plans): the image it wrote holds each file.
  PARTS_MISSING="$(product_files_missing_of_iso "$FINAL_ISO" "${LB_REPO_DIR}/parts-check" guard)" || {
    echo "ERROR: ${FINAL_ISO} could not be looked at for the guard and the control layer." >&2
    exit 1
  }
  if [[ -n "$PARTS_MISSING" ]]; then
    echo "ERROR: ${FINAL_ISO} lacks $(grep -c . <<< "$PARTS_MISSING") files of the guard and the control layer:" >&2
    sed 's|^|         /|' <<< "$PARTS_MISSING" >&2
    echo "       Do not give this ISO out: without the control layer the limits on what may be scanned do not hold." >&2
    exit 1
  fi
  echo "  the guard and the control layer: all $(product_files guard | wc -l) files are in the image"
fi

# 6c. The AI's rules (the guardrails and the ethics/legal policy) must install so that a
#     user cannot edit them: root-owned, writable only by root (owner changes 22 and 27).
EDIT_BAD="$(protected_files_bad_of_iso "$FINAL_ISO" "${LB_REPO_DIR}/rules-check")" || {
  echo "ERROR: in ${FINAL_ISO} a user could edit the AI's rules, or the image could not be read:" >&2
  sed 's|^|         |' <<< "$EDIT_BAD" >&2
  echo "       Do not give this ISO out: a user could change the guardrails to get past the limits." >&2
  exit 1
}
echo "  the AI's rules: root-owned and only root can edit them"

echo "====================================================================="
echo "  SUCCESS! Standalone OS ISO Built:"
echo "  ISO    : ${FINAL_ISO}"
echo "  SHA256 : $(cat "${FINAL_ISO}.sha256")"
echo "  Size   : $(du -h "$FINAL_ISO" | awk '{print $1}')"
echo "====================================================================="
