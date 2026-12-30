#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Install ARTEX (github.com/BaaRai/ARTEX) Prebuilt Linux/AMD64 Release into
# Spectranox Security OS (Kali Linux) — works BOTH live (ROOT="") and offline
# inside an unpacked squashfs chroot (ROOT="/lb-work/.../squashfs-root").
# =============================================================================

ROOT="${1:-}"
ROOT="${ROOT%/}"
ARTEX_VERSION="${ARTEX_VERSION:-v0.7.2}"
ARTEX_VER_NUM="${ARTEX_VERSION#v}"
ARTEX_REPO="BaaRai/ARTEX"
ZIP_NAME="artex-${ARTEX_VER_NUM}-linux-amd64.zip"
RELEASE_BASE="https://github.com/${ARTEX_REPO}/releases/download/${ARTEX_VERSION}"
CACHE_DIR="${ARTEX_CACHE_DIR:-/build/cache/artex/${ARTEX_VERSION}}"
SCRIPTS_LLM_DIR="${SCRIPTS_LLM_DIR:-/workspace/llm}"
# Spectranox-authored skills overlaid on top of the ARTEX release skills (hexstrike,
# web-exploit-chains, cve-research, ...). Skipped gracefully if the dir is absent
# (e.g. a live ROOT="" run outside the build container).
ARTEX_EXTRA_SKILLS_DIR="${ARTEX_EXTRA_SKILLS_DIR:-/workspace/live-build/artex-skills}"

echo "[install-artex] Installing ARTEX ${ARTEX_VERSION} into '${ROOT:-/}'..."

TMP_DIR="$(mktemp -d /tmp/artex-install.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Fetch verified GitHub release zip + SHA256SUMS (uses verified cache if present)
if [[ -f "${CACHE_DIR}/${ZIP_NAME}" && -f "${CACHE_DIR}/SHA256SUMS" ]]; then
  echo "  [1/5] Using cached GitHub release ${ZIP_NAME} from ${CACHE_DIR}"
  cp "${CACHE_DIR}/${ZIP_NAME}" "${TMP_DIR}/${ZIP_NAME}"
  cp "${CACHE_DIR}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"
else
  echo "  [1/5] Downloading ${ZIP_NAME} & SHA256SUMS from ${RELEASE_BASE}..."
  curl -fsSL --retry 3 -o "${TMP_DIR}/${ZIP_NAME}" "${RELEASE_BASE}/${ZIP_NAME}"
  curl -fsSL --retry 3 -o "${TMP_DIR}/SHA256SUMS" "${RELEASE_BASE}/SHA256SUMS"
  if [[ -d "$(dirname "$CACHE_DIR")" && -w "$(dirname "$CACHE_DIR")" ]] || mkdir -p "$CACHE_DIR" 2>/dev/null; then
    cp "${TMP_DIR}/${ZIP_NAME}" "${CACHE_DIR}/${ZIP_NAME}" 2>/dev/null || true
    cp "${TMP_DIR}/SHA256SUMS" "${CACHE_DIR}/SHA256SUMS" 2>/dev/null || true
  fi
fi

echo "  [2/5] Verifying SHA-256 against GitHub SHA256SUMS..."
(cd "$TMP_DIR" && sha256sum --ignore-missing -c SHA256SUMS)

# 2. Extract into ${ROOT}/opt/artex with strict root-owned permissions for isolation
echo "  [3/5] Extracting release into ${ROOT}/opt/artex..."
mkdir -p "${TMP_DIR}/extract"
unzip -qo "${TMP_DIR}/${ZIP_NAME}" -d "${TMP_DIR}/extract"

SRC_DIR="${TMP_DIR}/extract"
if [[ ! -f "${SRC_DIR}/artex" ]]; then
  SRC_DIR="$(find "${TMP_DIR}/extract" -maxdepth 2 -name artex -type f -printf '%h\n' | head -n 1)"
fi
if [[ -z "$SRC_DIR" || ! -f "${SRC_DIR}/artex" ]]; then
  echo "[install-artex] ERROR: 'artex' binary not found inside ${ZIP_NAME}" >&2
  exit 1
fi

ARTEX_DEST="${ROOT}/opt/artex"
mkdir -p "${ARTEX_DEST}" "${ARTEX_DEST}/keys" "${ARTEX_DEST}/data" "${ROOT}/etc/artex"
install -m 0755 -o root -g root "${SRC_DIR}/artex" "${ARTEX_DEST}/artex"
[[ -f "${SRC_DIR}/start.sh" ]] && install -m 0755 -o root -g root "${SRC_DIR}/start.sh" "${ARTEX_DEST}/start.sh"
[[ -f "${SRC_DIR}/config.example.json" ]] && install -m 0644 -o root -g root "${SRC_DIR}/config.example.json" "${ARTEX_DEST}/config.example.json"

rm -rf "${ARTEX_DEST}/skills"
if [[ -d "${SRC_DIR}/skills" ]]; then
  cp -a "${SRC_DIR}/skills" "${ARTEX_DEST}/skills"
else
  mkdir -p "${ARTEX_DEST}/skills"
fi
echo "${ARTEX_VERSION}" > "${ARTEX_DEST}/VERSION"

# 2b. Overlay Spectranox-authored skills on top of the release skills, and keep a
# persistent copy under /usr/local/share so `artex-ctl update` (which re-copies the
# skills dir from each new release) can re-apply them after an upgrade.
EXTRA_SKILLS_STASH="${ROOT}/usr/local/share/spectranox/artex-skills"
if [[ -d "${ARTEX_EXTRA_SKILLS_DIR}" ]]; then
  echo "  [3b/5] Overlaying Spectranox extra skills from ${ARTEX_EXTRA_SKILLS_DIR}..."
  mkdir -p "${EXTRA_SKILLS_STASH}"
  for skill in "${ARTEX_EXTRA_SKILLS_DIR}"/*/; do
    skill="${skill%/}"
    [[ -f "${skill}/SKILL.md" ]] || continue
    name="$(basename "$skill")"
    rm -rf "${ARTEX_DEST:?}/skills/${name:?}" "${EXTRA_SKILLS_STASH:?}/${name:?}"
    cp -a "$skill" "${ARTEX_DEST}/skills/${name}"
    cp -a "$skill" "${EXTRA_SKILLS_STASH}/${name}"
    echo "        + ${name}"
  done
  chown -R root:root "${EXTRA_SKILLS_STASH}"
  chmod -R go-w "${EXTRA_SKILLS_STASH}"
else
  echo "  [3b/5] No extra-skills dir at ${ARTEX_EXTRA_SKILLS_DIR}; skipping skill overlay."
fi

chown root:root "${ARTEX_DEST}" "${ARTEX_DEST}/keys" "${ARTEX_DEST}/data" "${ARTEX_DEST}/VERSION" "${ROOT}/etc/artex"
chmod 0755 "${ARTEX_DEST}" "${ARTEX_DEST}/data"
chmod 0644 "${ARTEX_DEST}/VERSION"
chmod 0700 "${ARTEX_DEST}/keys"
chown -R root:root "${ARTEX_DEST}/skills"
chmod -R go-w "${ARTEX_DEST}/skills"

# 3. Install /etc/artex/artex.env template (only if not already customized)
if [[ ! -f "${ROOT}/etc/artex/artex.env" ]]; then
  cat > "${ROOT}/etc/artex/artex.env" <<'EOF'
# Optional overrides for ARTEX on Spectranox Security OS.
# Leave commented to auto-detect local Ollama or VirtualBox GPU bridge (10.0.2.2:11434)
# with spectranox-security-ai:latest.
#
# ARTEX_ADDR=127.0.0.1:8787
# ARTEX_PROXY=127.0.0.1:8788
# ARTEX_SANDBOX=off
# ARTEX_LLM_PROVIDER=ollama
# ARTEX_LLM_BASE_URL=http://10.0.2.2:11434/v1
# ARTEX_LLM_MODEL=spectranox-security-ai:latest
# ARTEX_LLM_PRIVATE_ENDPOINTS=10.0.2.2:11434,127.0.0.1:11434,localhost:11434
# ANTHROPIC_API_KEY=
# OPENAI_API_KEY=
EOF
  chown root:root "${ROOT}/etc/artex/artex.env"
  chmod 0600 "${ROOT}/etc/artex/artex.env"
fi

# 4. Install bootstrapper, artex-ctl CLI, systemd unit, and desktop launcher
echo "  [4/5] Installing artex-bootstrap, artex-ctl, systemd service & desktop launcher..."
mkdir -p "${ROOT}/usr/local/lib/spectranox" "${ROOT}/usr/local/bin" "${ROOT}/usr/bin" \
  "${ROOT}/etc/systemd/system" "${ROOT}/etc/systemd/system/multi-user.target.wants" \
  "${ROOT}/usr/share/applications"

sed 's/\r$//' "${SCRIPTS_LLM_DIR}/artex-bootstrap.sh" > "${ROOT}/usr/local/lib/spectranox/artex-bootstrap.sh"
sed 's/\r$//' "${SCRIPTS_LLM_DIR}/artex-ctl.sh" > "${ROOT}/usr/local/bin/artex-ctl"
chown root:root "${ROOT}/usr/local/lib/spectranox/artex-bootstrap.sh" "${ROOT}/usr/local/bin/artex-ctl"
chmod 0755 "${ROOT}/usr/local/lib/spectranox/artex-bootstrap.sh" "${ROOT}/usr/local/bin/artex-ctl"
ln -sf /usr/local/bin/artex-ctl "${ROOT}/usr/bin/artex-ctl"

cat > "${ROOT}/etc/systemd/system/artex.service" <<'EOF'
[Unit]
Description=ARTEX Autonomous Penetration Testing Platform
Documentation=https://github.com/BaaRai/ARTEX
After=network-online.target postgresql.service ollama.service
Wants=network-online.target postgresql.service ollama.service

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/opt/artex
ExecStart=/usr/local/lib/spectranox/artex-bootstrap.sh --exec
Restart=on-failure
RestartSec=3
TimeoutStopSec=30
LimitNOFILE=65536
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${ROOT}/etc/systemd/system/artex.service"

cat > "${ROOT}/usr/share/applications/artex-console.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=ARTEX Autonomous Pentest Console
GenericName=AI Penetration Testing Platform
Comment=Launch ARTEX (http://127.0.0.1:8787) powered by local PostgreSQL & Ollama bridge
Exec=xfce4-terminal --title="ARTEX Autonomous Pentest Console" -e "bash -lc 'artex-ctl open; echo; artex-ctl status; exec bash'"
Icon=spectranox-shield
Terminal=false
Categories=X-AIToolsFrameworks;X-SkillsUprise;Development;Security;
Keywords=artex;pentest;ai;autonomous;recon;security;
EOF
chmod 0644 "${ROOT}/usr/share/applications/artex-console.desktop"

# 5. Enable postgresql.service + artex.service (live or offline squashfs)
echo "  [5/5] Enabling postgresql.service and artex.service..."
if [[ -z "$ROOT" ]]; then
  systemctl daemon-reload
  systemctl enable postgresql.service >/dev/null 2>&1 || true
  systemctl enable artex.service >/dev/null 2>&1 || true
else
  # Offline squashfs: create WantedBy symlinks directly
  if [[ -f "${ROOT}/usr/lib/systemd/system/postgresql.service" ]]; then
    ln -sf /usr/lib/systemd/system/postgresql.service "${ROOT}/etc/systemd/system/multi-user.target.wants/postgresql.service"
  elif [[ -f "${ROOT}/lib/systemd/system/postgresql.service" ]]; then
    ln -sf /lib/systemd/system/postgresql.service "${ROOT}/etc/systemd/system/multi-user.target.wants/postgresql.service"
  fi
  ln -sf /etc/systemd/system/artex.service "${ROOT}/etc/systemd/system/multi-user.target.wants/artex.service"
fi

echo "[install-artex] DONE! Installed ARTEX ${ARTEX_VERSION} in '${ROOT:-/}'."
