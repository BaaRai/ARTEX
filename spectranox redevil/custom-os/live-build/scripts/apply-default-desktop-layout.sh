#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Spectranox Security OS 1.0 — Default Desktop Tools & Exact Icon Arrangement
# Applies cleanly for ALL users (live user + any newly created/installed user)
# on any display output or resolution via XFCE 4.20 icons.screen.latest.rc
# migration + GIO executable launcher trust.
#
# Exact default desktop grid:
#   Col 0:                              Col 1:
#   Row 0: Trash                        Row 0: Home
#   Row 1: SkillsUprise Portal          Row 1: Spectranox Security AI Chat
#   Row 2: Spectranox AI Recon Terminal Row 2: File System
#   Row 3: rocket                       Row 3: (removable / shared folders)
#   Row 4: Tor Browser
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"
[[ -z "$ROOT" ]] && ROOT=""

echo "[spectranox-layout] Configuring default desktop tools, Tor Browser & icon layout in '${ROOT:-/}'..."

SKEL_DESK="${ROOT}/etc/skel/Desktop"
APPS_DIR="${ROOT}/usr/share/applications"
mkdir -p "$SKEL_DESK" "${ROOT}/etc/X11/Xsession.d" "${ROOT}/etc/xdg/autostart" "${ROOT}/usr/local/libexec"

# 1. Remove old cluttered desktop shortcuts so ONLY the curated Spectranox layout is shown
find "$SKEL_DESK" -maxdepth 1 -type f -name '*.desktop' -delete

# 2. Install the exact 5 default desktop launchers into /etc/skel/Desktop
DEFAULT_LAUNCHERS=(
  "skillsuprise-portal.desktop"
  "spectranox-ai-chat.desktop"
  "spectranox-ai-recon.desktop"
  "rocket.desktop"
  "org.torproject.torbrowser-launcher.desktop"
)

installed=0
for app in "${DEFAULT_LAUNCHERS[@]}"; do
  if [[ -f "${APPS_DIR}/${app}" ]]; then
    install -m 0755 "${APPS_DIR}/${app}" "${SKEL_DESK}/${app}"
    installed=$((installed + 1))
  else
    echo "  [WARN] Launcher not found in ${APPS_DIR}: ${app}" >&2
  fi
done
echo "  [OK] Staged ${installed}/5 curated desktop launchers into /etc/skel/Desktop"

# 3. Install universal per-user first-login desktop layout initializer (runs BEFORE xfdesktop!)
cat > "${ROOT}/usr/local/libexec/spectranox-init-desktop-layout.sh" <<'EOF'
#!/usr/bin/env bash
# Runs once per user on first graphical login BEFORE xfdesktop starts.
# Seeds the exact Spectranox desktop icon grid for any username & any monitor/resolution.
set -u

USER_HOME="${HOME:-}"
[[ -n "$USER_HOME" && -d "$USER_HOME" ]] || exit 0

MARKER_DIR="${USER_HOME}/.config/spectranox"
MARKER="${MARKER_DIR}/.desktop-layout-v1"
[[ -f "$MARKER" ]] && exit 0

DESK_DIR="${USER_HOME}/Desktop"
XF_DESK_DIR="${USER_HOME}/.config/xfce4/desktop"
mkdir -p "$MARKER_DIR" "$DESK_DIR" "$XF_DESK_DIR"

# Ensure the curated 5 default launchers exist in $HOME/Desktop (for any newly created user)
for app in \
  "skillsuprise-portal.desktop" \
  "spectranox-ai-chat.desktop" \
  "spectranox-ai-recon.desktop" \
  "rocket.desktop" \
  "org.torproject.torbrowser-launcher.desktop"
do
  if [[ ! -f "${DESK_DIR}/${app}" ]]; then
    if [[ -f "/etc/skel/Desktop/${app}" ]]; then
      cp "/etc/skel/Desktop/${app}" "${DESK_DIR}/${app}" 2>/dev/null || true
    elif [[ -f "/usr/share/applications/${app}" ]]; then
      cp "/usr/share/applications/${app}" "${DESK_DIR}/${app}" 2>/dev/null || true
    fi
  fi
  [[ -f "${DESK_DIR}/${app}" ]] && chmod 0755 "${DESK_DIR}/${app}" 2>/dev/null || true
done

# Seed XFCE 4.20 resolution/monitor-independent icon coordinates via icons.screen.latest.rc
# Only seed if the user does not already have an existing icons.screen0.yaml
if [[ ! -f "${XF_DESK_DIR}/icons.screen0.yaml" ]]; then
  cat > "${XF_DESK_DIR}/icons.screen.latest.rc" <<RC_EOF
[xfdesktop-version-4.10.3+-rcfile_format]
4.10.3+=true

[trash:///]
row=0
col=0

[${USER_HOME}]
row=0
col=1

[${DESK_DIR}/skillsuprise-portal.desktop]
row=1
col=0

[${DESK_DIR}/spectranox-ai-chat.desktop]
row=1
col=1

[${DESK_DIR}/spectranox-ai-recon.desktop]
row=2
col=0

[/]
row=2
col=1

[${DESK_DIR}/rocket.desktop]
row=3
col=0

[/media/sf_spectranox-knowledge]
row=3
col=1

[${DESK_DIR}/org.torproject.torbrowser-launcher.desktop]
row=4
col=0
RC_EOF
fi

touch "$MARKER"
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-init-desktop-layout.sh"

# Hook into Xsession.d so it executes BEFORE xfce4-session & xfdesktop start (zero flicker!)
cat > "${ROOT}/etc/X11/Xsession.d/95spectranox-desktop-layout" <<'EOF'
# Seed default Spectranox desktop icon arrangement before XFCE starts (once per user)
if [ -x /usr/local/libexec/spectranox-init-desktop-layout.sh ]; then
  /usr/local/libexec/spectranox-init-desktop-layout.sh >/dev/null 2>&1 || true
fi
EOF
chmod 0644 "${ROOT}/etc/X11/Xsession.d/95spectranox-desktop-layout"

# 4. One-shot GIO trust autostart (runs after session D-Bus/GVFS are up so desktop launchers
#    open immediately without XFCE's "Untrusted application launcher" prompt)
cat > "${ROOT}/usr/local/libexec/spectranox-trust-desktop-launchers.sh" <<'EOF'
#!/usr/bin/env bash
set -u
USER_HOME="${HOME:-}"
[[ -n "$USER_HOME" && -d "${USER_HOME}/Desktop" ]] || exit 0
MARKER="${USER_HOME}/.config/spectranox/.desktop-trust-v1"
[[ -f "$MARKER" ]] && exit 0

mkdir -p "${USER_HOME}/.config/spectranox"
if command -v gio >/dev/null 2>&1; then
  for f in "${USER_HOME}/Desktop"/*.desktop; do
    [[ -f "$f" ]] || continue
    chmod 0755 "$f" 2>/dev/null || true
    sha="$(sha256sum "$f" | awk '{print $1}')"
    gio set -t string "$f" metadata::xfce-exe-checksum "$sha" 2>/dev/null || true
  done
fi
touch "$MARKER"
exit 0
EOF
chmod 0755 "${ROOT}/usr/local/libexec/spectranox-trust-desktop-launchers.sh"

cat > "${ROOT}/etc/xdg/autostart/spectranox-trust-desktop-launchers.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Spectranox Desktop Launcher Trust
Comment=Mark default Spectranox desktop launchers as trusted for instant launch
Exec=/usr/local/libexec/spectranox-trust-desktop-launchers.sh
OnlyShowIn=XFCE;
X-GNOME-Autostart-enabled=true
NoDisplay=true
EOF

echo "  [OK] Installed universal per-user desktop layout hook (/etc/X11/Xsession.d/95spectranox-desktop-layout) & GIO trust autostart"
