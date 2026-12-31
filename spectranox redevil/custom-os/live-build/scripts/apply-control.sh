#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# apply-control.sh ROOT [LLM_DIR] [LIVE_BUILD_DIR]
# -----------------------------------------------------------------------------
# Installs the Spectranox control layer into an unpacked OS root:
#   * the control hub and the modules behind the AI settings (scope policy,
#     hardware detection, model providers, settings store, model manager)
#   * the root service `spectranox-control` (license, notices, settings, model
#     downloads) and its systemd unit
#   * the commands `spectranox-control`, `spectranox-scope`, `spectranox-ai-settings`
#   * the user's account: the module the license screen uses for "Create your
#     account" and "Reset your password", and the `spectranox-account` command
#   * the Settings app and the notice toast, with their launcher and autostart
#   * the baked vendor defaults (control.json)
#   * the scope shims: for each scanner in the image, a link in /usr/local/bin
#     that checks the license's target policy before the real tool runs
#
# apply-guard.sh runs it as its last step, so it is in every guarded image and
# everything it installs is signed with the rest by sign-manifest.sh.
# Safe to run more than once. Works when run through a process substitution
# (it never looks at $0).
#
# SPECTRANOX_SCOPE_SHIMS=false   install everything except the scope shims
# =============================================================================

ROOT="${1:?usage: apply-control.sh ROOT [LLM_DIR] [LIVE_BUILD_DIR]}"
ROOT="${ROOT%/}"
LLM_DIR="${2:-/workspace/llm}"
LB_DIR="${3:-/workspace/live-build}"

strip_cr() { sed 's/\r$//' "$1"; }
need() { [[ -f "$1" ]] || { echo "  [control] ERROR: missing source file $1" >&2; exit 1; }; }

MODULES=(spectranox_control.py spectranox_policy.py spectranox_hardware.py
         spectranox_ai_providers.py spectranox_ai_settings.py spectranox_budget.py spectranox_models.py
         spectranox_account.py spectranox_chat.py spectranox_remote.py spectranox_voice.py
         spectranox_plans.py spectranox_website.py)
# source file in LLM_DIR : command name in /usr/local/bin
COMMANDS=("spectranox-control.py:spectranox-control"
          "spectranox-scope.py:spectranox-scope"
          "spectranox-ai.py:spectranox-ai-settings"
          "spectranox-account.py:spectranox-account"
          "spectranox-chat.py:spectranox-chat"
          "spectranox-voice.py:spectranox-voice")
GTK_APPS=(spectranox-settings.py spectranox-notifier.py)
# Tools that get a scope shim when the image has them.
SHIM_TOOLS=(nmap masscan zmap rustscan sqlmap nikto gobuster ffuf dirb dirsearch feroxbuster
            wfuzz nuclei hydra medusa ncrack patator wpscan whatweb wafw00f amass subfinder
            sublist3r dnsrecon dnsenum fierce sslscan sslyze testssl testssl.sh enum4linux
            enum4linux-ng smbmap crackmapexec netexec nxc commix xsser dalfox arjun)

# Nothing is changed unless every source is there.
for m in "${MODULES[@]}"; do need "$LLM_DIR/$m"; done
for pair in "${COMMANDS[@]}"; do need "$LLM_DIR/${pair%%:*}"; done
for g in "${GTK_APPS[@]}"; do need "$LB_DIR/home-ui/$g"; done
need "$LB_DIR/security/control.json"
need "$LB_DIR/security/units/spectranox-remote-link.service"

echo "  [control] installing into ${ROOT:-/}"
LIB="${ROOT}/usr/local/lib/spectranox"
BIN="${ROOT}/usr/local/bin"
SYSD="${ROOT}/etc/systemd/system"
install -d "$LIB" "$BIN" "${ROOT}/usr/bin" "$SYSD" "$SYSD/multi-user.target.wants" \
           "${ROOT}/usr/share/applications" "${ROOT}/etc/xdg/autostart" \
           "${ROOT}/var/lib/spectranox/control" "${ROOT}/var/lib/spectranox/settings" \
           "${ROOT}/var/lib/spectranox/models/jobs" "${ROOT}/var/lib/spectranox/account" \
           "${ROOT}/var/lib/spectranox/chat"
# account/: state.json says whether this machine is registered (anyone may read it);
# the proof of the license beside it is written 0600 by the account module itself.
chmod 0755 "${ROOT}/var/lib/spectranox" "${ROOT}/var/lib/spectranox/control" \
           "${ROOT}/var/lib/spectranox/settings" "${ROOT}/var/lib/spectranox/models" \
           "${ROOT}/var/lib/spectranox/models/jobs" "${ROOT}/var/lib/spectranox/account"
# website/: the secret of each user for the website; the control service makes the files (0600).
install -d -m 0700 "${ROOT}/var/lib/spectranox/website"
# chat/: the local conversation store, and link.json when remote control is on; root only,
# because it holds the user's conversations.
chmod 0700 "${ROOT}/var/lib/spectranox/chat"

INSTALLED=()

# --- modules and the baked defaults ----------------------------------------- #
for m in "${MODULES[@]}"; do
  strip_cr "$LLM_DIR/$m" > "$LIB/$m"
  chmod 0644 "$LIB/$m"
  INSTALLED+=("$LIB/$m")
done
strip_cr "$LB_DIR/security/control.json" > "$LIB/control.json"
chmod 0644 "$LIB/control.json"
INSTALLED+=("$LIB/control.json")

# --- commands ---------------------------------------------------------------- #
for pair in "${COMMANDS[@]}"; do
  src="${pair%%:*}"; name="${pair##*:}"
  strip_cr "$LLM_DIR/$src" > "$BIN/$name"
  chmod 0755 "$BIN/$name"
  ln -sf "/usr/local/bin/$name" "${ROOT}/usr/bin/$name"
  INSTALLED+=("$BIN/$name")
done

# --- Settings app and notice toast ------------------------------------------- #
for g in "${GTK_APPS[@]}"; do
  strip_cr "$LB_DIR/home-ui/$g" > "$LIB/$g"
  chmod 0755 "$LIB/$g"
  ln -sf "/usr/local/lib/spectranox/$g" "$BIN/${g%.py}"
  INSTALLED+=("$LIB/$g")
done

cat > "${ROOT}/usr/share/applications/spectranox-settings.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Spectranox Settings
Comment=AI, license, updates and notices
Exec=spectranox-settings
Icon=spectranox-shield
Terminal=false
Categories=Settings;X-Spectranox;
StartupWMClass=spectranox-settings
EOF
chmod 0644 "${ROOT}/usr/share/applications/spectranox-settings.desktop"
INSTALLED+=("${ROOT}/usr/share/applications/spectranox-settings.desktop")

# --- Date and time page: the person at the screen may change the time zone ---- #
# (only that one action of the clock service; see the rule file)
need "$LB_DIR/security/polkit/49-spectranox-timezone.rules"
# (the folder comes with the system, readable by its permission service: left as it is)
[[ -d "${ROOT}/etc/polkit-1/rules.d" ]] || install -d -m 0755 "${ROOT}/etc/polkit-1/rules.d"
strip_cr "$LB_DIR/security/polkit/49-spectranox-timezone.rules" > "${ROOT}/etc/polkit-1/rules.d/49-spectranox-timezone.rules"
chmod 0644 "${ROOT}/etc/polkit-1/rules.d/49-spectranox-timezone.rules"
INSTALLED+=("${ROOT}/etc/polkit-1/rules.d/49-spectranox-timezone.rules")

# The clock service changes /etc/localtime only. Some programs read the older name file
# /etc/timezone instead, and a few stop with an error when the two disagree. So when the
# clock file changes, and once at every start, the name file (if the system has one) is
# written again from it.
cat > "$LIB/timezone-name" <<'EOF'
#!/bin/sh
# Spectranox: keep /etc/timezone saying the same as /etc/localtime. Run by root's service.
[ -f /etc/timezone ] || exit 0
zone=$(readlink -f /etc/localtime 2>/dev/null) || exit 0
case "$zone" in
  /usr/share/zoneinfo/posix/*) zone=${zone#/usr/share/zoneinfo/posix/} ;;
  /usr/share/zoneinfo/right/*) zone=${zone#/usr/share/zoneinfo/right/} ;;
  /usr/share/zoneinfo/*)       zone=${zone#/usr/share/zoneinfo/} ;;
  *) exit 0 ;;
esac
[ -n "$zone" ] || exit 0
if [ "$(cat /etc/timezone 2>/dev/null)" = "$zone" ]; then
  # every program may read the name (one machine image had it readable by root only)
  [ "$(stat -c %a /etc/timezone 2>/dev/null)" = 644 ] || chmod 0644 /etc/timezone
  exit 0
fi
tmp=$(mktemp /etc/timezone.XXXXXX) || exit 0
printf '%s\n' "$zone" > "$tmp" && chmod 0644 "$tmp" && mv -f "$tmp" /etc/timezone || rm -f "$tmp"
EOF
chmod 0755 "$LIB/timezone-name"
INSTALLED+=("$LIB/timezone-name")
cat > "$SYSD/spectranox-timezone-name.path" <<'EOF'
[Unit]
Description=Spectranox: the time zone was changed

[Path]
# The folder, not the file: the clock file is a link that is swapped for a new one, and a
# watch on the link itself does not see that (tried on a real start). The helper does
# nothing when the two already agree.
PathChanged=/etc

[Install]
WantedBy=multi-user.target
EOF
cat > "$SYSD/spectranox-timezone-name.service" <<'EOF'
[Unit]
Description=Spectranox: keep the time zone's name file in step with the clock

[Service]
Type=oneshot
ExecStart=/usr/local/lib/spectranox/timezone-name

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$SYSD/spectranox-timezone-name.path" "$SYSD/spectranox-timezone-name.service"
ln -sf ../spectranox-timezone-name.path "$SYSD/multi-user.target.wants/spectranox-timezone-name.path"
ln -sf ../spectranox-timezone-name.service "$SYSD/multi-user.target.wants/spectranox-timezone-name.service"
INSTALLED+=("$SYSD/spectranox-timezone-name.path" "$SYSD/spectranox-timezone-name.service")

cat > "${ROOT}/etc/xdg/autostart/spectranox-notifier.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Spectranox Notices
Comment=Shows notices from the Spectranox control service
Exec=/usr/local/bin/spectranox-notifier
OnlyShowIn=XFCE;
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF
chmod 0644 "${ROOT}/etc/xdg/autostart/spectranox-notifier.desktop"
INSTALLED+=("${ROOT}/etc/xdg/autostart/spectranox-notifier.desktop")

# --- the service -------------------------------------------------------------- #
# It must start without a network (it serves the Settings app from its cache)
# and it reconnects by itself, so it does not wait for network-online.
cat > "$SYSD/spectranox-control.service" <<'EOF'
[Unit]
Description=Spectranox control service (license, notices, settings, model downloads)
After=network.target spectranox-guard-gate.service

[Service]
Type=simple
ExecStart=/usr/local/bin/spectranox-control watch
Restart=always
RestartSec=5
Nice=5

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$SYSD/spectranox-control.service"
ln -sf ../spectranox-control.service "$SYSD/multi-user.target.wants/spectranox-control.service"
INSTALLED+=("$SYSD/spectranox-control.service")
# --- the remote link: a root service, NOT enabled (the control service starts it when a
# person turns remote control on, and stops it when it is turned off) ------------------- #
strip_cr "$LB_DIR/security/units/spectranox-remote-link.service" > "$SYSD/spectranox-remote-link.service"
chmod 0644 "$SYSD/spectranox-remote-link.service"
rm -f "$SYSD/multi-user.target.wants/spectranox-remote-link.service"
INSTALLED+=("$SYSD/spectranox-remote-link.service")

# --- scope shims -------------------------------------------------------------- #
# A shim is a link named after a scanner. /usr/local/bin comes before /usr/bin
# on PATH (also under sudo), so the scanner's name reaches spectranox-scope,
# which checks the targets against the license policy and then runs the real
# tool. With an open policy it runs the tool at once.
has_real_tool() {
  local t="$1" d
  for d in usr/bin usr/sbin bin sbin; do
    [[ -d "${ROOT}/$d" && ! -L "${ROOT}/$d" ]] || continue
    [[ -e "${ROOT}/$d/$t" ]] && return 0
  done
  return 1
}
shims=0
shim_names=()
for t in "${SHIM_TOOLS[@]}"; do
  link="$BIN/$t"
  if [[ -L "$link" && "$(readlink "$link")" == "spectranox-scope" ]]; then
    if [[ "${SPECTRANOX_SCOPE_SHIMS:-true}" != "true" ]] || ! has_real_tool "$t"; then
      unlink "$link"                         # ours, and no longer wanted
    else
      shims=$((shims + 1)); shim_names+=("$t")
    fi
    continue
  fi
  [[ "${SPECTRANOX_SCOPE_SHIMS:-true}" == "true" ]] || continue
  [[ -e "$link" || -L "$link" ]] && continue  # something else owns that name: leave it
  has_real_tool "$t" || continue
  ln -s spectranox-scope "$link"
  shims=$((shims + 1)); shim_names+=("$t")
done
# Which tools were wrapped, kept beside the modules (so in the signed file list). The control
# service compares it with what is on disk and tells the vendor when a wrapper was removed.
: > "$LIB/scope-shims.list"
for t in "${shim_names[@]}"; do printf '%s\n' "$t" >> "$LIB/scope-shims.list"; done
chmod 0644 "$LIB/scope-shims.list"

# --- self-check ---------------------------------------------------------------- #
bad=0
for f in "${INSTALLED[@]}"; do
  if [[ ! -s "$f" ]]; then echo "  [control] ERROR: not installed: ${f#"$ROOT"}" >&2; bad=1; fi
done
for l in "$BIN/spectranox-settings" "$BIN/spectranox-notifier" \
         "$SYSD/multi-user.target.wants/spectranox-control.service"; do
  if [[ ! -L "$l" ]]; then echo "  [control] ERROR: link missing: ${l#"$ROOT"}" >&2; bad=1; fi
done
if command -v python3 >/dev/null 2>&1; then
  for f in "${INSTALLED[@]}"; do
    case "$f" in
      *.py|"$BIN"/spectranox-*)
        if ! python3 -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$f" 2>/dev/null; then
          echo "  [control] ERROR: does not parse as Python: ${f#"$ROOT"}" >&2; bad=1
        fi ;;
      *.json)
        if ! python3 -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$f" 2>/dev/null; then
          echo "  [control] ERROR: not valid JSON: ${f#"$ROOT"}" >&2; bad=1
        fi ;;
    esac
  done
fi
[[ "$bad" -eq 0 ]] || exit 1

# The tool collections: the engine spectranox-arsenal, its tool list, and the commands of
# live-build/union/features. A step of its own (apply-union-tools.sh), run from here so that it is
# in every image and signed with the rest.
if [[ -f "$LB_DIR/scripts/apply-union-tools.sh" ]]; then
  SPECTRANOX_LLM_DIR="$LLM_DIR" SPECTRANOX_UNION_DIR="$LB_DIR/union" \
    bash <(sed 's/\r$//' "$LB_DIR/scripts/apply-union-tools.sh") "${ROOT:-/}" \
    || { echo "  [control] ERROR: the tool collections could not be installed" >&2; exit 1; }
fi

echo "  [control] installed (${#INSTALLED[@]} files, ${shims} scope shims)"
