#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Spectranox OS home screen: installs the Spectranox shell (top bar, clock widget
# and dock) into a rootfs and makes the XFCE session start it in place of
# xfce4-panel. The wallpaper is left exactly as it is. It also installs the launchers
# of the Spectranox tools (home-ui/launchers) and the session start of the remote link.
#
#   apply-home-ui.sh ROOT [SOURCE_DIR]
#
# Used by the fast ISO patchers, by live-build hook 0200 and by test-home-ui.sh.
# Safe to run more than once.
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"
SRC="${2:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../home-ui" 2>/dev/null && pwd || true)}"

if [[ -z "$SRC" || ! -f "$SRC/spectranox-shell.py" ]]; then
  echo "[spectranox-home-ui] ERROR: home-ui sources not found (looked in '${SRC}')" >&2
  exit 1
fi

echo "[spectranox-home-ui] Installing Spectranox home screen into '${ROOT:-/}'..."

install -d "${ROOT}/usr/local/share/spectranox-shell" "${ROOT}/usr/local/bin" "${ROOT}/etc/xdg/autostart"
sed 's/\r$//' "$SRC/spectranox-shell.py" > "${ROOT}/usr/local/share/spectranox-shell/shell.py"
sed 's/\r$//' "$SRC/spectranox-shell" > "${ROOT}/usr/local/bin/spectranox-shell"
chmod 0644 "${ROOT}/usr/local/share/spectranox-shell/shell.py"
chmod 0755 "${ROOT}/usr/local/bin/spectranox-shell"
echo "  [OK] Installed /usr/local/bin/spectranox-shell"

# The session starts the shell from this entry (the launcher allows only one shell per display).
cat > "${ROOT}/etc/xdg/autostart/spectranox-shell.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Spectranox Home Screen
Comment=Top bar, clock widget and dock of Spectranox OS
Exec=/usr/local/bin/spectranox-shell
OnlyShowIn=XFCE;
X-GNOME-Autostart-enabled=true
NoDisplay=true
DESKTOP

# --- launchers of the Spectranox tools (Applications menu, the bar's shield menu, the dock) --------
# Every file of home-ui/launchers goes to /usr/share/applications. A launcher names one picture
# (Icon=) and others to use in its place (X-Spectranox-IconFallback=): the first one this system
# really has is written into the installed file, so no entry is left without a picture.
icon_in_root() {
  [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
  local dir
  for dir in "${ROOT}/usr/share/pixmaps" "${ROOT}/usr/share/icons/hicolor" "${ROOT}/usr/share/icons"; do
    [[ -d "$dir" ]] || continue
    if [[ -n "$(find "$dir" \( -name "$1.svg" -o -name "$1.png" -o -name "$1.xpm" \) -print -quit 2>/dev/null)" ]]; then
      return 0
    fi
  done
  return 1
}

install -d "${ROOT}/usr/share/applications"
# The AI terminal opens as wide as its start-up screen, from the menus too (the dock: shell.py).
AI_ENTRY="${ROOT}/usr/share/applications/spectranox-ai-chat.desktop"
if [[ -f "$AI_ENTRY" ]] && ! grep -q -- '--geometry=' "$AI_ENTRY"; then
  sed -i 's/^Exec=xfce4-terminal /Exec=xfce4-terminal --geometry=150x36 /' "$AI_ENTRY"
fi
LAUNCHERS=0
for launcher in "$SRC"/launchers/*.desktop; do
  [[ -f "$launcher" ]] || continue
  dest="${ROOT}/usr/share/applications/$(basename "$launcher")"
  sed 's/\r$//' "$launcher" > "$dest"
  icon="$(sed -n 's/^Icon=//p' "$dest" | head -n 1)"
  if ! icon_in_root "$icon"; then
    IFS=';' read -r -a others <<< "$(sed -n 's/^X-Spectranox-IconFallback=//p' "$dest" | head -n 1)"
    for other in "${others[@]:-}"; do
      if [[ -n "$other" ]] && icon_in_root "$other"; then
        sed -i "s/^Icon=.*/Icon=${other}/" "$dest"
        break
      fi
    done
  fi
  chmod 0644 "$dest"
  LAUNCHERS=$((LAUNCHERS + 1))
done
if [[ "$LAUNCHERS" -eq 0 ]]; then
  echo "[spectranox-home-ui] ERROR: no launchers found in '${SRC}/launchers'" >&2
  exit 1
fi
echo "  [OK] Installed ${LAUNCHERS} launchers into /usr/share/applications"

# --- the remote control link starts with the session ----------------------------------------------
# The entry's text belongs to the conversation program (its autostart_entry()). When that program
# does not offer it, the stand-by entry of home-ui/launchers/autostart is installed in its place.
python3 -B - "$SRC" "${ROOT:-/}" <<'PY'
import os, subprocess, sys

src, root = sys.argv[1], sys.argv[2]
dest = os.path.join(root, "etc/xdg/autostart/spectranox-remote-link.desktop")
standby = os.path.join(src, "launchers", "autostart", "spectranox-remote-link.desktop")
ASK = (
    "import sys\n"
    "from importlib.machinery import SourceFileLoader\n"
    "from importlib.util import module_from_spec, spec_from_loader\n"
    "loader = SourceFileLoader('spectranox_chat_for_autostart', sys.argv[1])\n"
    "mod = module_from_spec(spec_from_loader(loader.name, loader))\n"
    "loader.exec_module(mod)\n"
    "sys.stdout.write(mod.autostart_entry())\n"
)


def good(text):
    """Only a small desktop entry that starts the conversation program is taken."""
    if not isinstance(text, str) or not 0 < len(text) < 4096 or "\x00" in text:
        return False
    lines = [line.strip() for line in text.replace("\r", "").split("\n")]
    execs = [line for line in lines if line.startswith("Exec=")]
    return bool(lines) and lines[0] == "[Desktop Entry]" and len(execs) == 1 and "spectranox-chat" in execs[0]


text, came_from = None, "the stand-by entry"
places = [os.environ.get("SPECTRANOX_CHAT_FILE") or "",
          os.path.join(src, "..", "..", "llm", "spectranox-chat.py"),
          os.path.join(root, "usr/local/lib/spectranox/spectranox-chat.py"),
          os.path.join(root, "usr/local/bin/spectranox-chat")]
for place in places:
    if not place or not os.path.isfile(place):
        continue
    try:
        with open(place, encoding="utf-8", errors="replace") as fh:
            if "def autostart_entry" not in fh.read():
                continue
        got = subprocess.run([sys.executable, "-B", "-c", ASK, place], capture_output=True, text=True,
                             timeout=30, stdin=subprocess.DEVNULL)
    except Exception:
        continue
    if got.returncode == 0 and good(got.stdout):
        text, came_from = got.stdout, "the conversation program's own entry"
        break
if text is None:
    with open(standby, encoding="utf-8") as fh:
        text = fh.read()
text = text.replace("\r", "")
if not text.endswith("\n"):
    text += "\n"
os.makedirs(os.path.dirname(dest), exist_ok=True)
with open(dest, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
os.chmod(dest, 0o644)
print("  [OK] Remote control link starts with the session (%s)" % came_from)
PY

python3 - "${ROOT:-/}" <<'PY'
import os, re, sys

root = sys.argv[1]
tops = [os.path.join(root, p) for p in ("etc/skel", "etc/xdg", "usr/share/desktop-base", "usr/share/kali-themes")]
found = {"xfce4-session.xml": [], "xfce4-keyboard-shortcuts.xml": [], "xfce4-desktop.xml": []}
for top in tops:
    for dirpath, _dirs, files in os.walk(top):
        for name in files:
            if name in found:
                found[name].append(os.path.join(dirpath, name))


def rewrite(path, fn):
    with open(path, encoding="utf-8") as fh:
        old = fh.read()
    new = fn(old)
    if new != old:
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new)
        return True
    return False


# 1. the session no longer starts xfce4-panel. The Spectranox shell is started by the autostart
#    entry instead of the session's own client list: the session waits for each listed client to
#    register with it before it starts the next one, which would hold back the wallpaper.
def drop_panel(text):
    m = re.search(r'<property name="Client(\d+)_Command" type="array">\s*'
                  r'<value type="string" value="(?:xfce4-panel|spectranox-shell)"/>', text)
    if not m:
        return text
    n = int(m.group(1))
    text = re.sub(r'[ \t]*<property name="Client%d_Command" type="array">.*?</property>\n?' % n, '', text,
                  count=1, flags=re.S)
    text = re.sub(r'[ \t]*<property name="Client%d_(?:Priority|PerScreen)"[^>]*/>\n?' % n, '', text)
    later = sorted({int(i) for i in re.findall(r'name="Client(\d+)_', text) if int(i) > n})
    for i in later:
        text = text.replace('name="Client%d_' % i, 'name="Client%d_' % (i - 1))
    return re.sub(r'(<property name="Count" type="int" value=")(\d+)',
                  lambda c: c.group(1) + str(int(c.group(2)) - 1), text, count=1)


n = sum(rewrite(p, drop_panel) for p in found["xfce4-session.xml"])
print(f"  [OK] xfce4-panel removed from the session's client list ({n} of "
      f"{len(found['xfce4-session.xml'])} session files changed)")

# 2. menu shortcuts (Super, Alt+F1, Ctrl+Esc) open the application finder: the panel menu is gone
n = sum(rewrite(p, lambda t: re.sub(r'value="xfce4-popup-whiskermenu[^"]*"', 'value="xfce4-appfinder"', t))
        for p in found["xfce4-keyboard-shortcuts.xml"])
print(f"  [OK] Menu shortcuts open the application finder ({n} shortcut files changed)")

# 3. a clean desktop: no icons on the wallpaper (the files in ~/Desktop stay where they are)
STYLE = '<property name="style" type="int" value="0"/>'


def no_icons(text):
    if re.search(r'<property name="desktop-icons" type="empty">\s*<property name="style"', text):
        return re.sub(r'(<property name="desktop-icons" type="empty">\s*<property name="style" type="int" value=")\d+',
                      r'\g<1>0', text)
    if '<property name="desktop-icons" type="empty">' in text:
        return text.replace('<property name="desktop-icons" type="empty">',
                            '<property name="desktop-icons" type="empty">\n    ' + STYLE, 1)
    if '<property name="desktop-icons" type="empty"/>' in text:
        return text.replace('<property name="desktop-icons" type="empty"/>',
                            '<property name="desktop-icons" type="empty">\n    ' + STYLE + '\n  </property>', 1)
    return text.replace('</channel>', '  <property name="desktop-icons" type="empty">\n    ' + STYLE +
                        '\n  </property>\n</channel>', 1)


n = sum(rewrite(p, no_icons) for p in found["xfce4-desktop.xml"])
print(f"  [OK] Desktop icons hidden ({n} of {len(found['xfce4-desktop.xml'])} desktop files changed)")
PY

echo "[spectranox-home-ui] Home screen installed."
