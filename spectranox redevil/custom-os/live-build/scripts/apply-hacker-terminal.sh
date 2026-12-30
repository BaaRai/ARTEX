#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Spectranox Security OS 1.0 — Pure Black (#000000) + Hacker Green (#00ff41)
# Default Terminal Theme + Safe Local "AI Tools & Frameworks" Menu Category
# =============================================================================

ROOT="${1:-/}"
ROOT="${ROOT%/}"
[[ -z "$ROOT" ]] && ROOT=""

echo "[spectranox-term] Configuring pure black (#000000) & hacker green (#00ff41) terminals in '${ROOT:-/}'..."

# 1. XFCE4-Terminal Xfconf XML (XFCE 4.18/4.20 active configuration channel!)
for xdir in \
  "${ROOT}/etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml" \
  "${ROOT}/etc/xdg/xfce4/xfconf/xfce-perchannel-xml" \
  "${ROOT}/etc/xdg/kali/xfce4/xfconf/xfce-perchannel-xml"
do
  mkdir -p "$xdir"
  cat > "${xdir}/xfce4-terminal.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<channel name="xfce4-terminal" version="1.0">
  <property name="background-mode" type="string" value="TERMINAL_BACKGROUND_SOLID"/>
  <property name="background-darkness" type="double" value="1.000000"/>
  <property name="color-background" type="string" value="#000000"/>
  <property name="color-foreground" type="string" value="#00ff41"/>
  <property name="color-bold" type="string" value="#39ff14"/>
  <property name="color-bold-use-default" type="bool" value="false"/>
  <property name="color-bold-is-bright" type="bool" value="true"/>
  <property name="color-cursor" type="string" value="#00ff41"/>
  <property name="color-cursor-foreground" type="string" value="#000000"/>
  <property name="color-cursor-use-default" type="bool" value="false"/>
  <property name="color-selection" type="string" value="#000000"/>
  <property name="color-selection-background" type="string" value="#00ff41"/>
  <property name="color-selection-use-default" type="bool" value="false"/>
  <property name="color-use-theme" type="bool" value="false"/>
  <property name="color-palette" type="string" value="#000000;#ff3b3b;#00ff41;#ffd000;#00d4ff;#c084fc;#00ffcc;#00ff41;#3a3a3a;#ff5555;#39ff14;#ffe066;#38bdf8;#d8b4fe;#5eead4;#b9fbc0"/>
  <property name="font-name" type="string" value="JetBrains Mono 10"/>
  <property name="font-use-system" type="bool" value="false"/>
  <property name="misc-default-geometry" type="string" value="110x32"/>
  <property name="scrolling-lines" type="uint" value="10000"/>
  <property name="misc-menubar-default" type="bool" value="false"/>
  <property name="misc-always-show-tabs" type="bool" value="false"/>
  <property name="misc-cursor-blinks" type="bool" value="true"/>
</channel>
EOF
done

# 2. Legacy xfce4-terminal terminalrc (fallback compatibility)
for tdir in "${ROOT}/etc/skel/.config/xfce4/terminal" "${ROOT}/etc/xdg/xfce4/terminal"; do
  mkdir -p "$tdir"
  cat > "${tdir}/terminalrc" <<'EOF'
[Configuration]
BackgroundMode=TERMINAL_BACKGROUND_SOLID
BackgroundDarkness=1.000000
ColorBackground=#000000
ColorForeground=#00ff41
ColorBold=#39ff14
ColorBoldUseDefault=FALSE
ColorCursor=#00ff41
ColorCursorForeground=#000000
ColorCursorUseDefault=FALSE
ColorSelection=#000000
ColorSelectionBackground=#00ff41
ColorSelectionUseDefault=FALSE
ColorUseTheme=FALSE
ColorPalette=#000000;#ff3b3b;#00ff41;#ffd000;#00d4ff;#c084fc;#00ffcc;#00ff41;#3a3a3a;#ff5555;#39ff14;#ffe066;#38bdf8;#d8b4fe;#5eead4;#b9fbc0
FontName=JetBrains Mono 10
FontUseSystem=FALSE
MiscDefaultGeometry=110x32
ScrollingLines=10000
MiscCursorBlinks=TRUE
EOF
done

# 3. QTerminal color scheme & default config (if qterminal is installed / used)
for qcs in "${ROOT}/usr/share/qtermwidget6/color-schemes" "${ROOT}/usr/share/qtermwidget5/color-schemes"; do
  if [[ -d "$qcs" ]]; then
    cat > "${qcs}/SpectranoxHacker.colorscheme" <<'EOF'
[Background]
Color=0,0,0

[BackgroundFaint]
Color=0,0,0

[BackgroundIntense]
Color=0,0,0

[Color0]
Color=0,0,0

[Color0Faint]
Color=0,0,0

[Color0Intense]
Color=58,58,58

[Color1]
Color=255,59,59

[Color1Faint]
Color=204,45,45

[Color1Intense]
Color=255,85,85

[Color2]
Color=0,255,65

[Color2Faint]
Color=0,204,51

[Color2Intense]
Color=57,255,20

[Color3]
Color=255,208,0

[Color3Faint]
Color=204,166,0

[Color3Intense]
Color=255,224,102

[Color4]
Color=0,212,255

[Color4Faint]
Color=0,168,204

[Color4Intense]
Color=56,189,248

[Color5]
Color=192,132,252

[Color5Faint]
Color=153,105,201

[Color5Intense]
Color=216,180,254

[Color6]
Color=0,255,204

[Color6Faint]
Color=0,204,163

[Color6Intense]
Color=94,234,212

[Color7]
Color=0,255,65

[Color7Faint]
Color=0,204,51

[Color7Intense]
Color=185,251,192

[Foreground]
Color=0,255,65

[ForegroundFaint]
Color=0,204,51

[ForegroundIntense]
Color=57,255,20

[General]
Blur=false
Description=Spectranox Hacker Green on Pure Black
Opacity=1
EOF
  fi
done

mkdir -p "${ROOT}/etc/skel/.config/qterminal.org" "${ROOT}/etc/xdg/qterminal.org" "${ROOT}/usr/share/kali-themes/etc/xdg/qterminal.org"
for qdir in \
  "${ROOT}/etc/skel/.config/qterminal.org" \
  "${ROOT}/etc/xdg/qterminal.org" \
  "${ROOT}/usr/share/kali-themes/etc/xdg/qterminal.org"
do
  cat > "${qdir}/qterminal.ini" <<'EOF'
[General]
AskOnExit=false
FixedTabWidth=false
TerminalMargin=5
colorScheme=SpectranoxHacker
fontFamily=JetBrains Mono
fontSize=10
highlightCurrentTerminal=false
HideTabBarWithOneTab=true
HistoryLimited=false
UseFontBoxDrawingChars=true
TerminalTransparency=0
ApplicationTransparency=0

[MainWindow]
pos=@Point(200 100)
size=@Size(880 540)

[Shortcuts]
Clear%20Active%20Terminal=
Collapse%20Subterminal=Ctrl+Shift+E
Split%20View%20Left-Right=Ctrl+Shift+R
Split%20View%20Top-Bottom=Ctrl+Shift+D
Tab%201=Alt+1
Tab%2010=Alt+0
Tab%202=Alt+2
Tab%203=Alt+3
Tab%204=Alt+4
Tab%205=Alt+5
Tab%206=Alt+6
Tab%207=Alt+7
Tab%208=Alt+8
Tab%209=Alt+9
EOF
done
echo "  [OK] Configured Kali-sleek pure #000000 black + #00ff41 hacker green for qterminal (no blue border, no duplicate title) & xfce4-terminal"

# 4. Safe Local "AI Tools & Frameworks" Whisker Menu Category (Ollama + DeepSeek-R1)
#    The entries show plain words only: the status entry runs "deepseek-ctl status", which
#    says in one line whether the AI engine runs. It does not run "systemctl status", whose
#    output shows the unit's file, process numbers and the engine's own log lines
#    (docs/ERROR-MESSAGES.md).
mkdir -p \
  "${ROOT}/usr/share/desktop-directories" \
  "${ROOT}/usr/share/applications" \
  "${ROOT}/etc/xdg/menus/applications-merged"

cat > "${ROOT}/usr/share/desktop-directories/ai-tools-frameworks.directory" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Directory
Name=AI Tools & Frameworks
Comment=The AI assistants of Spectranox OS and their models
Icon=spectranox-shield
EOF

cat > "${ROOT}/usr/share/applications/spectranox-ai-recon.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox AI Recon Terminal
Comment=Direct AI assistant with BuiltWith, Subdomains, WHOIS & Nmap pipeline (sudo spectranox)
Exec=xfce4-terminal --title="Spectranox AI Recon Terminal" -e "bash -lc 'sudo spectranox; exec bash'"
Icon=spectranox-shield
Terminal=false
Categories=X-AIToolsFrameworks;X-SkillsUprise;Development;
EOF

cat > "${ROOT}/usr/share/applications/spectranox-ai-chat.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox Security AI Chat
Comment=Chat with the Spectranox Security AI on this computer
Exec=xfce4-terminal --geometry=150x36 --title="Spectranox Security AI" -e "bash -lc 'sudo spectranox; exec bash'"
Icon=spectranox-shield
Terminal=false
Categories=X-AIToolsFrameworks;X-SkillsUprise;Development;
EOF

cat > "${ROOT}/usr/share/applications/spectranox-ai-models.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox Security AI Model Manager
Comment=See, choose and manage the AI models on this computer
Exec=xfce4-terminal --title="Spectranox Security AI Model Manager" -e "bash -lc 'spectranox status; echo; spectranox-ai list; exec bash'"
Icon=utilities-terminal
Terminal=false
Categories=X-AIToolsFrameworks;Development;
EOF

cat > "${ROOT}/usr/share/applications/spectranox-ollama-status.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=AI Engine Status
Comment=See whether the AI engine is running and which models are on this computer
Exec=xfce4-terminal --title="AI Engine Status" -e "bash -lc 'deepseek-ctl status; exec bash'"
Icon=utilities-system-monitor
Terminal=false
Categories=X-AIToolsFrameworks;System;
EOF

cat > "${ROOT}/usr/share/applications/spectranox-rag-chat.desktop" <<'EOF'
[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox Docs & Workflow RAG Chat
Comment=Chat with your indexed PDFs, docs & custom workflows via Spectranox Security AI
Exec=xfce4-terminal --title="Spectranox Knowledge & Workflow RAG" -e "bash -lc 'spectranox-rag list; echo; spectranox-rag chat; exec bash'"
Icon=spectranox-shield
Terminal=false
Categories=X-AIToolsFrameworks;X-SkillsUprise;Development;
EOF

cat > "${ROOT}/etc/xdg/menus/applications-merged/ai-tools-frameworks.menu" <<'EOF'
<!DOCTYPE Menu PUBLIC "-//freedesktop//DTD Menu 1.0//EN"
 "http://www.freedesktop.org/standards/menu-spec/1.0/menu.dtd">
<Menu>
  <Name>Applications</Name>
  <Menu>
    <Name>AI Tools &amp; Frameworks</Name>
    <Directory>ai-tools-frameworks.directory</Directory>
    <Include>
      <Category>X-AIToolsFrameworks</Category>
    </Include>
  </Menu>
</Menu>
EOF

if [[ -d "${ROOT}/etc/xdg/kali/menus" ]]; then
  mkdir -p "${ROOT}/etc/xdg/kali/menus/applications-merged"
  cp "${ROOT}/etc/xdg/menus/applications-merged/ai-tools-frameworks.menu" "${ROOT}/etc/xdg/kali/menus/applications-merged/"
fi

# Register AI Tools & Frameworks inside every XFCE / Kali applications.menu
while IFS= read -r mfile; do
  if [[ -f "$mfile" ]] && ! grep -q "ai-tools-frameworks.directory" "$mfile"; then
    python3 - "$mfile" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
snippet = """
  <Menu>
    <Name>AI Tools &amp; Frameworks</Name>
    <Directory>ai-tools-frameworks.directory</Directory>
    <Include>
      <Category>X-AIToolsFrameworks</Category>
    </Include>
  </Menu>
"""
marker = "<Directory>skillsuprise.directory</Directory>"
if marker in txt:
    idx = txt.find("</Menu>", txt.find(marker))
    if idx != -1:
        idx += len("</Menu>")
        txt = txt[:idx] + snippet + txt[idx:]
elif "<Name>Applications</Name>" in txt:
    txt = txt.replace("<Name>Applications</Name>", "<Name>Applications</Name>" + snippet, 1)
else:
    idx = txt.rfind("</Menu>")
    if idx != -1:
        txt = txt[:idx] + snippet + txt[idx:]
open(p, "w", encoding="utf-8").write(txt)
print(f"  [OK] Registered AI Tools & Frameworks category in {p}")
PY
  fi
# Not the merged menu files (applications-merged/kali-applications.menu is kali-menu's own
# settings file, which package_settings.py puts back as the package ships it): the folder's
# own ai-tools-frameworks.menu there makes the folder.
done < <(find "${ROOT}/etc/xdg" -type f -name '*applications.menu' -not -path '*/applications-merged/*' 2>/dev/null || true)

echo "[spectranox-term] Hacker green-on-black terminal & AI Tools & Frameworks category applied!"
