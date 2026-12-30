#!/usr/bin/env bash
set -euo pipefail

# =============================================================================
# Apply SkillsUprise (above Favorites), Transparent & Navy Spectranox Icons,
# and 4K Spectranox Wallpaper Fix onto an extracted squashfs rootfs (used both
# by fast surgical ISO patcher AND by live-build chroot hook 0200).
# =============================================================================

ROOT="${1:-/}"
BRAND_DESK="${2:-/build/branding-compiled/desktop-branding}"
BRAND_WM="${3:-/build/branding-compiled/whiskermenu/libwhiskermenu.so}"
BRAND_WALLS="${4:-/build/branding-compiled/wallpapers}"

echo "[spectranox-desktop] Applying desktop branding, SkillsUprise menu & icons into ${ROOT}..."

# 1. Install patched libwhiskermenu.so (pins SkillsUprise directly above Favorites)
if [[ -f "$BRAND_WM" ]]; then
  WM_DST="${ROOT}/usr/lib/x86_64-linux-gnu/xfce4/panel/plugins/libwhiskermenu.so"
  if [[ -d "$(dirname "$WM_DST")" ]]; then
    install -m 0644 "$BRAND_WM" "$WM_DST"
    echo "  [OK] Installed patched libwhiskermenu.so (SkillsUprise pinned above Favorites)"
  fi
fi

# 2. Install Transparent Spectranox, Navy Spectranox & SkillsUprise icons, .face & XDG menu files
if [[ -d "$BRAND_DESK" ]]; then
  rsync -a "${BRAND_DESK}/" "${ROOT}/"
  echo "  [OK] Synced icon hierarchies, /etc/skel/.face, skillsuprise.directory & launchers"
fi

# 3. Replace ALL Kali dragon logos & panel/start icons across every installed icon theme
python3 - "$ROOT" <<'PY'
import os, sys, shutil
from PIL import Image

root = sys.argv[1]
trans_src = os.path.join(root, "usr/share/icons/hicolor/512x512/apps/spectranox-shield.png")
navy_src = os.path.join(root, "usr/share/icons/hicolor/512x512/apps/spectranox-navy.png")
trans_svg = os.path.join(root, "usr/share/icons/hicolor/scalable/apps/spectranox-shield.svg")
navy_svg = os.path.join(root, "usr/share/icons/hicolor/scalable/apps/spectranox-navy.svg")

if not (os.path.exists(trans_src) and os.path.exists(navy_src)):
    sys.exit(0)

trans_im = Image.open(trans_src).convert("RGBA")
navy_im = Image.open(navy_src).convert("RGBA")
trans_svg_bytes = open(trans_svg, "rb").read() if os.path.exists(trans_svg) else None
navy_svg_bytes = open(navy_svg, "rb").read() if os.path.exists(navy_svg) else None

# Targets that should get Transparent Spectranox Shield vs Navy Spectranox Shield
TRANS_STEMS = {
    "kali-menu", "kali-panel-menu", "kali-panel-menu-symbolic",
    "start-here", "start-here-kali", "start-here-symbolic",
    "xfce4-whiskermenu", "org.xfce.panel.whiskermenu",
}
NAVY_STEMS = {
    "distributor-logo", "distributor-logo-kali", "kali-logo", "kali-logo-blue",
    "kali-tweaks", "kali-www",
}

replaced = 0
icons_root = os.path.join(root, "usr/share/icons")
if os.path.isdir(icons_root):
    for dirpath, _, filenames in os.walk(icons_root):
        for fn in filenames:
            stem, ext = os.path.splitext(fn)
            ext_l = ext.lower()
            if ext_l not in (".png", ".svg"):
                continue
            if stem in TRANS_STEMS:
                use_navy = False
            elif stem in NAVY_STEMS:
                use_navy = True
            else:
                continue
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                os.unlink(full)
            if ext_l == ".svg":
                svg_b = navy_svg_bytes if use_navy else trans_svg_bytes
                if svg_b:
                    open(full, "wb").write(svg_b)
                    replaced += 1
            else:
                # Preserve original icon dimensions when known, else infer from path (e.g., 48x48)
                sz = 48
                try:
                    with Image.open(full) as orig:
                        sz = max(orig.width, orig.height)
                except Exception:
                    for part in dirpath.split(os.sep):
                        if "x" in part and part.split("x")[0].isdigit():
                            sz = int(part.split("x")[0])
                            break
                src_im = navy_im if use_navy else trans_im
                src_im.resize((sz, sz), Image.Resampling.LANCZOS).save(full, "PNG", optimize=True)
                replaced += 1

print(f"  [OK] Replaced {replaced} legacy Kali logo/panel icon files across system icon themes")
PY

# 4. Ensure SkillsUprise menu category is explicitly loaded by EVERY XFCE / Kali menu (including /etc/xdg/kali/)
while IFS= read -r mfile; do
  if [[ -f "$mfile" ]] && ! grep -q "SkillsUprise" "$mfile"; then
    python3 - "$mfile" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
snippet = """
  <Menu>
    <Name>SkillsUprise</Name>
    <Directory>skillsuprise.directory</Directory>
    <Include>
      <Category>X-SkillsUprise</Category>
    </Include>
  </Menu>
"""
marker = "<Name>Applications</Name>"
if marker in txt:
    txt = txt.replace(marker, marker + snippet, 1)
else:
    idx = txt.rfind("</Menu>")
    if idx != -1:
        txt = txt[:idx] + snippet + txt[idx:]
open(p, "w", encoding="utf-8").write(txt)
print(f"  [OK] Registered SkillsUprise menu inside {p}")
PY
  fi
# Not the merged menu files (applications-merged/kali-applications.menu is kali-menu's own
# settings file, which package_settings.py puts back as the package ships it): the folder's
# own skillsuprise.menu there makes the folder.
done < <(find "${ROOT}/etc/xdg" -type f -name '*applications.menu' -not -path '*/applications-merged/*' 2>/dev/null || true)

# Owner change 16: pin the Skills Uprise LMS portal first in the SkillsUprise folder. The
# folder is made by the standalone skillsuprise.menu in applications-merged (not a package
# settings file), so a <Layout> there controls the order without touching kali-applications.menu
# (which package_settings.py must still reduce to the package original). Done idempotently on
# every skillsuprise.menu present, so a rebuilt image gets it even when the base lacks it.
while IFS= read -r smenu; do
  [[ -f "$smenu" ]] || continue
  python3 - "$smenu" <<'PY'
import sys
p = sys.argv[1]
txt = open(p, encoding="utf-8").read()
layout = ("    <!-- Owner change 16: the Skills Uprise LMS portal is pinned first; the rest follows. -->\n"
          "    <Layout>\n      <Filename>skillsuprise-lms-portal.desktop</Filename>\n"
          "      <Merge type=\"all\"/>\n    </Layout>\n")
if "<Name>SkillsUprise</Name>" in txt and "skillsuprise-lms-portal.desktop" not in txt:
    i = txt.find("<Name>SkillsUprise</Name>")
    close = txt.find("</Menu>", i)          # the </Menu> that ends the SkillsUprise submenu
    if close != -1:
        line_start = txt.rfind("\n", 0, close) + 1
        txt = txt[:line_start] + layout + txt[line_start:]
        open(p, "w", encoding="utf-8").write(txt)
        print(f"  [OK] Pinned the LMS portal first in {p}")
PY
done < <(find "${ROOT}/etc/xdg" -type f -path '*/applications-merged/skillsuprise.menu' 2>/dev/null || true)

# Also copy skillsuprise.menu into /etc/xdg/kali/menus/applications-merged if /etc/xdg/kali exists
if [[ -d "${ROOT}/etc/xdg/kali/menus" && -f "${ROOT}/etc/xdg/menus/applications-merged/skillsuprise.menu" ]]; then
  mkdir -p "${ROOT}/etc/xdg/kali/menus/applications-merged"
  cp "${ROOT}/etc/xdg/menus/applications-merged/skillsuprise.menu" "${ROOT}/etc/xdg/kali/menus/applications-merged/"
fi

# 5. Install Responsive 4K Spectranox Hero + Custom Shared Wallpapers and
#    REMOVE ALL default Kali / Debian / XFCE desktop wallpapers across the OS!
WALL_DIR_DST="${ROOT}/usr/share/backgrounds/spectranox"
LIGHTDM_DIR_DST="${WALL_DIR_DST}/login"
WALL="/usr/share/backgrounds/spectranox/spectranox-wallpaper.png"
LIGHTDM_BG="/usr/share/backgrounds/spectranox/login/spectranox-lightdm.png"

mkdir -p "$WALL_DIR_DST" "$LIGHTDM_DIR_DST"

if [[ -n "$BRAND_WALLS" && -d "$BRAND_WALLS" ]]; then
  # Replace existing Spectranox wallpaper directory cleanly with compiled responsive pack
  find "$WALL_DIR_DST" -maxdepth 1 -type f \( -iname '*.png' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.webp' -o -iname '*.svg' \) -delete
  for wf in "$BRAND_WALLS"/*.png "$BRAND_WALLS"/*.jpg "$BRAND_WALLS"/*.jpeg "$BRAND_WALLS"/*.webp; do
    [[ -f "$wf" ]] || continue
    bn="$(basename "$wf")"
    if [[ "$bn" == "spectranox-lightdm.png" ]]; then
      install -m 0644 "$wf" "${LIGHTDM_DIR_DST}/spectranox-lightdm.png"
    else
      install -m 0644 "$wf" "${WALL_DIR_DST}/${bn}"
    fi
  done
  echo "  [OK] Installed $(find "$WALL_DIR_DST" -maxdepth 1 -type f | wc -l) custom Spectranox wallpapers into /usr/share/backgrounds/spectranox/"
elif [[ -f "${WALL_DIR_DST}/spectranox-lightdm.png" ]]; then
  # Move LightDM image into login/ subfolder so XFCE Desktop Settings shows no duplicate thumbnail
  mv -f "${WALL_DIR_DST}/spectranox-lightdm.png" "${LIGHTDM_DIR_DST}/spectranox-lightdm.png"
fi

[[ -f "${ROOT}${LIGHTDM_BG}" ]] || LIGHTDM_BG="$WALL"

# Purge ALL default Kali, XFCE, Debian desktop-base & KDE/Plasma wallpapers from the OS
rm -rf \
  "${ROOT}/usr/share/backgrounds/kali" \
  "${ROOT}/usr/share/backgrounds/kali-16x9" \
  "${ROOT}/usr/share/backgrounds/xfce" \
  "${ROOT}/usr/share/backgrounds/desktop-base" \
  "${ROOT}/usr/share/xfce4/backdrops"

# Remove any loose non-spectranox wallpaper files or directories inside /usr/share/backgrounds
if [[ -d "${ROOT}/usr/share/backgrounds" ]]; then
  find "${ROOT}/usr/share/backgrounds" -mindepth 1 -maxdepth 1 ! -name 'spectranox' -exec rm -rf {} +
fi

# Remove all default wallpapers under /usr/share/wallpapers (KaliCubes*, KaliGlitch, DebianTheme, etc.)
if [[ -d "${ROOT}/usr/share/wallpapers" ]]; then
  rm -rf "${ROOT}/usr/share/wallpapers"/*
fi

# Remove all default Debian desktop-base theme wallpapers, lockscreens & login images
if [[ -d "${ROOT}/usr/share/desktop-base" ]]; then
  for tdir in "${ROOT}"/usr/share/desktop-base/*-theme; do
    [[ -d "$tdir" ]] || continue
    rm -rf "${tdir}"/wallpaper* "${tdir}"/lockscreen* "${tdir}"/login*
  done
fi

# Keep ONLY clean fallback symlinks in /usr/share/images/desktop-base pointing to Spectranox
if [[ -f "${ROOT}${WALL}" ]]; then
  mkdir -p "${ROOT}/usr/share/images/desktop-base"
  find "${ROOT}/usr/share/images/desktop-base" -maxdepth 1 \( -type f -o -type l \) ! -name 'desktop-grub.png' -delete
  ln -sf "$WALL" "${ROOT}/usr/share/images/desktop-base/default"
  ln -sf "$WALL" "${ROOT}/usr/share/images/desktop-base/desktop-background"
  ln -sf "$LIGHTDM_BG" "${ROOT}/usr/share/images/desktop-base/login-background.svg"
  echo "  [OK] Purged all default Kali/XFCE/Debian wallpapers and linked desktop-base fallback -> Spectranox"
fi

# Write comprehensive responsive xfce4-desktop.xml across ALL XFCE/Kali/desktop-base config locations
# Uses image-style=5 (Zoomed / full-bleed responsive) + single-workspace-mode=true + workspace0..3
python3 - "$ROOT" "$WALL" <<'PY'
import os, sys

root, wall = sys.argv[1], sys.argv[2]
monitors = [
    "monitorVirtual-1", "monitorVirtual-2", "monitorVirtual1",
    "monitor0", "monitoreDP-1", "monitoreDP1",
    "monitorHDMI-1", "monitorHDMI-2", "monitorHDMI-A-1",
    "monitorDP-1", "monitorDP-2", "monitorVGA-1",
    "monitorLVDS-1", "monitorDVI-D-1",
]
lines = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<channel name="xfce4-desktop" version="1.0">',
    '  <property name="backdrop" type="empty">',
    '    <property name="single-workspace-mode" type="bool" value="true"/>',
    '    <property name="single-workspace-number" type="int" value="0"/>',
    '    <property name="screen0" type="empty">',
]
for mon in monitors:
    lines.append(f'      <property name="{mon}" type="empty">')
    for ws in range(4):
        lines.extend([
            f'        <property name="workspace{ws}" type="empty">',
            '          <property name="color-style" type="int" value="0"/>',
            '          <property name="rgba1" type="array">',
            '            <value type="double" value="0.0"/>',
            '            <value type="double" value="0.0"/>',
            '            <value type="double" value="0.0"/>',
            '            <value type="double" value="1.0"/>',
            '          </property>',
            '          <property name="image-style" type="int" value="5"/>',
            f'          <property name="last-image" type="string" value="{wall}"/>',
            '          <property name="backdrop-cycle-enable" type="bool" value="false"/>',
            '        </property>',
        ])
    lines.append('      </property>')
lines.extend([
    '    </property>',
    '  </property>',
    '  <property name="desktop-icons" type="empty">',
    '    <property name="style" type="int" value="0"/>',
    '    <property name="file-icons" type="empty">',
    '      <property name="show-home" type="bool" value="true"/>',
    '      <property name="show-filesystem" type="bool" value="true"/>',
    '      <property name="show-trash" type="bool" value="true"/>',
    '      <property name="show-removable" type="bool" value="true"/>',
    '    </property>',
    '  </property>',
    '</channel>',
    '',
])
xml = "\n".join(lines)

targets = [
    "etc/skel/.config/xfce4/xfconf/xfce-perchannel-xml",
    "etc/xdg/xfce4/xfconf/xfce-perchannel-xml",
    "etc/xdg/kali/xfce4/xfconf/xfce-perchannel-xml",
    "usr/share/desktop-base/profiles/xdg-config/xfce4/xfconf/xfce-perchannel-xml",
    "usr/share/kali-themes/etc/xdg/xfce4/xfconf/xfce-perchannel-xml",
]
for rel in targets:
    d = os.path.join(root, rel)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "xfce4-desktop.xml"), "w", encoding="utf-8", newline="\n") as f:
        f.write(xml)
print(f"  [OK] Updated xfce4-desktop.xml across {len(targets)} system config paths (responsive Zoomed + 4 workspaces)")
PY

# 6. Configure EVERY Whisker Menu panel rc (including /etc/xdg/kali/) to use Transparent Spectranox Shield
while IFS= read -r wrc; do
  if [[ -f "$wrc" ]]; then
    sed -i 's|^button-icon=.*|button-icon=spectranox-shield|g' "$wrc"
    grep -q '^button-icon=' "$wrc" || echo 'button-icon=spectranox-shield' >> "$wrc"
    echo "  [OK] Updated Whisker Menu icon in $wrc"
  fi
done < <(find "${ROOT}/etc/skel" "${ROOT}/etc/xdg" -type f -name 'whiskermenu*.rc' 2>/dev/null || true)

# Also ensure /etc/skel/.face.icon symlink & avatar-default use Navy Spectranox Shield
if [[ -f "${ROOT}/etc/skel/.face" ]]; then
  ln -sf .face "${ROOT}/etc/skel/.face.icon"
fi

# 7. Configure LightDM Greeter with Spectranox LightDM wallpaper + Navy Shield user avatar
# The dark theme under the name it has in this image: Spectranox-Dark once debrand_image.py
# has renamed the base system's themes (patch-iso-packages.sh, build hook 0610).
GREETER_THEME="Kali-Dark"
[[ -d "${ROOT}/usr/share/themes/Spectranox-Dark" ]] && GREETER_THEME="Spectranox-Dark"
if [[ -d "${ROOT}/etc/lightdm" ]]; then
  cat > "${ROOT}/etc/lightdm/lightdm-gtk-greeter.conf" <<EOF
[greeter]
background=${LIGHTDM_BG}
theme-name=${GREETER_THEME}
icon-theme-name=Papirus-Dark
font-name=Sans 10
default-user-image=/usr/share/pixmaps/spectranox-avatar.png
indicators=~host;~spacer;~clock;~spacer;~session;~power
EOF
fi
for lconf in "${ROOT}/usr/share/lightdm/lightdm-gtk-greeter.conf.d/01_debian.conf" "${ROOT}/usr/share/kali-themes/etc/lightdm/lightdm-gtk-greeter.conf"; do
  if [[ -f "$lconf" ]]; then
    sed -i "s|^background=.*|background=${LIGHTDM_BG}|g" "$lconf"
  fi
done

# 8. Update icon caches inside target rootfs
if [[ "$ROOT" == "/" ]]; then
  for tdir in /usr/share/icons/*; do
    [[ -f "${tdir}/index.theme" ]] && gtk-update-icon-cache -f -t "$tdir" 2>/dev/null || true
  done
else
  for tdir in "${ROOT}"/usr/share/icons/*; do
    [[ -f "${tdir}/index.theme" ]] && chroot "$ROOT" gtk-update-icon-cache -f -t "/usr/share/icons/$(basename "$tdir")" 2>/dev/null || true
  done
fi

echo "[spectranox-desktop] Desktop branding & SkillsUprise menu applied cleanly!"
