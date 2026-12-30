#!/usr/bin/env python3
"""
Compile Spectranox Transparent Icons, Spectranox Navy Icons, and SkillsUprise Logo
into a complete drop-in desktop branding pack under /build/branding-compiled/desktop-branding/:
  - Transparent Spectranox shield icons -> panel Whisker Menu button, start-here, kali-menu, kali-panel-menu, distributor-logo
  - Navy Spectranox shield icons        -> user profile avatar (.face, LightDM default-user-image), AI/OS app tiles
  - Alpha-matted SkillsUprise icons     -> Whisker Menu 'SkillsUprise' category (pinned above Favorites) + SkillsUprise Portal
  - XDG menu & .directory & curated .desktop launchers for the SkillsUprise category
"""
import os
import shutil
import zipfile
from PIL import Image

ASSETS = "/build/branding-assets"
OUT = "/build/branding-compiled/desktop-branding"
TRANS_ZIP = os.path.join(ASSETS, "Spectranox-Icons.zip")
NAVY_ZIP = os.path.join(ASSETS, "Spectranox-Navy-Icons.zip")
SU_RAW = os.path.join(ASSETS, "skillsuprise-raw.png")

ICON_SIZES = [16, 20, 22, 24, 32, 48, 64, 96, 128, 256, 512]


def remove_white_bg_clean(src_path: str) -> Image.Image:
    """Convert white background of SkillsUprise logo to smooth anti-aliased RGBA transparency."""
    im = Image.open(src_path).convert("RGBA")
    w, h = im.size
    pix = im.load()
    for y in range(h):
        for x in range(w):
            r, g, b, a = pix[x, y]
            # How close to pure white? White has high min(r,g,b) and low saturation
            mn = min(r, g, b)
            mx = max(r, g, b)
            sat = mx - mn
            if mn >= 242 and sat <= 18:
                pix[x, y] = (r, g, b, 0)
            elif mn >= 185 and sat <= 65:
                # Smooth edge alpha feathering against white backdrop
                whiteness = (mn - 185) / (242.0 - 185.0)
                new_a = int(max(0, min(255, round(a * (1.0 - whiteness)))))
                pix[x, y] = (r, g, b, new_a)
    # Tight-crop to non-transparent content and center on square transparent canvas with 8% margin
    bbox = im.getbbox()
    if bbox:
        im = im.crop(bbox)
    side = int(max(im.width, im.height) * 1.14)
    canvas = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    canvas.paste(im, ((side - im.width) // 2, (side - im.height) // 2), im)
    return canvas


def save_icon_set(im_rgba: Image.Image, base_dir: str, names: list[str], svg_bytes: bytes | None = None):
    for sz in ICON_SIZES:
        resized = im_rgba.resize((sz, sz), Image.Resampling.LANCZOS)
        for cat in ("apps", "places", "emblems"):
            if cat != "apps" and sz not in (16, 22, 24, 32, 48, 64, 128, 256):
                continue
            d = os.path.join(base_dir, "usr", "share", "icons", "hicolor", f"{sz}x{sz}", cat)
            os.makedirs(d, exist_ok=True)
            for name in names:
                if cat == "places" and not name.startswith(("start-here", "distributor-logo", "kali-")):
                    continue
                if cat == "emblems" and name not in ("spectranox", "spectranox-navy", "skillsuprise"):
                    continue
                resized.save(os.path.join(d, f"{name}.png"), "PNG", optimize=True)
    if svg_bytes:
        sc_apps = os.path.join(base_dir, "usr", "share", "icons", "hicolor", "scalable", "apps")
        sc_places = os.path.join(base_dir, "usr", "share", "icons", "hicolor", "scalable", "places")
        os.makedirs(sc_apps, exist_ok=True)
        os.makedirs(sc_places, exist_ok=True)
        for name in names:
            open(os.path.join(sc_apps, f"{name}.svg"), "wb").write(svg_bytes)
            if name.startswith(("start-here", "distributor-logo", "kali-")):
                open(os.path.join(sc_places, f"{name}.svg"), "wb").write(svg_bytes)


def main():
    for p in (TRANS_ZIP, NAVY_ZIP, SU_RAW):
        if not os.path.exists(p):
            raise FileNotFoundError(f"Missing required icon asset: {p}")

    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT, exist_ok=True)

    # 1. Load Transparent Spectranox Shield (best for dark top panel, start menu, symbolic/Kali logo replacements)
    with zipfile.ZipFile(TRANS_ZIP) as zt:
        trans_svg = zt.read("Spectranox-Icons/Spectranox-Blue.svg")
        with zt.open("Spectranox-Icons/png/spectranox-512.png") as f:
            trans_im = Image.open(f).convert("RGBA")

    # 2. Load Navy Spectranox Shield (best for user avatar .face, LightDM avatar, app badges/tiles)
    with zipfile.ZipFile(NAVY_ZIP) as zn:
        navy_svg = zn.read("Spectranox-Navy-Icons/Spectranox-Navy.svg")
        with zn.open("Spectranox-Navy-Icons/png/spectranox-512.png") as f:
            navy_im = Image.open(f).convert("RGBA")

    # 3. Clean alpha-matted SkillsUprise icon
    su_im = remove_white_bg_clean(SU_RAW)

    print("=== Generating multi-size Transparent, Navy, and SkillsUprise icon hierarchies ===")
    save_icon_set(
        trans_im, OUT,
        [
            "spectranox", "spectranox-shield",
            "kali-menu", "kali-panel-menu", "kali-panel-menu-symbolic",
            "start-here", "start-here-kali", "start-here-symbolic",
            "distributor-logo", "distributor-logo-kali",
            "xfce4-whiskermenu", "org.xfce.panel.whiskermenu",
        ],
        svg_bytes=trans_svg,
    )
    save_icon_set(
        navy_im, OUT,
        ["spectranox-navy", "spectranox-ai", "spectranox-avatar"],
        svg_bytes=navy_svg,
    )
    save_icon_set(su_im, OUT, ["skillsuprise"], svg_bytes=None)

    # Pixmaps & avatars
    pix_dir = os.path.join(OUT, "usr", "share", "pixmaps")
    os.makedirs(pix_dir, exist_ok=True)
    trans_im.resize((128, 128), Image.Resampling.LANCZOS).save(os.path.join(pix_dir, "spectranox-shield.png"), "PNG", optimize=True)
    trans_im.resize((128, 128), Image.Resampling.LANCZOS).save(os.path.join(pix_dir, "kali-menu.png"), "PNG", optimize=True)
    navy_im.resize((256, 256), Image.Resampling.LANCZOS).save(os.path.join(pix_dir, "spectranox-navy.png"), "PNG", optimize=True)
    navy_im.resize((256, 256), Image.Resampling.LANCZOS).save(os.path.join(pix_dir, "spectranox-avatar.png"), "PNG", optimize=True)
    su_im.resize((128, 128), Image.Resampling.LANCZOS).save(os.path.join(pix_dir, "skillsuprise.png"), "PNG", optimize=True)

    # Default user avatar in /etc/skel/.face (shows Navy Spectranox Shield at bottom-left of Whisker Menu!)
    skel_dir = os.path.join(OUT, "etc", "skel")
    os.makedirs(skel_dir, exist_ok=True)
    navy_im.resize((256, 256), Image.Resampling.LANCZOS).save(os.path.join(skel_dir, ".face"), "PNG", optimize=True)

    # 4. SkillsUprise XDG Directory & Menu Definition
    dir_path = os.path.join(OUT, "usr", "share", "desktop-directories")
    menu_dir = os.path.join(OUT, "etc", "xdg", "menus", "applications-merged")
    apps_dir = os.path.join(OUT, "usr", "share", "applications")
    for d in (dir_path, menu_dir, apps_dir):
        os.makedirs(d, exist_ok=True)

    open(os.path.join(dir_path, "skillsuprise.directory"), "w", encoding="utf-8", newline="\n").write(
        """[Desktop Entry]
Version=1.0
Type=Directory
Name=SkillsUprise
Comment=SkillsUprise Training, AI & Security Workspace
Icon=skillsuprise
"""
    )

    open(os.path.join(menu_dir, "skillsuprise.menu"), "w", encoding="utf-8", newline="\n").write(
        """<!DOCTYPE Menu PUBLIC "-//freedesktop//DTD Menu 1.0//EN"
  "http://www.freedesktop.org/standards/menu-spec/1.0/menu.dtd">
<Menu>
  <Name>Applications</Name>
  <Menu>
    <Name>SkillsUprise</Name>
    <Directory>skillsuprise.directory</Directory>
    <Include>
      <Category>X-SkillsUprise</Category>
    </Include>
    <!-- Owner change 16: the Skills Uprise LMS portal is pinned first; the rest follows. -->
    <Layout>
      <Filename>skillsuprise-lms-portal.desktop</Filename>
      <Merge type="all"/>
    </Layout>
  </Menu>
</Menu>
"""
    )

    # Curated SkillsUprise right-pane launchers
    launchers = {
        "skillsuprise-portal.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=SkillsUprise Portal
Comment=Open SkillsUprise learning & labs platform in browser
Exec=firefox-esr https://skillsuprise.com
Icon=skillsuprise
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-deepseek-ai.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=Spectranox AI Chat (Terminal)
Comment=Talk to the AI on this computer in a terminal
Exec=xfce4-terminal --title="Spectranox AI Chat" -e "bash -lc 'deepseek-ctl status; echo; deepseek-ctl chat; exec bash'"
Icon=spectranox-navy
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-anonsurf.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=AnonSurf Tor Privacy
Comment=System-wide Tor routing and DNS privacy manager
Exec=anonsurf-gui
Icon=org.parrotsec.Anonsurf
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-rocket.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=Parrot Rocket Security Labs
Comment=Launch isolated containerized security lab tools
Exec=rocket
Icon=rocket
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-zulucrypt.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=zuluCrypt Volume Encryption
Comment=Create and unlock LUKS, VeraCrypt, and TrueCrypt encrypted volumes
Exec=zuluCrypt-gui
Icon=zuluCrypt
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-codium.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=VSCodium Security IDE
Comment=Open-source telemetry-free code editor
Exec=codium %F
Icon=vscodium
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-zed.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=Zed Code Editor
Comment=High-performance Rust code editor
Exec=zed %F
Icon=zed
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-logseq.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=Logseq Reports & Notes
Comment=Privacy-first knowledge graph and security reporting notebook
Exec=logseq %U
Icon=logseq
Terminal=false
Categories=X-SkillsUprise;
""",
        "skillsuprise-encryptpad.desktop": """[Desktop Entry]
Version=1.0
Type=Application
Name=EncryptPad Secure Editor
Comment=OpenPGP RFC 4880 encrypted text and binary editor
Exec=encryptpad %f
Icon=encryptpad
Terminal=false
Categories=X-SkillsUprise;
""",
    }
    for fname, content in launchers.items():
        open(os.path.join(apps_dir, fname), "w", encoding="utf-8", newline="\n").write(content)

    print(f"=== Desktop branding pack compiled cleanly at {OUT} ===")


if __name__ == "__main__":
    main()
