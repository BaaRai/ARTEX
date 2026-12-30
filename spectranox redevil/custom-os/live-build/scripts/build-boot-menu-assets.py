#!/usr/bin/env python3
"""
Generate zero-overlap Spectranox Security OS 1.0 boot menu artwork & configs
for both UEFI (GRUB2 1920x1080) and BIOS (ISOLINUX 640x480).

Layout guarantees ZERO overlap between the Spectranox Shield / wordmark
(top banner) and the boot options list (dedicated bottom obsidian panel).
"""
import os
import sys
from PIL import Image, ImageDraw

WALL_4K = "/build/branding-compiled/wallpapers/spectranox-wallpaper.png"
BOOT_DIR = "/build/branding-compiled/boot"
GRUB_THEME_DIR = os.path.join(BOOT_DIR, "grub-theme")
ISO_CFG_DIR = os.path.join(BOOT_DIR, "isolinux")


def make_vignetted_banner(hero_4k: Image.Image, target_h: int) -> Image.Image:
    """Crop the hero logo+shield band (y=20..1660), scale to target_h, and softly
    fade left, right, and bottom edges into pure #000000 black."""
    w, h = hero_4k.size
    crop = hero_4k.crop((0, int(h * 0.01), w, int(h * 0.77)))
    cw, ch = crop.size
    target_w = max(1, int(round(cw * (target_h / float(ch)))))
    banner = crop.resize((target_w, target_h), Image.Resampling.LANCZOS).convert("RGBA")

    # Apply smooth edge vignette (left/right 12% width, bottom 6% height) into alpha
    alpha = Image.new("L", (target_w, target_h), 255)
    apix = alpha.load()
    fade_x = max(12, int(target_w * 0.12))
    fade_y = max(6, int(target_h * 0.06))
    for y in range(target_h):
        ky = 1.0
        if y >= target_h - fade_y:
            ky = max(0.0, (target_h - 1 - y) / float(fade_y))
        for x in range(target_w):
            kx = 1.0
            if x < fade_x:
                kx = x / float(fade_x)
            elif x >= target_w - fade_x:
                kx = (target_w - 1 - x) / float(fade_x)
            apix[x, y] = int(255 * kx * ky)
    banner.putalpha(alpha)
    return banner


def build_grub_assets(hero_4k: Image.Image):
    os.makedirs(GRUB_THEME_DIR, exist_ok=True)
    W, H = 1920, 1080
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 255))

    # Top hero banner (y = 14 .. 514, completely above menu panel at y = 536)
    banner = make_vignetted_banner(hero_4k, target_h=500)
    bx = (W - banner.width) // 2
    canvas.alpha_composite(banner, (bx, 14))

    # Dedicated bottom menu panel (y = 536 .. 1004, zero overlap with shield/title)
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    draw.rounded_rectangle(
        [230, 536, 1690, 1004],
        radius=16,
        fill=(6, 9, 18, 238),
        outline=(225, 29, 72, 175),
        width=2,
    )
    # Subtle inner header divider line beneath title label
    draw.line([(260, 590), (1660, 590)], fill=(225, 29, 72, 95), width=1)
    canvas = Image.alpha_composite(canvas, overlay).convert("RGB")
    canvas.save(os.path.join(BOOT_DIR, "grub-splash.png"), "PNG", optimize=True)

    # Crimson-tinted GRUB selection highlight slices (select_w, select_c, select_e)
    sel_h = 34
    sel_fill = (225, 29, 72, 165)
    sel_edge = (244, 63, 94, 235)

    sw = Image.new("RGBA", (8, sel_h), (0, 0, 0, 0))
    dw = ImageDraw.Draw(sw)
    dw.rectangle([3, 1, 7, sel_h - 2], fill=sel_fill)
    dw.rectangle([0, 1, 3, sel_h - 2], fill=sel_edge)
    sw.save(os.path.join(GRUB_THEME_DIR, "select_w.png"), "PNG")

    sc = Image.new("RGBA", (8, sel_h), (0, 0, 0, 0))
    dc = ImageDraw.Draw(sc)
    dc.rectangle([0, 1, 7, sel_h - 2], fill=sel_fill)
    dc.line([(0, 1), (7, 1)], fill=(244, 63, 94, 150))
    dc.line([(0, sel_h - 2), (7, sel_h - 2)], fill=(244, 63, 94, 150))
    sc.save(os.path.join(GRUB_THEME_DIR, "select_c.png"), "PNG")

    se = Image.new("RGBA", (8, sel_h), (0, 0, 0, 0))
    de = ImageDraw.Draw(se)
    de.rectangle([0, 1, 5, sel_h - 2], fill=sel_fill)
    de.rectangle([5, 1, 7, sel_h - 2], fill=sel_edge)
    se.save(os.path.join(GRUB_THEME_DIR, "select_e.png"), "PNG")

    theme_txt = """# Spectranox Security OS 1.0 — Zero-Overlap UEFI GRUB Theme
title-text: ""
desktop-image: "../splash.png"
desktop-color: "#000000"
terminal-left: "0"
terminal-top: "0"
terminal-width: "100%"
terminal-height: "100%"
terminal-border: "0"

+ label {
  top = 50%
  left = 12%
  width = 76%
  height = 38
  align = "center"
  color = "#f8fafc"
  font = "Sans 15"
  text = "Spectranox Security OS 1.0  (UEFI Boot)"
}

+ boot_menu {
  left = 14%
  width = 72%
  top = 56%
  height = 36%
  item_color = "#cbd5e1"
  selected_item_color = "#ffffff"
  item_height = 34
  item_padding = 4
  item_spacing = 4
  icon_width = 0
  icon_height = 0
  selected_item_pixmap_style = "select_*.png"
}

+ label {
  id = "__timeout__"
  top = 93%
  left = 14%
  width = 72%
  height = 24
  align = "center"
  color = "#94a3b8"
  font = "Sans 11"
  text = "Booting automatically in %d seconds  (press any arrow key to pause)"
}

+ label {
  top = 100%-36
  left = 0
  width = 100%
  height = 26
  align = "center"
  color = "#94a3b8"
  font = "Sans 10"
  text = "Enter: Boot Selected   |   E: Edit Options   |   C: GRUB Console"
}
"""
    with open(os.path.join(GRUB_THEME_DIR, "theme.txt"), "w", encoding="utf-8", newline="\n") as f:
        f.write(theme_txt)

    grub_config_cfg = """# Spectranox Security OS 1.0 — Live Image (UEFI boot)
set default=0
set timeout=5

loadfont $prefix/unicode.pf2
set gfxmode=1920x1080,1280x720,auto
set gfxpayload=keep
insmod all_video
insmod gfxterm
insmod png

source /boot/grub/theme.cfg

terminal_output gfxterm
"""
    with open(os.path.join(BOOT_DIR, "grub-config.cfg"), "w", encoding="utf-8", newline="\n") as f:
        f.write(grub_config_cfg)


def build_isolinux_assets(hero_4k: Image.Image):
    os.makedirs(ISO_CFG_DIR, exist_ok=True)
    W, H = 640, 480
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 255))

    # Top hero banner (y = 4 .. 204, rows 0..12 — 100% above menu at vshift 14 / y = 224)
    banner = make_vignetted_banner(hero_4k, target_h=200)
    bx = (W - banner.width) // 2
    canvas.alpha_composite(banner, (bx, 4))

    # Dedicated bottom menu panel (y = 212 .. 438, cleanly below logo)
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    draw.rounded_rectangle(
        [20, 212, 620, 438],
        radius=8,
        fill=(6, 9, 18, 240),
        outline=(225, 29, 72, 185),
        width=1,
    )
    draw.line([(36, 246), (604, 246)], fill=(225, 29, 72, 100), width=1)
    canvas = Image.alpha_composite(canvas, overlay).convert("RGB")
    canvas.save(os.path.join(BOOT_DIR, "isolinux-splash.png"), "PNG", optimize=True)

    # Note: In SYSLINUX vesamenu.c32, helpmsgrow/cmdlinerow/timeoutrow/tabmsgrow are
    # RELATIVE to vshift! With vshift=13 (y=208px) on 640x480 (30 rows x 16px):
    #   title=row 14 (y=224), items=rows 16..23 (y=256..384), timeout=row 26 (y=416), tabmsg=row 28 (y=448).
    stdmenu_cfg = """menu background splash.png
menu color title        * #fff8fafc #00000000 none
menu color border       * #00000000 #00000000 none
menu color unsel        * #ffcbd5e1 #00000000 none
menu color hotkey       1;37;44 #fff43f5e #00000000 none
menu color sel          * #ffffffff #d0e11d48 none
menu color hotsel       1;7;37;40 #ffffffff #d0e11d48 none
menu color tabmsg       * #ff94a3b8 #00000000 none
menu color help         37;40 #ffcbd5e1 #00000000 none
menu color timeout_msg  * #ff94a3b8 #00000000 none
menu color timeout      1;37;40 #fff43f5e #00000000 none
menu vshift 13
menu hshift 5
menu width 70
menu margin 2
menu rows 8
menu helpmsgrow 12
menu cmdlinerow 13
menu timeoutrow 13
menu tabmsgrow 15
menu tabmsg Press ENTER to boot, arrow keys to select, or TAB to edit
"""
    with open(os.path.join(ISO_CFG_DIR, "stdmenu.cfg"), "w", encoding="utf-8", newline="\n") as f:
        f.write(stdmenu_cfg)

    menu_cfg = """menu title Spectranox Security OS 1.0  (BIOS Boot)
include stdmenu.cfg
include live.cfg
include install.cfg
menu begin utilities
        menu label ^Utilities
        menu title Utilities
        include stdmenu.cfg
        label mainmenu
                menu label ^Back..
                menu exit
        include utilities.cfg
menu end

menu clear
"""
    with open(os.path.join(ISO_CFG_DIR, "menu.cfg"), "w", encoding="utf-8", newline="\n") as f:
        f.write(menu_cfg)

    isolinux_cfg = """include menu.cfg
default vesamenu.c32
prompt 0
timeout 50
"""
    with open(os.path.join(ISO_CFG_DIR, "isolinux.cfg"), "w", encoding="utf-8", newline="\n") as f:
        f.write(isolinux_cfg)


def main():
    if not os.path.exists(WALL_4K):
        print(f"ERROR: Missing 4K wallpaper at {WALL_4K}", file=sys.stderr)
        sys.exit(1)
    os.makedirs(BOOT_DIR, exist_ok=True)
    hero_4k = Image.open(WALL_4K).convert("RGB")
    build_grub_assets(hero_4k)
    build_isolinux_assets(hero_4k)
    print("[OK] Built zero-overlap GRUB (1920x1080) & ISOLINUX (640x480) boot splashes and configs!")


if __name__ == "__main__":
    main()
