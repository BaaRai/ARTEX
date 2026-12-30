#!/usr/bin/env python3
"""
Build the responsive 4K Spectranox hero wallpaper, LightDM login wallpaper,
and Full HD (1920x1080) custom Spectranox wallpaper pack.

Design goals:
  1. Rearrange the 4K hero wallpaper (spectranox-wallpaper.png, 3840x2160) so the
     Red Metallic Ring + Blue Spectranox Shield, SPECTRANOX wordmark, and
     — SECURITY OS — subtitle sit inside the universal responsive safe zone
     (x: 26%..74%, y: 16.5%..81%) — 100% visible below the XFCE top panel and
     clear of desktop icons across 16:9, 16:10, 4:3, 2.08:1 VirtualBox windowed,
     and 21:9 ultrawide screens under XFCE image-style=5 (Zoomed).
  2. Compile all 8 user-supplied custom Spectranox wallpapers to crisp 1920x1080
     PNGs (including responsive vertical centering for the clean circuit ring).
  3. Optionally render a 5-viewport responsive verification sheet.
"""
import argparse
import os
import shutil
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont


DEFAULT_HERO_SRC = "/build/branding-assets/spectranox-hero-original-4k.png"
DEFAULT_CUSTOM_SRC_DIR = "/build/branding-assets/custom-wallpapers"
DEFAULT_OUT_DIR = "/build/branding-compiled/wallpapers"

# Target layout on 3840x2160 (16:9) master canvas:
# Matches the user's green-marked target zones and guarantees zero clipping on:
#   - 16:9 (1920x1080 / 3840x2160)
#   - 2.08:1 (VirtualBox windowed with XFCE top panel)
#   - 21:9 (2560x1080 ultrawide with XFCE top panel)
#   - 16:10 (1920x1200)
#   - 4:3 (1024x768)
OUT_W, OUT_H = 3840, 2160


def smoothstep(edge0: np.ndarray, edge1: np.ndarray, x: np.ndarray) -> np.ndarray:
    t = np.clip((x - edge0) / np.maximum(edge1 - edge0, 1e-6), 0.0, 1.0)
    return t * t * (3.0 - 2.0 * t)


def build_responsive_hero(hero_src_path: str) -> Image.Image:
    """
    Recompose the 4K Spectranox hero artwork into a universal responsive safe-zone
    layout while preserving lossless 4K metallic sharpness and full-bleed PCB traces.
    """
    src = Image.open(hero_src_path).convert("RGB")
    sw, sh = src.size
    if (sw, sh) != (OUT_W, OUT_H):
        src = src.resize((OUT_W, OUT_H), Image.Resampling.LANCZOS)

    # Original measured geometry on 3840x2160:
    #   Ring center: (1920, 658), red neon radius: 516, outer metallic/glow radius: ~655
    #   SPECTRANOX wordmark: x=998..2840 (cx=1919, w=1842), y=1320..1442 (h=122)
    #   — SECURITY OS — subtitle: x=1376..2462 (cx=1919, w=1086), y=1532..1573 (h=41)
    orig_cx = 1920
    orig_cy = 658

    # Target geometry on 3840x2160:
    #   Ring scale: 0.72 -> red neon radius 372 px, outer bezel radius ~438 px (diameter ~876 px)
    #   Ring center: (1920, 815) -> outer bezel y ≈ 377..1253 (17.5%..58.0%)
    #   SPECTRANOX: scale 0.84 -> w ≈ 1548 (x: 29.8%..70.2%), centered at y = 1485 (66.4%..71.1%)
    #   — SECURITY OS —: scale 0.88 -> w ≈ 956 (x: 37.6%..62.4%), centered at y = 1666 (76.3%..78.0%)
    ring_scale = 0.72
    dst_cx = 1920
    dst_cy = 815

    # Deep obsidian base matching the original far-background color (1, 1, 3)
    canvas = np.zeros((OUT_H, OUT_W, 3), dtype=np.float32)
    canvas[:, :, 0] = 1.0
    canvas[:, :, 1] = 1.0
    canvas[:, :, 2] = 3.0

    # --- LAYER 1: Full-bleed left & right horizontal PCB circuit wings ---
    # Take the upper band (y = 0..1310) so the vertical scale matches ring_scale (0.72),
    # aligning the horizontal red traces directly to the repositioned ring equator (dst_cy).
    # For left wing (x = 0..1310) and right wing (x = 2530..3840), scale vertically by 0.72
    # and horizontally by 0.86 (clean proportions, crisp 45-deg traces), then gently extend
    # the outer dark obsidian edge to x=0 and x=3840 so there is zero hard border.
    band_h = 1310
    wing_h_scaled = int(round(band_h * ring_scale))  # 943 px
    wing_top_y = dst_cy - int(round(orig_cy * ring_scale))  # 815 - 474 = 341

    # Left wing: src x=0..1400 -> extends cleanly underneath the ring's left bezel (x=1500)
    # so there is ZERO vertical dark crease where the PCB traces meet the ring!
    left_src_w = 1400
    left_dst_w = 1620
    left_crop = src.crop((0, 0, left_src_w, band_h))
    left_scaled = np.asarray(
        left_crop.resize((left_dst_w, wing_h_scaled), Image.Resampling.LANCZOS),
        dtype=np.float32,
    )

    # Right wing: src x=2440..3840 -> extends underneath the ring's right bezel (x=2340)
    right_src_x0 = OUT_W - 1400
    right_dst_w = 1620
    right_crop = src.crop((right_src_x0, 0, OUT_W, band_h))
    right_scaled = np.asarray(
        right_crop.resize((right_dst_w, wing_h_scaled), Image.Resampling.LANCZOS),
        dtype=np.float32,
    )

    # Wide silky top & bottom vertical fade on PCB wings -> seamless matte obsidian vignette
    yy_w = np.arange(wing_h_scaled, dtype=np.float32)[:, None]
    wing_v_mask = smoothstep(0.0, 195.0, yy_w) * (1.0 - smoothstep(wing_h_scaled - 150.0, float(wing_h_scaled), yy_w))
    wing_v_mask = wing_v_mask[:, :, None]

    # Fade wing inner edge ONLY behind the opaque metallic ring bezel (x=1505..1620 / 2220..2335)
    xx_l = np.arange(left_dst_w, dtype=np.float32)[None, :]
    left_h_mask = (1.0 - smoothstep(left_dst_w - 115.0, float(left_dst_w), xx_l))[:, :, None]
    xx_r = np.arange(right_dst_w, dtype=np.float32)[None, :]
    right_h_mask = smoothstep(0.0, 115.0, xx_r)[:, :, None]

    y0_w = wing_top_y
    y1_w = wing_top_y + wing_h_scaled
    lm = wing_v_mask * left_h_mask
    rm = wing_v_mask * right_h_mask

    canvas[y0_w:y1_w, 0:left_dst_w] = (
        canvas[y0_w:y1_w, 0:left_dst_w] * (1.0 - lm) + left_scaled * lm
    )
    canvas[y0_w:y1_w, OUT_W - right_dst_w : OUT_W] = (
        canvas[y0_w:y1_w, OUT_W - right_dst_w : OUT_W] * (1.0 - rm) + right_scaled * rm
    )

    # --- LAYER 2: 100% Aspect-Preserved Circular Metallic Ring + Red Glow + Blue Shield ---
    # Crop centered square around (1920, 658) with radius 658 (top touches y=0, bottom y=1316)
    ring_r_src = 658
    ring_crop = src.crop((orig_cx - ring_r_src, 0, orig_cx + ring_r_src, ring_r_src * 2))
    ring_dst_diam = int(round(ring_r_src * 2 * ring_scale))
    ring_scaled = np.asarray(
        ring_crop.resize((ring_dst_diam, ring_dst_diam), Image.Resampling.LANCZOS),
        dtype=np.float32,
    )

    # Radial circular mask: opaque inside bezel+glow, smooth radial feather outside r = 415..472
    half = ring_dst_diam / 2.0
    gy, gx = np.ogrid[:ring_dst_diam, :ring_dst_diam]
    dist = np.sqrt((gx - half + 0.5) ** 2 + (gy - half + 0.5) ** 2)
    r_mask = (1.0 - smoothstep(half * 0.84, half * 0.99, dist))[:, :, None]

    # Soften any tiny top-edge clipping at the very outermost faint halo (r > 445)
    # by letting r_mask feather completely to 0 before the crop edge (half = 474).
    ry0 = dst_cy - ring_dst_diam // 2
    rx0 = dst_cx - ring_dst_diam // 2
    ry1 = ry0 + ring_dst_diam
    rx1 = rx0 + ring_dst_diam

    # Use screen-like preservation where PCB traces connect at the ring outer halo,
    # and clean alpha blend inside the metallic bezel (dist < half * 0.88).
    inner_mask = (1.0 - smoothstep(half * 0.80, half * 0.90, dist))[:, :, None]
    halo_mask = np.clip(r_mask - inner_mask, 0.0, 1.0)

    region = canvas[ry0:ry1, rx0:rx1]
    # Add/max the soft red outer halo over the connected PCB traces so traces stay crisp right up to the ring!
    halo_blended = np.maximum(region, ring_scaled * r_mask)
    canvas[ry0:ry1, rx0:rx1] = halo_blended * (1.0 - inner_mask) + ring_scaled * inner_mask

    # --- LAYER 3: Crisp 4K SPECTRANOX Wordmark ---
    # Exact measured bounds: x=988..2852, y=1318..1444 (strictly below ring glow!)
    wm_crop = src.crop((980, 1316, 2860, 1448))
    wm_scale = 0.84
    wm_w = int(round(wm_crop.width * wm_scale))
    wm_h = int(round(wm_crop.height * wm_scale))
    wm_arr = np.asarray(
        wm_crop.resize((wm_w, wm_h), Image.Resampling.LANCZOS),
        dtype=np.float32,
    )
    # Remove faint residual dark glow floor (~10..18) outside letters for razor-clean black blend
    wm_lum = np.max(wm_arr, axis=2, keepdims=True)
    wm_alpha = smoothstep(14.0, 32.0, wm_lum)
    # Feather crop boundaries slightly
    wy = np.arange(wm_h, dtype=np.float32)[:, None]
    wx = np.arange(wm_w, dtype=np.float32)[None, :]
    wm_edge = (
        smoothstep(0.0, 6.0, wy)
        * (1.0 - smoothstep(wm_h - 6.0, float(wm_h), wy))
        * smoothstep(0.0, 8.0, wx)
        * (1.0 - smoothstep(wm_w - 8.0, float(wm_w), wx))
    )[:, :, None]
    wm_a = wm_alpha * wm_edge

    wm_cy = 1485  # y ≈ 66.2%..71.3% on 4K -> 69.0%..75.0% on 2.08:1 VirtualBox!
    wm_y0 = wm_cy - wm_h // 2
    wm_x0 = dst_cx - wm_w // 2
    canvas[wm_y0 : wm_y0 + wm_h, wm_x0 : wm_x0 + wm_w] = (
        canvas[wm_y0 : wm_y0 + wm_h, wm_x0 : wm_x0 + wm_w] * (1.0 - wm_a) + wm_arr * wm_a
    )

    # --- LAYER 4: Crisp 4K "— SECURITY OS —" Subtitle ---
    # Exact measured bounds: x=1360..2480, y=1526..1580
    sub_crop = src.crop((1355, 1524, 2485, 1582))
    sub_scale = 0.88
    sub_w = int(round(sub_crop.width * sub_scale))
    sub_h = int(round(sub_crop.height * sub_scale))
    sub_arr = np.asarray(
        sub_crop.resize((sub_w, sub_h), Image.Resampling.LANCZOS),
        dtype=np.float32,
    )
    sub_lum = np.max(sub_arr, axis=2, keepdims=True)
    # Suppress the faint ~(10,14,22) dark-blue ambient floor around the subtitle
    # while keeping both bright white letters AND thin crimson accent lines crisp.
    sub_red_accent = sub_arr[:, :, 0:1] - np.maximum(sub_arr[:, :, 1:2], sub_arr[:, :, 2:3])
    sub_alpha = np.maximum(
        smoothstep(25.0, 44.0, sub_lum),
        smoothstep(10.0, 26.0, sub_red_accent),
    )
    sy = np.arange(sub_h, dtype=np.float32)[:, None]
    sx = np.arange(sub_w, dtype=np.float32)[None, :]
    sub_edge = (
        smoothstep(0.0, 5.0, sy)
        * (1.0 - smoothstep(sub_h - 5.0, float(sub_h), sy))
        * smoothstep(0.0, 8.0, sx)
        * (1.0 - smoothstep(sub_w - 8.0, float(sub_w), sx))
    )[:, :, None]
    sub_a = sub_alpha * sub_edge

    sub_cy = 1666  # y ≈ 76.0%..78.3% on 4K -> 80.5%..83.2% on 2.08:1 VirtualBox, 84.7%..87.7% on 21:9!
    sub_y0 = sub_cy - sub_h // 2
    sub_x0 = dst_cx - sub_w // 2
    canvas[sub_y0 : sub_y0 + sub_h, sub_x0 : sub_x0 + sub_w] = (
        canvas[sub_y0 : sub_y0 + sub_h, sub_x0 : sub_x0 + sub_w] * (1.0 - sub_a) + sub_arr * sub_a
    )

    out_arr = np.clip(np.round(canvas), 0, 255).astype(np.uint8)
    return Image.fromarray(out_arr, mode="RGB")


def build_responsive_circuit_ring(src_path: str) -> Image.Image:
    """
    Upscale and vertically recenter the clean red circuit ring wallpaper to 1920x1080
    so the top of its metallic bezel is never clipped by the XFCE top panel on any aspect ratio.
    """
    im = Image.open(src_path).convert("RGB").resize((1920, 1080), Image.Resampling.LANCZOS)
    im = im.filter(ImageFilter.UnsharpMask(radius=1.1, percent=65, threshold=2))
    arr = np.asarray(im, dtype=np.float32)

    # Original ring top touches y=0 and lower 40% is pure obsidian black.
    # Take the top 660 px (y=0..660), scale cleanly by 0.90 vertically (keeping full width),
    # and center around y = 540 (middle of 1080p!) with smooth fade to obsidian top & bottom.
    band = Image.fromarray(arr[:660, :, :].astype(np.uint8), mode="RGB")
    new_h = int(round(660 * 0.92))  # 607 px
    band_scaled = np.asarray(band.resize((1920, new_h), Image.Resampling.LANCZOS), dtype=np.float32)

    # Re-ensure the central ring stays 100% circular (no oval distortion from 0.92 vertical scale)
    ring_crop = Image.fromarray(arr[:640, 960 - 320 : 960 + 320, :].astype(np.uint8), mode="RGB")
    ring_d = int(round(640 * 0.92))  # 589 px
    ring_scaled = np.asarray(ring_crop.resize((ring_d, ring_d), Image.Resampling.LANCZOS), dtype=np.float32)

    canvas = np.zeros((1080, 1920, 3), dtype=np.float32)
    y0 = (1080 - new_h) // 2  # y = 236..843 (21.9%..78.1% — zero clip on 21:9 ultrawide too!)

    yy = np.arange(new_h, dtype=np.float32)[:, None]
    vmask = (smoothstep(0.0, 140.0, yy) * (1.0 - smoothstep(new_h - 110.0, float(new_h), yy)))[:, :, None]
    canvas[y0 : y0 + new_h, :] = band_scaled * vmask

    # Overlay perfectly circular ring in center with wider seamless feather
    half = ring_d / 2.0
    gy, gx = np.ogrid[:ring_d, :ring_d]
    dist = np.sqrt((gx - half + 0.5) ** 2 + (gy - half + 0.5) ** 2)
    inner = (1.0 - smoothstep(half * 0.78, half * 0.96, dist))[:, :, None]
    ry0 = y0 + (new_h - ring_d) // 2
    rx0 = 960 - ring_d // 2
    region = canvas[ry0 : ry0 + ring_d, rx0 : rx0 + ring_d]
    canvas[ry0 : ry0 + ring_d, rx0 : rx0 + ring_d] = region * (1.0 - inner) + ring_scaled * inner

    return Image.fromarray(np.clip(np.round(canvas), 0, 255).astype(np.uint8), mode="RGB")


def upscale_wallpaper_hd(src_path: str) -> Image.Image:
    """Cleanly upscale a 16:9 custom wallpaper to crisp 1920x1080 PNG."""
    im = Image.open(src_path).convert("RGB")
    if im.size != (1920, 1080):
        im = im.resize((1920, 1080), Image.Resampling.LANCZOS)
        im = im.filter(ImageFilter.UnsharpMask(radius=1.0, percent=60, threshold=2))
    return im


def simulate_xfce_zoomed(wall: Image.Image, vw: int, vh: int, panel_h: int = 24, show_icons: bool = True) -> Image.Image:
    """Simulate XFCE image-style=5 (Zoomed/Cover) + top dark panel + left desktop icons."""
    ww, wh = wall.size
    scale = max(vw / ww, vh / wh)
    nw = int(round(ww * scale))
    nh = int(round(wh * scale))
    resized = wall.resize((nw, nh), Image.Resampling.LANCZOS)
    x0 = (nw - vw) // 2
    y0 = (nh - vh) // 2
    view = resized.crop((x0, y0, x0 + vw, y0 + vh)).convert("RGBA")

    overlay = Image.new("RGBA", (vw, vh), (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)
    # Dark XFCE top panel
    draw.rectangle((0, 0, vw, panel_h), fill=(18, 22, 28, 238))
    draw.line((0, panel_h, vw, panel_h), fill=(48, 58, 72, 220), width=1)
    # Simulated left desktop icon columns (matching user's screenshot)
    if show_icons:
        icon_sz = max(14, int(vh * 0.048))
        gap_y = int(vh * 0.125)
        for col in range(2):
            rows = 7 if col == 0 else 4
            for row in range(rows):
                ix = int(vw * 0.022) + col * int(icon_sz * 2.15)
                iy = panel_h + int(vh * 0.035) + row * gap_y
                if iy + icon_sz < vh - 8:
                    draw.rounded_rectangle(
                        (ix, iy, ix + icon_sz, iy + icon_sz),
                        radius=4,
                        fill=(40, 110, 210, 145),
                        outline=(160, 200, 255, 175),
                        width=1,
                    )
    return Image.alpha_composite(view, overlay).convert("RGB")


def render_preview_sheet(hero: Image.Image, out_preview: str) -> None:
    """Render a 5-viewport responsive verification grid for visual inspection."""
    specs = [
        ("16:9 Full HD / 4K (1920x1080)", 640, 360, 12),
        ("2.08:1 VirtualBox Windowed (User Screenshot Ratio!)", 666, 320, 15),
        ("21:9 Ultrawide (2560x1080)", 680, 287, 10),
        ("16:10 Laptop (1920x1200)", 576, 360, 12),
        ("4:3 Classic / VM Default (1024x768)", 480, 360, 15),
    ]
    pad = 24
    title_h = 30
    # 2-column grid (3 rows)
    col_w = 700
    row_h = 415
    sheet_w = pad * 3 + col_w * 2
    sheet_h = pad * 4 + row_h * 3
    sheet = Image.new("RGB", (sheet_w, sheet_h), (12, 15, 22))
    draw = ImageDraw.Draw(sheet)

    for idx, (label, vw, vh, ph) in enumerate(specs):
        col = idx % 2
        row = idx // 2
        bx = pad + col * (col_w + pad)
        by = pad + row * (row_h + pad)
        sim = simulate_xfce_zoomed(hero, vw, vh, panel_h=ph, show_icons=True)
        # Center inside cell
        ox = bx + (col_w - vw) // 2
        oy = by + title_h + (row_h - title_h - vh) // 2
        draw.rectangle((ox - 2, oy - 2, ox + vw + 1, oy + vh + 1), outline=(0, 200, 120), width=2)
        sheet.paste(sim, (ox, oy))
        draw.text((bx + 6, by + 6), label, fill=(225, 240, 255))

    # 6th slot: Full 16:9 hero with red safe-zone guides (21:9 & 4:3 crop lines)
    bx = pad + 1 * (col_w + pad)
    by = pad + 2 * (row_h + pad)
    vw, vh = 640, 360
    guide = hero.resize((vw, vh), Image.Resampling.LANCZOS)
    gdraw = ImageDraw.Draw(guide)
    # 21:9 top/bottom crop lines (12.5% each)
    y21_top = int(vh * 0.125)
    y21_bot = int(vh * 0.875)
    gdraw.line((0, y21_top, vw, y21_top), fill=(255, 190, 0), width=2)
    gdraw.line((0, y21_bot, vw, y21_bot), fill=(255, 190, 0), width=2)
    # 2.08:1 VirtualBox panel bottom line (11.1%)
    yvb_panel = int(vh * 0.111)
    gdraw.line((0, yvb_panel, vw, yvb_panel), fill=(0, 255, 120), width=2)
    # 4:3 left/right crop lines (12.5% each)
    x43_l = int(vw * 0.125)
    x43_r = int(vw * 0.875)
    gdraw.line((x43_l, 0, x43_l, vh), fill=(0, 190, 255), width=2)
    gdraw.line((x43_r, 0, x43_r, vh), fill=(0, 190, 255), width=2)
    ox = bx + (col_w - vw) // 2
    oy = by + title_h + (row_h - title_h - vh) // 2
    sheet.paste(guide, (ox, oy))
    draw.text((bx + 6, by + 6), "Safe-Zone Guides (Green=VB Panel, Gold=21:9, Cyan=4:3)", fill=(255, 220, 120))

    os.makedirs(os.path.dirname(os.path.abspath(out_preview)), exist_ok=True)
    sheet.save(out_preview, "PNG", optimize=True)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build responsive Spectranox wallpapers & custom pack")
    ap.add_argument("--hero-src", default=DEFAULT_HERO_SRC)
    ap.add_argument("--custom-dir", default=DEFAULT_CUSTOM_SRC_DIR)
    ap.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    ap.add_argument("--preview-out", default="")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Auto-backup original 4K hero if hero-src doesn't exist yet
    hero_src = Path(args.hero_src)
    existing_wall = out_dir / "spectranox-wallpaper.png"
    if not hero_src.exists() and existing_wall.exists():
        hero_src.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(existing_wall, hero_src)
        print(f"Backed up existing 4K hero wallpaper to {hero_src}")

    if not hero_src.exists():
        print(f"ERROR: Missing 4K hero source: {hero_src}", file=sys.stderr)
        return 1

    print(f"[1/3] Building responsive 4K hero wallpaper from {hero_src}...")
    hero_4k = build_responsive_hero(str(hero_src))
    hero_path = out_dir / "spectranox-wallpaper.png"
    hero_4k.save(hero_path, "PNG", optimize=True)
    print(f"  [OK] Saved {hero_path} ({hero_4k.width}x{hero_4k.height}, {hero_path.stat().st_size / (1024*1024):.2f} MB)")

    lightdm_path = out_dir / "spectranox-lightdm.png"
    hero_1080 = hero_4k.resize((1920, 1080), Image.Resampling.LANCZOS)
    hero_1080.save(lightdm_path, "PNG", optimize=True)
    print(f"  [OK] Saved {lightdm_path} ({hero_1080.width}x{hero_1080.height}, {lightdm_path.stat().st_size / 1024:.0f} KB)")

    print(f"[2/3] Compiling custom Spectranox wallpapers from {args.custom_dir}...")
    custom_dir = Path(args.custom_dir)
    built_custom = 0
    if custom_dir.is_dir():
        for src_file in sorted(custom_dir.iterdir()):
            if src_file.suffix.lower() not in (".jpg", ".jpeg", ".png", ".webp"):
                continue
            dst_name = src_file.stem + ".png"
            dst_path = out_dir / dst_name
            if src_file.stem == "spectranox-circuit-ring":
                im = build_responsive_circuit_ring(str(src_file))
            else:
                im = upscale_wallpaper_hd(str(src_file))
            im.save(dst_path, "PNG", optimize=True)
            built_custom += 1
            print(f"  [OK] Saved {dst_name} ({im.width}x{im.height}, {dst_path.stat().st_size / 1024:.0f} KB)")
    print(f"  Compiled {built_custom} custom wallpapers into {out_dir}")

    if args.preview_out:
        print(f"[3/3] Rendering 5-viewport responsive preview to {args.preview_out}...")
        render_preview_sheet(hero_4k, args.preview_out)
        print("  [OK] Responsive preview rendered.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
