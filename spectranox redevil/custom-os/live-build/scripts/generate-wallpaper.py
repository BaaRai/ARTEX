#!/usr/bin/env python3
"""Generate custom dark wallpaper (1920x1080) and bootloader splash (640x480) for the standalone OS."""
import os
import sys
from PIL import Image, ImageDraw, ImageFont

def hex_to_rgb(h: str, default=(11, 15, 23)):
    h = (h or "").strip().lstrip("#")
    if len(h) == 6:
        try:
            return tuple(int(h[i:i+2], 16) for i in (0, 2, 4))
        except ValueError:
            pass
    return default

def blend(c1, c2, t):
    return tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(3))

def load_font(size: int):
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSansBold.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                pass
    return ImageFont.load_default()

def render_image(width: int, height: int, out_path: str, title: str, subtitle: str, bg, accent, accent_alt, fg):
    img = Image.new("RGB", (width, height), bg)
    draw = ImageDraw.Draw(img)

    # Subtle vertical gradient
    bottom = blend(bg, (0, 0, 0), 0.35)
    for y in range(height):
        c = blend(bg, bottom, y / max(1, height - 1))
        draw.line([(0, y), (width, y)], fill=c)

    # Technical grid lines
    step = max(32, width // 24)
    grid_color = blend(bg, fg, 0.06)
    for x in range(0, width, step):
        draw.line([(x, 0), (x, height)], fill=grid_color, width=1)
    for y in range(0, height, step):
        draw.line([(0, y), (width, y)], fill=grid_color, width=1)

    # Diagonal accent geometry
    cx, cy = width // 2, height // 2
    r_outer = int(min(width, height) * 0.28)
    r_inner = int(r_outer * 0.72)

    draw.ellipse([cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer], outline=blend(bg, accent, 0.35), width=2)
    draw.ellipse([cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner], outline=blend(bg, accent_alt, 0.30), width=2)

    # Accent horizontal rule bars
    bar_w = int(width * 0.22)
    bar_y = cy + int(height * 0.14)
    draw.rectangle([cx - bar_w // 2, bar_y, cx + bar_w // 2, bar_y + max(2, height // 270)], fill=accent)

    # Top and bottom thin trim lines
    draw.rectangle([0, 0, width, max(3, height // 240)], fill=accent)
    draw.rectangle([0, height - max(3, height // 240), width, height], fill=blend(bg, accent_alt, 0.6))

    # Title & subtitle centered
    title_font = load_font(max(24, height // 14))
    sub_font = load_font(max(12, height // 42))

    tb = draw.textbbox((0, 0), title, font=title_font)
    tw, th = tb[2] - tb[0], tb[3] - tb[1]
    draw.text((cx - tw // 2, cy - th // 2 - int(height * 0.02)), title, font=title_font, fill=fg)

    sb = draw.textbbox((0, 0), subtitle, font=sub_font)
    sw, sh = sb[2] - sb[0], sb[3] - sb[1]
    draw.text((cx - sw // 2, cy + th // 2 + int(height * 0.02)), subtitle, font=sub_font, fill=blend(fg, accent_alt, 0.4))

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    img.save(out_path, "PNG")
    print(f"Generated {out_path} ({width}x{height})")

def main():
    if len(sys.argv) < 3:
        print("Usage: generate-wallpaper.py <wallpaper.png> <splash.png>")
        sys.exit(1)

    os_name = os.environ.get("OS_NAME", "Spectranox OS")
    os_ver = os.environ.get("OS_VERSION", "1.0")
    os_code = os.environ.get("OS_CODENAME", "redevil")
    bg = hex_to_rgb(os.environ.get("THEME_BG", "#0b0f17"), (11, 15, 23))
    accent = hex_to_rgb(os.environ.get("THEME_ACCENT", "#e11d48"), (225, 29, 72))
    accent_alt = hex_to_rgb(os.environ.get("THEME_ACCENT_ALT", "#38bdf8"), (56, 189, 248))
    fg = hex_to_rgb(os.environ.get("THEME_FG", "#f1f5f9"), (241, 245, 249))

    subtitle = f"v{os_ver} ({os_code})  |  STANDALONE WORKSTATION + DEEPSEEK LOCAL AI"
    render_image(1920, 1080, sys.argv[1], os_name.upper(), subtitle, bg, accent, accent_alt, fg)
    render_image(640, 480, sys.argv[2], os_name.upper(), f"v{os_ver} ({os_code})", bg, accent, accent_alt, fg)

if __name__ == "__main__":
    main()
