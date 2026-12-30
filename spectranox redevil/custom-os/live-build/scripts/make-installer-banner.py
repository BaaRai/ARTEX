"""The banner of the ISO's graphical installer (800 x 75, as the base installer's own),
made from the owner's artwork: shield and wordmark of the activation screen.
  make_installer_banner.py ARTWORK_DIR FONT_FILE OUT_DIR"""
import os
import sys

from PIL import Image, ImageDraw, ImageFont

art, font_file, out = sys.argv[1], sys.argv[2], sys.argv[3]
W, H = 800, 75


def banner():
    img = Image.new("RGB", (W, H))
    px = img.load()
    # A dark, slightly blue gradient, as the boot screens.
    left, right = (4, 6, 12), (11, 17, 33)
    for x in range(W):
        t = x / (W - 1)
        c = tuple(round(left[i] + (right[i] - left[i]) * t) for i in range(3))
        for y in range(H):
            px[x, y] = c
    draw = ImageDraw.Draw(img, "RGBA")
    # The red line of the boot screens, fading out at both ends.
    for x in range(W):
        t = x / (W - 1)
        a = round(255 * min(1.0, 3 * t, 3 * (1 - t)))
        draw.point((x, H - 2), fill=(225, 29, 72, a))
        draw.point((x, H - 1), fill=(225, 29, 72, a // 2))
        draw.point((x, H - 3), fill=(225, 29, 72, a // 4))
    shield = Image.open(os.path.join(art, "shield.png")).convert("RGBA")
    sh = 56
    shield = shield.resize((round(shield.width * sh / shield.height), sh), Image.LANCZOS)
    img.paste(shield, (24, (H - sh) // 2 - 1), shield)
    word = Image.open(os.path.join(art, "wordmark.png")).convert("RGBA")
    wh = 25
    word = word.resize((round(word.width * wh / word.height), wh), Image.LANCZOS)
    wx = 24 + shield.width + 16
    img.paste(word, (wx, 15), word)
    font = ImageFont.truetype(font_file, 11)
    text, x = "SECURITY OS", wx + 2
    for ch in text:
        draw.text((x, 47), ch, font=font, fill=(201, 209, 224, 255))
        x += draw.textlength(ch, font=font) + (2.0 if ch == " " else 3.6)
    return img


os.makedirs(out, exist_ok=True)
b = banner()
b.save(os.path.join(out, "logo_installer.png"), optimize=True)
b.save(os.path.join(out, "logo_debian.png"), optimize=True)
for name in ("logo_installer_dark.png", "logo_debian_dark.png", "logo_debian_purple.png"):
    b.convert("RGBA").save(os.path.join(out, name), optimize=True)
print("banners written to", out)
