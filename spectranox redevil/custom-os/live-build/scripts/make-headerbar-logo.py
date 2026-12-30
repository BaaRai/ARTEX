#!/usr/bin/env python3
"""The watermark that GTK themes draw at the left of every window's header bar.

The base system's themes draw a faint dragon there (assets/kali-headerbar-logo*.png,
black at 40 % opacity in the dark themes and 6 % in the light ones). debrand_image.py
renames those files with the themes; this makes the Spectranox pictures they then hold:
the shield and the wordmark as one faint black silhouette, at the same sizes (200x61, and
375x114 for screens at double scale) and the same opacities, so that a header bar looks
as before with Spectranox's mark in place of the dragon.

  make-headerbar-logo.py ACTIVATION_DIR OUT_DIR

ACTIVATION_DIR holds shield.png and wordmark.png (home-ui/activation); OUT_DIR gets
headerbar-logo.png, headerbar-logo@2.png, headerbar-logo-dark.png and
headerbar-logo-dark@2.png (home-ui/theme).
"""
import os
import sys

from PIL import Image

SIZES = {"": (200, 61), "@2": (375, 114)}
OPACITY = {"": 15, "-dark": 102}          # as the base system's own pictures


def silhouette(img, alpha):
    """IMG's shape, black, with ALPHA where IMG is opaque."""
    a = img.getchannel("A").point(lambda v: v * alpha // 255)
    out = Image.new("RGBA", img.size, (0, 0, 0, 0))
    out.putalpha(a)
    return out


def logo(shield, wordmark, size, alpha):
    w, h = size
    canvas = Image.new("RGBA", size, (0, 0, 0, 0))
    s = shield.crop(shield.getbbox())
    sh = int(h * 0.86)
    s = s.resize((max(1, round(s.width * sh / s.height)), sh), Image.LANCZOS)
    x = round(w * 0.04)
    canvas.alpha_composite(silhouette(s, alpha), (x, (h - sh) // 2))
    m = wordmark.crop(wordmark.getbbox())
    room = w - (x + s.width) - round(w * 0.07)
    mh = max(1, round(m.height * room / m.width))
    m = m.resize((room, mh), Image.LANCZOS)
    canvas.alpha_composite(silhouette(m, alpha), (x + s.width + round(w * 0.04), (h - mh) // 2))
    return canvas


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    src, out = argv
    shield = Image.open(os.path.join(src, "shield.png")).convert("RGBA")
    wordmark = Image.open(os.path.join(src, "wordmark.png")).convert("RGBA")
    os.makedirs(out, exist_ok=True)
    for variant, alpha in OPACITY.items():
        for scale, size in SIZES.items():
            name = f"headerbar-logo{variant}{scale}.png"
            logo(shield, wordmark, size, alpha).save(os.path.join(out, name), optimize=True)
            print("wrote", name, size)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
