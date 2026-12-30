#!/usr/bin/env python3
"""Puts pictures of pages side by side on sheets, to look over many of them at once.

    python contact.py SHOTS_DIR OUT_DIR PREFIX [--per N] [--width W] [--height H]

Every PNG in SHOTS_DIR whose name starts with PREFIX goes onto sheets of N pictures, each scaled
to W wide and cut to H high (the top of the page). Needs Pillow.
"""
import argparse
import pathlib

from PIL import Image, ImageDraw


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("shots")
    p.add_argument("out")
    p.add_argument("prefix")
    p.add_argument("--per", type=int, default=4)
    p.add_argument("--width", type=int, default=390)
    p.add_argument("--height", type=int, default=1200)
    args = p.parse_args()
    files = sorted(pathlib.Path(args.shots).glob(args.prefix + "*.png"))
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    gap, label = 14, 22
    for n in range(0, len(files), args.per):
        group = files[n:n + args.per]
        tiles = []
        for f in group:
            im = Image.open(f).convert("RGB")
            scale = args.width / im.width
            im = im.resize((args.width, max(1, round(im.height * scale))), Image.LANCZOS)
            tiles.append((f.stem, im.crop((0, 0, args.width, min(im.height, args.height)))))
        tall = max(t.height for _, t in tiles)
        sheet = Image.new("RGB", (gap + len(tiles) * (args.width + gap), tall + label + 2 * gap), "#d7dbe3")
        draw = ImageDraw.Draw(sheet)
        for i, (name, im) in enumerate(tiles):
            x = gap + i * (args.width + gap)
            draw.text((x, 4), name, fill="#111827")
            sheet.paste(im, (x, label + gap // 2))
        target = out / f"sheet-{args.prefix}{n // args.per + 1:02d}.png"
        sheet.save(target, optimize=True)
        print(target.name, [name for name, _ in tiles])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
