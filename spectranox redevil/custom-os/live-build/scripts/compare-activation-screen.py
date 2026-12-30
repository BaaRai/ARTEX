#!/usr/bin/env python3
"""
Compare a screenshot of the license screen with the owner's design picture.

    compare-activation-screen.py DESIGN.png SCREENSHOT.png [OUT_DIR]

Both pictures must be 1671 x 941 (take the screenshot with
`test-activation-screen.sh start ROOT 1671x941`). For every element of the
design it finds the box of its ink in each picture and prints how far the
edges are apart, in pixels, and how much of the element's shape is not covered
the same way in both ("shape": 0 % is the same picture; the design's own
softness alone gives about 5 %). With OUT_DIR it also writes, for each region,
the design above the screenshot, enlarged, so the shapes can be looked at.

Needs Pillow (present in the builder container).
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw


def bright(p):
    return (p[0] + p[1] + p[2]) / 3 > 150


def white(p):
    return min(p) > 170


def bluish(p):
    return p[2] > 120 and p[2] > p[0] + 40


def cyan(p):
    return p[1] > 150 and p[2] > 170 and p[0] < 120


def edge(p):
    return p[2] > 110 and p[2] > p[0] + 50


# name, search box (x0, y0, x1, y1), what counts as its ink
ITEMS = [
    ("shield", (160, 45, 236, 132), bluish),
    ("SPECTRA", (238, 50, 461, 95), white),
    ("NOX", (461, 50, 566, 95), bluish),
    ("SECURITY OS", (570, 55, 760, 95), bright),
    ("tagline", (238, 96, 760, 126), bright),
    ("title", (150, 235, 760, 322), bright),
    ("subtitle 1", (150, 323, 820, 358), bright),
    ("subtitle 2", (150, 358, 820, 396), bright),
    ("label", (150, 428, 360, 472), bright),
    ("key symbol", (180, 492, 232, 545), bright),
    ("key pattern", (252, 498, 705, 538), bright),
    ("paste symbol", (748, 492, 800, 545), bright),
    ("button text", (300, 600, 625, 660), white),
    ("button arrow", (626, 600, 700, 660), white),
    ("link", (330, 688, 650, 728), cyan),
    ("back arrow", (40, 852, 86, 902), bright),
    ("back text", (88, 852, 175, 902), bright),
    ("wifi", (1478, 18, 1528, 62), white),
    ("volume", (1542, 18, 1590, 62), white),
    ("power", (1602, 18, 1650, 62), white),
    ("keyboard", (1418, 856, 1470, 898), white),
    ("language", (1474, 856, 1618, 900), white),
    ("chevron", (1618, 860, 1652, 895), white),
    ("field box", (150, 470, 830, 565), edge),
    ("button box", (150, 580, 830, 680), edge),
]

# regions written as enlarged design-over-screenshot pictures
REGIONS = {
    "brand": (150, 40, 770, 135),
    "title": (140, 235, 820, 400),
    "form": (140, 420, 830, 740),
    "top-right": (1460, 10, 1671, 75),
    "bottom-right": (1400, 845, 1671, 910),
    "back": (30, 845, 200, 910),
}


def strength(p, test):
    """How strongly a pixel belongs to an element, 0..1."""
    if test is cyan:
        return min(1.0, max(0.0, (p[1] - 20) / 218.0))
    if test in (bluish, edge):
        return min(1.0, max(0.0, (p[2] - max(p[0], 25)) / 200.0))
    return min(1.0, max(0.0, (min(p) - 12) / 238.0))


def shape_miss(a, b, box, test):
    """Percent of the design's ink that the screenshot covers differently."""
    pa, pb = a.load(), b.load()
    diff = total = 0.0
    for y in range(box[1], box[3]):
        for x in range(box[0], box[2]):
            va, vb = strength(pa[x, y], test), strength(pb[x, y], test)
            diff += (va - vb) ** 2
            total += va
    return 100.0 * diff / total if total else 0.0


def ink_box(im, box, test):
    px = im.load()
    xs, ys = [], []
    for y in range(box[1], box[3]):
        for x in range(box[0], box[2]):
            if test(px[x, y]):
                xs.append(x)
                ys.append(y)
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1) if xs else None


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    design = Image.open(argv[0]).convert("RGB")
    shot = Image.open(argv[1]).convert("RGB")
    if design.size != shot.size:
        print(f"sizes differ: design {design.size}, screenshot {shot.size}")
        return 2
    worst = 0
    print(f"{'element':13s} {'design':24s} {'screenshot':24s}  left top right bottom  shape")
    for name, box, test in ITEMS:
        a, b = ink_box(design, box, test), ink_box(shot, box, test)
        if not a or not b:
            print(f"{name:13s} {str(a):24s} {str(b):24s}  MISSING")
            worst = max(worst, 99)
            continue
        d = [b[i] - a[i] for i in range(4)]
        off = max(abs(v) for v in d)
        worst = max(worst, off)
        note = "" if off <= 1 else f"   <-- {off} px"
        miss = shape_miss(design, shot, box, test)
        print(f"{name:13s} {str(a):24s} {str(b):24s}  {d[0]:+4d} {d[1]:+3d} {d[2]:+5d} {d[3]:+6d}  {miss:4.1f}%{note}")
    print(f"largest difference: {worst} px")

    if len(argv) > 2:
        out = Path(argv[2])
        out.mkdir(parents=True, exist_ok=True)
        for name, box in REGIONS.items():
            a, b = design.crop(box), shot.crop(box)
            w, h = a.size
            zoom = 4 if w < 300 else 3 if w < 450 else 2
            sheet = Image.new("RGB", (w, h * 2 + 3), (255, 200, 0))
            sheet.paste(a, (0, 0))
            sheet.paste(b, (0, h + 3))
            sheet = sheet.resize((w * zoom, (h * 2 + 3) * zoom), Image.LANCZOS)
            ImageDraw.Draw(sheet).text((6, 4), "design (top)  /  screenshot (bottom)", fill=(255, 220, 120))
            sheet.save(out / f"compare-{name}.png")
        # the two pictures blended: anything out of place shows as a double edge
        Image.blend(design, shot, 0.5).save(out / "compare-blend.png")
    return 0 if worst <= 2 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
