#!/usr/bin/env python3
"""
Make the shield of the license screen from the owner's design picture.

    make-activation-shield.py DESIGN.png OUT.png [CHECK.png]

The design picture is 1671 x 941 and its shield is 56 x 67 pixels: too small
to enlarge as it is. This traces the shield's outline from the picture, keeps
the picture's own colours inside it, and writes it 8 times larger with a clean
edge, so it is the design's shield at the design's size and stays sharp on a
4K screen. OUT.png covers the design rectangle BOX below (the screen code uses
the same numbers). CHECK.png, if given, shows design / new / new softened like
the design, enlarged, for looking at.

Needs Pillow and numpy (both in the builder container).
"""
import sys

import numpy as np
from PIL import Image

BOX = (164, 50, 232, 129)       # design pixels around the shield (x0, y0, x1, y1)
SCALE = 8                       # the asset is this many times the design size
SUPER = 4                       # extra sampling for a smooth edge
PAGE = np.array([1.0, 1.5, 14.0])   # the design's empty page colour
SMOOTH_EDGE = 0.45              # design pixels: irons the wobble out of the traced outline
SMOOTH_COLOUR = 0.5             # design pixels: irons out blotches from the picture's compression


def enlarge(a, k):
    """One channel enlarged k times, smoothly."""
    im = Image.fromarray(a.astype(np.float32), "F")
    return np.asarray(im.resize((a.shape[1] * k, a.shape[0] * k), Image.BICUBIC), dtype=np.float32)


def shrink(a, k):
    """One channel reduced k times by averaging."""
    h, w = a.shape[0] // k, a.shape[1] // k
    return a[:h * k, :w * k].reshape(h, k, w, k).mean(axis=(1, 3))


def blur(a, sigma):
    """Gaussian blur of one channel (edges repeat)."""
    r = max(1, int(round(sigma * 3)))
    k = np.exp(-0.5 * (np.arange(-r, r + 1) / sigma) ** 2)
    k = (k / k.sum()).astype(np.float32)
    out = a.astype(np.float32)
    for axis in (0, 1):
        pad = [(r, r) if i == axis else (0, 0) for i in range(2)]
        padded = np.pad(out, pad, mode="edge")
        out = np.apply_along_axis(lambda v: np.convolve(v, k, mode="valid"), axis, padded)
    return out.astype(np.float32)


def outline(blue):
    """The shield's shape, SCALE * SUPER times the design size: where the blue
    is half way between the page and the shield, with the wobble ironed out."""
    inside_level = float(np.percentile(blue[blue > 150], 60))
    level = (inside_level + PAGE[2]) / 2.0
    mask = (enlarge(blue, SCALE * SUPER) > level).astype(np.float32)
    return (blur(mask, SMOOTH_EDGE * SCALE * SUPER) > 0.5).astype(np.float32)


def colours(crop, mask_fine, soft):
    """The shield's own colours, SCALE times the design size. The picture's
    edge pixels are mixed with the dark page (its edges are `soft` pixels
    soft): take the page back out, and where too little of the shield is in a
    pixel use the nearest colour that is known."""
    cover = shrink(blur(mask_fine, soft * SCALE * SUPER), SCALE * SUPER)   # share of each design pixel that is shield
    known = cover >= 0.5
    h, w = known.shape
    pad = np.pad(crop, ((2, 2), (2, 2), (0, 0)), mode="edge")
    brightest = np.max([pad[dy:dy + h, dx:dx + w] for dy in range(5) for dx in range(5)], axis=0)
    true = np.zeros_like(crop)
    for c in range(3):
        unmixed = (crop[:, :, c] - (1.0 - cover) * PAGE[c]) / np.maximum(cover, 0.5)
        true[:, :, c] = np.where(known, np.clip(unmixed, 0, brightest[:, :, c]), 0.0)
    filled, have = true.copy(), known.copy()
    for _ in range(6):                                             # spread known colours outwards
        acc = np.zeros_like(filled)
        cnt = np.zeros(have.shape, dtype=np.float32)
        for dy in (-1, 0, 1):
            for dx in (-1, 0, 1):
                if dx or dy:
                    acc += np.roll(np.roll(filled * have[:, :, None], dy, axis=0), dx, axis=1)
                    cnt += np.roll(np.roll(have.astype(np.float32), dy, axis=0), dx, axis=1)
        grow = (~have) & (cnt > 0)
        filled[grow] = acc[grow] / cnt[grow][:, None]
        have = have | grow
    weight = blur(have.astype(np.float32), SMOOTH_COLOUR)
    smooth = np.stack([blur(filled[:, :, c] * have, SMOOTH_COLOUR) / np.maximum(weight, 1e-3) for c in range(3)], axis=2)
    return np.stack([np.clip(enlarge(smooth[:, :, c], SCALE), 0, 255) for c in range(3)], axis=2)


def at_design_size(colour, alpha, soft=0.0):
    """The new shield over the page colour, reduced to the design's size."""
    a = alpha[:, :, None]
    over = colour * a + PAGE[None, None, :] * (1.0 - a)
    small = np.stack([shrink(over[:, :, c], SCALE) for c in range(3)], axis=2)
    return np.stack([blur(small[:, :, c], soft) for c in range(3)], axis=2) if soft else small


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    design = Image.open(argv[0]).convert("RGB")
    if design.size != (1671, 941):
        print(f"the design picture must be 1671 x 941, this one is {design.size}")
        return 2
    crop = np.asarray(design.crop(BOX), dtype=np.float32)
    mask_fine = outline(crop[:, :, 2])
    alpha = shrink(mask_fine, SUPER)

    best = None                                                    # how soft is the design picture? try, and keep the closest
    for soft in (0.3, 0.4, 0.5, 0.6, 0.7, 0.8):
        colour = colours(crop, mask_fine, soft)
        miss = float(np.abs(at_design_size(colour, alpha, soft) - crop).mean())
        print(f"  design edges {soft:.1f} px soft: mean difference {miss:.2f}")
        if best is None or miss < best[0]:
            best = (miss, soft, colour)
    _miss, soft, colour = best

    out = np.dstack([colour, np.clip(alpha, 0, 1) * 255.0]).round().astype(np.uint8)
    Image.fromarray(out, "RGBA").save(argv[1])
    print(f"wrote {argv[1]}: {out.shape[1]} x {out.shape[0]}, covering design box {BOX}")

    small, softened = at_design_size(colour, alpha), at_design_size(colour, alpha, soft)
    for name, pic in (("as drawn", small), (f"softened {soft} px like the design", softened)):
        diff = np.abs(pic - crop)
        print(f"difference from the design, {name}: mean {diff.mean():.2f}, largest {diff.max():.0f} (of 255)")
    if len(argv) > 2:
        z = 9
        sheet = Image.new("RGB", (crop.shape[1] * z * 3 + 16, crop.shape[0] * z), (255, 200, 0))
        for i, t in enumerate((crop, small, softened)):
            im = Image.fromarray(np.clip(t, 0, 255).round().astype(np.uint8), "RGB")
            sheet.paste(im.resize((crop.shape[1] * z, crop.shape[0] * z), Image.LANCZOS), (i * (crop.shape[1] * z + 8), 0))
        sheet.save(argv[2])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
