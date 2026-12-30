#!/usr/bin/env python3
"""Turns the owner's artwork of the AI terminal (home-ui/ai-banner/owner-artwork.png) into
characters: llm/spectranox_banner_art.py. Run it again when the artwork changes:

    py live-build/scripts/make-ai-banner.py

The terminal has no pictures, but it draws "octants": a character cell split in 2 x 4 points.
Solid parts become octants, the dotted shading becomes braille dots, one for each dot of the
artwork. For a terminal that does not draw octants there is the same in quarter blocks.
Needs Python 3.14 or newer (the names of the octants), Pillow and NumPy; only on the build PC.
"""
import json
import unicodedata
from collections import Counter
from pathlib import Path

import numpy as np
from PIL import Image, ImageFilter

HERE = Path(__file__).resolve().parent
ART = HERE.parent / "home-ui" / "ai-banner" / "owner-artwork.png"
OUT = HERE.parent.parent / "llm" / "spectranox_banner_art.py"
WIDTHS = (150, 130, 110, 90)            # terminal columns the artwork is made for
FIGURE, WORD = (24, 6, 632, 580), (640, 78, 1960, 244)
STRIPES = (140, 184)                    # the lines across the letters, in artwork pixels
RED_FROM = 1530                         # NOX begins here


def bits(*cells):
    return sum(1 << (c - 1) for c in cells)


OCTANT = {bits(*map(int, unicodedata.name(chr(cp))[13:])): chr(cp) for cp in range(0x1CD00, 0x1CDE6)}
OCTANT.update({
    0: " ", 255: "\u2588", bits(1, 2, 3, 4): "\u2580", bits(5, 6, 7, 8): "\u2584",
    bits(1, 3, 5, 7): "\u258c", bits(2, 4, 6, 8): "\u2590", bits(1, 3): "\u2598", bits(2, 4): "\u259d",
    bits(5, 7): "\u2596", bits(6, 8): "\u2597", bits(1, 3, 6, 8): "\u259a", bits(2, 4, 5, 7): "\u259e",
    bits(1, 2, 3, 4, 5, 7): "\u259b", bits(1, 2, 3, 4, 6, 8): "\u259c", bits(1, 3, 5, 6, 7, 8): "\u2599",
    bits(2, 4, 5, 6, 7, 8): "\u259f", bits(7, 8): "\u2582", bits(3, 4, 5, 6, 7, 8): "\u2586",
    bits(1, 2): "\U0001fb82", bits(1, 2, 3, 4, 5, 6): "\U0001fb85", bits(3, 5): "\U0001fbe6",
    bits(4, 6): "\U0001fbe7", bits(1): "\U0001cea8", bits(2): "\U0001ceab", bits(7): "\U0001cea3",
    bits(8): "\U0001cea0"})
assert len(OCTANT) == 256, len(OCTANT)
QUARTER = " \u2598\u259d\u2580\u2596\u258c\u259e\u259b\u2597\u259a\u2590\u259c\u2584\u2599\u259f\u2588"
BRAILLE = (0, 3, 1, 4, 2, 5, 6, 7)      # our point (row * 2 + column) -> braille dot


def load(box):
    im = Image.open(ART).convert("RGB").crop(box)
    a = np.asarray(im).astype(int)
    return a.max(2) > 100


def opened(mask, size):
    im = Image.fromarray((mask * 255).astype("uint8"))
    return np.asarray(im.filter(ImageFilter.MinFilter(size)).filter(ImageFilter.MaxFilter(size + 2))) > 0


def islands(mask):
    """The connected pieces of a mask, each a list of (y, x)."""
    left = {(int(y), int(x)) for y, x in zip(*np.nonzero(mask))}
    while left:
        todo, piece = [left.pop()], []
        while todo:
            y, x = todo.pop()
            piece.append((y, x))
            for n in ((y + 1, x), (y - 1, x), (y, x + 1), (y, x - 1)):
                if n in left:
                    left.remove(n)
                    todo.append(n)
        yield piece


def points(mask, cols, rows, need=.5):
    h, w = mask.shape
    ys, xs = np.linspace(0, h, rows * 4 + 1).astype(int), np.linspace(0, w, cols * 2 + 1).astype(int)
    return np.array([[mask[ys[r]:ys[r + 1], xs[c]:xs[c + 1]].mean() > need for c in range(cols * 2)]
                     for r in range(rows * 4)])


def cells(solid, dots, colour, cols, rows, fine):
    text, tint = [], []
    for r in range(rows):
        t = k = ""
        for c in range(cols):
            s = solid[r * 4:r * 4 + 4, c * 2:c * 2 + 2].reshape(-1)
            d = dots[r * 4:r * 4 + 4, c * 2:c * 2 + 2].reshape(-1) if dots is not None else s & False
            if s.any() and fine:
                g = OCTANT[sum(int(v) << i for i, v in enumerate(s))]
            elif s.any():
                g = QUARTER[sum(int(s[i * 4 + j] or s[i * 4 + j + 2]) << (i * 2 + j) for i in (0, 1) for j in (0, 1))]
            elif d.any():
                g = chr(0x2800 + sum(int(v) << BRAILLE[i] for i, v in enumerate(d)))
            else:
                g = " "
            t += g
            k += " " if g == " " else "d" if not s.any() else colour(c / cols)
        text.append(t.rstrip())
        tint.append(k.rstrip())
    return [text, tint]


def make(width):
    px = 2000 / width
    line = px * 18 / 8                                      # a character is 8 x 18 screen pixels
    size = lambda box: (round((box[2] - box[0]) / px), round((box[3] - box[1]) / line))   # noqa: E731
    fc, fr = size(FIGURE)
    on = load(FIGURE)
    thick = opened(on, 7)
    solid = points(on & thick, fc, fr, .45)
    dots = np.zeros_like(solid)
    h, w = on.shape
    for piece in islands(on & ~thick):
        if len(piece) < 4:
            continue
        spots = Counter((min(fr * 4 - 1, y * fr * 4 // h), min(fc * 2 - 1, x * fc * 2 // w)) for y, x in piece)
        if len(piece) < 60:                                 # one dot of the shading: one point
            y, x = (sum(p[i] for p in piece) / len(piece) for i in (0, 1))
            dots[min(fr * 4 - 1, int(y * fr * 4 / h)), min(fc * 2 - 1, int(x * fc * 2 / w))] = True
        else:                                               # a thin line of the drawing
            for (y, x), n in spots.items():
                if n > (h / fr / 4) * (w / fc / 2) * .4:
                    solid[y, x] = True
    wc, wr = size(WORD)
    wr = max(4, wr)
    word = load(WORD)
    y0, y1 = STRIPES[0] - WORD[1], STRIPES[1] - WORD[1]
    # the letters without the lines across them: every gap of a few pixels is closed again
    near = lambda m, f: f(np.stack([np.roll(m, d, 0) for d in range(-4, 5)]), 0)   # noqa: E731
    whole = word.copy()
    whole[y0:y1] = near(near(word, np.any), np.all)[y0:y1]
    letters = points(whole, wc, wr)
    a, b = round(y0 / word.shape[0] * wr * 4), round(y1 / word.shape[0] * wr * 4)
    letters[a:b:2] = False
    tone = lambda x: "r" if WORD[0] + x * (WORD[2] - WORD[0]) >= RED_FROM - px / 2 else "w"   # noqa: E731
    out = {"gap": max(1, round((WORD[0] - FIGURE[2]) / px)), "top": max(1, round((WORD[1] - FIGURE[1]) / line)),
           "figure_cols": fc, "word_cols": wc}
    for name, fine in (("fine", True), ("plain", False)):
        out[name] = {"figure": cells(solid, dots, lambda _x: "r", fc, fr, fine),
                     "word": cells(letters, None, tone, wc, wr, fine)}
    return out


if __name__ == "__main__":
    made = {w: make(w) for w in WIDTHS}
    OUT.write_text('"""The start-up picture of the AI terminal, as characters. Made by\n'
                   'live-build/scripts/make-ai-banner.py from the owner\'s artwork; do not edit by hand."""\n'
                   "import json\n\nART = {int(k): v for k, v in json.loads(r'''"
                   + json.dumps(made, ensure_ascii=True, separators=(",", ":")) + "''').items()}\n",
                   encoding="ascii", newline="\n")
    for w, m in made.items():
        print(w, "figure", m["figure_cols"], len(m["fine"]["figure"][0]), "word", m["word_cols"], len(m["fine"]["word"][0]))
    print(OUT.stat().st_size, "bytes")
