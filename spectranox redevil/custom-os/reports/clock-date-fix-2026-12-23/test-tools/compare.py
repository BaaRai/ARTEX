"""Compares the clock widget pictures before and after the date fix (test only)."""
import sys

import numpy as np
from PIL import Image, ImageDraw

D = sys.argv[1]  # pictures folder
# window origin, old width, new width and height, as xwininfo reported them
WIN = {"1280x800": (46, 230, 253, 269, 214), "1920x1080": (69, 344, 379, 408, 321), "1672x941": (60, 300, 330, 354, 280)}
# window widths with the Greek and Polish dates (xwininfo)
LANG_W = {"1280x800": {"greek-20-february": 296, "polish-30-october": 299},
          "1920x1080": {"greek-20-february": 446, "polish-30-october": 445},
          "1672x941": {"greek-20-february": 391, "polish-30-october": 388}}


def load(name):
    return np.asarray(Image.open("%s/%s.png" % (D, name)).convert("RGB")).astype(int)


def scale(size):
    w, h = map(int, size.split("x"))
    return max(0.6, min(h / 941.0, w / 1672.0))


def white_cols(img, y0, y1, x0, x1):
    band = img[y0:y1, x0:x1]
    mask = band.min(axis=2) > 150              # the clock's text is white; the wallpaper's lines are red
    cols = np.where(mask.any(axis=0))[0]
    rows = np.where(mask.any(axis=1))[0]
    if not len(cols):
        return None
    return x0 + cols[0], x0 + cols[-1], y0 + rows[0], y0 + rows[-1]


ok = True
for size, (wx, wy, w_old, w_new, wh) in WIN.items():
    s = scale(size)
    print("== %s (scale %.4f): window x=%d y=%d, width %d -> %d, height %d" % (size, s, wx, wy, w_old, w_new, wh))
    a, b = load("before-%s-demo" % size), load("after-%s-demo" % size)
    n = int((a != b).any(axis=2).sum())
    print("  reference values (demo): %d pixels differ in the whole screen" % n)
    ok &= n == 0
    # date line band: baseline at design y 418, font 25.2 px
    y0, y1 = int(390 * s), int(430 * s) + 1
    for name in ("today-fixed", "30-september"):
        a, b = load("before-%s-%s" % (size, name)), load("after-%s-%s" % (size, name))
        diff = (a != b).any(axis=2)
        ys, xs = np.where(diff)
        old_edge, new_edge = wx + w_old, wx + w_new
        if len(xs):
            box = (xs.min(), ys.min(), xs.max(), ys.max())
            inside = xs.min() >= old_edge and ys.min() >= y0 and ys.max() < y1
        else:
            box, inside = None, True
        # look only a little past the widget, never as far as the logo in the wallpaper's middle
        lim = new_edge + int(30 * s)
        ta = white_cols(a, y0, y1, wx, lim)
        tb = white_cols(b, y0, y1, wx, lim)
        print("  %-13s %6d pixels differ, all of them right of the old edge x=%d and in the date line: %s (box %s)"
              % (name, len(xs), old_edge, inside, box))
        print("  %-13s date text before: x %d..%d, rows %d..%d | after: x %d..%d, rows %d..%d | room left to the "
              "new edge x=%d: %d px" % ((name,) + ta + tb + (new_edge, new_edge - 1 - tb[1])))
        ok &= inside and ta[0] == tb[0] and ta[2] == tb[2] and tb[1] < new_edge - 1
    for name in ("today-real-start", "greek-20-february", "polish-30-october"):
        b = load("after-%s-%s" % (size, name))
        edge = wx + LANG_W[size].get(name, w_new)
        tb = white_cols(b, y0, y1, wx, edge + int(30 * s))
        print("  %-17s after: date text x %d..%d, rows %d..%d | room left to the edge x=%d: %d px"
              % ((name,) + tb + (edge, edge - 1 - tb[1])))
        ok &= tb[1] < edge - 1

    # side-by-side crops of the widget, before above after, for the report
    pad = int(20 * s)
    for name in ("30-september", "today-fixed"):
        a = Image.open("%s/before-%s-%s.png" % (D, size, name)).convert("RGB")
        b = Image.open("%s/after-%s-%s.png" % (D, size, name)).convert("RGB")
        box = (max(0, wx - pad), wy, min(a.width, wx + int(420 * s)), wy + wh)
        ca, cb = a.crop(box), b.crop(box)
        out = Image.new("RGB", (ca.width, ca.height * 2 + 6), (40, 40, 40))
        out.paste(ca, (0, 0))
        out.paste(cb, (0, ca.height + 6))
        draw = ImageDraw.Draw(out)
        for y_off, edge, colour in ((0, wx + w_old, (255, 200, 0)), (ca.height + 6, wx + w_new, (0, 200, 255))):
            x = edge - box[0]
            draw.line([(x, y_off), (x, y_off + ca.height - 1)], fill=colour, width=1)
        out.save("%s/compare-%s-%s.png" % (D, size, name))
print("ALL CHECKS PASSED" if ok else "SOME CHECK FAILED")
