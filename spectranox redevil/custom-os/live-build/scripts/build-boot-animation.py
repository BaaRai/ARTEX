#!/usr/bin/env python3
"""
Make the pieces of the Spectranox loading animation (Plymouth theme 'spectranox').

The loading screen used to be 360 full-screen pictures (38 MB, 1280x720, 256 colours).
It is now a handful of sharp pieces that the theme's script moves, fades and uncovers.
This tool cuts those pieces. Its results are kept in the repository
(live-build/boot-animation/theme/), so a build does not need to run it.

Inputs
  --hero    the clean 3840x2160 final picture (board, ring, shield, name, subtitle)
  --frames  folder with the old boot-0000.png .. boot-0359.png (only the face part is
            taken from them: the original 4K frames no longer exist)
  --out     folder to write the pieces to

Needs Pillow, numpy and the DejaVu Sans Mono fonts.

All positions are for a 1920x1080 screen; the script scales the pieces once when it starts.
The numbers this tool prints under "LAYOUT" are the ones written in spectranox.script.
"""
import argparse
import os
import random
import sys

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont

MONO_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"

# ---- layout on the 1920x1080 screen (measured on the 4K picture, halved) -------------
RING_CX, RING_CY, RING_R = 958.6, 330.5, 259.6
RING_BOX = (608, 0, 1308, 682)          # ring piece
RING_IN0, RING_IN1 = 165.0, 190.0       # ring fades in between these distances from the centre
RING_OUT0, RING_OUT1 = 320.0, 350.0     # ring fades out between these
SHIELD_BOX = (758, 130, 1160, 532)      # shield piece (disc)
SHIELD_R0, SHIELD_R1 = 190.0, 200.0
HOLE_R0, HOLE_R1 = 300.0, 320.0         # the board is dark inside HOLE_R0
WORD_BOX = (440, 640, 1480, 746)        # SPECTRANOX with its soft shadow
SUB_BOX = (440, 746, 1480, 804)         # SECURITY OS and its two lines
TRACE_L_BOX = (0, 96, 660, 520)         # red lines left of the ring
TRACE_R_BOX = (1260, 96, 1920, 520)     # red lines right of the ring
DARK = np.array([3.0, 5.0, 9.0])

# face (positions on the old 1280x720 frames)
EYE_BOX = (392, 222, 888, 352)
STAGES = ["LOADING KERNEL MODULES", "MOUNTING FILESYSTEMS", "STARTING SYSTEM SERVICES",
          "LOADING SECURITY PROFILES", "STARTING DESKTOP SESSION", "SYSTEM READY"]


def save(im, out, name):
    path = os.path.join(out, name)
    im.save(path, "PNG", optimize=True)
    return os.path.getsize(path)


def ramp(d, a, b):
    """0 at distance a, 1 at distance b, smooth in between."""
    t = np.clip((d - a) / (b - a), 0.0, 1.0)
    return t * t * (3 - 2 * t)


def rgba(rgb, alpha):
    a = np.clip(alpha, 0, 1)
    arr = np.dstack([np.clip(rgb, 0, 255), a * 255.0]).round().astype(np.uint8)
    arr[arr[..., 3] == 0] = 0          # nothing stored where the piece is see-through
    return Image.fromarray(arr, "RGBA")


def logo_pieces(hero_path, out):
    hero4 = Image.open(hero_path).convert("RGB")
    if hero4.size != (3840, 2160):
        sys.exit(f"hero must be 3840x2160, got {hero4.size}")
    hero = np.asarray(hero4.resize((1920, 1080), Image.Resampling.LANCZOS)).astype(np.float32)

    # --- take the name and the subtitle out: fill their two boxes (one block) from the
    #     picture around the block, smoothly from all four sides -----------------------
    def smooth_fill(img, x0, y0, x1, y1):
        def relax(grid, hole, rounds):
            for _ in range(rounds):
                avg = (np.roll(grid, 1, 0) + np.roll(grid, -1, 0) + np.roll(grid, 1, 1) + np.roll(grid, -1, 1)) / 4.0
                grid[hole] = avg[hole]
            return grid
        pad = 8
        region = img[y0 - pad:y1 + pad, x0 - pad:x1 + pad].astype(np.float64)
        h, w = region.shape[:2]
        # coarse pass at a quarter of the size, then a fine pass
        small = np.asarray(Image.fromarray(region.round().astype(np.uint8)).resize(
            (w // 4, h // 4), Image.Resampling.BOX)).astype(np.float64)
        hole_s = np.zeros(small.shape[:2], bool)
        hole_s[pad // 4:(h - pad) // 4, pad // 4:(w - pad) // 4] = True
        small[hole_s] = small[~hole_s].mean(axis=0)
        small = relax(small, hole_s, 6000)
        guess = np.asarray(Image.fromarray(small.round().astype(np.uint8)).resize(
            (w, h), Image.Resampling.BICUBIC)).astype(np.float64)
        hole = np.zeros((h, w), bool)
        hole[pad:h - pad, pad:w - pad] = True
        region[hole] = guess[hole]
        region = relax(region, hole, 400)
        out_img = img.copy()
        out_img[y0 - pad:y1 + pad, x0 - pad:x1 + pad] = region
        return out_img
    base = smooth_fill(hero, WORD_BOX[0], WORD_BOX[1], SUB_BOX[2], SUB_BOX[3])
    # the two boxes themselves come straight from the real picture
    sizes = {}
    for name, box in (("wordmark.png", WORD_BOX), ("subtitle.png", SUB_BOX)):
        x0, y0, x1, y1 = box
        sizes[name] = save(Image.fromarray(hero[y0:y1, x0:x1].round().astype(np.uint8)), out, name)

    yy, xx = np.mgrid[0:1080, 0:1920]
    d = np.hypot(xx - RING_CX, yy - RING_CY)

    # --- ring (a band around the centre) and shield (the disc inside it) --------------
    ring_alpha = ramp(d, RING_IN0, RING_IN1) * (1 - ramp(d, RING_OUT0, RING_OUT1))
    x0, y0, x1, y1 = RING_BOX
    sizes["ring.png"] = save(rgba(base[y0:y1, x0:x1], ring_alpha[y0:y1, x0:x1]), out, "ring.png")
    # the same ring in six parts, from the two sides (part 1) to top and bottom (part 6):
    # the script lights them one after another, so the ring grows as two arcs
    lat = np.degrees(np.arctan2(np.abs(yy - RING_CY), np.abs(xx - RING_CX)))
    for j in range(6):
        part = (lat >= 15 * j) * (1 - ramp(lat, 15 * (j + 1), 15 * (j + 1) + 9))
        sizes[f"ring-{j + 1}.png"] = save(rgba(base[y0:y1, x0:x1], (ring_alpha * part)[y0:y1, x0:x1]),
                                           out, f"ring-{j + 1}.png")
    shield_alpha = 1 - ramp(d, SHIELD_R0, SHIELD_R1)
    x0, y0, x1, y1 = SHIELD_BOX
    sizes["shield.png"] = save(rgba(base[y0:y1, x0:x1], shield_alpha[y0:y1, x0:x1]), out, "shield.png")

    # --- board: dark where the ring and shield go, and without the red light ---------
    hole = 1 - ramp(d, HOLE_R0, HOLE_R1)
    board = base * (1 - hole[..., None]) + DARK[None, None] * hole[..., None]
    lit = board.copy()                       # the board with its red lines lit
    red = board[..., 0] - np.maximum(board[..., 1], board[..., 2])
    for name, box in (("trace-left.png", TRACE_L_BOX), ("trace-right.png", TRACE_R_BOX)):
        x0, y0, x1, y1 = box
        al = np.zeros((1080, 1920), np.float32)
        al[y0:y1, x0:x1] = np.clip((red[y0:y1, x0:x1] - 10.0) / 30.0, 0, 1)
        # soften the box edges so no straight cut shows
        edge = np.minimum.reduce([
            np.clip((yy - y0) / 24.0, 0, 1), np.clip((y1 - 1 - yy) / 24.0, 0, 1),
            np.clip((xx - x0) / 24.0 if x0 > 0 else 1.0, 0, 1) * np.ones_like(al),
            np.clip((x1 - 1 - xx) / 24.0 if x1 < 1920 else 1.0, 0, 1) * np.ones_like(al)])
        al *= edge
        al = np.asarray(Image.fromarray((al * 255).astype(np.uint8)).filter(
            ImageFilter.GaussianBlur(1.2))).astype(np.float32) / 255.0
        al[:y0] = 0; al[y1:] = 0; al[:, :x0] = 0; al[:, x1:] = 0
        unlit = board.copy()
        unlit[..., 0] = np.minimum(board[..., 0], np.maximum(board[..., 1], board[..., 2]) + 2.0)
        board = board * (1 - (al > 0)[..., None]) + (unlit * (al > 0)[..., None])
        # colour that gives the lit board back when laid over the unlit one
        safe = np.maximum(al, 1e-3)[..., None]
        colour = (lit - board * (1 - al[..., None])) / safe
        sizes[name] = save(rgba(colour[y0:y1, x0:x1], al[y0:y1, x0:x1]), out, name)
    board_u8 = board.round().astype(np.uint8)
    sizes["board.png"] = save(Image.fromarray(board_u8), out, "board.png")

    # --- proof: put the pieces back together and compare with the real picture -------
    def over(dst, name, box):
        x0, y0, x1, y1 = box
        p = np.asarray(Image.open(os.path.join(out, name)).convert("RGBA")).astype(np.float32)
        al = p[..., 3:4] / 255.0
        dst[y0:y1, x0:x1] = p[..., :3] * al + dst[y0:y1, x0:x1] * (1 - al)
    comp = np.asarray(Image.open(os.path.join(out, "board.png")).convert("RGB")).astype(np.float32)
    for name, box in (("trace-left.png", TRACE_L_BOX), ("trace-right.png", TRACE_R_BOX),
                      ("shield.png", SHIELD_BOX), ("ring.png", RING_BOX),
                      ("wordmark.png", WORD_BOX), ("subtitle.png", SUB_BOX)):
        over(comp, name, box)
    diff = np.abs(comp - hero).max(axis=2)
    Image.fromarray(comp.round().astype(np.uint8)).save(os.path.join(out, "_check-composed.png"))
    Image.fromarray(hero.round().astype(np.uint8)).save(os.path.join(out, "_check-hero-1080.png"))
    # The animation's last picture as one small file (not part of the theme, so not in the
    # initramfs): shown again when the display starts, until the desktop has drawn.
    Image.fromarray(hero.round().astype(np.uint8)).save(os.path.join(out, "_last-picture.jpg"), "JPEG", quality=92)
    print(f"PROOF pieces put together vs the real picture: largest difference {diff.max():.0f} of 255, "
          f"pixels differing by more than 6: {(diff > 6).sum()}")
    return sizes


def face_pieces(frames, out):
    def load(i):
        return np.asarray(Image.open(os.path.join(frames, f"boot-{i:04d}.png")).convert("RGB")).astype(np.float32)

    def median(ids):
        return np.median(np.stack([load(i) for i in ids]), axis=0)

    sizes = {}
    still = median(range(0, 53))                     # the falling digits average out
    fx0, fy0, fx1, fy1 = 0, 0, 1280, 720
    sizes["face.png"] = save(Image.fromarray(still.round().astype(np.uint8)), out, "face.png")

    ex0, ey0, ex1, ey1 = EYE_BOX
    ey, exx = np.mgrid[ey0:ey1, ex0:ex1]
    feather = np.minimum.reduce([np.clip((exx - ex0) / 26.0, 0, 1), np.clip((ex1 - 1 - exx) / 26.0, 0, 1),
                                 np.clip((ey - ey0) / 22.0, 0, 1), np.clip((ey1 - 1 - ey) / 22.0, 0, 1)])
    states = [("eyes-1.png", [54, 55]), ("eyes-2.png", [56, 57]), ("eyes-3.png", [58, 59]),
              ("eyes-4.png", [60, 61, 62, 63, 64]), ("eyes-5.png", [66, 67]), ("eyes-6.png", [68, 69]),
              ("eyes-7.png", [70, 71]), ("eyes-8.png", list(range(76, 106)))]
    for name, ids in states:
        patch = median(ids)[ey0:ey1, ex0:ex1]
        sizes[name] = save(rgba(patch, feather), out, name)
    print(f"LAYOUT face box on the 1280x720 frame: {fx0},{fy0} {fx1 - fx0}x{fy1 - fy0}; eyes box {EYE_BOX}")
    # how much of the face changes outside the eye box after the blink
    later = median(range(76, 106))
    dd = np.abs(later - still).max(axis=2)
    dd[ey0:ey1, ex0:ex1] = 0
    print(f"PROOF face after the blink, outside the eye box: mean change {dd.mean():.2f}, "
          f"pixels over 40: {(dd > 40).sum()}")
    return sizes


def mono_text(text, size, colour, spacing, bold=True, scale=4):
    font = ImageFont.truetype(MONO_BOLD if bold else MONO, size * scale)
    adv = font.getlength("0") + spacing * scale
    asc, desc = font.getmetrics()
    w = int(adv * len(text) + scale * 2)
    im = Image.new("L", (w, asc + desc), 0)
    dr = ImageDraw.Draw(im)
    for i, ch in enumerate(text):
        dr.text((i * adv, 0), ch, font=font, fill=255)
    box = im.getbbox() or (0, 0, 1, 1)
    im = im.crop((0, 0, w, asc + desc)).resize((max(1, w // scale), (asc + desc) // scale), Image.Resampling.LANCZOS)
    out = Image.new("RGBA", im.size, colour + (0,))
    out.putalpha(im)
    return out


def drawn_pieces(out):
    sizes = {}
    rnd = random.Random(2026)
    # --- falling digits: strips with a bright lower end and a fading tail -------------
    kinds = {"r": (240, 44, 40), "w": (255, 196, 180), "b": (96, 150, 255)}
    for key, colour in kinds.items():
        for variant, (count, size) in enumerate(((16, 24), (11, 24), (16, 16)), start=1):
            step = int(size * 1.3)
            font = ImageFont.truetype(MONO_BOLD, size * 4)
            w = int(font.getlength("0")) + 8
            im = Image.new("L", (w, step * count * 4), 0)
            dr = ImageDraw.Draw(im)
            for n in range(count):
                dr.text((4, n * step * 4), rnd.choice("01"), font=font, fill=255)
            im = im.resize((w // 4, step * count), Image.Resampling.LANCZOS)
            a = np.asarray(im).astype(np.float32) / 255.0
            fade = 0.3 + 0.7 * (np.arange(a.shape[0]) / float(a.shape[0] - 1)) ** 0.8
            a = a * fade[:, None] * (0.6 if variant == 3 else 1.0)
            rgb = np.ones(a.shape + (3,), np.float32) * np.array(colour, np.float32)
            head = np.clip((np.arange(a.shape[0]) - (a.shape[0] - step)) / float(step), 0, 1)[:, None, None]
            rgb = rgb * (1 - head * 0.6) + 255.0 * head * 0.6
            sizes[f"rain-{key}{variant}.png"] = save(rgba(rgb, a), out, f"rain-{key}{variant}.png")

    # --- light points -----------------------------------------------------------------
    def glow(w, h, sx, sy, colour, core):
        y, x = np.mgrid[0:h, 0:w]
        g = np.exp(-(((x - (w - 1) / 2) / sx) ** 2 + ((y - (h - 1) / 2) / sy) ** 2))
        c = np.exp(-(((x - (w - 1) / 2) / (sx * core)) ** 2 + ((y - (h - 1) / 2) / (sy * core)) ** 2))
        rgb = np.array(colour, np.float32)[None, None] * (1 - c[..., None]) + 255.0 * c[..., None]
        return g, rgb
    g1, c1 = glow(72, 72, 11, 11, (255, 26, 22), 0.32)
    g2, _ = glow(72, 72, 34, 2.2, (255, 26, 22), 0.3)       # a thin streak through the point
    sizes["spark.png"] = save(rgba(c1, np.clip(g1 + g2 * 0.55, 0, 1)), out, "spark.png")
    g1, c1 = glow(200, 40, 14, 9, (255, 30, 24), 0.4)
    g2, _ = glow(200, 40, 80, 2.0, (255, 30, 24), 0.3)
    sizes["flare.png"] = save(rgba(c1, np.clip(g1 + g2 * 0.8, 0, 1)), out, "flare.png")
    g1, c1 = glow(300, 26, 120, 3.2, (40, 130, 255), 0.5)
    sizes["scan.png"] = save(rgba(c1, np.clip(g1, 0, 1)), out, "scan.png")
    Image.new("RGB", (8, 8), (0, 0, 0)).save(os.path.join(out, "black.png"))

    # --- progress bar (420 wide, like the old one) ------------------------------------
    track = np.zeros((3, 420, 4), np.uint8); track[1] = (70, 62, 70, 255); track[0] = track[2] = (70, 62, 70, 70)
    sizes["bar-track.png"] = save(Image.fromarray(track, "RGBA"), out, "bar-track.png")
    y, x = np.mgrid[0:17, 0:420]
    line = np.exp(-((y - 8) / 1.1) ** 2)
    halo = np.exp(-((y - 8) / 5.5) ** 2) * 0.5
    rgb = np.zeros((17, 420, 3), np.float32); rgb[...] = (236, 24, 28)
    rgb += (line[..., None] * np.array([19, 70, 60]))
    sizes["bar-fill.png"] = save(rgba(rgb, np.clip(line + halo, 0, 1)), out, "bar-fill.png")
    g1, c1 = glow(26, 26, 3.4, 3.4, (255, 60, 50), 0.6)
    sizes["bar-head.png"] = save(rgba(c1, np.clip(g1 * 1.2, 0, 1)), out, "bar-head.png")
    for n, text in enumerate(STAGES, start=1):
        sizes[f"stage-{n}.png"] = save(mono_text(text, 15, (208, 212, 222), 1.1), out, f"stage-{n}.png")
    for ch in "0123456789":
        sizes[f"pct-{ch}.png"] = save(mono_text(ch, 15, (240, 96, 96), 0.0), out, f"pct-{ch}.png")
    sizes["pct-x.png"] = save(mono_text("%", 15, (240, 96, 96), 0.0), out, "pct-x.png")
    return sizes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hero", required=True)
    ap.add_argument("--frames", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    sizes = {}
    sizes.update(logo_pieces(args.hero, args.out))
    sizes.update(face_pieces(args.frames, args.out))
    sizes.update(drawn_pieces(args.out))
    total = sum(sizes.values())
    for name in sorted(sizes):
        print(f"  {sizes[name]:>9,d}  {name}")
    print(f"TOTAL {len(sizes)} pieces, {total / 1024 / 1024:.2f} MB")


if __name__ == "__main__":
    main()
