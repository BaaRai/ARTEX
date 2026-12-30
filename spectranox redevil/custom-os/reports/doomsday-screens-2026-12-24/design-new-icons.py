import math, cairo, sys
def glyph(cr, name):
    def rrect(x, y, w, h, r):
        cr.new_sub_path()
        cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
        cr.close_path()
    def lines(*segs):
        for (x1, y1, x2, y2) in segs:
            cr.move_to(x1, y1); cr.line_to(x2, y2)
        cr.stroke()
    def poly(*pts, close=False):
        cr.move_to(*pts[0])
        for p in pts[1:]:
            cr.line_to(*p)
        if close: cr.close_path()
        cr.stroke()
    def wifi():
        for r in (3.4, 6.6, 9.8):
            cr.new_sub_path()
            cr.arc(10, 15.2, r, math.radians(-135), math.radians(-45))
            cr.stroke()
        cr.arc(10, 15.2, 1.1, 0, 2 * math.pi); cr.fill()
    if name == "wifi":
        wifi()
    elif name == "netoff":
        wifi()
        lines((3.6, 3.2, 16.4, 17.2))
    elif name == "bluetooth":
        poly((6, 6.6), (14, 13.4), (10, 17.4), (10, 2.6), (14, 6.6), (6, 13.4))
    elif name == "mobile":
        lines((4.4, 16.6, 4.4, 13.6), (8.1, 16.6, 8.1, 10.6), (11.9, 16.6, 11.9, 7.4), (15.6, 16.6, 15.6, 3.8))
    elif name == "wired":
        rrect(7.4, 2.6, 5.2, 4.2, 1); cr.stroke()
        rrect(2.4, 13.2, 5.2, 4.2, 1); cr.stroke()
        rrect(12.4, 13.2, 5.2, 4.2, 1); cr.stroke()
        lines((10, 6.8, 10, 10), (5, 10, 15, 10), (5, 10, 5, 13.2), (15, 10, 15, 13.2))
    elif name == "wall":
        rrect(2.6, 4, 14.8, 12, 1.4); cr.stroke()
        lines((2.6, 8, 17.4, 8), (2.6, 12, 17.4, 12), (10, 4, 10, 8), (6.3, 8, 6.3, 12), (13.7, 8, 13.7, 12), (10, 12, 10, 16))
    elif name == "driver":
        rrect(2.8, 4.6, 14.4, 8.4, 1.4); cr.stroke()
        lines((6, 13, 6, 15.8), (8.7, 13, 8.7, 15.8), (11.3, 13, 11.3, 15.8), (14, 13, 14, 15.8))
        rrect(5.6, 7, 3.8, 3.4, 0.7); cr.fill()
        lines((12, 8.7, 14.4, 8.7))
    elif name == "files":
        poly((2.8, 5.2), (2.8, 15.4), (17.2, 15.4), (17.2, 7.4), (9.8, 7.4), (8.2, 5.2), close=True)
    elif name == "screen":
        rrect(2.8, 3.8, 14.4, 9.8, 1.4); cr.stroke()
        lines((10, 13.6, 10, 16.4), (6.6, 16.4, 13.4, 16.4))
    elif name == "terminal":
        rrect(2.6, 4, 14.8, 12, 1.6); cr.stroke()
        poly((5.6, 7.8), (8.2, 10), (5.6, 12.2))
        lines((10.2, 12.4, 13.8, 12.4))
    elif name == "paper":
        rrect(4.6, 2.8, 10.8, 14.4, 1.4); cr.stroke()
        lines((7.2, 7, 12.8, 7), (7.2, 10, 12.8, 10), (7.2, 13, 10.6, 13))
    elif name == "person":
        cr.arc(10, 6.8, 3, 0, 2 * math.pi); cr.stroke()
        cr.move_to(4.2, 16.8); cr.curve_to(4.2, 11.8, 15.8, 11.8, 15.8, 16.8); cr.stroke()
    elif name == "usb":
        rrect(6.4, 7.6, 7.2, 9.8, 1.3); cr.stroke()
        poly((7.8, 7.6), (7.8, 3.2), (12.2, 3.2), (12.2, 7.6))
        lines((8.9, 10.4, 11.1, 10.4))
    elif name == "copy":
        rrect(7.2, 7.2, 9.4, 9.8, 1.6); cr.stroke()
        cr.move_to(4.6, 12.6)
        cr.arc(4.6, 11.4, 1.2, math.pi / 2, math.pi)       # bottom-left corner
        cr.line_to(3.4, 4.6)
        cr.arc(4.6, 4.6, 1.2, math.pi, 1.5 * math.pi)
        cr.line_to(11.6, 3.4)
        cr.arc(11.6, 4.6, 1.2, -math.pi / 2, 0)
        cr.stroke()
    elif name == "restart":
        cr.arc(10, 10, 6.6, math.radians(-50), math.radians(245)); cr.stroke()
        ax, ay = 10 + 6.6 * math.cos(math.radians(-50)), 10 + 6.6 * math.sin(math.radians(-50))
        lines((ax, ay, ax - 3.6, ay - 0.4), (ax, ay, ax + 0.6, ay + 3.5))
names = ["wifi", "netoff", "bluetooth", "mobile", "wired", "wall", "driver", "files", "screen", "terminal", "paper", "person", "usb", "copy", "restart"]
out = sys.argv[1]
BIG, SMALL, PAD = 120, 16, 20
W = PAD + len(names) * (BIG + PAD); H = PAD * 3 + BIG + SMALL + 30
surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, W, H)
cr = cairo.Context(surf)
cr.set_source_rgb(0.004, 0.031, 0.094); cr.paint()
for i, n in enumerate(names):
    x = PAD + i * (BIG + PAD)
    for size, y in ((BIG, PAD), (SMALL, PAD * 2 + BIG)):
        cr.new_path(); cr.save(); cr.translate(x, y); k = size / 20.0; cr.scale(k, k)
        cr.set_source_rgba(1, 1, 1, 0.92); cr.set_line_width(1.6)
        cr.set_line_cap(cairo.LINE_CAP_ROUND); cr.set_line_join(cairo.LINE_JOIN_ROUND)
        glyph(cr, n); cr.restore()
    cr.set_source_rgb(0.62, 0.70, 0.78); cr.set_font_size(13)
    cr.move_to(x, H - 10); cr.show_text(n)
surf.write_to_png(out)
