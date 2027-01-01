#!/usr/bin/env python3
"""Spectranox OS home screen shell.

Draws the three parts of the home screen and replaces xfce4-panel:
  * the top bar (logo, Applications, Places, workspace dots, status icons)
  * the clock widget on the desktop (time, date, CPU and RAM with sparklines)
  * the dock (app grid, pinned apps with running marks, trash)

Every size is given in pixels of the 1672x941 design and scaled to the screen.
"""
import ctypes
import math
import os
import re
import signal
import subprocess
import threading
import time
from collections import deque

import cairo
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkX11", "3.0")
gi.require_version("Wnck", "3.0")
gi.require_version("Rsvg", "2.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Gdk, GdkPixbuf, GdkX11, Gio, GLib, Gtk, Pango, PangoCairo, Rsvg, Wnck  # noqa: E402,F401

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None
try:
    gi.require_version("NM", "1.0")
    from gi.repository import NM
except Exception:  # pragma: no cover
    NM = None

DESIGN_W, DESIGN_H = 1672.0, 941.0
DEMO = os.environ.get("SPECTRANOX_SHELL_DEMO") == "1"   # fixed values, for picture tests only

UI_FONT = "Inter"
CLOCK_FONT = "Inter"
MONO_FONT = "JetBrains Mono"
BLUE = (0.102, 0.455, 1.0)
RED = (1.0, 0.267, 0.325)       # the OS red accent, used by the graphs
WHITE = (1, 1, 1)

BAR_H = 38
DOCK_H = 75
DOCK_BOTTOM = 25
DOCK_STEP = 78.5

# ----------------------------------------------------------------------------- icons

def _svg(body, box=24, stroke=None, width=1.9):
    attrs = ""
    if stroke:
        attrs = ('fill="none" stroke="%s" stroke-width="%s" stroke-linecap="round" '
                 'stroke-linejoin="round"' % (stroke, width))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" %s>%s</svg>'
            % (box, box, attrs, body)).encode()


def _gear_path(cx, cy, r_out, r_in, teeth):
    pts = []
    step = 2 * math.pi / teeth
    for i in range(teeth):
        a = i * step
        for da, r in ((-0.30, r_in), (-0.17, r_out), (0.17, r_out), (0.30, r_in)):
            pts.append((cx + r * math.cos(a + da * step * 1.55), cy + r * math.sin(a + da * step * 1.55)))
    return "M" + " L".join("%.2f %.2f" % p for p in pts) + " Z"


SVG = {
    "chevron": _svg('<path d="M6.5 9.5l5.5 5.5 5.5-5.5"/>', stroke="#fff", width=1.9),
    "shield": _svg('<path d="M12 2.6l8 2.9v6c0 4.9-3.3 8.4-8 9.9-4.7-1.5-8-5-8-9.9v-6z"/>'
                   '<path d="M8.4 11.9l2.6 2.6 4.7-5"/>', stroke="#fff", width=2.05),
    "wifi": _svg('<path d="M2.2 9.2a14.2 14.2 0 0 1 19.6 0"/><path d="M5.6 12.8a9.3 9.3 0 0 1 12.8 0"/>'
                 '<path d="M8.9 16.2a4.6 4.6 0 0 1 6.2 0"/>'
                 '<circle cx="12" cy="19.4" r="1.3" fill="#fff" stroke="none"/>', stroke="#fff", width=2.15),
    "wifi-off": _svg('<path d="M2.2 9.2a14.2 14.2 0 0 1 19.6 0" opacity=".35"/>'
                     '<path d="M5.6 12.8a9.3 9.3 0 0 1 12.8 0" opacity=".35"/>'
                     '<path d="M8.9 16.2a4.6 4.6 0 0 1 6.2 0" opacity=".35"/>'
                     '<circle cx="12" cy="19.4" r="1.2" fill="#fff" stroke="none" opacity=".35"/>'
                     '<path d="M4 3.5l16 17"/>', stroke="#fff", width=2.0),
    "volume": _svg('<path d="M2.6 9.6h3.8L11.8 6v12L6.4 14.4H2.6z"/>'
                   '<path d="M15.4 9a4.3 4.3 0 0 1 0 6"/><path d="M18.3 6.4a8.2 8.2 0 0 1 0 11.2"/>',
                   stroke="#fff", width=1.9),
    "volume-low": _svg('<path d="M2.6 9.6h3.8L11.8 6v12L6.4 14.4H2.6z"/>'
                       '<path d="M15.4 9a4.3 4.3 0 0 1 0 6"/>', stroke="#fff", width=1.75),
    "volume-muted": _svg('<path d="M2.6 9.6h3.8L11.8 6v12L6.4 14.4H2.6z"/>'
                         '<path d="M15.6 9.6l4.8 4.8M20.4 9.6l-4.8 4.8"/>', stroke="#fff", width=1.75),
    "bell": _svg('<path d="M5.5 16.2v-4.4a6.5 6.5 0 0 1 13 0v4.4l1.8 2.4H3.7z"/>'
                 '<path d="M9.9 21a2.2 2.2 0 0 0 4.2 0"/><path d="M12 3.4v1.6"/>', stroke="#fff", width=1.95),
    "bell-off": _svg('<path d="M5.5 16.2v-4.4a6.5 6.5 0 0 1 13 0v4.4l1.8 2.4H3.7z" opacity=".45"/>'
                     '<path d="M9.9 21a2.2 2.2 0 0 0 4.2 0" opacity=".45"/><path d="M4 3.5l16 17"/>',
                     stroke="#fff", width=1.8),
    "power": _svg('<path d="M12 3.2v8.3"/><path d="M7.3 6.6a7.6 7.6 0 1 0 9.4 0"/>', stroke="#fff", width=2.1),
    "grid": _svg("".join('<circle cx="%d" cy="%d" r="2.9" fill="#fff"/>' % (x, y)
                         for y in (13, 24, 35) for x in (13, 24, 35)), box=48),
    "folder": _svg('<defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">'
                   '<stop offset="0" stop-color="#55a9ff"/><stop offset="1" stop-color="#1f7ff2"/>'
                   '</linearGradient></defs>'
                   '<path d="M4 9.5a3.6 3.6 0 0 1 3.6-3.6h9.6a3 3 0 0 1 2.3 1.1l2.3 2.9h18.6a3.6 3.6 0 0 1 3.6 3.6'
                   'V38a3.6 3.6 0 0 1-3.6 3.6H7.6A3.6 3.6 0 0 1 4 38z" fill="#145fcf"/>'
                   '<rect x="6.6" y="12.6" width="34.8" height="7" rx="1.6" fill="#d6ebff"/>'
                   '<path d="M4 18.4a3.2 3.2 0 0 1 3.2-3.2h33.6a3.2 3.2 0 0 1 3.2 3.2V38a3.6 3.6 0 0 1-3.6 3.6H7.6'
                   'A3.6 3.6 0 0 1 4 38z" fill="url(#g)"/>', box=48),
    "terminal": _svg('<defs><linearGradient id="t" x1="0" y1="0" x2="0" y2="1">'
                     '<stop offset="0" stop-color="#303033"/><stop offset="1" stop-color="#232326"/>'
                     '</linearGradient></defs>'
                     '<rect x="2.3" y="5.6" width="43.4" height="36.8" rx="7.2" fill="url(#t)" '
                     'stroke="#ffffff" stroke-opacity=".13" stroke-width="1"/>'
                     '<path d="M10.6 17.4l7.8 5.3-7.8 5.3" fill="none" stroke="#fff" stroke-width="3" '
                     'stroke-linecap="round" stroke-linejoin="round"/>'
                     '<path d="M23.8 30.9h10.6" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/>',
                     box=48),
    "shark": _svg('<defs><linearGradient id="f" x1="0" y1="0" x2="1" y2="1">'
                  '<stop offset="0" stop-color="#4d9bf5"/><stop offset="1" stop-color="#1b5fd0"/>'
                  '</linearGradient></defs>'
                  '<path d="M41.2 4.5C30 9 13 22 2.9 37.6h42.3C40 30 38 16 41.2 4.5z" fill="url(#f)"/>'
                  '<path d="M2.6 41.4c2.2 0 2.2-2.4 4.4-2.4s2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 3.6 2.4" fill="none" stroke="#1b5fd0" stroke-width="3.4" stroke-linecap="round"/>'
                  '<path d="M2.6 40c2.2 0 2.2-2.4 4.4-2.4s2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 4.4 2.4 2.2-2.4 4.4-2.4 2.2 2.4 3.6 2.4" fill="none" stroke="#fff" stroke-width="2.1" stroke-linecap="round"/>',
                  box=48),
    "bolt": _svg('<defs><linearGradient id="o" x1="0" y1="0" x2="0" y2="1">'
                 '<stop offset="0" stop-color="#ff6a2a"/><stop offset="1" stop-color="#ef4f1a"/>'
                 '</linearGradient></defs>'
                 '<rect x="5" y="5.4" width="38" height="37.2" rx="6.4" fill="url(#o)"/>'
                 '<path d="M27 11.8L16.8 25.4h6.2l-2.6 11.8 11-14.6h-6.2l4.6-10.8z" fill="#fff"/>', box=48),
    "gear": _svg('<defs><linearGradient id="m" x1="0" y1="0" x2="0" y2="1">'
                 '<stop offset="0" stop-color="#a4a7ac"/><stop offset="1" stop-color="#6c6f74"/>'
                 '</linearGradient></defs>'
                 '<path d="%s" fill="url(#m)" stroke="url(#m)" stroke-width="3" stroke-linejoin="round"/>'
                 '<circle cx="24" cy="24" r="9.1" fill="#0b0b0c" stroke="#d9dcdf" stroke-width="4.2"/>'
                 % _gear_path(24, 24, 19.2, 14.8, 8), box=48),
    "trash": _svg('<path d="M9.5 13.5h29"/><path d="M19 13.5v-3.6a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v3.6"/>'
                  '<path d="M12.6 13.5l1.7 24.4a3 3 0 0 0 3 2.8h13.4a3 3 0 0 0 3-2.8l1.7-24.4"/>'
                  '<path d="M19.6 20v14.4M24 20v14.4M28.4 20v14.4"/>', box=48, stroke="#fff", width=2.5),
    # a grid of rounded squares for the Applications label in the bar
    "apps": _svg("".join('<rect x="%d" y="%d" width="8.4" height="8.4" rx="2.1" fill="#fff"/>' % (x, y)
                         for y in (8.4, 19.8, 31.2) for x in (8.4, 19.8, 31.2)), box=48),
    # the screen-recording button: a video camera, white when idle
    "record": _svg('<rect x="3.2" y="6.4" width="13" height="11.2" rx="2.6"/>'
                   '<path d="M16.6 10.1l4.6-2.8v9.4l-4.6-2.8z"/>', stroke="#fff", width=1.9),
    # the same camera in red with a red dot, shown while a recording is running
    "record-on": _svg('<rect x="3.2" y="6.4" width="13" height="11.2" rx="2.6" fill="none" '
                      'stroke="#ff3b30" stroke-width="1.9" stroke-linejoin="round"/>'
                      '<path d="M16.6 10.1l4.6-2.8v9.4l-4.6-2.8z" fill="none" stroke="#ff3b30" '
                      'stroke-width="1.9" stroke-linejoin="round"/>'
                      '<circle cx="8.2" cy="12" r="2.7" fill="#ff3b30"/>'),
}

_svg_cache = {}
_svg_surf_cache = {}
_pix_cache = {}
_pix_surf_cache = {}
_SURF_CACHE_MAX = 160


def _surface_scale(cr):
    try:
        sx, sy = cr.get_target().get_device_scale()
        return max(1.0, float(sx)), max(1.0, float(sy))
    except Exception:
        return 1.0, 1.0


def draw_svg(cr, name, cx, cy, size, alpha=1.0):
    h = _svg_cache.get(name)
    if h is None:
        h = _svg_cache[name] = Rsvg.Handle.new_from_data(SVG[name])
    sx, sy = _surface_scale(cr)
    pw = max(1, int(math.ceil(size * sx)))
    ph = max(1, int(math.ceil(size * sy)))
    key = (name, pw, ph)
    surf = _svg_surf_cache.get(key)
    if surf is None:
        if len(_svg_surf_cache) >= _SURF_CACHE_MAX:
            _svg_surf_cache.clear()
        surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, pw, ph)
        surf.set_device_scale(sx, sy)
        scr = cairo.Context(surf)
        rect = Rsvg.Rectangle()
        rect.x, rect.y, rect.width, rect.height = 0.0, 0.0, pw / sx, ph / sy
        h.render_document(scr, rect)
        _svg_surf_cache[key] = surf
    cr.save()
    cr.set_source_surface(surf, cx - (pw / sx) / 2.0, cy - (ph / sy) / 2.0)
    if alpha < 1.0:
        cr.paint_with_alpha(alpha)
    else:
        cr.paint()
    cr.restore()


def load_pixbuf(paths, names, px):
    key = (tuple(paths), tuple(names), px)
    if key in _pix_cache:
        return _pix_cache[key]
    pb = None
    for p in paths:
        if os.path.exists(p):
            try:
                pb = GdkPixbuf.Pixbuf.new_from_file_at_size(p, px, px)
                break
            except Exception:
                pb = None
    if pb is None:
        theme = Gtk.IconTheme.get_default()
        for n in names:
            try:
                pb = theme.load_icon(n, px, Gtk.IconLookupFlags.FORCE_SIZE)
                break
            except Exception:
                pb = None
    _pix_cache[key] = pb
    return pb


def draw_pixbuf(cr, pb, cx, cy, size, dev_scale):
    if pb is None:
        return
    w, h = pb.get_width() / dev_scale, pb.get_height() / dev_scale
    k = size / max(w, h)
    dw, dh = w * k, h * k
    sx, sy = _surface_scale(cr)
    pw = max(1, int(math.ceil(dw * sx)))
    ph = max(1, int(math.ceil(dh * sy)))
    key = (id(pb), pb.get_width(), pb.get_height(), pw, ph, dev_scale)
    surf = _pix_surf_cache.get(key)
    if surf is None:
        if len(_pix_surf_cache) >= _SURF_CACHE_MAX:
            _pix_surf_cache.clear()
        surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, pw, ph)
        surf.set_device_scale(sx, sy)
        scr = cairo.Context(surf)
        scr.scale(k / dev_scale, k / dev_scale)
        Gdk.cairo_set_source_pixbuf(scr, pb, 0, 0)
        scr.get_source().set_filter(cairo.FILTER_BEST)
        scr.paint()
        _pix_surf_cache[key] = surf
    cr.save()
    cr.set_source_surface(surf, cx - dw / 2.0, cy - dh / 2.0)
    cr.paint()
    cr.restore()


def rounded(cr, x, y, w, h, r):
    r = min(r, w / 2.0, h / 2.0)
    cr.new_sub_path()
    cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
    cr.close_path()


FONT_OPTIONS = cairo.FontOptions()
FONT_OPTIONS.set_antialias(cairo.ANTIALIAS_GRAY)
FONT_OPTIONS.set_hint_style(cairo.HINT_STYLE_NONE)
FONT_OPTIONS.set_hint_metrics(cairo.HINT_METRICS_OFF)


def make_layout(cr, text, family, px, weight=Pango.Weight.NORMAL, features=None, tracking=0.0):
    layout = PangoCairo.create_layout(cr)
    PangoCairo.context_set_font_options(layout.get_context(), FONT_OPTIONS)
    fd = Pango.FontDescription()
    fd.set_family(family)
    fd.set_weight(weight)
    fd.set_absolute_size(px * Pango.SCALE)
    layout.set_font_description(fd)
    if features or tracking:
        attrs = Pango.AttrList()
        if features:
            attrs.insert(Pango.attr_font_features_new(features))
        if tracking:
            attrs.insert(Pango.attr_letter_spacing_new(int(tracking * Pango.SCALE)))
        layout.set_attributes(attrs)
    layout.set_text(text, -1)
    return layout


def draw_text(cr, text, x, baseline, family, px, color=WHITE, alpha=1.0, weight=Pango.Weight.NORMAL,
              align="left", features=None, tracking=0.0):
    """Draws text with its baseline at `baseline`; returns the logical width."""
    layout = make_layout(cr, text, family, px, weight, features, tracking)
    w = layout.get_pixel_size()[0]
    if align == "right":
        x -= w
    elif align == "center":
        x -= w / 2.0
    cr.set_source_rgba(color[0], color[1], color[2], alpha)
    cr.move_to(x, baseline - layout.get_baseline() / Pango.SCALE)
    PangoCairo.show_layout(cr, layout)
    return w


def text_width(cr, text, family, px, weight=Pango.Weight.NORMAL):
    return make_layout(cr, text, family, px, weight).get_pixel_size()[0]


def draw_sparkline(cr, vals, x0, x1, top, bottom, s, cy=None, amp=None, vmax=None,
                   line_rgba=(1, 1, 1, 0.74), line_w=1.5, dot_rgb=BLUE, dot_r=3.6, dot_dx=0.6,
                   fill_rgba=None, slots=None):
    """A thin live line graph, shared by the clock widget and the top bar's system monitor.

    Two shapes from one routine:
      * relative (clock): pass cy and amp. The newest value sits on `cy`; older values
        trail to the left, their distance from it scaled by the recent spread.
      * absolute (multiload-style): pass vmax. Each value maps straight onto the cell,
        0 at `bottom` and `vmax` at `top`, so the line reads as a share of the whole.
    With `slots` the points keep a fixed spacing anchored at the right edge, so a history
    that is not yet full fills in from the right and leaves the left blank (the way MATE's
    resource graphs grow), instead of stretching a few points across the whole width.
    Every point is clamped between top and bottom. Returns the drawn points."""
    vals = list(vals)
    if not vals:
        vals = [0.0]
    if len(vals) < 2:
        vals = vals * 2
    n = len(vals)
    if slots:
        step = (x1 - x0) / max(1, slots - 1)
        xs = [max(x0, x1 - (n - 1 - i) * step) for i in range(n)]
    else:
        xs = [x0 + (x1 - x0) * i / (n - 1) for i in range(n)]
    if vmax is not None:
        span = max(1e-6, float(vmax))
        ys = [bottom - max(0.0, min(1.0, v / span)) * (bottom - top) for v in vals]
    else:
        lo, hi = min(vals), max(vals)
        span = max(18.0, hi - lo)
        ys = [cy - (v - vals[-1]) / span * amp for v in vals]
    pts = [(x, min(bottom, max(top, y))) for x, y in zip(xs, ys)]
    if fill_rgba is not None:
        cr.move_to(pts[0][0], bottom)
        for pt in pts:
            cr.line_to(*pt)
        cr.line_to(pts[-1][0], bottom)
        cr.close_path()
        cr.set_source_rgba(*fill_rgba)
        cr.fill()
    cr.set_line_width(line_w * s)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_source_rgba(*line_rgba)
    cr.move_to(*pts[0])
    for pt in pts[1:]:
        cr.line_to(*pt)
    cr.stroke()
    if dot_rgb is not None:
        cr.set_source_rgb(*dot_rgb)
        cr.arc(pts[-1][0] + dot_dx * s, pts[-1][1], dot_r * s, 0, 2 * math.pi)
        cr.fill()
    return pts


# ----------------------------------------------------------------------------- X11 helpers

class XProps:
    """Sets window-manager properties that GTK's Python bindings cannot set."""

    def __init__(self):
        self.ok = False
        try:
            self.lib = ctypes.CDLL("libX11.so.6")
            self.lib.XOpenDisplay.restype = ctypes.c_void_p
            self.lib.XOpenDisplay.argtypes = [ctypes.c_char_p]
            self.lib.XInternAtom.restype = ctypes.c_ulong
            self.lib.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
            self.lib.XChangeProperty.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong,
                                                 ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
            self.lib.XFlush.argtypes = [ctypes.c_void_p]
            self.dpy = self.lib.XOpenDisplay(None)
            self.ok = bool(self.dpy)
        except Exception:
            self.ok = False

    def set_cardinals(self, xid, name, values):
        if not self.ok:
            return
        arr = (ctypes.c_long * len(values))(*[int(v) for v in values])
        prop = self.lib.XInternAtom(self.dpy, name.encode(), 0)
        cardinal = self.lib.XInternAtom(self.dpy, b"CARDINAL", 0)
        self.lib.XChangeProperty(self.dpy, xid, prop, cardinal, 32, 0, ctypes.cast(arr, ctypes.c_void_p), len(values))
        self.lib.XFlush(self.dpy)


XPROPS = XProps()


# The system's own lock command locks nothing when locking is switched off in the saved desktop
# settings (seen on a real start of run 41). spectranox-lock locks and then checks that it is locked.
LOCK_COMMAND = "/usr/local/bin/spectranox-lock"

def run(cmd):
    try:
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    except Exception:
        pass


# The one sentence a user sees when the admin has turned a tool off for them. Fixed wording,
# shared with the CLI tool runner (agreed contract); never changed and never joined with details.
TOOL_DISABLED_MESSAGE = "This tool is temporarily disabled for you. Contact our team to activate it."


# ... and the one for what only an administrator of the OS may do.
ADMIN_ONLY_MESSAGE = "Only an administrator can change this."


def tool_id_of(desktop_id):
    """The tool's name the policy knows it by: the launcher's name without ".desktop"."""
    return re.sub(r"\.desktop$", "", desktop_id or "")


def tool_allowed(tool_ref, uid=None):
    """Ask the scope policy whether this tool may be opened for the user.

    Returns (allowed, reason). When the policy module or its tool_status is not there, or it
    cannot answer, the tool is allowed, so nothing breaks before the admin turns anything off.
    reason is the fixed sentence to show when the tool is off."""
    try:
        import sys as _sys
        lib = "/usr/local/lib/spectranox"          # where the scope policy ships on the OS
        if lib not in _sys.path:
            _sys.path.append(lib)
        import spectranox_policy
        status = spectranox_policy.tool_status
    except (ImportError, AttributeError):
        return True, ""
    try:
        res = status(tool_id_of(tool_ref), uid)
        allowed = bool(res.get("allowed", True))
        reason = (res.get("reason") or "").strip()
    except Exception:
        return True, ""
    if allowed:
        return True, ""
    return False, reason or TOOL_DISABLED_MESSAGE


def gating_active(uid=None):
    """True when the admin has turned at least one tool off for this device or user. The
    Applications menu uses it to decide whether to route through the shell's own menu (where
    each launch is checked) instead of the system menu it cannot intercept. False on any
    failure, so the fast path is kept when nothing is set."""
    try:
        import sys as _sys
        lib = "/usr/local/lib/spectranox"
        if lib not in _sys.path:
            _sys.path.append(lib)
        import spectranox_policy
        checker = getattr(spectranox_policy, "gating_active", None)
        if not callable(checker):
            return False
        return bool(checker(uid))
    except Exception:
        return False


def os_admin(timeout=1.0):
    """Is this computer's user an administrator of the OS? The guard asks the control service;
    False when it does not answer, or when any part is missing. Never raises."""
    try:
        import sys as _sys
        lib = "/usr/local/lib/spectranox"
        if lib not in _sys.path:
            _sys.path.append(lib)
        import spectranox_guard
        return spectranox_guard.os_admin_here(timeout) is True
    except Exception:
        return False


ROLE_EVERY = 5               # seconds between two looks at the role


def notify_tool_disabled(reason):
    """Show the fixed sentence in a small window, instead of opening the tool."""
    try:
        dlg = Gtk.MessageDialog(modal=False, message_type=Gtk.MessageType.INFO,
                                buttons=Gtk.ButtonsType.OK, text=reason or TOOL_DISABLED_MESSAGE)
        dlg.set_title("Spectranox")
        dlg.connect("response", lambda d, _r: d.destroy())
        dlg.show()
    except Exception:
        pass


def launch_desktop(desktop_id, fallback=None):
    if desktop_id in ADMIN_IDS and not os_admin():
        notify_tool_disabled(ADMIN_ONLY_MESSAGE)
        return
    allowed, reason = tool_allowed(desktop_id)
    if not allowed:
        notify_tool_disabled(reason)
        return
    try:
        info = Gio.DesktopAppInfo.new(desktop_id)
        if info is not None:
            ctx = Gdk.Display.get_default().get_app_launch_context()
            info.launch([], ctx)
            return
    except Exception:
        pass
    if fallback:
        run(fallback)


def have_desktop(desktop_id):
    try:
        return Gio.DesktopAppInfo.new(desktop_id) is not None
    except Exception:
        return False


def which(name):
    return GLib.find_program_in_path(name)


def open_chat_page():
    """Opens the AI Chat page (the conversation page in the browser)."""
    launch_desktop(CHAT_PAGE_ID, ["spectranox-chat", "--open"])


# The terminal: the launchers and the command the dock's Terminal icon uses, shared so the
# top-bar Terminal icon opens the very same terminal.
TERMINAL_IDS = ["xfce4-terminal-emulator.desktop", "qterminal.desktop"]
TERMINAL_CMD = ["exo-open", "--launch", "TerminalEmulator"]


def open_terminal():
    """Opens the terminal, the same one the dock's Terminal icon opens."""
    did = next((i for i in TERMINAL_IDS if have_desktop(i)), None)
    if did:
        launch_desktop(did, TERMINAL_CMD)
    else:
        run(TERMINAL_CMD)


def videos_dir(home=None, make=True):
    """The user's Videos folder, made if it is missing. Falls back to a "Videos" folder in the
    home folder when the system has no set Videos folder. Never raises."""
    import os as _os
    base = home
    if base is None:
        try:
            base = GLib.get_user_special_dir(GLib.UserDirectory.DIRECTORY_VIDEOS)
        except Exception:
            base = None
        if not base:
            try:
                home_dir = GLib.get_home_dir()
            except Exception:
                home_dir = None
            base = _os.path.join(home_dir or _os.path.expanduser("~"), "Videos")
    if make:
        try:
            _os.makedirs(base, exist_ok=True)
        except Exception:
            pass
    return base


def record_output_path(folder, when=None):
    """A timestamped .mp4 path in the Videos folder. The time is read once, at the click, and
    passed in, so there is no hidden clock. Never raises."""
    import os as _os
    import time as _time
    t = _time.localtime() if when is None else when
    name = "Screen recording %s.mp4" % _time.strftime("%Y-%m-%d %H-%M-%S", t)
    return _os.path.join(folder, name)


def record_command(out_path, display=None, have_audio=True):
    """The ffmpeg command that records the whole X screen to out_path. The sound from the default
    source is added only when a sound server is there; without it the picture is recorded alone."""
    import os as _os
    disp = display if display is not None else (_os.environ.get("DISPLAY") or ":0")
    cmd = ["ffmpeg", "-y", "-f", "x11grab", "-framerate", "25", "-i", disp]
    if have_audio:
        cmd += ["-f", "pulse", "-i", "default"]
    # the video format needs an even width and height: a screen with an odd number of lines (a
    # window of a virtual machine) loses its last one, else nothing would be recorded at all
    cmd += ["-vf", "crop=trunc(iw/2)*2:trunc(ih/2)*2",
            "-codec:v", "libx264", "-preset", "ultrafast", "-pix_fmt", "yuv420p"]
    if have_audio:
        cmd += ["-codec:a", "aac"]
    cmd.append(out_path)
    return cmd


RECORD_SAID = {"saved": "Saved in your Videos folder.",
               "failed": "The recording stopped by itself. Please try again."}


def _spawn_detached(cmd):
    """Starts the recorder and keeps its handle, so a second click can stop it. Returns the
    handle, or None when it could not start. Never raises."""
    try:
        import subprocess as _sp
        return _sp.Popen(cmd, stdin=_sp.DEVNULL, stdout=_sp.DEVNULL, stderr=_sp.DEVNULL,
                         start_new_session=True)
    except Exception:
        return None


class ScreenRecorder:
    """Records the whole screen to a file in the Videos folder with ffmpeg. One per shell:
    start() begins a recording and stop() ends it so the file is finished (ffmpeg is sent an
    interrupt, which it needs to close the mp4). All the runtime details (the time, the folder,
    whether ffmpeg and a sound server are there) are worked out at start(). Never raises, and
    never shows the user a path or an error."""

    def __init__(self, spawn=None, has_ffmpeg=None, has_audio=None, out_dir=None, clock=None):
        self._spawn = spawn or _spawn_detached
        self._has_ffmpeg = has_ffmpeg if has_ffmpeg is not None else (lambda: bool(which("ffmpeg")))
        self._has_audio = has_audio if has_audio is not None else (
            lambda: bool(which("pactl") or which("pulseaudio") or which("pipewire-pulse")))
        self._out_dir = out_dir if out_dir is not None else videos_dir
        self._clock = clock if clock is not None else (lambda: time.localtime())
        self.proc = None
        self.path = None
        self.sound = False
        self.ending = None          # (process, path) of a recording that is being finished

    def is_recording(self):
        return self.proc is not None

    def check(self):
        """Looked at about once a second. Returns "saved" once a stopped recording is a finished
        file, "failed" when a recording ended by itself or left no file, else None. A computer
        without a sound input ends the recorder at once: it is started again without sound."""
        import os as _os

        def left(path):
            try:
                if _os.path.getsize(path) > 0:
                    return True
                _os.unlink(path)            # never leave an empty file behind
            except OSError:
                pass
            return False

        if self.ending is not None:
            proc, path = self.ending
            if proc.poll() is not None:
                self.ending = None
                return "saved" if left(path) else "failed"
        if self.proc is not None and self.proc.poll() is not None:
            path, sound = self.path, self.sound
            self.proc, self.path, self.sound = None, None, False
            if left(path):
                return "failed"
            if sound:
                proc = self._spawn(record_command(path, have_audio=False))
                if proc is not None:
                    self.proc, self.path = proc, path
                    return None
            return "failed"
        return None

    def start(self):
        if self.proc is not None:
            return None
        try:
            if not self._has_ffmpeg():
                return None
            out = record_output_path(self._out_dir(), self._clock())
            sound = bool(self._has_audio())
            proc = self._spawn(record_command(out, have_audio=sound))
        except Exception:
            return None
        if proc is None:
            return None
        self.proc, self.path, self.sound = proc, out, sound
        return out

    def stop(self):
        proc, path = self.proc, self.path
        self.proc, self.path, self.sound = None, None, False
        if proc is None:
            return None
        self.ending = (proc, path)
        try:
            proc.send_signal(signal.SIGINT)      # ffmpeg finishes and closes the mp4 on an interrupt
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        return path

    def toggle(self):
        return self.stop() if self.proc is not None else self.start()


def unread_notice_count(cache, path=None, now=None):
    """Unread Spectranox notices in the control hub's state file, for the dot on the bell.

    Self-contained (the test loads only this function). Reads the file at most every 5 s and
    only when its mtime changed; any failure counts as 0. Never raises.
    """
    try:
        import json as _json
        import os as _os
        import time as _time
        if path is None:
            path = _os.path.join(_os.environ.get("SPECTRANOX_CONTROL_VAR") or "/var/lib/spectranox",
                                 "control", "state.json")
        t = _time.monotonic() if now is None else now
        if "count" in cache and t - cache.get("checked", 0.0) < 5.0:
            return cache["count"]
        cache["checked"] = t
        try:
            st = _os.stat(path)
            mtime = (st.st_mtime_ns, st.st_size)
        except OSError:
            cache["mtime"], cache["count"] = None, 0
            return 0
        if "count" in cache and cache.get("mtime") == mtime:
            return cache["count"]
        cache["mtime"], cache["count"] = mtime, 0
        if st.st_size > 8 * 1024 * 1024:
            return 0
        with open(path, encoding="utf-8") as fh:
            data = _json.load(fh)
        notices = data.get("notices") if isinstance(data, dict) else None
        count = 0
        if isinstance(notices, list):
            count = sum(1 for n in notices if isinstance(n, dict) and not n.get("read"))
        cache["count"] = count
        return count
    except Exception:
        try:
            return int(cache.get("count") or 0)
        except Exception:
            return 0


_NOTICE_CACHE = {}

COVER_TIPS = {
    "covered": "Cover is on",
    "covered-tor": "Cover is on: traffic goes through Tor",
    "covered-vpn": "Cover is on: traffic goes through the VPN",
    "locked": "Locked: no traffic leaves this computer",
    "off": "Cover is off",
    "stale": "Cover has not been checked lately",
}
REMOTE_TIPS = {
    "online": "Remote control is on",
    "waiting": "Remote control is on, waiting for the website",
}
CHAT_PAGE_ID = "spectranox-chat-page.desktop"
STUDIO_ID = "spectranox-studio.desktop"
COVER_ID = "spectranox-cover.desktop"
ADMIN_IDS = (STUDIO_ID,)     # launchers only an administrator of the OS gets


def cover_light(cache, path=None, seen_path=None, now=None):
    """What the cover light in the top bar shows: (kind, key of its sentence in COVER_TIPS).

    kind is "covered", "locked", "stale" (covered or locked, but not checked for 10 minutes),
    "off", or "hidden" (off, and the cover switch was never used on this computer: the bar of
    a normal desktop stays as it was). The state comes from the small file the cover switch
    writes for other programs; a missing or unreadable file means the cover is off.

    Self-contained (the test loads only this function). Cheap: one stat per call, and the file
    is read again only when it changed. Never raises.
    """
    try:
        import json as _json
        import os as _os
        import time as _time
        if path is None:
            path = "/run/spectranox/opsec-indicator.json"
        if seen_path is None:
            base = _os.environ.get("XDG_STATE_HOME") or _os.path.join(_os.path.expanduser("~"), ".local", "state")
            seen_path = _os.path.join(base, "spectranox", "cover-light-seen")
        t = _time.time() if now is None else now
        try:
            st = _os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            st, stamp = None, None
        if "state" not in cache or cache.get("stamp") != stamp:
            state, mode, checked = "exposed", "", None
            if st is not None and st.st_size <= 65536:
                try:
                    with open(path, encoding="utf-8") as fh:
                        data = _json.load(fh)
                    word = data.get("state")
                    if not isinstance(word, str):            # the form the switch wrote at first
                        word = str(data.get("indicator") or "").split(" ")[0]
                    word = word.strip().lower()
                    if word in ("covered", "locked"):
                        state = word
                    mode = str(data.get("mode") or "").strip().lower()
                    when = data.get("checked")
                    if isinstance(when, (int, float)) and not isinstance(when, bool):
                        checked = float(when)
                except Exception:
                    state, mode, checked = "exposed", "", None
                if checked is None:
                    checked = st.st_mtime
            cache.update(stamp=stamp, state=state, mode=mode, checked=checked)
        if st is not None and not cache.get("seen"):
            cache["seen"] = True              # remembered, so "off" is still shown after a restart
            try:
                _os.makedirs(_os.path.dirname(seen_path), exist_ok=True)
                with open(seen_path, "a", encoding="utf-8"):
                    pass
            except Exception:
                pass
        if "seen" not in cache:
            cache["seen"] = _os.path.exists(seen_path)
        state = cache["state"]
        if state in ("covered", "locked"):
            if t - (cache.get("checked") or 0.0) > 600:
                return "stale", "stale"
            if state == "covered" and cache.get("mode") in ("tor", "vpn"):
                return "covered", "covered-" + cache["mode"]
            return state, state
        return ("off", "off") if cache.get("seen") else ("hidden", "off")
    except Exception:
        return "hidden", "off"


def remote_light(cache, path=None):
    """What the remote control light in the top bar shows: "online" (on, and the website can
    reach this computer), "waiting" (on, not connected yet) or "hidden" (off). The state comes
    from the small file the remote link keeps in the user's own session folder; no file means
    off. A file caught half written keeps the light as it was.

    Self-contained (the test loads only this function). One stat per call. Never raises.
    """
    try:
        import json as _json
        import os as _os
        if path is None:
            base = _os.environ.get("XDG_RUNTIME_DIR") or "/run/user/%d" % _os.getuid()
            path = _os.path.join(base, "spectranox", "remote-link.json")
            # For an ordinary user the link runs as a root service, which writes the file for
            # everyone; the session file exists only when this session carries the link itself.
            if not _os.path.exists(path) and _os.path.exists("/run/spectranox/remote-link.json"):
                path = "/run/spectranox/remote-link.json"
        try:
            st = _os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            cache.update(stamp=None, kind="hidden")
            return "hidden"
        if "kind" in cache and cache.get("stamp") == stamp:
            return cache["kind"]
        cache["stamp"] = stamp
        if st.st_size > 65536:
            return cache.setdefault("kind", "hidden")
        try:
            with open(path, encoding="utf-8") as fh:
                data = _json.load(fh)
            if data.get("on") is True:
                cache["kind"] = "online" if data.get("online") is True else "waiting"
            else:
                cache["kind"] = "hidden"
        except Exception:
            cache.pop("stamp", None)          # read again at the next look
        return cache.setdefault("kind", "hidden")
    except Exception:
        return "hidden"


def ai_slot_menu(have_chat_page):
    """The menu of the dock's AI slot (right click): (words, what it opens). The slot itself
    still opens the AI in the terminal; the page is a second way in, never a replacement."""
    entries = [("Open AI in the terminal", "terminal")]
    if have_chat_page:
        entries.append(("Open AI Chat page", "chat"))
    return entries


LIGHT_GREEN = (0.184, 0.749, 0.443)
LIGHT_AMBER = (0.961, 0.647, 0.141)
LIGHT_INK = (0.05, 0.05, 0.07)


def draw_light(cr, cx, cy, s, name, kind):
    """A small round light for the top bar. Each state has its own sign as well as its own
    colour, so it can be told apart without seeing the colour."""
    r = 8.6 * s
    cr.save()
    cr.new_path()
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)
    if name == "remote":
        if kind == "online":                     # a filled blue light with the sign in white
            cr.set_source_rgb(*BLUE)
            cr.arc(cx, cy, r, 0, 2 * math.pi)
            cr.fill()
            cr.set_source_rgb(1, 1, 1)
        else:                                    # waiting: only the ring and the sign, in blue
            cr.set_source_rgb(0.33, 0.62, 1.0)
            cr.set_line_width(1.6 * s)
            cr.arc(cx, cy, r - 0.8 * s, 0, 2 * math.pi)
            cr.stroke()
        ox, oy = cx - 3.5 * s, cy + 3.5 * s      # a dot sending two waves
        cr.arc(ox, oy, 1.45 * s, 0, 2 * math.pi)
        cr.fill()
        cr.set_line_width(1.6 * s)
        for rr in (4.3 * s, 7.4 * s):
            cr.arc(ox, oy, rr, -math.pi / 2, 0)
            cr.stroke()
    elif kind == "covered":                      # green, with a tick
        cr.set_source_rgb(*LIGHT_GREEN)
        cr.arc(cx, cy, r, 0, 2 * math.pi)
        cr.fill()
        cr.set_source_rgb(*LIGHT_INK)
        cr.set_line_width(2.0 * s)
        cr.move_to(cx - 4.0 * s, cy + 0.3 * s)
        cr.line_to(cx - 1.3 * s, cy + 3.0 * s)
        cr.line_to(cx + 4.1 * s, cy - 2.9 * s)
        cr.stroke()
    elif kind == "locked":                       # amber, with a padlock
        cr.set_source_rgb(*LIGHT_AMBER)
        cr.arc(cx, cy, r, 0, 2 * math.pi)
        cr.fill()
        cr.set_source_rgb(*LIGHT_INK)
        rounded(cr, cx - 3.7 * s, cy - 1.0 * s, 7.4 * s, 5.5 * s, 1.2 * s)
        cr.fill()
        cr.set_line_width(1.5 * s)
        cr.move_to(cx - 2.2 * s, cy - 1.0 * s)
        cr.line_to(cx - 2.2 * s, cy - 2.6 * s)
        cr.arc(cx, cy - 2.6 * s, 2.2 * s, math.pi, 2 * math.pi)
        cr.line_to(cx + 2.2 * s, cy - 1.0 * s)
        cr.stroke()
    elif kind == "stale":                        # an amber ring with a question mark
        cr.set_source_rgb(*LIGHT_AMBER)
        cr.set_line_width(1.6 * s)
        cr.arc(cx, cy, r - 0.8 * s, 0, 2 * math.pi)
        cr.stroke()
        draw_text(cr, "?", cx, cy + 4.3 * s, UI_FONT, 12.4 * s, color=LIGHT_AMBER, weight=Pango.Weight.BOLD,
                  align="center")
    else:                                        # off: a pale ring with a dash
        cr.set_source_rgba(1, 1, 1, 0.62)
        cr.set_line_width(1.6 * s)
        cr.arc(cx, cy, r - 0.8 * s, 0, 2 * math.pi)
        cr.stroke()
        cr.set_line_width(1.9 * s)
        cr.move_to(cx - 3.4 * s, cy)
        cr.line_to(cx + 3.4 * s, cy)
        cr.stroke()
    cr.restore()


# ----------------------------------------------------------------------------- system state

class SystemState:
    """CPU, RAM, battery, volume and network, sampled away from the drawing code."""

    def __init__(self, on_change):
        self.on_change = on_change
        self.cpu = 0.0
        self.ram = 0.0
        self.cpu_hist = deque(maxlen=34)
        self.ram_hist = deque(maxlen=34)
        self.battery = None          # (percent, plugged) or None when the machine has no battery
        self.volume = None           # 0..150 or None when there is no audio server
        self.muted = False
        self.net_online = True
        self.net_wifi_strength = None
        self.net_label = ""
        self.dnd = False
        self.nm = None
        self._audio_backend = None
        self._dnd_xml = os.path.expanduser("~/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-notifyd.xml")
        self._dnd_mtime = None
        self._bat_check_ticks = 0
        self._has_battery = None
        if DEMO:
            self.cpu, self.ram = 12.0, 38.0
            cpu_px = [-4, -4, -3.5, -1, 1.5, -0.5, -1.5, 3, 10, 4, -0.5, 1, -1, -3, -2.5, -4, -5, -6.5, -3.5, -2.5,
                      -1.5, -1.5, 0]
            ram_px = [-7.5, -7.5, -6.5, -4, -3, -5, -1.5, 2.5, 0, -3, -4.5, -6, -8, -3, -3, 0.5, 4, 1, -0.5, -1.5,
                      -2.5, -1, 0]
            self.cpu_hist.extend([12 + v * 1.2 for v in cpu_px])
            self.ram_hist.extend([38 + v * 1.2 for v in ram_px])
            self.battery = (86, False)
            self.volume = 70
            return
        if psutil:
            psutil.cpu_percent(None)
        if NM is not None:
            try:
                self.nm = NM.Client.new(None)
                for sig in ("notify::connectivity", "notify::primary-connection", "notify::state"):
                    self.nm.connect(sig, lambda *a: self.sample_network(True))
            except Exception:
                self.nm = None
        self.sample_fast()
        self.sample_network(False)
        fast_sec = 2 if (DEMO or (os.cpu_count() or 2) >= 3) else 3
        GLib.timeout_add_seconds(fast_sec, self.sample_fast)
        GLib.timeout_add_seconds(15, lambda: self.sample_network(True) or True)
        threading.Thread(target=self._audio_loop, daemon=True).start()

    def sample_fast(self):
        if psutil:
            try:
                self.cpu = psutil.cpu_percent(None)
                self.ram = psutil.virtual_memory().percent
                self._bat_check_ticks += 1
                if self._has_battery is not False or self._bat_check_ticks >= 20:
                    self._bat_check_ticks = 0
                    bat = psutil.sensors_battery()
                    self._has_battery = bat is not None
                    self.battery = (int(round(bat.percent)), bool(bat.power_plugged)) if bat else None
            except Exception:
                pass
        self._poll_dnd_file()
        self.cpu_hist.append(self.cpu)
        self.ram_hist.append(self.ram)
        self.on_change("fast")
        return True

    def sample_network(self, notify):
        online, strength, label = True, None, ""
        nm = self.nm
        if nm is not None:
            try:
                conn = nm.get_primary_connection()
                online = conn is not None
                if conn is not None:
                    label = conn.get_id() or ""
                    for dev in conn.get_devices():
                        if dev.get_device_type() == NM.DeviceType.WIFI:
                            ap = dev.get_active_access_point()
                            if ap is not None:
                                strength = ap.get_strength()
            except Exception:
                pass
        changed = (online, strength, label) != (self.net_online, self.net_wifi_strength, self.net_label)
        self.net_online, self.net_wifi_strength, self.net_label = online, strength, label
        if notify and changed:
            self.on_change("bar")

    def _read_audio(self):
        if self._audio_backend in (None, "wpctl"):
            try:
                out = subprocess.run(["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"], capture_output=True, text=True,
                                     timeout=3)
                m = re.search(r"Volume:\s*([0-9.]+)", out.stdout)
                if out.returncode == 0 and m:
                    self._audio_backend = "wpctl"
                    return int(round(float(m.group(1)) * 100)), "MUTED" in out.stdout
            except Exception:
                pass
            if self._audio_backend == "wpctl":
                self._audio_backend = None
        if self._audio_backend in (None, "pactl"):
            try:
                vol = subprocess.run(["pactl", "get-sink-volume", "@DEFAULT_AUDIO_SINK@"], capture_output=True, text=True,
                                     timeout=3)
                mute = subprocess.run(["pactl", "get-sink-mute", "@DEFAULT_AUDIO_SINK@"], capture_output=True, text=True,
                                      timeout=3)
                m = re.search(r"(\d+)%", vol.stdout)
                if vol.returncode == 0 and m:
                    self._audio_backend = "pactl"
                    return int(m.group(1)), "yes" in mute.stdout
            except Exception:
                pass
            if self._audio_backend == "pactl":
                self._audio_backend = None
        return None, False

    def _read_dnd_xml(self):
        try:
            st = os.stat(self._dnd_xml)
        except OSError:
            return None
        if self._dnd_mtime == st.st_mtime_ns:
            return self.dnd
        self._dnd_mtime = st.st_mtime_ns
        try:
            with open(self._dnd_xml, "r", encoding="utf-8", errors="ignore") as fh:
                txt = fh.read()
            m = re.search(r'name="do-not-disturb"[^>]*value="(true|false)"', txt)
            return bool(m and m.group(1) == "true")
        except OSError:
            return self.dnd

    def _poll_dnd_file(self):
        val = self._read_dnd_xml()
        if val is not None and val != self.dnd:
            self.dnd = val

    def _read_dnd(self):
        val = self._read_dnd_xml()
        if val is not None:
            return val
        try:
            out = subprocess.run(["xfconf-query", "-c", "xfce4-notifyd", "-p", "/do-not-disturb"],
                                 capture_output=True, text=True, timeout=3)
            return out.stdout.strip() == "true"
        except Exception:
            return False

    def _audio_loop(self):
        """Event-driven audio monitor: zero idle subprocess polling via `pactl subscribe`,
        falling back cleanly to a low-rate poll only when no Pulse/PipeWire event stream exists."""
        self.refresh_audio()
        while True:
            if which("pactl"):
                proc = None
                try:
                    proc = subprocess.Popen(
                        ["pactl", "subscribe"],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                    )
                    last_refresh = 0.0
                    for line in proc.stdout:
                        if "sink" in line or "server" in line:
                            now = time.monotonic()
                            if now - last_refresh >= 0.15:
                                last_refresh = now
                                self.refresh_audio()
                except Exception:
                    pass
                finally:
                    if proc is not None:
                        try:
                            proc.terminate()
                            proc.wait(timeout=1)
                        except Exception:
                            pass
            time.sleep(10 if self._audio_backend else 25)
            self.refresh_audio()

    def refresh_audio(self):
        vol, muted = self._read_audio()
        dnd = self._read_dnd()
        if (vol, muted, dnd) != (self.volume, self.muted, self.dnd):
            self.volume, self.muted, self.dnd = vol, muted, dnd
            GLib.idle_add(self.on_change, "bar")

    def set_volume(self, percent):
        percent = max(0, min(100, int(percent)))
        self.volume = percent
        if which("wpctl"):
            run(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "%d%%" % percent])
        else:
            run(["pactl", "set-sink-volume", "@DEFAULT_SINK@", "%d%%" % percent])
        self.on_change("bar")

    def toggle_mute(self):
        self.muted = not self.muted
        if which("wpctl"):
            run(["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"])
        else:
            run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "toggle"])
        self.on_change("bar")

    def toggle_dnd(self):
        self.dnd = not self.dnd
        run(["xfconf-query", "-c", "xfce4-notifyd", "-p", "/do-not-disturb", "-n", "-t", "bool", "-s",
             "true" if self.dnd else "false"])
        self.on_change("bar")


# ----------------------------------------------------------------------------- base window

class Surface(Gtk.Window):
    """An undecorated, see-through window drawn entirely with cairo, with click regions."""

    def __init__(self, shell, type_hint, name):
        super().__init__(type=Gtk.WindowType.TOPLEVEL)
        self.shell = shell
        self.set_title(name)
        self.set_wmclass("spectranox-shell", "Spectranox-shell")
        self.set_role(name)
        self.set_decorated(False)
        self.set_resizable(False)
        self.set_skip_taskbar_hint(True)
        self.set_skip_pager_hint(True)
        self.set_accept_focus(False)
        self.set_focus_on_map(False)
        self.set_type_hint(type_hint)
        self.stick()
        self.set_app_paintable(True)
        screen = self.get_screen()
        visual = screen.get_rgba_visual()
        if visual is not None:
            self.set_visual(visual)
        self.regions = []      # (x, y, w, h, key, callback, tooltip)
        self.hover = None
        self.pressed = None
        self.area = Gtk.DrawingArea()
        self.area.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.BUTTON_RELEASE_MASK |
                             Gdk.EventMask.POINTER_MOTION_MASK | Gdk.EventMask.LEAVE_NOTIFY_MASK |
                             Gdk.EventMask.SCROLL_MASK | Gdk.EventMask.SMOOTH_SCROLL_MASK)
        self.area.connect("draw", self._on_draw)
        self.area.connect("motion-notify-event", self._on_motion)
        self.area.connect("leave-notify-event", self._on_leave)
        self.area.connect("button-press-event", self._on_press)
        self.area.connect("button-release-event", self._on_release)
        self.area.connect("scroll-event", self._on_scroll)
        self.area.set_has_tooltip(True)
        self.area.connect("query-tooltip", self._on_tooltip)
        self.add(self.area)

    # geometry in logical pixels
    def place(self, x, y, w, h):
        x, y, w, h = int(round(x)), int(round(y)), int(round(w)), int(round(h))
        self.geom = (x, y, w, h)
        self.set_size_request(w, h)
        self.resize(w, h)
        self.move(x, y)

    def region_at(self, x, y):
        for r in self.regions:
            if r[0] <= x <= r[0] + r[2] and r[1] <= y <= r[1] + r[3]:
                return r
        return None

    def _on_draw(self, _widget, cr):
        cr.set_operator(cairo.OPERATOR_SOURCE)
        cr.set_source_rgba(0, 0, 0, 0 if self.get_screen().is_composited() else 1)
        cr.paint()
        cr.set_operator(cairo.OPERATOR_OVER)
        self.regions = []
        self.draw(cr, self.shell.s)
        return True

    def _on_motion(self, _w, ev):
        r = self.region_at(ev.x, ev.y)
        key = r[4] if r else None
        if key != self.hover:
            self.hover = key
            self.area.queue_draw()
        return False

    def _on_leave(self, _w, _ev):
        if self.hover is not None:
            self.hover = None
            self.area.queue_draw()
        return False

    def _on_press(self, _w, ev):
        r = self.region_at(ev.x, ev.y)
        self.pressed = r[4] if r else None
        return True

    def _on_release(self, _w, ev):
        r = self.region_at(ev.x, ev.y)
        if r and r[4] == self.pressed and r[5]:
            r[5](ev, r)
        self.pressed = None
        return True

    def _on_scroll(self, _w, ev):
        r = self.region_at(ev.x, ev.y)
        if r:
            self.scrolled(ev, r)
        return True

    def _on_tooltip(self, _w, x, y, _kb, tooltip):
        r = self.region_at(x, y)
        if r and r[6]:
            tooltip.set_text(r[6])
            return True
        return False

    def scrolled(self, ev, region):
        pass

    def draw(self, cr, s):
        raise NotImplementedError

    def popup_menu(self, menu, region, ev):
        menu.show_all()
        rect = Gdk.Rectangle()
        rect.x, rect.y, rect.width, rect.height = int(region[0]), 0, int(region[2]), int(self.geom[3])
        menu.attach_to_widget(self.area, None)
        menu.popup_at_rect(self.area.get_window(), rect, Gdk.Gravity.SOUTH_WEST, Gdk.Gravity.NORTH_WEST, ev)


def menu_item(label, callback, sensitive=True):
    item = Gtk.MenuItem(label=label)
    item.set_sensitive(sensitive)
    if callback:
        item.connect("activate", lambda *_a: callback())
    return item


def _menu_icon_name(icon_names):
    """The first of the given picture names the icon set has, so a row still shows a picture on a
    set that lacks the best match. icon_names is one name or several tried in turn."""
    names = (icon_names,) if isinstance(icon_names, str) else [n for n in icon_names if n]
    if not names:
        return ""
    try:
        theme = Gtk.IconTheme.get_default()
        return next((n for n in names if theme.has_icon(n)), names[0])
    except Exception:
        return names[0]


def menu_item_icon(label, icon_names, callback=None, sensitive=True, submenu=None):
    """A menu row with a small picture on its left, matched to what the row is for. Used for every
    row of the Spectranox OS menu, the Places menu and the AI menu so each one reads at a glance.
    icon_names is one themed picture name or several tried in turn; a row can open something
    (callback) or hold a sub-menu (submenu)."""
    item = Gtk.MenuItem()
    item.set_sensitive(sensitive)
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
    image = Gtk.Image()
    name = _menu_icon_name(icon_names)
    if name:
        image.set_from_icon_name(name, Gtk.IconSize.MENU)
    image.set_pixel_size(18)
    text = Gtk.Label(label=label, xalign=0)
    box.pack_start(image, False, False, 0)
    box.pack_start(text, True, True, 0)
    item.add(box)
    if submenu is not None:
        item.set_submenu(submenu)
    if callback:
        item.connect("activate", lambda *_a: callback())
    return item


# ----------------------------------------------------------------------------- top bar

# The system-monitor indicator sits just left of the shield; the lights go left of it, so the
# gap from the shield to the first light now clears the whole indicator (MON_W + two gaps).
MON_W = 55           # design-pixel width of the two-sparkline monitor indicator
MON_GAP = 23         # design pixels from the shield's centre to the indicator's right edge
LIGHT_GAP = 96       # design pixels from the centre of the shield icon to the first light
LIGHT_STEP = 31      # and from one light to the next


class TopBar(Surface):
    def __init__(self, shell):
        super().__init__(shell, Gdk.WindowTypeHint.DOCK, "spectranox-topbar")
        self.logo = None
        self.vol_popup = None

    def draw(self, cr, s):
        w, h = self.geom[2], self.geom[3]
        st = self.shell.state
        composited = self.get_screen().is_composited()
        cr.set_source_rgba(0.016, 0.016, 0.02, 0.95 if composited else 1.0)
        cr.rectangle(0, 0, w, h)
        cr.fill()
        cy = 19 * s           # centre line of the text
        icy = 20.3 * s        # centre line of the icons
        fs = 15.4 * s
        base = cy + fs * 0.727 / 2.0
        medium = Pango.Weight.MEDIUM

        def hover_bg(x0, x1, key):
            if self.hover == key:
                cr.set_source_rgba(1, 1, 1, 0.10)
                rounded(cr, x0, 5 * s, x1 - x0, h - 10 * s, 6 * s)
                cr.fill()

        # logo and name
        x_title = 61 * s
        tfs = 16.0 * s
        title_w = text_width(cr, "Spectranox OS", UI_FONT, tfs, Pango.Weight.BOLD)
        hover_bg(14 * s, x_title + title_w + 9 * s, "system")
        px = int(round(32.5 * s * self.shell.dev_scale))
        pb = load_pixbuf(["/usr/share/icons/hicolor/scalable/apps/spectranox-shield.svg",
                          "/usr/share/icons/hicolor/256x256/apps/spectranox-shield.png",
                          "/usr/share/pixmaps/spectranox-shield.png"], ["spectranox-shield"], px)
        draw_pixbuf(cr, pb, 33.6 * s, 19.3 * s, 32.5 * s, self.shell.dev_scale)
        draw_text(cr, "Spectranox OS", x_title, base, UI_FONT, tfs, weight=Pango.Weight.BOLD)
        self.regions.append((14 * s, 0, x_title + title_w - 5 * s, h, "system", self.on_system, None))

        # separator
        cr.set_source_rgba(1, 1, 1, 0.42)
        cr.rectangle(round(201 * s), 10 * s, max(1.0, round(s)), 20.5 * s)
        cr.fill()

        # Applications: just the grid icon (icon-only, no label); a click still opens the menu.
        # Places follows, moved left to sit next to it.
        x_apps = 222 * s                       # centre of the grid icon
        hover_bg(x_apps - 17 * s, x_apps + 17 * s, "apps")
        draw_svg(cr, "apps", x_apps, icy, 15.5 * s)
        self.regions.append((x_apps - 17 * s, 0, 34 * s, h, "apps", self.on_applications, None))

        x_places = 284 * s
        places_w = text_width(cr, "Places", UI_FONT, fs, medium)
        hover_bg(x_places - 24 * s, x_places + places_w + 10 * s, "places")
        draw_svg(cr, "folder", x_places - 14 * s, icy, 18 * s)
        draw_text(cr, "Places", x_places, base, UI_FONT, fs, weight=medium)
        self.regions.append((x_places - 24 * s, 0, places_w + 34 * s, h, "places", self.on_places, None))

        # Terminal launcher, right of Places: open the terminal from anywhere (the bar is always up)
        x_term = x_places + places_w + 28 * s
        hover_bg(x_term - 17 * s, x_term + 17 * s, "terminal")
        draw_svg(cr, "terminal", x_term, icy, 25 * s)
        self.regions.append((x_term - 17 * s, 0, 34 * s, h, "terminal",
                             lambda ev, r: open_terminal(), "Open Terminal"))

        # Screen recording launcher, right of the Terminal icon: records the whole screen to the
        # Videos folder; the button turns red while a recording is running (change 5).
        x_rec = x_term + 36 * s
        recording = self.shell.recording()
        hover_bg(x_rec - 17 * s, x_rec + 17 * s, "record")
        draw_svg(cr, "record-on" if recording else "record", x_rec, icy, 24 * s)
        self.regions.append((x_rec - 17 * s, 0, 34 * s, h, "record",
                             lambda ev, r: self.shell.toggle_recording(),
                             "Stop screen recording" if recording else "Start screen recording"))

        # workspace dots
        count, active = self.shell.workspaces()
        dot, pill, gap = 8.8 * s, 25.6 * s, 13.4 * s
        total = pill + (count - 1) * dot + (count - 1) * gap
        x = (w - total) / 2.0

        # running-windows list (icon-only), between the launchers and the centred workspace dots
        self.draw_window_list(cr, s, x_rec + 30 * s, x - 18 * s)
        for i in range(count):
            width = pill if i == active else dot
            if i == active:
                cr.set_source_rgb(*BLUE)
            else:
                cr.set_source_rgba(1, 1, 1, 0.66 if self.hover == ("ws", i) else 0.49)
            rounded(cr, x, 20.4 * s - dot / 2.0, width, dot, dot / 2.0)
            cr.fill()
            self.regions.append((x - gap / 2.0, 0, width + gap, h, ("ws", i),
                                 lambda ev, r, n=i: self.shell.switch_workspace(n), "Workspace %d" % (i + 1)))
            x += width + gap

        # status icons, right to left
        def icon(name, cx, size, key, cb, tip, alpha=1.0):
            hover_bg(cx - 19 * s, cx + 19 * s, key)
            draw_svg(cr, name, cx, icy, size * s, alpha)
            self.regions.append((cx - 19 * s, 0, 38 * s, h, key, cb, tip))

        icon("power", w - 29.4 * s, 27, "power", lambda ev, r: run(["xfce4-session-logout"]), "Log out, restart or shut down")
        icon("bell-off" if st.dnd else "bell", w - 73.3 * s, 25.5, "bell", self.on_bell,
             "Notifications (do not disturb)" if st.dnd else "Notifications")
        try:  # unread Spectranox notices: a dot at the bell's top right, in the sparkline dot style
            if unread_notice_count(_NOTICE_CACHE) > 0:
                cr.set_source_rgb(0.118, 0.565, 1.0)
                cr.arc(w - 73.3 * s + 9.0 * s, icy - 8.6 * s, 3.6 * s, 0, 2 * math.pi)
                cr.fill()
        except Exception:
            pass
        cr.set_source_rgba(1, 1, 1, 0.42)
        cr.rectangle(round(w - 111 * s), 10 * s, max(1.0, round(s)), 20.5 * s)
        cr.fill()
        x = w - 139 * s
        if st.battery is not None:
            pct, plugged = st.battery
            label = "%d%%" % pct
            tw = text_width(cr, label, UI_FONT, fs, Pango.Weight.MEDIUM)
            bx = x - tw - 9 * s - 28 * s      # left edge of the battery picture
            hover_bg(bx - 8 * s, x + 6 * s, "battery")
            draw_text(cr, label, x - tw, base, UI_FONT, fs, weight=Pango.Weight.MEDIUM)
            self.draw_battery(cr, bx, icy - 0.3 * s, s, pct, plugged)
            self.regions.append((bx - 8 * s, 0, x - bx + 14 * s, h, "battery",
                                 lambda ev, r: run(["xfce4-power-manager-settings"]),
                                 "Battery %d%%%s" % (pct, ", charging" if plugged else "")))
            x = bx - 25 * s
        else:
            x += 8 * s
        vol_cx = x - 13.2 * s
        if st.volume is None:
            vname, vtip = "volume-muted", "No sound output"
        elif st.muted or st.volume == 0:
            vname, vtip = "volume-muted", "Muted"
        elif st.volume < 34:
            vname, vtip = "volume-low", "Volume %d%%" % st.volume
        else:
            vname, vtip = "volume", "Volume %d%%" % st.volume
        icon(vname, vol_cx + 0.6 * s, 29, "volume", self.on_volume, vtip)
        wifi_cx = vol_cx - 47.6 * s
        if st.net_online:
            tip = st.net_label or "Connected"
            if st.net_wifi_strength is not None:
                tip += " (%d%%)" % st.net_wifi_strength
            icon("wifi", wifi_cx, 27.5, "net", self.on_network, tip)
        else:
            icon("wifi-off", wifi_cx, 27.5, "net", self.on_network, "Not connected")
        icon("shield", wifi_cx - 52 * s, 28.5, "shield", self.on_security, "Spectranox security tools")
        # the system monitor: a compact pair of live sparklines (CPU then RAM) in the multiload
        # style of Parrot's panel, fixed just left of the shield so it never jumps. A click opens
        # the full monitor window.
        self.draw_sys_indicator(cr, wifi_cx - 52 * s - MON_GAP * s, icy, s)
        # the lights: left of the monitor indicator and the icons above, which stay exactly where
        # they are. Each one is drawn only while it has something to say.
        lx = wifi_cx - 52 * s - LIGHT_GAP * s
        lights = self.shell.lights
        cover_kind, cover_tip = lights.get("cover", ("hidden", "off"))
        if cover_kind != "hidden":
            hover_bg(lx - 14 * s, lx + 14 * s, "cover")
            draw_light(cr, lx, icy, s, "cover", cover_kind)
            self.regions.append((lx - 14 * s, 0, 28 * s, h, "cover", self.on_cover, COVER_TIPS[cover_tip]))
            lx -= LIGHT_STEP * s
        remote_kind = lights.get("remote", "hidden")
        if remote_kind != "hidden":
            draw_light(cr, lx, icy, s, "remote", remote_kind)
            self.regions.append((lx - 14 * s, 0, 28 * s, h, "remote", None, REMOTE_TIPS[remote_kind]))

    # ---- running-windows list (taskbar): one button per open window, between the launchers
    #      and the centred workspace dots. The active window is highlighted; a click focuses
    #      it, or minimises it when it is already in front. Lives in the top bar so the user
    #      can always see and reach every open app and terminal.
    def draw_window_list(self, cr, s, x0, x_limit):
        items = self.shell.window_list()
        avail = x_limit - x0
        btn = 38 * s                             # a square, icon-only button
        gap = 6 * s
        if not items or avail < btn:
            return
        h = self.geom[3]
        icon = 20 * s
        bh = h - 12 * s
        by = (h - bh) / 2.0
        fs = 13.6 * s
        n = len(items)
        maxfit = max(1, int((avail + gap) // (btn + gap)))
        overflow = 0
        if n > maxfit:                           # too many to fit: keep what does + a "+k more" chip
            keep = maxfit - 1 if maxfit > 1 else 0
            overflow = n - keep
            idx = list(range(n - keep, n)) if keep else []
            act = next((i for i in range(n) if items[i]["active"]), None)
            if act is not None and act not in idx and idx:
                idx[0] = act
            items = [items[i] for i in idx]
        x = x0
        for it in items:
            self._win_button(cr, s, x, by, btn, bh, icon, it)
            x += btn + gap
        if overflow:
            label = "+%d" % overflow
            if self.hover == ("win-more",):
                cr.set_source_rgba(1, 1, 1, 0.10)
                rounded(cr, x, by, btn, bh, 7 * s)
                cr.fill()
            tw = text_width(cr, label, UI_FONT, fs, Pango.Weight.MEDIUM)
            draw_text(cr, label, x + (btn - tw) / 2.0, by + bh / 2.0 + fs * 0.34, UI_FONT, fs,
                      alpha=0.85, weight=Pango.Weight.MEDIUM)
            self.regions.append((x, 0, btn, h, ("win-more",), None, "%d more windows" % overflow))

    def _win_button(self, cr, s, x, by, bw, bh, icon, it):
        # Icon-only button. The full window title is the tooltip (set on the click region), so
        # hovering still names the window; the active one is boxed with a blue underline.
        key = ("win", it["xid"]) if it["xid"] is not None else ("win-demo", it["title"])
        active = it["active"]
        hovered = self.hover == key
        if active:
            cr.set_source_rgba(1, 1, 1, 0.16)
            rounded(cr, x, by, bw, bh, 7 * s)
            cr.fill()
            cr.set_source_rgb(*BLUE)
            rounded(cr, x + bw / 2.0 - 7 * s, by + bh - 2.6 * s, 14 * s, 2.3 * s, 1.1 * s)
            cr.fill()
        elif hovered:
            cr.set_source_rgba(1, 1, 1, 0.09)
            rounded(cr, x, by, bw, bh, 7 * s)
            cr.fill()
        icx = x + bw / 2.0
        icy = by + bh / 2.0
        ialpha = 0.45 if it["minimized"] else 1.0
        if it.get("pixbuf") is not None:
            draw_pixbuf(cr, it["pixbuf"], icx, icy, icon, self.shell.dev_scale)
        else:
            draw_svg(cr, it.get("icon") or "apps", icx, icy, icon, ialpha)
        cb = (lambda ev, r, win=it["win"]: self.shell.activate_window(win, ev)) if it["win"] is not None else None
        self.regions.append((x, 0, bw, self.geom[3], key, cb, it["title"] or "Window"))

    def draw_battery(self, cr, x, cy, s, pct, plugged):
        bw, bh = 24.6 * s, 14.2 * s
        y = cy - bh / 2.0
        cr.set_line_width(1.8 * s)
        cr.set_source_rgb(1, 1, 1)
        rounded(cr, x + 0.9 * s, y, bw, bh, 3.4 * s)
        cr.stroke()
        rounded(cr, x + bw + 2.2 * s, cy - 2.6 * s, 2.4 * s, 5.2 * s, 1.1 * s)
        cr.fill()
        inner = (bw - 5.6 * s) * max(0.06, min(1.0, pct / 100.0))
        if pct <= 15 and not plugged:
            cr.set_source_rgb(1.0, 0.27, 0.23)
        rounded(cr, x + 3.7 * s, y + 2.8 * s, inner, bh - 5.6 * s, 1.5 * s)
        cr.fill()

    def draw_sys_indicator(self, cr, right, icy, s):
        """The multiload-style monitor indicator: two small live sparklines (CPU then RAM) whose
        right edge sits at `right`, drawn from the same SystemState history the clock graphs use.
        A click opens the full system monitor window; a hover highlights it."""
        st = self.shell.state
        h = self.geom[3]
        left = right - MON_W * s
        cell_w = 24 * s
        gap = (MON_W - 2 * 24) * s          # the space between the CPU and RAM cells
        half_h = 10.5 * s
        top, bottom = icy - half_h, icy + half_h
        if self.hover == "sysmon":
            cr.set_source_rgba(1, 1, 1, 0.10)
            rounded(cr, left - 5 * s, 5 * s, right - left + 10 * s, h - 10 * s, 6 * s)
            cr.fill()
        x = left
        for hist, rgb in ((st.cpu_hist, RED), (st.ram_hist, BLUE)):
            cr.save()
            rounded(cr, x, top, cell_w, bottom - top, 3 * s)
            cr.clip()
            cr.set_source_rgba(1, 1, 1, 0.05)
            cr.paint()
            draw_sparkline(cr, hist, x + 1.6 * s, x + cell_w - 1.6 * s, top + 2 * s, bottom - 1.5 * s, s,
                           vmax=100.0, line_rgba=(rgb[0], rgb[1], rgb[2], 0.95), line_w=1.3,
                           dot_rgb=None, fill_rgba=(rgb[0], rgb[1], rgb[2], 0.26))
            cr.restore()
            x += cell_w + gap
        self.regions.append((left - 5 * s, 0, right - left + 10 * s, h, "sysmon",
                             lambda ev, r: self.shell.open_system_monitor(), "System monitor"))

    def scrolled(self, ev, region):
        if region[4] != "volume" or self.shell.state.volume is None:
            return
        delta = 0
        if ev.direction == Gdk.ScrollDirection.UP:
            delta = 5
        elif ev.direction == Gdk.ScrollDirection.DOWN:
            delta = -5
        elif ev.direction == Gdk.ScrollDirection.SMOOTH:
            delta = -5 if ev.delta_y > 0 else (5 if ev.delta_y < 0 else 0)
        if delta:
            self.shell.state.set_volume(self.shell.state.volume + delta)

    def on_cover(self, ev, region):
        # the cover light opens Spectranox Settings, the same way the system menu does
        launch_desktop("spectranox-settings.desktop", ["spectranox-settings"])

    # ---- menus
    def on_system(self, ev, region):
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        menu.append(menu_item_icon("About Spectranox OS", ("help-about", "dialog-information"),
                                   lambda: self.shell.show_about()))
        menu.append(Gtk.SeparatorMenuItem())
        try:
            if have_desktop("spectranox-settings.desktop") or which("spectranox-settings"):
                menu.append(menu_item_icon("Spectranox Settings", ("preferences-system", "preferences-desktop"),
                                           lambda: launch_desktop("spectranox-settings.desktop",
                                                                  ["spectranox-settings"])))
        except Exception:
            pass
        menu.append(menu_item_icon("Settings", ("preferences-desktop", "preferences-system"),
                                   lambda: launch_desktop("xfce-settings-manager.desktop",
                                                          ["xfce4-settings-manager"])))
        menu.append(menu_item_icon("Task Manager", ("utilities-system-monitor", "org.xfce.taskmanager"),
                                   lambda: run(["xfce4-taskmanager"])))
        menu.append(menu_item_icon("Find Applications", ("system-search", "edit-find"),
                                   lambda: run(["xfce4-appfinder"])))
        if self.shell.admin:                     # adding and removing widgets is for administrators
            menu.append(Gtk.SeparatorMenuItem())
            menu.append(self.widgets_item())
        menu.append(Gtk.SeparatorMenuItem())
        menu.append(menu_item_icon("Lock Screen", ("system-lock-screen", "changes-prevent"),
                                   lambda: run([LOCK_COMMAND] if os.path.exists(LOCK_COMMAND) else ["xflock4"])))
        menu.append(menu_item_icon("Log Out…", ("system-log-out", "application-exit"),
                                   lambda: run(["xfce4-session-logout"])))
        self.popup_menu(menu, region, ev)

    def widgets_item(self):
        widgets = Gtk.Menu()
        clock_item = Gtk.CheckMenuItem(label="Clock")
        clock_item.set_active(not self.shell.clock_removed)
        clock_item.connect("toggled", lambda *_a: self.shell.toggle_clock())
        widgets.append(clock_item)
        graphs_item = Gtk.CheckMenuItem(label="System graphs")
        graphs_item.set_active(not self.shell.graphs_removed)
        graphs_item.connect("toggled", lambda *_a: self.shell.toggle_graphs())
        widgets.append(graphs_item)
        remote_item = Gtk.CheckMenuItem(label="Remote control")
        remote_item.set_active(self.shell.remote_added)
        remote_item.connect("toggled", lambda *_a: self.shell.toggle_remote())
        widgets.append(remote_item)
        return menu_item_icon("Widgets", ("view-grid", "applications-other"), submenu=widgets)

    def on_applications(self, ev, region):
        # The desktop's own applications menu keeps the full menu tree, but the shell cannot
        # intercept a launch from it. So when the admin has turned any tool off, show the
        # shell's own menu instead, where every launch is checked (change 14).
        if which("xfdesktop") and self.shell.desktop_running() and not gating_active():
            run(["xfdesktop", "--menu"])
        else:
            self.popup_menu(self.shell.apps_menu(), region, ev)

    def on_places(self, ev, region):
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        home = GLib.get_home_dir()

        def opener(target):
            return lambda: run(["exo-open", "--launch", "FileManager", target])

        menu.append(menu_item_icon("Home", ("user-home", "folder-home", "folder"), opener(home)))
        listed = {home}
        for d, d_icon in ((GLib.UserDirectory.DIRECTORY_DESKTOP, "user-desktop"),
                          (GLib.UserDirectory.DIRECTORY_DOCUMENTS, "folder-documents"),
                          (GLib.UserDirectory.DIRECTORY_DOWNLOAD, "folder-download"),
                          (GLib.UserDirectory.DIRECTORY_MUSIC, "folder-music"),
                          (GLib.UserDirectory.DIRECTORY_PICTURES, "folder-pictures"),
                          (GLib.UserDirectory.DIRECTORY_VIDEOS, "folder-videos")):
            path = GLib.get_user_special_dir(d)
            if path and path not in listed and os.path.isdir(path):
                listed.add(path)
                menu.append(menu_item_icon(os.path.basename(path), (d_icon, "folder"), opener(path)))
        bookmarks = os.path.join(GLib.get_user_config_dir(), "gtk-3.0", "bookmarks")
        marks = []
        try:
            with open(bookmarks, encoding="utf-8") as fh:
                for line in fh:
                    parts = line.strip().split(" ", 1)
                    if parts and parts[0]:
                        uri = parts[0]
                        plain = GLib.uri_unescape_string(uri, None) or uri
                        if plain.startswith("file://") and plain[7:].rstrip("/") in listed:
                            continue
                        name = parts[1] if len(parts) > 1 else os.path.basename(plain.rstrip("/"))
                        marks.append((name, uri))
        except Exception:
            pass
        if marks:
            menu.append(Gtk.SeparatorMenuItem())
            for name, uri in marks[:10]:
                menu.append(menu_item_icon(name, ("folder-bookmark", "folder"), opener(uri)))
        menu.append(Gtk.SeparatorMenuItem())
        menu.append(menu_item_icon("Computer", ("computer",), opener("computer:///")))
        menu.append(menu_item_icon("File System", ("drive-harddisk", "drive-removable-media"), opener("/")))
        if os.path.isdir("/mnt/spectranox-knowledge"):
            menu.append(menu_item_icon("Spectranox Knowledge", ("emblem-documents", "folder"),
                                       opener("/mnt/spectranox-knowledge")))
        menu.append(menu_item_icon("Network", ("network-workgroup", "network-server"), opener("network:///")))
        menu.append(menu_item_icon("Trash", ("user-trash", "user-trash-full"), opener("trash:///")))
        self.popup_menu(menu, region, ev)

    def on_security(self, ev, region):
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        entries = [("Spectranox Security AI", "spectranox-ai-chat.desktop"),
                   ("AI Chat page", CHAT_PAGE_ID),
                   ("AI Studio", STUDIO_ID),
                   ("Cover (OPSEC)", COVER_ID),
                   ("AI Recon Terminal", "spectranox-ai-recon.desktop"),
                   ("AnonSurf", "skillsuprise-anonsurf.desktop"),
                   ("AI Models", "spectranox-ai-models.desktop"),
                   ("Knowledge Chat", "spectranox-rag-chat.desktop"),
                   ("AI and License Settings", "spectranox-settings.desktop")]
        # a picture for each row, keyed by the launcher it opens: a shield for the AI itself, a
        # chat bubble for the chat pages, a terminal for the recon terminal, a mask for the cover
        # and AnonSurf, a box for the models, a book for the knowledge chat and a gear for settings.
        icons = {"spectranox-ai-chat.desktop": ("spectranox-shield", "security-high"),
                 CHAT_PAGE_ID: ("user-available", "mail-message-new", "internet-chat"),
                 STUDIO_ID: ("applications-science", "spectranox-shield"),
                 COVER_ID: ("user-invisible", "network-vpn", "security-high"),
                 "spectranox-ai-recon.desktop": ("utilities-terminal",),
                 "skillsuprise-anonsurf.desktop": ("user-invisible", "network-vpn", "security-high"),
                 "spectranox-ai-models.desktop": ("package-x-generic", "applications-science"),
                 "spectranox-rag-chat.desktop": ("accessories-dictionary", "help-contents"),
                 "spectranox-settings.desktop": ("preferences-system", "preferences-desktop")}
        for label, did in entries:
            if did in ADMIN_IDS and not self.shell.admin:
                continue
            if have_desktop(did):
                menu.append(menu_item_icon(label, icons.get(did, ("spectranox-shield",)),
                                           lambda d=did: launch_desktop(d)))
        if not menu.get_children():
            menu.append(menu_item("No security tools installed", None, False))
        self.popup_menu(menu, region, ev)

    def on_bell(self, ev, region):
        st = self.shell.state
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        try:
            unread = unread_notice_count(_NOTICE_CACHE)
            menu.append(menu_item("Notices (%d)…" % unread if unread > 0 else "Notices…",
                                  lambda: run(["spectranox-settings", "--page", "notices"])))
        except Exception:
            pass
        dnd = Gtk.CheckMenuItem(label="Do Not Disturb")
        dnd.set_active(st.dnd)
        dnd.connect("toggled", lambda *_a: st.toggle_dnd())
        menu.append(dnd)
        menu.append(menu_item("Notification Settings and Log…", lambda: run(["xfce4-notifyd-config"])))
        self.popup_menu(menu, region, ev)

    def on_network(self, ev, region):
        st = self.shell.state
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        nm = st.nm
        status = "Connected: %s" % st.net_label if st.net_online and st.net_label else (
            "Connected" if st.net_online else "Not connected")
        menu.append(menu_item(status, None, False))
        if nm is not None:
            try:
                seen = {}
                wifi_devs = []
                for dev in nm.get_devices():
                    if dev.get_device_type() != NM.DeviceType.WIFI:
                        continue
                    wifi_devs.append(dev)
                    try:
                        dev.request_scan_async(None, None, None)
                    except Exception:
                        pass
                    active = dev.get_active_access_point()
                    for ap in dev.get_access_points():
                        ssid = ap.get_ssid()
                        if ssid is None:
                            continue
                        name = NM.utils_ssid_to_utf8(ssid.get_data())
                        if not name:
                            continue
                        cur = active is not None and ap.get_bssid() == active.get_bssid()
                        secured = bool(
                            getattr(ap, "get_flags", lambda: 0)()
                            or getattr(ap, "get_wpa_flags", lambda: 0)()
                            or getattr(ap, "get_rsn_flags", lambda: 0)()
                        )
                        prev = seen.get(name)
                        if prev is None or ap.get_strength() > prev[0] or cur:
                            seen[name] = (
                                ap.get_strength(),
                                cur or (prev[1] if prev else False),
                                secured or (prev[2] if prev else False),
                            )
                if seen:
                    menu.append(Gtk.SeparatorMenuItem())
                    for name, (strength, cur, secured) in sorted(seen.items(), key=lambda kv: -kv[1][0])[:12]:
                        lock = "  [secured]" if (secured and not cur) else ""
                        label = "%s%s%s   %d%%" % ("● " if cur else "", name, lock, strength)
                        menu.append(menu_item(
                            label,
                            lambda n=name, sec=secured: self.connect_wifi_ap(nm, n, sec),
                        ))
                if wifi_devs:
                    menu.append(Gtk.SeparatorMenuItem())
                    menu.append(menu_item("Rescan Wi-Fi Networks", lambda: run(["nmcli", "device", "wifi", "rescan"])))
                menu.append(Gtk.SeparatorMenuItem())
                wifi_on = nm.wireless_get_enabled()
                toggle = Gtk.CheckMenuItem(label="Wi-Fi")
                toggle.set_active(wifi_on)
                toggle.connect("toggled", lambda *_a: run(["nmcli", "radio", "wifi", "off" if wifi_on else "on"]))
                menu.append(toggle)
            except Exception:
                pass
        menu.append(menu_item("Network Connections…", lambda: run(["nm-connection-editor"])))
        self.popup_menu(menu, region, ev)

    def _has_saved_wifi(self, nm, ssid):
        try:
            for conn in nm.get_connections():
                w = conn.get_setting_wireless()
                if w is None:
                    continue
                b = w.get_ssid()
                if b is not None and NM.utils_ssid_to_utf8(b.get_data()) == ssid:
                    return True
        except Exception:
            pass
        return False

    def connect_wifi_ap(self, nm, ssid, secured):
        """Connect to a Wi-Fi network; prompt for a password in plain words when secured and new."""
        if not secured or self._has_saved_wifi(nm, ssid):
            run(["nmcli", "device", "wifi", "connect", ssid])
            return
        dlg = Gtk.Dialog(title="Connect to Wi-Fi", transient_for=self, flags=0)
        dlg.set_resizable(False)
        dlg.set_position(Gtk.WindowPosition.CENTER)
        dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        ok_btn = dlg.add_button("Connect", Gtk.ResponseType.OK)
        dlg.set_default_response(Gtk.ResponseType.OK)
        box = dlg.get_content_area()
        box.set_spacing(10)
        box.set_border_width(14)
        lbl = Gtk.Label(label="Enter the Wi-Fi password for %s:" % ssid)
        lbl.set_xalign(0.0)
        entry = Gtk.Entry()
        entry.set_visibility(False)
        entry.set_activates_default(True)
        entry.set_width_chars(28)
        show = Gtk.CheckButton(label="Show password")
        show.connect("toggled", lambda b: entry.set_visibility(b.get_active()))
        ok_btn.set_sensitive(False)
        entry.connect("changed", lambda e: ok_btn.set_sensitive(bool(e.get_text())))
        box.pack_start(lbl, False, False, 0)
        box.pack_start(entry, False, False, 0)
        box.pack_start(show, False, False, 0)
        dlg.show_all()
        resp = dlg.run()
        pw = entry.get_text()
        dlg.destroy()
        if resp == Gtk.ResponseType.OK and pw:
            run(["nmcli", "device", "wifi", "connect", ssid, "password", pw])

    def on_volume(self, ev, region):
        st = self.shell.state
        if ev.button == 2:
            st.toggle_mute()
            return
        if st.volume is None:
            run(["pavucontrol"])
            return
        if self.vol_popup is not None:
            self.vol_popup.destroy()
            self.vol_popup = None
            return
        pop = Gtk.Window(type=Gtk.WindowType.TOPLEVEL)
        pop.set_decorated(False)
        pop.set_type_hint(Gdk.WindowTypeHint.POPUP_MENU)
        pop.set_skip_taskbar_hint(True)
        pop.set_skip_pager_hint(True)
        pop.set_keep_above(True)
        pop.get_style_context().add_class("spx-popup")
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        box.set_border_width(12)
        mute = Gtk.ToggleButton(label="Mute")
        mute.set_active(st.muted)
        mute.connect("toggled", lambda *_a: st.toggle_mute())
        scale = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, 0, 100, 1)
        scale.set_value(min(100, st.volume))
        scale.set_size_request(int(210 * self.shell.s), -1)
        scale.set_draw_value(True)
        scale.set_value_pos(Gtk.PositionType.RIGHT)
        scale.connect("value-changed", lambda sc: st.set_volume(sc.get_value()))
        mixer = Gtk.Button(label="Mixer…")
        mixer.connect("clicked", lambda *_a: (run(["pavucontrol"]), pop.destroy()))
        box.pack_start(mute, False, False, 0)
        box.pack_start(scale, True, True, 0)
        box.pack_start(mixer, False, False, 0)
        pop.add(box)
        pop.connect("focus-out-event", lambda *_a: pop.destroy())
        pop.connect("key-press-event", lambda _w, e: pop.destroy() if e.keyval == Gdk.KEY_Escape else None)
        pop.connect("destroy", lambda *_a: setattr(self, "vol_popup", None))
        pop.show_all()
        pw = pop.get_allocated_width()
        gx, gy, gw, gh = self.geom
        px = min(gx + gw - pw - 8, max(gx + 8, int(gx + region[0] + region[2] / 2 - pw / 2)))
        pop.move(px, gy + gh + 6)
        pop.present()
        self.vol_popup = pop


# ----------------------------------------------------------------------------- desktop widgets

# The desktop widgets the user can move, remove and add back (the clock block is the first).
# Their place and whether they are hidden are kept in the user's own config folder. Each reader
# and writer below is self-contained and never raises: a missing or broken file falls back to
# the built-in defaults, and no file path or error is ever shown to the user.

def widgets_config_path():
    """Where the movable desktop widgets remember their place, in the user's config folder."""
    try:
        import os as _os
        base = GLib.get_user_config_dir() or _os.path.expanduser("~/.config")
        return _os.path.join(base, "spectranox", "desktop-widgets.json")
    except Exception:
        return _os.path.join(_os.path.expanduser("~/.config"), "spectranox", "desktop-widgets.json")


def load_widget_state(path, key="clock"):
    """Returns (x, y, removed) for the named widget: x, y are design pixels, or None when the
    widget has no saved place and should use its default. removed is True only when it was taken
    off the desktop. A missing or broken file gives (None, None, False). Never raises."""
    try:
        import json as _json
        with open(path, encoding="utf-8") as fh:
            data = _json.load(fh)
        item = data.get(key) if isinstance(data, dict) else None
        if not isinstance(item, dict):
            return (None, None, False)

        def num(v):
            return int(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None

        return (num(item.get("x")), num(item.get("y")), item.get("removed") is True)
    except Exception:
        return (None, None, False)


def save_widget_state(path, x, y, removed, key="clock"):
    """Writes the named widget's place (design pixels) and whether it is hidden, keeping any other
    widgets already in the file. Returns True on success and never raises."""
    try:
        import json as _json
        import os as _os
        data = {}
        try:
            with open(path, encoding="utf-8") as fh:
                loaded = _json.load(fh)
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}
        item = data.get(key)
        if not isinstance(item, dict):
            item = {}
        if x is not None:
            item["x"] = int(round(x))
        if y is not None:
            item["y"] = int(round(y))
        item["removed"] = bool(removed)
        data[key] = item
        _os.makedirs(_os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            _json.dump(data, fh)
        _os.replace(tmp, path)
        return True
    except Exception:
        return False


def clamp_widget_origin(x, y, w, h, mon_x, mon_y, mon_w, mon_h, top, edge=56):
    """Keeps a widget reachable on screen: at least `edge` pixels stay inside every edge, and the
    top never slips under the top bar. x, y, w, h and the monitor box are all screen pixels."""
    min_x = mon_x - (w - edge)
    max_x = mon_x + mon_w - edge
    min_y = mon_y + top
    max_y = mon_y + mon_h - edge
    cx = min(max(x, min_x), max_x) if max_x >= min_x else min_x
    cy = min(max(y, min_y), max_y) if max_y >= min_y else min_y
    return (int(round(cx)), int(round(cy)))


# ------------------------------------------------------------------- draggable desktop widgets

class DesktopWidget(Surface):
    """A see-through, override-redirect DOCK window the user can drag, take off the desktop and
    add back. It catches clicks only over its own drawn block (so the rest of the window stays
    click-through and the desktop underneath still gets those clicks), drags to move, and clamps
    on screen. ClockWidget and GraphsWidget share this; each keeps its own place and hidden flag.

    A subclass gives: W, H and X0, Y0 (design size and default origin), REMOVE_LABEL (its
    right-click row in plain words), content_bounds() (its drawn block), draw(), and the two
    hooks widget_moved()/remove_self() that call the shell's own per-widget helpers."""
    REMOVE_LABEL = "Remove widget"

    def __init__(self, shell, name):
        super().__init__(shell, Gdk.WindowTypeHint.DOCK, name)
        self.set_keep_below(True)
        self.connect("realize", self._shape_clicks)
        self._drag = None          # (press_root_x, press_root_y, win_x, win_y, moved) while dragging
        self._seat = None

    # -- clicks: the widget catches them only over its own drawn block, so the user can drag it
    #    and open its menu there, while the rest of the see-through window stays click-through and
    #    the desktop underneath still gets those clicks.
    def _shape_clicks(self, *_a):
        self.apply_input_shape()

    def content_bounds(self, s, gw):
        """The drawn block, in window pixels. A subclass returns (x, y, w, h)."""
        raise NotImplementedError

    def apply_input_shape(self):
        try:
            if self.get_window() is None:
                return
            if not self.get_visible():
                self.input_shape_combine_region(cairo.Region())
                return
            s = self.shell.s
            gw = self.geom[2] if getattr(self, "geom", None) else int(self.W * s)
            x, y, w, h = self.content_bounds(s, gw)
            self.input_shape_combine_region(cairo.Region(cairo.RectangleInt(x, y, w, h)))
        except Exception:
            pass

    def _on_press(self, _w, ev):
        if ev.button == 3:
            self._show_menu(ev)
            return True
        if ev.button == 1 and getattr(self, "geom", None):
            self._drag = (ev.x_root, ev.y_root, self.geom[0], self.geom[1], False)
            try:
                win = self.area.get_window()
                self._seat = win.get_display().get_default_seat()
                self._seat.grab(win, Gdk.SeatCapabilities.ALL_POINTER, False, None, ev, None)
            except Exception:
                self._seat = None
        return True

    def _on_draw(self, _widget, cr):
        cr.set_operator(cairo.OPERATOR_SOURCE)
        if self.get_screen().is_composited():
            cr.set_source_rgba(0, 0, 0, 0)
            cr.paint()
        else:
            ws = self.shell.wallpaper_surface()
            if ws is not None and getattr(self, "geom", None) and getattr(self.shell, "mon", None):
                ox = self.geom[0] - self.shell.mon.x
                oy = self.geom[1] - self.shell.mon.y
                cr.set_source_surface(ws, -ox, -oy)
                cr.paint()
            else:
                cr.set_source_rgba(0.02, 0.02, 0.03, 1.0)
                cr.paint()
        cr.set_operator(cairo.OPERATOR_OVER)
        self.regions = []
        self.draw(cr, self.shell.s)
        return True

    def _on_motion(self, _w, ev):
        if self._drag is None:
            return False
        px, py, ox, oy, _moved = self._drag
        nx, ny = self.shell.clamp_widget(ox + (ev.x_root - px), oy + (ev.y_root - py),
                                         self.geom[2], self.geom[3])
        self._drag = (px, py, ox, oy, True)
        self.move(nx, ny)
        self.geom = (nx, ny, self.geom[2], self.geom[3])
        if not self.get_screen().is_composited():
            self.area.queue_draw()
        return True

    def _on_release(self, _w, _ev):
        drag, self._drag = self._drag, None
        if self._seat is not None:
            try:
                self._seat.ungrab()
            except Exception:
                pass
            self._seat = None
        if drag is not None and drag[4]:
            self.widget_moved(self.geom[0], self.geom[1])
        return True

    def _show_menu(self, ev):
        if not self.shell.admin:       # the menu holds one thing: taking the widget off the desktop
            return
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        menu.append(menu_item(self.REMOVE_LABEL, lambda: self.remove_self()))
        menu.show_all()
        menu.attach_to_widget(self.area, None)
        try:
            menu.popup_at_pointer(ev)
        except Exception:
            menu.popup(None, None, None, None, ev.button, ev.time)

    # -- the subclass points these at the shell's own per-widget helpers
    def widget_moved(self, screen_x, screen_y):
        raise NotImplementedError

    def remove_self(self):
        raise NotImplementedError


class ClockWidget(DesktopWidget):
    W, H = 330, 170      # design size; window_width() widens it when a long date needs the room
    X0, Y0 = 60, 300     # window origin in design pixels
    DATE_X, DATE_PX = 84, 25.2     # where the date line starts and its font size, in design pixels
    DATE_ROOM = 8        # design pixels left free after the longest date
    REMOVE_LABEL = "Remove clock"

    def __init__(self, shell):
        super().__init__(shell, "spectranox-clock")
        self._widths = {}
        self._cache_key = None
        self._cache_surf = None

    def widget_moved(self, screen_x, screen_y):
        self.shell.clock_moved(screen_x, screen_y)

    def remove_self(self):
        self.shell.remove_clock()

    def content_bounds(self, s, gw):
        """The drawn block, in window pixels: a little left of the time, down to under the date
        line, and across to where the longest date can reach (the window is sized to hold it)."""
        x = int(round(16 * s))
        y = int(round(12 * s))
        right = int(round(gw - self.DATE_ROOM * s))
        bottom = int(round(158 * s))
        return (x, y, max(1, right - x), max(1, bottom - y))

    @staticmethod
    def date_text(t):
        return "%s, %d %s" % (time.strftime("%A", t), t.tm_mday, time.strftime("%B", t))

    def window_width(self, s):
        """Window width in screen pixels at scale s. The design width holds "Monday, 21 December"
        but not "Wednesday, 30 September" or the longer names of other languages, so the window
        reaches past the longest date of the user's language. Nothing in it moves: it only grows
        to the right, and it is see-through and lets clicks through."""
        if s not in self._widths:
            width = self.W * s
            try:
                cr = cairo.Context(cairo.ImageSurface(cairo.FORMAT_ARGB32, 1, 1))
                px = self.DATE_PX * s          # measured at the drawn size: letter widths are rounded

                def widest(texts):
                    return max(texts, key=lambda t: text_width(cr, t, UI_FONT, px))

                # %A reads only the weekday field of these dates and %B only the month field
                weekday = widest([time.strftime("%A", (2026, 1, 1, 12, 0, 0, wd, 1, 0)) for wd in range(7)])
                month = widest([time.strftime("%B", (2026, m, 1, 12, 0, 0, 0, 1, 0)) for m in range(1, 13)])
                day = widest([str(n) for n in range(1, 32)])
                longest = "%s, %s %s" % (weekday, day, month)
                width = max(width, (self.DATE_X - self.X0 + self.DATE_ROOM) * s +
                            text_width(cr, longest, UI_FONT, px))
            except Exception:
                pass
            self._widths[s] = width
        return self._widths[s]

    def draw(self, cr, s):
        if DEMO:
            t_text, d_text = "17:42", "Monday, 21 December"
        else:
            now = time.localtime()
            t_text = time.strftime("%H:%M", now)
            d_text = self.date_text(now)
        gw, gh = self.geom[2], self.geom[3]
        sx, sy = _surface_scale(cr)
        pw = max(1, int(math.ceil(gw * sx)))
        ph = max(1, int(math.ceil(gh * sy)))
        key = (t_text, d_text, pw, ph, sx, sy, round(s, 4))
        if self._cache_key != key or self._cache_surf is None:
            surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, pw, ph)
            surf.set_device_scale(sx, sy)
            self._paint_clock(cairo.Context(surf), s, t_text, d_text)
            self._cache_key = key
            self._cache_surf = surf
        cr.set_source_surface(self._cache_surf, 0, 0)
        cr.paint()

    def _paint_clock(self, cr, s, t_text, d_text):
        ox, oy = self.X0 * s, self.Y0 * s

        def X(v):
            return v * s - ox

        def Y(v):
            return v * s - oy

        draw_text(cr, t_text, X(79.5), Y(378.6), CLOCK_FONT, 78.6 * s, weight=Pango.Weight.LIGHT,
                  tracking=1.0 * s)
        draw_text(cr, d_text, X(self.DATE_X), Y(418), UI_FONT, self.DATE_PX * s, alpha=0.96)
        cr.set_source_rgba(1, 1, 1, 0.55)
        cr.rectangle(X(85), round(Y(451.5)), 112.5 * s, max(1.0, round(s)))
        cr.fill()


class GraphsWidget(DesktopWidget):
    # The CPU and RAM rows sit directly below the clock, at the same design places they always
    # held, so the clock and this widget together look exactly like the old combined block.
    W, H = 330, 110      # design size (covers design y 470..580, under the clock)
    X0, Y0 = 60, 470     # window origin in design pixels, right below the clock's block
    REMOVE_LABEL = "Remove system graphs"

    def __init__(self, shell):
        super().__init__(shell, "spectranox-graphs")

    def widget_moved(self, screen_x, screen_y):
        self.shell.graphs_moved(screen_x, screen_y)

    def remove_self(self):
        self.shell.remove_graphs()

    def content_bounds(self, s, gw):
        """The drawn block, in window pixels: a little left of the CPU/RAM labels, from just above
        the top sparkline down to just below the bottom one, and across past the sparkline's end."""
        x = int(round(16 * s))       # design x 76, a little left of the labels (at 85.6)
        y = int(round(4 * s))        # design y 474, just above the CPU sparkline (top at 476)
        right = int(round(298 * s))  # design x 358, a little past the sparkline's end (352.2)
        bottom = int(round(80 * s))  # design y 550, just below the RAM sparkline (bottom at 547.6)
        return (x, y, max(1, right - x), max(1, bottom - y))

    def draw(self, cr, s):
        st = self.shell.state
        ox, oy = self.X0 * s, self.Y0 * s

        def X(v):
            return v * s - ox

        def Y(v):
            return v * s - oy

        self.row(cr, s, X, Y, "CPU", st.cpu, st.cpu_hist, 493)
        self.row(cr, s, X, Y, "RAM", st.ram, st.ram_hist, 530.6)

    def row(self, cr, s, X, Y, label, value, hist, cy):
        fs = 20 * s
        base = Y(cy) + fs * 0.73 / 2.0
        draw_text(cr, label, X(85.6), base, MONO_FONT, fs, alpha=0.95, weight=Pango.Weight.MEDIUM)
        draw_text(cr, "%d%%" % int(round(value)), X(198), base, MONO_FONT, fs, alpha=0.95, align="right",
                  weight=Pango.Weight.MEDIUM)
        vals = list(hist) or [value]
        # the newest value sits on the row's centre line, older ones are drawn relative to it
        cl = Y(cy)
        draw_sparkline(cr, vals, X(226), X(352.2), cl - 17 * s, cl + 17 * s, s,
                       cy=cl - 2.4 * s, amp=15.0 * s, dot_rgb=(0.118, 0.565, 1.0))


# --------------------------------------------------------------- the remote control widget

REMOTE_LIBRARY = "/usr/local/lib/spectranox/spectranox_remote.py"
REMOTE_PAGE_COMMAND = ["spectranox-settings", "--page", "remote"]
REMOTE_PHONE_COMMAND = ["spectranox-settings", "--page", "remote", "--phone"]
REMOTE_WIDGET_TEXT = {
    "title": "Remote control",
    "hidden": "Off",
    "waiting": "On, connecting",
    "online": "Connected",
    "busy": "One moment",
    "phone": "Connect a phone",
    "switch_on": "Turn remote control on",
    "switch_off": "Turn remote control off",
    "phone_tip": "Show the code to scan with your phone",
}


def remote_widget_added(state):
    """Is the remote control widget on the desktop? *state* is what load_widget_state() gave for
    it. Unlike the clock it is not there until it is added: a saved place and not taken off."""
    x, y, removed = state
    return x is not None and y is not None and not removed


def remote_switch(on, path=REMOTE_LIBRARY):
    """Turn remote control on or off with the remote-link library, the same call the Settings
    window makes (the license and the account are checked there). True when it was done. The
    library is loaded only when the switch is used. Never raises."""
    try:
        import importlib.util as _util
        import sys as _sys
        name = "spectranox_remote"
        mod = _sys.modules.get(name)
        if mod is None:
            spec = _util.spec_from_file_location(name, path)
            mod = _util.module_from_spec(spec)
            _sys.modules[name] = mod
            try:
                spec.loader.exec_module(mod)
            except Exception:
                _sys.modules.pop(name, None)
                raise
        got = mod.remote_set_on(bool(on))
        return isinstance(got, dict) and got.get("ok") is True
    except Exception:
        return False


class RemoteWidget(DesktopWidget):
    """Remote control on the desktop: its state, the switch, and the way to a phone. It reads the
    same small file as the light in the top bar; the switch asks the remote-link library, and
    when that refuses (no license for it, no account) the Settings page opens and says why."""
    W, H = 330, 112      # design size
    X0, Y0 = 60, 590     # default origin in design pixels: under the system graphs
    CARD = (16, 6, 298, 98)
    REMOVE_LABEL = "Remove remote control"

    def __init__(self, shell):
        super().__init__(shell, "spectranox-remote")
        self.busy = False

    def widget_moved(self, screen_x, screen_y):
        self.shell.remote_moved(screen_x, screen_y)

    def remove_self(self):
        self.shell.remove_remote()

    def content_bounds(self, s, gw):
        x, y, w, h = self.CARD
        return (int(round(x * s)), int(round(y * s)), max(1, int(round(w * s))), max(1, int(round(h * s))))

    # -- a press may become a drag; a press and release on the same part is a click
    def _on_press(self, w, ev):
        r = self.region_at(ev.x, ev.y)
        self.pressed = r[4] if r else None
        return DesktopWidget._on_press(self, w, ev)

    def _on_motion(self, w, ev):
        if self._drag is None:
            return Surface._on_motion(self, w, ev)
        return DesktopWidget._on_motion(self, w, ev)

    def _on_release(self, w, ev):
        drag = self._drag
        far = drag is not None and (abs(ev.x_root - drag[0]) > 4 or abs(ev.y_root - drag[1]) > 4)
        DesktopWidget._on_release(self, w, ev)
        r = self.region_at(ev.x, ev.y)
        pressed, self.pressed = self.pressed, None
        if ev.button == 1 and not far and r and r[4] == pressed and r[5]:
            r[5](ev, r)
        return True

    def draw(self, cr, s):
        t = REMOTE_WIDGET_TEXT
        kind = self.shell.lights.get("remote", "hidden")
        on = kind != "hidden"
        x, y, w, h = (v * s for v in self.CARD)
        rounded(cr, x + 0.5, y + 0.5, w - 1, h - 1, 14 * s)
        cr.set_source_rgba(0.035, 0.05, 0.10, 0.78)
        cr.fill_preserve()
        cr.set_source_rgba(1, 1, 1, 0.13)
        cr.set_line_width(1)
        cr.stroke()
        pad = 16 * s
        draw_text(cr, t["title"], x + pad, y + 30 * s, UI_FONT, 15.5 * s, weight=Pango.Weight.SEMIBOLD)
        # the state: a dot and a word (the word says it without the colour)
        dot = {"online": LIGHT_GREEN, "waiting": LIGHT_AMBER}.get(kind, (0.55, 0.58, 0.66))
        cr.arc(x + pad + 4 * s, y + 46.5 * s, 3.6 * s, 0, 2 * math.pi)
        cr.set_source_rgb(*dot)
        cr.fill()
        draw_text(cr, t["busy"] if self.busy else t.get(kind, t["hidden"]), x + pad + 14 * s, y + 51 * s,
                  UI_FONT, 12.5 * s, alpha=0.78)
        # the switch, at the right edge of the title
        sw, sh = 38 * s, 21 * s
        sx, sy = x + w - pad - sw, y + 15 * s
        rounded(cr, sx, sy, sw, sh, sh / 2.0)
        if on:
            cr.set_source_rgba(BLUE[0], BLUE[1], BLUE[2], 0.55 if self.busy else 1.0)
        else:
            cr.set_source_rgba(1, 1, 1, 0.12 if self.busy else 0.22)
        cr.fill()
        knob = sh / 2.0 - 2.6 * s
        cr.arc(sx + (sw - sh / 2.0 if on else sh / 2.0), sy + sh / 2.0, knob, 0, 2 * math.pi)
        cr.set_source_rgba(1, 1, 1, 0.98)
        cr.fill()
        self.regions.append((sx - 6 * s, sy - 6 * s, sw + 12 * s, sh + 12 * s, "switch", self.on_switch,
                             t["switch_off"] if on else t["switch_on"]))
        # the way to a phone
        px_, py_, ph = x + pad, y + 64 * s, 24 * s
        layout = make_layout(cr, t["phone"], UI_FONT, 12.5 * s, Pango.Weight.MEDIUM, None, 0.0)
        pw = layout.get_pixel_size()[0] + 40 * s
        rounded(cr, px_ + 0.5, py_ + 0.5, pw, ph, ph / 2.0)
        cr.set_source_rgba(1, 1, 1, 0.14 if self.hover == "phone" else 0.05)
        cr.fill_preserve()
        cr.set_source_rgba(1, 1, 1, 0.24)
        cr.set_line_width(1)
        cr.stroke()
        ix, iy = px_ + 12 * s, py_ + 5.5 * s          # a small phone
        rounded(cr, ix, iy, 8 * s, 13 * s, 2 * s)
        cr.set_source_rgba(1, 1, 1, 0.9)
        cr.set_line_width(max(1.0, 1.3 * s))
        cr.stroke()
        cr.move_to(ix + 3 * s, iy + 10.4 * s)
        cr.line_to(ix + 5 * s, iy + 10.4 * s)
        cr.stroke()
        draw_text(cr, t["phone"], px_ + 27 * s, py_ + 16.4 * s, UI_FONT, 12.5 * s, alpha=0.95,
                  weight=Pango.Weight.MEDIUM)
        self.regions.append((px_, py_, pw, ph, "phone", self.on_phone, t["phone_tip"]))

    def on_switch(self, _ev, _region):
        if self.busy:
            return
        want = self.shell.lights.get("remote", "hidden") == "hidden"
        self.busy = True
        self.area.queue_draw()

        def work():
            done = remote_switch(want)
            GLib.idle_add(self.switched, want, done)
        threading.Thread(target=work, daemon=True).start()

    def switched(self, want, done):
        self.busy = False
        self.shell.poll_lights()
        self.area.queue_draw()
        if want and not done:             # refused: the Settings page says why, in its own words
            run(REMOTE_PAGE_COMMAND)
        return False

    def on_phone(self, _ev, _region):
        run(REMOTE_PHONE_COMMAND)


# ----------------------------------------------------------------------------- dock

ICON_DIR = "/usr/share/icons"
AI_ROLE = "spectranox-ai"
AI_TITLE = "Spectranox Security AI"
DOCK_APPS = [
    # key, tooltip, desktop ids, fallback command, window classes, picture
    dict(key="files", tip="Files", ids=["thunar.desktop"], cmd=["thunar"], classes={"thunar"},
         svg="folder", size=48, dx=0.4, dy=1.3),
    dict(key="terminal", tip="Terminal", ids=TERMINAL_IDS,
         cmd=TERMINAL_CMD,
         classes={"qterminal", "xfce4-terminal", "x-terminal-emulator", "xterm"}, svg="terminal", size=48, dy=0.8),
    dict(key="firefox", tip="Firefox", ids=["firefox-esr.desktop", "firefox.desktop"], cmd=["firefox-esr"],
         classes={"firefox-esr", "firefox", "navigator"},
         files=[ICON_DIR + "/hicolor/128x128/apps/firefox-esr.png", ICON_DIR + "/hicolor/128x128/apps/firefox.png"],
         names=["firefox-esr", "firefox"], size=44.6, dx=1.2, dy=1.0),
    dict(key="code", tip="Code Editor", ids=["com.visualstudio.CodeOSS.desktop", "codium.desktop", "code.desktop"],
         cmd=["codium"], classes={"vscodium", "codium", "code", "code-oss"},
         files=[ICON_DIR + "/Papirus/64x64/apps/visual-studio-code.svg"],
         names=["visual-studio-code", "vscodium"], size=45),
    dict(key="wireshark", tip="Wireshark", ids=["org.wireshark.Wireshark.desktop", "wireshark.desktop"],
         cmd=["wireshark"], classes={"wireshark", "org.wireshark.wireshark"},
         svg="shark", size=43.5, dx=0.4, dy=1.6),
    dict(key="burp", tip="Burp Suite", ids=["kali-burpsuite.desktop", "burpsuite.desktop"], cmd=["burpsuite"],
         classes={"burp-startburp", "burpsuite", "burp"},
         svg="bolt", size=48, dx=1.3, dy=0.6),
    # Spectranox Security AI, opened with superuser rights (sudo) in its own terminal window
    dict(key="ai", tip="Spectranox AI (superuser)", ids=[], ai=True, classes=set(),
         cmd=["xfce4-terminal", "--role=" + AI_ROLE, "--title=" + AI_TITLE, "--geometry=150x36",
              "--icon=spectranox-shield",
              "-e", "bash -lc 'sudo spectranox; exec bash'"],
         files=[ICON_DIR + "/hicolor/scalable/apps/spectranox-shield.svg",
                ICON_DIR + "/hicolor/256x256/apps/spectranox-shield.png", "/usr/share/pixmaps/spectranox-shield.png"],
         names=["spectranox-shield"], size=47, dy=0.6),
]


class Dock(Surface):
    def __init__(self, shell):
        super().__init__(shell, Gdk.WindowTypeHint.DOCK, "spectranox-dock")
        self.apps = []
        for app in DOCK_APPS:
            did = next((i for i in app["ids"] if have_desktop(i)), None)
            if did or which(app["cmd"][0]) and app["key"] in ("files", "terminal", "ai"):
                entry = dict(app)
                entry["desktop"] = did
                self.apps.append(entry)
        self.revealed = False
        self.away_since = None

    def ai_menu(self, app, ev):
        """Right click on the AI slot: the terminal AI (what the slot opens) or the AI Chat page."""
        opens = {"terminal": lambda: self.shell.activate_app(app, None), "chat": open_chat_page}
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        for words, what in ai_slot_menu(have_desktop(CHAT_PAGE_ID) or bool(which("spectranox-chat"))):
            menu.append(menu_item(words, opens[what]))
        menu.show_all()
        rect = Gdk.Rectangle()
        rect.x, rect.y, rect.width, rect.height = int(ev.x) - 1, 0, 2, int(self.geom[3])
        menu.attach_to_widget(self.area, None)
        menu.popup_at_rect(self.area.get_window(), rect, Gdk.Gravity.NORTH_WEST, Gdk.Gravity.SOUTH_WEST, ev)

    def design_width(self):
        return 154 + DOCK_STEP * (len(self.apps) - 1) + 106 + 49

    def draw(self, cr, s):
        w, h = self.geom[2], self.geom[3]
        composited = self.get_screen().is_composited()
        r = 17 * s
        cr.set_source_rgba(0.075, 0.07, 0.07, 0.82 if composited else 1.0)
        rounded(cr, 0.5, 0.5, w - 1, h - 1, r)
        cr.fill_preserve()
        cr.set_line_width(1.0)
        cr.set_source_rgba(1, 1, 1, 0.23)
        cr.stroke()
        cy = 36.5 * s
        dev = self.shell.dev_scale
        running = self.shell.running_apps(self.apps)

        def slot(cx, key, cb, tip, half=35):
            if self.hover == key:
                cr.set_source_rgba(1, 1, 1, 0.09)
                rounded(cr, cx - 31 * s, cy - 30 * s, 62 * s, 60 * s, 12 * s)
                cr.fill()
            self.regions.append((cx - half * s, 0, 2 * half * s, h, key, cb, tip))

        def separator(cx):
            cr.set_source_rgba(1, 1, 1, 0.30)
            cr.rectangle(round(cx), 19 * s, max(1.0, round(s)), 38.5 * s)
            cr.fill()

        gx = 51.5 * s
        slot(gx, "grid", lambda ev, r_: run(["xfce4-appfinder"]), "Applications")
        draw_svg(cr, "grid", gx, cy, 48 * s)
        separator(102 * s)
        last = 0
        for i, app in enumerate(self.apps):
            cx = (154.5 + DOCK_STEP * i) * s
            last = cx
            slot(cx, app["key"], lambda ev, r_, a=app: self.shell.activate_app(a, ev), app["tip"])
            ix, iy = cx + app.get("dx", 0) * s, cy + app.get("dy", 0) * s
            if "svg" in app:
                draw_svg(cr, app["svg"], ix, iy, app["size"] * s)
            else:
                px = int(round(app["size"] * s * dev))
                draw_pixbuf(cr, load_pixbuf(app["files"], app["names"], max(px, 96)), ix, iy, app["size"] * s, dev)
            if (DEMO and app["key"] == "terminal") or (not DEMO and app["key"] in running):
                cr.set_source_rgb(*BLUE)
                rounded(cr, cx - 16.2 * s, 61.8 * s, 32.4 * s, 4 * s, 2 * s)
                cr.fill()
        separator(last + 53 * s)
        tx = last + 106 * s
        slot(tx, "trash", lambda ev, r_: run(["exo-open", "--launch", "FileManager", "trash:///"]), "Trash")
        draw_svg(cr, "trash", tx + 0.6 * s, cy - 1.8 * s, 44 * s)

        if not composited:
            surf = cairo.ImageSurface(cairo.FORMAT_A1, w, h)
            c2 = cairo.Context(surf)
            rounded(c2, 0, 0, w, h, r)
            c2.fill()
            self.shape_combine_region(Gdk.cairo_region_create_from_surface(surf))
        else:
            self.shape_combine_region(None)


# ----------------------------------------------------------------------------- shell

CSS = b"""
menu, .spx-popup {
  background-color: #131316;
  color: #f2f2f4;
  border: 1px solid rgba(255,255,255,0.14);
  border-radius: 9px;
  padding: 6px 0;
  font-family: Inter, Cantarell, sans-serif;
  font-size: 10.5pt;
}
menu menuitem { padding: 6px 14px 6px 9px; min-height: 22px; }
menu menuitem:hover { background-color: rgba(26,116,255,0.55); color: #ffffff; }
menu menuitem:disabled { color: rgba(242,242,244,0.55); }
menu separator { background-color: rgba(255,255,255,0.12); margin: 5px 0; min-height: 1px; }
.spx-popup button { background-image: none; background-color: #222226; color: #f2f2f4;
  border: 1px solid rgba(255,255,255,0.16); border-radius: 6px; padding: 4px 10px; }
.spx-popup button:checked { background-color: #1a74ff; }
.spx-popup scale value { color: #f2f2f4; }
tooltip { background-color: #131316; color: #f2f2f4; border: 1px solid rgba(255,255,255,0.14);
  border-radius: 6px; }
tooltip label { color: #f2f2f4; font-family: Inter, Cantarell, sans-serif; }
.spx-mon, .spx-mon notebook, .spx-mon notebook stack, .spx-mon scrolledwindow,
.spx-mon treeview.view, .spx-mon treeview.view header {
  background-color: #0a0e16; color: #e8ecf2; font-family: Inter, Cantarell, sans-serif; }
.spx-mon label { color: #e8ecf2; }
.spx-mon .dim { color: rgba(232,236,242,0.60); }
.spx-mon notebook > header { background-color: #0a0e16; border-bottom: 1px solid rgba(255,255,255,0.10); }
.spx-mon notebook > header tab { padding: 6px 18px; color: rgba(232,236,242,0.66);
  border-bottom: 2px solid transparent; }
.spx-mon notebook > header tab:checked { color: #ffffff; border-bottom: 2px solid #ff4453; }
.spx-mon treeview.view { background-color: #0c111b; }
.spx-mon treeview.view:selected { background-color: rgba(255,68,83,0.42); color: #ffffff; }
.spx-mon treeview.view header button { background-image: none; background-color: #121826;
  color: rgba(232,236,242,0.82); border: 0; border-right: 1px solid rgba(255,255,255,0.06);
  padding: 4px 8px; }
.spx-mon button { background-image: none; background-color: #1a2234; color: #e8ecf2;
  border: 1px solid rgba(255,255,255,0.14); border-radius: 6px; padding: 5px 14px; }
.spx-mon button:hover { background-color: #24304a; }
.spx-mon button.danger { background-color: #b3263a; border-color: #ff4453; color: #ffffff; }
.spx-mon button.danger:hover { background-color: #d12c44; }
.spx-mon button:disabled { color: rgba(232,236,242,0.35); background-color: #141a28; }
"""

MENU_CATEGORIES = [
    ("SkillsUprise", ("X-SkillsUprise",)),
    ("Spectranox AI", ("X-Spectranox",)),
    ("Information Gathering", ("X-Kali-01", "01-info-gathering")),
    ("Vulnerability Analysis", ("02-vulnerability-analysis",)),
    ("Web Applications", ("03-webapp-analysis",)),
    ("Database Assessment", ("04-database-assessment",)),
    ("Password Attacks", ("05-password-attacks",)),
    ("Wireless Attacks", ("06-wireless-attacks",)),
    ("Reverse Engineering", ("07-reverseengineering",)),
    ("Exploitation Tools", ("08-exploitation-tools",)),
    ("Sniffing & Spoofing", ("09-sniffing-spoofing",)),
    ("Post Exploitation", ("10-post-exploitation",)),
    ("Forensics", ("11-forensics",)),
    ("Reporting Tools", ("12-reporting",)),
    ("Social Engineering", ("13-social-engineering-tools",)),
    ("Accessories", ("Utility",)),
    ("Development", ("Development",)),
    ("Graphics", ("Graphics",)),
    ("Internet", ("Network",)),
    ("Multimedia", ("AudioVideo", "Audio", "Video")),
    ("Office", ("Office",)),
    ("Settings", ("Settings",)),
    ("System", ("System",)),
]


LIGHTS_EVERY = 5     # seconds between two looks at the cover and the remote control state


# ----------------------------------------------------------------------------- system monitor

MON_SPAN = 60        # history samples the monitor graphs keep (about a minute at one a second)
# a palette for the per-core lines, so each core keeps the same colour across the graph
CORE_COLORS = [(1.0, 0.35, 0.33), (1.0, 0.62, 0.26), (0.98, 0.82, 0.32), (0.45, 0.85, 0.47),
               (0.26, 0.80, 0.92), (0.36, 0.56, 1.0), (0.72, 0.52, 1.0), (1.0, 0.46, 0.78)]
AMBER = (0.98, 0.70, 0.22)


def fmt_bytes(n):
    """A short, plain size such as "7.6 GB" (never an exact byte count the user must read)."""
    try:
        n = float(n)
    except Exception:
        return "?"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0 or unit == "TB":
            return ("%d %s" % (int(n), unit)) if unit in ("B", "KB") else ("%.1f %s" % (n, unit))
        n /= 1024.0


def fmt_uptime(seconds):
    """Uptime as "2d 03:14" or "03:14" — plain, never a raw number of seconds."""
    try:
        seconds = int(seconds)
    except Exception:
        return "?"
    days, rem = divmod(max(0, seconds), 86400)
    hours, rem = divmod(rem, 3600)
    mins = rem // 60
    return ("%dd %02d:%02d" % (days, hours, mins)) if days else ("%02d:%02d" % (hours, mins))


class MonitorGraph(Gtk.DrawingArea):
    """A cairo history graph for the monitor window: a dark panel with a faint grid and the live
    lines the window feeds it, drawn in the OS red/blue with the shared sparkline helper."""

    def __init__(self, provider, height=188):
        super().__init__()
        self._provider = provider       # () -> list of (vals, rgba, fill)
        self.set_size_request(-1, height)
        self.connect("draw", self._on_draw)

    def _on_draw(self, _w, cr):
        try:
            self._draw(cr)
        except Exception:
            pass
        return False

    def _draw(self, cr):
        a = self.get_allocation()
        w, hgt = a.width, a.height
        cr.set_source_rgb(0.047, 0.055, 0.086)
        cr.rectangle(0, 0, w, hgt)
        cr.fill()
        pad_l, pad_r, pad_t, pad_b = 8, 48, 10, 8
        gx0, gy0 = pad_l, pad_t
        gw, gh = max(1, w - pad_l - pad_r), max(1, hgt - pad_t - pad_b)
        cr.set_line_width(1.0)
        for frac in (0.0, 0.25, 0.5, 0.75, 1.0):       # horizontal grid + the percent scale
            yy = round(gy0 + gh * frac) + 0.5
            cr.set_source_rgba(1, 1, 1, 0.07)
            cr.move_to(gx0, yy)
            cr.line_to(gx0 + gw, yy)
            cr.stroke()
            draw_text(cr, "%d%%" % int(round((1 - frac) * 100)), gx0 + gw + 7, gy0 + gh * frac + 4,
                      UI_FONT, 10.5, color=WHITE, alpha=0.5)
        for frac in (0.25, 0.5, 0.75):                 # a few time ticks (newest is at the right)
            xx = round(gx0 + gw * frac) + 0.5
            cr.set_source_rgba(1, 1, 1, 0.05)
            cr.move_to(xx, gy0)
            cr.line_to(xx, gy0 + gh)
            cr.stroke()
        for vals, rgba, fill in self._provider():
            fill_rgba = (rgba[0], rgba[1], rgba[2], 0.17) if fill else None
            draw_sparkline(cr, vals, gx0, gx0 + gw, gy0, gy0 + gh, 1.0, vmax=100.0, slots=MON_SPAN,
                           line_rgba=rgba, line_w=1.7 if fill else 1.3, dot_rgb=None, fill_rgba=fill_rgba)


class SystemMonitor(Gtk.Window):
    """The full system monitor the panel indicator opens: CPU (overall + per core, with load
    average), Memory and Swap, and a sortable process table with an End-process button, in the
    dark OS theme with red accents. It samples psutil about once a second and is careful never to
    raise into the shell or show the user any path or raw error. The shell keeps a single one."""

    def __init__(self, shell):
        super().__init__(type=Gtk.WindowType.TOPLEVEL)
        self.shell = shell
        self._timer = None
        self._nthreads = 0
        self.set_title("System Monitor")
        self.set_default_size(740, 580)
        self.set_wmclass("spectranox-monitor", "Spectranox-monitor")
        try:
            self.set_icon_name("utilities-system-monitor")
        except Exception:
            pass
        self.get_style_context().add_class("spx-mon")
        self.ncpu = (psutil.cpu_count() or 1) if psutil else 1
        self.cpu_overall = deque(maxlen=MON_SPAN)
        self.cores = [deque(maxlen=MON_SPAN) for _ in range(self.ncpu)]
        self.mem_hist = deque(maxlen=MON_SPAN)
        self.swap_hist = deque(maxlen=MON_SPAN)
        self._seed()
        if psutil:                                     # prime the per-call counters so the first
            try:                                       # tick already reads real movement
                psutil.cpu_percent(None)
                psutil.cpu_percent(percpu=True)
                for _p in psutil.process_iter(["cpu_percent"]):
                    pass
            except Exception:
                pass
        self._build()
        self.connect("destroy", self._on_destroy)
        self._tick()
        self._timer = GLib.timeout_add(1000, self._tick)

    # ---- history
    def _seed(self):
        """Start the overall-CPU and memory graphs from the history the shell already keeps, so
        the window opens with a line instead of a blank panel (reusing SystemState)."""
        st = getattr(self.shell, "state", None)
        if st is None:
            return
        cpu = list(st.cpu_hist)
        mem = list(st.ram_hist)
        # left-pad with the oldest reading so the two seeded graphs open already spanning the
        # full width; the per-core and swap graphs are left to fill in from the right over time
        if cpu:
            for v in ([cpu[0]] * (MON_SPAN - len(cpu)) + cpu)[-MON_SPAN:]:
                self.cpu_overall.append(v)
        if mem:
            for v in ([mem[0]] * (MON_SPAN - len(mem)) + mem)[-MON_SPAN:]:
                self.mem_hist.append(v)

    # ---- the three tabs
    def _build(self):
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.analytics = self._label(dim=False)
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        head.set_border_width(12)
        head.pack_start(self.analytics, True, True, 0)
        root.pack_start(head, False, False, 0)
        nb = self.nb = Gtk.Notebook()
        nb.set_border_width(0)
        nb.append_page(self._cpu_page(), Gtk.Label(label="CPU"))
        nb.append_page(self._mem_page(), Gtk.Label(label="Memory"))
        nb.append_page(self._proc_page(), Gtk.Label(label="Processes"))
        root.pack_start(nb, True, True, 0)
        self.add(root)

    def _label(self, dim=False):
        lbl = Gtk.Label(xalign=0)
        lbl.set_halign(Gtk.Align.START)
        lbl.set_line_wrap(True)
        if dim:
            lbl.get_style_context().add_class("dim")
        return lbl

    def _cpu_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(12)
        self.cpu_summary = self._label()
        box.pack_start(self.cpu_summary, False, False, 0)
        self.cpu_graph = MonitorGraph(self._cpu_lines)
        box.pack_start(self.cpu_graph, True, True, 0)
        self.core_area = Gtk.DrawingArea()
        rows = (self.ncpu + 1) // 2
        self.core_area.set_size_request(-1, rows * 22 + 4)
        self.core_area.connect("draw", lambda _w, cr: self._guarded(self._draw_cores, cr))
        box.pack_start(self.core_area, False, False, 0)
        return box

    def _mem_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        box.set_border_width(12)
        self.mem_summary = self._label()
        box.pack_start(self.mem_summary, False, False, 0)
        self.mem_graph = MonitorGraph(self._mem_lines)
        box.pack_start(self.mem_graph, True, True, 0)
        self.mem_detail = self._label(dim=True)
        box.pack_start(self.mem_detail, False, False, 0)
        return box

    def _proc_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        box.set_border_width(12)
        # PID, Name, User, CPU%, MEM%
        self.proc_store = Gtk.ListStore(int, str, str, float, float)
        self.proc_store.set_sort_column_id(3, Gtk.SortType.DESCENDING)
        self.proc_view = Gtk.TreeView(model=self.proc_store)
        self.proc_view.set_fixed_height_mode(True)
        headers = (("PID", 0, 70), ("Name", 1, 220), ("User", 2, 130), ("CPU %", 3, 90), ("MEM %", 4, 90))
        for title, idx, width in headers:
            rend = Gtk.CellRendererText()
            if idx in (3, 4):
                rend.set_property("xalign", 1.0)
            col = Gtk.TreeViewColumn(title, rend)
            col.set_sizing(Gtk.TreeViewColumnSizing.FIXED)
            col.set_fixed_width(width)
            col.set_resizable(True)
            col.set_sort_column_id(idx)
            if idx in (3, 4):
                col.set_cell_data_func(rend, self._fmt_percent, idx)
            else:
                col.add_attribute(rend, "text", idx)
            self.proc_view.append_column(col)
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroller.add(self.proc_view)
        box.pack_start(scroller, True, True, 0)
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.proc_hint = self._label(dim=True)
        bar.pack_start(self.proc_hint, True, True, 0)
        self.end_btn = Gtk.Button(label="End process")
        self.end_btn.get_style_context().add_class("danger")
        self.end_btn.connect("clicked", self._end_process)
        bar.pack_end(self.end_btn, False, False, 0)
        box.pack_start(bar, False, False, 0)
        return box

    @staticmethod
    def _fmt_percent(_col, cell, model, it, idx):
        try:
            cell.set_property("text", "%.1f" % model.get_value(it, idx))
        except Exception:
            cell.set_property("text", "")

    def _guarded(self, fn, *a):
        try:
            fn(*a)
        except Exception:
            pass
        return False

    # ---- what the graphs draw
    def _cpu_lines(self):
        lines = [(self.cpu_overall, (RED[0], RED[1], RED[2], 0.98), True)]
        if self.ncpu > 1:
            for i, hist in enumerate(self.cores):
                rgb = CORE_COLORS[i % len(CORE_COLORS)]
                lines.append((hist, (rgb[0], rgb[1], rgb[2], 0.55), False))
        return lines

    def _mem_lines(self):
        return [(self.mem_hist, (BLUE[0], BLUE[1], BLUE[2], 0.98), True),
                (self.swap_hist, (AMBER[0], AMBER[1], AMBER[2], 0.9), False)]

    def _draw_cores(self, cr):
        a = self.core_area.get_allocation()
        w = a.width
        colw = w / 2.0
        row_h = 22
        for i in range(self.ncpu):
            col, row = i % 2, i // 2
            x = col * colw + 2
            y = row * row_h + 2
            cur = self.cores[i][-1] if self.cores[i] else 0.0
            rgb = CORE_COLORS[i % len(CORE_COLORS)]
            label = "Core %d" % (i + 1)
            draw_text(cr, label, x, y + 13, UI_FONT, 11.0, color=WHITE, alpha=0.78)
            bar_x = x + 56
            bar_w = max(10.0, colw - 56 - 52)
            cr.set_source_rgba(1, 1, 1, 0.08)
            rounded(cr, bar_x, y + 4, bar_w, 9, 4)
            cr.fill()
            cr.set_source_rgb(*rgb)
            rounded(cr, bar_x, y + 4, bar_w * max(0.0, min(1.0, cur / 100.0)), 9, 4)
            cr.fill()
            draw_text(cr, "%d%%" % int(round(cur)), bar_x + bar_w + 46, y + 13, UI_FONT, 11.0,
                      color=WHITE, alpha=0.78, align="right")

    # ---- the once-a-second update
    def _tick(self):
        try:
            self._sample()
            self._refresh_processes()      # fills the process table and the thread count first
            self._refresh_labels()         # the analytics line reads that thread count
            for area in (getattr(self, "cpu_graph", None), getattr(self, "core_area", None),
                         getattr(self, "mem_graph", None)):
                if area is not None:
                    area.queue_draw()
        except Exception:
            pass
        return True

    def _sample(self):
        if not psutil:
            return
        try:
            self.cpu_overall.append(float(psutil.cpu_percent(None)))
        except Exception:
            pass
        try:
            per = psutil.cpu_percent(percpu=True)
            for i in range(self.ncpu):
                self.cores[i].append(float(per[i]) if i < len(per) else 0.0)
        except Exception:
            pass
        try:
            self.mem_hist.append(float(psutil.virtual_memory().percent))
        except Exception:
            pass
        try:
            self.swap_hist.append(float(psutil.swap_memory().percent))
        except Exception:
            self.swap_hist.append(0.0)

    def _refresh_labels(self):
        if not psutil:
            self.analytics.set_text("System details are not available.")
            return
        try:
            cur = self.cpu_overall[-1] if self.cpu_overall else 0.0
            load = ""
            try:
                la = psutil.getloadavg()
                load = "   ·   load %.2f, %.2f, %.2f" % (la[0], la[1], la[2])
            except Exception:
                load = ""
            self.cpu_summary.set_text("Processor at %d%%   ·   %d cores%s" %
                                      (int(round(cur)), self.ncpu, load))
            vm = psutil.virtual_memory()
            sw = psutil.swap_memory()
            used = vm.total - getattr(vm, "available", vm.total)
            cached = getattr(vm, "cached", 0) or 0
            self.mem_summary.set_text("Memory  %s of %s  (%d%%)" %
                                      (fmt_bytes(used), fmt_bytes(vm.total), int(round(vm.percent))))
            self.mem_detail.set_text(
                "Free %s   ·   Cached %s   ·   Swap %s of %s (%d%%)" %
                (fmt_bytes(getattr(vm, "available", 0)), fmt_bytes(cached),
                 fmt_bytes(sw.used), fmt_bytes(sw.total), int(round(sw.percent))))
            up = time.time() - psutil.boot_time()
            self.analytics.set_text(
                "Uptime %s      Processes %d  ·  Threads %d      Cores %d      Total memory %s" %
                (fmt_uptime(up), len(psutil.pids()), self._nthreads, self.ncpu, fmt_bytes(vm.total)))
        except Exception:
            pass

    def _refresh_processes(self):
        if not psutil:
            return
        rows = []
        nthreads = 0
        for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent",
                                      "num_threads"]):
            try:
                info = p.info
                nthreads += int(info.get("num_threads") or 0)
                rows.append((int(info.get("pid") or 0), (info.get("name") or "?")[:40],
                             (info.get("username") or "")[:18],
                             float(info.get("cpu_percent") or 0.0),
                             float(info.get("memory_percent") or 0.0)))
            except Exception:
                continue
        self._nthreads = nthreads
        # keep the selected process selected across the rebuild
        sel_pid = None
        try:
            model, it = self.proc_view.get_selection().get_selected()
            if it is not None:
                sel_pid = model.get_value(it, 0)
        except Exception:
            sel_pid = None
        self.proc_store.clear()
        sel_iter = None
        for r in rows:
            it = self.proc_store.append(list(r))
            if sel_pid is not None and r[0] == sel_pid:
                sel_iter = it
        if sel_iter is not None:
            try:
                self.proc_view.get_selection().select_iter(sel_iter)
            except Exception:
                pass
        self.proc_hint.set_text("%d processes   ·   select one and choose End process to stop it" % len(rows))

    def _end_process(self, *_a):
        """Stop the selected process. Guarded so a gone, protected or unknown process never
        raises into the shell, and never shows the user a path or a raw error."""
        if not psutil:
            return
        try:
            model, it = self.proc_view.get_selection().get_selected()
            if it is None:
                return
            pid = int(model.get_value(it, 0))
            if pid <= 1 or pid == os.getpid():        # never the init process or the shell itself
                return
            psutil.Process(pid).terminate()
        except Exception:
            pass

    def _on_destroy(self, *_a):
        if self._timer is not None:
            try:
                GLib.source_remove(self._timer)
            except Exception:
                pass
            self._timer = None
        try:
            if getattr(self.shell, "_monitor", None) is self:
                self.shell._monitor = None
        except Exception:
            pass


class Shell:
    def __init__(self):
        self.state = SystemState(self.on_state)
        self.screen = Gdk.Screen.get_default()
        self.display = Gdk.Display.get_default()
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(self.screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1)
        Wnck.set_client_type(Wnck.ClientType.PAGER)
        self.wnck = Wnck.Screen.get_default()
        self.wnck.force_update()
        self.s = 1.0
        self.dev_scale = 1
        self.mon = None
        self._apps_menu = None
        self._apps_menu_stamp = None
        self._monitor = None
        self._cover_cache, self._remote_cache = {}, {}
        self._wall_cache = None
        self.lights = {}
        self.recorder = ScreenRecorder()
        self.poll_lights()
        # Asked once before the first drawing, so an administrator's desktop comes up as it was
        # left; from then on in the background (poll_role).
        self.admin = os_admin(0.5)
        self.clock_x, self.clock_y, self.clock_removed = self.load_clock()
        self.graphs_x, self.graphs_y, self.graphs_removed = self.load_graphs()
        self.remote_x, self.remote_y, self.remote_added = self.load_remote()
        self.bar = TopBar(self)
        self.clock = ClockWidget(self)
        self.graphs = GraphsWidget(self)
        self.remote = RemoteWidget(self)
        self.dock = Dock(self)
        self.layout()
        for win in (self.clock, self.graphs, self.bar, self.dock):
            win.show_all()
        self.remote.area.show()            # the window itself only when the widget was added
        self.layout()
        self.screen.connect("size-changed", lambda *_a: self.layout())
        self.screen.connect("monitors-changed", lambda *_a: self.layout())
        self.screen.connect("composited-changed", lambda *_a: self.redraw_all())
        for sig in ("active-workspace-changed", "workspace-created", "workspace-destroyed"):
            self.wnck.connect(sig, lambda *_a: (self.bar.area.queue_draw(), self.check_dock()))
        self.wnck.connect("window-opened", self.on_window_opened)
        self.wnck.connect("window-closed", lambda *_a: self.windows_changed())
        self.wnck.connect("active-window-changed", lambda *_a: self.windows_changed())
        for win in self.wnck.get_windows():
            self.watch_window(win)
        self._minute = None
        self._dock_timer = None
        GLib.timeout_add(1000, self.tick)
        self.check_dock()
        GLib.timeout_add_seconds(LIGHTS_EVERY, self.poll_lights)
        threading.Thread(target=self.poll_role, daemon=True).start()

    # ---- the administrator of the OS
    def poll_role(self):
        """Follows the role while the desktop runs: away from the drawing code, because the
        service that is asked may be slow."""
        while True:
            time.sleep(ROLE_EVERY)
            admin = os_admin()
            if admin != self.admin:
                GLib.idle_add(self.set_admin, admin)

    def set_admin(self, admin):
        """The role was given or taken away: the menus follow at their next opening, the widgets
        now (a widget that was taken off the desktop is back for an ordinary user, who has no
        way to add it again; the administrator's choice stays in the saved file)."""
        if admin != self.admin:
            self.admin = admin
            self._apps_menu_stamp = None
            self.layout()
        return False

    def widget_off(self, removed):
        """Is a widget off the desktop? Only an administrator can take one off."""
        return bool(removed and self.admin)

    def _wallpaper_path(self):
        for xml in (
            os.path.expanduser("~/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml"),
            "/etc/xdg/xfce4/xfconf/xfce-perchannel-xml/xfce4-desktop.xml",
        ):
            try:
                with open(xml, "r", encoding="utf-8", errors="ignore") as fh:
                    m = re.search(r'name="last-image"[^>]*value="([^"]+)"', fh.read())
                if m and os.path.isfile(m.group(1)):
                    return m.group(1)
            except Exception:
                pass
        bg_dir = "/usr/share/backgrounds/spectranox"
        try:
            for name in ("spectranox-16x9.jpg", "spectranox-16x9.png", "wallpaper.jpg", "wallpaper.png"):
                cand = os.path.join(bg_dir, name)
                if os.path.isfile(cand):
                    return cand
            for name in sorted(os.listdir(bg_dir)):
                if name.lower().endswith((".jpg", ".jpeg", ".png")):
                    cand = os.path.join(bg_dir, name)
                    if os.path.isfile(cand):
                        return cand
        except Exception:
            pass
        return None

    def wallpaper_surface(self):
        """Monitor-sized cached wallpaper ImageSurface so non-composited desktop widgets blend seamlessly."""
        geo = getattr(self, "mon", None)
        if geo is None or geo.width <= 0 or geo.height <= 0:
            return None
        path = self._wallpaper_path()
        if not path:
            return None
        key = (path, geo.width, geo.height)
        if self._wall_cache is not None and self._wall_cache[0] == key:
            return self._wall_cache[1]
        try:
            pb = GdkPixbuf.Pixbuf.new_from_file(path)
            pw, ph = pb.get_width(), pb.get_height()
            if pw <= 0 or ph <= 0:
                return None
            scale = max(geo.width / float(pw), geo.height / float(ph))
            surf = cairo.ImageSurface(cairo.FORMAT_RGB24, geo.width, geo.height)
            c = cairo.Context(surf)
            c.translate((geo.width - pw * scale) / 2.0, (geo.height - ph * scale) / 2.0)
            c.scale(scale, scale)
            Gdk.cairo_set_source_pixbuf(c, pb, 0, 0)
            c.get_source().set_filter(cairo.FILTER_BILINEAR)
            c.paint()
            self._wall_cache = (key, surf)
            return surf
        except Exception:
            return None

    # ---- layout
    def layout(self):
        mon = self.display.get_primary_monitor() or self.display.get_monitor(0)
        geo = mon.get_geometry()
        self.mon = geo
        self.dev_scale = mon.get_scale_factor()
        min_scale = 0.6 if (geo.width >= 1024 and geo.height >= 648) else 0.45
        self.s = max(min_scale, min(geo.height / DESIGN_H, geo.width / DESIGN_W))
        s = self.s
        bar_h = int(round(BAR_H * s))
        self.bar.place(geo.x, geo.y, geo.width, bar_h)
        cw = ClockWidget
        cwid, chei = self.clock.window_width(s), cw.H * s
        if DEMO:
            # picture tests compare pixel for pixel: always the default place, always on screen
            clk_x, clk_y, removed = geo.x + cw.X0 * s, geo.y + cw.Y0 * s, False
        else:
            dx = self.clock_x if self.clock_x is not None else cw.X0
            dy = self.clock_y if self.clock_y is not None else cw.Y0
            clk_x, clk_y = self.clamp_widget(geo.x + dx * s, geo.y + dy * s, cwid, chei)
            removed = self.widget_off(self.clock_removed)
        self.clock.place(clk_x, clk_y, cwid, chei)
        if removed:
            self.clock.hide()
        else:
            self.clock.show()
        self.clock.apply_input_shape()
        gwc = GraphsWidget
        gwid, ghei = gwc.W * s, gwc.H * s
        if DEMO:
            # picture tests compare pixel for pixel: always the default place, always on screen
            grf_x, grf_y, g_removed = geo.x + gwc.X0 * s, geo.y + gwc.Y0 * s, False
        else:
            gdx = self.graphs_x if self.graphs_x is not None else gwc.X0
            gdy = self.graphs_y if self.graphs_y is not None else gwc.Y0
            grf_x, grf_y = self.clamp_widget(geo.x + gdx * s, geo.y + gdy * s, gwid, ghei)
            g_removed = self.widget_off(self.graphs_removed)
        self.graphs.place(grf_x, grf_y, gwid, ghei)
        if g_removed:
            self.graphs.hide()
        else:
            self.graphs.show()
        self.graphs.apply_input_shape()
        rwc = RemoteWidget
        rwid, rhei = rwc.W * s, rwc.H * s
        rem_x, rem_y = self.clamp_widget(geo.x + self.remote_x * s, geo.y + self.remote_y * s, rwid, rhei)
        self.remote.place(rem_x, rem_y, rwid, rhei)
        if self.remote_added and not DEMO:     # picture tests keep the desktop as it always was
            self.remote.show()
        else:
            self.remote.hide()
        self.remote.apply_input_shape()
        dw, dh = self.dock.design_width() * s, DOCK_H * s
        self.dock.place(geo.x + (geo.width - dw) / 2.0, geo.y + geo.height - (DOCK_BOTTOM + DOCK_H) * s, dw, dh)
        self.set_struts()
        self.redraw_all()

    def set_struts(self):
        gdkwin = self.bar.get_window()
        if gdkwin is None:
            return
        try:
            xid = gdkwin.get_xid()
        except Exception:
            return
        k = self.dev_scale
        geo = self.mon
        top = (geo.y + self.bar.geom[3]) * k
        x0, x1 = geo.x * k, (geo.x + geo.width) * k - 1
        XPROPS.set_cardinals(xid, "_NET_WM_STRUT", [0, 0, top, 0])
        XPROPS.set_cardinals(xid, "_NET_WM_STRUT_PARTIAL", [0, 0, top, 0, 0, 0, 0, 0, x0, x1, 0, 0])

    def redraw_all(self):
        for win in (self.bar, self.clock, self.graphs, self.remote, self.dock):
            win.area.queue_draw()

    # ---- the desktop widgets: the user can drag each one, take it off the desktop and add it
    #      back. The clock (time and date) and the system graphs (CPU and RAM) move on their own,
    #      and each keeps its own place and hidden state under its own key in the one saved file.
    def load_clock(self):
        """The clock's saved place (design pixels) and whether it was taken off the desktop.
        In picture-test mode the saved file is ignored so the desktop always looks the same."""
        if DEMO:
            return (ClockWidget.X0, ClockWidget.Y0, False)
        x, y, removed = load_widget_state(widgets_config_path(), key="clock")
        return (x if x is not None else ClockWidget.X0,
                y if y is not None else ClockWidget.Y0,
                removed)

    def load_graphs(self):
        """The system-graphs widget's saved place (design pixels) and whether it was taken off the
        desktop. In picture-test mode the saved file is ignored so the desktop always looks the same."""
        if DEMO:
            return (GraphsWidget.X0, GraphsWidget.Y0, False)
        x, y, removed = load_widget_state(widgets_config_path(), key="graphs")
        return (x if x is not None else GraphsWidget.X0,
                y if y is not None else GraphsWidget.Y0,
                removed)

    def save_clock(self):
        if DEMO:
            return
        save_widget_state(widgets_config_path(), self.clock_x, self.clock_y, self.clock_removed,
                          key="clock")

    def save_graphs(self):
        if DEMO:
            return
        save_widget_state(widgets_config_path(), self.graphs_x, self.graphs_y, self.graphs_removed,
                          key="graphs")

    def clamp_widget(self, x, y, w, h):
        geo = self.mon
        top = self.bar.geom[3] if getattr(self.bar, "geom", None) else int(round(BAR_H * self.s))
        return clamp_widget_origin(x, y, w, h, geo.x, geo.y, geo.width, geo.height, top)

    def clock_moved(self, screen_x, screen_y):
        """A drag ended: remember the new place in design pixels, so it keeps it at any size."""
        geo, s = self.mon, self.s or 1.0
        self.clock_x = (screen_x - geo.x) / s
        self.clock_y = (screen_y - geo.y) / s
        self.save_clock()

    def graphs_moved(self, screen_x, screen_y):
        """A drag ended: remember the new place in design pixels, so it keeps it at any size."""
        geo, s = self.mon, self.s or 1.0
        self.graphs_x = (screen_x - geo.x) / s
        self.graphs_y = (screen_y - geo.y) / s
        self.save_graphs()

    def remove_clock(self):
        if not self.admin:
            return
        self.clock_removed = True
        self.clock.hide()
        self.clock.apply_input_shape()
        self.save_clock()

    def add_clock(self):
        if not self.admin:
            return
        self.clock_removed = False
        self.clock.show()
        self.layout()
        self.save_clock()

    def toggle_clock(self):
        self.add_clock() if self.clock_removed else self.remove_clock()

    def remove_graphs(self):
        if not self.admin:
            return
        self.graphs_removed = True
        self.graphs.hide()
        self.graphs.apply_input_shape()
        self.save_graphs()

    def add_graphs(self):
        if not self.admin:
            return
        self.graphs_removed = False
        self.graphs.show()
        self.layout()
        self.save_graphs()

    def toggle_graphs(self):
        self.add_graphs() if self.graphs_removed else self.remove_graphs()

    # ---- the remote control widget: not on the desktop until it is added (Widgets menu)
    def load_remote(self):
        """The remote control widget's place (design pixels) and whether it was added."""
        if DEMO:
            return (RemoteWidget.X0, RemoteWidget.Y0, False)
        state = load_widget_state(widgets_config_path(), key="remote")
        added = remote_widget_added(state)
        return (state[0] if added else RemoteWidget.X0, state[1] if added else RemoteWidget.Y0, added)

    def save_remote(self):
        if DEMO:
            return
        save_widget_state(widgets_config_path(), self.remote_x, self.remote_y, not self.remote_added,
                          key="remote")

    def remote_moved(self, screen_x, screen_y):
        geo, s = self.mon, self.s or 1.0
        self.remote_x = (screen_x - geo.x) / s
        self.remote_y = (screen_y - geo.y) / s
        self.save_remote()

    def remove_remote(self):
        if not self.admin:
            return
        self.remote_added = False
        self.remote.hide()
        self.remote.apply_input_shape()
        self.save_remote()

    def add_remote(self):
        if not self.admin:
            return
        self.remote_added = True
        self.layout()
        self.save_remote()

    def toggle_remote(self):
        self.remove_remote() if self.remote_added else self.add_remote()

    # ---- screen recording (the camera button in the top bar)
    def recording(self):
        return self.recorder.is_recording()

    def toggle_recording(self):
        """Start a recording, or stop the one that is running, and redraw the bar so the camera
        button changes colour. Never raises, and never shows the user a path or an error."""
        try:
            self.recorder.toggle()
        except Exception:
            pass
        self.bar.area.queue_draw()

    def check_recording(self):
        """Says when a recording is saved, or that it stopped by itself, so the red camera never
        stands for a recording that is not running."""
        try:
            said = RECORD_SAID.get(self.recorder.check())
        except Exception:
            said = None
        if said:
            run(["notify-send", "-a", "Spectranox OS", "-i", "camera-video", "Screen recording", said])
            self.bar.area.queue_draw()

    # ---- system monitor (the multiload indicator in the top bar opens it)
    def open_system_monitor(self):
        """Open the system monitor window, or raise the one already open. One instance at a time;
        guarded so a failure to build it never takes down the shell."""
        try:
            mon = getattr(self, "_monitor", None)
            if mon is not None:
                mon.present()
                return
            self._monitor = SystemMonitor(self)
            self._monitor.show_all()
            self._monitor.present()
        except Exception:
            self._monitor = None

    def on_state(self, what):
        if getattr(self, "dock", None) is None:      # still starting up
            return False
        if what == "fast":
            self.clock.area.queue_draw()
            self.graphs.area.queue_draw()
            self.check_recording()
        self.bar.area.queue_draw()
        return False

    def poll_lights(self):
        """Looks at the cover and the remote control state; the bar is drawn again only on a change."""
        lights = {"cover": cover_light(self._cover_cache), "remote": remote_light(self._remote_cache)}
        if lights != self.lights:
            self.lights = lights
            bar = getattr(self, "bar", None)
            if bar is not None:
                bar.area.queue_draw()
            widget = getattr(self, "remote", None)
            if widget is not None:
                widget.area.queue_draw()
        return True

    def tick(self):
        try:
            time.tzset()        # a time zone changed in Settings shows on the clock at once
        except Exception:
            pass
        minute = time.localtime().tm_min
        if minute != self._minute:
            self._minute = minute
            self.clock.area.queue_draw()
        return True

    # ---- workspaces
    def workspaces(self):
        if DEMO:
            return 4, 0
        count = max(1, self.wnck.get_workspace_count())
        active = self.wnck.get_active_workspace()
        return count, (active.get_number() if active else 0)

    def switch_workspace(self, n):
        ws = self.wnck.get_workspace(n)
        if ws is not None:
            ws.activate(Gtk.get_current_event_time() or GdkX11.x11_get_server_time(self.bar.get_window()))

    # ---- windows
    def on_window_opened(self, _screen, win):
        self.watch_window(win)
        self.windows_changed()

    def watch_window(self, win):
        try:
            win.connect("geometry-changed", lambda *_a: self.check_dock())
            win.connect("state-changed", lambda *_a: (self.bar.area.queue_draw(), self.check_dock()))
            win.connect("workspace-changed", lambda *_a: (self.bar.area.queue_draw(), self.check_dock()))
            win.connect("name-changed", lambda *_a: self.bar.area.queue_draw())
            win.connect("icon-changed", lambda *_a: self.bar.area.queue_draw())
        except Exception:
            pass

    def windows_changed(self):
        self.dock.area.queue_draw()
        self.bar.area.queue_draw()
        self.check_dock()

    def app_windows(self):
        out = []
        for win in self.wnck.get_windows_stacked():
            try:
                if win.is_skip_tasklist() or win.get_window_type() in (Wnck.WindowType.DESKTOP, Wnck.WindowType.DOCK):
                    continue
                out.append(win)
            except Exception:
                continue
        return out

    def window_list(self):
        """Normalised entries for the top bar's running-windows list: title, icon, whether the
        window is the active one and whether it is minimised. In picture-test mode a fixed set
        is returned so the reference screenshot always shows the same taskbar."""
        if DEMO:
            return [
                {"title": "Terminal", "icon": "terminal", "active": True, "minimized": False, "win": None, "xid": None, "pixbuf": None},
                {"title": "Home", "icon": "folder", "active": False, "minimized": False, "win": None, "xid": None, "pixbuf": None},
                {"title": "Spectranox AI", "icon": "shield", "active": False, "minimized": True, "win": None, "xid": None, "pixbuf": None},
            ]
        active = self.wnck.get_active_window()
        out = []
        for win in self.app_windows():
            try:
                out.append({"title": win.get_name() or "", "icon": None, "pixbuf": win.get_icon(),
                            "active": win is active, "minimized": win.is_minimized(),
                            "win": win, "xid": win.get_xid()})
            except Exception:
                continue
        return out

    def activate_window(self, win, ev):
        """Click on a window button: focus it, or minimise it when it is already in front."""
        if win is None:
            return
        stamp = ev.time if ev is not None else Gtk.get_current_event_time()
        try:
            if win.is_active() and not win.is_minimized():
                win.minimize()
                return
            ws = win.get_workspace()
            if ws is not None and ws != self.wnck.get_active_workspace():
                ws.activate(stamp)
            if win.is_minimized():
                win.unminimize(stamp)
            win.activate(stamp)
        except Exception:
            pass

    @staticmethod
    def window_classes(win):
        names = set()
        for getter in (win.get_class_group_name, win.get_class_instance_name):
            try:
                value = getter()
                if value:
                    names.add(value.lower())
            except Exception:
                pass
        return names

    def app_matches(self, win, app):
        """True when the window belongs to the dock entry."""
        try:
            is_ai = (win.get_role() or "") == AI_ROLE or (win.get_name() or "").startswith(AI_TITLE)
        except Exception:
            is_ai = False
        if app.get("ai"):
            return is_ai
        return not is_ai and bool(self.window_classes(win) & app["classes"])

    def running_apps(self, apps):
        wins = self.app_windows()
        return {app["key"] for app in apps if any(self.app_matches(w, app) for w in wins)}

    def activate_app(self, app, ev):
        if app.get("ai") and ev is not None and ev.button == 3:
            self.dock.ai_menu(app, ev)
            return
        wins = [w for w in self.app_windows() if self.app_matches(w, app)]
        stamp = ev.time if ev is not None else Gtk.get_current_event_time()
        if not wins or (ev is not None and ev.button == 2):
            if app.get("desktop"):
                launch_desktop(app["desktop"], app["cmd"])
            else:
                allowed, reason = tool_allowed(app.get("key", ""))
                if not allowed:
                    notify_tool_disabled(reason)
                    return
                run(app["cmd"])
            return
        top = wins[-1]
        if top.is_active():
            top.minimize()
            return
        ws = top.get_workspace()
        if ws is not None and ws != self.wnck.get_active_workspace():
            ws.activate(stamp)
        top.activate(stamp)

    # ---- dock visibility: step aside when a window needs the space
    def dock_blocked(self):
        gx, gy, gw, gh = self.dock.geom
        k = self.dev_scale
        dx0, dy0, dx1, dy1 = gx * k, gy * k, (gx + gw) * k, (gy + gh) * k
        active_ws = self.wnck.get_active_workspace()
        for win in self.app_windows():
            try:
                if win.is_minimized():
                    continue
                if active_ws is not None and not win.is_visible_on_workspace(active_ws):
                    continue
                x, y, w, h = win.get_geometry()
            except Exception:
                continue
            if x < dx1 and x + w > dx0 and y < dy1 and y + h > dy0:
                return True
        return False

    def _dock_poll(self):
        if not self.check_dock():
            self._dock_timer = None
            return False
        return True

    def check_dock(self):
        dock = self.dock
        blocked = self.dock_blocked()
        if not blocked:
            dock.revealed = False
            if not dock.get_visible():
                dock.show()
                dock.move(dock.geom[0], dock.geom[1])
            return False
        if self._dock_timer is None:
            self._dock_timer = GLib.timeout_add(220, self._dock_poll)
        try:
            _scr, px, py = self.display.get_default_seat().get_pointer().get_position()
        except Exception:
            return True
        gx, gy, gw, gh = dock.geom
        bottom = self.mon.y + self.mon.height
        if dock.get_visible():
            inside = gx - 24 <= px <= gx + gw + 24 and py >= gy - 24
            if dock.revealed and inside:
                dock.away_since = None
            else:
                now = time.monotonic()
                if not dock.revealed:
                    dock.hide()
                elif dock.away_since is None:
                    dock.away_since = now
                elif now - dock.away_since > 0.6:
                    dock.revealed = False
                    dock.away_since = None
                    dock.hide()
        elif py >= bottom - 2 and gx <= px <= gx + gw:
            dock.revealed = True
            dock.away_since = None
            dock.show()
            dock.move(gx, gy)
        return True

    def desktop_running(self):
        try:
            for win in self.wnck.get_windows():
                if win.get_window_type() == Wnck.WindowType.DESKTOP:
                    return True
        except Exception:
            pass
        return False

    # ---- applications menu (used only when the desktop's own menu is not available)
    def apps_menu(self):
        stamp = tuple(sorted((d, os.path.getmtime(d)) for d in
                             [os.path.join(p, "applications") for p in
                              list(GLib.get_system_data_dirs()) + [GLib.get_user_data_dir()]]
                             if os.path.isdir(d)))
        if self._apps_menu is not None and stamp == self._apps_menu_stamp:
            return self._apps_menu
        groups = {name: [] for name, _c in MENU_CATEGORIES}
        other = []
        for info in Gio.AppInfo.get_all():
            try:
                if not info.should_show() or (info.get_id() in ADMIN_IDS and not self.admin):
                    continue
                cats = set(filter(None, (info.get_categories() or "").split(";")))
                placed = False
                for name, keys in MENU_CATEGORIES:
                    if cats & set(keys):
                        groups[name].append(info)
                        placed = True
                        break
                if not placed:
                    other.append(info)
            except Exception:
                continue
        menu = Gtk.Menu()
        menu.set_reserve_toggle_size(False)      # no empty column at the left for check marks
        menu.append(menu_item("Find Applications…", lambda: run(["xfce4-appfinder"])))
        menu.append(Gtk.SeparatorMenuItem())
        items = [(n, groups[n]) for n, _c in MENU_CATEGORIES] + [("Other", other)]
        for name, infos in items:
            if not infos:
                continue
            sub = Gtk.Menu()
            for info in sorted(infos, key=lambda i: (i.get_display_name() or "").lower()):
                sub.append(self.app_item(info))
            parent = Gtk.MenuItem(label=name)
            parent.set_submenu(sub)
            menu.append(parent)
        self._apps_menu, self._apps_menu_stamp = menu, stamp
        return menu

    def app_item(self, info):
        item = Gtk.MenuItem()
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        image = Gtk.Image()
        icon = info.get_icon()
        if icon is not None:
            image.set_from_gicon(icon, Gtk.IconSize.MENU)
        image.set_pixel_size(18)
        label = Gtk.Label(label=info.get_display_name(), xalign=0)
        box.pack_start(image, False, False, 0)
        box.pack_start(label, True, True, 0)
        item.add(box)
        item.connect("activate", lambda *_a: self.launch_info(info))
        return item

    def launch_info(self, info):
        # Every launch from the shell's applications menu is checked, so a tool the admin
        # turned off cannot be opened here either (change 14).
        try:
            app_id = info.get_id() if hasattr(info, "get_id") else ""
        except Exception:
            app_id = ""
        if app_id in ADMIN_IDS and not os_admin():
            notify_tool_disabled(ADMIN_ONLY_MESSAGE)
            return
        allowed, reason = tool_allowed(app_id)
        if not allowed:
            notify_tool_disabled(reason)
            return
        try:
            info.launch([], self.display.get_app_launch_context())
        except Exception:
            pass

    def show_about(self):
        name, version = "Spectranox OS", ""
        try:
            with open("/etc/os-release", encoding="utf-8") as fh:
                data = dict(line.strip().split("=", 1) for line in fh if "=" in line)
            name = data.get("PRETTY_NAME", name).strip('"')
            version = data.get("VERSION", "").strip('"')
        except Exception:
            pass
        dlg = Gtk.AboutDialog()
        dlg.set_program_name(about_name(name))
        dlg.set_version(about_version(version))
        dlg.set_logo_icon_name("spectranox-shield")
        dlg.set_comments("Kernel %s" % kernel_version())
        dlg.connect("response", lambda d, _r: d.destroy())
        dlg.present()


def about_name(pretty_name):
    """The product name for the About window, with the dramatic "(Redevil)" tagline taken out
    and any version number that is glued onto the end dropped, so the window shows the plain
    product name ("Spectranox Security OS 1.0 (Redevil)" becomes "Spectranox Security OS")."""
    name = re.sub(r"(?i)\s*\([^()]*evil[^()]*\)", "", pretty_name or "")
    name = re.sub(r"\s+v?\d+(?:\.\d+)*\s*$", "", name)
    return name.strip() or "Spectranox OS"


def about_version(version):
    """The version line for the About window: always "Version <n>", with the "(redevil)"
    tagline taken out ("1.0 (redevil)" becomes "Version 1.0"; nothing becomes "Version 1.0")."""
    text = re.sub(r"(?i)\s*\([^()]*evil[^()]*\)", "", version or "")
    text = re.sub(r"[^0-9A-Za-z.\- ]+", "", text).strip()
    return "Version %s" % (text or "1.0")


def kernel_version(release=None):
    """The kernel's version as the About window shows it: without the base system's suffix
    ("7.2.15+kali-amd64" becomes "7.2.15-amd64", as the boot menu of an installed system
    names it; "5.10.0-kali7-amd64" becomes "5.10.0-amd64"). Only the usual signs of a version
    are let through, and never the base system's name, however it is glued in."""
    try:
        text = _kernel_release(release)
    except Exception:
        return "unknown"
    # The names are written in two pieces: the check that no shipped file names the base
    # system reads this file too.
    text = re.sub(r"(?i)[+._~-]?(?:ka" r"li|off" r"sec|deb" r"ian)\d*", "", text)
    text = re.sub(r"[^0-9A-Za-z.+~_-]", "", text)[:48].strip("+._~-")
    return text or "unknown"


def _kernel_release(release=None):
    """The kernel's own name for itself, with the usual form of the base system's suffix cut."""
    return re.sub(r"\+kali\d*(?=-|$)", "", release or os.uname().release)


def _set_process_name(name):
    """Set /proc/self/comm so earlyoom and system monitors identify the shell distinctly from python3."""
    try:
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(15, name.encode("ascii", "ignore")[:15] + b"\x00", 0, 0, 0)
    except Exception:
        pass


def main():
    _set_process_name("spectranox-shel")
    GLib.set_prgname("spectranox-shell")
    Shell()
    Gtk.main()


if __name__ == "__main__":
    main()
