#!/usr/bin/env python3
"""Spectranox notice toast.

A small agent in the desktop user's session (a separate process, so it can never take the
desktop shell down). It watches the control hub's state file and, for every notice that is
unread, asks for a popup and was not shown before in this session, shows a toast under the
top bar at the right. One toast at a time; the rest wait in a queue. A toast closes by itself
after 8 seconds unless it is critical. Clicking it opens the Spectranox Settings app on the
matching page; the small "x" only closes it.

Do Not Disturb (the XFCE notification switch the bell in the top bar toggles) hides every toast
except critical ones. A notice hidden that way still counts as unread on the bell. A notice sent
to a group or to one person (its id begins with "tn-") pops up once, not once in every session.

A banner of the website for the desktop (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2) is a quiet card
in the same place. It lies on the desktop, below every window, so it never covers work. It stays
until it is closed, its button is used or the website takes it back; a closed one never comes back,
and the next one waits some minutes. Do Not Disturb hides it.

Arguments:
  --once   process the current state, show what is due, and exit when the queue is empty
  --demo   show one sample toast of each severity (for screenshots)

It runs as the desktop user and reads only world-readable files. Without a display it exits
quietly with status 0.
"""

import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time

CONTROL_VAR = os.environ.get("SPECTRANOX_CONTROL_VAR") or "/var/lib/spectranox"
STATE_PATH = os.path.join(CONTROL_VAR, "control", "state.json")
LOCAL_NOTICES_PATH = os.environ.get("SPECTRANOX_LOCAL_NOTICES") or "/run/spectranox/local-notices.json"
USER_NOTICES_NAME = "spectranox-user-notices.json"
SHOWN_NAME = "spectranox-notifier-shown.json"
SHOWN_LIMIT = 500                 # ids kept in the shown store (oldest dropped first)
STATE_MAX_BYTES = 8 * 1024 * 1024
POLL_SECONDS = 3
AUTO_DISMISS_MS = 8000
HOVER_GRACE_MS = 2000             # a toast under the pointer waits this long before closing
SETTINGS_CMD = "spectranox-settings"
BANNERS_CLOSED_NAME = "banners-closed.json"      # in the user's own folder: kept for the next session
SITE_SHOWN_NAME = "notices-shown.json"           # the same for the pop-ups of the website's notices
SYSTEM_NOTICE = "sys-"      # made by the control service: license, updates, credits
SITE_NOTICE = "tn-"
BANNER_LOOK_SECONDS = 60          # how often the day a banner ends and Do Not Disturb are looked at
BANNER_GAP_SECONDS = 600          # after a banner is closed the next one waits this long
BANNER_PAGES = ("plans", "notices")
PLANS_LIB_DIRS = ("/usr/local/lib/spectranox", os.path.dirname(os.path.abspath(__file__)),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "llm"))
DND_CMD = ["xfconf-query", "-c", "xfce4-notifyd", "-p", "/do-not-disturb"]

SEVERITIES = ("info", "warning", "critical")
SEVERITY_COLOURS = {
    "info": (0x1a / 255.0, 0x74 / 255.0, 0xff / 255.0),        # #1a74ff
    "warning": (0xff / 255.0, 0xc8 / 255.0, 0x57 / 255.0),     # #ffc857
    "critical": (0xff / 255.0, 0x45 / 255.0, 0x3b / 255.0),    # #ff453b
}
BANNER_COLOURS = {
    "info": SEVERITY_COLOURS["info"],
    "offer": (0x4d / 255.0, 0xeb / 255.0, 0x9e / 255.0),       # #4deb9e, the offers of the plans screens
    "warning": SEVERITY_COLOURS["warning"],
}
LICENSE_IDS = ("sys-device-blocked", "sys-credits-low", "sys-credits-out")
TITLE_MAX = 200
BODY_MAX = 2000
DEFAULT_TITLE = "Spectranox notice"

# geometry and type, in design pixels of the shell (multiplied by the scale s)
DESIGN_W, DESIGN_H = 1672.0, 941.0
BAR_H = 38
TOAST_W = 380
TOAST_GAP_TOP = 10
TOAST_MARGIN_RIGHT = 14
TOAST_RADIUS = 12
UI_FONT = "Inter"
TITLE_PX = 15.4
BODY_PX = 13.5
BUTTON_PX = 13.0
BUTTON_H = 30
FILL = (0x13 / 255.0, 0x13 / 255.0, 0x16 / 255.0)             # #131316, the shell's menu fill

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


# ----------------------------------------------------------------------------- pure logic

def settings_page(notice_id):
    """The Settings page a click on this notice opens."""
    nid = notice_id if isinstance(notice_id, str) else ""
    if nid.startswith("sys-update-"):
        return "updates"
    if nid.startswith("sys-license-") or nid in LICENSE_IDS:
        return "license"
    return "notices"


def _plain(value, limit):
    """Text for display: strings only, control characters (except newlines) made spaces."""
    if not isinstance(value, str):
        return ""
    text = _CONTROL_CHARS.sub(" ", value.replace("\r\n", "\n").replace("\t", " ")).strip()
    return text[:limit]


def decide(state, shown_ids, do_not_disturb):
    """The toasts to show for this state, in the state's order (unread critical first, newest next).

    A notice gives a toast when it is a dict with a non-empty string id, is not read, has popup
    true, and its id is not in shown_ids. With do_not_disturb only critical ones are returned.
    Never raises; anything malformed gives no toast.
    """
    try:
        if not isinstance(state, dict):
            return []
        notices = state.get("notices")
        if not isinstance(notices, list):
            return []
        try:
            shown = {x for x in (shown_ids or ()) if isinstance(x, str)}
        except TypeError:
            shown = set()
        out, seen = [], set()
        for n in notices:
            if not isinstance(n, dict):
                continue
            nid = n.get("id")
            if not isinstance(nid, str) or not nid.strip() or nid in shown or nid in seen:
                continue
            if n.get("read") or n.get("popup") is not True:
                continue
            severity = n.get("severity")
            severity = severity.strip().lower() if isinstance(severity, str) else ""
            if severity not in SEVERITIES:
                severity = "info"
            if do_not_disturb and severity != "critical":
                continue
            seen.add(nid)
            out.append({"id": nid,
                        "title": _plain(n.get("title"), TITLE_MAX).replace("\n", " ") or DEFAULT_TITLE,
                        "body": _plain(n.get("body"), BODY_MAX),
                        "severity": severity,
                        "page": settings_page(nid)})
        return out
    except Exception:
        return []


_plans_lib = None


def plans_lib():
    """The plans library, which checks the banners of the website; None when it is not there."""
    global _plans_lib
    if _plans_lib is None:
        _plans_lib = False
        for folder in PLANS_LIB_DIRS:
            path = os.path.join(folder, "spectranox_plans.py")
            if not os.path.isfile(path):
                continue
            try:
                spec = importlib.util.spec_from_file_location("spectranox_plans", path)
                module = importlib.util.module_from_spec(spec)
                sys.modules["spectranox_plans"] = module
                spec.loader.exec_module(module)
                _plans_lib = module
            except Exception:
                sys.modules.pop("spectranox_plans", None)
            break
    return _plans_lib or None


def desktop_banners(state, closed_ids=()):
    """The banners of the website for the desktop that were not closed, as cards, in their order.
    Never raises; anything the plans library does not accept gives no card."""
    try:
        lib = plans_lib()
        raw = state.get("banners") if isinstance(state, dict) else None
        if lib is None or not isinstance(raw, list):
            return []
        out = []
        for b in lib.banners_at(raw, "desktop"):
            if b["id"] in closed_ids:
                continue
            button = b.get("button") or {}
            target, edition = button.get("target"), button.get("edition") or ""
            usable = target in BANNER_PAGES or (target == "edition" and edition)
            out.append({"id": b["id"], "card": True, "severity": b["style"], "title": b["title"], "body": b["text"],
                        "button": button["label"] if usable else "", "target": target if usable else "",
                        "edition": edition if usable else ""})
        return out
    except Exception:
        return []


# ----------------------------------------------------------------------------- files

def user_path(name):
    """A file in the user's own folder for what this agent remembers between sessions."""
    base = os.environ.get("XDG_STATE_HOME") or ""
    if not os.path.isabs(base):
        base = os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "spectranox", name)


def save_for_user(ids, name):
    """Writes ids to a file of the user's own folder. True on success."""
    path = user_path(name)
    try:
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    except OSError:
        return False
    return save_shown(ids, path)


def runtime_dir():
    """$XDG_RUNTIME_DIR, or a private folder in the temp directory when it is not set."""
    d = os.environ.get("XDG_RUNTIME_DIR")
    if d and os.path.isdir(d):
        return d
    d = os.path.join(tempfile.gettempdir(), "spectranox-notifier-%d" % os.getuid())
    try:
        os.makedirs(d, mode=0o700, exist_ok=True)
    except OSError:
        pass
    return d


def shown_path():
    return os.path.join(runtime_dir(), SHOWN_NAME)


def load_shown(path=None):
    """The ids already shown in this session, oldest first. Missing or corrupt file: []."""
    try:
        with open(path or shown_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        ids = data.get("shown") if isinstance(data, dict) else None
        if not isinstance(ids, list):
            return []
        return [x for x in ids if isinstance(x, str)][-SHOWN_LIMIT:]
    except Exception:
        return []


def save_shown(ids, path=None):
    """Writes the shown ids (the newest SHOWN_LIMIT, no duplicates) atomically. True on success."""
    path = path or shown_path()
    ordered, seen = [], set()
    for x in ids:
        if isinstance(x, str) and x not in seen:
            seen.add(x)
            ordered.append(x)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"shown": ordered[-SHOWN_LIMIT:]}, fh)
        os.replace(tmp, path)
        return True
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False


def read_state(path=None):
    """The hub's state as a dict; {} when it is missing, too large or not valid JSON."""
    try:
        path = path or STATE_PATH
        if os.path.getsize(path) > STATE_MAX_BYTES:
            return {}
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def state_stamp(path=None):
    """(mtime_ns, size, inode) of the state file, or None when it is missing."""
    try:
        st = os.stat(path or STATE_PATH)
        return (st.st_mtime_ns, st.st_size, st.st_ino)
    except OSError:
        return None


def local_notice_paths():
    """Runtime notice files written by local memory governance (system + session)."""
    return (LOCAL_NOTICES_PATH, os.path.join(runtime_dir(), USER_NOTICES_NAME))


def local_notices_stamp():
    return tuple(state_stamp(p) for p in local_notice_paths())


def merge_local_notices(state):
    """Return state merged with any valid local runtime notices (never mutates caller dict)."""
    base = state if isinstance(state, dict) else {}
    extra = []
    for p in local_notice_paths():
        data = read_state(p)
        items = data.get("notices") if isinstance(data, dict) else None
        if isinstance(items, list):
            for n in items:
                if isinstance(n, dict) and isinstance(n.get("id"), str) and n["id"].strip():
                    extra.append(n)
    if not extra:
        return base
    merged = dict(base)
    existing = list(base.get("notices")) if isinstance(base.get("notices"), list) else []
    merged["notices"] = existing + extra
    return merged


def read_dnd():
    """True when the XFCE Do Not Disturb switch is on. Any failure means off."""
    try:
        r = subprocess.run(DND_CMD, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=2)
        return r.returncode == 0 and r.stdout.strip().lower() in ("true", "1", "yes")
    except Exception:
        return False


def acquire_lock(display):
    """Holds the per-display lock; returns the open file, or None when another instance has it."""
    import fcntl
    name = re.sub(r"[^A-Za-z0-9._-]", "", display or "") or "default"
    path = os.path.join(runtime_dir(), "spectranox-notifier-%s.lock" % name)
    try:
        fh = open(path, "a")
    except OSError:
        return None
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return None
    return fh


def open_settings(page, plan=""):
    """Settings on one page, or on the website's page of one plan (Settings opens it as its card does)."""
    where = ["--get-plan", plan] if plan else ["--page", page]
    try:
        subprocess.Popen([SETTINGS_CMD] + where, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    except Exception:
        pass


DEMO_TOASTS = [
    {"id": "demo-info", "severity": "info", "page": "updates",
     "title": "Spectranox OS 1.4.2 is available",
     "body": "A verified update with new AI models and security fixes is ready. Open Settings to "
             "review the changes and install it."},
    {"id": "demo-warning", "severity": "warning", "page": "license",
     "title": "License expires soon",
     "body": "Your license ends on 27 December (5 days left). Renew it to keep the AI features."},
    {"id": "demo-critical", "severity": "critical", "page": "notices",
     "title": "Scan scope changed by your administrator",
     "body": "Only the domains on your allow list may be scanned from now on. Scans of other hosts "
             "will be refused. This notice stays until you open it, and its text is long enough "
             "to show how a body is cut after three lines."},
]


# ----------------------------------------------------------------------------- GTK

def load_gui():
    """Imports GTK and returns the modules, or None when GTK or a display is not available."""
    try:
        import gi
        gi.require_version("Gtk", "3.0")
        gi.require_version("Gdk", "3.0")
        gi.require_version("PangoCairo", "1.0")
        import cairo
        from gi.repository import Gdk, Gio, GLib, Gtk, Pango, PangoCairo
    except Exception:
        return None
    try:
        if Gdk.Display.get_default() is None:
            return None
    except Exception:
        return None
    return {"cairo": cairo, "Gdk": Gdk, "Gio": Gio, "GLib": GLib, "Gtk": Gtk, "Pango": Pango,
            "PangoCairo": PangoCairo}


def make_toast_class(m):
    cairo, Gdk, Gtk, Pango, PangoCairo = m["cairo"], m["Gdk"], m["Gtk"], m["Pango"], m["PangoCairo"]
    GLib = m["GLib"]
    import math

    font_options = cairo.FontOptions()
    font_options.set_antialias(cairo.ANTIALIAS_GRAY)
    font_options.set_hint_style(cairo.HINT_STYLE_NONE)
    font_options.set_hint_metrics(cairo.HINT_METRICS_OFF)

    def rounded(cr, x, y, w, h, r):
        r = min(r, w / 2.0, h / 2.0)
        cr.new_sub_path()
        cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
        cr.close_path()

    def layout_for(cr, text, px, weight, width, lines):
        layout = PangoCairo.create_layout(cr)
        PangoCairo.context_set_font_options(layout.get_context(), font_options)
        fd = Pango.FontDescription()
        fd.set_family(UI_FONT)
        fd.set_weight(weight)
        fd.set_absolute_size(px * Pango.SCALE)
        layout.set_font_description(fd)
        layout.set_width(int(width * Pango.SCALE))
        layout.set_ellipsize(Pango.EllipsizeMode.END)
        if lines > 1:
            layout.set_wrap(Pango.WrapMode.WORD_CHAR)
            layout.set_height(-lines)
        layout.set_text(text, -1)          # plain text, never markup
        return layout

    class Toast(Gtk.Window):
        """One notice toast: an undecorated, unfocusable window painted with cairo."""

        def __init__(self, toast, on_click, on_close, stack_index=0):
            super().__init__(type=Gtk.WindowType.TOPLEVEL)
            self.toast = toast
            self.card = bool(toast.get("card"))        # a banner: lies on the desktop, below the windows
            self.lines = (4, 8) if self.card else (1, 3)     # of the title and of the text, at most
            self.on_click = on_click
            self.on_close = on_close
            self.stack_index = stack_index
            self.stack_offset = None        # pixels below the first toast's place (set by the demo)
            self.hover = None
            self.pressed = None
            self.regions = []
            self.set_title("Spectranox news" if self.card else "Spectranox notice")
            self.set_role("spectranox-banner" if self.card else "spectranox-notice")
            self.set_decorated(False)
            self.set_resizable(False)
            self.set_skip_taskbar_hint(True)
            self.set_skip_pager_hint(True)
            self.set_accept_focus(False)
            self.set_focus_on_map(False)
            if self.card:                              # as the widgets on the desktop are
                self.set_type_hint(Gdk.WindowTypeHint.DOCK)
                self.set_keep_below(True)
            else:
                self.set_type_hint(Gdk.WindowTypeHint.NOTIFICATION)
                self.set_keep_above(True)
            self.stick()
            self.set_app_paintable(True)
            visual = self.get_screen().get_rgba_visual()
            if visual is not None:
                self.set_visual(visual)
            self.area = Gtk.DrawingArea()
            self.area.add_events(Gdk.EventMask.BUTTON_PRESS_MASK | Gdk.EventMask.BUTTON_RELEASE_MASK |
                                 Gdk.EventMask.POINTER_MOTION_MASK | Gdk.EventMask.ENTER_NOTIFY_MASK |
                                 Gdk.EventMask.LEAVE_NOTIFY_MASK)
            self.area.connect("draw", self._on_draw)
            self.area.connect("motion-notify-event", self._on_motion)
            self.area.connect("leave-notify-event", self._on_leave)
            self.area.connect("button-press-event", self._on_press)
            self.area.connect("button-release-event", self._on_release)
            self.add(self.area)
            self.get_screen().connect("composited-changed", lambda *_a: self.relayout())
            self.relayout()

        # ---- geometry
        def metrics(self):
            screen = self.get_screen()
            display = screen.get_display()
            mon = display.get_primary_monitor() or display.get_monitor(0)
            geo = mon.get_geometry()
            s = max(0.6, min(geo.height / DESIGN_H, geo.width / DESIGN_W))
            return geo, s

        def relayout(self):
            geo, s = self.metrics()
            self.s = s
            w = int(round(min(TOAST_W * s, geo.width - 2 * TOAST_MARGIN_RIGHT * s)))
            w = max(w, 120)
            self.text_x = 26 * s
            self.pad_top = 14 * s
            self.pad_bottom = 15 * s
            self.gap = 4 * s
            self.close_box = 24 * s
            probe = cairo.Context(cairo.ImageSurface(cairo.FORMAT_ARGB32, 1, 1))
            title_w = w - self.text_x - 12 * s - self.close_box - 6 * s
            body_w = w - self.text_x - 18 * s
            tl = layout_for(probe, self.toast["title"], TITLE_PX * s, Pango.Weight.MEDIUM, title_w,
                            self.lines[0])
            self.title_h = tl.get_pixel_size()[1]
            self.body_h = 0
            if self.toast["body"]:
                bl = layout_for(probe, self.toast["body"], BODY_PX * s, Pango.Weight.NORMAL, body_w, self.lines[1])
                self.body_h = bl.get_pixel_size()[1]
            self.title_w, self.body_w = title_w, body_w
            h = self.pad_top + self.title_h + (self.gap + self.body_h if self.body_h else 0) + self.pad_bottom
            self.button = None
            if self.toast.get("button"):
                self.button_px = BUTTON_PX
                while True:                            # a long label gets smaller letters
                    bl = layout_for(probe, self.toast["button"], self.button_px * s, Pango.Weight.MEDIUM,
                                    body_w - 28 * s, 1)
                    if self.button_px <= 9.0 or not bl.is_ellipsized():
                        break
                    self.button_px -= 0.5
                self.button = (self.text_x, h - self.pad_bottom + 11 * s, bl.get_pixel_size()[0] + 28 * s, BUTTON_H * s)
                h += (11 + BUTTON_H) * s
            h = int(math.ceil(max(h, self.close_box + 20 * s)))
            x = geo.x + geo.width - TOAST_MARGIN_RIGHT * s - w
            y = geo.y + BAR_H * s + TOAST_GAP_TOP * s
            if self.stack_offset is not None:
                y += self.stack_offset
            else:
                y += self.stack_index * (h + TOAST_GAP_TOP * s)
            self.geom = (int(round(x)), int(round(y)), w, h)
            self.set_size_request(w, h)
            self.resize(w, h)
            self.move(self.geom[0], self.geom[1])
            self.update_shape()
            self.area.queue_draw()

        def is_cut(self, probe):
            """True when a part of the words does not fit and ends in dots."""
            s = self.s
            parts = [(self.toast["title"], TITLE_PX, Pango.Weight.MEDIUM, self.title_w, self.lines[0]),
                     (self.toast["body"], BODY_PX, Pango.Weight.NORMAL, self.body_w, self.lines[1])]
            if self.button:
                parts.append((self.toast["button"], self.button_px, Pango.Weight.MEDIUM, self.body_w - 28 * s, 1))
            return any(layout_for(probe, text, px * s, weight, width, lines).is_ellipsized()
                       for text, px, weight, width, lines in parts)

        def update_shape(self):
            w, h = self.geom[2], self.geom[3]
            if self.get_screen().is_composited():
                self.shape_combine_region(None)
                return
            surf = cairo.ImageSurface(cairo.FORMAT_A1, w, h)
            c2 = cairo.Context(surf)
            rounded(c2, 0, 0, w, h, TOAST_RADIUS * self.s)
            c2.fill()
            self.shape_combine_region(Gdk.cairo_region_create_from_surface(surf))

        # ---- painting
        def _on_draw(self, _widget, cr):
            s = self.s
            w, h = self.geom[2], self.geom[3]
            composited = self.get_screen().is_composited()
            cr.set_operator(cairo.OPERATOR_SOURCE)
            cr.set_source_rgba(0, 0, 0, 0 if composited else 1)
            cr.paint()
            cr.set_operator(cairo.OPERATOR_OVER)
            r = TOAST_RADIUS * s
            cr.set_source_rgba(FILL[0], FILL[1], FILL[2], 0.96 if composited else 1.0)
            rounded(cr, 0, 0, w, h, r)
            cr.fill()
            cr.set_line_width(1.0)
            cr.set_source_rgba(1, 1, 1, 0.23 if self.hover is not None else 0.14)
            rounded(cr, 0.5, 0.5, w - 1, h - 1, r - 0.5)
            cr.stroke()

            # severity bar
            colour = (BANNER_COLOURS if self.card else SEVERITY_COLOURS).get(self.toast["severity"],
                                                                             SEVERITY_COLOURS["info"])
            cr.set_source_rgb(*colour)
            bar_w = 3 * s
            rounded(cr, 12 * s, self.pad_top, bar_w, h - self.pad_top - self.pad_bottom, bar_w / 2.0)
            cr.fill()

            # title and body
            tl = layout_for(cr, self.toast["title"], TITLE_PX * s, Pango.Weight.MEDIUM, self.title_w,
                            self.lines[0])
            cr.set_source_rgb(1, 1, 1)
            cr.move_to(self.text_x, self.pad_top)
            PangoCairo.show_layout(cr, tl)
            if self.body_h:
                bl = layout_for(cr, self.toast["body"], BODY_PX * s, Pango.Weight.NORMAL, self.body_w,
                                self.lines[1])
                cr.set_source_rgba(1, 1, 1, 0.80)
                cr.move_to(self.text_x, self.pad_top + self.title_h + self.gap)
                PangoCairo.show_layout(cr, bl)

            if self.button:
                bx, by, bw, bh = self.button
                over = self.hover == "button"
                rounded(cr, bx, by, bw, bh, 8 * s)
                cr.set_source_rgba(1, 1, 1, 0.14 if over else 0.07)
                cr.fill()
                cr.set_line_width(1.0)
                cr.set_source_rgba(1, 1, 1, 0.45 if over else 0.26)
                rounded(cr, bx + 0.5, by + 0.5, bw - 1, bh - 1, 8 * s - 0.5)
                cr.stroke()
                bl = layout_for(cr, self.toast["button"], self.button_px * s, Pango.Weight.MEDIUM,
                                self.body_w - 28 * s, 1)
                cr.set_source_rgb(1, 1, 1)
                cr.move_to(bx + 14 * s, by + (bh - bl.get_pixel_size()[1]) / 2.0)
                PangoCairo.show_layout(cr, bl)

            # the "x"
            cb = self.close_box
            cx0, cy0 = w - 10 * s - cb, 9 * s
            if self.hover == "close":
                cr.set_source_rgba(1, 1, 1, 0.10)
                rounded(cr, cx0, cy0, cb, cb, 6 * s)
                cr.fill()
            arm = 4.2 * s
            ccx, ccy = cx0 + cb / 2.0, cy0 + cb / 2.0
            cr.set_line_width(1.6 * s)
            cr.set_line_cap(cairo.LINE_CAP_ROUND)
            cr.set_source_rgba(1, 1, 1, 0.95 if self.hover == "close" else 0.6)
            cr.move_to(ccx - arm, ccy - arm)
            cr.line_to(ccx + arm, ccy + arm)
            cr.move_to(ccx + arm, ccy - arm)
            cr.line_to(ccx - arm, ccy + arm)
            cr.stroke()
            self.regions = [(cx0, cy0, cb, cb, "close")] + ([self.button + ("button",)] if self.button else [])
            if not self.card:                          # a banner does something only where its button is
                self.regions.append((0, 0, w, h, "body"))
            return True

        # ---- input
        def region_at(self, x, y):
            for rx, ry, rw, rh, key in self.regions:
                if rx <= x <= rx + rw and ry <= y <= ry + rh:
                    return key
            return None

        def _on_motion(self, _w, ev):
            key = self.region_at(ev.x, ev.y)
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
            self.pressed = self.region_at(ev.x, ev.y)
            return True

        def _on_release(self, _w, ev):
            key = self.region_at(ev.x, ev.y)
            pressed, self.pressed = self.pressed, None
            if ev.button != 1 or key is None or key != pressed:
                return True
            if key == "close":
                GLib.idle_add(self.on_close, self)
            else:
                GLib.idle_add(self.on_click, self)
            return True

    return Toast


class Notifier:
    """The queue, the state watch and the one visible toast."""

    def __init__(self, m, once=False, demo=False):
        self.m = m
        self.Toast = make_toast_class(m)
        self.once = once
        self.demo = demo
        self.queue = []
        self.current = None
        self.timer = None
        self.stamp = None
        self.local_stamp = None
        self.monitor = None
        self.shown = [] if demo else load_shown()
        self.demo_windows = []
        # what stays remembered after this session: the website's pop-ups and the banners closed
        self.site_shown = [] if demo else load_shown(user_path(SITE_SHOWN_NAME))
        self.shown += [i for i in self.site_shown if i not in self.shown]
        self.closed = [] if demo else load_shown(user_path(BANNERS_CLOSED_NAME))
        self.banner = None
        self.banners = []                              # the ones of the newest state that were not closed
        self.banner_looked = None                      # when that was looked at (time.monotonic)
        self.banner_wait = 0.0                         # no banner before this time

    # ---- state
    def start(self):
        GLib = self.m["GLib"]
        if self.demo:
            # The samples are stacked by their real heights (a toast is as tall as its text).
            offset = 0.0
            for i, t in enumerate(DEMO_TOASTS):
                win = self.Toast(dict(t), self._demo_click, self._demo_close, stack_index=i)
                win.stack_offset = offset
                win.relayout()
                offset += win.geom[3] + TOAST_GAP_TOP * win.metrics()[1]
                self.demo_windows.append(win)
                win.show_all()
            return
        try:
            gfile = self.m["Gio"].File.new_for_path(STATE_PATH)
            self.monitor = gfile.monitor_file(self.m["Gio"].FileMonitorFlags.NONE, None)
            self.monitor.connect("changed", lambda *_a: self.check(force=True))
        except Exception:
            self.monitor = None
        self.check(force=True)
        if self.once:
            GLib.idle_add(self._quit_if_idle)
        else:
            GLib.timeout_add_seconds(POLL_SECONDS, self._poll)

    def _poll(self):
        self.check()
        self.check_banner()
        return True

    # ---- the banner on the desktop
    def check_banner(self, state=None):
        """Shows, changes or takes away the card. Without a new state only now and then: the day a
        banner ends comes, and Do Not Disturb is turned on or off."""
        try:
            if self.once or self.demo:
                return
            now = time.monotonic()
            if state is None:
                if self.banner_looked is not None and now - self.banner_looked < BANNER_LOOK_SECONDS \
                        and not (self.banner is None and self.banners and now >= self.banner_wait):
                    return
                state = read_state()
            self.banner_looked = now
            self.banners = desktop_banners(state, self.closed)
            showing = self.banner.toast if self.banner is not None else None
            same = next((b for b in self.banners if showing and b["id"] == showing["id"]), None)
            due = same or (self.banners[0] if self.banners and (showing or now >= self.banner_wait) else None)
            if due is not None and read_dnd():
                due = None
                self.banner_wait = now + BANNER_LOOK_SECONDS      # looked at again then
            if due == showing:
                return
            if self.banner is not None:
                self._banner_away()
            if due is not None:
                self.banner = self.Toast(due, self._banner_clicked, self._banner_closed)
                self._place_banner()
                self.banner.show_all()
        except Exception:
            pass

    def _place_banner(self):
        """Under the toast that is on the screen, or in its place when there is none."""
        if self.banner is None:
            return
        below = self.current.geom[3] + TOAST_GAP_TOP * self.current.s if self.current is not None else 0.0
        if self.banner.stack_offset != below:
            self.banner.stack_offset = below
            self.banner.relayout()

    def _banner_away(self):
        win, self.banner = self.banner, None
        win.destroy()

    def _banner_clicked(self, win):
        open_settings(win.toast["target"], win.toast["edition"])
        return self._banner_closed(win)

    def _banner_closed(self, win):
        """Closed by the person: this banner never comes back, and the next one waits."""
        if win is not self.banner:
            return False
        self.closed.append(win.toast["id"])
        del self.closed[:-SHOWN_LIMIT]
        save_for_user(self.closed, BANNERS_CLOSED_NAME)
        self.banner_wait = time.monotonic() + BANNER_GAP_SECONDS
        self.banners = [b for b in self.banners if b["id"] != win.toast["id"]]
        self._banner_away()
        return False

    def check(self, force=False):
        try:
            stamp = state_stamp()
            lstamp = local_notices_stamp()
            if not force and stamp == self.stamp and lstamp == self.local_stamp:
                return False
            self.stamp = stamp
            self.local_stamp = lstamp
            raw_state = read_state()
            self.check_banner(raw_state)
            state = merge_local_notices(raw_state)
            self.withdraw(state)
            known = set(self.shown) | {t["id"] for t in self.queue}
            if self.current is not None:
                known.add(self.current.toast["id"])
            due = decide(state, known, False)
            if not due:
                return False
            toasts = due
            if any(t["severity"] != "critical" for t in due) and read_dnd():
                toasts = decide(state, known, True)
            # everything due counts as handled, also what Do Not Disturb hid: the bell keeps it unread
            self.shown.extend(t["id"] for t in due)
            del self.shown[:-SHOWN_LIMIT]
            save_shown(self.shown)
            fresh = [t["id"] for t in due if t["id"].startswith(SITE_NOTICE)]
            if fresh:
                self.site_shown.extend(fresh)
                del self.site_shown[:-SHOWN_LIMIT]
                save_for_user(self.site_shown, SITE_SHOWN_NAME)
            self.queue.extend(toasts)
            self.pump()
        except Exception:
            pass
        return False

    def withdraw(self, state):
        """Takes away the toasts of notices that ended or were read elsewhere, on the screen and
        in the queue. A state that could not be read changes nothing. A notice of the system
        (a license, an update) that ended may show again when the same thing happens again."""
        notices = state.get("notices") if isinstance(state, dict) else None
        if not isinstance(notices, list):
            return
        listed = {n["id"] for n in notices if isinstance(n, dict) and isinstance(n.get("id"), str)}
        unread = {n["id"] for n in notices if isinstance(n, dict) and isinstance(n.get("id"), str)
                  and not n.get("read")}
        self.queue = [t for t in self.queue if t["id"] in unread]
        kept = [i for i in self.shown if not i.startswith(SYSTEM_NOTICE) or i in listed]
        if kept != self.shown:
            self.shown = kept
            save_shown(self.shown)
        if self.current is not None and self.current.toast["id"] not in unread:
            self._closed(self.current)

    # ---- toasts
    def pump(self):
        if self.current is not None or not self.queue:
            return
        toast = self.queue.pop(0)
        win = self.Toast(toast, self._clicked, self._closed)
        self.current = win
        self._place_banner()
        win.show_all()
        if toast["severity"] != "critical":
            self.timer = self.m["GLib"].timeout_add(AUTO_DISMISS_MS, self._expire, win)

    def _expire(self, win):
        if win is not self.current:
            return False
        if win.hover is not None:
            self.timer = self.m["GLib"].timeout_add(HOVER_GRACE_MS, self._expire, win)
            return False
        self.timer = None
        self._closed(win)
        return False

    def _clicked(self, win):
        open_settings(win.toast.get("page") or "notices")
        self._closed(win)
        return False

    def _closed(self, win):
        if win is not self.current:
            return False
        if self.timer is not None:
            try:
                self.m["GLib"].source_remove(self.timer)
            except Exception:
                pass
            self.timer = None
        self.current = None
        win.destroy()
        self.pump()
        self._place_banner()
        if self.once:
            self._quit_if_idle()
        return False

    def _quit_if_idle(self):
        if self.current is None and not self.queue:
            self.m["Gtk"].main_quit()
        return False

    # ---- demo
    def _demo_click(self, win):
        open_settings(win.toast.get("page") or "notices")
        return self._demo_close(win)

    def _demo_close(self, win):
        if win in self.demo_windows:
            self.demo_windows.remove(win)
            win.destroy()
        if not self.demo_windows:
            self.m["Gtk"].main_quit()
        return False


def _set_process_name(name):
    """Set /proc/<pid>/comm so earlyoom protects this notice agent under low-RAM pressure."""
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(15, name.encode("ascii", "ignore")[:15], 0, 0, 0)
    except Exception:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="spectranox-notifier",
                                 description="Shows Spectranox notices as toasts under the top bar.")
    ap.add_argument("--once", action="store_true",
                    help="process the current state and exit when the queue is empty")
    ap.add_argument("--demo", action="store_true", help="show one sample toast of each severity")
    args = ap.parse_args(argv)
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return 0
    m = load_gui()
    if m is None:
        return 0
    lock = None
    if not args.demo:
        lock = acquire_lock(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        if lock is None:
            return 0
    _set_process_name("spectranox-noti")
    import signal
    GLib, Gtk = m["GLib"], m["Gtk"]
    try:
        from gi.repository import GLibUnix
        signal_add = GLibUnix.signal_add
    except Exception:
        signal_add = GLib.unix_signal_add
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal_add(GLib.PRIORITY_DEFAULT, sig, lambda *_a: (Gtk.main_quit(), False)[1])
        except Exception:
            pass
    try:
        Notifier(m, once=args.once, demo=args.demo).start()
        Gtk.main()
    finally:
        if lock is not None:
            lock.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
