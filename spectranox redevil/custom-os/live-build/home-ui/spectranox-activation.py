#!/usr/bin/env python3
"""Spectranox Security OS: the license screen shown after the boot animation.

The desktop does not start until a license key has been verified online. A
machine that was activated before is recognised by the license server and
passes without typing the key again. Exit status 0 means "activated".

The screen is drawn from the owner's design (1671 x 941 pixels, kept in
activation-design/): every position, size and colour below is a measurement of
that picture, scaled to the real screen. Text is Inter, the font of the
Spectranox desktop and the closest to the design's lettering of the fonts in
the OS; the design's own lines are placed word by word where the picture has
them. The "SPECTRANOX" wordmark is the brand artwork itself, not a font, and
the shield is traced from the design (scripts/make-activation-shield.py).
scripts/compare-activation-screen.py measures a screenshot against the design.

It runs on a bare X server with no window manager, so it sizes itself to the
monitor, takes the keyboard focus itself and keeps every panel inside one
window. Pages: "license" (the design), "network" (Wi-Fi, reached with Back or
the Wi-Fi symbol) and "help" (where to find the key).

Two more pages show what can be bought (llm/spectranox_plans.py asks the website):

  "plans"         the plans side by side, each with its price, what it includes and
                  one button. Asked in the background when the page opens and every
                  REFRESH_SECONDS while it is shown, so a price changed on the website
                  appears here without a restart. Nothing about this computer is sent.
                  A license that ran out or was taken back can be had again: its card
                  says "Renew". Which card has the filled button is the library's choice.
                  One load runs at a time; one that never comes back is given up after
                  PLANS_GIVE_UP_SECONDS and the next refresh tries again.
  "plan_go"       "Continue on the website": this screen runs before any desktop, so
                  it cannot open a browser. It shows the address in large letters and,
                  when the image has the QR library, a code for a phone camera.

These two pages only show and lead to the website. They decide nothing about a key.

The same screen carries the user's account (llm/spectranox_account.py):

  "account"       right after the license is verified, the person registers an
                  e-mail address, a phone number and a password. The password
                  becomes the system password; the account is what resets it
                  when it is forgotten. `spectranox-activation --account` shows
                  this page on a machine that is activated but has no account.
  "recover",      `spectranox-activation --recover` resets a forgotten system
  "recover_code", password: the account's e-mail address and phone number, the
  "recover_new"   one-time code that was sent (or one from support), then a new
                  password.

These pages are not in the design picture. They are built from the design's own
parts: its heading, its two lines, its field, its button, its link, its status line.
"""
import importlib.util
import math
import os
import re
import shutil
import subprocess
import sys
import threading
import warnings

import cairo
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
gi.require_version("Pango", "1.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Gdk, GdkPixbuf, GLib, Gtk, Pango, PangoCairo  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
guard = None
for _cand in ("/usr/local/lib/spectranox/spectranox_guard.py",
              os.path.join(HERE, "spectranox_guard.py"),
              os.path.join(HERE, "..", "..", "llm", "spectranox_guard.py")):
    if os.path.isfile(_cand):
        try:
            _spec = importlib.util.spec_from_file_location("spectranox_guard", _cand)
            guard = importlib.util.module_from_spec(_spec)
            _spec.loader.exec_module(guard)
            for _name in ("license_status", "is_activated", "activate_license", "detail_log", "MSG_FORMAT"):
                getattr(guard, _name)
        except Exception:
            # There, but it cannot be used (cut off by an update that was interrupted, empty, not
            # readable): told like a missing one in main(), never with a traceback.
            guard = None
        break

# The user's account (registration and password recovery). An image without the
# module shows the license page only.
account = None
if guard is not None:
    sys.modules.setdefault("spectranox_guard", guard)     # the account module uses this same guard
    for _cand in ("/usr/local/lib/spectranox/spectranox_account.py",
                  os.path.join(HERE, "spectranox_account.py"),
                  os.path.join(HERE, "..", "..", "llm", "spectranox_account.py")):
        if os.path.isfile(_cand):
            try:
                _spec = importlib.util.spec_from_file_location("spectranox_account", _cand)
                account = importlib.util.module_from_spec(_spec)
                sys.modules["spectranox_account"] = account
                _spec.loader.exec_module(account)
            except Exception:                             # a broken module must not stop activation
                sys.modules.pop("spectranox_account", None)
                account = None
            break

NMCLI = os.environ.get("SPECTRANOX_NMCLI") or "nmcli"
DEBUG = os.environ.get("SPECTRANOX_ACTIVATION_DEBUG") == "1"     # test runs only
ASSET_DIRS = ("/usr/local/share/spectranox-activation", os.path.join(HERE, "activation"))
SHIELD_FILES = ("/usr/share/icons/hicolor/scalable/apps/spectranox-shield.svg",
                os.path.join(HERE, "activation", "spectranox-shield.svg"))

# ---- the design -------------------------------------------------------------
DW, DH = 1671.0, 941.0
FONT = "Inter"
WHITE = (1.0, 1.0, 1.0)
CYAN = (0x19 / 255, 0xf1 / 255, 0xf2 / 255)
SOFT = (0.62, 0.70, 0.78)                       # secondary text on the added pages
ERROR = (1.0, 0.45, 0.52)
GOOD = (0.30, 0.92, 0.62)
WARN = (1.0, 0.78, 0.34)
PAGE_BG = (0.0, 2 / 255, 14 / 255)
FIELD_FILL = (1 / 255, 8 / 255, 24 / 255)
BUTTON = (1 / 255, 60 / 255, 253 / 255)
LINE = (0x1b / 255, 0x3a / 255, 0x7a / 255)
ACCENT = (0x1d / 255, 0x8f / 255, 1.0)          # the blue of the Spectranox name (#1D8FFF)
CARD_FILL = (2 / 255, 9 / 255, 27 / 255)

FIELD = (163.5, 480.5, 647.4, 73.1)             # the key field: outer edge of its outline (x, y, w, h)
# The outline's colour from its left end to its right end, as the design has it
# along the top and along the bottom (position 0..1, red, green, blue).
FIELD_TOP = ((0.000, 20, 100, 232), (0.022, 28, 102, 219), (0.056, 34, 109, 218), (0.087, 39, 139, 224),
             (0.097, 42, 152, 229), (0.106, 48, 185, 237), (0.115, 52, 211, 237), (0.125, 58, 228, 241),
             (0.745, 57, 229, 240), (0.767, 56, 219, 237), (0.798, 50, 191, 232), (0.829, 42, 172, 228),
             (0.860, 40, 161, 230), (0.891, 36, 132, 225), (0.921, 28, 103, 216), (0.968, 31, 107, 227),
             (1.000, 20, 94, 229))
FIELD_BOTTOM = ((0.000, 24, 98, 232), (0.022, 24, 97, 223), (0.056, 36, 110, 215), (0.069, 38, 124, 222),
                (0.078, 48, 140, 232), (0.087, 57, 171, 239), (0.097, 52, 192, 230), (0.106, 58, 214, 237),
                (0.134, 59, 221, 235), (0.798, 60, 219, 237), (0.813, 62, 209, 239), (0.829, 56, 190, 232),
                (0.860, 50, 177, 232), (0.875, 49, 160, 232), (0.891, 41, 150, 223), (0.921, 40, 133, 222),
                (0.937, 35, 116, 219), (0.968, 33, 106, 216), (1.000, 23, 100, 233))
BUTTON_BOX = (163.6, 592.3, 648.75, 75.1)
KEY_FONT_SIZE, KEY_SPACING = 24.4, 0.04
KEY_PATTERN = "XXXXX-XXXXX-XXXXX-XXXXX-XXXXX"

# Text styles: (size, sideways stretch, letter spacing). Each was fitted to the
# design picture, line by line, so the OS font covers the same pixels as the
# design's lettering (live-build/scripts/compare-activation-screen.py checks it).
TITLE = (61.58, 1.047, -1.11)
BODY = (27.21, 1.063, -0.054)
LABEL = (30.63, 0.930, 0.0)
ACTION = (30.63, 0.921, 0.92)                   # the words on the main button
LINK = (24.49, 1.017, -0.88)
BACK = (26.54, 1.087, -0.85)
LANGUAGE = (23.87, 0.994, -0.62)
TITLE_BASE, BODY_BASE = 300.52, (349.95, 384.27)   # the baselines of the design's heading and two lines
SHIELD_BOX = (164.0, 50.0, 68.0, 79.0)          # where activation/shield.png sits in the design
WORDMARK_BOX = (242.0, 61.5, 318.0, 21.81)

# The design's own lines, word by word (its tagline letter by letter): the left
# edge the design picture gives each piece and how much wider or narrower than
# the OS font it draws it, found by laying the font over the picture.
#   name: (weight, size, letter spacing, baseline y, ((text, left, stretch), ...))
_BOLD, _MEDIUM, _PLAIN = Pango.Weight.BOLD, Pango.Weight.MEDIUM, Pango.Weight.NORMAL
DESIGN_LINES = {
    "title": (_BOLD, 61.58, -1.11, 300.52, (("Verify", 156.50, 1.077), ("your", 358.98, 1.027),
                                            ("license", 513.83, 1.027))),
    "sub1": (_PLAIN, 27.21, -0.054, 349.95, (("Enter", 165.25, 1.093), ("your", 242.70, 1.063),
                                             ("product", 312.04, 1.083), ("key", 426.73, 1.043),
                                             ("to", 477.96, 1.103), ("activate", 511.94, 1.113),
                                             ("Spectranox", 631.06, 1.083))),
    "sub2": (_PLAIN, 28.30, 0.68, 384.27, (("Security", 164.00, 0.977), ("OS", 284.51, 0.997), (".", 325.3, 0.997))),
    "label": (_BOLD, 30.63, 0.0, 459.76, (("License", 165.75, 0.930), ("key", 280.36, 0.950))),
    "button": (_BOLD, 30.63, 0.92, 639.01, (("Verify", 343.25, 0.911), ("and", 438.56, 0.921),
                                            ("activate", 499.61, 0.941))),
    "link": (_MEDIUM, 24.49, -0.88, 714.90, (("Where", 349.75, 1.027), ("can", 430.89, 0.987),
                                             ("I", 476.78, 1.047), ("find", 486.66, 1.037),
                                             ("my", 537.30, 1.047), ("key?", 577.82, 1.037))),
    "security": (_PLAIN, 22.30, 2.12, 82.44, (("SECURITY", 577.50, 0.993), ("OS", 712.31, 1.033))),
    "tagline": (_PLAIN, 19.0, 0.0, 116.28, tuple(zip(
        "AIPoweredSecurityTestingOS",
        (242.75, 262.50, 283.75, 301.00, 318.50, 340.50, 358.50, 371.50, 389.00, 418.75, 438.50, 457.50, 476.75,
         496.25, 511.25, 524.25, 539.50, 571.25, 590.75, 610.00, 628.25, 644.00, 657.50, 676.75, 711.00, 733.75),
        (1.0,) * 26))),
}

# ---- the account pages -------------------------------------------------------
ACCOUNT_PAGES = ("account", "recover", "recover_code", "recover_new")
HOME_PAGES = {"activate": "license", "account": "account", "recover": "recover"}   # the first page of each mode
# Where each page writes its status line (the busy spinner repaints only that line).
STATUS_Y = {"license": 752.0, "help": 752.0, "network": 826.0, "account": 842.0, "recover": 750.0,
            "recover_code": 752.0, "recover_new": 750.0, "plans": 540.0, "plan_go": 752.0}
# Their forms: a label over each field, in the column of the design's key field.
FORM_X, FORM_W, ROW_H = 163.5, 647.4, 56.0
ROWS = (446.0, 540.0, 634.0)                    # the top of the field in each row
HALF_W, HALF_X = 316.7, 494.2                   # two fields side by side: the width of each, the left of the second
TALL_BUTTON = (164.0, 708.0, 648.0, 72.0)       # the main button under three rows, and the links under it
TALL_LINK_Y = 798.0
SHORT_BUTTON = (164.0, 614.0, 648.0, 72.0)      # the same under two rows
SHORT_LINK_Y = 704.0
MSG_NO_ACCOUNT = ("This system has no account, so its password cannot be reset here. "
                  "Contact support and give the device ID below.")
MSG_DISABLED = "The account of this system is disabled. Contact support."
# What is said when something unexpected happened. Never the exception or its name: that goes
# to the root-only detail log (docs/ERROR-MESSAGES.md).
MSG_CHECK_FAILED = "The key could not be checked just now. Try again in a moment."
MSG_WENT_WRONG = "Something went wrong. Try again."
MSG_CANNOT_START = "spectranox-activation: this screen cannot start on this system."
# What the person typed wrong; any other refusal also offers "Do this later".
TYPING_CODES = ("bad_email", "bad_phone", "weak_password")

# ---- the plans pages ---------------------------------------------------------
PLAN_PAGES = ("plans", "plan_go")
MAX_PLANS = 4                                   # cards that fit side by side
PLANS_REFRESH_SECONDS = 60                      # used when the plans library names no time of its own
PLANS_ENTRY = "No key yet? Activate your Free License"
PLANS_ENTRY_BOX = (164.0, 800.0, 648.0, 48.0)   # on the license page, under the status line
PLANS_TOP, PLANS_HEIGHT = 300.0, 508.0          # the cards
PLANS_SITE_QR = 170.0                           # the side of the website's code, when the plans could not be loaded
PLANS_RETRY_SIZE = (170.0, 46.0)                # "Try again" (beside the code when there is one)
PLANS_GIVE_UP_SECONDS = 30.0                    # a load that has not come back by then is given up
PLANS_VEIL = 0.6                                # how much the picture behind the cards is darkened
# An offer (a lower price for a time): one strip above the cards, which then begin lower, and
# one more row under the price of every card.
PLANS_OFFER_STRIP = (276.0, 36.0)               # the strip: its top and its height
PLANS_OFFER_SHIFT = 40.0                        # how much lower the cards begin under the strip
PLAN_OFFER_ROW = 30.0                           # the row "Save ... Ends ..." under the price
MSG_PLANS_LOADING = "Loading plans\u2026"
MSG_PLANS_NOT_SHOWN = "The plans cannot be shown on this computer right now. You can see them on the website."
MSG_PLANS_NOT_FRESH = "These plans could not be refreshed just now. A price may have changed."
PLAN_BUTTONS = {"current": "Your plan", "upgrade": "Upgrade", "downgrade": "Downgrade", "get": "Get this plan",
                "renew": "Renew"}
# The free (student) edition's button says "Start For Free" unless the website sets its own.
FREE_BUTTON = "Start For Free"
# How the page "Continue on the website" starts, by what the chosen button does.
PLAN_GO_LINES = {"upgrade": "To upgrade to {plan}, open this address on a phone or another computer:",
                 "downgrade": "To change to {plan}, open this address on a phone or another computer:",
                 "get": "To get {plan}, open this address on a phone or another computer:",
                 "renew": "To renew {plan}, open this address on a phone or another computer:"}
# The website refused this computer for its place (docs/COMPUTER-LIMIT.md): the two ways on, in
# place of the way to the free license, and what their page says.
PLACE_CODES = ("device_limit", "device_removed")
PLACE_UPGRADE, PLACE_MANAGE = "Upgrade", "Manage my computers"
PLACE_BOXES = ((164.0, 800.0, 252.0, 48.0), (432.0, 800.0, 380.0, 48.0))
PLACE_GO_LINES = {"upgrade": "To use your key on more computers, open this address on a phone or another computer:",
                  "manage": "To see your computers or remove one, open this address on a phone or another computer:"}
PLACE_GO_AFTER = "The website asks you to sign in. When you are done there, come back here and type your license key."
PLAN_GO_SCAN = "Or point your phone camera at this code."
PLAN_SCAN_WIDTH = 450.0                         # room for those words on one row, beside a code
PLAN_GO_AFTER = ("The website asks you to sign in and shows the next steps. When you have your license key, "
                 "come back here and type it.")
PLANS_ELSEWHERE = "On a phone or another computer, open:"
PLANS_TITLE = "Choose your plan"
PLANS_LINE_GET = "Choose a plan to see how to get it on the Spectranox website."
PLANS_LINE_HELD = "Your plan is marked. Choose another one to change it on the Spectranox website."
# A license that ran out or was taken back: its plan can be had again (the first where the name fits).
PLANS_LINE_ENDED = "Your license for {plan} has ended. Renew it, or choose another plan."
PLANS_LINE_ENDED_SHORT = "Your license has ended. Renew it, or choose another plan."
MSG_PLANS_NO_ANSWER = "The plans could not be loaded. Check the internet connection and try again."
PLANS_MORE = "More on the website"               # the last row of a list that is too long for its card
PLANS_AGAIN = "Try again"
PLAN_GO_TITLE = "Continue on the website"
PLAN_GO_KEY = "I have my license key"
# A banner of the website (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2): between the name of the OS
# and the heading of the license page, and above the cards of the plans page. One at a time.
BANNER_SPACE = (164.0, 138.0, 648.0, 102.0)     # on the license page: the free space; the banner is in its middle
PLANS_BANNER = (284.0, 54.0)                    # on the plans page: its top and its height
PLANS_BANNER_SHIFT = 58.0                       # how much lower the cards begin under it
BANNER_TURN_SECONDS = 8                         # the next one, when there are several
BANNER_COLOURS = {"info": ACCENT, "offer": GOOD, "warning": WARN}
SITE_ASK_SECONDS = 19.0                         # the control service is back before this



def _hint(text):
    """The account's masked address as it may be drawn: only a text of that shape (the account
    library decides), never whatever else the account service or a file holds."""
    clean = getattr(account, "clean_hint", None)
    return clean(text) if callable(clean) else ""


FONT_OPTIONS = cairo.FontOptions()
FONT_OPTIONS.set_antialias(cairo.ANTIALIAS_GRAY)
FONT_OPTIONS.set_hint_style(cairo.HINT_STYLE_NONE)
FONT_OPTIONS.set_hint_metrics(cairo.HINT_METRICS_OFF)


def exact_text(context):
    """Letters at their true positions instead of snapped to whole pixels, so
    text has the measured width at every screen size."""
    PangoCairo.context_set_font_options(context, FONT_OPTIONS)
    if hasattr(context, "set_round_glyph_positions"):
        context.set_round_glyph_positions(False)


def fault(code, what, exc=None):
    """The detail of a fault, for root only (the detail log). Nothing is shown or printed."""
    try:
        guard.detail_log("license_screen", code,
                         what if exc is None else f"{what}: {type(exc).__name__}: {exc}")
    except Exception:
        pass


def sibling(name):
    """One of the OS's own libraries, loaded from its file once. None when it is not there or
    cannot be used: the plans pages then say so in plain words, and the license page is as it
    was. Loaded only when the plans page is opened, so nothing here can hold activation up."""
    if name in sys.modules:
        return sys.modules[name]
    for folder in ("/usr/local/lib/spectranox", HERE, os.path.join(HERE, "..", "..", "llm")):
        path = os.path.join(folder, name + ".py")
        if os.path.isfile(path):
            try:
                spec = importlib.util.spec_from_file_location(name, path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                sys.modules[name] = module
            except Exception as exc:
                sys.modules.pop(name, None)
                fault("plans_part", f"loading {name} from {path}", exc)
                return None
            return module
    fault("plans_part", f"{name} is not installed")
    return None


def qr_modules(text):
    """The squares of a QR code for `text` (rows of True and False), or None when the image
    has no QR library or the text does not fit one."""
    try:
        import qrcode
        code = qrcode.QRCode(border=0, error_correction=qrcode.constants.ERROR_CORRECT_M)
        code.add_data(text)
        code.make(fit=True)
        rows = [[bool(cell) for cell in row] for row in code.modules]
        return rows if rows and all(len(row) == len(rows) for row in rows) else None
    except Exception as exc:
        fault("no_qr_code", "making the code for the website address", exc)
        return None


def place_address(kind, endpoints, plans_page):
    """The page of the website behind "Upgrade" (the plans) or "Manage my computers" (the person's
    own Security OS page, the folder of the pages that sell a plan)."""
    eps = endpoints if isinstance(endpoints, dict) else {}
    plans = eps.get("plans_url") or plans_page
    buy = str(eps.get("buy_page") or "").rstrip("/")
    if kind == "manage" and buy.endswith("/buy"):
        return buy[:-len("/buy")] + "#computers"        # straight to the list of computers
    return str(eps.get("account_url") or plans) if kind == "manage" else str(plans)


def plan_offer(card):
    """The offer of a card as the plans library gives it (a lower price for a time), taken in
    as plain texts, or None when the card has none or a part of it is missing."""
    offer = card.get("offer")
    if not isinstance(offer, dict) or card.get("free") is True:
        return None
    texts = {}
    for key, name, needed in (("label", "label", True), ("price_text", "price", True), ("was_text", "was", True),
                              ("save_text", "save", True), ("ends_text", "ends", False),
                              ("banner", "banner", True)):
        value = offer.get(key)
        if not isinstance(value, str) or (needed and not value.strip()):
            return None
        texts[name] = value.strip()
    if texts["was"] != str(card.get("price_text") or "").strip():
        return None                                   # the price that is struck through is the card's own
    saved = offer.get("save_paise")
    texts["saved"] = saved if type(saved) is int and saved > 0 else 0
    texts["scope"] = offer["scope"] if offer.get("scope") in ("user", "group") else "all"
    return texts


def plans_banner(cards):
    """The sentence of the strip above the cards: the one of the offer that saves the most
    money (the first of them when two save the same), "" when no card has an offer."""
    best = None
    for card in cards if isinstance(cards, list) else []:
        offer = card.get("offer") if isinstance(card, dict) else None
        if offer and (best is None or offer["saved"] > best["saved"]):
            best = offer
    return best["banner"] if best else ""


def site_banners(raw, place):
    """The banners of the website as this screen shows them. The plans library has checked every
    word; a button that would lead nowhere here is left out (there are no notices before the
    desktop, and the plans page does not open itself)."""
    out = []
    for b in raw if isinstance(raw, list) else []:
        if not isinstance(b, dict) or not isinstance(b.get("style"), str) or b["style"] not in BANNER_COLOURS:
            continue
        title, text = (" ".join(b[key].split()) if isinstance(b.get(key), str) else "" for key in ("title", "text"))
        if not title or not text:
            continue
        button = b.get("button") if isinstance(b.get("button"), dict) else {}
        label, target, edition = (button[key].strip() if isinstance(button.get(key), str) else ""
                                  for key in ("label", "target", "edition"))
        if not label or not ((target == "plans" and place != "plans") or (target == "edition" and edition)):
            label = target = edition = ""
        out.append({"id": str(b.get("id") or ""), "style": b["style"], "title": title, "text": text,
                    "label": label, "target": target, "edition": edition})
    return out


def plan_card(card):
    """One card as the plans library gives it, taken in as plain texts (the library has
    cleaned what the website sent). None when it is not a card."""
    if not isinstance(card, dict) or not str(card.get("label") or "").strip():
        return None
    action = card.get("action") if card.get("action") in PLAN_BUTTONS else "get"
    lines = []
    for line in card.get("lines") if isinstance(card.get("lines"), list) else []:
        if isinstance(line, dict) and str(line.get("text") or "").strip():
            lines.append((str(line.get("kind") or "more"), str(line["text"]).strip()))
    url = str(card.get("url") or "")
    if action == "current" or not url.startswith(("https://", "http://")):
        url = ""
    # The filled button is the library's choice alone ("emphasis"), and never a way down or a
    # button that leads nowhere.
    emphasis = card.get("emphasis") is True and action != "downgrade" and bool(url)
    is_free = card.get("free") is True
    # The free edition's acquire button says "Start For Free"; a free card shown as a downgrade,
    # renew or current plan keeps its ordinary word.
    default_button = FREE_BUTTON if (is_free and action == "get") else PLAN_BUTTONS[action]
    return {"id": str(card.get("id") or ""), "label": str(card["label"]).strip(),
            "price": str(card.get("price_text") or "").strip(), "per": str(card.get("per_text") or "").strip(),
            "lines": lines, "action": action, "current": action in ("current", "renew"),
            "button": str(card.get("button") or default_button).strip(), "url": url,
            "free": is_free, "emphasis": emphasis, "offer": plan_offer(card)}


def plan_cards(cards):
    """The cards of the page from the library's list: at most MAX_PLANS, and at most one of
    them with the filled button."""
    cards = cards if isinstance(cards, list) else []
    out = [c for c in (plan_card(card) for card in cards) if c is not None][:MAX_PLANS]
    seen = False
    for card in out:
        card["emphasis"], seen = card["emphasis"] and not seen, seen or card["emphasis"]
    return out


def asset(name):
    for folder in ASSET_DIRS:
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return None


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError:
        return 127, "", "not started"                 # callers match words; the system's own text is not passed on


def soon(function, *args):
    """Run a result from a worker thread on the screen's own thread, ahead of
    repainting: on a slow or very large screen the busy animation must not be
    able to hold the answer back."""
    GLib.idle_add(function, *args, priority=GLib.PRIORITY_DEFAULT)


def short_url(url):
    return re.sub(r"^https?://", "", str(url or "")).rstrip("/")


# ---- drawing helpers (all in design pixels) ---------------------------------
def rounded(cr, x, y, w, h, r):
    r = min(r, w / 2, h / 2)
    cr.new_sub_path()
    cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
    cr.close_path()


def make_layout(cr, text, size, weight=Pango.Weight.NORMAL, spacing=0.0, width=None, line_gap=None):
    layout = PangoCairo.create_layout(cr)
    exact_text(layout.get_context())
    fd = Pango.FontDescription()
    fd.set_family(FONT)
    fd.set_weight(weight)
    fd.set_absolute_size(size * Pango.SCALE)
    layout.set_font_description(fd)
    attrs = Pango.AttrList()
    if spacing:
        attrs.insert(Pango.attr_letter_spacing_new(int(round(spacing * Pango.SCALE))))
    layout.set_attributes(attrs)
    if width is not None:
        layout.set_width(int(width * Pango.SCALE))
        layout.set_wrap(Pango.WrapMode.WORD)
    if line_gap is not None:
        layout.set_spacing(int(line_gap * Pango.SCALE))
    layout.set_text(text, -1)
    return layout


def ink_text(cr, text, x, y, size, weight=Pango.Weight.NORMAL, colour=WHITE, alpha=1.0, spacing=0.0,
             centre=False, width=None, line_gap=None, stretch=1.0, base=None):
    """Draw text so that the top-left of its ink is at (x, y): the way positions
    were measured in the design. With centre=True, x is the centre of the ink.
    With base, the text stands on that baseline instead and y is not used.
    `stretch` widens (or narrows) the letters without changing their height.
    Returns the ink (width, height)."""
    layout = make_layout(cr, text, size, weight, spacing, width, line_gap)
    ink, _logical = layout.get_extents()
    iw, ih = ink.width / Pango.SCALE * stretch, ink.height / Pango.SCALE
    left = x - iw / 2 if centre else x
    cr.save()
    cr.translate(left, 0.0 if base is not None else y)
    cr.scale(stretch, 1.0)
    cr.move_to(-ink.x / Pango.SCALE,
               base - layout.get_baseline() / Pango.SCALE if base is not None else -ink.y / Pango.SCALE)
    cr.set_source_rgba(colour[0], colour[1], colour[2], alpha)
    PangoCairo.show_layout(cr, layout)
    cr.restore()
    return iw, ih


def styled(cr, text, x, y, style, weight=Pango.Weight.NORMAL, **kw):
    """ink_text in one of the fitted styles above."""
    return ink_text(cr, text, x, y, style[0], weight, spacing=style[2], stretch=style[1], **kw)


def page_title(cr, text):
    """A page's heading, on the line and at the left edge the design gives its own."""
    styled(cr, text, 157.0, 0, TITLE, Pango.Weight.BOLD, base=TITLE_BASE)


def page_lines(cr, first, second=""):
    """The one or two lines under a heading, on the design's two lines."""
    styled(cr, first, 165.0, 0, BODY, base=BODY_BASE[0])
    if second:
        styled(cr, second, 165.0, 0, BODY, base=BODY_BASE[1])


def design_line(cr, name, colour=WHITE, alpha=1.0):
    """Draw one of the design's own lines, each piece where the design has it."""
    weight, size, spacing, base_y, pieces = DESIGN_LINES[name]
    cr.set_source_rgba(colour[0], colour[1], colour[2], alpha)
    for text, left, stretch in pieces:
        layout = make_layout(cr, text, size, weight, spacing)
        ink, _ = layout.get_extents()
        cr.save()
        cr.translate(left, 0.0)
        cr.scale(stretch, 1.0)
        cr.move_to(-ink.x / Pango.SCALE, base_y - layout.get_baseline() / Pango.SCALE)
        PangoCairo.show_layout(cr, layout)
        cr.restore()


def text_width(cr, text, size, weight=Pango.Weight.NORMAL, spacing=0.0, stretch=1.0):
    ink, _ = make_layout(cr, text, size, weight, spacing).get_extents()
    return ink.width / Pango.SCALE * stretch


def fitted_size(cr, text, size, weight, width, smallest=13.0):
    """The largest size up to `size` at which the text is no wider than `width`."""
    while size > smallest and text_width(cr, text, size, weight) > width:
        size -= 1.0
    return max(size, smallest)


def icon_banner(cr, style, x, y, size, colour):
    """The sign of a banner in the square (x, y, size): a triangle for a warning, else a circle
    with an i (news) or a rupee sign (an offer)."""
    stroke_style(cr, 2.0, 1.0, colour)
    if style == "warning":
        cr.move_to(x + size / 2.0, y + size * 0.08)
        cr.line_to(x + size * 0.96, y + size * 0.90)
        cr.line_to(x + size * 0.04, y + size * 0.90)
        cr.close_path()
        cr.stroke()
        ink_text(cr, "!", x + size / 2.0, y + size * 0.38, size * 0.5, Pango.Weight.BOLD, colour=colour, centre=True)
        return
    cr.new_sub_path()
    cr.arc(x + size / 2.0, y + size / 2.0, size / 2.0 - 1.0, 0, 2 * math.pi)
    cr.stroke()
    sign = "\u20b9" if style == "offer" else "i"
    _w, high = ink_text(cr, sign, 0, 0, size * 0.56, Pango.Weight.BOLD, alpha=0.0)
    ink_text(cr, sign, x + size / 2.0, y + (size - high) / 2.0, size * 0.56, Pango.Weight.BOLD, colour=colour,
             centre=True)


def icon_check(cr, x, y, size, colour=CYAN, alpha=1.0):
    """A check mark in the square (x, y, size)."""
    stroke_style(cr, max(1.6, size * 0.13), alpha, colour)
    cr.move_to(x + size * 0.12, y + size * 0.55)
    cr.line_to(x + size * 0.40, y + size * 0.82)
    cr.line_to(x + size * 0.90, y + size * 0.22)
    cr.stroke()


# The empty key field's XXXXX-XXXXX-...: the left edge of each X and the two
# ends of each dash, as the design picture has them.
KEY_X = (247.75, 263.5, 278.5, 293.75, 309.25, 339.5, 354.75, 370.0, 385.25, 400.25, 430.5, 445.5, 460.75,
         475.75, 491.0, 521.5, 536.5, 551.75, 567.25, 582.75, 613.5, 628.75, 644.0, 659.25, 674.75)
KEY_DASH = ((326.4, 336.0), (416.55, 426.6), (508.2, 517.8), (599.95, 609.65))


def key_pattern(cr, alpha=1.0):
    """The pattern shown in the empty key field, drawn where the design has it
    (its X is narrower than the font's, so each one is drawn 0.9 wide)."""
    layout = make_layout(cr, "X", KEY_FONT_SIZE, Pango.Weight.LIGHT)
    ink, _ = layout.get_extents()
    cr.set_source_rgba(1.0, 1.0, 1.0, alpha)
    for left in KEY_X:
        cr.save()
        cr.translate(left, 507.0)
        cr.scale(0.9, 1.0)
        cr.move_to(-ink.x / Pango.SCALE, -ink.y / Pango.SCALE)
        PangoCairo.show_layout(cr, layout)
        cr.restore()
    for left, right in KEY_DASH:
        cr.rectangle(left, 515.8, right - left, 1.8)
        cr.fill()


def stroke_style(cr, width, alpha=1.0, colour=WHITE):
    cr.set_source_rgba(colour[0], colour[1], colour[2], alpha)
    cr.set_line_width(width)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)


def icon_wifi(cr, x, y, connected=True):            # 30 x 24: two arcs over a dot
    cx, base = x + 15.1, y + 21.85
    stroke_style(cr, 2.7, 1.0 if connected else 0.42)
    for r in (11.7, 20.3):
        cr.new_sub_path()
        cr.arc(cx, base, r, math.radians(225), math.radians(315))
        cr.stroke()
    cr.arc(cx + 0.3, base - 0.95, 2.5, 0, 2 * math.pi)
    cr.fill()
    if not connected:                                # struck through: no connection
        stroke_style(cr, 2.4, 1.0)
        cr.move_to(x + 4.0, y + 1.5)
        cr.line_to(x + 26.0, y + 23.0)
        cr.stroke()


def icon_volume(cr, x, y, muted=False):              # 31 x 25: outlined speaker and two waves
    stroke_style(cr, 1.7)
    cr.move_to(x + 0.4, y + 7.3)
    cr.line_to(x + 7.2, y + 7.3)
    cr.line_to(x + 13.8, y + 0.9)
    cr.line_to(x + 13.8, y + 23.0)
    cr.line_to(x + 7.2, y + 18.25)
    cr.line_to(x + 0.4, y + 18.25)
    cr.close_path()
    cr.stroke()
    if muted:
        stroke_style(cr, 2.0)
        cr.move_to(x + 20.0, y + 7.0)
        cr.line_to(x + 28.6, y + 17.0)
        cr.move_to(x + 28.6, y + 7.0)
        cr.line_to(x + 20.0, y + 17.0)
        cr.stroke()
    else:
        stroke_style(cr, 1.9)
        for r, half in ((9.3, 47), (16.4, 45)):
            cr.new_sub_path()
            cr.arc(x + 13.3, y + 11.7, r, math.radians(-half), math.radians(half))
            cr.stroke()


def icon_power(cr, x, y):                            # 28 x 31
    cx, cy = x + 13.75, y + 17.1
    stroke_style(cr, 1.9)
    cr.new_sub_path()
    cr.arc(cx, cy, 13.35, math.radians(-61), math.radians(241))
    cr.stroke()
    stroke_style(cr, 1.8)
    cr.move_to(cx, y + 0.9)
    cr.line_to(cx, y + 14.1)
    cr.stroke()


def icon_keyboard(cr, x, y):                         # 36 x 24
    stroke_style(cr, 1.8)
    rounded(cr, x + 1.55, y + 0.8, 34.0, 22.75, 3.6)
    cr.stroke()
    for row_y in (y + 6.65, y + 12.6):
        for i in range(5):
            cr.arc(x + 7.5 + i * 5.5, row_y, 1.3, 0, 2 * math.pi)
            cr.fill()
    for dot_x in (x + 7.4, x + 29.5):
        cr.arc(dot_x, y + 18.0, 1.2, 0, 2 * math.pi)
        cr.fill()
    cr.rectangle(x + 12.0, y + 17.0, 13.0, 2.0)      # the space bar
    cr.fill()


def icon_chevron(cr, x, y):                          # 19 x 11, pointing down
    stroke_style(cr, 2.6)
    cr.move_to(x + 0.5, y + 1.2)
    cr.line_to(x + 9.0, y + 9.9)
    cr.line_to(x + 17.5, y + 1.2)
    cr.stroke()


def icon_arrow(cr, x, y, w, h, width, right=True):
    """A straight arrow in the box (x, y, w, h)."""
    stroke_style(cr, width)
    cy, head = y + h / 2.0, h / 2.0 - width / 2.0
    if right:
        cr.move_to(x + width / 2, cy)
        cr.line_to(x + w - width / 2, cy)
        cr.move_to(x + w - width / 2 - head, cy - head)
        cr.line_to(x + w - width / 2, cy)
        cr.line_to(x + w - width / 2 - head, cy + head)
    else:
        cr.move_to(x + w - width / 2, cy)
        cr.line_to(x + width / 2, cy)
        cr.move_to(x + width / 2 + head, cy - head)
        cr.line_to(x + width / 2, cy)
        cr.line_to(x + width / 2 + head, cy + head)
    cr.stroke()


def icon_key(cr, x, y):                              # 33 x 34: outlined key, bow at the top right
    stroke_style(cr, 1.65)
    bx, by = x + 22.5, y + 10.2
    cr.new_sub_path()
    cr.arc(bx, by, 9.55, math.radians(155.4), math.radians(472.35))   # the bow, open where the blade leaves it
    cr.line_to(x + 11.2, y + 26.7)                   # the blade, down to the left, ending in two wards
    cr.line_to(x + 11.2, y + 28.65)
    cr.line_to(x + 6.8, y + 28.65)
    cr.line_to(x + 6.8, y + 33.2)
    cr.line_to(x + 0.8, y + 33.2)
    cr.line_to(x + 0.8, y + 25.6)
    cr.line_to(x + 2.4, y + 25.6)
    cr.close_path()
    cr.stroke()
    cr.arc(bx + 1.7, by - 2.3, 1.35, 0, 2 * math.pi)                # the hole
    cr.fill()


def icon_paste(cr, x, y):                            # 26 x 27: one sheet in front of another
    front = (x + 7.0, y + 6.8, 18.1, 19.5)
    cr.save()                                        # the sheet behind shows only outside the front one
    cr.set_fill_rule(cairo.FILL_RULE_EVEN_ODD)
    cr.rectangle(x - 2, y - 2, 30, 32)
    cr.rectangle(front[0] - 0.95, front[1] - 0.95, front[2] + 4, front[3] + 4)
    cr.clip()
    stroke_style(cr, 1.7)
    rounded(cr, x + 0.9, y + 0.9, 17.9, 18.3, 1.2)
    cr.stroke()
    cr.restore()
    stroke_style(cr, 1.9)
    rounded(cr, front[0], front[1], front[2], front[3], 2.4)
    cr.stroke()


# ---- Wi-Fi through NetworkManager -------------------------------------------
def split_terse(line):
    """Split one line of `nmcli -t` output (':' separated, '\\' escapes)."""
    out, cur, i = [], [], 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if ch == ":":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def wifi_networks():
    """Return (networks, problem). networks: [{ssid, signal, secured, active}]."""
    if not shutil.which(NMCLI) and not os.path.isfile(NMCLI):
        return [], "Wi-Fi setup is not available on this system. Plug in a network cable."
    code, out, _err = run([NMCLI, "-t", "-f", "DEVICE,TYPE,STATE", "device"], timeout=10)
    if code != 0:
        return [], "The network service is not running. Plug in a network cable."
    kinds = [split_terse(line) for line in out.splitlines() if line.strip()]
    wifi = [k for k in kinds if len(k) >= 3 and k[1] == "wifi"]
    if not wifi:
        return [], "No Wi-Fi adapter was found. Plug in a network cable."
    if all(k[2] == "unavailable" for k in wifi):
        return [], "Wi-Fi is switched off. Turn it on with the Wi-Fi key or switch, then search again."
    code, out, _err = run([NMCLI, "-t", "-f", "IN-USE,SSID,SIGNAL,SECURITY", "device", "wifi",
                           "list", "--rescan", "yes"], timeout=30)
    if code != 0:
        return [], "Could not search for Wi-Fi networks. Search again."
    best = {}
    for line in out.splitlines():
        f = split_terse(line)
        if len(f) < 4 or not f[1].strip():
            continue                                  # hidden network: no name to show
        try:
            signal = int(f[2])
        except ValueError:
            signal = 0
        item = {"ssid": f[1], "signal": signal, "active": f[0].strip() == "*",
                "secured": f[3].strip() not in ("", "--")}
        old = best.get(item["ssid"])
        if old is None or item["active"] or (signal > old["signal"] and not old["active"]):
            best[item["ssid"]] = item
    nets = sorted(best.values(), key=lambda n: (not n["active"], -n["signal"], n["ssid"].lower()))
    if not nets:
        return [], "No Wi-Fi networks were found. Move closer to the router and search again."
    return nets, ""


def wifi_connect(ssid, password):
    """Join a network. Returns (ok, message)."""
    cmd = [NMCLI, "--wait", "40", "device", "wifi", "connect", ssid]
    if password:
        cmd += ["password", password]
    code, out, err = run(cmd, timeout=60)
    if code == 0:
        return True, f"Connected to {ssid}."
    text = (err or out).strip().lower()
    if "secrets were required" in text or "invalid" in text or "802-11-wireless-security" in text \
            or "wrong" in text or "password" in text:
        return False, "That password was not accepted. Check it and try again."
    if "no network with ssid" in text:
        return False, f"{ssid} is no longer in range. Search again."
    if code == 124 or "timeout" in text or "timed out" in text:
        return False, f"{ssid} did not answer in time. Try again."
    return False, f"Could not connect to {ssid}."


# ---- keyboard layouts -------------------------------------------------------
COMMON_LAYOUTS = ("us", "gb", "in", "de", "fr", "es", "it", "pt", "br", "ru", "jp", "kr", "cn", "ara", "tr")


def keyboard_layouts():
    """[(code, name)] from the X keyboard database, common ones first."""
    found = {}
    try:
        with open("/usr/share/X11/xkb/rules/evdev.lst", encoding="utf-8", errors="replace") as fh:
            section = ""
            for line in fh:
                if line.startswith("!"):
                    section = line[1:].strip()
                    continue
                if section == "layout" and line.strip():
                    code, _, name = line.strip().partition(" ")
                    found[code] = name.strip()
    except OSError:
        pass
    if not found:
        found = {"us": "English (US)"}
    first = [(c, found[c]) for c in COMMON_LAYOUTS if c in found]
    rest = sorted(((c, n) for c, n in found.items() if c not in COMMON_LAYOUTS), key=lambda t: t[1].lower())
    return first + rest


def current_layout():
    code, out, _ = run(["setxkbmap", "-query"], timeout=5)
    if code == 0:
        m = re.search(r"^layout:\s*([A-Za-z0-9_]+)", out, re.M)
        if m:
            return m.group(1)
    return "us"


class SignalBars(Gtk.DrawingArea):
    """Four bars drawn directly, so they do not depend on any icon or font."""

    def __init__(self, percent, s):
        super().__init__()
        self.level = 4 if percent >= 75 else 3 if percent >= 50 else 2 if percent >= 25 else 1
        self.s = s
        self.set_size_request(round(24 * s), round(18 * s))
        self.set_valign(Gtk.Align.CENTER)
        self.connect("draw", self._draw)

    def _draw(self, _w, cr):
        s = self.s
        bar, gap, full = 4.4 * s, 2.2 * s, 18 * s
        for i in range(4):
            h = full * (i + 1) / 4
            if i < self.level:
                cr.set_source_rgb(1, 1, 1)
            else:
                cr.set_source_rgb(0.20, 0.27, 0.40)
            cr.rectangle(i * (bar + gap), full - h, bar, h)
            cr.fill()
        return False


def widget_css(s):
    """Style for the real widgets that sit on the drawn screen."""
    def px(v):
        return f"{max(1, round(v * s))}px"
    return f"""
* {{ font-family: {FONT}, "Noto Sans", sans-serif; text-shadow: none; -gtk-icon-shadow: none; }}
window {{ background-color: #00020e; }}
button.hit, button.hit:hover, button.hit:active, button.hit:focus, button.hit:disabled {{
    background: none; border: none; box-shadow: none; padding: 0; margin: 0;
    min-width: 0; min-height: 0; outline-width: 0; color: transparent; }}
entry.bare, entry.bare:focus, entry.bare:disabled {{
    background: none; border: none; box-shadow: none; padding: 0; margin: 0; min-height: 0;
    color: #ffffff; caret-color: #ffffff; outline-width: 0; }}
entry.bare:disabled {{ color: rgba(255,255,255,0.55); }}
entry.bare selection {{ background-color: #1d5eff; color: #ffffff; }}
entry.key {{ font-weight: 300; font-size: {px(KEY_FONT_SIZE)}; letter-spacing: {round(KEY_SPACING * s, 2)}px; }}
entry.pw {{ font-size: {px(22)}; }}
scrolledwindow, scrolledwindow viewport, list {{ background: none; border: none; }}
list row {{ background: none; background-image: none; color: #ffffff; outline-width: 0;
            border-radius: {px(8)}; padding: {px(7)} {px(12)}; }}
list row:hover {{ background-color: rgba(60, 110, 255, 0.16); }}
list row:selected, list row:selected:hover {{ background-color: rgba(29, 94, 255, 0.42); }}
.ssid {{ color: #ffffff; font-size: {px(21)}; font-weight: 500; }}
.meta {{ color: #9fb3c8; font-size: {px(16)}; }}
scrollbar {{ background: none; border: none; }}
scrollbar slider {{ background-color: rgba(159, 179, 200, 0.45); border-radius: {px(4)};
                    min-width: {px(5)}; min-height: {px(30)}; }}
popover, popover.background {{ background-color: #06102a; border: 1px solid #1b3a7a;
                               border-radius: {px(10)}; box-shadow: none; padding: {px(6)}; }}
popover button, popover button:hover {{ background-image: none; border: none; box-shadow: none;
    background-color: transparent; color: #ffffff; font-size: {px(19)};
    padding: {px(10)} {px(16)}; border-radius: {px(7)}; }}
popover button:hover, popover button:focus {{ background-color: rgba(60, 110, 255, 0.28); }}
popover list row {{ padding: {px(8)} {px(12)}; }}
popover .lay {{ color: #ffffff; font-size: {px(18)}; }}
"""


class Screen(Gtk.Window):
    def __init__(self, mode="activate"):
        super().__init__(title="Spectranox Security OS")
        display = Gdk.Display.get_default()
        monitor = display.get_primary_monitor() or display.get_monitor(0)
        geo = monitor.get_geometry()
        self.W, self.H = geo.width, geo.height
        # The design is fitted to the screen height; on a narrow screen the right
        # side (symbols, language) stays against the right edge.
        self.s = s = min(self.H / DH, self.W / 900.0)
        self.right_shift = self.W - DW * s          # 0 on a 16:9 screen
        self.down_shift = self.H - DH * s           # 0 unless the screen is taller than the design

        provider = Gtk.CssProvider()
        provider.load_from_data(widget_css(s).encode("utf-8"))
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), provider,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_USER)

        # No window manager is running: place and size the window ourselves.
        self.set_decorated(False)
        self.set_default_size(self.W, self.H)
        self.move(geo.x, geo.y)
        self.resize(self.W, self.H)
        self.fullscreen()

        cfg = guard.load_config()
        self.urls = {k: short_url(cfg.get(k + "_url")) for k in ("license", "support", "privacy")}
        self.device_id = guard.machine_id()
        self.mode = mode if mode in HOME_PAGES else "activate"
        self.home_page = HOME_PAGES[self.mode]        # where Skip, Continue and Escape return to
        self.page = self.home_page
        self.key_again = False                        # the license page asks for the key once more
        self.license_key = ""                         # the key that was verified in this run
        self.acct_note = ("", "info")                 # the status line of the account pages
        self.acct_later = False                       # "Do this later" is offered
        self.acct_reached = None                      # did the account service answer? (None: not asked yet)
        self.acct_checking = False
        self.acct_problem = ""
        self.acct_hint = ""                           # the account's address, masked
        if account is not None:
            self.acct_hint = _hint(account.local_state().get("email_hint"))
        self.recover_channels = []                    # how a code can be sent: "email", "sms"
        self.recover_blocked = ""                     # why this machine's password cannot be reset
        self.recover_message = ""
        self.recover_email = ""
        self.code_from = "support"                    # "sent": a code was asked for from this screen
        self.grant = None
        self.last_field = None                        # the form field that had the keyboard last
        self.busy = False
        self.finished = False
        self.online = None
        self.net_checking = False
        self.auto_done = self.mode != "activate"      # the account pages do not ask the license server
        self.status = ("", "info")
        self.spin = 0.0
        self.muted = False
        self.have_sound = bool(shutil.which("amixer"))
        self.networks = []
        self.selected = None
        self.wifi_busy = False
        self.wifi_note = ("", "info")
        self.format_pending = False
        self.last_text = ""
        self.layouts = keyboard_layouts()
        self.layout_code = current_layout()
        self.assets_loaded = False
        self.background = None
        self.wordmark = None
        self.shield = None
        self.row_height = 0                           # of a Wi-Fi list row, once one is on screen
        # the plans pages
        self.license_held = False                     # a license exists here but cannot be used
        self.license_ended = False                    # ... because it ran out or was taken back
        self.place_code = ""                          # why this computer has no place in the license ("" when it has)
        self.from_place = False                       # "Continue on the website" was opened from there
        self.plan_cards = []                          # what the page shows (plan_card)
        self.plans_note = ("", "info")                # the line shown with or in place of the cards
        self.offer_strip_cut = False                  # the sentence of the strip did not fit and was shortened
        self.offer_struck = {}                        # card -> (left, height, width) of the line through its normal price
        self.plans_code = ""                          # why the plans could not be loaded ("" when they were)
        self.plans_site = self.urls["license"]        # the website's short address, for when they cannot be shown
        self.plans_site_qr = None
        self.plans_loading = False
        self.plans_load_id = 0                        # the number of the newest load
        self.plans_asked = 0                          # how often the website was asked (test runs print it)
        self.plans_timer = 0
        self.free_pending = False                     # "Activate your Free License" is waiting for the free card
        self.plan_pending = ""                        # the button of a banner is waiting for the card of this plan
        self.banners = {"license": [], "plans": []}   # what the website says here (site_banners)
        self.banner_turn = {"license": 0, "plans": 0}       # which of them is shown
        self.banners_asked = 0                        # how often this screen asked for them by itself
        self.banner_timer = 0
        self.plan_choice = None                       # the card whose button was chosen
        self.plan_qr = None
        self._ruler = None                            # for measuring text when nothing is painted

        overlay = Gtk.Overlay()
        self.add(overlay)
        self.canvas = Gtk.DrawingArea()
        self.canvas.connect("draw", self.draw)
        overlay.add(self.canvas)
        self.fixed = Gtk.Fixed()
        overlay.add_overlay(self.fixed)

        self.hits = {}
        self._build_widgets()
        self.connect("map-event", self._on_map)
        self.connect("key-press-event", self._on_key)
        self.connect("delete-event", lambda *_: True)        # cannot be closed

        state = guard.license_status()
        # A license that exists but cannot be used: the plans page marks its plan and offers the
        # others as an upgrade or a downgrade. One that ran out or was taken back can be had
        # again: its card says "Renew". With no license every card says "Get this plan".
        self.license_held = self.mode == "activate" and state["status"] in ("revoked", "expired", "stale")
        # A computer without a place: the license itself is fine, so nothing is to be renewed.
        self._set_place(state.get("code") if self.mode == "activate" else "")
        self.license_ended = (self.mode == "activate" and state["status"] in ("revoked", "expired")
                              and not self.place_code)
        if self.mode == "activate" and state["status"] in ("revoked", "expired", "stale"):
            # The guard's fixed sentence for this state (chosen by its code), never a text kept
            # in the license record and never a setting.
            self.set_status(str(state.get("reason") or guard.LICENSE_REASONS["revoked"]), "error")
        self._read_volume()
        GLib.timeout_add(250, self._net_tick_once)
        GLib.timeout_add_seconds(4, self._net_tick)
        if self.mode != "activate":
            GLib.timeout_add(350, self._account_check, True)

    # ------------------------------------------------------------- geometry
    def X(self, x, right=False):
        return x * self.s + (self.right_shift if right else 0.0)

    def Y(self, y, bottom=False):
        return y * self.s + (self.down_shift if bottom else 0.0)

    def place(self, widget, x, y, w, h, right=False, bottom=False):
        """Put a widget on the design rectangle (x, y, w, h)."""
        px, py = int(round(self.X(x, right))), int(round(self.Y(y, bottom)))
        widget.set_size_request(max(1, int(round(w * self.s))), max(1, int(round(h * self.s))))
        if widget.get_parent() is None:
            self.fixed.put(widget, px, py)
        else:
            self.fixed.move(widget, px, py)

    def hit(self, name, x, y, w, h, action, right=False, bottom=False, tip=None, pages=None):
        """An invisible button over something drawn on the canvas. It gives the
        drawn control real behaviour: clicks, keyboard focus, Enter and Space."""
        btn = Gtk.Button()
        btn.get_style_context().add_class("hit")
        btn.set_relief(Gtk.ReliefStyle.NONE)
        btn.connect("clicked", lambda *_: action())
        btn.connect("state-flags-changed", lambda *_: self.canvas.queue_draw())
        if tip:
            btn.set_tooltip_text(tip)
        btn.rect = (x, y, w, h, right, bottom)
        btn.pages = pages
        self.place(btn, x, y, w, h, right, bottom)
        self.hits[name] = btn
        return btn

    def move_hit(self, name, x, y, w, h):
        btn = self.hits[name]
        btn.rect = (x, y, w, h) + btn.rect[4:]
        self.place(btn, x, y, w, h, btn.rect[4], btn.rect[5])

    def _seat(self, entry, x, top, w):
        """Put an entry inside the form field drawn at (x, top) with width w."""
        self.place(entry, x + 22.5, top + 4.0, w - 45.0, ROW_H - 8.0)

    def _build_widgets(self):
        # ---- always there
        self.hit("wifi", 1478, 18, 50, 46, self.show_network, right=True, tip="Network")
        self.hit("volume", 1540, 18, 50, 46, self.toggle_mute, right=True, tip="Sound")
        self.hit("power", 1602, 16, 48, 48, self.open_power, right=True, tip="Power")
        self.hit("lang", 1416, 852, 236, 50, self.open_layouts, right=True, bottom=True, tip="Keyboard layout")
        self.hit("back", 40, 852, 130, 52, self.go_back, bottom=True,
                 pages=("license", "help", "recover", "recover_code", "recover_new") + PLAN_PAGES)

        # ---- license page
        self.entry = Gtk.Entry()
        for c in ("bare", "key"):
            self.entry.get_style_context().add_class(c)
        self.entry.set_has_frame(False)
        self.entry.set_max_length(64)                    # room to paste a key with spaces
        self.entry.set_input_hints(Gtk.InputHints.NO_SPELLCHECK | Gtk.InputHints.UPPERCASE_CHARS)
        self.changed_id = self.entry.connect("changed", self._on_changed)
        self.entry.connect("activate", lambda *_: self.verify())
        self.entry.connect("state-flags-changed", lambda *_: self.canvas.queue_draw())
        self.place(self.entry, 247, 482, 498, 70)
        for field in (self.entry,):
            field.set_font_options(FONT_OPTIONS)
            field.connect("realize", lambda w: exact_text(w.get_pango_context()))
            field.connect("style-updated", lambda w: exact_text(w.get_pango_context()))
        self.hit("paste", 750, 493, 46, 48, self.paste_key, tip="Paste", pages=("license",))
        self.hit("verify", BUTTON_BOX[0], BUTTON_BOX[1], BUTTON_BOX[2], BUTTON_BOX[3], self.verify,
                 pages=("license",))
        self.hit("help", 341, 686, 298, 44, lambda: self.show_page("help"), pages=("license",))
        self.hit("plans", *PLANS_ENTRY_BOX, self.show_free, pages=("license",))
        self.hit("place_upgrade", *PLACE_BOXES[0], lambda: self.open_place("upgrade"), pages=("license",))
        self.hit("place_manage", *PLACE_BOXES[1], lambda: self.open_place("manage"), pages=("license",))

        self.hit("banner", 600, 170, 180, 40, self.banner_pressed, pages=("license", "plans"))

        # ---- plans pages: one button for each card, placed when the cards are known
        for i in range(MAX_PLANS):
            self.hit(f"plan{i}", 164, 700, 300, 56, lambda i=i: self.choose_plan(i), pages=("plans",))
        self.hit("plans_retry", 165.0, 602.0, *PLANS_RETRY_SIZE, self.plans_retry, pages=("plans",))
        self.hit("plan_key", 164, 736, 648, 64, lambda: self.show_page("license"), pages=("plan_go",))

        # ---- network page
        self.wifi_list = Gtk.ListBox()
        self.wifi_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.wifi_list.set_activate_on_single_click(True)
        self.wifi_list.connect("row-selected", self._wifi_selected)
        self.wifi_scroll = Gtk.ScrolledWindow()
        self.wifi_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.wifi_scroll.add(self.wifi_list)
        self.place(self.wifi_scroll, 170, 410, 636, 172)
        self.pw_entry = Gtk.Entry()
        for c in ("bare", "pw"):
            self.pw_entry.get_style_context().add_class(c)
        self.pw_entry.set_has_frame(False)
        self.pw_entry.set_visibility(False)
        self.pw_entry.set_input_purpose(Gtk.InputPurpose.PASSWORD)
        self.pw_entry.connect("changed", lambda *_: self.canvas.queue_draw())
        self.pw_entry.connect("activate", lambda *_: self.network_primary())
        self.pw_entry.connect("state-flags-changed", lambda *_: self.canvas.queue_draw())
        self.place(self.pw_entry, 186, 604, 520, 62)
        self.hit("showpw", 716, 612, 84, 46, self.toggle_password, pages=("network",))
        self.hit("net_primary", 164, 684, 648, 72, self.network_primary, pages=("network",))
        self.hit("rescan", 300, 772, 150, 40, self.wifi_scan, pages=("network",))
        self.hit("skip", 470, 772, 220, 40, lambda: self.show_page(self.home_page), pages=("network",))
        self.hit("key_later", 398, 790, 180, 40, self.account_later, pages=("license",))

        # ---- account pages: registration after the license, and password recovery
        def make_field(kind, secret=False, purpose=None, length=254, hints=Gtk.InputHints.NO_SPELLCHECK):
            e = Gtk.Entry()
            for c in ("bare", kind):
                e.get_style_context().add_class(c)
            e.set_has_frame(False)
            e.set_max_length(length)
            e.set_input_hints(hints)
            if secret:
                e.set_visibility(False)
                e.set_invisible_char("\u2022")        # a small dot: a long password still fits the field
                e.set_input_purpose(Gtk.InputPurpose.PASSWORD)
            elif purpose is not None:
                e.set_input_purpose(purpose)
            e.connect("changed", self._acct_changed)
            e.connect("activate", lambda *_: self.account_primary())
            e.connect("state-flags-changed", lambda *_: self.canvas.queue_draw())
            e.connect("focus-in-event", self._field_focused)
            e.set_font_options(FONT_OPTIONS)
            e.connect("realize", lambda w: exact_text(w.get_pango_context()))
            e.connect("style-updated", lambda w: exact_text(w.get_pango_context()))
            return e

        self.f_email = make_field("pw", purpose=Gtk.InputPurpose.EMAIL)
        self.f_phone = make_field("pw", purpose=Gtk.InputPurpose.PHONE, length=24)
        self.f_pw = make_field("pw", secret=True, length=128)
        self.f_pw2 = make_field("pw", secret=True, length=128)
        self.f_code = make_field("key", length=16,
                                 hints=Gtk.InputHints.NO_SPELLCHECK | Gtk.InputHints.UPPERCASE_CHARS)
        self._fields = (self.f_email, self.f_phone, self.f_pw, self.f_pw2, self.f_code)
        self._seat(self.f_email, FORM_X, ROWS[0], FORM_W)
        self._seat(self.f_phone, FORM_X, ROWS[1], FORM_W)
        self._seat(self.f_pw, FORM_X, ROWS[2], HALF_W)
        self._seat(self.f_pw2, HALF_X, ROWS[2], HALF_W)
        self.place(self.f_code, 190, 482, 596, 70)
        self.hit("acct_create", *TALL_BUTTON, self.account_primary, pages=("account",))
        self.hit("acct_show", 398, TALL_LINK_Y - 10, 180, 40, self.toggle_account_passwords, pages=("account",))
        self.hit("acct_later", 520, TALL_LINK_Y - 10, 160, 40, self.account_later, pages=("account",))
        self.hit("rec_send", *SHORT_BUTTON, self.account_primary, pages=("recover",))
        self.hit("rec_havecode", 296, SHORT_LINK_Y - 10, 384, 40, self.recover_have_code, pages=("recover",))
        self.hit("rec_check", BUTTON_BOX[0], BUTTON_BOX[1], BUTTON_BOX[2], BUTTON_BOX[3], self.account_primary,
                 pages=("recover_code",))
        self.hit("rec_again", 388, 686, 200, 44, lambda: self.show_page("recover"), pages=("recover_code",))
        self.hit("rec_set", *SHORT_BUTTON, self.account_primary, pages=("recover_new",))
        self.hit("rec_show", 398, SHORT_LINK_Y - 10, 180, 40, self.toggle_account_passwords,
                 pages=("recover_new",))

        # Tab walks the screen in reading order: the task first, then the corners.
        h = self.hits
        with warnings.catch_warnings():               # GTK 3 marks this old, and has nothing newer
            warnings.simplefilter("ignore")
            self.fixed.set_focus_chain([self.entry, h["paste"], h["verify"], h["help"], h["plans"],
                                        h["place_upgrade"], h["place_manage"], h["key_later"],
                                        h["banner"],
                                        *[h[f"plan{i}"] for i in range(MAX_PLANS)], h["plans_retry"],
                                        h["plan_key"],
                                        self.wifi_scroll,
                                        self.pw_entry, h["showpw"], h["net_primary"], h["rescan"], h["skip"],
                                        self.f_email, self.f_phone, self.f_code, self.f_pw, self.f_pw2,
                                        h["acct_create"], h["rec_send"], h["rec_check"], h["rec_set"],
                                        h["acct_show"], h["acct_later"], h["rec_havecode"], h["rec_again"],
                                        h["rec_show"],
                                        h["back"], h["lang"], h["wifi"], h["volume"], h["power"]])

    def _apply_page(self):
        """Show the widgets of the current page only."""
        for btn in self.hits.values():
            btn.set_visible(btn.pages is None or self.page in btn.pages)
        self.entry.set_visible(self.page == "license")
        self.wifi_scroll.set_visible(self.page == "network")
        self.place(self.wifi_scroll, 170, 410, 636, self._list_height() - 12)
        need_pw = self._needs_password()
        self.pw_entry.set_visible(need_pw)
        self.hits["showpw"].set_visible(need_pw)
        # the account pages
        page = self.page
        self.f_email.set_visible(page in ("account", "recover"))
        self.f_phone.set_visible(page in ("account", "recover"))
        self.f_pw.set_visible(page in ("account", "recover_new"))
        self.f_pw2.set_visible(page in ("account", "recover_new"))
        self.f_code.set_visible(page == "recover_code")
        if page == "account":                         # the two passwords share the third row
            self._seat(self.f_pw, FORM_X, ROWS[2], HALF_W)
            self._seat(self.f_pw2, HALF_X, ROWS[2], HALF_W)
        else:                                         # a new password: one under the other
            self._seat(self.f_pw, FORM_X, ROWS[0], FORM_W)
            self._seat(self.f_pw2, FORM_X, ROWS[1], FORM_W)
        later = page == "account" and self.acct_later
        self.hits["acct_later"].set_visible(later)
        self.move_hit("acct_show", 285 if later else 398, TALL_LINK_Y - 10, 180, 40)
        self.hits["key_later"].set_visible(page == "license" and self.key_again)
        # the plans: offered where a key is asked for the first time, not when it is only confirmed
        first_key = page == "license" and not self.key_again
        self.hits["plans"].set_visible(first_key and not self.place_code)
        for name in ("place_upgrade", "place_manage"):
            self.hits[name].set_visible(first_key and bool(self.place_code))
        item = self._banner_now()
        self.hits["banner"].set_visible(bool(item and item["label"]))
        if item and item["label"]:
            self.move_hit("banner", *self._banner_layout(self._measure(), item)["button"])
        boxes = self._plan_boxes()
        for i in range(MAX_PLANS):
            usable = page == "plans" and i < len(self.plan_cards) and bool(self.plan_cards[i]["url"])
            self.hits[f"plan{i}"].set_visible(usable)
            if i < len(boxes):
                self.move_hit(f"plan{i}", *self._plan_button(boxes[i]))
        self.hits["plans_retry"].set_visible(page == "plans" and not self.plan_cards and not self.plans_loading)
        if page == "plans" and not self.plan_cards:   # under the address, beside the code when there is one
            self.move_hit("plans_retry", *self._plans_missing_layout()["retry"])
        self.hits["rec_again"].set_visible(page == "recover_code" and bool(self.recover_channels))
        self.canvas.queue_draw()

    def _list_height(self):
        """The Wi-Fi list fills the column down to the button; it gives up the
        space of the password field while a network needs one."""
        room = 172.0 if self._needs_password() else 258.0
        row = self.row_height / self.s if self.row_height else 43.0
        return max(1, math.floor(room / row + 0.02)) * row + 12.0   # whole rows only: none is cut in half

    def _needs_password(self):
        n = self.selected
        return bool(self.page == "network" and n and n["secured"] and not n["active"])

    # -------------------------------------------------------------- assets
    @staticmethod
    def _surface(pixbuf):
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, pixbuf.get_width(), pixbuf.get_height())
        ctx = cairo.Context(surface)
        Gdk.cairo_set_source_pixbuf(ctx, pixbuf, 0, 0)
        ctx.paint()
        return surface

    def _fit(self, pixbuf, x, y, w, h):
        """The picture scaled once to cover exactly the design rectangle
        (x, y, w, h). Returns the surface and the whole screen pixel it starts at."""
        s = self.s
        left, top = x * s, y * s
        ox, oy = math.floor(left), math.floor(top)
        surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, int(math.ceil(left + w * s)) - ox + 1,
                                     int(math.ceil(top + h * s)) - oy + 1)
        ctx = cairo.Context(surface)
        ctx.translate(left - ox, top - oy)
        ctx.scale(w * s / pixbuf.get_width(), h * s / pixbuf.get_height())
        Gdk.cairo_set_source_pixbuf(ctx, pixbuf, 0, 0)
        ctx.get_source().set_filter(cairo.FILTER_BEST)
        ctx.paint()
        return surface, ox, oy

    def _stamp(self, cr, fitted):
        """Paint a _fit picture; the drawing is in design pixels at this point."""
        surface, ox, oy = fitted
        cr.save()
        cr.scale(1.0 / self.s, 1.0 / self.s)
        cr.set_source_surface(surface, ox, oy)
        cr.paint()
        cr.restore()

    def _load_assets(self):
        self.assets_loaded = True
        try:
            path = asset("background.png")
            if path:
                pb = GdkPixbuf.Pixbuf.new_from_file(path)
                k = max(self.W / pb.get_width(), self.H / pb.get_height())       # cover the screen
                pb = pb.scale_simple(max(1, round(pb.get_width() * k)), max(1, round(pb.get_height() * k)),
                                     GdkPixbuf.InterpType.HYPER)
                self.background = self._surface(pb)
        except GLib.Error:
            self.background = None
        try:
            path = asset("wordmark.png")
            if path:
                self.wordmark = self._fit(GdkPixbuf.Pixbuf.new_from_file(path), *WORDMARK_BOX)
        except GLib.Error:
            self.wordmark = None
        try:
            path = asset("shield.png")               # the design's own shield, traced large
            if path:
                self.shield = self._fit(GdkPixbuf.Pixbuf.new_from_file(path), *SHIELD_BOX)
        except GLib.Error:
            self.shield = None
        if self.shield is None:                      # no artwork: the system's logo, the same size
            for path in SHIELD_FILES:
                if os.path.isfile(path):
                    try:
                        # the shield fills 410 of the logo's 448 units; in the design it is 67 high
                        k = 67.0 / 410.0
                        size = max(64, round(448.0 * k * self.s * 2))
                        pb = GdkPixbuf.Pixbuf.new_from_file_at_scale(path, size, size, True)
                        self.shield = self._fit(pb, 170.0 - (108 - 52) * k, 56.0 - (62 - 43) * k, 448.0 * k, 448.0 * k)
                        break
                    except GLib.Error:
                        continue

    # ------------------------------------------------------------- drawing
    def flags(self, name):
        btn = self.hits[name]
        f = btn.get_state_flags()
        return bool(f & Gtk.StateFlags.PRELIGHT), bool(f & Gtk.StateFlags.ACTIVE)

    @staticmethod
    def fade(hover, active):
        return 0.7 if active else 0.86 if hover else 1.0

    def focus_ring(self, cr, name, radius=8.0, grow=2.0):
        btn = self.hits[name]
        if btn.get_visible() and btn.has_visible_focus():
            x, y, w, h = btn.rect[:4]
            stroke_style(cr, 2.0, 0.95, CYAN)
            rounded(cr, x - grow, y - grow, w + 2 * grow, h + 2 * grow, radius)
            cr.stroke()

    def painted(self, cr, name, painter):
        """Draw a symbol that dims a little under the pointer and when pressed."""
        hover, active = self.flags(name)
        cr.push_group()
        painter()
        cr.pop_group_to_source()
        cr.paint_with_alpha(self.fade(hover, active))
        self.focus_ring(cr, name)

    def draw(self, _widget, cr):
        s = self.s
        if not self.assets_loaded:
            self._load_assets()
        cr.set_source_rgb(*PAGE_BG)
        cr.paint()
        if self.background is not None:
            bw, bh = self.background.get_width(), self.background.get_height()
            cr.set_source_surface(self.background, self.W - bw, (self.H - bh) / 2.0)   # keep the right edge
            cr.paint()
            if bw > self.W + 2:                      # narrow screen: keep the text side dark
                shade = cairo.LinearGradient(0, 0, 900 * s, 0)
                shade.add_color_stop_rgba(0.0, 0, 2 / 255, 14 / 255, 0.92)
                shade.add_color_stop_rgba(0.75, 0, 2 / 255, 14 / 255, 0.80)
                shade.add_color_stop_rgba(1.0, 0, 2 / 255, 14 / 255, 0.0)
                cr.set_source(shade)
                cr.rectangle(0, 0, 900 * s, self.H)
                cr.fill()

        if self.page == "plans":                     # the cards cover the picture: keep it quiet behind them
            cr.set_source_rgba(PAGE_BG[0], PAGE_BG[1], PAGE_BG[2], PLANS_VEIL)
            cr.paint()

        cr.save()                                    # left side, in design pixels
        cr.scale(s, s)
        self.draw_brand(cr)
        getattr(self, "draw_" + self.page)(cr)
        cr.restore()

        cr.save()                                    # bottom left
        cr.translate(0, self.down_shift)
        cr.scale(s, s)
        if self.hits["back"].get_visible():
            def back():
                icon_arrow(cr, 52, 867, 26, 23, 2.4, right=False)
                styled(cr, "Back", 95.25, 868.5, BACK)
            self.painted(cr, "back", back)
        cr.restore()

        cr.save()                                    # top right
        cr.translate(self.right_shift, 0)
        cr.scale(s, s)
        self.painted(cr, "wifi", lambda: icon_wifi(cr, 1488, 29, connected=self.online is not False))
        self.painted(cr, "volume", lambda: icon_volume(cr, 1550, 29, muted=self.muted))
        self.painted(cr, "power", lambda: icon_power(cr, 1612, 25))
        cr.restore()

        cr.save()                                    # bottom right
        cr.translate(self.right_shift, self.down_shift)
        cr.scale(s, s)

        def language():
            icon_keyboard(cr, 1426, 864)
            name = dict(self.layouts).get(self.layout_code, self.layout_code)
            width = text_width(cr, name, LANGUAGE[0], spacing=LANGUAGE[2], stretch=LANGUAGE[1])
            styled(cr, name, min(1483.25, 1610.0 - width), 864.75, LANGUAGE)     # ends before the arrow, as designed
            icon_chevron(cr, 1623, 872)
        self.painted(cr, "lang", language)
        cr.restore()
        return False

    def draw_brand(self, cr):
        if self.shield is not None:
            self._stamp(cr, self.shield)
        if self.wordmark is not None:
            self._stamp(cr, self.wordmark)
        else:                                         # the artwork is missing: plain lettering
            ink_text(cr, "SPECTRANOX", 243, 62, 27, Pango.Weight.BOLD, spacing=4.0)
        design_line(cr, "security")
        design_line(cr, "tagline")

    @staticmethod
    def draw_field(cr, x, y, w, h, bright=True):
        """The input box of the design; (x, y, w, h) is the outer edge of its
        outline. Dark fill, blue light just inside and outside the two ends,
        and a 3 px outline that runs from blue at the ends to cyan between."""
        line, radius = 3.1, 13.1
        rounded(cr, x, y, w, h, radius)
        cr.set_source_rgb(*FIELD_FILL)
        cr.fill()
        cr.save()                                     # light inside the ends
        rounded(cr, x, y, w, h, radius)
        cr.clip()
        left = ((0.0, 0.66), (0.34, 0.32), (0.58, 0.23), (0.93, 0.02), (1.0, 0.0))
        right = ((0.0, 0.55), (0.19, 0.44), (0.33, 0.33), (0.55, 0.15), (0.83, 0.09), (1.0, 0.0))
        for start, reach, stops in ((x + line, 8.5, left), (x + w - line, -14.0, right)):
            glow = cairo.LinearGradient(start, 0, start + reach, 0)
            for at, alpha in stops:
                glow.add_color_stop_rgba(at, 0.0, 0.0, 0.45, alpha if bright else alpha * 0.5)
            cr.set_source(glow)
            cr.rectangle(min(start, start + reach), y, abs(reach), h)
            cr.fill()
        cr.restore()

        def outline(width):
            cr.set_line_width(width)
            rounded(cr, x + line / 2, y + line / 2, w - line, h - line, radius - line / 2)
            cr.stroke()

        if bright:                                    # faint light outside the ends
            for extra, alpha in ((3.0, 0.14), (6.5, 0.10)):
                halo = cairo.LinearGradient(x, 0, x + w, 0)
                for at, a in ((0.0, alpha), (0.02, alpha * 0.8), (0.045, 0.0), (0.955, 0.0), (0.98, alpha * 0.8),
                              (1.0, alpha)):
                    halo.add_color_stop_rgba(at, 0.0, 0.02, 0.50, a)
                cr.set_source(halo)
                outline(line + extra)
        for stops, top in ((FIELD_TOP, True), (FIELD_BOTTOM, False)):
            edge = cairo.LinearGradient(x, 0, x + w, 0)
            if bright:
                for at, r, g, b in stops:
                    edge.add_color_stop_rgb(at, r / 255, g / 255, b / 255)
            else:
                edge.add_color_stop_rgb(0.0, 0x13 / 255, 0x3a / 255, 0x8f / 255)
                edge.add_color_stop_rgb(1.0, 0x10 / 255, 0x2c / 255, 0x70 / 255)
            cr.save()
            cr.rectangle(x - 8, y - 8 if top else y + h / 2, w + 16, h / 2 + 8)
            cr.clip()
            cr.set_source(edge)
            outline(line)
            cr.restore()

    def draw_primary(self, cr, name, box, label, arrow=True, dim=False, line=None):
        x, y, w, h = box
        hover, active = self.flags(name)
        base = (0.0, 0.18, 0.86) if active else (0.08, 0.31, 1.0) if hover else BUTTON
        fill = cairo.LinearGradient(0, y, 0, y + h)
        fill.add_color_stop_rgb(0.0, base[0], max(0.0, base[1] - 0.012), base[2] - 0.012)
        fill.add_color_stop_rgb(0.5, base[0], base[1], base[2])
        fill.add_color_stop_rgb(1.0, base[0], max(0.0, base[1] - 0.02), base[2] - 0.012)
        rounded(cr, x, y, w, h, 12.5)                 # a breath of light around it, as in the design
        cr.set_source_rgba(0.0, 0.06, 0.9, 0.10)
        cr.set_line_width(3.0)
        cr.stroke()
        rounded(cr, x, y, w, h, 12.5)
        cr.set_source(fill)
        cr.fill()
        alpha = 0.55 if dim else 1.0
        if line:                                      # the design's button: words and arrow where it has them
            design_line(cr, line, alpha=alpha)
            arrow_x, arrow_y = 632.0, 618.0
        else:
            tw = text_width(cr, label, ACTION[0], Pango.Weight.BOLD, ACTION[2], ACTION[1])
            left = x + (w - tw - (15.0 + 26.0 if arrow else 0.0)) / 2.0
            styled(cr, label, left, y + 23.5, ACTION, Pango.Weight.BOLD, alpha=alpha)
            arrow_x, arrow_y = left + tw + 15.0, y + 26.0
        if arrow:
            cr.push_group()
            icon_arrow(cr, arrow_x, arrow_y, 26, 21, 2.4)
            cr.pop_group_to_source()
            cr.paint_with_alpha(alpha)
        self.focus_ring(cr, name, radius=14.0, grow=4.0)

    def draw_status(self, cr, status, cx, y):
        text, kind = status
        if not text:
            return
        colour = {"error": ERROR, "good": GOOD}.get(kind, SOFT)
        size = 20.0
        if kind == "busy":
            x = cx - (text_width(cr, text, size) + 30.0) / 2.0
            stroke_style(cr, 2.4, 0.95, SOFT)
            cr.new_sub_path()
            cr.arc(x + 10, y + 9, 8.5, self.spin, self.spin + math.radians(250))
            cr.stroke()
            ink_text(cr, text, x + 30.0, y, size, colour=colour)
            return
        # A long message takes a second line rather than running past the column,
        # and the two lines are made about equal: never one word left on its own.
        natural = text_width(cr, text, size)
        wrap = 648.0 if natural <= 648.0 else max(340.0, min(648.0, natural * 0.56 + 12.0))
        layout = make_layout(cr, text, size, width=wrap, line_gap=size * 0.3)
        layout.set_alignment(Pango.Alignment.CENTER)
        ink, _ = layout.get_extents()
        if self.page == "license" and layout.get_line_count() > 1:
            y -= 14.0                                 # two lines stand between the link and the button below
        cr.move_to(cx - wrap / 2.0, y - ink.y / Pango.SCALE)
        cr.set_source_rgb(*colour)
        PangoCairo.show_layout(cr, layout)

    # ---- page: the design
    def draw_license(self, cr):
        if self.key_again:                            # the key once more, for the account (see _open_account)
            page_title(cr, "Confirm your license")
            page_lines(cr, "Enter the license key of this system once", "more, then create your account.")
            design_line(cr, "label")
        else:
            for line in ("title", "sub1", "sub2", "label"):
                design_line(cr, line)
        self.draw_field(cr, FIELD[0], FIELD[1], FIELD[2], FIELD[3])
        icon_key(cr, 189, 500)
        if not self.entry.get_text():
            key_pattern(cr)
        self.painted(cr, "paste", lambda: icon_paste(cr, 760, 503))
        if self.key_again:
            self.draw_primary(cr, "verify", BUTTON_BOX, "Continue", dim=self.busy or self.finished)
            self._link(cr, "key_later", "Do this later", 488, 800)
        else:
            self.draw_primary(cr, "verify", BUTTON_BOX, "Verify and activate", line="button",
                              dim=self.busy or self.finished)
        hover, active = self.flags("help")
        design_line(cr, "link", CYAN, self.fade(hover, active))
        if hover:
            stroke_style(cr, 1.4, 0.8, CYAN)
            cr.move_to(351, 723.0)
            cr.line_to(629, 723.0)
            cr.stroke()
        self.focus_ring(cr, "help")
        self.draw_status(cr, self.status, 488, 752)
        if self.hits["plans"].get_visible():
            self.draw_plans_entry(cr)
        for name, text in (("place_upgrade", PLACE_UPGRADE), ("place_manage", PLACE_MANAGE)):
            if self.hits[name].get_visible():
                self.draw_place_button(cr, name, text)

        self.draw_banner(cr)

    # ---- the banners of the website
    def _banner_place(self):
        """Where the page that is shown has a banner ("" when it has no place for one)."""
        if self.page == "license" and not self.key_again:
            return "license"
        return "plans" if self.page == "plans" else ""

    def _banner_items(self, place):
        """The banners of a page. On the plans page the sentence of an offer takes its turn with
        them, unless one of them already speaks of an offer."""
        items = self.banners.get(place, [])
        if place == "plans" and items and not any(b["style"] == "offer" for b in items):
            offer = plans_banner(self.plan_cards[:MAX_PLANS])
            if offer:
                items = items + [{"id": "", "style": "offer", "title": offer, "text": "", "label": "", "target": "",
                                  "edition": ""}]
        return items

    def _banner_now(self):
        place = self._banner_place()
        items = self._banner_items(place) if place else []
        return items[self.banner_turn[place] % len(items)] if items else None

    def _banner_layout(self, cr, item):
        """Where the parts of a banner are, in design pixels. The words get the largest letters at
        which all of them fit; the box on the license page is as tall as they need."""
        if self.page == "plans":
            boxes = self._plan_boxes()
            left, right = (boxes[0][0], boxes[-1][0] + boxes[-1][2]) if boxes else (165.0, self._page_width() - 165.0)
            top, most, w = PLANS_BANNER[0], PLANS_BANNER[1], right - left
            pad = 5.0
        else:
            left, top, w, most = BANNER_SPACE
            pad = 8.0
        button, letters = None, 0.0
        room = w - 54.0 - 14.0
        if item["label"]:
            letters = fitted_size(cr, item["label"], 16.0, Pango.Weight.MEDIUM, 190.0, smallest=9.0)
            wide = text_width(cr, item["label"], letters, Pango.Weight.MEDIUM) + 28.0
            room -= wide + 12.0
        size = 18.0 if self.page == "plans" else 17.0
        while True:
            rows = []
            for text, points, weight in ((item["title"], size + 1.0, Pango.Weight.BOLD),
                                         (item["text"], size, Pango.Weight.NORMAL)):
                if not text:
                    continue
                layout = make_layout(cr, text, points, weight, width=room)
                layout.set_wrap(Pango.WrapMode.WORD_CHAR)
                rows.append((layout, layout.get_extents()[1].height / Pango.SCALE))
            tall = sum(row[1] for row in rows) + 2.0 * (len(rows) - 1)
            if tall <= most - 2 * pad or size <= 7.0:
                break
            size -= 0.5
        h = most if self.page == "plans" else min(most, max(66.0, tall + 24.0))
        y = top if self.page == "plans" else top + (most - h) / 2.0
        if item["label"]:
            button = (left + w - 12.0 - wide, y + (h - 40.0) / 2.0, wide, 40.0)
        return {"box": (left, y, w, h), "rows": rows, "text_top": y + (h - tall) / 2.0, "tall": tall, "room": room,
                "button": button, "letters": letters, "fits": tall <= most - 2 * pad, "size": size}

    def draw_banner(self, cr):
        item = self._banner_now()
        if not item:
            return
        where = self._banner_layout(cr, item)
        x, y, w, h = where["box"]
        colour = BANNER_COLOURS[item["style"]]
        rounded(cr, x, y, w, h, 12.0)
        cr.set_source_rgba(CARD_FILL[0], CARD_FILL[1], CARD_FILL[2], 0.96)
        cr.fill()
        rounded(cr, x, y, w, h, 12.0)
        cr.set_source_rgba(colour[0], colour[1], colour[2], 0.12)
        cr.fill()
        stroke_style(cr, 1.6, 0.8, colour)
        rounded(cr, x + 0.8, y + 0.8, w - 1.6, h - 1.6, 11.2)
        cr.stroke()
        icon_banner(cr, item["style"], x + 15.0, y + (h - 26.0) / 2.0, 26.0, colour)
        cr.save()
        cr.rectangle(x, y, w, h)
        cr.clip()
        top = where["text_top"]
        for layout, tall in where["rows"]:
            cr.move_to(x + 54.0, top)
            cr.set_source_rgb(*WHITE)
            PangoCairo.show_layout(cr, layout)
            top += tall + 2.0
        cr.restore()
        if where["button"]:
            bx, by, bw, bh = where["button"]
            hover, active = self.flags("banner")
            self.draw_outlined(cr, bx, by, bw, bh, hover, active)
            ink_text(cr, item["label"], bx + bw / 2.0, 0, where["letters"], Pango.Weight.MEDIUM, centre=True,
                     alpha=self.fade(hover, active), base=by + bh / 2.0 + where["letters"] * 0.36)
            self.focus_ring(cr, "banner", radius=14.0, grow=4.0)

    def _banner_next(self):
        """The next banner, when there are several. Not while its button is pointed at or has the
        focus: nobody presses a button that has just changed."""
        if self.finished:
            self.banner_timer = 0
            return False
        place = self._banner_place()
        busy = self.hits["banner"].get_state_flags() & (Gtk.StateFlags.PRELIGHT | Gtk.StateFlags.FOCUSED
                                                         | Gtk.StateFlags.ACTIVE)
        if place and not busy and len(self._banner_items(place)) > 1:
            self.banner_turn[place] += 1
            self._apply_page()
        return True

    def _set_banners(self, shown):
        """What the website says now ({"license": [...], "plans": [...]}); None changes nothing."""
        if self.finished or not isinstance(shown, dict):
            return False
        new = {place: site_banners(shown.get(place), place) for place in ("license", "plans")}
        if new != self.banners:
            self.banners = new
            self._apply_page()
        if not self.banner_timer and any(self.banners.values()):
            self.banner_timer = GLib.timeout_add_seconds(BANNER_TURN_SECONDS, self._banner_next)
        return False

    def _banners_load(self):
        """In the background, once there is a connection: what the website says on this page."""
        self.banners_asked += 1

        def work():
            try:
                control = sibling("spectranox_control")
                lib = sibling("spectranox_plans")
                if lib is not None:
                    shown = self._site_ask(lib, control, control.endpoints() if control is not None else None)[1]
                    soon(self._set_banners, shown)
            except Exception as exc:
                fault("banners", "asking for the banners of the website", exc)

        threading.Thread(target=work, daemon=True).start()

    def _site_ask(self, lib, control, endpoints):
        """Off the screen's own thread: (the answer about the plans, the banners of this screen).
        The control service asks the website, so that it keeps what came back; this screen asks by
        itself when that service does not run."""
        got = None
        if control is not None:
            try:
                got = control.call("plans.get", {}, SITE_ASK_SECONDS)
            except Exception as exc:
                code = getattr(exc, "code", "")
                if code in ("timeout", "rate"):
                    got = {"ok": False, "code": "offline", "reason": MSG_PLANS_NO_ANSWER}
                if not isinstance(exc, control.ControlUnavailable):
                    fault("plans_part", "asking the control service for the plans", exc)
        raw = None
        if not isinstance(got, dict):
            got = lib.fetch(endpoints)
            raw = got.get("banners")
        shown = {}
        for place, name in zip(("plans", "license"), lib.BANNER_PLACES):       # the name the website uses
            if raw is not None:
                shown[place] = lib.banners_at(raw, name)
            elif control is not None:
                shown[place] = control.banners(place=name)
        return got, shown or None

    def banner_pressed(self):
        """The button of the banner that is shown: the plans, or one plan the way its card opens it."""
        item = self._banner_now()
        if self.busy or self.finished or not item or not item["label"]:
            return
        if item["target"] == "edition":
            index = self._card_index(item["edition"])
            if index is not None:
                self._open_plan(index)
                return
            self.plan_pending = item["edition"] if self.page != "plans" else ""
        if self.page != "plans":
            self.show_plans()

    def _card_index(self, plan_id):
        """The index of the card of one plan that can be opened, or None."""
        return next((i for i, card in enumerate(self.plan_cards) if card["id"] == plan_id and card["url"]), None)

    # ---- page: Wi-Fi
    def draw_network(self, cr):
        page_title(cr, "Connect to a network")
        if self.home_page == "license" and not self.key_again:
            what = "Activation"                       # the design's flow
        else:                                         # reached from the account pages
            what = "A password reset" if self.mode == "recover" else "Your account"
        page_lines(cr, f"{what} needs the internet. Choose a", "Wi-Fi network, or plug in a network cable.")
        height = self._list_height()                 # the list
        rounded(cr, 164, 404, 648, height, 11.5)
        cr.set_source_rgba(FIELD_FILL[0], FIELD_FILL[1], FIELD_FILL[2], 0.92)
        cr.fill()
        stroke_style(cr, 1.6, 1.0, LINE)
        rounded(cr, 164.8, 404.8, 646.4, height - 1.6, 10.8)
        cr.stroke()
        if self._needs_password():
            self.draw_field(cr, 163.5, 600, 647.4, 70, bright=self.pw_entry.has_focus())
            if not self.pw_entry.get_text():
                ink_text(cr, "Wi-Fi password", 187, 626, 21.0, colour=SOFT)
            hover, active = self.flags("showpw")
            ink_text(cr, "Hide" if self.pw_entry.get_visibility() else "Show", 758, 627, 19.0,
                     Pango.Weight.MEDIUM, colour=CYAN, centre=True, alpha=self.fade(hover, active))
            self.focus_ring(cr, "showpw")
        label, ready = self._network_action()
        self.draw_primary(cr, "net_primary", (164, 684, 648, 72), label, arrow=label != "Connect",
                          dim=not ready)
        for name, text, cx in (("rescan", "Search again", 375), ("skip", "Skip for now", 580)):
            hover, active = self.flags(name)
            ink_text(cr, text, cx, 782, 21.0, Pango.Weight.MEDIUM, colour=CYAN, centre=True,
                     alpha=self.fade(hover, active))
            self.focus_ring(cr, name)
        self.draw_status(cr, self.wifi_note, 488, 826)

    # ---- page: where to find the key
    def draw_help(self, cr):
        page_title(cr, "Find your license key")
        device = "-".join(self.device_id[i:i + 4] for i in range(0, len(self.device_id), 4))
        # (text, colour, size, weight, space after)
        lines = [
            ("Your license key is in your account on the Spectranox website. It has 25 letters and "
             "numbers in five groups:", WHITE, 25.0, Pango.Weight.NORMAL, 14.0),
            (KEY_PATTERN, WHITE, 25.0, Pango.Weight.LIGHT, 34.0),
            ("No account yet? On a phone or another computer, open:", WHITE, 25.0, Pango.Weight.NORMAL, 12.0),
            (self.urls["license"], CYAN, 25.0, Pango.Weight.MEDIUM, 34.0),
            (f"Need help? Open {self.urls['support']} and give this device ID:", WHITE, 25.0,
             Pango.Weight.NORMAL, 12.0),
            (device, CYAN, 25.0, Pango.Weight.MEDIUM, 40.0),
            ("Activation sends a one-way code made from your key and an anonymous device ID. "
             f"No personal information is sent. Details: {self.urls['privacy']}", SOFT, 19.0,
             Pango.Weight.NORMAL, 0.0),
        ]
        y = 338.0
        for text, colour, size, weight, after in lines:
            layout = make_layout(cr, text, size, weight, width=650.0, line_gap=size * 0.24)
            ink, _ = layout.get_extents()
            cr.move_to(165.0 - ink.x / Pango.SCALE, y - ink.y / Pango.SCALE)
            cr.set_source_rgb(*colour)
            PangoCairo.show_layout(cr, layout)
            y += ink.height / Pango.SCALE + after

    # ---- pages: the plans, and "Continue on the website"
    def draw_plans_entry(self, cr):
        """The way to the plans on the license page: an outlined button under the status line."""
        x, y, w, h = PLANS_ENTRY_BOX
        hover, active = self.flags("plans")
        self.draw_outlined(cr, x, y, w, h, hover, active)
        tw = text_width(cr, PLANS_ENTRY, 22.0, Pango.Weight.MEDIUM)
        left = x + (w - tw - 32.0) / 2.0
        ink_text(cr, PLANS_ENTRY, left, 0, 22.0, Pango.Weight.MEDIUM, alpha=self.fade(hover, active),
                 base=y + h / 2.0 + 7.5)
        icon_arrow(cr, left + tw + 12.0, y + h / 2.0 - 8.0, 20, 16, 2.2)
        self.focus_ring(cr, "plans", radius=14.0, grow=4.0)

    def draw_place_button(self, cr, name, text):
        """One of the two ways on for a computer without a place, drawn like the way to the plans."""
        x, y, w, h = self.hits[name].rect[:4]
        hover, active = self.flags(name)
        self.draw_outlined(cr, x, y, w, h, hover, active)
        left = x + (w - text_width(cr, text, 22.0, Pango.Weight.MEDIUM) - 32.0) / 2.0
        ink_text(cr, text, left, 0, 22.0, Pango.Weight.MEDIUM, alpha=self.fade(hover, active),
                 base=y + h / 2.0 + 7.5)
        icon_arrow(cr, x + w - (left - x) - 20.0, y + h / 2.0 - 8.0, 20, 16, 2.2)
        self.focus_ring(cr, name, radius=14.0, grow=4.0)

    def _set_place(self, code):
        self.place_code = code if code in PLACE_CODES else ""

    def open_place(self, kind):
        """"Upgrade" and "Manage my computers": this screen has no browser, so, like a plan, they
        show the address and a code for a phone. No key and nothing of this computer is in it."""
        if self.busy or self.finished:
            return
        endpoints = None
        try:
            control = sibling("spectranox_control")
            endpoints = control.endpoints() if control is not None else None
        except Exception as exc:
            fault("plans_part", "reading the website addresses", exc)
        url = place_address(kind, endpoints, "https://" + self.plans_site)
        self.plan_choice = {"url": url, "first": PLACE_GO_LINES[kind], "after": PLACE_GO_AFTER}
        self.plan_qr = qr_modules(url)
        self.from_place = True
        if DEBUG:
            print(f"PLACE {kind} address={short_url(url)}", flush=True)
        self.show_page("plan_go")

    @staticmethod
    def draw_outlined(cr, x, y, w, h, hover=False, active=False):
        """The second kind of button: an outline in the brand's blue, for a choice beside the main one."""
        rounded(cr, x, y, w, h, 12.0)
        cr.set_source_rgba(ACCENT[0], ACCENT[1], ACCENT[2], 0.26 if active else 0.16 if hover else 0.06)
        cr.fill()
        stroke_style(cr, 1.8, 1.0, ACCENT)
        rounded(cr, x + 0.9, y + 0.9, w - 1.8, h - 1.8, 11.1)
        cr.stroke()

    def _page_width(self):
        """How wide the screen is in design pixels (1671 on a 16:9 screen, less on a narrower one)."""
        return self.W / self.s

    def _plans_line_size(self, cr, text):
        """The size of the line under the heading: the design's, smaller on a narrow screen so
        that the whole line is on it."""
        return fitted_size(cr, text, BODY[0], Pango.Weight.NORMAL, (self._page_width() - 165.0 - 36.0) / BODY[1],
                           15.0)

    def _plan_boxes(self):
        """Where the cards are: equal boxes side by side, in design pixels."""
        count = min(len(self.plan_cards), MAX_PLANS)
        if not count:
            return []
        wide = self._page_width()
        roomy = wide >= 1500.0
        margin, gap = (164.0, 28.0) if roomy else (44.0, 16.0)
        width = min(440.0, (wide - 2 * margin - gap * (count - 1)) / count)
        # under a banner or the strip of an offer the cards begin lower and end where they always end
        shift = PLANS_BANNER_SHIFT if self.banners["plans"] else PLANS_OFFER_SHIFT if self._plans_offer() else 0.0
        return [(margin + i * (width + gap), PLANS_TOP + shift, width, PLANS_HEIGHT - shift) for i in range(count)]

    def _plans_offer(self):
        """The sentence of the strip above the cards ("" when no card shown has an offer, and when a
        banner of the website is in that place)."""
        return "" if self.banners["plans"] else plans_banner(self.plan_cards[:MAX_PLANS])

    def draw_plans_offer(self, cr, text):
        """One strip above the cards: the best offer in one sentence."""
        boxes = self._plan_boxes()
        left = boxes[0][0]
        room = boxes[-1][0] + boxes[-1][2] - left
        top, high = PLANS_OFFER_STRIP
        # the largest letters at which the whole sentence is on one row (the row as it is laid
        # out, which is a little wider than its ink); only a sentence too long for the smallest
        # letters is shortened
        size = 21.0
        while True:
            layout = make_layout(cr, text, size, Pango.Weight.BOLD)
            needed = layout.get_extents()[1].width / Pango.SCALE + 2.0
            if needed <= room - 44.0 or size <= 12.0:
                break
            size -= 1.0
        wide = min(room, needed + 44.0)
        rounded(cr, left, top, wide, high, 12.0)
        cr.set_source_rgba(CARD_FILL[0], CARD_FILL[1], CARD_FILL[2], 0.96)
        cr.fill()
        rounded(cr, left, top, wide, high, 12.0)
        cr.set_source_rgba(GOOD[0], GOOD[1], GOOD[2], 0.14)
        cr.fill()
        stroke_style(cr, 1.6, 0.9, GOOD)
        rounded(cr, left + 0.8, top + 0.8, wide - 1.6, high - 1.6, 11.2)
        cr.stroke()
        if needed > room - 44.0:
            layout.set_width(int((wide - 44.0) * Pango.SCALE))
            layout.set_height(-1)
            layout.set_ellipsize(Pango.EllipsizeMode.END)
        self.offer_strip_cut = layout.is_ellipsized()
        _ink, logical = layout.get_extents()
        cr.move_to(left + 22.0, top + (high - logical.height / Pango.SCALE) / 2.0)
        cr.set_source_rgb(*WHITE)
        PangoCairo.show_layout(cr, layout)

    @staticmethod
    def _plan_button(box):
        """The button of the card in `box`: the same place in every card."""
        x, y, w, h = box
        pad = 26.0 if w >= 330.0 else 16.0
        return x + pad, y + h - pad - 56.0, w - 2 * pad, 56.0

    def _plan_emphasis(self):
        """Which card has the filled button: the one the plans library marked ("emphasis"), or
        none (-1). Nothing is chosen here."""
        return next((i for i, card in enumerate(self.plan_cards[:MAX_PLANS]) if card["emphasis"]), -1)

    def _measure(self):
        """A place to measure text on when nothing is being painted."""
        if self._ruler is None:
            self._ruler = cairo.Context(cairo.ImageSurface(cairo.FORMAT_ARGB32, 8, 8))
        return self._ruler

    def _plans_line(self, cr):
        """The line under the heading: what the cards offer the person at this computer."""
        cards = self.plan_cards[:MAX_PLANS]
        renew = next((card for card in cards if card["action"] == "renew"), None)
        if renew is not None:                         # the license ran out or was taken back
            line = PLANS_LINE_ENDED.format(plan=renew["label"])
            room = (self._page_width() - 165.0 - 36.0) / BODY[1]
            return line if text_width(cr, line, 15.0) <= room else PLANS_LINE_ENDED_SHORT
        return PLANS_LINE_HELD if any(card["current"] for card in cards) else PLANS_LINE_GET

    def _plan_name_sizes(self, cr):
        """The size of each card's name. Every name that fits on one row is drawn in one size
        (the smallest that any of them needs), whatever else its card carries; 0.0 stands for
        a name so long that it takes two rows."""
        boxes = self._plan_boxes()
        if not boxes:
            return []
        inner = boxes[0][2] - 2 * (26.0 if boxes[0][2] >= 330.0 else 16.0)
        sizes = []
        for card in self.plan_cards[:len(boxes)]:
            size = fitted_size(cr, card["label"], 24.0, Pango.Weight.BOLD, inner, 19.0)
            sizes.append(size if text_width(cr, card["label"], size, Pango.Weight.BOLD) <= inner else 0.0)
        common = min((size for size in sizes if size), default=24.0)
        return [common if size else 0.0 for size in sizes]

    def draw_plans(self, cr):
        styled(cr, PLANS_TITLE, 157.0, 0, TITLE, Pango.Weight.BOLD, base=218.0)
        centre = self._page_width() / 2.0
        if not self.plan_cards:
            self.draw_banner(cr)
            if self.plans_loading or not self.plans_note[0]:
                self.draw_status(cr, (MSG_PLANS_LOADING, "busy"), centre, STATUS_Y["plans"])
            else:
                self.draw_plans_missing(cr)
            return
        line = self._plans_line(cr)
        ink_text(cr, line, 165.0, 0, self._plans_line_size(cr, line), spacing=BODY[2], stretch=BODY[1], base=264.0)
        offer = self._plans_offer()
        if offer:
            self.draw_plans_offer(cr, offer)
        self.draw_banner(cr)
        names = self._plan_name_sizes(cr)
        for i, box in enumerate(self._plan_boxes()):
            self.draw_plan_card(cr, i, box, self.plan_cards[i], names[i])
        if self.plans_note[0]:                        # one quiet line under the cards
            ink_text(cr, self.plans_note[0], centre, 0, 19.0, colour=SOFT, centre=True,
                     base=PLANS_TOP + PLANS_HEIGHT + 30.0)

    def _plans_missing_layout(self, cr=None):
        """Where the parts of the page without plans are, one closely under the other: the
        sentence, where the plans can be seen, the address, then the code with its words and
        "Try again" beside it (without a code, "Try again" alone)."""
        cr = cr or self._measure()
        y, rows = 286.0 + (PLANS_BANNER_SHIFT + 18.0 if self.banners["plans"] else 0.0), []
        for text, colour, size, weight, after in (
                (self.plans_note[0], WHITE, 25.0, Pango.Weight.NORMAL, 28.0),
                (PLANS_ELSEWHERE if self.plans_site else "", WHITE, 25.0, Pango.Weight.NORMAL, 14.0),
                (self.plans_site, CYAN, 30.0, Pango.Weight.MEDIUM, 0.0)):
            if not text:
                continue
            ink, _ = make_layout(cr, text, size, weight, width=660.0, line_gap=size * 0.24).get_extents()
            rows.append((text, colour, size, weight, y))
            y += ink.height / Pango.SCALE + after
        top = y + 24.0                                # right under the address
        width, height = PLANS_RETRY_SIZE
        if not self.plans_site_qr:
            return {"rows": rows, "text_bottom": y, "qr": None, "scan": None, "retry": (165.0, top, width, height)}
        side, beside = PLANS_SITE_QR, 165.0 + PLANS_SITE_QR + 26.0
        ink, _ = make_layout(cr, PLAN_GO_SCAN, 22.0, width=PLAN_SCAN_WIDTH, line_gap=22.0 * 0.24).get_extents()
        words = ink.height / Pango.SCALE
        first = top + (side - words - 22.0 - height) / 2.0    # the words and the button, beside the middle of the code
        return {"rows": rows, "text_bottom": y, "qr": (165.0, top, side), "scan": (beside, first), "scan_height": words,
                "retry": (beside, first + words + 22.0, width, height)}

    def draw_plans_missing(self, cr):
        """The plans could not be loaded: the plain sentence and where they can be seen."""
        where = self._plans_missing_layout(cr)
        for text, colour, size, weight, y in where["rows"]:
            layout = make_layout(cr, text, size, weight, width=660.0, line_gap=size * 0.24)
            ink, _ = layout.get_extents()
            cr.move_to(165.0 - ink.x / Pango.SCALE, y - ink.y / Pango.SCALE)
            cr.set_source_rgb(*colour)
            PangoCairo.show_layout(cr, layout)
        if where["qr"]:                               # the same words beside it as on "Continue on the website"
            self.draw_qr(cr, self.plans_site_qr, *where["qr"])
            layout = make_layout(cr, PLAN_GO_SCAN, 22.0, width=PLAN_SCAN_WIDTH, line_gap=22.0 * 0.24)
            ink, _ = layout.get_extents()
            cr.move_to(where["scan"][0] - ink.x / Pango.SCALE, where["scan"][1] - ink.y / Pango.SCALE)
            cr.set_source_rgb(*SOFT)
            PangoCairo.show_layout(cr, layout)
        x, top, w, h = where["retry"]
        hover, active = self.flags("plans_retry")
        self.draw_outlined(cr, x, top, w, h, hover, active)
        ink_text(cr, PLANS_AGAIN, x + w / 2.0, 0, 21.0, Pango.Weight.MEDIUM, centre=True,
                 alpha=self.fade(hover, active), base=top + h / 2.0 + 7.0)
        self.focus_ring(cr, "plans_retry", radius=14.0, grow=4.0)

    def draw_plan_card(self, cr, index, box, card, name_size):
        x, y, w, h = box
        pad = 26.0 if w >= 330.0 else 16.0
        inner = w - 2 * pad
        current, emphasised = card["current"], card["emphasis"]
        # the card: dark, so the picture behind does not disturb the reading
        rounded(cr, x, y, w, h, 16.0)
        cr.set_source_rgba(CARD_FILL[0], CARD_FILL[1], CARD_FILL[2], 0.96)
        cr.fill()
        if emphasised:                                # a breath of the brand's blue around the step up
            for grow, alpha in ((5.0, 0.10), (2.5, 0.16)):
                stroke_style(cr, 2.0 + grow, alpha, ACCENT)
                rounded(cr, x, y, w, h, 16.0)
                cr.stroke()
        edge, edge_width = (ACCENT, 2.4) if emphasised else (GOOD, 2.0) if current else (LINE, 1.6)
        stroke_style(cr, edge_width, 1.0, edge)
        rounded(cr, x + edge_width / 2, y + edge_width / 2, w - edge_width, h - edge_width, 16.0 - edge_width / 2)
        cr.stroke()

        # "Your plan" on the one this computer has: a badge on the card's top edge, so that the
        # name under it has the same room and the same size as in the other cards
        if current:
            badge = PLAN_BUTTONS["current"]
            bw = text_width(cr, badge, 15.0, Pango.Weight.BOLD) + 28.0
            bx, by = x + pad - 4.0, y - 14.0
            rounded(cr, bx, by, bw, 28.0, 14.0)
            cr.set_source_rgb(*CARD_FILL)
            cr.fill()
            rounded(cr, bx, by, bw, 28.0, 14.0)
            cr.set_source_rgba(GOOD[0], GOOD[1], GOOD[2], 0.16)
            cr.fill()
            stroke_style(cr, 1.4, 1.0, GOOD)
            rounded(cr, bx + 0.7, by + 0.7, bw - 1.4, 26.6, 13.3)
            cr.stroke()
            ink_text(cr, badge, bx + 14.0, 0, 15.0, Pango.Weight.BOLD, colour=GOOD, base=by + 19.5)
        if name_size:
            ink_text(cr, card["label"], x + pad, 0, name_size, Pango.Weight.BOLD, base=y + pad + 22.0)
        else:                                         # a long name: two rows above the price
            layout = make_layout(cr, card["label"], 17.0, Pango.Weight.BOLD, width=inner, line_gap=1.0)
            layout.set_height(-2)
            layout.set_ellipsize(Pango.EllipsizeMode.END)
            cr.move_to(x + pad, y + pad - 6.0)
            cr.set_source_rgb(*WHITE)
            PangoCairo.show_layout(cr, layout)

        # the price, large, and what it is for beside it
        offer = card.get("offer")
        self.offer_struck.pop(index, None)
        # with an offer on any card, every card has one more row under its price, so that the
        # lists of all cards begin on one line
        extra = PLAN_OFFER_ROW if plans_banner(self.plan_cards[:MAX_PLANS]) else 0.0
        per = card["per"]
        per_w = text_width(cr, per, 19.0) + 12.0 if per else 0.0
        price = card["price"]
        base = y + pad + 88.0
        if offer:
            # the name of the offer: a badge on the card's top edge, at its right end
            self.draw_offer_badge(cr, offer["label"], x, y, w, pad, current)
            # the price of the offer large, the normal price struck through beside it
            was_size = 22.0 if inner >= 330.0 else 17.0
            was_w = text_width(cr, offer["was"], was_size) + 12.0
            size = fitted_size(cr, offer["price"], 46.0, Pango.Weight.BOLD, inner - per_w - was_w, 22.0)
            pw = ink_text(cr, offer["price"], x + pad, 0, size, Pango.Weight.BOLD, colour=GOOD, base=base)[0]
            wx = x + pad + pw + 12.0
            ww, wh = ink_text(cr, offer["was"], wx, 0, was_size, colour=SOFT, base=base)
            stroke_style(cr, max(1.6, was_size * 0.09), 1.0, SOFT)
            cr.move_to(wx - 3.0, base - wh * 0.42)
            cr.line_to(wx + ww + 3.0, base - wh * 0.42)
            cr.stroke()
            self.offer_struck[index] = (wx - 3.0, base - wh * 0.42, ww + 6.0)
            if per:
                ink_text(cr, per, wx + ww + 12.0, 0, 19.0, colour=SOFT, base=base)
            # under the price: what is saved, and until when
            said = offer["save"] + ("   " + offer["ends"] if offer["ends"] else "")
            row = fitted_size(cr, said, 19.0, Pango.Weight.BOLD, inner, 12.0)
            sw = ink_text(cr, offer["save"], x + pad, 0, row, Pango.Weight.BOLD, colour=GOOD,
                          base=base + PLAN_OFFER_ROW)[0]
            if offer["ends"]:
                ink_text(cr, offer["ends"], x + pad + sw + row * 0.75, 0, row, colour=SOFT,
                         base=base + PLAN_OFFER_ROW)
        else:
            size = fitted_size(cr, price, 46.0, Pango.Weight.BOLD, inner - per_w, 22.0)
            pw = ink_text(cr, price, x + pad, 0, size, Pango.Weight.BOLD, base=base)[0] if price else 0.0
            if per and price:
                ink_text(cr, per, x + pad + pw + 12.0, 0, 19.0, colour=SOFT, base=base)
        cr.set_source_rgba(LINE[0], LINE[1], LINE[2], 0.9)
        cr.rectangle(x + pad, y + pad + 110.0 + extra, inner, 1.4)
        cr.fill()

        # what is included: a short list with check marks, cut to the room above the button
        bx, by, bw, bh = self._plan_button(box)
        top, room = y + pad + 132.0 + extra, by - 16.0 - (y + pad + 132.0 + extra)
        size, rows, more = self._plan_lines(cr, card["lines"], inner - 30.0, room)
        line_y = top
        for kind, layout, height in rows:
            if kind == "offline":                     # what a plan does not have is not ticked
                cr.set_source_rgba(SOFT[0], SOFT[1], SOFT[2], 0.9)
                cr.arc(x + pad + size * 0.45, line_y + size * 0.62, size * 0.16, 0, 2 * math.pi)
                cr.fill()
            elif kind != "note":
                icon_check(cr, x + pad, line_y + size * 0.16, size * 0.9)
            ink, _ = layout.get_extents()
            cr.move_to(x + pad + 30.0, line_y)
            colour = SOFT if kind in ("offline", "note") else WHITE
            cr.set_source_rgba(colour[0], colour[1], colour[2], 1.0)
            PangoCairo.show_layout(cr, layout)
            line_y += height + size * 0.5

        # one button
        name = f"plan{index}"
        hover, active = self.flags(name) if card["url"] else (False, False)
        label = card["button"]
        if not card["url"]:                           # the plan this computer has: nothing to choose
            rounded(cr, bx, by, bw, bh, 12.0)
            cr.set_source_rgba(1.0, 1.0, 1.0, 0.06)
            cr.fill()
            tw = text_width(cr, label, 21.0, Pango.Weight.BOLD)
            left = bx + (bw - tw - 26.0) / 2.0
            icon_check(cr, left, by + bh / 2.0 - 9.0, 18.0, SOFT)
            ink_text(cr, label, left + 26.0, 0, 21.0, Pango.Weight.BOLD, colour=SOFT, base=by + bh / 2.0 + 7.5)
            return
        if emphasised:
            base_c = (0.0, 0.18, 0.86) if active else (0.08, 0.31, 1.0) if hover else BUTTON
            rounded(cr, bx, by, bw, bh, 12.0)
            cr.set_source_rgb(*base_c)
            cr.fill()
        else:
            self.draw_outlined(cr, bx, by, bw, bh, hover, active)
        size = fitted_size(cr, label, 22.0, Pango.Weight.BOLD, bw - 60.0, 14.0)
        tw = text_width(cr, label, size, Pango.Weight.BOLD)
        left = bx + (bw - tw - 32.0) / 2.0
        ink_text(cr, label, left, 0, size, Pango.Weight.BOLD, base=by + bh / 2.0 + size * 0.36)
        icon_arrow(cr, left + tw + 12.0, by + bh / 2.0 - 8.0, 20, 16, 2.2)
        self.focus_ring(cr, name, radius=14.0, grow=4.0)

    def draw_offer_badge(self, cr, label, x, y, w, pad, current):
        """The name of an offer on the top edge of its card, at the right end; beside "Your
        plan" when the card has that badge too. A name too long for its room is shortened
        (the strip above the cards says it whole)."""
        room = w - 2 * pad + 8.0
        if current:
            room -= text_width(cr, PLAN_BUTTONS["current"], 15.0, Pango.Weight.BOLD) + 28.0 + 10.0
        size = 15.0
        while True:
            layout = make_layout(cr, label, size, Pango.Weight.BOLD)
            needed = layout.get_extents()[1].width / Pango.SCALE + 2.0
            if needed <= room - 28.0 or size <= 12.0:
                break
            size -= 1.0
        if needed > room - 28.0:
            layout.set_width(int((room - 28.0) * Pango.SCALE))
            layout.set_height(-1)
            layout.set_ellipsize(Pango.EllipsizeMode.END)
        ink, logical = layout.get_extents()
        bw = min(room, needed + 28.0)
        bx, by = x + w - pad + 4.0 - bw, y - 14.0
        rounded(cr, bx, by, bw, 28.0, 14.0)
        cr.set_source_rgb(*CARD_FILL)
        cr.fill()
        rounded(cr, bx, by, bw, 28.0, 14.0)
        cr.set_source_rgb(*GOOD)
        cr.fill()
        cr.move_to(bx + 14.0 - ink.x / Pango.SCALE, by + (28.0 - logical.height / Pango.SCALE) / 2.0)
        cr.set_source_rgb(*CARD_FILL)
        PangoCairo.show_layout(cr, layout)

    @staticmethod
    def _plan_lines(cr, lines, width, room):
        """Lay the list of a card out in `room`: smaller letters first, then fewer lines with a
        note that the website has more. Returns (size, [(kind, layout, height)], cut)."""
        def rows_at(size, items):
            rows = []
            for kind, text in items:
                layout = make_layout(cr, text, size, width=width, line_gap=size * 0.16)
                _ink, logical = layout.get_extents()
                rows.append((kind, layout, logical.height / Pango.SCALE))
            return rows, sum(r[2] for r in rows) + size * 0.5 * max(0, len(rows) - 1)

        size = 19.0
        for size in (19.0, 17.5, 16.0, 15.0):
            rows, height = rows_at(size, lines)
            if height <= room:
                return size, rows, False
        kept = list(lines)
        while kept:
            kept.pop()
            rows, height = rows_at(size, kept + [("note", PLANS_MORE)])
            if height <= room:
                return size, rows, True
        return size, [], True

    def draw_qr(self, cr, modules, x, y, size):
        """A QR code on a white square with the quiet edge a camera needs."""
        count = len(modules)
        rounded(cr, x, y, size, size, 10.0)
        cr.set_source_rgb(1.0, 1.0, 1.0)
        cr.fill()
        # whole screen pixels for every square, so the code stays sharp at any screen size
        cell = max(1.0, math.floor((size - 20.0) * self.s / count)) / self.s
        left, top = x + (size - cell * count) / 2.0, y + (size - cell * count) / 2.0
        left, top = round(left * self.s) / self.s, round(top * self.s) / self.s
        cr.save()
        cr.set_antialias(cairo.ANTIALIAS_NONE)
        cr.set_source_rgb(0.0, 0.0, 0.0)
        for r, row in enumerate(modules):
            for c, dark in enumerate(row):
                if dark:
                    cr.rectangle(left + c * cell, top + r * cell, cell, cell)
        cr.fill()
        cr.restore()

    def draw_plan_go(self, cr):
        card = self.plan_choice or {}
        # the heading ends before the picture's face begins
        size = fitted_size(cr, PLAN_GO_TITLE, TITLE[0], Pango.Weight.BOLD, 690.0 / TITLE[1], 40.0)
        ink_text(cr, PLAN_GO_TITLE, 157.0, 0, size, Pango.Weight.BOLD, spacing=TITLE[2], stretch=TITLE[1],
                 base=TITLE_BASE)
        y = 338.0
        plan = card.get("label", "")
        if card.get("offer"):                         # the price of the offer, so that it is clear what the website asks
            plan += " for " + card["offer"]["price"]
        first = card.get("first") or PLAN_GO_LINES.get(card.get("action"), PLAN_GO_LINES["get"]).format(plan=plan)
        layout = make_layout(cr, first, 25.0, width=660.0, line_gap=25.0 * 0.24)
        ink, _ = layout.get_extents()
        cr.move_to(165.0 - ink.x / Pango.SCALE, y - ink.y / Pango.SCALE)
        cr.set_source_rgb(*WHITE)
        PangoCairo.show_layout(cr, layout)
        y += ink.height / Pango.SCALE + 18.0
        address = short_url(card.get("url"))
        size = fitted_size(cr, address, 32.0, Pango.Weight.MEDIUM, min(680.0, self._page_width() - 330.0), 17.0)
        _w, ih = ink_text(cr, address, 165.0, y, size, Pango.Weight.MEDIUM, colour=CYAN)
        y += max(ih, 24.0) + 22.0
        after_y = 664.0                               # the last lines stand over the button
        if self.plan_qr:
            side = max(110.0, min(176.0, after_y - 18.0 - y))
            self.draw_qr(cr, self.plan_qr, 165.0, y, side)
            layout = make_layout(cr, PLAN_GO_SCAN, 22.0, width=PLAN_SCAN_WIDTH, line_gap=22.0 * 0.24)
            ink, _ = layout.get_extents()
            cr.move_to(165.0 + side + 26.0 - ink.x / Pango.SCALE,
                       y + (side - ink.height / Pango.SCALE) / 2.0 - ink.y / Pango.SCALE)
            cr.set_source_rgb(*SOFT)
            PangoCairo.show_layout(cr, layout)
        layout = make_layout(cr, card.get("after") or PLAN_GO_AFTER, 21.0, width=648.0, line_gap=21.0 * 0.24)
        ink, _ = layout.get_extents()
        cr.move_to(165.0 - ink.x / Pango.SCALE, after_y - ink.y / Pango.SCALE)
        cr.set_source_rgb(*SOFT)
        PangoCairo.show_layout(cr, layout)
        self.draw_primary(cr, "plan_key", self.hits["plan_key"].rect[:4], PLAN_GO_KEY,
                          dim=self.busy or self.finished)

    # ---- the plans: asking the website, in the background
    def show_plans(self):
        if not self.busy and not self.finished:
            self.show_page("plans")

    def _free_card_index(self):
        """The index of the free (student) card among the loaded cards, or None."""
        for i, card in enumerate(self.plan_cards):
            if card.get("free") and card.get("url"):
                return i
        return None

    def show_free(self):
        """"Activate your Free License": go to the website's free sign-up. The free card the
        website sends carries that address, so open its "Continue on the website" page straight
        away when the cards are already loaded; otherwise load them and jump as soon as the free
        card arrives. If the plans cannot be loaded, the plans page is the natural fallback and
        shows the website address to open by hand."""
        if self.busy or self.finished:
            return
        idx = self._free_card_index()
        if idx is not None:
            self._open_plan(idx)
            return
        self.free_pending = True
        self.show_plans()

    def plans_retry(self):
        if not self.plans_loading:
            self._plans_load()

    def choose_plan(self, index):
        """A card's button: the website does the rest, so show how to get there."""
        if self.page != "plans":
            return
        self._open_plan(index)

    def _open_plan(self, index):
        """Open the "Continue on the website" page for one card. Used by a card's button (from the
        plans page) and by "Activate your Free License" (straight from the license page)."""
        if self.finished or not 0 <= index < len(self.plan_cards):
            return
        card = self.plan_cards[index]
        if not card["url"]:
            return
        self.plan_choice = dict(card)
        self.from_place = False
        self.plan_qr = qr_modules(card["url"])
        if DEBUG:
            print(f"PLAN chosen {card['id']} {card['action']} qr={'yes' if self.plan_qr else 'no'} "
                  f"address={short_url(card['url'])}", flush=True)
        self.show_page("plan_go")

    def _plans_refresh_time(self):
        lib = sys.modules.get("spectranox_plans")
        try:
            return max(1, int(getattr(lib, "REFRESH_SECONDS", PLANS_REFRESH_SECONDS)))
        except (TypeError, ValueError):
            return PLANS_REFRESH_SECONDS

    def _plans_tick(self):
        """While the plans page is shown, ask again, so a price changed on the website appears."""
        if self.finished or self.page != "plans":
            self.plans_timer = 0
            return False
        self._plans_load()
        return True

    def _plans_load(self):
        if self.plans_loading or self.finished:       # one load at a time
            return
        self.plans_loading = True
        self.plans_load_id += 1
        self.plans_asked += 1
        load, held, ended = self.plans_load_id, self.license_held, self.license_ended
        if not self.plan_cards:
            GLib.timeout_add(60, self._animate)
        self._apply_page()

        def work():
            try:
                answer = self._plans_ask(held, ended)
            except Exception as exc:                  # never leave the page waiting
                fault("plans_crashed", "loading the plans", exc)
                answer = {"ok": False, "code": "not_shown", "reason": MSG_PLANS_NOT_SHOWN}
            soon(self._plans_loaded, answer, load)

        threading.Thread(target=work, daemon=True).start()
        # The plans library ends a load by itself. Should one never come back all the same, the
        # page does not wait for it for ever.
        try:
            wait = max(0.2, float(PLANS_GIVE_UP_SECONDS))
        except (TypeError, ValueError):
            wait = 30.0
        GLib.timeout_add(int(wait * 1000), self._plans_gave_up, load)

    def _plans_gave_up(self, load):
        """The load numbered `load` has not come back in time: say so in the fixed sentence.
        The next opening of the page, "Try again" or the next refresh starts a new one."""
        if self.finished or load != self.plans_load_id or not self.plans_loading:
            return False
        fault("plans_no_answer", "the load of the plans did not come back in time and was given up")
        self._plans_loaded({"ok": False, "code": "offline", "reason": MSG_PLANS_NO_ANSWER}, load)
        return False

    def _plans_ask(self, held, ended=False):
        """Off the screen's own thread: the plans from the website, as cards, and its banners. Of
        this computer the website gets only the anonymous id that the license check sends and the
        fingerprint of a license it is activated with (so that it can pick what is made for this
        user); no key and nothing else."""
        lib = sibling("spectranox_plans")
        if lib is None:
            return {"ok": False, "code": "not_shown", "reason": MSG_PLANS_NOT_SHOWN}
        control = sibling("spectranox_control")
        endpoints, current = None, None
        if control is not None:
            try:
                endpoints = control.endpoints()
            except Exception as exc:
                fault("plans_part", "reading the website addresses", exc)
            if held:                                  # which plan the license of this computer is
                try:
                    lic = control.load_state().get("license")
                    if isinstance(lic, dict) and lic.get("present") and isinstance(lic.get("edition"), str):
                        current = lic["edition"]
                except Exception as exc:
                    fault("plans_part", "reading the plan of this computer", exc)
        got, shown = self._site_ask(lib, control, endpoints)
        answer = {"ok": bool(got.get("ok")), "code": str(got.get("code") or "server_problem"),
                  "reason": str(got.get("reason") or ""),
                  "site": str((endpoints or {}).get("plans_url") or ""), "banners": shown}
        if answer["ok"]:
            # usable False: the license ran out or was taken back, so its plan is offered again
            cards = lib.cards(got.get("plans") or [], current, endpoints, licensed=current is not None,
                              usable=not ended)
            answer["cards"] = plan_cards(cards)
            if not answer["cards"]:
                answer.update(ok=False, code="not_shown", reason=MSG_PLANS_NOT_SHOWN)
        return answer

    def _plans_loaded(self, answer, load=None):
        if load is not None:
            if load != self.plans_load_id:            # of a load that was given up, and a newer one runs
                return False
            if not self.plans_loading and not answer.get("ok"):
                return False                          # given up already: only the plans themselves are still welcome
        self.plans_loading = False
        if self.finished:
            return False
        self._set_banners(answer.get("banners"))
        site = answer.get("site") or ""
        if site.startswith("https://") and short_url(site) != self.plans_site:
            self.plans_site, self.plans_site_qr = short_url(site), None
        if answer.get("ok"):
            self.plan_cards = answer["cards"]
            self.plans_code, self.plans_note = "", ("", "info")
            if self.free_pending:
                # "Activate your Free License" was waiting for the cards: go straight to the
                # website's free sign-up now that the free card (with its address) is here.
                self.free_pending = False
                idx = self._free_card_index()
                if idx is not None and self.page == "plans":
                    self._open_plan(idx)
                    return False
            if self.plan_pending:                     # the button of a banner was waiting for this card
                idx, self.plan_pending = self._card_index(self.plan_pending), ""
                if idx is not None and self.page == "plans":
                    self._open_plan(idx)
                    return False
        else:
            self.plan_pending = ""
            self.plans_code = answer.get("code") or "not_shown"
            if self.plan_cards:                       # the last answer stays, and the page says it may be old
                self.plans_note = (MSG_PLANS_NOT_FRESH, "info")
            else:
                self.plans_note = (answer.get("reason") or MSG_PLANS_NOT_SHOWN, "error")
                if self.plans_site_qr is None and self.plans_site:
                    self.plans_site_qr = qr_modules("https://" + self.plans_site) or False
        if DEBUG:
            print(f"PLANS {'ok' if answer.get('ok') else self.plans_code} cards={len(self.plan_cards)} "
                  f"asked={self.plans_asked} note={self.plans_note[0]!r}", flush=True)
            for i in range(min(len(self.plan_cards), MAX_PLANS)):
                card = self.plan_cards[i]
                print(f"PLAN {i} {card['id']} {card['action']} {card['price']!r} {card['per']!r} "
                      f"{card['button']!r} lines={len(card['lines'])} emphasis={card['emphasis']}"
                      + (f" offer={card['offer']['price']!r}" if card.get("offer") else ""), flush=True)
        self._apply_page()
        return False

    # ---- pages: the account (after the license) and password recovery
    def _row(self, cr, label, entry, x, top, w, example=""):
        """One row of a form: the label, the design's field, an example while it is empty."""
        ink_text(cr, label, x + 2.0, 0, 18.0, Pango.Weight.MEDIUM, base=top - 10.0)
        self.draw_field(cr, x, top, w, ROW_H, bright=entry.has_focus())
        if example and not entry.get_text():
            ink_text(cr, example, x + 22.5, 0, 20.0, colour=SOFT, alpha=0.8, base=top + 35.0)

    def _link(self, cr, name, text, cx, y):
        hover, active = self.flags(name)
        ink_text(cr, text, cx, y, 21.0, Pango.Weight.MEDIUM, colour=CYAN, centre=True,
                 alpha=self.fade(hover, active))
        self.focus_ring(cr, name)

    def _device_line(self, cr, y):
        """What support asks for, on one centred line: the words quiet, the ID itself clear."""
        device = "-".join(self.device_id[i:i + 4] for i in range(0, len(self.device_id), 4))
        words, size, gap = "Device ID for support:", 18.0, 10.0
        first = text_width(cr, words, size)
        left = 488.0 - (first + gap + text_width(cr, device, size, Pango.Weight.MEDIUM)) / 2.0
        base = y + 14.0
        ink_text(cr, words, left, 0, size, colour=SOFT, base=base)
        ink_text(cr, device, left + first + gap, 0, size, Pango.Weight.MEDIUM, base=base)

    @staticmethod
    def _two_lines(text, limit=44):
        """A sentence on the design's two lines under the heading; None when it does not fit."""
        words, first = str(text or "").split(), []
        while words and len(" ".join(first + words[:1])) <= limit:
            first.append(words.pop(0))
        second = " ".join(words)
        return (" ".join(first), second) if first and len(second) <= limit + 2 else None

    def draw_account(self, cr):
        page_title(cr, "Create your account")
        page_lines(cr, "Your e-mail and phone number can reset the", "password of this system if you forget it.")
        self._row(cr, "E-mail address", self.f_email, FORM_X, ROWS[0], FORM_W, "name@example.com")
        self._row(cr, "Phone number with country code", self.f_phone, FORM_X, ROWS[1], FORM_W, "+91 98765 43210")
        self._row(cr, "Password", self.f_pw, FORM_X, ROWS[2], HALF_W, "At least 8 characters")
        self._row(cr, "Password again", self.f_pw2, HALF_X, ROWS[2], HALF_W)
        self.draw_primary(cr, "acct_create", TALL_BUTTON, "Create account", dim=self.busy or self.finished)
        later = self.hits["acct_later"].get_visible()
        self._link(cr, "acct_show", "Hide passwords" if self.f_pw.get_visibility() else "Show passwords",
                   375 if later else 488, TALL_LINK_Y)
        if later:
            self._link(cr, "acct_later", "Do this later", 600, TALL_LINK_Y)
        self.draw_status(cr, self.acct_note, 488, STATUS_Y["account"])

    def draw_recover(self, cr):
        page_title(cr, "Reset your password")
        hint = self.acct_hint if 0 < len(self.acct_hint) <= 26 else ""
        page_lines(cr, "Enter the e-mail address and phone number of",
                   f"your account ({hint})." if hint else "the account of this system.")
        self._row(cr, "E-mail address", self.f_email, FORM_X, ROWS[0], FORM_W, "name@example.com")
        self._row(cr, "Phone number with country code", self.f_phone, FORM_X, ROWS[1], FORM_W, "+91 98765 43210")
        self.draw_primary(cr, "rec_send", SHORT_BUTTON, "Send me a code",
                          dim=self.busy or self.finished or bool(self.recover_blocked))
        self._link(cr, "rec_havecode", "I have a recovery code", 488, SHORT_LINK_Y)
        self.draw_status(cr, self.acct_note, 488, STATUS_Y["recover"])
        self._device_line(cr, 822.0)

    def draw_recover_code(self, cr):
        # The license page's own arrangement: heading, two lines, label, field, button, link.
        page_title(cr, "Enter the code")
        lines = self._two_lines(self.recover_message) if self.code_from == "sent" else None
        if lines is None and self.code_from == "sent":
            lines = ("If your details match the account of this", "system, a code is on its way.")
        elif lines is None and self.recover_channels:
            lines = ("Enter the recovery code from your account on", "the website, or the one support gave you.")
        elif lines is None:
            lines = ("No code can be sent from here. Get one in your", "account on the website, or ask support.")
        page_lines(cr, lines[0], lines[1])
        styled(cr, "Code", 165.75, 0, LABEL, Pango.Weight.BOLD, base=459.76)
        self.draw_field(cr, FIELD[0], FIELD[1], FIELD[2], FIELD[3], bright=self.f_code.has_focus())
        self.draw_primary(cr, "rec_check", BUTTON_BOX, "Check the code",
                          dim=self.busy or self.finished or bool(self.recover_blocked))
        if self.hits["rec_again"].get_visible():
            hover, active = self.flags("rec_again")
            styled(cr, "Send a new code" if self.code_from == "sent" else "Send me a code instead", 488.0, 0, LINK,
                   Pango.Weight.MEDIUM, colour=CYAN, centre=True, alpha=self.fade(hover, active), base=714.90)
            self.focus_ring(cr, "rec_again")
            self._device_line(cr, 822.0)
        else:                                         # only support can help: its line takes the link's place
            self._device_line(cr, 697.0)
        self.draw_status(cr, self.acct_note, 488, STATUS_Y["recover_code"])

    def draw_recover_new(self, cr):
        page_title(cr, "Your new password")
        page_lines(cr, "It becomes the password of this system and of", "your Spectranox account.")
        self._row(cr, "New password", self.f_pw, FORM_X, ROWS[0], FORM_W, "At least 8 characters")
        self._row(cr, "New password again", self.f_pw2, FORM_X, ROWS[1], FORM_W)
        self.draw_primary(cr, "rec_set", SHORT_BUTTON, "Set the new password",
                          dim=self.busy or self.finished)
        self._link(cr, "rec_show", "Hide passwords" if self.f_pw.get_visibility() else "Show passwords", 488,
                   SHORT_LINK_Y)
        self.draw_status(cr, self.acct_note, 488, STATUS_Y["recover_new"])

    # ---- the account: what is known about this machine
    def _field_focused(self, entry, _event):
        self.last_field = entry
        return False

    def _acct_changed(self, _entry):
        if not self.busy and not self.finished and self.acct_note[1] == "error":
            self.acct_note = ("", "info")
        self.canvas.queue_draw()

    def _acct_say(self, text, kind="info", focus=None):
        self.acct_note = (text, kind)
        if focus is not None and focus.get_visible() and focus.get_sensitive():
            focus.grab_focus_without_selecting()
            focus.set_position(-1)
        self.canvas.queue_draw()
        if DEBUG:
            print(f"ACCOUNT {kind} {text!r}", flush=True)
        return False

    def _acct_finish(self, text, wait=1300):
        """Done with this screen: say so, then leave."""
        self.finished = True
        self.status = self.acct_note = (text, "good")
        for entry in self._fields:                    # what was typed stays as it is, and is closed
            entry.set_sensitive(False)
        self.canvas.queue_draw()
        if DEBUG:
            print(f"ACCOUNT done {text!r}", flush=True)
        GLib.timeout_add(wait, Gtk.main_quit)
        return False

    def _acct_work(self, text, job, done):
        """Run job() off the screen's own thread, then done(its result, or the AccountError)."""
        if self.busy or self.finished:
            return
        self.busy = True
        focus = self.get_focus()
        for entry in self._fields:
            entry.set_sensitive(False)
        self._acct_say(text, "busy")
        GLib.timeout_add(60, self._animate)

        def finish(result):
            self.busy = False
            for entry in self._fields:
                entry.set_sensitive(True)
            if focus in self._fields and focus.get_visible():
                focus.grab_focus_without_selecting()
                focus.set_position(-1)
            done(result)
            return False

        def work():
            try:
                result = job()
            except account.AccountError as exc:
                result = exc
            except Exception as exc:                  # never leave the screen stuck busy
                fault("crashed", f"the account step {text!r}", exc)
                result = account.AccountError(MSG_WENT_WRONG)
            soon(finish, result)

        threading.Thread(target=work, daemon=True).start()

    def _needs_key(self):
        """This machine no longer has the proof of its license (it was activated before accounts
        existed, or the license server recognised it without a key being typed)."""
        return not self.license_key and not account.stored_token()

    def _account_state(self, st):
        """Take in what the account service said about this machine (account.status())."""
        self.acct_reached = bool(st.get("reachable"))
        if _hint(st.get("email_hint")):
            self.acct_hint = _hint(st.get("email_hint"))
        self.acct_problem = ""
        self.recover_blocked = ""
        if not self.acct_reached:
            self.acct_later = True                    # a service that is down never holds the desktop back
            self.acct_problem = str(st.get("problem") or account.MSG_OFFLINE)
            return
        self.recover_channels = list(st.get("recovery_channels") or [])
        if st.get("disabled"):
            self.recover_blocked = MSG_DISABLED
        elif not st.get("registered") and not st.get("owned"):
            self.recover_blocked = MSG_NO_ACCOUNT     # no account on this machine and none on the website

    def _account_check(self, say=False):
        """Ask the account service about this machine, without holding the page up."""
        if account is None or self.finished or self.acct_checking:
            return False
        self.acct_checking = True
        if say and not self.busy:
            self._acct_say("Checking your account\u2026", "busy")
            GLib.timeout_add(60, self._animate)

        def work():
            try:
                st = account.status(refresh=True)
            except Exception:
                st = {"configured": False, "reachable": False}
            soon(self._account_checked, st)

        threading.Thread(target=work, daemon=True).start()
        return False

    def _account_checked(self, st):
        self.acct_checking = False
        if self.finished:
            return False
        waiting = self.acct_note[1] == "busy" and not self.busy       # the "Checking your account" line
        unreached_before = self.acct_reached is False
        self._account_state(st)
        if self.busy:                                 # something was sent meanwhile: its answer speaks
            return False
        if self.mode != "recover" and self.acct_reached and st.get("registered"):
            return self._acct_finish("This system already has its account. Starting Spectranox Security OS\u2026")
        if self.mode != "recover" and self.acct_reached and self.page == "account" and self._needs_key():
            self._open_account()                      # the key once more, before anything is filled in
            return False
        if (self.mode == "recover" and self.acct_reached and not self.recover_blocked
                and not self.recover_channels and self.page == "recover"):
            self.home_page = "recover_code"           # nothing can be sent: only support can give a code
            self.code_from = "support"
            self.show_page("recover_code")
            return False
        self._apply_page()
        if not self.acct_reached:
            if self.online is False and self.page == self.home_page:
                self.show_page("network")             # no connection at all: that comes first
            elif self.page in ACCOUNT_PAGES and (waiting or not self.acct_note[0]):
                self._acct_say(self.acct_problem, "error")
        elif self.mode == "recover" and self.recover_blocked:
            self._acct_say(self.recover_blocked, "error")
        elif waiting or (unreached_before and self.acct_note[1] == "error"):
            self._acct_say("")
        return False

    def _begin_account(self, restored):
        """The license is verified: the account is next, unless this machine has one or the
        vendor's settings name no account service. True when this step took over."""
        if account is None:
            return False
        self.busy = True
        self.set_status(("This device is already activated. " if restored else "License verified. ")
                        + "Checking your account\u2026", "busy")
        GLib.timeout_add(60, self._animate)
        key = self.license_key

        def work():
            try:
                if key:
                    account.remember_key(key)         # the proof of the license, never the key
                st = account.status(refresh=True)
            except Exception:                         # never leave the screen stuck busy
                st = {"configured": False}
            soon(self._account_ready, st, restored)

        threading.Thread(target=work, daemon=True).start()
        return True

    def _account_ready(self, st, restored):
        self.busy = False
        if self.finished:
            return False
        done = "This device is already activated." if restored else "License verified."
        if not st.get("configured") or st.get("registered") or st.get("ask") is False:
            # No account service is named in the vendor's settings, this machine has its account,
            # or accounts are made on the vendor's website: nothing to ask for here.
            self.finished = True
            self.set_status(done + " Starting Spectranox Security OS\u2026", "good")
            GLib.timeout_add(1100, Gtk.main_quit)
            return False
        self._account_state(st)
        self._open_account()
        if self.page == "account":
            if self.acct_reached:
                self._acct_say(done, "good")
            else:
                self._acct_say(self.acct_problem, "error")
        return False

    def _open_account(self):
        """The account form; first the license key once more when this machine no longer has
        the proof of it."""
        self.entry.set_sensitive(True)
        self.set_status("")
        if self._needs_key():
            self.key_again = True
            self.home_page = "license"
            self.show_page("license")
        else:
            self.key_again = False
            self.home_page = "account"
            self.show_page("account")

    def _confirm_key(self, key):
        """The key was asked for once more: is it the one this machine was activated with?"""
        if not account.key_matches(key):
            self.set_status("That is not the license key this system was activated with.", "error")
            self._focus_key()
            return
        self.license_key = key
        account.remember_key(key)
        self.entry.handler_block(self.changed_id)
        self.entry.set_text("")
        self.entry.handler_unblock(self.changed_id)
        self.last_text = ""
        self._open_account()

    # ---- the account: what the buttons do
    def account_primary(self):
        if account is None or self.busy or self.finished:
            return
        {"account": self._create_account, "recover": self._recover_send, "recover_code": self._recover_check,
         "recover_new": self._recover_set}.get(self.page, lambda: None)()

    def toggle_account_passwords(self):
        show = not self.f_pw.get_visibility()
        self.f_pw.set_visibility(show)
        self.f_pw2.set_visibility(show)
        field = self.last_field                       # typing carries on where it was
        if field is not None and field.get_visible() and field.get_sensitive():
            field.grab_focus_without_selecting()
            field.set_position(-1)
        self.canvas.queue_draw()

    def account_later(self):
        """Offered only when the account cannot be made now (the service does not answer or
        refuses, or the key is not at hand). The question comes back at the next start."""
        if self.busy or self.finished or not (self.acct_later or self.key_again):
            return
        account.defer()
        self._acct_finish("Starting Spectranox Security OS\u2026", wait=700)

    def recover_have_code(self):
        if self.busy or self.finished:
            return
        self.code_from = "support"
        self.show_page("recover_code")

    def _create_account(self):
        email, phone = self.f_email.get_text(), self.f_phone.get_text()
        password, again = self.f_pw.get_text(), self.f_pw2.get_text()
        if not account.clean_email(email):
            return self._acct_say("Enter a valid e-mail address.", "error", self.f_email)
        if not account.clean_phone(phone):
            return self._acct_say("Enter the phone number with its country code, for example +919876543210.",
                                  "error", self.f_phone)
        problem = account.password_problem(password, again, email)
        if problem:
            return self._acct_say(problem, "error", self.f_pw2 if problem.startswith("The two") else self.f_pw)
        key = self.license_key or None

        def job():
            result = account.register(email, phone, password, license_key=key)
            result["system"] = account.set_system_password(password)
            result["lasts"] = account.password_lasts()
            return result

        def done(result):
            if isinstance(result, account.AccountError):
                if result.code == "need_key":         # the proof of the license is gone: the key once more
                    self.license_key = ""
                    return self._open_account()
                if result.code not in TYPING_CODES:
                    self.acct_later = True
                    self._apply_page()
                return self._acct_say(result.message, "error", self.f_pw if result.code == "wrong_password" else None)
            text = "Account created. " if result.get("created") else "This system was added to your account. "
            if not result["system"][0]:
                return self._acct_finish(text + "The password of this system stays as it was.", wait=3600)
            if not result["lasts"]:
                return self._acct_finish(text + "This live system goes back to its standard password when it "
                                         "restarts.", wait=4200)
            return self._acct_finish(text + "Starting Spectranox Security OS\u2026")

        self._acct_work("Creating your account\u2026", job, done)
        return None

    def _recover_send(self):
        if self.recover_blocked:
            return self._acct_say(self.recover_blocked, "error")
        email, phone = self.f_email.get_text(), self.f_phone.get_text()
        if not account.clean_email(email):
            return self._acct_say("Enter the e-mail address of your account.", "error", self.f_email)
        if not account.clean_phone(phone):
            return self._acct_say("Enter the phone number of your account with its country code.", "error",
                                  self.f_phone)

        def done(result):
            if isinstance(result, account.AccountError):
                return self._acct_say(result.message, "error")
            self.recover_channels = result["channels"]
            self.code_from = "sent" if result["channels"] else "support"
            self.recover_message = result["message"]
            self.show_page("recover_code")
            return None

        self._acct_work("Sending the code\u2026", lambda: account.recovery_start(email, phone), done)
        return None

    def _recover_check(self):
        if self.recover_blocked:
            return self._acct_say(self.recover_blocked, "error")
        code = self.f_code.get_text().strip()
        if len(re.sub(r"[^A-Za-z0-9]", "", code)) < 6:
            return self._acct_say("Enter the code exactly as you received it.", "error", self.f_code)

        def done(result):
            if isinstance(result, account.AccountError):
                return self._acct_say(result.message, "error", self.f_code)
            self.grant, self.recover_email = result["grant"], result["email"]
            self.show_page("recover_new")
            return None

        self._acct_work("Checking the code\u2026", lambda: account.recovery_verify(code), done)
        return None

    def _recover_set(self):
        password, again = self.f_pw.get_text(), self.f_pw2.get_text()
        problem = account.password_problem(password, again, self.recover_email)
        if problem:
            return self._acct_say(problem, "error", self.f_pw2 if problem.startswith("The two") else self.f_pw)
        grant, email = self.grant, self.recover_email

        def done(result):
            if isinstance(result, account.AccountError):
                if result.code == "grant_expired":    # too long on this page: from the start again
                    self.grant = None
                    self.show_page(self.home_page)
                return self._acct_say(result.message, "error")
            if not result["system_password"]:
                return self._acct_say(result["system_message"], "error")
            return self._acct_finish("Password changed. You can sign in with it now.", wait=2200)

        self._acct_work("Setting the new password\u2026", lambda: account.recovery_complete(grant, email, password),
                        done)
        return None

    # --------------------------------------------------------------- pages
    def show_page(self, page):
        if self.finished:
            return
        if page != self.page and page in ACCOUNT_PAGES:
            self.acct_note = ("", "info")
            if page == self.home_page and self.acct_reached is False and self.acct_problem:
                self.acct_note = (self.acct_problem, "error")     # still true: say it again
                if DEBUG:
                    print(f"ACCOUNT error {self.acct_problem!r}", flush=True)
        self.page = page
        self._apply_page()
        if DEBUG:
            print(f"PAGE {page}", flush=True)
        if page == "license":
            self.free_pending = False                  # backing out of the free sign-up drops the intent
            self.plan_pending = ""
            self.entry.grab_focus()
            GLib.idle_add(self.entry.set_position, -1)
            self._net_tick()
        elif page == "plans":
            self._plans_load()                        # every time the page opens, and then on a timer
            if not self.plans_timer:
                self.plans_timer = GLib.timeout_add_seconds(self._plans_refresh_time(), self._plans_tick)
            self.hits["back"].grab_focus()
        elif page == "plan_go":
            self.hits["plan_key"].grab_focus()
        elif page == "network":
            self.wifi_scan()
        elif page in ("account", "recover"):
            self.f_email.grab_focus_without_selecting()
            self.f_email.set_position(-1)
        elif page == "recover_code":
            self.f_code.set_text("")
            self.f_code.grab_focus()
        elif page == "recover_new":
            self.f_pw.grab_focus_without_selecting()

    def show_network(self):
        if not self.busy:
            self.show_page("network")

    def go_back(self):
        if self.busy or self.finished:
            return
        if self.page in ("recover", "recover_code", "recover_new"):
            if self.page == self.home_page:           # nothing to reset after all: back to signing in
                self.finished = True
                Gtk.main_quit()
            else:
                self.show_page(self.home_page)
            return
        if self.page in PLAN_PAGES:                   # the website page, the plans, the key: one step back each
            self.show_page("plans" if self.page == "plan_go" and not self.from_place else "license")
            return
        # The network page is the step before the license page, as in the design's flow.
        self.show_page("license" if self.page == "help" else "network")

    def set_status(self, text, kind="info"):
        self.status = (text, kind)
        self.canvas.queue_draw()
        if DEBUG and text:
            print(f"STATUS {kind} {text!r}", flush=True)

    def _animate(self):
        waiting_for_plans = self.plans_loading and not self.plan_cards and self.page == "plans"
        if not (self.busy or self.wifi_busy or self.acct_checking or waiting_for_plans):
            return False
        self.spin += 0.32
        # only the line with the spinner: a whole 4K repaint 16 times a second is too much
        top = STATUS_Y.get(self.page, 752.0) - 8.0
        s = self.s
        if self.page == "plans":                      # its line is in the middle of the screen
            self.canvas.queue_draw_area(0, int(top * s), self.W, int(40 * s) + 1)
            return True
        self.canvas.queue_draw_area(int(150 * s), int(top * s), int(680 * s) + 1, int(40 * s) + 1)
        return True

    # ------------------------------------------------------------ the key
    def _on_changed(self, _entry):
        if not self.format_pending:
            self.format_pending = True
            GLib.idle_add(self._format_key)
        if not self.busy and not self.finished and self.status[1] == "error":
            self.set_status("")
        self.canvas.queue_draw()

    def _format_key(self):
        """Keep the text in the XXXXX-XXXXX-XXXXX-XXXXX-XXXXX shape. The key may be
        typed with or without the dashes, or pasted; the caret stays on its character."""
        self.format_pending = False
        entry = self.entry
        old = entry.get_text()
        caret = entry.get_position()
        def of_a_key(c):
            return c.isascii() and c.isalnum()

        before = sum(1 for c in old[:caret] if of_a_key(c))      # characters left of the caret
        deleting = len(old) < len(self.last_text)
        chars = "".join(c for c in old.upper() if of_a_key(c))[:25]
        if any(c.isalnum() and not c.isascii() for c in old):
            # Typed with a keyboard layout that has no Latin letters: say so instead of doing nothing.
            self.set_status("Keys use the letters A to Z and the numbers 0 to 9. "
                            "Check the keyboard layout at the bottom right.", "info")
        text = "-".join(chars[i:i + 5] for i in range(0, len(chars), 5))
        if not deleting and chars and len(chars) % 5 == 0 and len(chars) < 25:
            text += "-"                                          # the next group starts by itself
        if text != old:
            entry.handler_block(self.changed_id)
            entry.set_text(text)
            entry.handler_unblock(self.changed_id)
            pos, seen = len(text), 0
            for i, c in enumerate(text):
                if seen == before:
                    pos = i
                    break
                if of_a_key(c):
                    seen += 1
            if not deleting:
                while pos < len(text) and text[pos] == "-":
                    pos += 1
            entry.set_position(pos)
        self.last_text = text
        self.canvas.queue_draw()
        if DEBUG:                                     # never the key itself, also not in a test run
            print(f"KEY typed={sum(1 for c in text if of_a_key(c))} caret={entry.get_position()}", flush=True)
        return False

    def _focus_key(self):
        """Back to the key field with the caret after what is typed, so typing
        carries on (plain grab_focus would select it all, and one key would wipe it)."""
        self.entry.grab_focus_without_selecting()
        self.entry.set_position(-1)
        return False

    def paste_key(self):
        if self.busy or self.finished:
            return
        text = None
        for selection in (Gdk.SELECTION_CLIPBOARD, Gdk.SELECTION_PRIMARY):
            text = Gtk.Clipboard.get(selection).wait_for_text()
            if text and text.strip():
                break
        if text and text.strip():
            self.entry.set_text(text.strip())
            GLib.idle_add(self._focus_key)             # after the text has been put in shape
        else:
            self.set_status("There is nothing to paste. Type the key instead.", "info")

    def verify(self):
        if self.busy or self.finished:
            return
        key = self.entry.get_text().strip().rstrip("-")
        if not key:
            self.set_status("Type your license key first.", "error")
            self._focus_key()
            return
        if not guard.valid_license_format(key):
            self.set_status(guard.MSG_FORMAT, "error")
            self._focus_key()
            return
        if self.key_again:                            # activated already: only the account needs the key
            self._confirm_key(key)
            return
        self.license_key = key
        self._begin("Verifying your license\u2026")

        def work():
            try:
                res = guard.activate_license(key)
            except Exception as exc:                  # never leave the screen stuck busy
                fault("crashed", "checking the typed key", exc)
                res = {"ok": False, "code": "failed", "reason": MSG_CHECK_FAILED}
            soon(self._end, res)

        threading.Thread(target=work, daemon=True).start()

    def _begin(self, text):
        self.busy = True
        self.entry.set_sensitive(False)
        self.set_status(text, "busy")
        GLib.timeout_add(60, self._animate)

    def _end(self, res, quiet_failure=False):
        self.busy = False
        if res.get("ok"):
            self.auto_done = True                     # nothing is left to ask the license server
            if self._begin_account(res.get("code") == "restored"):
                return False                          # the account step takes it from here
            self.finished = True
            self.set_status(("This device is already activated. " if res.get("code") == "restored"
                             else "License verified. ") + "Starting Spectranox Security OS\u2026", "good")
            GLib.timeout_add(1100, Gtk.main_quit)
            return False
        self.entry.set_sensitive(True)
        if not quiet_failure:
            self._set_place(res.get("code"))
            self._apply_page()
        self.set_status("" if quiet_failure else str(res.get("reason") or MSG_CHECK_FAILED), "error")
        if self.page == "license":
            GLib.idle_add(self._focus_key)             # once the field can take the focus again
        return False

    # ------------------------------------------------------------ network
    def _net_tick_once(self):
        self._net_tick()
        return False

    def _net_tick(self):
        if self.finished:
            return False
        if not self.net_checking:
            self.net_checking = True

            def work():
                try:
                    up = bool(guard.have_network())
                except Exception:
                    up = False
                soon(self._net_result, up)

            threading.Thread(target=work, daemon=True).start()
        return True

    def _net_result(self, up):
        self.net_checking = False
        was = self.online
        self.online = up
        if was is None and not up and self.page == self.home_page and not self.busy and self._quiet():
            self.show_page("network")                 # nothing can be verified without a connection
        if up and not was:
            self._came_online()
            if self.home_page == "license" and not self.key_again:
                self._banners_load()
            if self.page == "plans" and not self.plan_cards:
                self._plans_load()                    # they could not be loaded without a connection
        self.canvas.queue_draw()
        return False

    def _quiet(self):
        """Nothing is being said on the first page that going to the network page would hide."""
        if self.page == "license":
            return not self.status[0]
        return not self.acct_note[0] or self.acct_reached is False

    def _came_online(self):
        """First thing once online: is this machine already known? Then no key is needed."""
        if self.page == "network" and not self.wifi_busy:
            self.wifi_note = ("Connected to the internet.", "good")
            # A cable was plugged in (or a known Wi-Fi joined by itself): nothing
            # is left to do on this page, so move on as a Wi-Fi join does.
            if not self._needs_password():
                GLib.timeout_add(1300, self._after_join)
        if self.home_page != "license" or self.key_again:
            if self.acct_reached is False:
                self._account_check()                 # the account service can be asked again
            return
        if self.busy or self.finished or self.auto_done:
            return
        self.auto_done = True
        self._begin("Checking this device\u2026")

        def work():
            try:
                res = guard.restore_activation()
            except Exception as exc:
                fault("crashed", "asking whether this device is known", exc)
                res = {"ok": False}
            key = None
            if not res.get("ok"):
                try:
                    key = guard.find_provisioned_key()
                except Exception:
                    key = None
                # A computer that was removed takes a place again only when a person asks for it:
                # the key that came with it is put in the field, and not used by itself.
                if key and res.get("code") != "device_removed":
                    try:
                        res = guard.activate_license(key, typed=False)
                    except Exception as exc:
                        fault("crashed", "checking the key supplied with this computer", exc)
                        res = {"ok": False, "code": "failed", "reason": MSG_CHECK_FAILED}
            soon(self._auto_result, res, key)

        threading.Thread(target=work, daemon=True).start()

    def _auto_result(self, res, key):
        if key and not res.get("ok"):
            self.entry.handler_block(self.changed_id)
            self.entry.set_text(key)
            self.entry.handler_unblock(self.changed_id)
            self.last_text = key
        if key and res.get("ok"):
            self.license_key = key                    # the key supplied with the machine was accepted
        if res.get("ok") and self.page != "license":
            self.page = "license"
            self._apply_page()
        # A machine that was simply never activated is not an error to show.
        self._end(res, quiet_failure=not key and res.get("code") not in ("revoked", "expired", "denied", "device_blocked") + PLACE_CODES)
        return False

    def _network_action(self):
        """(label, usable) of the big button on the network page."""
        n = self.selected
        if n and not n["active"]:
            ready = not self.wifi_busy and (not n["secured"] or len(self.pw_entry.get_text()) >= 8)
            return "Connect", ready
        return "Continue", bool(self.online) and not self.wifi_busy

    def network_primary(self):
        label, ready = self._network_action()
        if label == "Continue":
            if ready:
                self.show_page(self.home_page)
            else:
                self.wifi_note = ("Choose a network first, or plug in a cable.", "info")
                self.canvas.queue_draw()
            return
        n = self.selected
        if self.wifi_busy:
            return
        password = self.pw_entry.get_text() if n["secured"] else ""
        if n["secured"] and len(password) < 8:
            self.wifi_note = ("A Wi-Fi password has at least 8 characters.", "error")
            self.canvas.queue_draw()
            self.pw_entry.grab_focus()
            return
        self.wifi_busy = True
        self.pw_entry.set_sensitive(False)
        self.wifi_note = (f"Connecting to {n['ssid']}\u2026", "busy")
        GLib.timeout_add(60, self._animate)
        self.canvas.queue_draw()

        def work():
            ok, message = wifi_connect(n["ssid"], password)
            soon(self._wifi_joined, ok, message)

        threading.Thread(target=work, daemon=True).start()

    def _wifi_joined(self, ok, message):
        self.wifi_busy = False
        self.pw_entry.set_sensitive(True)
        self.wifi_note = (message, "good" if ok else "error")
        if ok:
            self.selected = None
            self.wifi_list.unselect_all()
            self._apply_page()
            self._net_tick()
            GLib.timeout_add(900, self._after_join)
        else:
            self.pw_entry.grab_focus()
        self.canvas.queue_draw()
        return False

    def _after_join(self):
        if self.page == "network" and not self.finished:
            self.show_page(self.home_page)
        return False

    def toggle_password(self):
        self.pw_entry.set_visibility(not self.pw_entry.get_visibility())
        self.pw_entry.grab_focus_without_selecting()  # typing carries on where it was
        self.pw_entry.set_position(-1)
        self.canvas.queue_draw()

    def wifi_scan(self):
        if self.wifi_busy:
            return
        self.wifi_busy = True
        self.selected = None
        self.wifi_note = ("Looking for Wi-Fi networks\u2026", "busy")
        GLib.timeout_add(60, self._animate)
        self._apply_page()

        def work():
            nets, problem = wifi_networks()
            soon(self._wifi_filled, nets, problem)

        threading.Thread(target=work, daemon=True).start()

    def _wifi_filled(self, nets, problem):
        self.wifi_busy = False
        self.networks = nets
        for child in self.wifi_list.get_children():
            self.wifi_list.remove(child)
        s = self.s
        for n in nets:
            row = Gtk.ListBoxRow()
            row.set_size_request(-1, int(43 * s))    # six fit above the button, four above the password
            row.network = n
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=round(12 * s))
            name = Gtk.Label(label=n["ssid"], xalign=0)
            name.set_ellipsize(Pango.EllipsizeMode.END)
            name.get_style_context().add_class("ssid")
            box.pack_start(name, True, True, 0)
            meta = Gtk.Label(label="Connected" if n["active"] else ("Secured" if n["secured"] else "Open"))
            meta.get_style_context().add_class("meta")
            box.pack_start(meta, False, False, 0)
            box.pack_start(SignalBars(n["signal"], s), False, False, 0)
            row.add(box)
            self.wifi_list.add(row)
        self.wifi_list.show_all()
        GLib.idle_add(self._measure_rows)
        if problem:
            self.wifi_note = (problem, "error")
        elif self.online:
            self.wifi_note = ("Connected to the internet.", "good")
        else:
            self.wifi_note = ("Choose your network.", "info")
        if DEBUG:
            for i, row in enumerate(self.wifi_list.get_children()):
                GLib.timeout_add(300, self._debug_where, f"row{i}", row)
        self._apply_page()
        return False

    def _wifi_selected(self, _box, row):
        self.selected = getattr(row, "network", None) if row is not None else None
        n = self.selected
        self.pw_entry.set_text("")
        self._apply_page()
        if self._needs_password():
            # The clicked row takes the focus when the click ends: move it afterwards.
            GLib.idle_add(self.pw_entry.grab_focus)
        if row is not None:                           # the list may just have become shorter: keep the row in sight
            GLib.timeout_add(60, self._show_row, row)
        if n and not self.wifi_busy:
            self.wifi_note = ("This network is already connected." if n["active"] else "", "info")
        self.canvas.queue_draw()

    def _measure_rows(self):
        rows = self.wifi_list.get_children()
        height = rows[0].get_allocated_height() if rows else 0
        if height > 1 and height != self.row_height:
            self.row_height = height
            self._apply_page()
        return False

    def _show_row(self, row):
        if row.get_parent() is self.wifi_list:
            a = row.get_allocation()
            self.wifi_scroll.get_vadjustment().clamp_page(a.y, a.y + a.height)
        return False

    # ----------------------------------------------------- corner controls
    def _read_volume(self):
        if not self.have_sound:
            return
        code, out, _ = run(["amixer", "sget", "Master"], timeout=5)
        self.have_sound = code == 0
        self.muted = code == 0 and "[off]" in out

    def toggle_mute(self):
        if not self.have_sound:
            self._note("This computer has no sound output set up yet.")
            return
        run(["amixer", "-q", "sset", "Master", "toggle"], timeout=5)
        self._read_volume()
        self._note("Sound is off." if self.muted else "Sound is on.")

    def _note(self, text):
        if self.page == "network":
            self.wifi_note = (text, "info")
        elif self.page in ACCOUNT_PAGES:
            if not self.busy and not self.finished:
                self.acct_note = (text, "info")
        elif not self.busy and not self.finished:
            self.status = (text, "info")
        self.canvas.queue_draw()

    def open_power(self):
        pop = Gtk.Popover.new(self.hits["power"])
        pop.set_position(Gtk.PositionType.BOTTOM)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        for label, verb in (("Restart", "reboot"), ("Shut down", "poweroff")):
            btn = Gtk.Button(label=label)
            btn.get_child().set_xalign(0)
            btn.connect("clicked", lambda _b, v=verb: subprocess.Popen(["systemctl", v]))
            box.pack_start(btn, False, False, 0)
        pop.add(box)
        box.show_all()
        pop.popup()

    def open_layouts(self):
        s = self.s
        pop = Gtk.Popover.new(self.hits["lang"])
        pop.set_position(Gtk.PositionType.TOP)
        listbox = Gtk.ListBox()
        listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        listbox.set_activate_on_single_click(True)
        for code, name in self.layouts:
            row = Gtk.ListBoxRow()
            row.code = code
            label = Gtk.Label(label=name, xalign=0)
            label.get_style_context().add_class("lay")
            row.add(label)
            listbox.add(row)
            if code == self.layout_code:
                listbox.select_row(row)

        def chosen(_box, row):
            pop.popdown()
            self.set_layout(row.code)

        listbox.connect("row-activated", chosen)
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_size_request(round(330 * s), round(380 * s))
        scroll.add(listbox)
        pop.add(scroll)
        scroll.show_all()
        pop.popup()

    def set_layout(self, code):
        result, _out, _err = run(["setxkbmap", code], timeout=10)
        if result == 0:
            self.layout_code = code
        else:
            self._note("That keyboard layout could not be set.")
        self.canvas.queue_draw()
        if DEBUG:
            print(f"LAYOUT {self.layout_code}", flush=True)

    # ------------------------------------------------------------- window
    def _on_map(self, *_):
        # With no window manager nothing gives us the keyboard: take it.
        win = self.get_window()
        if win is not None:
            win.focus(Gdk.CURRENT_TIME)
        self._apply_page()
        if self.page == "license":
            self.entry.grab_focus()
        else:
            self.show_page(self.page)                 # puts the keyboard in the page's first field
        if DEBUG:
            GLib.timeout_add(500, self._debug_all)
            self.connect("set-focus", self._debug_focus)
        return False

    def _debug_focus(self, _win, widget):
        """Test runs only: print which control has the keyboard."""
        name = next((n for n, b in self.hits.items() if b is widget), None)
        if name is None:
            name = {id(self.entry): "key-field", id(self.pw_entry): "password-field",
                    id(self.f_email): "email-field", id(self.f_phone): "phone-field",
                    id(self.f_pw): "new-password-field", id(self.f_pw2): "new-password-again-field",
                    id(self.f_code): "code-field"}.get(
                id(widget), type(widget).__name__ if widget is not None else "nothing")
        print(f"FOCUS {name}", flush=True)

    def _on_key(self, _w, event):
        if event.keyval == Gdk.KEY_Escape and self.page in PLAN_PAGES and not self.busy:
            self.go_back()
            return True
        if event.keyval == Gdk.KEY_Escape and self.page in ("network", "help") and not self.busy:
            self.show_page(self.home_page)
            return True
        return False

    def _debug_where(self, name, widget):
        """Test runs only: print where a widget is, so a test can click it."""
        a = widget.get_allocation()
        pos = widget.translate_coordinates(self, a.width // 2, a.height // 2)
        if pos:
            print(f"AT {name} {pos[0]} {pos[1]}", flush=True)
        return False

    def _debug_all(self):
        for name, btn in self.hits.items():
            x, y, w, h, right, bottom = btn.rect
            print(f"AT {name} {round(self.X(x + w / 2, right))} {round(self.Y(y + h / 2, bottom))}", flush=True)
        print(f"PAGE {self.page} scale={self.s:.4f} screen={self.W}x{self.H}", flush=True)
        return False


def main():
    if guard is None:
        sys.stderr.write(MSG_CANNOT_START + "\n")
        return 3
    args = sys.argv[1:]
    mode = "recover" if "--recover" in args else "account" if "--account" in args else "activate"
    if mode == "activate":
        if guard.is_activated():
            return 0
    elif account is None:
        sys.stderr.write(MSG_CANNOT_START + "\n")
        return 4
    # The built-in theme, whatever the system is set to, so the screen always looks the same.
    settings = Gtk.Settings.get_default()
    settings.set_property("gtk-theme-name", "Adwaita")
    settings.set_property("gtk-application-prefer-dark-theme", True)
    win = Screen(mode)
    win.show_all()
    win._apply_page()
    Gtk.main()
    if mode != "activate":
        return 0                                      # the account pages never hold the desktop back
    return 0 if guard.is_activated() else 10


if __name__ == "__main__":
    raise SystemExit(main())
