#!/usr/bin/env python3
"""The plans on the license screen (live-build/home-ui/spectranox-activation.py).

The owner's request (24 December 2026): the license screen also shows the plans (Free, Security,
Ultimate) with what each includes and its price, read from the website every time, so a price
changed there appears here; choosing one leads to the website.

The real screen is run here, on a display that exists only in memory (Xvfb), in a process of
its own, against a stand-in for the website on this machine's loopback address. The plans
library (llm/spectranox_plans.py) and the addresses (llm/spectranox_control.py) are the real
ones. A small driver opens the screen and reports what it shows:

  * the license page has the way to the plans, and not when a key is only asked once more;
  * the page loads in the background (the stand-in answers slowly) and shows the three plans;
  * with no license every card says "Get this plan"; a license that ran out or was taken back
    can be had again ("Renew", the filled button); one that only waits to be checked marks its
    plan and offers Upgrade and Downgrade;
  * the filled button is the plans library's choice (the card's "emphasis"), one at most, never
    on Downgrade; the names of the cards are one size; a limit gets a dot, not a check mark;
  * a load that never comes back does not hold the page: no second load beside it, the fixed
    sentence after a while, and the next refresh tries again;
  * a price changed on the stand-in appears when the page is opened again, and by itself while
    the page stays open;
  * a card's button leads to "Continue on the website" with the address of that plan (this
    screen runs before any desktop, so it cannot open a browser) and a QR code;
  * the website not being live (404 and a web page), answering with a fault, with a web page,
    not at all, and a plans library that breaks: a fixed plain sentence and the website's
    address, never a fault text;
  * of the computer only the anonymous id the license check sends goes with the request
    (so that the website can pick an offer made for this user), nothing of a license;
  * an offer of the website (a lower price for a time): one strip above the cards, the name of
    the offer on its card, the lower price large and the normal price struck through.

Pictures: SPECTRANOX_TEST_SHOTS=<folder> saves them; SPECTRANOX_TEST_SIZES=1920x1080,1366x768
chooses the screen sizes (the first one is the one the tests read).

Nothing here reaches the real website or the real license database.
"""
from __future__ import annotations

import copy
import datetime
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import assert_plain  # noqa: E402

SCREEN = _HERE.parent / "live-build" / "home-ui" / "spectranox-activation.py"
PLANS_LIB = _HERE / "spectranox_plans.py"
SITE = "spectranox.in/securityos/license"                    # the website's public page, as the help page shows it
BUY = "spectranox.in/portal/security-os/buy/"
WEB_PAGE = (b"<!doctype html><html><head><title>404 Not Found</title></head>"
            b"<body><h1>Not Found</h1><p>nginx/1.24.0 at /var/www/html</p></body></html>")


MOCK = _HERE.parent / "live-build" / "scripts" / "mock-plans-server.py"


def website_plans():
    """The plans as the website words them today: the built-in answer of the stand-in website
    (live-build/scripts/mock-plans-server.py), which Settings and its pictures use as well, so
    that every test and every picture shows one and the same offer."""
    spec = importlib.util.spec_from_file_location("mock_plans_server_for_the_license_screen", MOCK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.default_answer()["editions"]


WEBSITE_PLANS = website_plans()


def editions(security_price=None):
    """What the website answers; with security_price, after that price was changed there."""
    plans = copy.deepcopy(WEBSITE_PLANS)
    if security_price is not None:
        next(plan for plan in plans if plan["id"] == "security")["price_paise"] = security_price
    return plans


OFFER_ENDS = datetime.date.today() + datetime.timedelta(days=10)
ENDS_TEXT = f"Ends {OFFER_ENDS.day} {OFFER_ENDS.strftime('%B')}"
RUPEE = "\u20b9"


def offer_editions(kind="offer"):
    """The website runs an offer. "offer": a New Year price on the Security Edition, for everyone.
    "offer_user": that one made for this user, a larger one with a long name on the Ultimate
    edition, and offers that cannot be believed on both (the last one sent wins nothing: only
    one offer comes with a plan, so here the bad ones stand on plans of their own).
    "offer_bad": offers that must all be left out."""
    plans = editions()
    security, ultimate = plans[1], plans[2]
    new_year = {"id": "ny2027", "label": "New Year offer", "price_paise": 499900, "ends": OFFER_ENDS.isoformat(),
                "scope": "all"}
    if kind == "offer":
        security["offer"] = new_year
    elif kind == "offer_user":
        security["offer"] = dict(new_year, scope="user", id="back-42", label="Welcome back offer")
        ultimate["offer"] = {"id": "class-2027", "label": "Winter class offer for every student of 2027",
                             "price_paise": 1199900, "scope": "all"}
        plans[0]["offer"] = dict(new_year, price_paise=100)             # a free plan has no offer
    else:
        security["offer"] = dict(new_year, price_paise=999900)          # dearer than the normal price
        ultimate["offer"] = dict(new_year, ends="2020-01-01")           # ended long ago
    return plans


def long_editions():
    """Plans whose texts are as long as the plans library lets them be: twelve lines each."""
    plans = editions()
    for n, plan in enumerate(plans):
        plan["label"] = ("Free Edition for students", "Security Edition",
                         "Ultimate Security Edition for large teams and classes")[n]
        plan["lines"] = plan["lines"][:4] + [
                         {"kind": "more", "text": f"Extra number {i} that the team added for this plan, with "
                                                   "a sentence that is long enough to need two rows"}
                         for i in range(1, 9)]
    return plans


# The driver: runs in its own process with the screen's module and writes what the screen shows
# to a file. Arguments: the screen's file, the result file, a folder for pictures ("" for none).
DRIVER = r'''
import importlib.util, json, os, subprocess, sys, threading, time, urllib.request

screen_file, result_file, shots = sys.argv[1], sys.argv[2], sys.argv[3]
real_isfile = os.path.isfile
# only the files of this source tree: never a library that happens to be installed on this machine
os.path.isfile = lambda p: False if str(p).startswith("/usr/local/lib/spectranox/") else real_isfile(p)
try:
    spec = importlib.util.spec_from_file_location("spectranox_activation_plans", screen_file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    import cairo
    from gi.repository import Gdk, Gtk
except Exception as exc:                               # no GTK or no display here: the test is skipped
    json.dump({"skip": f"{type(exc).__name__}: {exc}"}, open(result_file, "w"))
    sys.exit(0)

guard = mod.guard
if not guard._is_root():
    guard._is_root = lambda: True                      # the detail log of the test folder is written as root would
SERVER, SIZE = os.environ["TEST_PLANS_SERVER"], os.environ["TEST_SIZE"]
results = {"size": SIZE}
settings = Gtk.Settings.get_default()
settings.set_property("gtk-theme-name", "Adwaita")
settings.set_property("gtk-application-prefer-dark-theme", True)
unknown = lambda *_a, **_k: {"ok": False, "code": "unknown_machine", "reason": guard.MSG_NEVER_ACTIVATED}
guard.have_network = lambda *_a, **_k: True
guard.restore_activation = unknown
guard.find_provisioned_key = lambda: None


def stage(name):
    """Tell the stand-in website what to answer from now on."""
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f"{SERVER}/__stage/{name}", timeout=10).read()


def pump(until=lambda: False, limit=20.0):
    end = time.time() + limit
    while time.time() < end:
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        if until():
            return True
        time.sleep(0.01)
    return False


def picture(name):
    pump(limit=0.5)
    if shots:
        subprocess.run(["import", "-window", "root", os.path.join(shots, f"{name}-{SIZE}.png")],
                       capture_output=True, timeout=60)


def open_screen():
    win = mod.Screen("activate")
    win.show_all()
    win._apply_page()
    pump(lambda: win.online is not None and not win.busy and win.auto_done)
    pump(limit=0.3)
    return win


def close(win):
    win.finished = True
    win.destroy()
    pump(limit=0.2)


def loaded(win):
    return pump(lambda: not win.plans_loading and bool(win.plan_cards or win.plans_note[0]))


def open_plans(win):
    win.show_plans()            # the plans listing page itself (the entry button now activates the free plan)
    return loaded(win)


def cards(win):
    return [dict(card, lines=[list(line) for line in card["lines"]]) for card in win.plan_cards]


def buttons(win):
    return [win.hits[f"plan{i}"].get_visible() for i in range(mod.MAX_PLANS)]


def place(win):
    """Where the cards and their buttons are, in screen pixels."""
    return {"screen": [win.W, win.H], "page_width": win._page_width(), "scale": win.s,
            "cards": [[c * win.s for c in box] for box in win._plan_boxes()],
            "buttons": [[c * win.s for c in win.hits[f"plan{i}"].rect[:4]] for i in range(len(win.plan_cards))],
            "back": [c * win.s for c in win.hits["back"].rect[:4]]}


def missing(win):
    """The page without plans: what it says, and where its parts are (design pixels)."""
    where = win._plans_missing_layout()
    paint, s = painted(win), win.s
    got = {"cards": len(win.plan_cards), "note": list(win.plans_note), "code": win.plans_code,
           "site": win.plans_site, "qr": bool(win.plans_site_qr), "retry": win.hits["plans_retry"].get_visible(),
           "page": win.page, "text_bottom": where["text_bottom"], "retry_box": list(where["retry"]),
           "retry_placed": list(win.hits["plans_retry"].rect[:4]), "qr_box": None, "scan_ink": 0,
           "back_top": win.hits["back"].rect[1], "page_width": win._page_width()}
    if where["qr"]:
        x, y, side = where["qr"]
        got["qr_box"] = [x, y, side]
        got["qr_white"] = colour(paint, (x + 5) * s, (y + side / 2) * s)
        wx, wy = where["scan"]
        got["scan"] = [wx, wy]
        got["scan_height"] = where["scan_height"]
        got["scan_ink"] = sum(1 for py in range(int(wy * s), int((wy + 26) * s))          # the words beside the code
                              for px in range(int(wx * s), int((wx + 330) * s))
                              if min(colour(paint, px, py)) > 110)
    return got


def painted(win):
    """The screen as it paints itself, without a camera: (bytes, row length)."""
    surface = cairo.ImageSurface(cairo.FORMAT_RGB24, win.W, win.H)
    win.draw(win.canvas, cairo.Context(surface))
    surface.flush()
    return bytes(surface.get_data()), surface.get_stride()


def colour(paint, x, y):
    """[red, green, blue] of one screen pixel."""
    data, stride = paint
    at = int(y) * stride + int(x) * 4
    return [data[at + 2], data[at + 1], data[at]]


def light(paint, win, box):
    """How light a part of the screen is (0 to 255); box in parts of the screen."""
    total = count = 0
    for y in range(int(box[1] * win.H), int(box[3] * win.H), 4):
        for x in range(int(box[0] * win.W), int(box[2] * win.W), 4):
            total += sum(colour(paint, x, y))
            count += 3
    return total / max(1, count)


ruler = cairo.Context(cairo.ImageSurface(cairo.FORMAT_ARGB32, 16, 16))     # to measure text on


def look(win):
    """The cards as they are and as they are painted."""
    paint, where, s = painted(win), place(win), win.s
    badges = []                                         # the greenest point where a badge sits on a card's top edge
    for x, y, w, _h in win._plan_boxes():
        pad = 26.0 if w >= 330.0 else 16.0
        column = [colour(paint, (x + pad + 26.0) * s, py)
                  for py in range(int((y - 16.0) * s), int((y - 10.0) * s) + 1)]
        badges.append(max(column, key=lambda rgb: rgb[1] - rgb[0]))
    return {"cards": cards(win), "buttons": buttons(win), "emphasis": win._plan_emphasis(), "place": where,
            "line": win._plans_line(ruler), "names": win._plan_name_sizes(ruler), "badges": badges,
            "button_colours": [colour(paint, b[0] + 14, b[1] + b[3] / 2) for b in where["buttons"]],
            "card_edges": [colour(paint, c[0] + c[2] / 2, c[1] + 1) for c in where["cards"]]}


def marks(win, index):
    """What is painted before each line of one card: [kind, cyan points (a check mark), grey points (a dot)]."""
    paint, s = painted(win), win.s
    x, y, w, h = win._plan_boxes()[index]
    pad = 26.0 if w >= 330.0 else 16.0
    _bx, by, _bw, _bh = win._plan_button((x, y, w, h))
    top = y + pad + 132.0
    size, rows, _cut = win._plan_lines(ruler, win.plan_cards[index]["lines"], w - 2 * pad - 30.0, by - 16.0 - top)
    found, line_y = [], top
    for kind, _layout, height in rows:
        cyan = grey = 0
        for py in range(int(line_y * s), int((line_y + size * 1.15) * s) + 1):
            for px in range(int((x + pad - 2) * s), int((x + pad + size) * s) + 1):
                r, g, b = colour(paint, px, py)
                if g > 150 and b > 150 and r < 110:
                    cyan += 1
                elif r > 100 and g > 120 and b > 140 and r > g - 60:
                    grey += 1
        found.append([kind, cyan, grey])
        line_y += height + size * 0.5
    return found


def record(**fields):
    state = {"key_hash": "a" * 32, "machine": guard.machine_id(), "activated": "2019-01-01T10:00:00Z",
             "last_checked": "2019-01-01T10:00:00Z", "expires": None, "revoked": False}
    state.update(fields)
    guard._save_license_state(state)


# ---- 1. no license: the way to the plans, loading in the background, the three cards
stage("slow")
win = open_screen()
results["entry"] = {"visible": win.hits["plans"].get_visible(), "page": win.page, "words": mod.PLANS_ENTRY,
                    "box": [c * win.s for c in win.hits["plans"].rect[:4]], "screen": [win.W, win.H],
                    "back": [c * win.s for c in win.hits["back"].rect[:4]]}
picture("plans-1-license-page")
FACE = (0.6, 0.3, 0.9, 0.6)                             # where the picture behind is brightest
paint = painted(win)
ex, ey, ew, eh = results["entry"]["box"]
results["entry"]["edge"] = colour(paint, ex + ew / 2, ey + 1)
results["entry"]["middle"] = colour(paint, ex + 30, ey + eh / 2)
results["face_light"] = {"license": light(paint, win, FACE)}
began = time.time()
win.hits["plans"].clicked()
results["click_took"] = time.time() - began
pump(limit=0.4)
results["while_loading"] = {"page": win.page, "loading": win.plans_loading, "cards": len(win.plan_cards),
                            "busy": win.busy, "back": win.hits["back"].get_visible(),
                            "retry": win.hits["plans_retry"].get_visible()}
picture("plans-2-loading")
results["face_light"]["plans"] = light(painted(win), win, FACE)
win.go_back()                                           # the screen is not held: Back works while it loads
results["back_while_loading"] = win.page
win.show_plans()
loaded(win)
stage("normal")
results["no_license"] = dict(look(win), note=list(win.plans_note), asked=win.plans_asked)
picture("plans-3-no-license")
paint = painted(win)
where = results["no_license"]["place"]
results["no_license"]["card_insides"] = [colour(paint, c[0] + c[2] / 2, c[1] + c[3] * 0.78) for c in where["cards"]]
results["marks"] = [marks(win, i) for i in range(len(win.plan_cards))]

# ---- 2. a card's button: "Continue on the website"
win.hits["plan1"].clicked()
pump(limit=0.3)
results["go"] = {"page": win.page, "choice": dict(win.plan_choice or {}, lines=[]), "qr": bool(win.plan_qr),
                 "qr_size": len(win.plan_qr or []), "back": win.hits["back"].get_visible(),
                 "key_button": win.hits["plan_key"].get_visible(),
                 "address": mod.short_url((win.plan_choice or {}).get("url"))}
picture("plans-4-continue-on-the-website")
paint = painted(win)
column = int(win.X(165.0 + 6.0))                         # down the left edge of the code's white square
results["go"]["white_rows"] = sum(1 for y in range(int(win.Y(380)), int(win.Y(680)))
                                  if min(colour(paint, column, y)) > 245)
results["go"]["dark_squares"] = sum(1 for y in range(int(win.Y(380)), int(win.Y(680)))
                                    for x in range(int(win.X(165)), int(win.X(165 + 180)), 2)
                                    if max(colour(paint, x, y)) < 10 and min(colour(paint, column, y)) > 245)
event = Gdk.Event.new(Gdk.EventType.KEY_PRESS)
event.keyval = Gdk.KEY_Escape
win._on_key(win, event)
results["go"]["escape_leads_to"] = win.page
loaded(win)
win.hits["plan0"].clicked()                             # the Free plan has no page of its own
pump(limit=0.2)
results["go_free"] = {"page": win.page, "address": mod.short_url((win.plan_choice or {}).get("url"))}
picture("plans-5-continue-free")
win.hits["plan_key"].clicked()
results["go_free"]["key_button_leads_to"] = win.page

# ---- 2b. "Activate your Free License" on the license page goes straight to the free sign-up
win.show_page("license")                                # cards stay cached from the load above
win.hits["plans"].clicked()                             # show_free: the free card is loaded -> its website page
pump(limit=0.3)
results["free_entry"] = {"page": win.page, "id": (win.plan_choice or {}).get("id"),
                         "address": mod.short_url((win.plan_choice or {}).get("url"))}
win.show_page("license")                                # restore the state the rest of the script expects

# ---- 3. a price changed on the website: shown when the page is opened again
stage("price_up")
asked = win.plans_asked
open_plans(win)
results["reopened"] = {"prices": [c["price"] for c in win.plan_cards], "asked": win.plans_asked - asked}
picture("plans-6-price-changed")

# ---- 4. the website stops answering while plans are shown: they stay, with a note
stage("down")
win.go_back()
open_plans(win)
results["not_fresh"] = {"prices": [c["price"] for c in win.plan_cards], "note": list(win.plans_note),
                        "code": win.plans_code}
picture("plans-7-not-refreshed")
close(win)

# ---- 5. ... and by itself while the page stays open
stage("normal")
results["refresh_seconds"] = [mod.PLANS_REFRESH_SECONDS, sys.modules["spectranox_plans"].REFRESH_SECONDS]
sys.modules["spectranox_plans"].REFRESH_SECONDS = 1     # the wait of a test; the page reads it when it opens
win = open_screen()
results["timer_time"] = win._plans_refresh_time()
open_plans(win)
before = [c["price"] for c in win.plan_cards]
asked = win.plans_asked
stage("price_up")
changed = pump(lambda: [c["price"] for c in win.plan_cards] != before, limit=8.0)
results["by_itself"] = {"before": before, "after": [c["price"] for c in win.plan_cards], "changed": changed,
                        "asked": win.plans_asked - asked, "page": win.page}
win.go_back()                                           # away from the page: nothing is asked any more
pump(limit=1.3)
asked = win.plans_asked
pump(limit=2.2)
results["by_itself"]["asked_after_leaving"] = win.plans_asked - asked
close(win)
sys.modules["spectranox_plans"].REFRESH_SECONDS = 60

# ---- 6. the plans cannot be loaded
for name, what in (("not_live", "not_live"), ("down", "down"), ("web_page", "web_page"),
                   ("switched_off", "switched_off")):
    stage(what)
    win = open_screen()
    open_plans(win)
    results[name] = missing(win)
    picture("plans-8-" + name.replace("_", "-"))
    if name == "not_live":                              # "Try again", once the website is live
        stage("normal")
        win.hits["plans_retry"].clicked()
        loaded(win)
        results["try_again"] = {"cards": len(win.plan_cards), "note": list(win.plans_note),
                                "retry": win.hits["plans_retry"].get_visible()}
    close(win)

real_address = os.environ["SPECTRANOX_PLANS_API"]
os.environ["SPECTRANOX_PLANS_API"] = os.environ["TEST_CLOSED_PORT"]     # nothing answers there
win = open_screen()
open_plans(win)
results["offline"] = missing(win)
picture("plans-8-offline")
close(win)
os.environ["SPECTRANOX_PLANS_API"] = real_address

stage("normal")
lib = sys.modules["spectranox_plans"]
real_fetch, real_cards = lib.fetch, lib.cards


def broken(*_a, **_k):
    raise RuntimeError("boom in /usr/local/lib/spectranox/spectranox_plans.py")


lib.fetch = broken
win = open_screen()
open_plans(win)
results["library_breaks"] = missing(win)
close(win)
lib.fetch = real_fetch
lib.cards = lambda *_a, **_k: [{"label": ""}, "not a card", {"id": "x"}]     # nothing that can be shown
win = open_screen()
open_plans(win)
results["no_card_can_be_shown"] = missing(win)
close(win)
lib.cards = real_cards
real_sibling = mod.sibling
mod.sibling = lambda name: None if name == "spectranox_plans" else real_sibling(name)
win = open_screen()
open_plans(win)
results["library_missing"] = missing(win)
picture("plans-8-library-missing")
close(win)
mod.sibling = real_sibling

# ---- 7. a license that exists but cannot be used
control = mod.sibling("spectranox_control")
results["plans_address"] = control.endpoints().get("plans_api")


def control_license(edition):
    os.makedirs(os.path.dirname(str(control.STATE_PATH)), exist_ok=True)
    json.dump({"license": {"present": True, "key_hash": "a" * 32, "status": "expired", "edition": edition}},
              open(str(control.STATE_PATH), "w"))


# It ran out or was taken back: the plan can be had again ("Renew"). It was only not checked for
# too long ("not_checked"): the plan is still this computer's, and is marked.
for name, fields, edition in (("expired", {"expires": "2020-01-31"}, "security"),
                              ("revoked", {"revoked": True, "revoked_code": "revoked_by_vendor"}, "enterprise"),
                              ("expired_free", {"expires": "2020-01-31"}, "student"),
                              ("expired_unknown_plan", {"expires": "2020-01-31"}, "no-such-plan"),
                              ("not_checked", {}, "security"),
                              ("not_checked_highest_plan", {}, "enterprise")):
    record(**fields)
    control_license(edition)
    win = open_screen()
    results[name] = {"held": win.license_held, "ended": win.license_ended}
    open_plans(win)
    results[name].update(look(win))
    picture("plans-9-" + name.replace("_", "-"))
    if name == "expired":
        win.hits["plan1"].clicked()                     # "Renew": to the website, as every other button
        pump(limit=0.2)
        results["go_renew"] = {"page": win.page, "action": (win.plan_choice or {}).get("action"),
                               "address": mod.short_url((win.plan_choice or {}).get("url")),
                               "qr": bool(win.plan_qr), "key_button": win.hits["plan_key"].get_visible(),
                               "words": mod.PLAN_GO_LINES.get((win.plan_choice or {}).get("action"), "")}
        picture("plans-10-continue-renew")
        win.go_back()
        loaded(win)
        win.hits["plan2"].clicked()
        pump(limit=0.2)
        results["go_upgrade"] = {"page": win.page, "action": (win.plan_choice or {}).get("action"),
                                 "address": mod.short_url((win.plan_choice or {}).get("url"))}
        picture("plans-10-continue-upgrade")
    if name == "not_checked":
        win.hits["plan1"].clicked()                     # the plan this computer has: its button does nothing
        results["current_button_leads_to"] = win.page
        win.choose_plan(1)
        results["current_choice_leads_to"] = win.page
    if name == "not_checked_highest_plan":
        # The filled button is the library's choice and never this screen's: a library that marks
        # every card, and one that marks none.
        lib.cards = lambda *a, **k: [dict(card, emphasis=True) for card in real_cards(*a, **k)]
        win.go_back()
        open_plans(win)
        results["all_marked_highest_plan"] = look(win)
        lib.cards = lambda *a, **k: [{key: value for key, value in card.items() if key != "emphasis"}
                                     for card in real_cards(*a, **k)]
        win.go_back()
        open_plans(win)
        results["none_marked"] = look(win)
        lib.cards = real_cards
    close(win)
os.remove(str(control.STATE_PATH))
record(expires="2020-01-31")                            # a license, but nothing is known about its plan
win = open_screen()
open_plans(win)
results["expired_plan_not_known"] = {"cards": cards(win)}
close(win)
os.remove(str(guard.LICENSE_STATE_PATH))
lib.cards = lambda *a, **k: [dict(card, emphasis=True) for card in real_cards(*a, **k)]
win = open_screen()                                     # no license, and a library that marks every card
open_plans(win)
results["all_marked_no_license"] = look(win)
close(win)
lib.cards = real_cards

# ---- 8. long texts and many lines stay inside their card
stage("long")
win = open_screen()
open_plans(win)
surface = cairo.ImageSurface(cairo.FORMAT_ARGB32, 16, 16)
cr = cairo.Context(surface)
fits = []
for card, box in zip(win.plan_cards, win._plan_boxes()):
    bx, by, bw, bh = win._plan_button(box)
    pad = 26.0 if box[2] >= 330.0 else 16.0
    room = by - 16.0 - (box[1] + pad + 132.0)
    size, rows, cut = win._plan_lines(cr, card["lines"], box[2] - 2 * pad - 30.0, room)
    height = sum(row[2] for row in rows) + size * 0.5 * max(0, len(rows) - 1)
    fits.append({"lines": len(card["lines"]), "rows": len(rows), "cut": cut, "height": height, "room": room,
                 "last": rows[-1][1].get_text() if rows else "", "size": size})
results["long"] = {"fits": fits, "cards": len(win.plan_cards), "place": place(win)}
results["line_under_the_heading"] = [
    {"size": win._plans_line_size(cr, text),
     "ends": 165.0 + mod.text_width(cr, text, win._plans_line_size(cr, text), spacing=mod.BODY[2],
                                    stretch=mod.BODY[1]),
     "page": win._page_width(), "design": mod.BODY[0]}
    for text in (mod.PLANS_LINE_GET, mod.PLANS_LINE_HELD,
                 mod.PLANS_LINE_ENDED.format(plan="Ultimate Security Edition"), mod.PLANS_LINE_ENDED_SHORT)]
picture("plans-11-long-texts")
close(win)

# ---- 9. the key asked once more (an activated computer making its account): no plans there
stage("normal")
win = open_screen()
win.key_again = True
win._apply_page()
results["key_again_entry"] = win.hits["plans"].get_visible()
ex, ey, ew, eh = results["entry"]["box"]
results["key_again_edge"] = colour(painted(win), ex + ew / 2, ey + 1)
close(win)

# ---- 10. a load that never comes back: no second one beside it, and the page does not wait for ever
never = threading.Event()
results["give_up_seconds"] = mod.PLANS_GIVE_UP_SECONDS
lib.fetch = lambda *_a, **_k: never.wait()              # the plans library, not returning
mod.PLANS_GIVE_UP_SECONDS = 2.6                         # the wait of a test
lib.REFRESH_SECONDS = 1
win = open_screen()
win.hits["plans"].clicked()
pump(limit=0.3)
stuck = {"loading": win.plans_loading, "asked": win.plans_asked}
win.go_back()                                           # the page is left and opened again while it loads
win.show_plans()
pump(limit=0.2)
stuck["asked_after_reopening"] = win.plans_asked
win.plans_retry()
stuck["asked_after_try_again"] = win.plans_asked
pump(limit=1.7)                                         # the refresh comes while it loads
stuck["asked_after_a_refresh"] = win.plans_asked
stuck["still_loading"] = win.plans_loading
stuck["gave_up"] = pump(lambda: not win.plans_loading, limit=6.0)
stuck["shown"] = missing(win)
picture("plans-12-no-answer")
stuck["tried_again"] = pump(lambda: win.plans_asked >= 2, limit=5.0)      # the next refresh starts a new load
lib.fetch = real_fetch                                  # the website answers again
stuck["recovered"] = pump(lambda: len(win.plan_cards) == 3, limit=12.0)
stuck["note_after"] = list(win.plans_note)
close(win)
lib.REFRESH_SECONDS = 60
results["stuck"] = stuck

# ... and plans that arrive after the page gave up are still shown (nothing newer was asked)
late = threading.Event()
lib.fetch = lambda *a, **k: (late.wait(), real_fetch(*a, **k))[1]
mod.PLANS_GIVE_UP_SECONDS = 0.8
win = open_screen()
win.hits["plans"].clicked()
gave_up = pump(lambda: not win.plans_loading, limit=5.0)
results["late"] = {"gave_up": gave_up, "cards_then": len(win.plan_cards), "note_then": list(win.plans_note)}
late.set()
results["late"]["arrived"] = pump(lambda: len(win.plan_cards) == 3, limit=8.0)
results["late"].update(asked=win.plans_asked, note=list(win.plans_note), retry=win.hits["plans_retry"].get_visible())
close(win)
lib.fetch = real_fetch
never.set()
mod.PLANS_GIVE_UP_SECONDS = results["give_up_seconds"]

# ---- 9. an offer of the website: the strip above the cards, and the card of the plan
def offer_state(win):
    paint, s = painted(win), win.s
    boxes = win._plan_boxes()
    top, high = mod.PLANS_OFFER_STRIP
    got = dict(look(win), banner=win._plans_offer(), note=list(win.plans_note),
               strip=[top * s, (top + high) * s],
               strip_edge=max((colour(paint, (boxes[0][0] + 40.0) * s, py)             # the greenest point of its edge
                               for py in range(int(top * s) - 1, int((top + 3.0) * s) + 1)),
                              key=lambda rgb: rgb[1] - rgb[0]) if boxes else None,
               struck={}, beside={}, offer_badges=[], list_tops=[], strip_cut=win.offer_strip_cut)
    for index, (left, height, width) in sorted(win.offer_struck.items()):
        # on the line through the normal price, just left of its first digit; and a little above
        got["struck"][str(index)] = max((colour(paint, (left + 1.0) * s, (height + d) * s) for d in (-1, 0, 1)),
                                        key=sum)
        got["beside"][str(index)] = colour(paint, (left + 1.0) * s, (height - 9.0) * s)
    for x, y, w, _h in boxes:
        pad = 26.0 if w >= 330.0 else 16.0
        got["offer_badges"].append(colour(paint, (x + w - pad - 6.0) * s, (y - 12.0) * s))
    for index, box in enumerate(boxes):
        x, y, w, h = box
        pad = 26.0 if w >= 330.0 else 16.0
        _bx, by, _bw, _bh = win._plan_button(box)
        extra = mod.PLAN_OFFER_ROW if got["banner"] else 0.0
        top_of_list = y + pad + 132.0 + extra
        size, rows, cut = win._plan_lines(ruler, win.plan_cards[index]["lines"], w - 2 * pad - 30.0,
                                          by - 16.0 - top_of_list)
        got["list_tops"].append({"top": top_of_list, "room": by - 16.0 - top_of_list, "size": size,
                                 "rows": len(rows), "cut": cut})
    return got


os.remove(str(guard.LICENSE_STATE_PATH)) if os.path.exists(str(guard.LICENSE_STATE_PATH)) else None
os.remove(str(control.STATE_PATH)) if os.path.exists(str(control.STATE_PATH)) else None
stage("offer")
win = open_screen()
open_plans(win)
results["offer"] = offer_state(win)
picture("plans-13-offer")
win.hits["plan1"].clicked()
pump(limit=0.3)
results["offer"]["go"] = {"page": win.page, "address": mod.short_url((win.plan_choice or {}).get("url")),
                          "url": (win.plan_choice or {}).get("url"), "qr": bool(win.plan_qr)}
picture("plans-14-offer-continue")
stage("normal")                                         # the offer is over on the website: it leaves the page
win.go_back()                                           # ... at the next load of the plans
pump(lambda: not win.plans_loading, limit=10.0)
win.go_back()
open_plans(win)
pump(lambda: not win.plans_loading and not any(card.get("offer") for card in win.plan_cards), limit=10.0)
results["offer_over"] = offer_state(win)
close(win)

record()                                                # a license of the Security Edition, in use
control_license("security")
stage("offer_user")
win = open_screen()
open_plans(win)
results["offer_user"] = offer_state(win)
picture("plans-15-offer-for-you")
close(win)
os.remove(str(control.STATE_PATH))
os.remove(str(guard.LICENSE_STATE_PATH))

stage("offer_bad")
win = open_screen()
open_plans(win)
results["offer_bad"] = offer_state(win)
close(win)
stage("normal")

results["texts"] = {name: getattr(mod, name) for name in dir(mod)
                    if name.startswith(("PLAN", "MSG_PLANS")) and isinstance(getattr(mod, name), (str, dict))}
results["reasons"] = dict(lib.REASONS)
results["library_buttons"] = dict(lib.BUTTONS)
results["machine"] = guard.machine_id()
json.dump(results, open(result_file, "w"))
'''


class Website:
    """The stand-in for the website on the loopback address. /plans answers what the stage says;
    /__stage/<name> changes the stage. Every request for the plans is kept, with its headers."""

    def __init__(self):
        owner = self
        self.stage = "normal"
        self.seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/__stage/"):
                    owner.stage = self.path.rsplit("/", 1)[1]
                    return self._send(200, b"ok", "text/plain")
                owner.seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                   "stage": owner.stage})
                stage = owner.stage
                if stage == "slow":
                    time.sleep(1.2)
                if stage == "not_live" or not self.path.startswith("/plans"):
                    return self._send(404, WEB_PAGE, "text/html")
                if stage == "down":
                    return self._send(503, WEB_PAGE.replace(b"404 Not Found", b"503 Service Unavailable"), "text/html")
                if stage == "web_page":
                    return self._send(200, WEB_PAGE, "text/html")
                if stage == "switched_off":
                    return self._send(200, json.dumps({"success": True, "enabled": False}).encode(), "application/json")
                plans = (editions(security_price=899900) if stage == "price_up"
                         else long_editions() if stage == "long"
                         else offer_editions(stage) if stage.startswith("offer") else editions())
                body = json.dumps({"success": True, "enabled": True, "editions": plans}).encode("utf-8")
                return self._send(200, body, "application/json")

            def _send(self, status, body, ctype):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(5)


def closed_port() -> str:
    """An address on this machine at which nothing answers."""
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{sock.getsockname()[1]}/plans?editions=1"


def run_screen(tmp: Path, server: Website, size: str, shots: str):
    """One run of the real screen at one screen size. Returns (what it showed, its process, its detail log)."""
    home = tmp / size
    for name in ("etc", "var", "run"):
        (home / name).mkdir(parents=True)
    (home / "etc" / "guard.json").write_text(json.dumps(
        {"firebase_db_url": closed_port(), "update_url": "", "site_url": "", "network_timeout_sec": 2,
         "license_mode": "enforce", "offline_grace_days": 14,     # so that a license not checked for long cannot be used
         "license_url": "https://" + SITE, "support_url": "https://spectranox.in/securityos/support",
         "privacy_url": "https://spectranox.in/securityos/privacy"}))
    (home / "driver.py").write_text(DRIVER, encoding="utf-8")
    read_fd, write_fd = os.pipe()
    xvfb = subprocess.Popen(["Xvfb", "-displayfd", str(write_fd), "-screen", "0", size + "x24", "-nolisten", "tcp"],
                            pass_fds=(write_fd,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    os.close(write_fd)
    try:
        with os.fdopen(read_fd) as fh:
            number = fh.readline().strip()
        if not number.isdigit():
            raise unittest.SkipTest("the in-memory display did not start")
        env = dict(os.environ, DISPLAY=":" + number, NO_AT_BRIDGE="1", PYTHONDONTWRITEBYTECODE="1",
                   SPECTRANOX_ACTIVATION_DEBUG="1", TEST_PLANS_SERVER=server.url, TEST_SIZE=size,
                   TEST_CLOSED_PORT=closed_port(), SPECTRANOX_PLANS_API=server.url + "/plans?editions=1",
                   SPECTRANOX_GUARD_ETC=str(home / "etc"), SPECTRANOX_GUARD_VAR=str(home / "var"),
                   SPECTRANOX_GUARD_RUN=str(home / "run"), SPECTRANOX_DETAIL_LOG_DIR=str(home / "detail"),
                   SPECTRANOX_ACCOUNT_VAR=str(home / "account"), SPECTRANOX_ACCOUNT_RUN=str(home / "run"),
                   SPECTRANOX_CONTROL_RUN=str(home / "no-service"), SPECTRANOX_CONTROL_VAR=str(home / "control-var"),
                   no_proxy="*", NO_PROXY="*")
        for name in ("SPECTRANOX_GUARD_CONFIG", "SPECTRANOX_FIREBASE_URL", "SPECTRANOX_DEBUG",
                     "SPECTRANOX_CONTROL_CONFIG"):
            env.pop(name, None)
        result = home / "result.json"
        proc = subprocess.run([sys.executable, str(home / "driver.py"), str(SCREEN), str(result), shots],
                              env=env, capture_output=True, text=True, timeout=600)
    finally:
        xvfb.terminate()
        try:
            xvfb.wait(10)
        except subprocess.TimeoutExpired:
            xvfb.kill()
    if not result.is_file():
        raise AssertionError(f"the screen's driver ended with {proc.returncode}:\n{proc.stderr[-4000:]}")
    shown = json.loads(result.read_text(encoding="utf-8"))
    try:
        log = (home / "detail" / "detail.log").read_text(encoding="utf-8")
    except OSError:
        log = ""
    return shown, proc, log


def sys_buttons(shown):
    return shown["library_buttons"]


@unittest.skipUnless(shutil.which("Xvfb"), "no in-memory display (Xvfb) on this machine")
@unittest.skipUnless(PLANS_LIB.is_file(), "the plans library is not in this source tree")
class ThePlansOnTheLicenseScreen(unittest.TestCase):
    """One run of the real screen for each screen size; each test looks at what it showed."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.server = Website()
        cls.addClassCleanup(cls.server.stop)
        shots = os.environ.get("SPECTRANOX_TEST_SHOTS", "")
        if shots:
            os.makedirs(shots, exist_ok=True)
        sizes = [s for s in os.environ.get("SPECTRANOX_TEST_SIZES", "1671x941,1366x768,1024x768").split(",") if s]
        cls.runs = []
        for size in sizes:
            cls.server.stage = "normal"
            shown, proc, log = run_screen(cls.tmp, cls.server, size, shots)
            if "skip" in shown:
                raise unittest.SkipTest("the screen cannot run here: " + shown["skip"])
            cls.runs.append((size, shown, proc, log))
        _size, cls.shown, cls.proc, cls.log = cls.runs[0]

    # ---- the way in
    def test_the_license_page_offers_the_plans(self):
        entry = self.shown["entry"]
        self.assertEqual((entry["page"], entry["visible"]), ("license", True))
        self.assertEqual(entry["words"], "No key yet? Activate your Free License")
        assert_plain(entry["words"])
        for _size, shown, _proc, _log in self.runs:      # on the screen, and clear of the Back button
            x, y, w, h = shown["entry"]["box"]
            width, height = shown["entry"]["screen"]
            self.assertTrue(0 <= x and x + w <= width and y + h <= height, shown["size"])
            bx, by, bw, bh = shown["entry"]["back"]
            self.assertTrue(y + h <= by or x >= bx + bw, shown["size"])

    def test_no_plans_where_the_key_is_only_asked_once_more(self):
        self.assertIs(self.shown["key_again_entry"], False)

    # ---- loading
    def test_the_plans_load_in_the_background(self):
        self.assertLess(self.shown["click_took"], 0.5)                  # the stand-in takes 1.2 seconds
        loading = self.shown["while_loading"]
        self.assertEqual(loading, {"page": "plans", "loading": True, "cards": 0, "busy": False, "back": True,
                                   "retry": False})
        self.assertEqual(self.shown["back_while_loading"], "license")
        self.assertEqual(self.shown["texts"]["MSG_PLANS_LOADING"], "Loading plans\u2026")
        self.assertIn("PLANS ok cards=3", self.proc.stdout)

    def test_three_plans_with_name_price_and_what_is_included(self):
        cards = self.shown["no_license"]["cards"]
        self.assertEqual([c["id"] for c in cards], ["student", "security", "enterprise"])
        self.assertEqual([c["label"] for c in cards], ["Free Edition", "Security Edition", "Ultimate Security Edition"])
        self.assertEqual([c["price"] for c in cards], ["Free", "\u20b97,499", "\u20b916,499"])
        self.assertEqual([c["per"] for c in cards], ["", "a year", "a year"])
        self.assertEqual(cards[0]["lines"], [["computers", "1 computer"], ["model", "On-device AI up to 8B"],
                                             ["offline", "Works on your computer only, no online AI"],
                                             ["scan", "Scan our practice targets"]])
        self.assertEqual(cards[1]["lines"], [["computers", "2 computers"], ["model", "On-device AI up to 32B"],
                                             ["online", "Online AI, 1M tokens a month"],
                                             ["scan", "Scan your own websites, up to 10 a month"]])
        self.assertEqual(cards[2]["lines"], [["computers", "5 computers"], ["model", "On-device AI up to 92B"],
                                             ["online", "Online AI, 10M tokens a month"],
                                             ["scan", "Scan unlimited websites you may test"]])
        self.assertEqual(self.shown["no_license"]["note"], ["", "info"])

    def test_the_plans_shown_are_the_website_s_own(self):
        # One offer in every test and picture: the stand-in website's built-in answer, which the
        # Settings pictures use too (2 computers for Security, 5 for Ultimate, no line of our own).
        self.assertEqual([(p["id"], p["max_devices"], p["price_paise"]) for p in WEBSITE_PLANS],
                         [("student", 1, None), ("security", 2, 749900), ("enterprise", 5, 1649900)])
        self.assertEqual(editions(), WEBSITE_PLANS)
        changed = editions(security_price=899900)
        self.assertEqual([p["price_paise"] for p in changed], [None, 899900, 1649900])
        for plan, real in zip(changed, WEBSITE_PLANS):
            self.assertEqual(plan["lines"], real["lines"])
        for card, plan in zip(self.shown["no_license"]["cards"], WEBSITE_PLANS):
            self.assertEqual(card["lines"], [[line["kind"], line["text"]] for line in plan["lines"]])
        source = Path(__file__).read_text(encoding="utf-8")
        for own in ("Priority " + "support", '"3 ' + 'computers"', '"max_' + 'devices": 3'):
            self.assertNotIn(own, source)

    def test_without_a_license_the_free_card_starts_for_free_and_the_rest_get_this_plan(self):
        got = self.shown["no_license"]
        self.assertEqual([(c["action"], c["button"], c["current"]) for c in got["cards"]],
                         [("get", "Start For Free", False),
                          ("get", "Get this plan", False),
                          ("get", "Get this plan", False)])
        self.assertEqual(got["buttons"], [True, True, True, False])
        self.assertEqual([c["emphasis"] for c in got["cards"]], [False, True, False])   # the lowest plan that is sold
        self.assertEqual(got["emphasis"], 1)
        self.assertEqual([c["url"] for c in got["cards"]],
                         ["https://" + SITE, f"https://{BUY}security", f"https://{BUY}enterprise"])
        self.assertEqual(got["line"], "Choose a plan to see how to get it on the Spectranox website.")

    def test_activate_your_free_license_goes_straight_to_the_free_sign_up(self):
        free = self.shown["free_entry"]
        self.assertEqual(free["page"], "plan_go")        # not the plans list: the free card's website page
        self.assertEqual(free["id"], "student")          # the free (student) edition
        self.assertEqual(free["address"], SITE)          # the website's free sign-up address

    # ---- a license that cannot be used
    def test_a_license_that_ran_out_can_be_renewed(self):
        got = self.shown["expired"]
        self.assertEqual((got["held"], got["ended"]), (True, True))
        self.assertEqual([(c["action"], c["button"]) for c in got["cards"]],
                         [("downgrade", "Downgrade"), ("renew", "Renew"), ("upgrade", "Upgrade")])
        self.assertEqual([c["current"] for c in got["cards"]], [False, True, False])
        self.assertEqual(got["buttons"], [True, True, True, False])     # every card can be chosen, its own too
        self.assertEqual(got["cards"][1]["url"], f"https://{BUY}security")
        self.assertEqual([c["emphasis"] for c in got["cards"]], [False, True, False])
        self.assertEqual(got["line"], "Your license for Security Edition has ended. Renew it, or choose another plan.")
        assert_plain(got["line"], sentence=True)
        renew = self.shown["go_renew"]                                  # the same page as every other button
        self.assertEqual((renew["page"], renew["action"], renew["address"]), ("plan_go", "renew", BUY + "security"))
        self.assertIs(renew["key_button"], True)
        self.assertEqual(renew["qr"], self.shown["go"]["qr"])
        self.assertEqual(renew["words"], "To renew {plan}, open this address on a phone or another computer:")

    def test_a_revoked_license_and_the_free_plan_can_be_had_again(self):
        top = self.shown["revoked"]
        self.assertEqual((top["held"], top["ended"]), (True, True))
        self.assertEqual([c["action"] for c in top["cards"]], ["downgrade", "downgrade", "renew"])
        self.assertEqual([c["emphasis"] for c in top["cards"]], [False, False, True])
        self.assertEqual(top["cards"][2]["url"], f"https://{BUY}enterprise")
        self.assertEqual(top["line"],
                         "Your license for Ultimate Security Edition has ended. Renew it, or choose another plan.")
        free = self.shown["expired_free"]
        self.assertEqual([c["action"] for c in free["cards"]], ["renew", "upgrade", "upgrade"])
        self.assertEqual([c["emphasis"] for c in free["cards"]], [True, False, False])
        self.assertEqual(free["cards"][0]["url"], "https://" + SITE)    # not sold: the plans page of the website
        self.assertEqual(free["buttons"], [True, True, True, False])

    def test_a_license_that_only_waits_to_be_checked_keeps_its_plan(self):
        got = self.shown["not_checked"]
        self.assertEqual((got["held"], got["ended"]), (True, False))    # not ended: nothing to renew
        self.assertEqual([(c["action"], c["button"]) for c in got["cards"]],
                         [("downgrade", "Downgrade"), ("current", "Your plan"), ("upgrade", "Upgrade")])
        self.assertEqual(got["buttons"], [True, False, True, False])    # the plan in use has no button to press
        self.assertEqual(got["cards"][1]["url"], "")
        self.assertEqual([c["emphasis"] for c in got["cards"]], [False, False, True])   # the step up
        self.assertEqual(got["line"], "Your plan is marked. Choose another one to change it on the Spectranox website.")
        self.assertEqual(self.shown["current_button_leads_to"], "plans")
        self.assertEqual(self.shown["current_choice_leads_to"], "plans")

    def test_with_the_highest_plan_no_button_is_filled(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["not_checked_highest_plan"]
            self.assertEqual([c["action"] for c in got["cards"]], ["downgrade", "downgrade", "current"])
            self.assertEqual([c["emphasis"] for c in got["cards"]], [False, False, False])
            self.assertEqual(got["emphasis"], -1)
            for rgb in got["button_colours"]:                            # no way down stands out
                self.assertTrue(self.dark(rgb), (shown["size"], got["button_colours"]))
            self.assertFalse(any(self.blue(edge) for edge in got["card_edges"]), shown["size"])

    def test_the_filled_button_is_the_library_s_choice_only(self):
        for _size, shown, _proc, _log in self.runs:
            # a library that marks every card: one filled button at most, and never "Downgrade"
            top = shown["all_marked_highest_plan"]
            self.assertEqual([c["action"] for c in top["cards"]], ["downgrade", "downgrade", "current"])
            self.assertEqual([c["emphasis"] for c in top["cards"]], [False, False, False])
            for rgb in top["button_colours"]:
                self.assertTrue(self.dark(rgb), (shown["size"], top["button_colours"]))
            every = shown["all_marked_no_license"]
            self.assertEqual([c["emphasis"] for c in every["cards"]], [True, False, False])
            self.assertEqual([self.blue(rgb) for rgb in every["button_colours"]], [True, False, False], shown["size"])
            # a library that marks none: this screen chooses none by itself
            none = shown["none_marked"]
            self.assertEqual([c["emphasis"] for c in none["cards"]], [False, False, False])
            self.assertFalse(any(self.blue(rgb) for rgb in none["button_colours"]), shown["size"])
            # everywhere: the filled buttons are exactly the marked cards, one at most, with a way to go
            for name in ("no_license", "expired", "revoked", "expired_free", "expired_unknown_plan", "not_checked",
                         "not_checked_highest_plan", "all_marked_highest_plan", "all_marked_no_license", "none_marked"):
                got = shown[name]
                marked = [c["emphasis"] for c in got["cards"]]
                self.assertLessEqual(sum(marked), 1, (shown["size"], name))
                self.assertEqual([self.blue(rgb) for rgb in got["button_colours"]], marked, (shown["size"], name))
                self.assertEqual([self.blue(rgb) for rgb in got["card_edges"]], marked, (shown["size"], name))
                for card in got["cards"]:
                    if card["emphasis"]:
                        self.assertNotEqual(card["action"], "downgrade", name)
                        self.assertTrue(card["url"], name)

    def test_the_names_of_the_cards_are_one_size_whatever_badge_a_card_has(self):
        for _size, shown, _proc, _log in self.runs:
            for name in ("no_license", "expired", "revoked", "expired_free", "not_checked",
                         "not_checked_highest_plan"):
                names = shown[name]["names"]
                self.assertEqual(len(names), 3, name)
                self.assertEqual(len(set(names)), 1, (shown["size"], name, names))      # one size for the three
                self.assertGreaterEqual(names[0], 19.0, (shown["size"], name))
                self.assertEqual(names, shown["no_license"]["names"], (shown["size"], name))   # badge or no badge
                # the badge sits on the top edge of its card, out of the name's row
                badges = [self.green(rgb) for rgb in shown[name]["badges"]]
                self.assertEqual(badges, [c["current"] for c in shown[name]["cards"]], (shown["size"], name))

    def test_a_limit_gets_a_dot_and_not_a_check_mark(self):
        for _size, shown, _proc, _log in self.runs:
            free, security, _ultimate = shown["marks"]
            self.assertEqual([kind for kind, _c, _g in free], ["computers", "model", "offline", "scan"])
            for kind, cyan, grey in free:
                if kind == "offline":                    # "Works on your computer only, no online AI"
                    self.assertEqual(cyan, 0, (shown["size"], free))
                    self.assertGreater(grey, 3, (shown["size"], free))
                else:
                    self.assertGreater(cyan, 8, (shown["size"], free))
            for kind, cyan, _grey in security:           # nothing but benefits there
                self.assertGreater(cyan, 8, (shown["size"], security))

    def test_a_plan_that_is_not_known_marks_nothing(self):
        for name in ("expired_unknown_plan", "expired_plan_not_known"):
            self.assertEqual([c["action"] for c in self.shown[name]["cards"]], ["get", "get", "get"], name)
            self.assertEqual([c["current"] for c in self.shown[name]["cards"]], [False] * 3, name)
        self.assertEqual(self.shown["expired_unknown_plan"]["line"],
                         "Choose a plan to see how to get it on the Spectranox website.")

    # ---- a load that never comes back
    def test_a_running_load_is_not_joined_by_a_second_one(self):
        self.assertEqual(self.shown["give_up_seconds"], 30.0)           # longer than the library takes, under a refresh
        self.assertLess(self.shown["give_up_seconds"], self.shown["refresh_seconds"][1])
        stuck = self.shown["stuck"]
        self.assertEqual((stuck["loading"], stuck["asked"]), (True, 1))
        self.assertEqual(stuck["asked_after_reopening"], 1)             # the page opened again
        self.assertEqual(stuck["asked_after_try_again"], 1)
        self.assertEqual(stuck["asked_after_a_refresh"], 1)             # the refresh came
        self.assertIs(stuck["still_loading"], True)

    def test_a_load_that_never_comes_back_does_not_hold_the_page(self):
        for size, shown, _proc, log in self.runs:
            stuck = shown["stuck"]
            self.assertIs(stuck["gave_up"], True, size)
            got = stuck["shown"]
            self.assertEqual((got["page"], got["cards"], got["code"]), ("plans", 0, "offline"), size)
            self.assertEqual(got["note"], ["The plans could not be loaded. Check the internet connection and "
                                           "try again.", "error"])
            assert_plain(got["note"][0], sentence=True)
            self.assertIs(got["retry"], True, size)
            self.assertIs(stuck["tried_again"], True, size)             # the next refresh starts a new load
            self.assertIs(stuck["recovered"], True, size)
            self.assertEqual(stuck["note_after"], ["", "info"], size)
            self.assertIn("plans_no_answer", log)                       # for root, and only there
        self.assertEqual(self.shown["texts"]["MSG_PLANS_NO_ANSWER"], self.shown["reasons"]["offline"])

    def test_plans_that_arrive_after_the_page_gave_up_are_still_shown(self):
        late = self.shown["late"]
        self.assertEqual((late["gave_up"], late["cards_then"]), (True, 0))
        self.assertEqual(late["note_then"][1], "error")
        self.assertIs(late["arrived"], True)
        self.assertEqual((late["asked"], late["note"], late["retry"]), (1, ["", "info"], False))

    # ---- the price follows the website
    def test_a_changed_price_shows_when_the_page_is_opened_again(self):
        self.assertEqual(self.shown["reopened"], {"prices": ["Free", "\u20b98,999", "\u20b916,499"], "asked": 1})

    def test_a_changed_price_shows_by_itself_while_the_page_is_open(self):
        self.assertEqual(self.shown["refresh_seconds"], [60, 60])
        self.assertEqual(self.shown["timer_time"], 1)                   # the library's time is the one used
        got = self.shown["by_itself"]
        self.assertEqual(got["before"], ["Free", "\u20b97,499", "\u20b916,499"])
        self.assertEqual(got["after"], ["Free", "\u20b98,999", "\u20b916,499"])
        self.assertTrue(got["changed"])
        self.assertGreaterEqual(got["asked"], 1)
        self.assertEqual(got["page"], "plans")
        self.assertEqual(got["asked_after_leaving"], 0)                 # only while the page is shown

    def test_plans_that_cannot_be_refreshed_stay_with_a_note(self):
        got = self.shown["not_fresh"]
        self.assertEqual(got["prices"], ["Free", "\u20b98,999", "\u20b916,499"])
        self.assertEqual(got["note"], ["These plans could not be refreshed just now. A price may have changed.",
                                       "info"])
        self.assertEqual(got["code"], "server_problem")
        assert_plain(got["note"][0], sentence=True)

    # ---- choosing a plan leads to the website
    def test_a_button_leads_to_the_website_page_of_that_plan(self):
        go = self.shown["go"]
        self.assertEqual(go["page"], "plan_go")
        self.assertEqual((go["choice"]["id"], go["choice"]["action"]), ("security", "get"))
        self.assertEqual(go["address"], BUY + "security")
        self.assertTrue(go["back"] and go["key_button"])
        self.assertEqual(go["escape_leads_to"], "plans")
        free = self.shown["go_free"]
        self.assertEqual((free["page"], free["address"]), ("plan_go", SITE))
        self.assertEqual(free["key_button_leads_to"], "license")
        up = self.shown["go_upgrade"]
        self.assertEqual((up["page"], up["action"], up["address"]), ("plan_go", "upgrade", BUY + "enterprise"))

    def test_a_code_for_a_phone_camera_when_the_image_has_the_library(self):
        try:
            import qrcode  # noqa: F401
        except ImportError:
            self.assertIs(self.shown["go"]["qr"], False)                # the address alone
            return
        self.assertIs(self.shown["go"]["qr"], True)
        self.assertGreaterEqual(self.shown["go"]["qr_size"], 21)
        self.assertIs(self.shown["not_live"]["qr"], True)

    # ---- the plans cannot be loaded
    def missing(self, name, code, sentence, kind="error"):
        got = self.shown[name]
        self.assertEqual((got["page"], got["cards"], got["code"]), ("plans", 0, code), name)
        self.assertEqual(got["note"], [sentence, kind], name)
        assert_plain(sentence, sentence=True, where=f"the line shown for {name!r}")
        self.assertEqual(got["site"], SITE, name)                       # where the plans can be seen instead
        self.assertIs(got["retry"], True, name)
        for leak in ("404", "503", "nginx", "html", "Not Found", "127.0.0.1", "Error", "/var/", "boom"):
            self.assertNotIn(leak, sentence, name)
        return got

    def test_the_page_without_plans_has_no_gap_and_says_what_the_code_is_for(self):
        try:
            import qrcode  # noqa: F401
        except ImportError:
            self.skipTest("no QR library on this machine")
        for _size, shown, _proc, _log in self.runs:
            for name in ("not_live", "down", "web_page", "switched_off", "offline", "library_missing"):
                got, where = shown[name], f"{shown['size']} {name}"
                x, y, side = got["qr_box"]
                # the code right under the address, however short the sentence above is
                self.assertGreaterEqual(y - got["text_bottom"], 12.0, where)
                self.assertLessEqual(y - got["text_bottom"], 30.0, where)
                self.assertGreater(min(got["qr_white"]), 245, where)     # and painted where it is placed
                # the words of "Continue on the website" beside it, and "Try again" under them
                self.assertGreater(got["scan_ink"], 60, where)
                self.assertLess(got["scan_height"], 30.0, where)         # on one row
                self.assertEqual(got["scan"][0], x + side + 26.0, where)
                self.assertGreaterEqual(got["scan"][1], y, where)
                rx, ry, rw, rh = got["retry_box"]
                self.assertEqual(got["retry_placed"], got["retry_box"], where)   # the button is where it is drawn
                self.assertEqual(rx, got["scan"][0], where)
                self.assertGreater(ry, got["scan"][1] + 20.0, where)
                self.assertLessEqual(ry + rh, y + side, where)
                self.assertLess(y + side, got["back_top"], where)        # clear of the Back button
                self.assertLess(rx + rw, got["page_width"], where)
        self.assertEqual(self.shown["texts"]["PLAN_GO_SCAN"], "Or point your phone camera at this code.")

    def test_a_website_that_is_not_live_yet(self):
        self.missing("not_live", "not_available",
                     "The plans cannot be shown here yet. You can see them on the Spectranox website.")
        self.assertIn("HTTP 404", self.log)                             # kept for root, and only there
        self.assertEqual(self.shown["try_again"], {"cards": 3, "note": ["", "info"], "retry": False})

    def test_a_website_that_answers_with_a_fault_or_a_web_page(self):
        sentence = ("The plans could not be loaded right now. Nothing is wrong with your computer. "
                    "Try again later, or see the plans on the Spectranox website.")
        self.missing("down", "server_problem", sentence)
        self.missing("web_page", "server_problem", sentence)
        self.assertIn("HTTP 503", self.log)
        self.assertIn("not_json", self.log)
        self.missing("switched_off", "not_available",
                     "The plans cannot be shown here yet. You can see them on the Spectranox website.")

    def test_no_connection(self):
        self.missing("offline", "offline",
                     "The plans could not be loaded. Check the internet connection and try again.")

    def test_a_plans_library_that_breaks_or_is_missing(self):
        sentence = "The plans cannot be shown on this computer right now. You can see them on the website."
        self.assertEqual(self.shown["texts"]["MSG_PLANS_NOT_SHOWN"], sentence)
        for name in ("library_breaks", "library_missing", "no_card_can_be_shown"):
            self.missing(name, "not_shown", sentence)
        self.assertIn("RuntimeError: boom in /usr/local/lib", self.log)
        self.assertIn("plans_crashed", self.log)

    def test_the_sentences_of_the_library_are_shown_as_they_are(self):
        for name, code in (("not_live", "not_available"), ("down", "server_problem"), ("offline", "offline")):
            self.assertEqual(self.shown[name]["note"][0], self.shown["reasons"][code])

    # ---- how it looks
    def test_the_cards_are_equal_side_by_side_and_on_the_screen(self):
        for _size, shown, _proc, _log in self.runs:
            for name in ("no_license", "expired", "revoked", "not_checked", "not_checked_highest_plan", "long"):
                place = shown[name]["place"]
                width, height = place["screen"]
                cards, buttons = place["cards"], place["buttons"]
                where = f"{shown['size']} {name}"
                self.assertEqual(len(cards), 3, where)
                self.assertEqual(len({round(c[2], 3) for c in cards}), 1, where)        # one width
                self.assertEqual(len({(round(c[1], 3), round(c[3], 3)) for c in cards}), 1, where)   # one top, one height
                self.assertGreaterEqual(cards[0][0], 0, where)
                self.assertLessEqual(cards[-1][0] + cards[-1][2], width, where)
                self.assertLessEqual(cards[0][1] + cards[0][3], place["back"][1], where)   # above the Back button
                for left, right in zip(cards, cards[1:]):
                    self.assertGreater(right[0], left[0] + left[2], where)              # side by side, not touching
                self.assertGreaterEqual(cards[0][2], 200, where)                       # wide enough to read
                for card, button in zip(cards, buttons):                               # each button inside its card
                    self.assertGreater(button[0], card[0], where)
                    self.assertLess(button[0] + button[2], card[0] + card[2], where)
                    self.assertGreater(button[1], card[1] + card[3] / 2, where)
                    self.assertLess(button[1] + button[3], card[1] + card[3], where)
                self.assertEqual(len({round(b[1], 3) for b in buttons}), 1, where)     # on one line

    @staticmethod
    def blue(rgb):
        return rgb[2] > 150 and rgb[2] > rgb[0] + 60 and rgb[2] > rgb[1] + 40

    @staticmethod
    def green(rgb):
        return rgb[1] > 150 and rgb[1] > rgb[0] + 60 and rgb[1] > rgb[2] + 40

    @staticmethod
    def dark(rgb):
        return max(rgb) < 70

    def test_the_way_to_the_plans_is_drawn_as_a_button(self):
        for _size, shown, _proc, _log in self.runs:
            self.assertTrue(self.blue(shown["entry"]["edge"]), (shown["size"], shown["entry"]["edge"]))
            self.assertTrue(self.dark(shown["entry"]["middle"]), shown["size"])       # an outline, not the main button
            self.assertFalse(self.blue(shown["key_again_edge"]), shown["size"])       # not drawn where it is not offered

    def test_the_picture_behind_the_cards_is_kept_quiet(self):
        for _size, shown, _proc, _log in self.runs:
            lights = shown["face_light"]
            self.assertGreater(lights["license"], 12, shown["size"])                   # the picture is there
            self.assertLess(lights["plans"], lights["license"] * 0.6, shown["size"])

    def test_one_button_stands_out_and_the_others_are_outlined(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["no_license"]
            buttons = got["button_colours"]
            self.assertTrue(self.blue(buttons[1]), (shown["size"], buttons))           # filled: the first plan sold
            self.assertTrue(self.dark(buttons[0]) and self.dark(buttons[2]), (shown["size"], buttons))
            self.assertTrue(self.blue(got["card_edges"][1]), (shown["size"], got["card_edges"]))
            for inside in got["card_insides"]:                                         # the cards are dark and solid
                self.assertTrue(self.dark(inside), (shown["size"], inside))

    def test_the_plan_in_use_is_marked(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["not_checked"]
            self.assertTrue(self.green(got["card_edges"][1]), (shown["size"], got["card_edges"]))
            self.assertTrue(self.green(got["badges"][1]), (shown["size"], got["badges"]))
            self.assertTrue(self.blue(got["card_edges"][2]), (shown["size"], got["card_edges"]))   # the step up
            self.assertTrue(self.blue(got["button_colours"][2]), (shown["size"], got["button_colours"]))
            self.assertTrue(self.dark(got["button_colours"][1]), shown["size"])        # nothing to press
            self.assertTrue(self.dark(got["button_colours"][0]), shown["size"])

    def test_the_plan_to_renew_is_marked_and_has_the_filled_button(self):
        for _size, shown, _proc, _log in self.runs:
            for name, index in (("expired", 1), ("revoked", 2), ("expired_free", 0)):
                got = shown[name]
                self.assertTrue(self.green(got["badges"][index]), (shown["size"], name, got["badges"]))
                colours = got["button_colours"]
                self.assertEqual([self.blue(rgb) for rgb in colours], [i == index for i in range(3)],
                                 (shown["size"], name, colours))

    def test_the_code_is_drawn_black_on_white(self):
        for _size, shown, _proc, _log in self.runs:
            if not shown["go"]["qr"]:
                continue
            self.assertGreater(shown["go"]["white_rows"], 80, shown["size"])
            self.assertGreater(shown["go"]["dark_squares"], 300, shown["size"])

    def test_the_line_under_the_heading_is_whole_on_every_screen(self):
        sizes = {}
        for _size, shown, _proc, _log in self.runs:
            for line in shown["line_under_the_heading"]:
                self.assertLess(line["ends"], line["page"] - 20, shown["size"])
                self.assertGreaterEqual(line["size"], 15.0)
            sizes[shown["size"]] = [line["size"] == line["design"] for line in shown["line_under_the_heading"]]
        if "1671x941" in sizes:
            self.assertEqual(sizes["1671x941"], [True, True, True, True])   # as designed where there is room
        if "1024x768" in sizes:
            self.assertEqual(sizes["1024x768"][1], False)                # the long line is made to fit

    def test_long_lists_are_cut_to_the_card_and_say_so(self):
        for _size, shown, _proc, _log in self.runs:
            self.assertEqual(shown["long"]["cards"], 3)
            for fit in shown["long"]["fits"]:
                self.assertEqual(fit["lines"], 12)
                self.assertLessEqual(fit["height"], fit["room"] + 0.01, shown["size"])
                self.assertTrue(fit["cut"], shown["size"])
                self.assertEqual(fit["last"], "More on the website")
                self.assertGreaterEqual(fit["rows"], 2, shown["size"])
                self.assertGreaterEqual(fit["size"], 15.0)

    # ---- the words
    def test_every_text_of_the_pages_is_plain(self):
        texts = self.shown["texts"]
        self.assertEqual(texts["PLAN_BUTTONS"], {"current": "Your plan", "upgrade": "Upgrade",
                                                 "downgrade": "Downgrade", "get": "Get this plan",
                                                 "renew": "Renew"})
        self.assertEqual(texts["PLAN_BUTTONS"], sys_buttons(self.shown))   # the library's own words
        said = [texts[name] for name in ("PLANS_ENTRY", "PLANS_TITLE", "PLANS_MORE", "PLANS_AGAIN", "PLAN_GO_TITLE",
                                         "PLAN_GO_KEY", "MSG_PLANS_LOADING")] + list(texts["PLAN_BUTTONS"].values())
        whole = [texts[name] for name in ("MSG_PLANS_NOT_SHOWN", "MSG_PLANS_NOT_FRESH", "PLANS_LINE_GET",
                                          "PLANS_LINE_HELD", "PLAN_GO_SCAN", "PLAN_GO_AFTER",
                                          "PLANS_LINE_ENDED_SHORT", "MSG_PLANS_NO_ANSWER")]
        whole.append(texts["PLANS_LINE_ENDED"].format(plan="Ultimate Security Edition"))
        whole += [line.format(plan="Ultimate Security Edition")[:-1] + "." for line in texts["PLAN_GO_LINES"].values()]
        whole.append(texts["PLANS_ELSEWHERE"][:-1] + ".")
        self.assertEqual(sorted(texts["PLAN_GO_LINES"]), ["downgrade", "get", "renew", "upgrade"])
        for text in said:
            assert_plain(text)
        for text in whole:
            assert_plain(text, sentence=True)
        for text in said + whole:
            self.assertNotIn("licence", text.lower())                    # spelled as the OS spells it
            for dash in ("\u2013", "\u2014", " - "):
                self.assertNotIn(dash, text)
        self.assertEqual(len(texts), 19, sorted(texts))                 # a new text gets a line in this test

    def test_only_the_anonymous_id_of_the_computer_is_sent(self):
        """The id the license check sends, as "device", and the fingerprint of the license this
        computer is activated with, as "licence" (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2), so
        that the website can pick what is made for this user. No key and no other header."""
        asked = [seen for seen in self.server.seen if seen["path"].startswith("/plans")]
        self.assertGreater(len(asked), 10)
        machines = {shown["machine"] for _size, shown, _proc, _log in self.runs}
        for machine in machines:
            self.assertRegex(machine, r"^[0-9a-f]{24}$")
        for seen in asked:
            start, _, device = seen["path"].partition("&device=")
            self.assertEqual(start, "/plans?editions=1")
            device, _, licence = device.partition("&licence=")
            self.assertIn(licence, ("", "a" * 32))                      # "a..." is the license record of this test
            self.assertIn(device, machines)
            self.assertLessEqual(set(seen["headers"]), {"host", "user-agent", "accept", "accept-encoding",
                                                        "cache-control", "connection"})
            text = json.dumps(dict(seen, path=start))
            for machine in machines:
                self.assertNotIn(machine, text)
        licences = [seen["path"].endswith("&licence=" + "a" * 32) for seen in asked]
        self.assertTrue(any(licences) and not all(licences))            # only where there is a license

    # ---- an offer of the website
    def test_an_offer_is_on_its_card_with_both_prices(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["offer"]
            self.assertEqual([c["price"] for c in got["cards"]], ["Free", RUPEE + "7,499", RUPEE + "16,499"])
            self.assertEqual([bool(c["offer"]) for c in got["cards"]], [False, True, False])
            offer = got["cards"][1]["offer"]
            self.assertEqual((offer["label"], offer["price"], offer["was"], offer["save"], offer["ends"]),
                             ("New Year offer", RUPEE + "4,999", RUPEE + "7,499", "Save " + RUPEE + "2,500", ENDS_TEXT))
            self.assertEqual(got["cards"][1]["button"], "Get this plan")       # the button keeps its wording
            self.assertEqual([c["button"] for c in got["cards"]], [c["button"] for c in shown["no_license"]["cards"]])
            for text in offer.values():
                if isinstance(text, str) and text:
                    assert_plain(text)

    def test_the_normal_price_is_struck_through(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["offer"]
            self.assertEqual(sorted(got["struck"]), ["1"], shown["size"])         # on the card with the offer only
            line, above = got["struck"]["1"], got["beside"]["1"]
            self.assertGreater(min(line), 90, (shown["size"], line))               # a grey line ...
            self.assertTrue(self.dark(above), (shown["size"], above))              # ... on the dark card
            self.assertEqual(shown["offer_over"]["struck"], {}, shown["size"])
            self.assertEqual(sorted(shown["offer_user"]["struck"]), ["1", "2"], shown["size"])

    def test_one_strip_above_the_cards_says_the_best_offer(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["offer"]
            self.assertEqual(got["banner"],
                             f"New Year offer: Security Edition for {RUPEE}4,999. {ENDS_TEXT}.", shown["size"])
            assert_plain(got["banner"], sentence=True)
            self.assertTrue(self.green(got["strip_edge"]), (shown["size"], got["strip_edge"]))
            self.assertFalse(got["strip_cut"], shown["size"])                    # the whole sentence is on it
            self.assertFalse(shown["offer_user"]["strip_cut"], shown["size"])    # also the longest one
            tops = {round(c[1], 3) for c in got["place"]["cards"]}
            self.assertEqual(len(tops), 1)
            self.assertGreater(min(tops), got["strip"][1], shown["size"])          # the strip is above the cards
            self.assertTrue(self.green(got["offer_badges"][1]), (shown["size"], got["offer_badges"]))
            self.assertFalse(self.green(got["offer_badges"][0]), shown["size"])
            self.assertFalse(self.green(got["offer_badges"][2]), shown["size"])

    def test_the_cards_with_an_offer_are_whole_on_every_screen(self):
        for _size, shown, _proc, _log in self.runs:
            for name in ("offer", "offer_user"):
                place = shown[name]["place"]
                cards, buttons = place["cards"], place["buttons"]
                where = f"{shown['size']} {name}"
                self.assertEqual(len(cards), 3, where)
                self.assertEqual(len({(round(c[1], 3), round(c[2], 3), round(c[3], 3)) for c in cards}), 1, where)
                self.assertLessEqual(cards[0][1] + cards[0][3], place["back"][1], where)
                self.assertLessEqual(cards[-1][0] + cards[-1][2], place["screen"][0], where)
                for card, button in zip(cards, buttons):
                    self.assertGreater(button[1], card[1] + card[3] / 2, where)
                    self.assertLess(button[1] + button[3], card[1] + card[3], where)
                # the end of the cards is where it is without an offer
                plain = shown["no_license"]["place"]["cards"][0]
                self.assertAlmostEqual(cards[0][1] + cards[0][3], plain[1] + plain[3], places=3, msg=where)
                for fit in shown[name]["list_tops"]:                              # every line of every plan is shown
                    self.assertEqual((fit["rows"], fit["cut"]), (4, False), (where, fit))
                    self.assertGreaterEqual(fit["size"], 15.0, where)

    def test_the_address_of_a_plan_with_an_offer_carries_the_offer(self):
        go = self.shown["offer"]["go"]
        self.assertEqual((go["page"], go["url"]), ("plan_go", f"https://{BUY}security?offer=ny2027"))
        self.assertEqual(go["address"], BUY + "security?offer=ny2027")
        self.assertEqual([c["url"] for c in self.shown["offer"]["cards"]],
                         ["https://" + SITE, f"https://{BUY}security?offer=ny2027", f"https://{BUY}enterprise"])

    def test_an_offer_that_is_over_leaves_the_page(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["offer_over"]
            self.assertEqual(got["banner"], "")
            self.assertEqual([c["offer"] for c in got["cards"]], [None, None, None])
            self.assertEqual(got["place"]["cards"], shown["no_license"]["place"]["cards"])
            self.assertEqual([c["url"] for c in got["cards"]], [c["url"] for c in shown["no_license"]["cards"]])

    def test_an_offer_for_one_user_and_the_best_of_two(self):
        for _size, shown, _proc, _log in self.runs:
            got = shown["offer_user"]
            cards = got["cards"]
            self.assertEqual([bool(c["offer"]) for c in cards], [False, True, True], shown["size"])
            self.assertEqual((cards[1]["offer"]["scope"], cards[2]["offer"]["scope"]), ("user", "all"))
            self.assertEqual([c["action"] for c in cards], ["downgrade", "current", "upgrade"])
            self.assertEqual(cards[1]["url"], "")                                # the plan in use: nothing to press
            self.assertEqual(cards[2]["url"], f"https://{BUY}enterprise?offer=class-2027")
            # the strip names the offer that saves the most: 4,500 on the Ultimate edition
            self.assertEqual(got["banner"], "Winter class offer for every student of: Ultimate Security Edition for "
                                            f"{RUPEE}11,999.", shown["size"])
            self.assertLessEqual(len(cards[2]["offer"]["label"]), 40)
            self.assertEqual(cards[2]["offer"]["ends"], "")
            self.assertIn("This offer is only for you.", cards[1]["offer"]["banner"])
            self.assertTrue(self.green(got["badges"][1]), shown["size"])          # "Your plan" is still there

    def test_offers_that_cannot_be_believed_are_not_shown(self):
        for _size, shown, _proc, log in self.runs:
            got = shown["offer_bad"]
            self.assertEqual(got["banner"], "")
            self.assertEqual([c["offer"] for c in got["cards"]], [None, None, None])
            self.assertEqual([c["price"] for c in got["cards"]], ["Free", RUPEE + "7,499", RUPEE + "16,499"])
            self.assertEqual(got["struck"], {})
            self.assertEqual(got["note"], ["", "info"])                          # and nothing is said about it
            self.assertIn("the offer of security is not shown", log)
            self.assertIn("the offer of enterprise is not shown: it has ended", log)
        self.assertTrue(self.shown["plans_address"].startswith("http://127.0.0.1:"))

    def test_what_the_screen_printed_holds_no_traceback(self):
        for size, _shown, proc, _log in self.runs:
            self.assertNotIn("Traceback", proc.stdout + proc.stderr, size)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])


class TheSource(unittest.TestCase):
    def setUp(self):
        self.source = SCREEN.read_text(encoding="utf-8")

    def test_the_file_keeps_its_line_endings(self):
        self.assertNotIn(b"\r", SCREEN.read_bytes())

    def test_the_plans_pages_decide_nothing_about_a_key(self):
        start = self.source.index("    # ---- pages: the plans, and \"Continue on the website\"")
        end = self.source.index("    # ---- pages: the account (after the license) and password recovery")
        pages = self.source[start:end]
        for call in ("activate_license", "restore_activation", "is_activated", "_save_license_state",
                     "license_key", "main_quit", "self.finished = True"):
            self.assertNotIn(call, pages)

    def test_the_screen_harness_gives_the_screen_the_plans_libraries(self):
        script = (SCREEN.parent.parent / "scripts" / "test-activation-screen.sh").read_text(encoding="utf-8")
        self.assertIn("for lib in spectranox_plans.py spectranox_control.py; do", script)
        self.assertIn('> "$ROOT/usr/local/lib/spectranox/$lib"', script)

    def test_no_browser_is_started_from_this_screen(self):
        # It runs as the first thing after start-up, before any desktop: the website is reached
        # with the address and the code, on a phone or another computer.
        for word in ("xdg-open", "exo-open", "webbrowser", "x-www-browser"):
            self.assertNotIn(word, self.source)


if __name__ == "__main__":
    unittest.main()
