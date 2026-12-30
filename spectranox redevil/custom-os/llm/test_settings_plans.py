#!/usr/bin/env python3
"""The plans on the License page of the Settings app (live-build/home-ui/spectranox-settings.py).

The owner's request (24 December 2026): "in license screen also add option to upgrade ... on
opening that screen display 3 plans ie free, security and ultimate editions with its features
differences and pricing differences fetched from server ... dynamic ... option to upgrade or
downgrade ... on selecting it it will redirect to website ... no matter what edition they are
in". So the License page itself shows the plans side by side, under the details of the
license: the plan of this computer is marked, the others say Upgrade or Downgrade, a license
that has run out says Renew, and a button opens the website, where the change is made.

What is tested here:
1. the plans are on the License page and nowhere else (no page of their own, no second button);
2. every sentence and every button is plain (docs/ERROR-MESSAGES.md);
3. the view: which plan is "Your plan", which say Upgrade / Downgrade / Get this plan / Renew,
   which one is the main choice (the library's "emphasis" and nothing else), what a website
   that cannot be reached shows; names and lines are shown AS THE LIBRARY SENDS THEM, while a
   price, a button and an address are this window's own;
4. the stand-in backend (pictures without a server) equals the shared library and the stand-in
   website; the live backend with a stand-in library;
5. the real library against a stand-in website on 127.0.0.1 (a changed price shows at the next
   load; a web page where the plans should be gives a plain sentence);
6. the window's actions on a stand-in window (load when the page opens, again every minute
   while it is open, the last plans stay when a check fails, a load that never comes back is
   given up, the button opens the website);
7. the real window on a virtual display, when one can be started: the cards, their buttons,
   what is seen without scrolling, and a click.

No request leaves this computer: the only server is the one this file starts on 127.0.0.1.
"""
import http.server
import importlib.util
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import DetailLog, assert_plain, problems_in                   # noqa: E402

# A scratch copy can be tested by naming it here (to show that a test fails when a change is undone).
APP_PATH = Path(os.environ.get("SPECTRANOX_SETTINGS_APP_FILE")
                or HERE / ".." / "live-build" / "home-ui" / "spectranox-settings.py")
LIB_PATH = HERE / "spectranox_plans.py"
MOCK_PATH = HERE / ".." / "live-build" / "scripts" / "mock-plans-server.py"


def _load():
    spec = importlib.util.spec_from_file_location("spectranox_settings_plans_page", str(APP_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load()
NOW = 1_800_000_000.0
RUPEE = "\u20b9"
SITE = "https://spectranox.in/securityos/license"
BUY = "https://spectranox.in/portal/security-os/buy/"

# What a fault, a tool or a hostile website would put into a field.
HOSTILE = (
    "Traceback (most recent call last):\n  File \"/usr/local/lib/spectranox/spectranox_plans.py\", line 12",
    "/etc/spectranox/guard.json", "HTTP Error 404: Not Found", "https://evil.example.com/pay",
    "Pay at evil.example.com:8080 now", "<b>Free</b> forever", "<script>alert(1)</script>",
    "KeyError: 'price_paise'", "[Errno 111] Connection refused", "JSON decode failed at char 0",
    "plans_api gave nothing", "Kali GNU/Linux", "x" * 400, "safe\u202etxet neddih", "line one\nline two\x07",
)
HOSTILE_MARKS = ("Traceback", "/etc/", "/usr/", "HTTP Error", "evil.example", "<b>", "<script", "KeyError",
                 "Errno", "JSON", "plans_api", "Kali", "x" * 121, "\u202e", "\x07", "\n")


def snap_for(scenario):
    return app.DemoBackend(scenario, now=NOW).snapshot()


def view_for(scenario):
    demo = app.DemoBackend(scenario, now=NOW)
    snap = demo.snapshot()
    loaded = demo.plans(snap)
    return app.plans_view(snap, loaded, demo.plan_cards(loaded["plans"], snap))


def card(**over):
    base = {"id": "security", "label": "Security Edition", "price_text": RUPEE + "7,499", "per_text": "a year",
            "lines": [{"kind": "computers", "text": "2 computers"}], "current": False, "action": "upgrade",
            "button": "Upgrade", "url": BUY + "security", "emphasis": False}
    base.update(over)
    return base


def expired(status="expired", scenario="security"):
    """The snapshot of a computer whose license has run out or was taken back."""
    snap = snap_for(scenario)
    snap["ent"]["status"] = status
    return snap


def texts_in(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from texts_in(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from texts_in(item)


# =============================================================================
# 1. The plans are on the License page, and nowhere else
# =============================================================================

class ThePlansAreOnTheLicensePage(unittest.TestCase):
    def setUp(self):
        self.src = APP_PATH.read_text(encoding="utf-8")

    def test_plans_is_its_own_page_now(self):
        # Owner change 8: Plans and Credits each have their own side-nav page.
        self.assertIn("plans", app.PAGE_IDS)
        self.assertIn("credits", app.PAGE_IDS)
        self.assertIn("Plans", [p[1] for p in app.PAGES])
        self.assertIn("Credits", [p[1] for p in app.PAGES])
        self.assertEqual(set(app.PAGE_GROUP), set(app.PAGE_IDS))
        self.assertEqual(app.PAGE_GROUP["plans"], app.PAGE_GROUP["license"])
        self.assertEqual(app.PAGE_ALIASES, {})
        self.assertEqual(app.PLANS_HEADING, "Plans")

    def test_the_license_page_no_longer_holds_the_plans_or_credits(self):
        body = self.src.split("    def _build_license(self, col):", 1)[1].split("\n    def ", 1)[0]
        for part in ("self.lic_slot = Slot(self.lic_box)", "self.lic_more_slot = Slot(self.lic_more_box)"):
            self.assertIn(part, body)
        self.assertNotIn("self._build_plans(col)", body)         # built as its own page, not here
        # The plans and the credits pages are built on their own columns.
        self.assertEqual(self.src.count("self._build_plans("), 1)
        self.assertEqual(self.src.count("self._build_credits("), 1)
        self.assertIn('self._build_plans(self.columns["plans"])', self.src)
        self.assertIn('self._build_credits(self.columns["credits"])', self.src)
        plans = self.src.split("    def _build_plans(self, col):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('self.page_head(col, "Plans"', plans)
        self.assertIn('self.plans_head = mk_label(PLANS_HEADING, "section")', plans)

    def test_the_separate_button_and_the_older_second_way_are_gone(self):
        for old in ('"Change plan"', '"See all plans"', '"Buy or upgrade"', "plans_button",
                    'self.show_page("plans")', 'eps.get("buy_url"))'):
            self.assertNotIn(old, self.src, old)
        for sc in app.SCENARIOS:
            self.assertNotIn("plans_button", app.license_view(snap_for(sc)), sc)

    def test_what_the_cards_do_not_cover_is_still_there(self):
        body = self.src.split("    def _render_license(self):", 1)[1].split("\n    def _disconnect_cloud", 1)[0]
        self.assertIn('self.button("Enter a license key", "secondary", self._activate_key', body)
        # Credits moved to its own page (owner change 8): Buy credits is drawn there now.
        self.assertNotIn('"Buy credits"', body)
        credits = self.src.split("    def _render_credits(self):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('self._open_site("credits", url,', credits)
        # Outlined: the one filled button of the page is a plan's (or the way to the website).
        self.assertIn('self.button("Connect", "secondary"', body)
        self.assertNotIn('"primary"', body)
        self.assertIn('self.button("Disconnect", "secondary", self._disconnect_cloud', body)
        # "Enter a license key" stands beside the name of the edition: seen without scrolling.
        self.assertLess(body.index('"Enter a license key"'), body.index("card.pack_start(head"))

    def test_plans_can_still_be_asked_for_when_the_app_starts(self):
        # Owner change 8: Plans is a real page now, so "--page plans" opens it directly; there is
        # no scroll-to-plans reveal on the License page any more.
        for sc in ("student", "security", "enterprise", "expired"):
            o = app.parse_args(["--page", "plans", "--demo", sc])
            self.assertEqual((o.page, o.demo), ("plans", sc))
        self.assertIn('self.page = PAGE_ALIASES.get(opts.page, opts.page) or "ai"', self.src)
        self.assertNotIn("_plans_reveal", self.src)
        self.assertNotIn("_show_plans", self.src)
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            app.parse_args(["--page", "prices"])

    def test_plans_can_be_asked_for_in_a_window_that_is_already_open(self):
        """"spectranox-settings --page plans" is the command the AI and the terminal help give. A
        second start hands the word to show_page() of the open window, which now opens the Plans
        page directly."""
        main = self.src.split("    def on_command_line(application, cmdline):", 1)[1]
        self.assertRegex(main, r"if o\.page:\s+w\.show_page\(o\.page\)")
        body = self.src.split("    def show_page(self, pid, from_sidebar=False):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn("if pid not in PAGE_IDS:", body)
        self.assertIn("self._page_shown(pid)", body)

    def test_the_column_of_the_plans_page_is_wide_enough_for_three_cards(self):
        self.assertGreaterEqual(app.PAGE_WIDTH["plans"], 840)
        self.assertEqual(app.PAGE_WIDTH_DEFAULT, 700)
        self.assertIn("PAGE_WIDTH.get(pid, PAGE_WIDTH_DEFAULT)", self.src)
        self.assertNotIn("self.px(700)", self.src)

    def test_the_facts_of_the_license_stand_one_below_another(self):
        """Owner's layout: each fact on its own line, a single column."""
        body = self.src.split("    def _render_license(self):", 1)[1].split("\n    def _disconnect_cloud", 1)[0]
        # one column that takes the whole card: the lines reach its right edge
        self.assertIn("grid.set_column_homogeneous(True)", body)
        self.assertIn("grid.set_hexpand(True)", body)
        self.assertNotIn("n % 2", body)
        self.assertIn("grid.attach(sep, 0, n * 2, 1, 1)", body)     # a hair line above each fact
        self.assertIn("0, n * 2 + 1, 1, 1)", body)                  # the fact itself, one column
        self.assertEqual(app.LICENSE_LONG_ROWS, ("Reason",))        # a held-back reason still gets its own line
        rows = [r[0] for r in app.license_view(snap_for("suspended"))["rows"]]
        self.assertEqual(rows, ["License", "Device ID", "Expires", "Devices allowed", "Plan", "Reason"])

    def test_the_style_of_the_cards(self):
        css = app.settings_css(1.0)
        for rule in (".spx-settings .card.plan ", ".spx-settings .card.plan.current ",
                     ".spx-settings .card.plan.best ", ".spx-settings .plan-price ", ".spx-settings .plan-name ",
                     ".spx-settings .plan-line ", ".spx-settings .plan-line.limit ", ".spx-settings .plan-dot ",
                     ".spx-settings .plan-check ", ".spx-settings label.plan-ended ", ".spx-settings .chip.best ",
                     ".spx-settings .chip.ended "):
            self.assertTrue(rule in css, rule)
        self.assertEqual(app.ACCENT, "#1d8fff")                 # the blue of the wordmark
        best = css.split(".spx-settings .card.plan.best {", 1)[1].split("}", 1)[0]
        self.assertIn(f"border: 2px solid {app.ACCENT}", best)
        self.assertIn("background-color: rgba(29,143,255,", best)   # the main choice is tinted too
        # A limit is drawn in the soft colour, a gain in the green one.
        self.assertTrue(f".spx-settings .plan-dot {{ color: {app.SOFT}; }}" in css)
        self.assertTrue(f".spx-settings .plan-check {{ color: {app.GOOD}; }}" in css)
        self.assertTrue(f".spx-settings label.plan-ended {{ color: {app.WARN}; }}" in css)
        for block in css.split("}"):
            if "{" in block:
                for sel in block.split("{")[0].split(","):
                    if sel.strip():
                        self.assertTrue(sel.strip().startswith(".spx-settings"), sel)


# =============================================================================
# 2. Every sentence and button of the page is plain
# =============================================================================

class EveryTextOfThePlansIsPlain(unittest.TestCase):
    def test_the_sentences(self):
        said = list(app.PLANS_SENTENCES.values()) + list(app.PLAN_NOW_ENDED.values()) + [
            app.MSG_PLANS, app.MSG_PLANS_OLD, app.MSG_PLANS_OPENED, app.MSG_PLANS_NO_BROWSER, app.MSG_PLANS_WHERE,
            app.PLAN_NOW_NONE, app.PLAN_NOW_NOT_ACTIVE, app.PLAN_ENDED_CHOOSE]
        self.assertEqual(set(app.PLANS_SENTENCES), {"offline", "server_problem", "not_available"})
        self.assertEqual(set(app.PLAN_NOW_ENDED), set(app.PLAN_ENDED_STATUSES))
        for s in said:
            assert_plain(s, sentence=True, where=s)
            self.assertNotIn(" - ", s)
            self.assertNotIn("\u2014", s)
            self.assertNotIn("\u2013", s)
            self.assertNotIn("licence", s.lower())

    def test_the_short_texts(self):
        short = list(app.PLAN_BUTTONS.values()) + list(app.PLAN_CHIPS.values()) + [
            app.PLANS_SITE_BUTTON, app.MSG_PLANS_LOADING, app.MSG_PLANS_CHECKING, app.PLANS_HEADING, "Refresh"]
        for s in short:
            assert_plain(s, where=s)
        self.assertEqual(app.PLAN_BUTTONS, {"current": "Your plan", "upgrade": "Upgrade", "downgrade": "Downgrade",
                                            "get": "Get this plan", "renew": "Renew"})
        self.assertEqual(app.PLAN_CHIPS, {"current": "Your plan", "renew": "Your plan until now",
                                          "best": "Recommended"})
        self.assertEqual(app.PLANS_SITE_BUTTON, "Open the plans page on the website")

    @unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
    def test_the_buttons_are_the_buttons_of_the_shared_library(self):
        self.assertEqual(app.PLAN_BUTTONS, load_library().BUTTONS)
        self.assertEqual(app.PLAN_LINE_KINDS, load_library().LINE_KINDS)

    def test_the_texts_the_page_writes_itself_are_in_the_source(self):
        src = APP_PATH.read_text(encoding="utf-8")
        for text in ('"Refresh"', '"Recommended"', '"Your plan"', '"Your plan until now"'):
            self.assertIn(text, src, text)
        head = re.search(r'self\.page_head\(col, "Plans", "([^"]+)"\)', src)
        self.assertIsNotNone(head)
        assert_plain(head.group(1), sentence=True)
        self.assertIn("plans and their prices", head.group(1))

    def test_everything_the_stand_in_shows_in_every_scenario(self):
        for sc in app.SCENARIOS:
            pv = view_for(sc)
            self.assertEqual(pv["state"], "ready", sc)
            self.assertEqual(pv["heading"], "Plans")
            for text in texts_in({k: v for k, v in pv.items() if k != "site"}):
                if text and not text.startswith("https://"):
                    self.assertEqual(problems_in(text), [], f"{sc}: {text}")
            assert_plain(pv["now"], sentence=True, where=sc)
            if pv["ended"]:
                assert_plain(pv["ended"], sentence=True, where=sc)

    def test_every_state_the_plans_can_be_in_says_a_plain_sentence(self):
        snap = snap_for("student")
        for loaded in (None, {"ok": False, "code": "offline"}, {"ok": False, "code": "server_problem"},
                       {"ok": False, "code": "not_available"}, {"ok": False, "code": "something_new"},
                       {"ok": False}, {"ok": True, "code": "ok", "plans": []}, "nonsense", 7):
            pv = app.plans_view(snap, loaded, [])
            assert_plain(pv["note"], where=repr(loaded))
            self.assertTrue(pv["note"])


# =============================================================================
# 3. The view
# =============================================================================

class WhichButtonEachPlanGets(unittest.TestCase):
    def actions(self, scenario):
        return [(c["id"], c["action"], c["button"]) for c in view_for(scenario)["cards"]]

    def test_on_the_free_edition_the_two_others_are_upgrades(self):
        self.assertEqual(self.actions("student"), [("student", "current", "Your plan"),
                                                   ("security", "upgrade", "Upgrade"),
                                                   ("enterprise", "upgrade", "Upgrade")])

    def test_on_the_security_edition_one_is_lower_and_one_is_higher(self):
        self.assertEqual(self.actions("security"), [("student", "downgrade", "Downgrade"),
                                                    ("security", "current", "Your plan"),
                                                    ("enterprise", "upgrade", "Upgrade")])

    def test_on_the_ultimate_edition_the_two_others_are_downgrades(self):
        self.assertEqual(self.actions("enterprise"), [("student", "downgrade", "Downgrade"),
                                                      ("security", "downgrade", "Downgrade"),
                                                      ("enterprise", "current", "Your plan")])

    def test_without_a_license_the_free_plan_is_in_use_and_the_others_are_to_get(self):
        """Owner 2026-12-26: a computer that is on the free edition has nothing to start for free."""
        self.assertEqual([a for _i, a, _b in self.actions("unlicensed")], ["current", "get", "get"])
        pv = view_for("unlicensed")
        self.assertEqual((pv["now"], pv["ended"]), (f"This computer has {pv['cards'][0]['label']} now.", ""))
        self.assertEqual([c["enabled"] for c in pv["cards"]], [False, True, True])
        self.assertEqual([c["current"] for c in pv["cards"]], [True, False, False])
        self.assertEqual((pv["cards"][0]["button"], pv["cards"][0]["url"]), ("Your plan", ""))
        # One filled button, not three: the lowest plan that is sold (the library's choice).
        self.assertEqual([c["style"] for c in pv["cards"]], ["secondary", "primary", "secondary"])
        self.assertEqual([c["recommended"] for c in pv["cards"]], [False, True, False])
        self.assertEqual([c["chip"] for c in pv["cards"]], ["Your plan", "Recommended", ""])

    def test_how_the_app_knows_that_a_license_can_no_longer_be_used(self):
        self.assertEqual(app.PLAN_ENDED_STATUSES, ("expired", "revoked"))
        for status in app.BAD_STATUSES + ("active", "unlicensed"):
            snap = expired(status)
            want = (None, False, True) if status == "unlicensed" else \
                ("security", True, status not in ("expired", "revoked"))
            self.assertEqual(app.current_plan(snap), want, status)
        for bad in (None, 7, "", "Has Space", "x" * 60):
            snap = snap_for("security")
            snap["ent"]["edition"] = bad
            self.assertEqual(app.current_plan(snap), (None, False, True), bad)
        self.assertEqual(app.current_plan(None), (None, False, True))

    def test_a_license_that_has_run_out_or_was_taken_back_gets_renew(self):
        for status, now in (("expired", "The license of this computer has run out."),
                            ("revoked", "The license of this computer was taken back.")):
            demo = app.DemoBackend("security", now=NOW)
            snap = expired(status)
            pv = app.plans_view(snap, {"ok": True}, demo.plan_cards(list(app.DEMO_PLANS), snap))
            self.assertEqual([(c["id"], c["action"], c["button"]) for c in pv["cards"]],
                             [("student", "downgrade", "Downgrade"), ("security", "renew", "Renew"),
                              ("enterprise", "upgrade", "Upgrade")], status)
            mine = pv["cards"][1]
            # The plan to renew can be pressed, opens the page that sells it and is the main choice.
            self.assertEqual((mine["url"], mine["enabled"], mine["current"], mine["style"], mine["recommended"]),
                             (BUY + "security", True, True, "primary", True), status)
            self.assertEqual(mine["chip"], "Your plan until now")
            self.assertEqual([c["style"] for c in pv["cards"]], ["secondary", "primary", "secondary"])
            # The plain line above the cards.
            self.assertEqual(pv["now"], now)
            self.assertEqual(pv["ended"], "Press Renew to get Security Edition again, or choose another plan.")
            assert_plain(pv["ended"], sentence=True)

    def test_the_stand_in_has_a_scenario_of_a_license_that_has_run_out(self):
        self.assertIn("expired", app.SCENARIOS)
        snap = snap_for("expired")
        self.assertEqual((snap["ent"]["status"], snap["ent"]["edition"]), ("expired", "security"))
        self.assertEqual(app.license_view(snap)["pill"], {"text": "Expired", "kind": "error"})
        self.assertEqual(self.actions("expired"), [("student", "downgrade", "Downgrade"),
                                                   ("security", "renew", "Renew"),
                                                   ("enterprise", "upgrade", "Upgrade")])

    def test_an_ended_license_of_a_plan_that_is_no_longer_listed(self):
        snap = expired()
        snap["ent"]["edition"] = "oldplan"
        demo = app.DemoBackend("security", now=NOW)
        pv = app.plans_view(snap, {"ok": True}, demo.plan_cards(list(app.DEMO_PLANS), snap))
        self.assertEqual({c["action"] for c in pv["cards"]}, {"get"})
        self.assertEqual((pv["now"], pv["ended"]), ("The license of this computer has run out.",
                                                    "Choose a plan to use this computer with a license again."))
        # ... and while the plans cannot be shown there is no line about a button.
        self.assertEqual(app.plans_view(expired(), {"ok": False, "code": "offline"}, [])["ended"], "")

    def test_a_suspended_license_keeps_its_plan_and_says_so(self):
        pv = view_for("suspended")
        self.assertEqual([c["id"] for c in pv["cards"] if c["current"]], ["security"])
        self.assertEqual([c["button"] for c in pv["cards"]], ["Downgrade", "Your plan", "Upgrade"])
        # One line beside "Prices checked": a second line pushed the cards down.
        self.assertEqual(pv["now"], "This computer has Security Edition now. Its license is not active.")
        self.assertLessEqual(len("This computer has Ultimate Security Edition now. " + app.PLAN_NOW_NOT_ACTIVE), 76)
        self.assertEqual(pv["ended"], "")
        snap = expired("stale")
        pv = app.plans_view(snap, {"ok": True}, app.DemoBackend("security", now=NOW).plan_cards(
            list(app.DEMO_PLANS), snap))
        self.assertEqual([c["button"] for c in pv["cards"]], ["Downgrade", "Your plan", "Upgrade"])
        self.assertTrue(pv["now"].endswith(app.PLAN_NOW_NOT_ACTIVE))

    def test_the_line_above_the_cards_names_the_plan_of_this_computer(self):
        self.assertEqual(view_for("student")["now"], "This computer has Free Edition now.")
        self.assertEqual(view_for("security")["now"], "This computer has Security Edition now.")
        self.assertEqual(view_for("enterprise")["now"], "This computer has Ultimate Security Edition now.")

    def test_the_plan_of_this_computer_has_a_button_that_does_nothing(self):
        for sc in ("student", "security", "enterprise"):
            mine = [c for c in view_for(sc)["cards"] if c["current"]]
            self.assertEqual(len(mine), 1, sc)
            self.assertEqual((mine[0]["url"], mine[0]["enabled"], mine[0]["button"]), ("", False, "Your plan"))

    def test_the_nearest_step_up_is_the_one_the_eye_is_led_to(self):
        def led(sc):
            return [(c["id"], c["style"], c["chip"]) for c in view_for(sc)["cards"] if c["recommended"]]
        self.assertEqual(led("student"), [("security", "primary", "Recommended")])
        self.assertEqual(led("security"), [("enterprise", "primary", "Recommended")])
        self.assertEqual(led("enterprise"), [])
        styles = {c["id"]: c["style"] for c in view_for("student")["cards"]}
        self.assertEqual(styles, {"student": "secondary", "security": "primary", "enterprise": "secondary"})
        self.assertEqual({c["style"] for c in view_for("enterprise")["cards"]}, {"secondary"})
        self.assertEqual([c["chip"] for c in view_for("enterprise")["cards"]], ["", "", "Your plan"])

    def test_the_main_choice_is_the_one_the_library_names_and_no_other(self):
        """The card's "emphasis" decides: this window works nothing out by itself."""
        snap = snap_for("student")

        def styles(*cards):
            return [(c["style"], c["recommended"]) for c in app.plans_view(snap, {"ok": True}, list(cards))["cards"]]
        mine = card(id="student", action="current", url="")
        up, top = card(), card(id="enterprise", label="Ultimate")
        # no card is named: no filled button at all, although two say Upgrade
        self.assertEqual(styles(mine, up, top), [("secondary", False)] * 3)
        # the far one is named: that one, not the nearest
        self.assertEqual(styles(mine, up, dict(top, emphasis=True)),
                         [("secondary", False), ("secondary", False), ("primary", True)])
        # two are named: one filled button at most, the first
        self.assertEqual(styles(mine, dict(up, emphasis=True), dict(top, emphasis=True)),
                         [("secondary", False), ("primary", True), ("secondary", False)])
        # only True counts
        for odd in (1, "yes", "True", None, [True]):
            self.assertEqual(styles(mine, dict(up, emphasis=odd), top), [("secondary", False)] * 3, odd)
        # a step down and the plan in use are never the main choice, whatever the card says
        down = card(id="student", action="downgrade", emphasis=True, url=SITE)
        self.assertEqual(styles(down), [("secondary", False)])
        self.assertEqual(styles(dict(mine, emphasis=True)), [("secondary", False)])
        src = APP_PATH.read_text(encoding="utf-8")
        body = src.split("def plans_view(snap, loaded, cards=None, stale=False):", 1)[1].split("\ndef ", 1)[0]
        self.assertNotIn("nearest", body)
        self.assertIn('"recommended": card.get("emphasis") is True', src)

    def test_a_plan_for_sale_opens_its_own_page_and_the_free_plan_the_plans_page(self):
        urls = {c["id"]: c["url"] for c in view_for("security")["cards"]}
        self.assertEqual(urls, {"student": SITE, "security": "", "enterprise": BUY + "enterprise"})
        urls = {c["id"]: c["url"] for c in view_for("unlicensed")["cards"]}
        self.assertEqual(urls, {"student": "", "security": BUY + "security", "enterprise": BUY + "enterprise"})

    def test_names_prices_and_lines_are_the_ones_that_were_loaded(self):
        cards = {c["id"]: c for c in view_for("student")["cards"]}
        self.assertEqual((cards["student"]["label"], cards["student"]["price"], cards["student"]["per"]),
                         ("Free Edition", "Free", ""))
        self.assertEqual((cards["security"]["price"], cards["security"]["per"]), (RUPEE + "7,499", "a year"))
        self.assertEqual((cards["enterprise"]["price"], cards["enterprise"]["per"]), (RUPEE + "16,499", "a year"))
        self.assertEqual([x["text"] for x in cards["security"]["lines"]],
                         ["2 computers", "On-device AI up to 32B", "Online AI, 1M tokens a month",
                          "Scan your own websites, up to 10 a month"])

    def test_a_changed_price_and_a_changed_name_show_as_they_are_loaded(self):
        snap = snap_for("student")
        plans = [dict(p) for p in app.DEMO_PLANS]
        plans[1].update(price_text=RUPEE + "5,999", per_text="for 6 months", label="Pro Edition")
        plans[2].update(price_text=RUPEE + "1,20,000.50")
        pv = app.plans_view(snap, {"ok": True}, app.stand_in_cards(plans, "student", snap["endpoints"], True))
        cards = {c["id"]: c for c in pv["cards"]}
        self.assertEqual((cards["security"]["label"], cards["security"]["price"], cards["security"]["per"]),
                         ("Pro Edition", RUPEE + "5,999", "for 6 months"))
        self.assertEqual(cards["enterprise"]["price"], RUPEE + "1,20,000.50")

    def test_a_fourth_plan_gets_a_card_too(self):
        snap = snap_for("security")
        plans = [dict(p) for p in app.DEMO_PLANS] + [
            {"id": "team", "label": "Team Edition", "rank": 4, "free": False, "for_sale": False,
             "price_text": "Price on request", "per_text": "", "lines": []}]
        pv = app.plans_view(snap, {"ok": True}, app.stand_in_cards(plans, "security", snap["endpoints"], True))
        team = pv["cards"][3]
        self.assertEqual((team["id"], team["action"], team["price"], team["url"]),
                         ("team", "upgrade", "Price on request", SITE))
        self.assertEqual([c["id"] for c in pv["cards"] if c["recommended"]], ["enterprise"])
        many = [card(id=f"p{i}", action="get") for i in range(20)]
        self.assertEqual(len(app.plans_view(snap, {"ok": True}, many)["cards"]), app.PLANS_MOST)


class WhatThePageShowsWithoutPlans(unittest.TestCase):
    def test_loading(self):
        pv = app.plans_view(snap_for("student"), None, [])
        self.assertEqual((pv["state"], pv["note"], pv["cards"]), ("loading", "Loading the plans", []))

    def test_each_code_has_its_own_sentence_and_the_button_to_the_website(self):
        snap = snap_for("student")
        seen = set()
        for code in ("offline", "server_problem", "not_available"):
            pv = app.plans_view(snap, {"ok": False, "code": code, "reason": "HTTP Error 404: Not Found"}, [])
            self.assertEqual(pv["state"], "problem")
            self.assertEqual(pv["note"], app.PLANS_SENTENCES[code])
            self.assertEqual((pv["site"], pv["site_button"]), (SITE, "Open the plans page on the website"))
            self.assertNotIn("404", pv["note"])
            seen.add(pv["note"])
        self.assertEqual(len(seen), 3)

    def test_the_text_that_comes_with_a_failure_is_never_shown(self):
        snap = snap_for("student")
        for raw in HOSTILE:
            pv = app.plans_view(snap, {"ok": False, "code": raw, "reason": raw, "error": raw}, [])
            self.assertEqual(pv["note"], app.MSG_PLANS, raw)
            for text in texts_in(pv):
                for mark in HOSTILE_MARKS:
                    self.assertNotIn(mark, text, raw)

    def test_an_answer_without_one_plan_that_can_be_shown_is_not_available(self):
        pv = app.plans_view(snap_for("student"), {"ok": True, "code": "ok"}, [{"id": "BAD ID"}, "x", None])
        self.assertEqual((pv["state"], pv["note"]), ("problem", app.PLANS_SENTENCES["not_available"]))

    def test_the_last_plans_stay_with_a_note_when_a_later_check_fails(self):
        snap = snap_for("student")
        cards = app.stand_in_cards(list(app.DEMO_PLANS), "student", snap["endpoints"], True)
        pv = app.plans_view(snap, {"ok": False, "code": "offline"}, cards, stale=True)
        self.assertEqual((pv["state"], len(pv["cards"]), pv["note"]), ("ready", 3, app.MSG_PLANS_OLD))
        self.assertEqual(app.plans_view(snap, {"ok": True}, cards)["note"], "")

    def test_the_time_of_the_check(self):
        self.assertEqual(app.plans_checked_text({"ok": True, "fetched": NOW}, NOW), "Prices checked just now")
        self.assertEqual(app.plans_checked_text({"ok": True, "fetched": NOW - 300}, NOW),
                         "Prices checked 5 minutes ago")
        for bad in (None, {}, {"ok": False, "fetched": NOW}, {"ok": True}, {"ok": True, "fetched": "soon"},
                    {"ok": True, "fetched": True}, {"ok": True, "fetched": 0}):
            self.assertEqual(app.plans_checked_text(bad, NOW), "", bad)


class NamesAndLinesAreShownAsTheLibrarySendsThem(unittest.TestCase):
    """Seen on 24 December 2026: the name 'Security Edition: 50% off!' was replaced by the
    built-in name, a new plan was shown as 'Plan', and ordinary lines were left out, because
    this window looked at the library's cleaned texts a second time."""

    NAMES = ("Security Edition: 50% off!", "Ultimate #1 Edition", "Team / Classroom (new)", "Pro",
             "Edition 2027 (yearly)", "Students' plan", "A plan with a rather long name, up to sixty letters")
    LINES = ("Course certificate included", "Works with Python and JSON tools", "DNS and SSL checks",
             "Kali tools included", "Alkaline battery saver", "File not found help desk",
             "Scan timeout raised to 10 minutes", "Priority support", "24/7 help: chat, phone",
             "50% more tokens!", "Up to 3 users (5 with add-on)")

    def test_every_name_is_shown_as_it_was_sent(self):
        for name in self.NAMES:
            for pid in ("security", "enterprise", "team", "student"):
                v = app.plan_card_view(card(id=pid, label=name))
                self.assertEqual(v["label"], name, (pid, name))

    def test_every_line_is_shown_as_it_was_sent_and_in_its_order(self):
        lines = [{"kind": "more", "text": t} for t in self.LINES]
        v = app.plan_card_view(card(lines=lines))
        self.assertEqual([x["text"] for x in v["lines"]], list(self.LINES))

    def test_the_line_above_the_cards_uses_the_name_that_was_sent(self):
        snap = snap_for("security")
        cards = [card(id="security", label="Security Edition: 50% off!", action="current", url="")]
        self.assertEqual(app.plans_view(snap, {"ok": True}, cards)["now"],
                         "This computer has Security Edition: 50% off! now.")

    def test_the_view_does_not_send_the_texts_of_the_library_through_its_own_checks(self):
        src = APP_PATH.read_text(encoding="utf-8")
        body = src.split("def plan_card_view(card, site=\"\"):", 1)[1].split("\ndef ", 1)[0]
        code = "\n".join(line.split("#")[0] for line in body.split('"""', 2)[2].splitlines())
        for check in ("plain_label(", "shown(", "looks_internal(", "EDITIONS"):
            self.assertNotIn(check, code, check)
        self.assertIn('"label": label', code)
        self.assertIn('"text": line["text"]', code)

    @unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
    def test_with_the_real_library_the_page_shows_exactly_what_the_library_gives(self):
        lib = load_library()
        eps = {"plans_url": SITE, "buy_page": BUY, "plans_api": "https://spectranox.in/api/x"}
        raw = [{"id": "student", "label": "Free Edition", "rank": 1, "free": True, "for_sale": False,
                "lines": [{"kind": "offline", "text": "Works on your computer only, no online AI"}]},
               {"id": "security", "label": "Security Edition: 50% off!", "rank": 2, "price_paise": 374900,
                "for_sale": True, "months": 12, "lines": [{"kind": "more", "text": t} for t in self.LINES]},
               {"id": "enterprise", "label": "Ultimate #1 Edition", "rank": 3, "price_paise": 1649900,
                "for_sale": True, "months": 12, "lines": []},
               {"id": "team", "label": "Team / Classroom (new)", "rank": 4, "price_paise": 4999900,
                "for_sale": True, "months": 12, "lines": [{"kind": "computers", "text": "30 computers"}]}]
        plans = lib.read_plans(raw)
        self.assertEqual(len(plans), 4)
        cards = lib.cards(plans, "student", eps, True)
        snap = snap_for("student")
        pv = app.plans_view(snap, {"ok": True, "code": "ok", "plans": plans, "fetched": NOW}, cards)
        self.assertEqual([c["label"] for c in pv["cards"]], [c["label"] for c in cards])
        self.assertEqual([[x["text"] for x in c["lines"]] for c in pv["cards"]],
                         [[x["text"] for x in c["lines"]] for c in cards])
        self.assertEqual([[x["kind"] for x in c["lines"]] for c in pv["cards"]],
                         [[x["kind"] for x in c["lines"]] for c in cards])
        self.assertEqual([c["button"] for c in pv["cards"]], [c["button"] for c in cards])
        self.assertEqual([c["recommended"] for c in pv["cards"]], [c["emphasis"] for c in cards])
        # and the library handed these on (it is the one that cleans them)
        labels = [c["label"] for c in pv["cards"]]
        for name in ("Security Edition: 50% off!", "Ultimate #1 Edition", "Team / Classroom (new)"):
            self.assertIn(name, labels)
        self.assertNotIn("Plan", labels)
        shown = [x["text"] for x in pv["cards"][1]["lines"]]
        for line in self.LINES[:8]:
            self.assertIn(line, shown)

    def test_a_card_without_a_name_is_not_a_card(self):
        for bad in ("", "   ", None, 7, ["Security"]):
            self.assertIsNone(app.plan_card_view(card(label=bad)), bad)

    def test_a_line_that_names_a_limit_is_marked_as_one(self):
        """Kind "offline" (the Free plan's "no online AI") gets a neutral dot, not a check mark."""
        v = app.plan_card_view(card(lines=[{"kind": k, "text": f"Line {n}"}
                                            for n, k in enumerate(app.PLAN_LINE_KINDS)]))
        self.assertEqual([(x["kind"], x["limit"]) for x in v["lines"]],
                         [("computers", False), ("model", False), ("online", False), ("offline", True),
                          ("scan", False), ("more", False)])
        self.assertEqual(app.PLAN_LIMIT_KINDS, ("offline",))
        free = view_for("student")["cards"][0]
        self.assertEqual([x["text"] for x in free["lines"] if x["limit"]],
                         ["Works on your computer only, no online AI"])
        src = APP_PATH.read_text(encoding="utf-8")
        self.assertIn('make_icon("dot" if line["limit"] else "check", self.px(16))', src)
        self.assertIn('"plan-dot" if line["limit"] else "plan-check"', src)


class WhatIsThisWindowsOwnIsStillChecked(unittest.TestCase):
    """A price, the words beside it, a button and an address are not names or lines of the
    website: this window writes or checks them itself."""

    def test_hostile_prices_buttons_actions_and_addresses(self):
        snap = snap_for("student")
        for raw in HOSTILE:
            cards = [card(id="student", action="current", button=raw, price_text=raw, per_text=raw, url=raw,
                          lines=[{"kind": raw, "text": "1 computer"}]),
                     card(action=raw, button=raw, price_text=raw, per_text=raw, emphasis=raw,
                          url="javascript:" + raw)]
            pv = app.plans_view(snap, {"ok": True, "code": raw, "reason": raw, "error": raw}, cards)
            self.assertEqual(len(pv["cards"]), 2, raw)
            for text in texts_in(pv):
                for mark in HOSTILE_MARKS:
                    self.assertNotIn(mark, text, raw)
            first, second = pv["cards"]
            self.assertEqual((first["button"], first["price"], first["per"], first["url"]),
                             ("Your plan", "Price on the website", "", ""))
            self.assertEqual(first["lines"], [{"kind": "more", "text": "1 computer", "limit": False}])
            self.assertEqual((second["action"], second["button"], second["url"], second["style"]),
                             ("get", "Get this plan", SITE, "secondary"))

    def test_a_price_is_a_price_or_it_is_not_shown(self):
        for good in ("Free", "Price on request", RUPEE + "7,499", RUPEE + "16,499", RUPEE + "999",
                     RUPEE + "1,20,000", RUPEE + "7,499.50"):
            self.assertEqual(app.plan_card_view(card(price_text=good))["price"], good)
        for bad in ("", None, 7499, "$10", "7499", RUPEE, RUPEE + "7,499 today only!", "Free!!!", "free",
                    RUPEE + "7,499\n" + RUPEE + "1", RUPEE + "9" * 40):
            self.assertEqual(app.plan_card_view(card(price_text=bad))["price"], "Price on the website", bad)

    def test_the_words_beside_a_price(self):
        for good in ("a year", "a month", "for 6 months", "for 24 months"):
            self.assertEqual(app.plan_card_view(card(per_text=good))["per"], good)
        for bad in ("", None, "forever", "a year, then more", "for 0 months", "for 600 months", 12):
            self.assertEqual(app.plan_card_view(card(per_text=bad))["per"], "", bad)
        self.assertEqual(app.plan_card_view(card(price_text="Free", per_text="a year"))["per"], "")

    def test_what_is_not_a_card_gives_no_card(self):
        for bad in (None, "card", 3, [], {}, {"id": None}, {"id": ""}, {"id": "Has Space"}, {"id": "x" * 60},
                    {"id": "../etc"}):
            self.assertIsNone(app.plan_card_view(bad), bad)

    def test_what_is_not_a_line_is_left_out_and_a_card_has_room_for_twelve(self):
        lines = [{"kind": "more", "text": f"Extra number {i}"} for i in range(40)]
        v = app.plan_card_view(card(lines=lines))
        self.assertEqual(len(v["lines"]), app.PLAN_LINES_MOST)
        self.assertEqual(app.PLAN_LINES_MOST, 12)                  # the library's own limit (MAX_LINES)
        v = app.plan_card_view(card(lines=[{"kind": "scan", "text": "Scan"}, {"text": "No kind"},
                                           {"kind": "more"}, "text", None, {"kind": "more", "text": ""},
                                           {"kind": "more", "text": 7}]))
        self.assertEqual(v["lines"], [{"kind": "scan", "text": "Scan", "limit": False},
                                      {"kind": "more", "text": "No kind", "limit": False}])
        self.assertEqual(app.plan_card_view(card(lines="nope"))["lines"], [])

    def test_only_one_card_can_be_the_plan_of_this_computer(self):
        snap = snap_for("student")
        cards = [card(id="student", action="current", url=""), card(id="security", action="current", url="")]
        pv = app.plans_view(snap, {"ok": True}, cards)
        self.assertEqual([c["current"] for c in pv["cards"]], [True, False])
        self.assertEqual((pv["cards"][1]["action"], pv["cards"][1]["url"], pv["cards"][1]["chip"]),
                         ("get", SITE, ""))
        # ... and none without a license on this computer.
        pv = app.plans_view(snap_for("unlicensed"), {"ok": True}, [card(id="student", action="current", url="")])
        self.assertEqual((pv["cards"][0]["current"], pv["cards"][0]["button"]), (False, "Get this plan"))

    def test_the_same_plan_is_not_shown_twice(self):
        pv = app.plans_view(snap_for("student"), {"ok": True}, [card(), card(label="Copy")])
        self.assertEqual([c["label"] for c in pv["cards"]], ["Security Edition"])

    def test_an_action_the_page_does_not_know_is_get(self):
        v = app.plan_card_view(card(action="delete everything", button="Delete"))
        self.assertEqual((v["action"], v["button"]), ("get", "Get this plan"))

    def test_the_button_is_this_windows_own_word_for_the_action(self):
        for action, text in app.PLAN_BUTTONS.items():
            v = app.plan_card_view(card(action=action, button="<b>Buy now</b>"))
            self.assertEqual((v["action"], v["button"]), (action, text))


class WhereTheBrowserMayBeSent(unittest.TestCase):
    def test_secure_web_addresses_and_this_computers_test_addresses(self):
        for good in (SITE, BUY + "security", "https://spectranox.in/a?b=1#c", "https://shop.spectranox.in:8443/x",
                     "http://127.0.0.1:8765/plans", "http://localhost/plans", "http://10.0.2.2:9000/buy/security"):
            self.assertEqual(app.web_address(good), good)

    def test_everything_else_is_refused(self):
        for bad in (None, 7, "", "spectranox.in", "http://spectranox.in/securityos/license",
                    "http://192.168.1.5/plans", "javascript:alert(1)", "file:///etc/passwd", "ftp://spectranox.in/x",
                    "https://", "https:///path", "https://user:pw@spectranox.in/", "https://spectranox.in@evil.com/",
                    "https://spectranox.in/a b", "https://spectranox.in/\nX", "https://spectranox.in/\u202e",
                    "https://spectranox.in/'x'", "https://spectranox.in/`id`", "https://-bad-.in/",
                    "http://127.0.0.1.evil.com/", "https://spectranox.in/" + "a" * 400, " https://spectranox.in/"):
            self.assertEqual(app.web_address(bad), "", bad)

    def test_a_card_with_a_refused_address_opens_the_plans_page_instead(self):
        for bad in ("javascript:alert(1)", "http://evil.example.com/pay", "", None):
            self.assertEqual(app.plan_card_view(card(url=bad), SITE)["url"], SITE, bad)
            v = app.plan_card_view(card(url=bad), "")
            self.assertEqual((v["url"], v["enabled"]), ("", False), bad)

    def test_the_plans_page_comes_from_the_addresses_of_the_os(self):
        self.assertEqual(app.plans_site({"plans_url": SITE, "buy_url": "https://other.example/"}), SITE)
        self.assertEqual(app.plans_site({"buy_url": SITE}), SITE)
        self.assertEqual(app.plans_site({"plans_url": "javascript:x", "upgrade_url": SITE}), SITE)
        for nothing in (None, {}, {"plans_url": "http://evil.example.com/"}, "x"):
            self.assertEqual(app.plans_site(nothing), "")
        pv = app.plans_view({"ent": {}, "endpoints": {}}, {"ok": False, "code": "offline"}, [])
        self.assertEqual(pv["site"], "")


# =============================================================================
# 4. The backends
# =============================================================================

class TheStandIn(unittest.TestCase):
    def test_it_shows_the_three_plans_without_a_server(self):
        demo = app.DemoBackend("student", now=NOW)
        with mock.patch("socket.socket", side_effect=AssertionError("the stand-in must not use the network")):
            got = demo.plans(demo.snapshot())
        self.assertEqual((got["ok"], got["code"], got["fetched"]), (True, "ok", NOW))
        self.assertEqual([p["id"] for p in got["plans"]], ["student", "security", "enterprise"])
        self.assertEqual([p["rank"] for p in got["plans"]], [1, 2, 3])
        got["plans"][0]["label"] = "changed"                       # a copy: the next answer is whole again
        self.assertEqual(demo.plans()["plans"][0]["label"], "Free Edition")

    def test_its_addresses_name_the_plans_page_and_the_buy_page(self):
        eps = snap_for("student")["endpoints"]
        self.assertEqual((eps["plans_url"], eps["buy_page"]), (SITE, BUY))

    def test_it_can_answer_like_a_website_that_is_not_there(self):
        demo = app.DemoBackend("student", now=NOW)
        for code in ("offline", "server_problem", "not_available"):
            with mock.patch.dict(os.environ, {app.PLANS_FORCE_ENV: code}):
                got = demo.plans(demo.snapshot())
                self.assertEqual((got["ok"], got["code"], got["plans"]), (False, code, []))
                pv = app.plans_view(demo.snapshot(), got, [])
                self.assertEqual((pv["state"], pv["note"]), ("problem", app.PLANS_SENTENCES[code]))
        with mock.patch.dict(os.environ, {app.PLANS_FORCE_ENV: "nonsense"}):
            self.assertTrue(demo.plans()["ok"])

    def test_the_stand_in_cards_follow_the_shared_rules(self):
        eps = {"plans_url": SITE, "buy_page": BUY}
        plans = list(app.DEMO_PLANS)
        got = app.stand_in_cards(plans, "security", eps, True)
        self.assertEqual([(c["action"], c["button"], c["current"], c["url"], c["emphasis"]) for c in got],
                         [("downgrade", "Downgrade", False, SITE, False), ("current", "Your plan", True, "", False),
                          ("upgrade", "Upgrade", False, BUY + "enterprise", True)])
        for current, licensed in ((None, True), ("unknown", True), ("security", False)):
            self.assertEqual({c["action"] for c in app.stand_in_cards(plans, current, eps, licensed)}, {"get"})
        got = app.stand_in_cards(plans, "security", eps, True, False)           # a license that ran out
        self.assertEqual([(c["action"], c["button"], c["current"], c["url"], c["emphasis"]) for c in got],
                         [("downgrade", "Downgrade", False, SITE, False),
                          ("renew", "Renew", True, BUY + "security", True),
                          ("upgrade", "Upgrade", False, BUY + "enterprise", False)])
        for c in got:
            self.assertEqual(set(c), {"id", "label", "price_text", "per_text", "lines", "current", "action",
                                      "button", "url", "free", "emphasis", "offer"})
            self.assertIsNone(c["offer"])                         # without the switch the stand-in has no offer

    @unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
    def test_the_stand_in_cards_are_the_cards_of_the_shared_library(self):
        lib = load_library()
        plans = [dict(p) for p in app.DEMO_PLANS]
        team = {"id": "team", "label": "Team Edition", "rank": 2, "free": False, "for_sale": False,
                "price_text": "Price on request", "per_text": "", "lines": []}
        for eps in ({"plans_url": SITE, "buy_page": BUY, "plans_api": "https://spectranox.in/api/x"},
                    {"plans_url": SITE, "buy_page": "https://spectranox.in"},         # no ending slash
                    {"plans_url": SITE, "buy_page": "https://spectranox.in/portal/buy"},
                    {"plans_url": SITE, "buy_page": "https://spectranox.in/buy/?x=1"},
                    {"plans_url": "http://127.0.0.1:8765/plans", "buy_page": "http://127.0.0.1:8765/buy/"},
                    {"plans_url": "javascript:x", "buy_page": "http://evil.example.com/"}, {}):
            for some in (plans, plans + [team], plans[1:], []):
                for current, licensed in (("student", True), ("security", True), ("enterprise", True),
                                          (None, False), ("security", False), ("unknown", True), ("team", True),
                                          (7, True)):
                    for usable in (True, False):
                        self.assertEqual(app.stand_in_cards(some, current, eps, licensed, usable),
                                         lib.cards(some, current, eps, licensed, usable),
                                         (eps, len(some), current, licensed, usable))
        # the id of a plan is one piece of the path, never a part of the host name
        odd = [dict(plans[1], id="fo")]
        self.assertEqual(app.stand_in_cards(odd, None, {"buy_page": "https://spectranox.in"}, False)[0]["url"],
                         "https://spectranox.in/fo")

    @unittest.skipUnless(LIB_PATH.is_file() and MOCK_PATH.is_file(), "the library or the stand-in website is not here")
    def test_the_stand_in_plans_are_the_plans_of_the_stand_in_website(self):
        """What the pictures show is what the library reads from mock-plans-server.py."""
        spec = importlib.util.spec_from_file_location("mock_plans_server_for_settings_test", str(MOCK_PATH))
        site = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(site)
        answer = site.default_answer()
        self.assertEqual(load_library().read_plans(answer["editions"]), [dict(p) for p in app.DEMO_PLANS])

    def test_the_stand_in_can_wait_for_an_answer_that_never_comes(self):
        demo = app.DemoBackend("student", now=NOW)
        done = threading.Event()
        with mock.patch.dict(os.environ, {app.PLANS_FORCE_ENV: "loading"}):
            worker = threading.Thread(target=lambda: (demo.plans(), done.set()), daemon=True)
            worker.start()
            self.assertFalse(done.wait(0.4))
        self.assertEqual(demo.plans_deadline_seconds(), 25.0)
        for given, used in (("1", 1.0), ("0.5", 0.5), ("0", 25.0), ("-3", 25.0), ("soon", 25.0), ("", 25.0),
                            ("100000", 25.0)):
            with mock.patch.dict(os.environ, {app.PLANS_DEADLINE_ENV: given}):
                self.assertEqual(demo.plans_deadline_seconds(), used, given)

    def test_the_base_backend_has_no_plans(self):
        b = app.Backend()
        self.assertEqual((b.plans()["ok"], b.plans()["code"], b.plan_cards([])), (False, "not_available", []))
        self.assertEqual(b.plans_refresh_seconds(), 60)
        self.assertEqual(b.plans_deadline_seconds(), 25.0)


def load_library():
    spec = importlib.util.spec_from_file_location("spectranox_plans_for_settings_test", str(LIB_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeLibrary:
    REFRESH_SECONDS = 60

    def __init__(self, answer=None, error=None):
        self.answer, self.error, self.fetched, self.carded = answer, error, [], []

    def fetch(self, *args, **kwargs):
        self.fetched.append((args, kwargs))
        if self.error is not None:
            raise self.error
        return self.answer

    @staticmethod
    def india_today():
        return datetime.date(2026, 12, 27)

    def cards(self, *args, **kwargs):
        self.carded.append((args, kwargs))
        if self.error is not None:
            raise self.error
        return app.stand_in_cards(args[0], args[1], {"plans_url": SITE, "buy_page": BUY}, args[3], args[4])


class Guard:
    def __init__(self):
        self.lines = []

    def detail_log(self, part, code, detail):
        self.lines.append((part, code, detail))


class TheLiveBackend(unittest.TestCase):
    def backend(self, lib, guard=None):
        return app.LiveBackend(mods={"spectranox_plans": lib, "spectranox_guard": guard or Guard(),
                                     "spectranox_control": None})

    def test_it_asks_the_library_and_hands_on_what_it_got(self):
        plans = [dict(p) for p in app.DEMO_PLANS]
        lib = FakeLibrary({"ok": True, "code": "ok", "reason": "", "plans": plans, "fetched": NOW})
        snap = snap_for("security")
        snap["endpoints"]["plans_api"] = "https://spectranox.in/api/security-os.php?editions=1"
        got = self.backend(lib).plans(snap)
        self.assertEqual((got["ok"], got["code"], got["plans"], got["fetched"]), (True, "ok", plans, NOW))
        # The request carries the addresses and nothing else: nothing about the computer or the license.
        self.assertEqual(lib.fetched, [((snap["endpoints"],), {})])

    def test_without_the_address_in_the_snapshot_the_library_reads_the_addresses_itself(self):
        lib = FakeLibrary({"ok": True, "code": "ok", "plans": [dict(app.DEMO_PLANS[0])], "fetched": NOW})
        b = self.backend(lib)
        b.plans(snap_for("student"))                     # the stand-in's addresses name no plans_api
        b.plans(None)
        self.assertEqual(lib.fetched, [((None,), {}), ((None,), {})])

    def test_the_cards_are_asked_for_with_the_plan_of_this_computer(self):
        lib = FakeLibrary()
        plans = [dict(p) for p in app.DEMO_PLANS]
        b = self.backend(lib)
        cards = b.plan_cards(plans, snap_for("security"))
        # with the day it is, so that an offer whose last day has passed leaves the page
        day = {"today": datetime.date(2026, 12, 27), "current_rank": 2}
        self.assertEqual(lib.carded[-1], ((plans, "security", None, True, True), day))
        self.assertEqual([c["action"] for c in cards], ["downgrade", "current", "upgrade"])
        b.plan_cards(plans, snap_for("unlicensed"))
        self.assertEqual(lib.carded[-1], ((plans, None, None, False, True), dict(day, current_rank=1)))
        # a license that has run out or was taken back: the library is told that it cannot be used
        for status in ("expired", "revoked"):
            cards = b.plan_cards(plans, expired(status))
            self.assertEqual(lib.carded[-1], ((plans, "security", None, True, False), day), status)
            self.assertEqual([c["action"] for c in cards], ["downgrade", "renew", "upgrade"])
        b.plan_cards(plans, snap_for("suspended"))
        self.assertEqual(lib.carded[-1], ((plans, "security", None, True, True), day))

    def test_the_last_moment_of_a_load_is_the_librarys(self):
        """2 x the timeout of its fetch (after which fetch is back whatever the website does), and
        a little more."""
        lib = FakeLibrary()
        b = self.backend(lib)
        self.assertEqual(b.plans_deadline_seconds(), 25.0)          # the fake names no timeout
        for given, used in ((4.0, 13.0), (10, 25.0), (30.0, 65.0), (0, 25.0), (-1, 25.0), (True, 25.0),
                            ("soon", 25.0), (None, 25.0), (500, 25.0)):
            lib.fetch = eval("lambda endpoints=None, timeout=GIVEN, opener=None: None", {"GIVEN": given})
            self.assertEqual(b.plans_deadline_seconds(), used, given)
        self.assertEqual(self.backend(None).plans_deadline_seconds(), 25.0)
        if LIB_PATH.is_file():
            self.assertEqual(self.backend(load_library()).plans_deadline_seconds(), 25.0)

    def test_a_failure_of_the_library_keeps_its_code_and_drops_its_text(self):
        for code in ("offline", "server_problem", "not_available"):
            lib = FakeLibrary({"ok": False, "code": code, "reason": "HTTP Error 404 at https://x.example/",
                               "plans": [{"id": "ghost"}], "fetched": NOW})
            got = self.backend(lib).plans(snap_for("student"))
            self.assertEqual((got["ok"], got["code"], got["plans"]), (False, code, []))
            self.assertNotIn("reason", got)
        lib = FakeLibrary({"ok": False, "code": "Traceback /etc/x", "plans": []})
        self.assertEqual(self.backend(lib).plans()["code"], "server_problem")
        lib = FakeLibrary({"ok": True, "code": "ok", "plans": []})
        self.assertEqual(self.backend(lib).plans()["ok"], False)

    def test_a_fault_inside_the_library_is_a_plain_code_and_the_detail_goes_to_the_log(self):
        guard = Guard()
        lib = FakeLibrary(error=KeyError("price_paise at /usr/local/lib/spectranox"))
        b = self.backend(lib, guard)
        got = b.plans(snap_for("student"))
        self.assertEqual(got, {"ok": False, "code": "server_problem", "plans": [], "fetched": 0})
        self.assertEqual(b.plan_cards([dict(app.DEMO_PLANS[0])], snap_for("student")), [])
        self.assertEqual([(part, code) for part, code, _d in guard.lines], [("settings", "plans")] * 2)
        self.assertIn("KeyError", guard.lines[0][2])
        pv = app.plans_view(snap_for("student"), got, [])
        self.assertEqual(pv["note"], app.MSG_PLANS)

    def test_without_the_library_the_page_says_not_available(self):
        b = self.backend(None)
        self.assertEqual((b.plans()["ok"], b.plans()["code"], b.plan_cards([{}])), (False, "not_available", []))
        self.assertEqual(b.plans_refresh_seconds(), 60)

    def test_how_often_the_page_asks_again_is_the_librarys_number(self):
        lib = FakeLibrary()
        b = self.backend(lib)
        self.assertEqual(b.plans_refresh_seconds(), 60)
        for given, used in ((30, 30), (1, 15), (0, 15), (-5, 15), (10 ** 6, 3600), ("often", 60), (None, 60),
                            (True, 60)):
            lib.REFRESH_SECONDS = given
            self.assertEqual(b.plans_refresh_seconds(), used, given)

    def test_the_stand_in_switch_does_nothing_to_the_real_backend(self):
        lib = FakeLibrary({"ok": True, "code": "ok", "plans": [dict(app.DEMO_PLANS[0])], "fetched": NOW})
        with mock.patch.dict(os.environ, {app.PLANS_FORCE_ENV: "offline"}):
            self.assertTrue(self.backend(lib).plans()["ok"])


# =============================================================================
# 5. The real library against a stand-in website on 127.0.0.1
# =============================================================================

def editions(security_paise=749900):
    def lines(*texts):
        kinds = ("computers", "model", "online" if "tokens" in texts[2] else "offline", "scan")
        return [{"kind": k, "text": t} for k, t in zip(kinds, texts)]
    return {"success": True, "enabled": True, "editions": [
        {"id": "student", "label": "Free Edition", "rank": 1, "max_devices": 1, "max_tier": "8b", "free": True,
         "price_paise": None, "for_sale": False, "months": 0, "extras": [], "plan": None,
         "lines": lines("1 computer", "On-device AI up to 8B", "Works on your computer only, no online AI",
                        "Scan our practice targets")},
        {"id": "security", "label": "Security Edition", "rank": 2, "max_devices": 2, "max_tier": "32b",
         "free": False, "price_paise": security_paise, "for_sale": True, "months": 12, "extras": [], "plan": None,
         "lines": lines("2 computers", "On-device AI up to 32B", "Online AI, 1M tokens a month",
                        "Scan your own websites, up to 10 a month")},
        {"id": "enterprise", "label": "Ultimate Security Edition", "rank": 3, "max_devices": 5, "max_tier": "92b",
         "free": False, "price_paise": 1649900, "for_sale": True, "months": 12, "extras": [], "plan": None,
         "lines": lines("5 computers", "On-device AI up to 92B", "Online AI, 10M tokens a month",
                        "Scan unlimited websites you may test")}]}


class _Website(http.server.BaseHTTPRequestHandler):
    def do_GET(self):                                                             # noqa: N802
        status, kind, body = self.server.answer
        self.server.seen.append((self.path, dict(self.headers)))
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
class TheRealLibraryAndAStandInWebsite(unittest.TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Website)
        self.server.seen = []
        self.serve(editions())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.lib = load_library()
        self.log = DetailLog(self, getattr(self.lib, "guard", None)) if hasattr(self.lib, "guard") else None
        port = self.server.server_address[1]
        self.eps = {"plans_api": f"http://127.0.0.1:{port}/api/security-os.php?editions=1",
                    "plans_url": SITE, "buy_page": BUY}
        self.guard = Guard()
        self.backend = app.LiveBackend(mods={"spectranox_plans": self.lib, "spectranox_guard": self.guard,
                                             "spectranox_control": None})
        # The library keeps its own details: here they go nowhere.
        patcher = mock.patch.object(self.lib, "_detail", lambda *_a, **_k: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def serve(self, body, status=200, kind="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        self.server.answer = (status, kind, raw)

    def snap(self, scenario):
        snap = snap_for(scenario)
        snap["endpoints"] = dict(self.eps)
        return snap

    def page(self, scenario="student"):
        snap = self.snap(scenario)
        loaded = self.backend.plans(snap)
        return loaded, app.plans_view(snap, loaded, self.backend.plan_cards(loaded["plans"], snap))

    def test_the_three_plans_of_the_website_are_shown_with_their_prices(self):
        loaded, pv = self.page("student")
        self.assertTrue(loaded["ok"])
        self.assertEqual([(c["label"], c["price"], c["per"], c["button"]) for c in pv["cards"]],
                         [("Free Edition", "Free", "", "Your plan"),
                          ("Security Edition", RUPEE + "7,499", "a year", "Upgrade"),
                          ("Ultimate Security Edition", RUPEE + "16,499", "a year", "Upgrade")])
        self.assertEqual([x["text"] for x in pv["cards"][1]["lines"]],
                         ["2 computers", "On-device AI up to 32B", "Online AI, 1M tokens a month",
                          "Scan your own websites, up to 10 a month"])
        self.assertEqual([c["url"] for c in pv["cards"]], ["", BUY + "security", BUY + "enterprise"])
        self.assertEqual(self.guard.lines, [])

    def test_what_the_real_library_gives_is_what_the_stand_in_shows(self):
        _loaded, pv = self.page("security")
        self.assertEqual(pv, view_for("security"))

    def test_a_price_changed_on_the_website_shows_at_the_next_load(self):
        _loaded, before = self.page("student")
        self.serve(editions(security_paise=599900))
        _loaded, after = self.page("student")
        self.assertEqual((before["cards"][1]["price"], after["cards"][1]["price"]),
                         (RUPEE + "7,499", RUPEE + "5,999"))

    def test_the_request_says_only_the_anonymous_id_of_this_computer(self):
        """The id the license check sends goes along as "device" (the website picks an offer made
        for this user with it). Nothing of what Settings knows is sent: no key, no name, no plan."""
        self.page("security")
        path, headers = self.server.seen[-1]
        start, _, device = path.partition("&device=")
        self.assertEqual(start, "/api/security-os.php?editions=1")
        self.assertEqual(device, self.lib.own_device())
        self.assertRegex(device, r"^[0-9a-f]{24}$")
        sent = (start + " " + json.dumps(headers)).lower()
        snap = snap_for("security")
        for secret in (snap["device_id"], "7c41d2a9e0b35f86c1d4a7e29b30f5c8", "cookie", "authorization",
                       "security edition"):
            self.assertNotIn(secret.lower(), sent)

    def test_a_website_that_is_not_uploaded_yet_gives_a_plain_sentence(self):
        self.serve(b"<!doctype html><html><body><h1>404 Not Found</h1></body></html>", 404, "text/html")
        loaded, pv = self.page()
        self.assertFalse(loaded["ok"])
        self.assertIn(loaded["code"], app.PLANS_SENTENCES)
        self.assertEqual((pv["state"], pv["note"]), ("problem", app.PLANS_SENTENCES[loaded["code"]]))
        assert_plain(pv["note"], sentence=True)
        for text in texts_in({k: v for k, v in pv.items() if k != "site"}):
            for mark in ("404", "Not Found", "html", "127.0.0.1", "security-os.php"):
                self.assertNotIn(mark, text)

    def test_a_web_page_where_the_plans_should_be_and_plans_switched_off(self):
        self.serve(b"<html>hello</html>", 200, "text/html")
        loaded, pv = self.page()
        self.assertEqual((loaded["code"], pv["note"]), ("server_problem", app.PLANS_SENTENCES["server_problem"]))
        self.serve({"success": True, "enabled": False, "editions": []})
        loaded, pv = self.page()
        self.assertEqual((loaded["code"], pv["note"]), ("not_available", app.PLANS_SENTENCES["not_available"]))

    def test_a_website_that_does_not_answer_is_offline(self):
        self.stop()
        self.addCleanup(lambda: None)
        self.stop = lambda: None
        loaded, pv = self.page()
        self.assertEqual((loaded["code"], pv["note"]), ("offline", app.PLANS_SENTENCES["offline"]))

    def test_markup_addresses_and_hidden_signs_of_a_website_do_not_reach_the_screen(self):
        """The library takes them out; the page shows what the library hands on."""
        body = editions()
        body["editions"][1]["lines"] = [{"kind": "more", "text": t} for t in HOSTILE[:11]] + \
            [{"kind": "more", "text": "2 computers"}]
        body["editions"][2]["label"] = "<b>Ultimate</b> https://evil.example.com"
        self.serve(body)
        loaded, pv = self.page()
        for text in texts_in({k: v for k, v in pv.items() if k != "site"}):
            if text.startswith("https://spectranox.in/"):            # the address of a button
                continue
            for mark in ("Traceback", "/etc/", "/usr/", "evil.example", "<b>", "<script", "https://", "x" * 121,
                         "\u202e", "\x07", "\n", "<", ">", "&"):
                self.assertNotIn(mark, text)
        self.assertIn("2 computers", [x["text"] for c in pv["cards"] for x in c["lines"]])
        self.assertIn("Free Edition", [c["label"] for c in pv["cards"]])
        # exactly the library's texts, nothing added and nothing taken away
        cards = self.lib.cards(loaded["plans"], "student", self.eps, True)
        self.assertEqual([(c["label"], [x["text"] for x in c["lines"]]) for c in pv["cards"]],
                         [(c["label"], [x["text"] for x in c["lines"]]) for c in cards])

    def test_a_website_that_changes_a_name_and_adds_a_line_is_shown_as_it_says(self):
        body = editions()
        body["editions"][1]["label"] = "Security Edition: 50% off!"
        body["editions"][1]["lines"].append({"kind": "more", "text": "Course certificate included"})
        body["editions"].append({"id": "team", "label": "Team / Classroom (new)", "rank": 4, "free": False,
                                 "price_paise": 4999900, "for_sale": True, "months": 12,
                                 "lines": [{"kind": "computers", "text": "30 computers"}]})
        self.serve(body)
        _loaded, pv = self.page()
        self.assertEqual([c["label"] for c in pv["cards"]],
                         ["Free Edition", "Security Edition: 50% off!", "Ultimate Security Edition",
                          "Team / Classroom (new)"])
        self.assertEqual(pv["cards"][1]["lines"][-1]["text"], "Course certificate included")
        self.assertEqual((pv["cards"][3]["price"], pv["cards"][3]["button"], pv["cards"][3]["url"]),
                         (RUPEE + "49,999", "Upgrade", BUY + "team"))

    def test_a_license_that_has_run_out_gets_renew_from_the_real_library(self):
        snap = expired()
        snap["endpoints"] = dict(self.eps)
        loaded = self.backend.plans(snap)
        pv = app.plans_view(snap, loaded, self.backend.plan_cards(loaded["plans"], snap))
        self.assertEqual([(c["button"], c["style"], c["url"]) for c in pv["cards"]],
                         [("Downgrade", "secondary", SITE), ("Renew", "primary", BUY + "security"),
                          ("Upgrade", "secondary", BUY + "enterprise")])
        self.assertEqual(pv["cards"][0]["lines"][2], {"kind": "offline", "limit": True,
                                                      "text": "Works on your computer only, no online AI"})


# =============================================================================
# 6. The window's actions, on a stand-in window (no display)
# =============================================================================

    # ---- an offer of the website
    def with_offer(self, offer, on=1):
        site = editions()
        site["editions"][on]["offer"] = offer
        self.serve(site)

    def test_an_offer_of_the_website_is_on_the_page(self):
        ends = datetime.date.today() + datetime.timedelta(days=3)
        self.with_offer(dict(OFFER, ends=ends.isoformat()))
        loaded, pv = self.page("student")
        self.assertTrue(loaded["ok"])
        o = pv["cards"][1]["offer"]
        said = f"Ends {ends.day} {app.PLAN_MONTHS[ends.month - 1]}"
        self.assertEqual((o["label"], o["price"], o["was"], o["save"], o["ends"]),
                         ("New Year offer", RUPEE + "4,999", RUPEE + "7,499", "Save " + RUPEE + "2,500", said))
        self.assertEqual(pv["offer_banner"], f"New Year offer: Security Edition for {RUPEE}4,999. {said}.")
        self.assertEqual([c["url"] for c in pv["cards"]], ["", BUY + "security?offer=ny2027", BUY + "enterprise"])
        self.assertEqual([c["price"] for c in pv["cards"]], ["Free", RUPEE + "7,499", RUPEE + "16,499"])
        self.assertEqual([c["button"] for c in pv["cards"]], ["Your plan", "Upgrade", "Upgrade"])

    def test_an_offer_that_cannot_be_believed_shows_the_normal_price_and_nothing_else(self):
        _loaded, plain = self.page("student")
        yesterday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        for what, offer in (("dearer", dict(OFFER, price_paise=999900, ends=None)),
                            ("ended", dict(OFFER, ends=yesterday)),
                            ("hostile name", dict(OFFER, ends=None, label="<b>Pay</b> at evil.example.com")),
                            ("no id", dict(OFFER, ends=None, id="")),
                            ("not an offer", "ny2027")):
            self.with_offer(offer)
            _loaded, pv = self.page("student")
            self.assertEqual(pv, plain, what)
            self.assertEqual(pv["offer_banner"], "", what)
        self.with_offer(dict(OFFER, ends=None, price_paise=1), on=0)        # on the free plan
        _loaded, pv = self.page("student")
        self.assertEqual(pv, plain)


class Status:
    def __init__(self):
        self.kind, self.text, self.history = "", "", []

    def set(self, kind, text):
        self.kind, self.text = kind, text
        self.history.append((kind, text))


class Plans(app.DemoBackend):
    """The stand-in backend, with the answers about the plans the test chooses."""

    def __init__(self, scenario="student"):
        super().__init__(scenario, now=NOW)
        self.answers, self.asked, self.details = [], 0, []

    def plans(self, snap=None):
        self.asked += 1
        if self.answers:
            a = self.answers.pop(0)
            if isinstance(a, BaseException):
                raise a
            return a
        return super().plans(snap)

    def _detail(self, code, detail):
        self.details.append((code, detail))


class Window:
    """A stand-in for SettingsWindow: the real methods, background work done at once."""

    for _name in ("_finish_bg", "_open_plans", "_plans_tick", "_load_plans", "_plans_overdue", "_on_plans",
                  "_plans_model", "_open_plan", "_open_site", "show_page", "_page_shown", "_banner_pressed",
                  "open_edition", "_open_waiting_plan", "_ask_messages"):
        locals()[_name] = getattr(app.SettingsWindow, _name)
    del _name

    def __init__(self, backend, page="plans", opens=True):
        self.backend, self.demo, self.page = backend, True, page
        self.snap = backend.snapshot()
        self.plans_loaded = self.plans_good = self._plans_timer = None
        self._plans_loading = self._plans_manual = False
        self._plans_run, self._plans_started, self._plans_waiting = 0, 0.0, set()
        self.plans_status = Status()
        self.rendered, self.opened, self.opens, self.held = [], [], opens, None
        self.stack = mock.Mock()
        self.integrity = 0
        self._site_busy, self.asked_website = False, 0
        self._plan_to_open, self._messages_asking, self.refreshed = "", False, 0

    def _ask_website(self):
        self.asked_website += 1

    def refresh(self):
        self.refreshed += 1

    def run_bg(self, fn, done=None):
        if self.held is not None:                      # a load that is still on its way
            self.held.append((fn, done))
            return
        try:
            res = (True, fn())
        except Exception as exc:                                                   # noqa: BLE001
            res = (False, exc)
        self._finish_bg(done, res)

    def _render_plans(self):
        self.rendered.append(self._plans_model())

    def open_url(self, url):
        self.opened.append(url)
        return self.opens

    def select_sidebar(self, _pid):
        pass

    def _start_integrity(self):
        self.integrity += 1


class TheWindowsActions(unittest.TestCase):
    def setUp(self):
        self.glib = mock.Mock()
        self.glib.timeout_add_seconds.return_value = 41
        patcher = mock.patch.object(app, "GLib", self.glib)
        patcher.start()
        self.addCleanup(patcher.stop)

    def window(self, scenario="student", **kw):
        self.backend = Plans(scenario)
        return Window(self.backend, **kw)

    def test_opening_the_plans_page_loads_the_plans_and_starts_the_minute_clock(self):
        w = self.window()
        w.show_page("plans")
        self.assertEqual(self.backend.asked, 1)
        self.assertEqual(len(w.rendered), 1)
        self.assertEqual([c["button"] for c in w.rendered[-1]["cards"]], ["Your plan", "Upgrade", "Upgrade"])
        self.assertEqual(w.rendered[-1]["checked"], "")     # owner change (2026-12-26): no "Prices checked" line
        self.glib.timeout_add_seconds.assert_called_once_with(60, w._plans_tick)
        self.assertEqual(w._plans_timer, 41)
        w.show_page("plans")                                     # opened again: asked again, one clock only
        self.assertEqual(self.backend.asked, 2)
        self.assertEqual(self.glib.timeout_add_seconds.call_count, 1)

    def test_other_pages_do_not_load_the_plans(self):
        w = self.window(page="ai")
        for pid in ("ai", "updates", "about", "protocols", "license", "credits"):
            w.show_page(pid)
        self.assertEqual((self.backend.asked, self.glib.timeout_add_seconds.call_count), (0, 0))

    def test_asked_for_the_plans_an_open_window_goes_to_the_plans_page(self):
        """What a second start of the app with "--page plans" does to the window that is open."""
        w = self.window(page="ai")
        w.show_page("ai")
        w.show_page(app.parse_args(["--page", "plans"]).page)
        self.assertEqual(w.page, "plans")                        # was: still "ai", nothing happened
        w.stack.set_visible_child_name.assert_called_with("plans")
        self.assertEqual(self.backend.asked, 1)                  # the plans are loaded
        self.assertEqual([c["button"] for c in w.rendered[-1]["cards"]], ["Your plan", "Upgrade", "Upgrade"])
        w.show_page("prices")                                    # a word that is no page: nothing happens
        self.assertEqual(w.page, "plans")

    def test_the_clock_asks_again_while_the_page_is_open_and_stops_when_it_is_left(self):
        w = self.window()
        w.show_page("plans")
        self.assertTrue(w._plans_tick())
        self.assertTrue(w._plans_tick())
        self.assertEqual(self.backend.asked, 3)
        w.page = "updates"
        self.assertFalse(w._plans_tick())
        self.assertEqual((self.backend.asked, w._plans_timer), (3, None))
        w.show_page("plans")                                   # back on the page: a new clock
        self.assertEqual(self.glib.timeout_add_seconds.call_count, 2)

    def test_the_clock_uses_the_number_of_the_backend(self):
        w = self.window()
        self.backend.plans_refresh_seconds = lambda: 30
        w.show_page("plans")
        self.glib.timeout_add_seconds.assert_called_once_with(30, w._plans_tick)

    def test_a_price_changed_on_the_website_shows_at_the_next_tick(self):
        w = self.window()
        w.show_page("plans")
        cheaper = [dict(p) for p in app.DEMO_PLANS]
        cheaper[1]["price_text"] = RUPEE + "5,999"
        self.backend.answers = [{"ok": True, "code": "ok", "plans": cheaper, "fetched": NOW}]
        w._plans_tick()
        self.assertEqual([r["cards"][1]["price"] for r in w.rendered], [RUPEE + "7,499", RUPEE + "5,999"])

    def test_nothing_is_loaded_before_the_settings_are_read(self):
        w = self.window()
        w.snap = None
        w._load_plans()
        w._load_plans(manual=True)
        self.assertEqual((self.backend.asked, w.plans_status.history), (0, []))

    def test_a_second_request_waits_for_the_first(self):
        w = self.window()
        w.held = []
        w._load_plans()
        w._load_plans()
        w._load_plans(manual=True)
        self.assertEqual(len(w.held), 1)
        self.assertEqual(w.plans_status.history, [("busy", app.MSG_PLANS_CHECKING)])
        fn, done = w.held.pop()
        w.held = None
        w._finish_bg(done, (True, fn()))
        self.assertEqual((self.backend.asked, len(w.rendered)), (1, 1))
        self.assertEqual(w.plans_status.history[-1], ("", ""))         # the busy line is taken away
        self.assertFalse(w._plans_loading)

    def test_refresh_says_that_it_is_checking(self):
        w = self.window()
        w._load_plans(manual=True)
        self.assertEqual(w.plans_status.history, [("busy", "Checking the plans and prices"), ("", "")])
        self.assertEqual(self.backend.asked, 1)
        src = APP_PATH.read_text(encoding="utf-8")
        self.assertIn('self.button("Refresh", "secondary", lambda: self._load_plans(manual=True)', src)

    def test_a_website_that_cannot_be_reached_shows_the_sentence_and_the_button(self):
        for code in ("offline", "server_problem", "not_available"):
            w = self.window()
            self.backend.answers = [{"ok": False, "code": code, "plans": [], "fetched": 0}]
            w.show_page("plans")
            pv = w.rendered[-1]
            self.assertEqual((pv["state"], pv["note"], pv["cards"], pv["checked"]),
                             ("problem", app.PLANS_SENTENCES[code], [], ""))
            self.assertEqual((pv["site"], pv["site_button"]), (SITE, "Open the plans page on the website"))

    def test_the_last_plans_stay_when_a_later_check_fails_and_come_fresh_again_after(self):
        w = self.window()
        w.show_page("plans")
        self.backend.answers = [{"ok": False, "code": "offline", "plans": [], "fetched": 0}]
        w._plans_tick()
        pv = w.rendered[-1]
        self.assertEqual((pv["state"], len(pv["cards"]), pv["note"]), ("ready", 3, app.MSG_PLANS_OLD))
        self.assertEqual(pv["checked"], "")       # owner change (2026-12-26): no "Prices checked" line
        w._plans_tick()
        self.assertEqual((w.rendered[-1]["note"], len(w.rendered[-1]["cards"])), ("", 3))

    def test_a_fault_while_loading_is_a_plain_sentence_and_the_detail_is_kept(self):
        w = self.window()
        self.backend.answers = [OSError(28, "No space left on device", "/var/lib/spectranox/plans.tmp")]
        w.show_page("plans")
        pv = w.rendered[-1]
        self.assertEqual((pv["state"], pv["note"]), ("problem", app.MSG_PLANS))
        self.assertEqual([c for c, _d in self.backend.details], ["plans"])
        self.assertIn("No space left", self.backend.details[0][1])
        for text in texts_in(pv):
            self.assertNotIn("No space", text)
            self.assertNotIn("/var/", text)
        self.backend.answers = ["not an answer"]
        w._plans_tick()
        self.assertEqual(w.rendered[-1]["note"], app.MSG_PLANS)

    def test_a_fault_while_making_the_cards_is_a_plain_sentence_too(self):
        w = self.window()
        self.backend.plan_cards = mock.Mock(side_effect=KeyError("rank"))
        w.show_page("plans")
        pv = w.rendered[-1]
        self.assertEqual((pv["state"], pv["note"]), ("problem", app.PLANS_SENTENCES["not_available"]))
        self.assertIn("KeyError", self.backend.details[-1][1])

    def test_the_cards_follow_a_license_that_changes_while_the_page_is_open(self):
        w = self.window("student")
        w.show_page("plans")
        w.snap = app.DemoBackend("enterprise", now=NOW).snapshot()      # a new key was activated
        pv = w._plans_model()
        self.assertEqual([c["button"] for c in pv["cards"]], ["Downgrade", "Downgrade", "Your plan"])
        self.assertEqual(self.backend.asked, 1)                          # without asking the website again
        w.snap = expired()                                               # ... and that license ran out
        pv = w._plans_model()
        self.assertEqual([c["button"] for c in pv["cards"]], ["Downgrade", "Renew", "Upgrade"])
        self.assertEqual(self.backend.asked, 1)

    def test_a_button_opens_the_website_in_the_browser(self):
        w = self.window()
        w.show_page("plans")
        upgrade = w.rendered[-1]["cards"][1]
        w._open_plan(upgrade["url"])
        self.assertEqual(w.opened, [BUY + "security"])
        self.assertEqual(w.plans_status.history[-1], ("good", app.MSG_PLANS_OPENED))
        w._open_plan(w.rendered[-1]["site"])
        self.assertEqual(w.opened[-1], SITE)

    def test_an_address_that_is_not_a_web_address_is_never_opened(self):
        w = self.window()
        for bad in ("", None, "javascript:alert(1)", "file:///etc/passwd", "http://evil.example.com/"):
            w._open_plan(bad)
        self.assertEqual(w.opened, [])
        self.assertEqual(w.plans_status.history[-1], ("error", app.MSG_PLANS_NO_BROWSER))

    def test_a_browser_that_does_not_start_is_said_plainly(self):
        w = self.window(opens=False)
        w._open_plan(SITE)
        self.assertEqual((w.opened, w.plans_status.history[-1]), ([SITE], ("error", app.MSG_PLANS_NO_BROWSER)))

    def test_the_first_snapshot_loads_the_plans_when_the_app_was_started_on_the_plans_page(self):
        src = APP_PATH.read_text(encoding="utf-8")
        body = src.split("    def _on_snapshot(self, ok, value):", 1)[1].split("\n    def ", 1)[0]
        # Both ways lead through _page_shown(): the first snapshot and a page that is chosen.
        self.assertRegex(body, r'self\.stack\.set_visible_child_name\(self\.page\)\s+self\._page_shown\(self\.page\)')
        body = src.split("    def show_page(self, pid, from_sidebar=False):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn("self._page_shown(pid)", body)
        body = src.split("    def _page_shown(self, pid):", 1)[1].split("\n    def ", 1)[0]
        self.assertRegex(body, r'if pid == "plans":\s+self\._open_plans\(\)')
        body = src.split("    def render(self):", 1)[1].split("\n    @staticmethod", 1)[0]
        self.assertIn("self._render_plans()", body)


class ALoadThatNeverComesBack(unittest.TestCase):
    """Seen on 24 December 2026: a website that answers very slowly held the load, the view
    stayed on "Loading the plans" and Refresh did nothing, because a new load waits for the one
    that is on its way. Now a load is given up at the backend's last moment."""

    def setUp(self):
        self.glib = mock.Mock()
        self.glib.timeout_add_seconds.return_value = 41
        patcher = mock.patch.object(app, "GLib", self.glib)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.backend = Plans("student")

    def stuck(self):
        w = Window(self.backend)
        w.held = []                                   # the answer never comes
        w.show_page("plans")
        return w

    def test_the_last_moment_is_asked_for_when_a_load_starts(self):
        w = self.stuck()
        self.assertEqual((len(w.held), w._plans_loading, w._plans_run, w.rendered), (1, True, 1, []))
        self.assertEqual(app.plans_view(w.snap, w.plans_loaded, [])["state"], "loading")
        self.glib.timeout_add.assert_called_once_with(25050, w._plans_overdue, 1)

    def test_at_the_last_moment_the_view_says_that_nothing_answered(self):
        w = self.stuck()
        self.assertFalse(w._plans_overdue(1))                      # the clock does not run again
        pv = w.rendered[-1]
        self.assertEqual((pv["state"], pv["note"]), ("problem", app.PLANS_SENTENCES["offline"]))
        self.assertEqual((pv["site"], pv["site_button"]), (SITE, "Open the plans page on the website"))
        self.assertFalse(w._plans_loading)
        self.assertEqual(w._plans_waiting, {1})
        self.assertEqual(self.backend.details[-1][0], "plans")
        for text in texts_in(pv):
            self.assertNotIn("given up", text)

    def test_a_later_refresh_and_the_minute_clock_ask_again(self):
        w = self.stuck()
        w._plans_overdue(1)
        w.held = None                                              # the website answers again
        w._load_plans(manual=True)
        self.assertEqual(self.backend.asked, 1)
        self.assertEqual((w.rendered[-1]["state"], len(w.rendered[-1]["cards"])), ("ready", 3))
        self.assertEqual(w.plans_status.history, [("busy", app.MSG_PLANS_CHECKING), ("", "")])
        self.assertTrue(w._plans_tick())
        self.assertEqual(self.backend.asked, 2)

    def test_what_the_given_up_load_brings_later_is_not_used(self):
        w = self.stuck()
        w._plans_overdue(1)
        fn, done = w.held.pop()
        w.held = None
        w._load_plans()                                            # load number 2: the three plans
        shown = len(w.rendered)
        w._finish_bg(done, (True, {"ok": False, "code": "server_problem", "plans": [], "fetched": 0}))
        self.assertEqual(len(w.rendered), shown)                   # nothing drawn again
        self.assertEqual(len(w._plans_model()["cards"]), 3)
        self.assertEqual(w._plans_waiting, set())                  # ... and it no longer counts as waiting

    def test_the_clock_of_an_earlier_load_does_not_end_a_later_one(self):
        w = self.stuck()
        w._plans_overdue(1)
        w._load_plans()                                            # number 2, also on its way
        self.assertEqual((w._plans_run, len(w.held)), (2, 2))
        w._plans_overdue(1)                                        # the old clock rings again
        self.assertTrue(w._plans_loading)
        w._plans_overdue(7)
        self.assertTrue(w._plans_loading)

    def test_without_the_clock_the_next_request_gives_the_old_load_up(self):
        """Refresh, or the minute clock, after the last moment has passed."""
        w = self.stuck()
        with mock.patch.object(app.time, "monotonic", return_value=w._plans_started + 24.0):
            w._load_plans(manual=True)
            self.assertEqual((len(w.held), w._plans_run), (1, 1))  # not yet: the first is still in time
        with mock.patch.object(app.time, "monotonic", return_value=w._plans_started + 25.5):
            w._load_plans(manual=True)
        self.assertEqual((len(w.held), w._plans_run, w._plans_loading), (2, 2, True))
        self.assertEqual(w.plans_status.history[-1], ("busy", app.MSG_PLANS_CHECKING))
        self.assertEqual(w.rendered[-1]["note"], app.PLANS_SENTENCES["offline"])

    def test_loads_that_never_come_back_do_not_pile_up(self):
        w = self.stuck()
        for run in (1, 2, 3):
            w._plans_overdue(run)
            w._load_plans()
        self.assertEqual((len(w.held), w._plans_waiting), (app.PLANS_WAITING_MOST, {1, 2, 3}))
        self.assertEqual(app.PLANS_WAITING_MOST, 3)
        self.assertFalse(w._plans_loading)                         # the fourth was answered at once
        self.assertEqual(w.rendered[-1]["note"], app.PLANS_SENTENCES["offline"])
        fn, done = w.held.pop(0)                                   # one of them comes back after all
        w._finish_bg(done, (True, fn()))
        self.assertEqual(w._plans_waiting, {2, 3})
        w._load_plans()
        self.assertEqual(len(w.held), 3)                           # room for one again

    def test_with_a_fetch_that_really_never_returns(self):
        """The real background thread and a stand-in library whose fetch waits for ever."""
        never, came = threading.Event(), threading.Event()
        self.addCleanup(never.set)
        lib = FakeLibrary({"ok": True, "code": "ok", "plans": [dict(p) for p in app.DEMO_PLANS], "fetched": NOW})
        answer = lib.fetch
        lib.fetch = lambda *_a, **_k: never.wait()
        live = app.LiveBackend(mods={"spectranox_plans": lib, "spectranox_guard": Guard(),
                                     "spectranox_control": None})

        class Threads(Window):
            run_bg = app.SettingsWindow.run_bg

            def _render_plans(self):
                super()._render_plans()
                came.set()

        self.glib.idle_add.side_effect = lambda fn, *args: fn(*args)
        w = Threads(self.backend)
        w.backend = live
        w.show_page("plans")
        self.assertFalse(came.wait(0.5))                           # nothing comes back
        self.assertEqual(app.plans_view(w.snap, w.plans_loaded, [])["state"], "loading")
        w._plans_overdue(w._plans_run)                             # the last moment
        self.assertEqual(w.rendered[-1]["note"], app.PLANS_SENTENCES["offline"])
        came.clear()
        lib.fetch = answer                                         # the website is back
        w._load_plans(manual=True)
        self.assertTrue(came.wait(10))
        self.assertEqual([c["button"] for c in w.rendered[-1]["cards"]], ["Your plan", "Upgrade", "Upgrade"])
        never.set()                                                # let the first thread end before the test does
        for _ in range(100):
            if not w._plans_waiting:
                break
            threading.Event().wait(0.05)
        self.assertEqual(w._plans_waiting, set())


class ThePlansDecideNothingAboutALicense(unittest.TestCase):
    def test_the_code_of_the_plans_asks_the_settings_service_for_the_plans_and_nothing_else(self):
        """The plans are a view: they show, and they open the website. (That the service asks the
        website is the contract of the banners: docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2.)"""
        src = APP_PATH.read_text(encoding="utf-8")
        page = src.split("    # ------------------------------------------------------------------ Plans page "
                         "(owner change 8)", 1)[1]
        page = page.split("    # ------------------------------------------------------------------ Updates page")[0]
        for part in ("def _build_plans", "def _load_plans", "def _plans_overdue", "def _render_plans",
                     "def _plan_card"):
            self.assertIn(part, page)
        live = src.split("    def _plans_of_service", 1)[1].split("    def plans_deadline_seconds")[0]
        self.assertEqual(re.findall(r'\bcall\("([^"]+)"', live), ["plans.get"])
        self.assertNotIn("plans.get", app.WRITE_OPS)
        for word in ("self.op(", "backend.call(", "license.activate", "cloud.link", "settings.set", "self.write("):
            self.assertNotIn(word, page, word)
        self.assertEqual(app.WRITE_OPS, frozenset((
            "settings.set", "settings.reset", "secrets.set", "cloud.link", "cloud.unlink", "models.download",
            "models.cancel", "models.remove", "models.use", "notices.ack", "license.activate", "update.apply",
            "feedback.send")))


# =============================================================================
# 6b. Offers: a lower price for a time, for everyone or for one user
# =============================================================================

DAY = datetime.date(2026, 12, 26)
OFFER = {"id": "ny2027", "label": "New Year offer", "price_paise": 499900, "ends": "2027-01-05", "scope": "all"}
BANNER = "New Year offer: Security Edition for " + RUPEE + "4,999. Ends 5 January."


def offer_card(**over):
    """The offer of a card as the shared library hands it on."""
    base = {"label": "New Year offer", "price_text": RUPEE + "4,999", "was_text": RUPEE + "7,499",
            "ends_text": "Ends 5 January", "save_text": "Save " + RUPEE + "2,500", "save_paise": 250000,
            "scope": "all", "banner": BANNER}
    base.update(over)
    return base


def offered(scope="all", scenario="student", now=None):
    """The view of the stand-in with its offer switched on."""
    demo = app.DemoBackend(scenario, now=NOW if now is None else now)
    with mock.patch.dict(os.environ, {app.PLANS_OFFER_ENV: scope}):
        snap = demo.snapshot()
        loaded = demo.plans(snap)
    return demo, loaded, app.plans_view(snap, loaded, demo.plan_cards(loaded["plans"], snap))


class AnOfferOnTheCard(unittest.TestCase):
    def test_the_view_of_a_card_with_an_offer(self):
        v = app.plan_card_view(card(offer=offer_card()))
        self.assertEqual(v["price"], RUPEE + "7,499")                      # the normal price stays the price
        self.assertEqual(v["offer"], {"label": "New Year offer", "price": RUPEE + "4,999", "was": RUPEE + "7,499",
                                      "ends": "Ends 5 January", "save": "Save " + RUPEE + "2,500", "saved": 250000,
                                      "scope": "all"})
        self.assertEqual(v["button"], "Upgrade")                           # the button keeps its wording
        self.assertIsNone(app.plan_card_view(card())["offer"])
        self.assertIsNone(app.plan_card_view(card(offer=None))["offer"])

    def test_an_offer_the_page_cannot_show_is_left_out_and_the_card_stays(self):
        bad = {
            "not a dict": "ny2027",
            "a price that is no price": offer_card(price_text="cheap"),
            "a price with markup": offer_card(price_text="<b>" + RUPEE + "4,999</b>"),
            "a lower price that is higher": offer_card(price_text=RUPEE + "9,999"),
            "the same price": offer_card(price_text=RUPEE + "7,499"),
            "a normal price that is not the card's": offer_card(was_text=RUPEE + "8,499"),
            "a saving that is not the difference": offer_card(save_text="Save " + RUPEE + "7,000"),
            "a saving in other words": offer_card(save_text="Free money"),
            "a last day in other words": offer_card(ends_text="Ends when we say"),
            "a last day that is not a text": offer_card(ends_text=None),
            "a name with markup": offer_card(label="<s>New Year</s>"),
            "a name with a hidden sign": offer_card(label="New\u202e Year"),
            "a name of two lines": offer_card(label="New\nYear"),
            "a name that is too long": offer_card(label="x" * 41),
            "no name": offer_card(label="  "),
            "a name that is not a text": offer_card(label=5),
            "for nobody known": offer_card(scope="partners"),
        }
        for what, offer in bad.items():
            v = app.plan_card_view(card(offer=offer))
            self.assertIsNotNone(v, what)
            self.assertIsNone(v["offer"], what)
            self.assertEqual((v["price"], v["per"], v["url"]), (RUPEE + "7,499", "a year", BUY + "security"), what)
        for text in HOSTILE:
            for field in ("price_text", "was_text", "ends_text", "save_text"):
                v = app.plan_card_view(card(offer=offer_card(**{field: text})))
                self.assertIsNone(v["offer"], (field, text))
        # a card whose own price is not a price, and a free card, have no offer
        self.assertIsNone(app.plan_card_view(card(price_text="Price on request", offer=offer_card()))["offer"])
        self.assertIsNone(app.plan_card_view(card(free=True, offer=offer_card()))["offer"])

    def test_an_offer_without_a_last_day_and_one_for_one_user(self):
        v = app.plan_card_view(card(offer=offer_card(ends_text="", scope="user")))
        self.assertEqual((v["offer"]["ends"], v["offer"]["scope"]), ("", "user"))
        pv = app.plans_view(snap_for("student"), {"ok": True, "code": "ok"}, [card(offer=offer_card(ends_text="",
                                                                                                    scope="user"))])
        self.assertEqual(pv["offer_banner"], "New Year offer: Security Edition for " + RUPEE + "4,999. "
                                             "This offer is only for you.")
        self.assertEqual(app.plan_card_view(card(offer=offer_card(ends_text="Ends 1 December 2027")))["offer"]["ends"],
                         "Ends 1 December 2027")

    def test_one_strip_names_the_offer_that_saves_the_most(self):
        ult = card(id="enterprise", label="Ultimate Security Edition", price_text=RUPEE + "16,499",
                   url=BUY + "enterprise",
                   offer=offer_card(price_text=RUPEE + "11,999", was_text=RUPEE + "16,499",
                                    save_text="Save " + RUPEE + "4,500", save_paise=1))     # the number is not trusted
        pv = app.plans_view(snap_for("student"), {"ok": True, "code": "ok"}, [card(offer=offer_card()), ult])
        self.assertEqual(pv["offer_banner"],
                         "New Year offer: Ultimate Security Edition for " + RUPEE + "11,999. Ends 5 January.")
        assert_plain(pv["offer_banner"], sentence=True)
        pv = app.plans_view(snap_for("student"), {"ok": True, "code": "ok"}, [card(offer=offer_card())])
        self.assertEqual(pv["offer_banner"], BANNER)
        self.assertEqual(app.plans_view(snap_for("student"), {"ok": True, "code": "ok"}, [card()])["offer_banner"], "")
        for sc in app.SCENARIOS:                                           # the stand-in as it always was: no offer
            pv = view_for(sc)
            self.assertEqual(pv["offer_banner"], "", sc)
            self.assertEqual([c["offer"] for c in pv["cards"]], [None] * len(pv["cards"]), sc)

    def test_the_style_of_an_offer(self):
        css = app.settings_css(1.0)
        for rule in (".spx-settings .plan-price.offer ", ".spx-settings .plan-was ", ".spx-settings .plan-save ",
                     ".spx-settings .plan-ends ", ".spx-settings .chip.offer ", ".spx-settings .offer-strip "):
            self.assertTrue(rule in css, rule)
        src = APP_PATH.read_text(encoding="utf-8")
        body = src.split("    def _plan_card(self, c, groups, marks=True):", 1)[1].split("\n    # ----", 1)[0]
        self.assertIn('was.set_markup("<s>" + GLib.markup_escape_text(offer["was"]) + "</s>")', body)
        self.assertIn('self.chip(offer["label"], "offer")', body)
        render = src.split("    def _render_plans(self):", 1)[1].split("\n    def _plan_card", 1)[0]
        self.assertEqual(render.count('"offer-strip"'), 1)                 # one strip, above the cards
        self.assertLess(render.index('"offer-strip"'), render.index("self._plan_card(c, groups, marks)"))


class TheOfferOfTheStandIn(unittest.TestCase):
    def test_without_the_switch_the_stand_in_has_no_offer(self):
        demo = app.DemoBackend("student", now=NOW)
        for value in ("", "yes", "1", "everyone"):
            with mock.patch.dict(os.environ, {app.PLANS_OFFER_ENV: value}):
                self.assertEqual(demo.plans()["plans"], [dict(p) for p in app.DEMO_PLANS], value)
        self.assertEqual([p["offer"] for p in app.DEMO_PLANS], [None, None, None])

    def test_the_switch_puts_an_offer_on_the_security_edition(self):
        demo, loaded, pv = offered("all")
        self.assertEqual([bool(p["offer"]) for p in loaded["plans"]], [False, True, False])
        self.assertEqual(demo.today(), datetime.date(2027, 1, 15))
        o = pv["cards"][1]["offer"]
        self.assertEqual((o["label"], o["price"], o["was"], o["save"], o["ends"], o["scope"]),
                         ("New Year offer", RUPEE + "4,999", RUPEE + "7,499", "Save " + RUPEE + "2,500",
                          "Ends 25 January", "all"))
        self.assertEqual(pv["offer_banner"], "New Year offer: Security Edition for " + RUPEE + "4,999. Ends 25 January.")
        self.assertEqual([c["url"] for c in pv["cards"]], ["", BUY + "security?offer=ny2027", BUY + "enterprise"])
        self.assertEqual([c["button"] for c in pv["cards"]], [c["button"] for c in view_for("student")["cards"]])
        self.assertEqual([c["price"] for c in pv["cards"]], [c["price"] for c in view_for("student")["cards"]])
        for text in texts_in({k: v for k, v in pv.items() if k != "site"}):
            if text and not text.startswith("https://"):
                self.assertEqual(problems_in(text), [], text)
        _demo, _loaded, pv = offered("user")
        self.assertEqual(pv["offer_banner"], "New Year offer: Security Edition for " + RUPEE + "4,999. "
                                             "Ends 25 January. This offer is only for you.")
        assert_plain(pv["offer_banner"], sentence=True)

    def test_the_plan_in_use_shows_its_offer_but_has_nothing_to_press(self):
        _demo, _loaded, pv = offered("all", "security")
        mine = pv["cards"][1]
        self.assertEqual((mine["action"], mine["url"], mine["enabled"], bool(mine["offer"])),
                         ("current", "", False, True))

    def test_an_offer_whose_last_day_has_passed_leaves_the_cards(self):
        demo, loaded, _pv = offered("all")
        later = app.DemoBackend("student", now=NOW + 11 * 86400)           # the plans were kept, the day went on
        cards = later.plan_cards(loaded["plans"], later.snapshot())
        self.assertEqual([c["offer"] for c in cards], [None, None, None])
        self.assertEqual(cards[1]["url"], BUY + "security")
        still = app.DemoBackend("student", now=NOW + 10 * 86400)           # on the last day it still runs
        self.assertIsNotNone(still.plan_cards(loaded["plans"], still.snapshot())[1]["offer"])

    @unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
    def test_the_offer_of_the_stand_in_is_what_the_library_reads_from_a_website(self):
        lib = load_library()
        site = editions()["editions"]
        for scope in ("all", "user"):
            for today in (DAY, datetime.date(2027, 1, 15), datetime.date(2027, 6, 30)):
                ends = today + datetime.timedelta(days=app.DEMO_OFFER["days"])
                site[1]["offer"] = {"id": app.DEMO_OFFER["id"], "label": app.DEMO_OFFER["label"],
                                    "price_paise": app.DEMO_OFFER["price_paise"], "ends": ends.isoformat(),
                                    "scope": scope}
                read = lib.read_plans(site, today)
                self.assertEqual(app.demo_offer(read[1], scope, today), read[1]["offer"], (scope, today))
        self.assertEqual(app.DEMO_OFFER["was_paise"], 749900)

    @unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
    def test_the_stand_in_cards_with_offers_are_the_cards_of_the_shared_library(self):
        lib = load_library()
        site = editions()["editions"]
        site[1]["offer"] = dict(OFFER)
        site[2]["offer"] = {"id": "ult-1", "label": "Winter class offer", "price_paise": 1199900, "scope": "user"}
        read = lib.read_plans(site, DAY)
        self.assertEqual([bool(p["offer"]) for p in read], [False, True, True])
        forged = [dict(read[0], offer=dict(read[1]["offer"])), dict(read[1], for_sale=False),
                  dict(read[2], offer={"id": "x", "label": "Half an offer"})]
        for some in (read, forged, read[1:]):
            for eps in ({"plans_url": SITE, "buy_page": BUY}, {"plans_url": SITE, "buy_page": "https://spectranox.in"},
                        {"plans_url": SITE, "buy_page": "https://spectranox.in/buy/?x=1"}, {}):
                for current, licensed in (("student", True), ("security", True), (None, False)):
                    for usable in (True, False):
                        for today in (None, DAY, datetime.date(2027, 1, 5), datetime.date(2027, 1, 6)):
                            self.assertEqual(app.stand_in_cards(some, current, eps, licensed, usable, today),
                                             lib.cards(some, current, eps, licensed, usable, today),
                                             (eps, current, licensed, usable, today))
        made = app.stand_in_cards(read, None, {"plans_url": SITE, "buy_page": BUY}, False, True, DAY)
        self.assertEqual([c["url"] for c in made], [SITE, BUY + "security?offer=ny2027", BUY + "enterprise?offer=ult-1"])
        # the strip of the page is the sentence of the library
        pv = app.plans_view(snap_for("unlicensed"), {"ok": True, "code": "ok"}, made)
        self.assertEqual(pv["offer_banner"], lib.offer_banner(made))
        self.assertEqual(pv["offer_banner"], "Winter class offer: Ultimate Security Edition for " + RUPEE + "11,999. "
                                             "This offer is only for you.")
        for c in pv["cards"][1:]:
            self.assertIsNotNone(c["offer"])
        # the same ids, addresses and words as the library for an offer id of every shape
        for odd in ("a-1", "", "NY", "a b", "a&b=1", "x" * 33, "a_b", None, 5):
            self.assertEqual(app.stand_in_buy_address(BUY, "security", odd), lib.buy_address(BUY, "security", odd), odd)

    @unittest.skipUnless(LIB_PATH.is_file(), "the shared library is not here")
    def test_prices_and_days_are_written_as_the_library_writes_them(self):
        lib = load_library()
        for paise in (100, 99900, 499900, 749900, 1649900, 123456789, 250050, 1, 10 ** 9):
            self.assertEqual(app.plan_rupees(paise), lib.price_text(paise), paise)
            self.assertEqual(app.plan_amount(lib.price_text(paise)), paise, paise)
        for text in ("Free", "", None, "7,499", RUPEE, RUPEE + "7,499 now", 7):
            self.assertIsNone(app.plan_amount(text), text)
        for ends in (datetime.date(2027, 1, 5), datetime.date(2027, 12, 1), datetime.date(2028, 2, 29)):
            for today in (None, DAY, datetime.date(2027, 11, 30)):
                self.assertEqual(app.plan_ends_text(ends, today), lib.ends_text(ends, today), (ends, today))
                self.assertRegex(app.plan_ends_text(ends, today), app._PLAN_ENDS_RE)
        self.assertEqual((app.PLAN_MONTHS, app.PLAN_OFFER_ONLY_YOU, app.PLAN_OFFER_FIELDS, app.PLAN_OFFER_SCOPES),
                         (lib.MONTHS, lib.OFFER_ONLY_YOU, lib.OFFER_CARD_FIELDS, lib.OFFER_SCOPES))
        self.assertEqual(app.PLAN_OFFER_LABEL_MOST, lib.OFFER_LABEL_CHARS)


# =============================================================================
# 7. The real window on a virtual display
# =============================================================================

DRIVER = r'''
import importlib.util, json, os, subprocess, sys
spec = importlib.util.spec_from_file_location("settings_under_test", sys.argv[1])
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
app._import_gtk()
Gtk, GLib = app.Gtk, app.GLib
scenario, press, page, size = sys.argv[2:6]
page, _, later = page.partition(">")          # "ai>plans": started on AI, then asked for the plans
held = {}
first = app.SettingsWindow.__init__
def init(self, *a, **k):
    first(self, *a, **k)
    held["w"] = self
app.SettingsWindow.__init__ = init

def ask_again():
    # What a second start of the app does to the window that is open (on_command_line).
    held["w"].show_page(app.parse_args(["--page", later]).page)
    return False

def has(w, name):
    return w.get_style_context().has_class(name)

def walk(w, out, win):
    if isinstance(w, Gtk.Button) and w.get_mapped():
        box = w.get_parent()
        while box is not None and not has(box, "plan"):
            box = box.get_parent()
        a, pa = w.get_allocation(), (box.get_allocation() if box is not None else None)
        pos = w.translate_coordinates(win, 0, 0)
        out["buttons"].append({"text": w.get_label() or "", "on": w.get_sensitive(),
                               "primary": has(w, "primary"), "h": a.height, "y": pos[1] if pos else -1,
                               "seen": bool(pos) and pos[1] >= 0 and pos[1] + a.height <= win.get_allocated_height(),
                               "inside": pa is None or (a.x >= pa.x and a.y >= pa.y and a.x + a.width <= pa.x + pa.width
                                                        and a.y + a.height <= pa.y + pa.height),
                               "card": box is not None})
        out["widgets"].append(w)
    elif isinstance(w, Gtk.Label) and w.get_mapped():
        out["labels"].append(w.get_text())
        lay = w.get_layout()
        if lay.is_ellipsized():
            out["cut"].append(w.get_text())
        if has(w, "mono") and lay.get_line_count() > 1:
            out["broken"].append(w.get_text())
        if has(w, "section") and w.get_text() == app.PLANS_HEADING:
            pos = w.translate_coordinates(win, 0, 0)
            out["head_y"] = pos[1] if pos else -1
        if has(w, "plan-now"):
            out["now_lines"] = lay.get_line_count()
        if has(w, "plan-line"):
            out["lines"].append({"text": w.get_text(), "limit": has(w, "limit")})
        if has(w, "plan-was"):
            a = w.get_allocation()
            out["struck"].append({"text": w.get_text(), "markup": w.get_label(), "w": a.width})
        if has(w, "plan-price"):
            out["prices"].append({"text": w.get_text(), "offer": has(w, "offer")})
        for name in ("plan-save", "plan-ends"):
            if has(w, name):
                out["offer_lines"].append([name, w.get_text()])
    elif isinstance(w, Gtk.DrawingArea) and w.get_mapped():
        for name in ("plan-dot", "plan-check"):
            if has(w, name):
                out["signs"].append(name)
    if isinstance(w, Gtk.Box) and w.get_mapped() and has(w, "plan"):
        a = w.get_allocation()
        pos = w.translate_coordinates(win, 0, 0)
        out["cards"].append({"w": a.width, "h": a.height, "y": a.y, "current": has(w, "current"),
                             "best": has(w, "best"),
                             "bottom_seen": bool(pos) and pos[1] + a.height <= win.get_allocated_height()})
    if isinstance(w, Gtk.Box) and w.get_mapped() and has(w, "chip"):
        out["chips"].append([c.get_text() for c in w.get_children() if isinstance(c, Gtk.Label)][0])
        if has(w, "offer"):
            out["offer_chips"].append([c.get_text() for c in w.get_children() if isinstance(c, Gtk.Label)][0])
    if isinstance(w, Gtk.Box) and w.get_mapped() and has(w, "offer-strip"):
        a = w.get_allocation()
        pos = w.translate_coordinates(win, 0, 0)
        out["strips"].append({"text": " ".join(c.get_text() for c in w.get_children() if isinstance(c, Gtk.Label)),
                              "bottom": (pos[1] if pos else -1) + a.height,
                              "lines": max(c.get_layout().get_line_count() for c in w.get_children()
                                           if isinstance(c, Gtk.Label))})
    if isinstance(w, Gtk.Box) and w.get_mapped() and has(w, "plan"):
        pos = w.translate_coordinates(win, 0, 0)
        out["card_tops"].append(pos[1] if pos else -1)
    if isinstance(w, Gtk.Container):
        for c in w.get_children():
            walk(c, out, win)

def probe():
    win = [w for w in Gtk.Window.list_toplevels() if isinstance(w, Gtk.ApplicationWindow)][0]
    out = {"labels": [], "buttons": [], "cards": [], "cut": [], "broken": [], "lines": [], "signs": [],
           "chips": [], "widgets": [], "head_y": None, "window": win.get_allocated_height(),
           "struck": [], "prices": [], "offer_lines": [], "offer_chips": [], "strips": [], "card_tops": [],
           "now_lines": 0, "page": held["w"].page, "shown": held["w"].stack.get_visible_child_name()}
    walk(win, out, win)
    widgets = out.pop("widgets")
    print("PROBE " + json.dumps(out), flush=True)
    if os.environ.get("SETTINGS_TEST_SHOT"):
        subprocess.run(["import", "-window", "root", os.environ["SETTINGS_TEST_SHOT"]], capture_output=True, timeout=30)
    for b, w in zip(out["buttons"], widgets):
        if b["text"] == press and b["on"]:
            w.clicked()
            break
    return False

GLib.timeout_add(2600, probe)
if later:
    GLib.timeout_add(1300, ask_again)
args = ["spectranox-settings", "--page", page, "--demo", scenario, "--quit-after", "4"]
sys.exit(app.main(args + (["--size", size] if size else [])))
'''


def _display_tools():
    if not shutil.which("Xvfb"):
        return False
    try:
        import gi                                                                  # noqa: F401
    except Exception:                                                              # noqa: BLE001
        return False
    return True


@unittest.skipUnless(_display_tools(), "no virtual display or no GTK here")
class TheRealWindow(unittest.TestCase):
    DISPLAY = ":148"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.driver = os.path.join(cls.tmp.name, "driver.py")
        with open(cls.driver, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(DRIVER)
        if os.path.exists("/tmp/.X11-unix/X" + cls.DISPLAY[1:]):
            raise unittest.SkipTest("the display of this test is in use")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_app(self, scenario, press="", page="plans", state="", screen="1672x941", size="1180x740",
                deadline="", offer="", shot=""):
        sock = "/tmp/.X11-unix/X" + self.DISPLAY[1:]
        xvfb = subprocess.Popen(["Xvfb", self.DISPLAY, "-screen", "0", screen + "x24", "-nolisten", "tcp"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(50):
                if os.path.exists(sock):
                    break
                threading.Event().wait(0.1)
            env = dict(os.environ, DISPLAY=self.DISPLAY, PYTHONDONTWRITEBYTECODE="1", NO_AT_BRIDGE="1",
                       GDK_BACKEND="x11")
            env.pop("SPECTRANOX_SETTINGS_DEMO", None)
            env[app.PLANS_FORCE_ENV] = state
            env[app.PLANS_DEADLINE_ENV] = deadline
            env[app.PLANS_OFFER_ENV] = offer
            shots = os.environ.get("SPECTRANOX_TEST_SHOTS", "")
            env["SETTINGS_TEST_SHOT"] = ""
            if shot and shots:                                   # a picture of what the test looks at
                os.makedirs(shots, exist_ok=True)
                env["SETTINGS_TEST_SHOT"] = os.path.join(shots, f"{shot}-{screen}.png")
            done = subprocess.run([sys.executable, self.driver, str(APP_PATH), scenario, press, page, size],
                                  env=env, capture_output=True, text=True, timeout=60)
        finally:
            xvfb.terminate()
            try:
                xvfb.wait(10)
            except subprocess.TimeoutExpired:
                xvfb.kill()
                xvfb.wait(10)
        probe = [line for line in done.stdout.splitlines() if line.startswith("PROBE ")]
        self.assertTrue(probe, done.stdout[-2000:] + done.stderr[-2000:])
        self.assertNotIn("Traceback", done.stderr)
        self.assertNotIn(app.MSG_TERMINAL_PART, done.stderr)
        opened = [line[5:] for line in done.stdout.splitlines() if line.startswith("OPEN ")]
        return json.loads(probe[0][6:]), opened

    def test_the_plans_page_shows_three_cards_side_by_side_each_with_one_button(self):
        for scenario, buttons, press, url in (
                ("student", ["Your plan", "Upgrade", "Upgrade"], "Upgrade", BUY + "security"),
                ("security", ["Downgrade", "Your plan", "Upgrade"], "Downgrade", SITE),
                ("enterprise", ["Downgrade", "Downgrade", "Your plan"], "Downgrade", SITE)):
            seen, opened = self.run_app(scenario, press)
            self.assertEqual((seen["page"], seen["shown"]), ("plans", "plans"), scenario)
            in_cards = [b for b in seen["buttons"] if b["card"]]
            self.assertEqual([b["text"] for b in in_cards], buttons, scenario)
            self.assertEqual([b["on"] for b in in_cards], [t != "Your plan" for t in buttons], scenario)
            self.assertTrue(all(b["inside"] for b in in_cards), scenario)       # no button outside its card
            self.assertEqual(len({b["h"] for b in in_cards}), 1, in_cards)       # filled or not: equally tall
            self.assertEqual(len({b["y"] for b in in_cards}), 1, in_cards)       # and on one line
            cards = seen["cards"]
            self.assertEqual(len(cards), 3, scenario)
            self.assertEqual(len({c["h"] for c in cards}), 1, cards)             # equally tall
            self.assertEqual(len({c["y"] for c in cards}), 1, cards)             # on one line
            self.assertLessEqual(max(c["w"] for c in cards) - min(c["w"] for c in cards), 1, cards)
            self.assertEqual([c["current"] for c in cards], [t == "Your plan" for t in buttons], scenario)
            self.assertEqual(seen["cut"], [], scenario)                          # no text is cut off
            self.assertEqual(seen["broken"], [], scenario)
            # The Plans page shows the plans; the licence details, credits and cloud are elsewhere now.
            for text in ("Plans", "Free Edition", "Security Edition", "Ultimate Security Edition",
                         "Free", RUPEE + "7,499", RUPEE + "16,499", "a year", "Your plan", "Refresh",
                         "Online AI, 1M tokens a month"):     # owner change (2026-12-26): no "Prices checked" line
                self.assertIn(text, seen["labels"], (scenario, text))
            for text in ("Device ID", "Spectranox Cloud"):                       # not on this page any more
                self.assertNotIn(text, seen["labels"], (scenario, text))
            texts = [b["text"] for b in seen["buttons"]]
            self.assertIn("Open the plans page on the website", texts, scenario)
            for gone in ("Enter a license key", "Buy credits", "Change plan", "See all plans", "Buy or upgrade"):
                self.assertNotIn(gone, texts, (scenario, gone))
            self.assertEqual(opened, [url], scenario)                            # the click opened the website

    def test_an_offer_shows_on_its_card_and_in_one_strip_above_the_cards(self):
        ends = datetime.date.today() + datetime.timedelta(days=app.DEMO_OFFER["days"])
        said = f"Ends {ends.day} {app.PLAN_MONTHS[ends.month - 1]}"
        for scenario, scope, screen, size, buttons, press, chips in (
                ("student", "all", "1672x941", "1180x740", ["Your plan", "Upgrade", "Upgrade"], "Upgrade",
                 ["Your plan", "Recommended", "New Year offer"]),
                ("unlicensed", "user", "1366x768", "", ["Your plan", "Get this plan", "Get this plan"],
                 "Get this plan", ["Your plan", "Recommended", "New Year offer"]),
                ("security", "all", "1366x768", "", ["Downgrade", "Your plan", "Upgrade"], "",
                 ["Your plan", "New Year offer", "Recommended"])):
            seen, opened = self.run_app(scenario, press, screen=screen, size=size, offer=scope,
                                        shot=f"settings-plans-offer-{scenario}-{scope}")
            where = (scenario, scope, screen)
            banner = f"New Year offer: Security Edition for {RUPEE}4,999. {said}."
            if scope == "user":
                banner += " This offer is only for you."
            self.assertEqual([s["text"] for s in seen["strips"]], [banner], where)          # one strip
            self.assertEqual(seen["strips"][0]["lines"], 1, where)
            self.assertLessEqual(seen["strips"][0]["bottom"], min(seen["card_tops"]), where)    # above the cards
            self.assertEqual(seen["chips"], chips, where)
            self.assertEqual(seen["offer_chips"], ["New Year offer"], where)
            # the price of the offer large, the normal price struck through beside it
            self.assertEqual(seen["prices"], [{"text": "Free", "offer": False},
                                              {"text": RUPEE + "4,999", "offer": True},
                                              {"text": RUPEE + "16,499", "offer": False}], where)
            self.assertEqual([(x["text"], x["markup"]) for x in seen["struck"]],
                             [(RUPEE + "7,499", "<s>" + RUPEE + "7,499</s>")], where)
            self.assertGreater(seen["struck"][0]["w"], 20, where)
            self.assertEqual(seen["offer_lines"], [["plan-save", "Save " + RUPEE + "2,500"], ["plan-ends", said]],
                             where)
            # the cards are as they are without an offer: equal, on one line, whole on the screen
            in_cards = [b for b in seen["buttons"] if b["card"]]
            self.assertEqual([b["text"] for b in in_cards], buttons, where)                  # the same words
            self.assertEqual(len({b["y"] for b in in_cards}), 1, in_cards)
            self.assertEqual(len({b["h"] for b in in_cards}), 1, in_cards)
            self.assertTrue(all(b["inside"] and b["seen"] for b in in_cards), in_cards)
            self.assertEqual(len({c["h"] for c in seen["cards"]}), 1, seen["cards"])
            self.assertLessEqual(max(c["w"] for c in seen["cards"]) - min(c["w"] for c in seen["cards"]), 1, where)
            self.assertTrue(all(c["bottom_seen"] for c in seen["cards"]), (where, seen["cards"], seen["window"]))
            self.assertEqual(seen["cut"], [], where)
            self.assertEqual(len(seen["lines"]), 12, where)
            if press:
                self.assertEqual(opened, [BUY + "security?offer=ny2027"], where)             # the offer goes along

    def test_without_an_offer_the_page_has_no_strip_and_no_struck_price(self):
        seen, _opened = self.run_app("student")
        self.assertEqual((seen["strips"], seen["struck"], seen["offer_lines"], seen["offer_chips"]), ([], [], [], []))
        self.assertEqual([p["offer"] for p in seen["prices"]], [False, False, False])

    def test_the_main_choice_is_marked_and_has_the_one_filled_button(self):
        seen, _opened = self.run_app("student")
        self.assertEqual([c["best"] for c in seen["cards"]], [False, True, False])
        self.assertEqual([b["primary"] for b in seen["buttons"] if b["card"]], [False, True, False])
        self.assertEqual(seen["chips"], ["Your plan", "Recommended"])
        self.assertIn("This computer has Free Edition now.", seen["labels"])
        seen, _opened = self.run_app("enterprise")
        self.assertEqual(seen["chips"], ["Your plan"])
        self.assertEqual([b["primary"] for b in seen["buttons"] if b["card"]], [False, False, False])

    def test_a_limit_has_a_neutral_dot_and_a_gain_a_check_mark(self):
        seen, _opened = self.run_app("student")
        self.assertEqual([x["text"] for x in seen["lines"] if x["limit"]],
                         ["Works on your computer only, no online AI"])
        self.assertEqual(len(seen["lines"]), 12)
        self.assertEqual((seen["signs"].count("plan-dot"), seen["signs"].count("plan-check")), (1, 11))
        # in the order of the lines: the dot stands beside the limit
        self.assertEqual(seen["signs"].index("plan-dot"), [x["limit"] for x in seen["lines"]].index(True))

    def test_without_a_license_the_free_card_is_your_plan_and_one_button_is_filled(self):
        seen, opened = self.run_app("unlicensed", "Your plan")
        in_cards = [b for b in seen["buttons"] if b["card"]]
        self.assertEqual([b["text"] for b in in_cards], ["Your plan", "Get this plan", "Get this plan"])
        self.assertEqual([b["primary"] for b in in_cards], [False, True, False])
        self.assertEqual([c["best"] for c in seen["cards"]], [False, True, False])
        self.assertEqual(seen["chips"], ["Your plan", "Recommended"])
        self.assertNotIn("Start For Free", seen["labels"])
        self.assertEqual(opened, [])                    # pressing it opens nothing

    def test_a_license_that_has_run_out_says_renew(self):
        seen, opened = self.run_app("expired", "Renew")
        in_cards = [b for b in seen["buttons"] if b["card"]]
        self.assertEqual([(b["text"], b["on"], b["primary"]) for b in in_cards],
                         [("Downgrade", True, False), ("Renew", True, True), ("Upgrade", True, False)])
        self.assertEqual(seen["chips"], ["Your plan until now"])
        for text in ("The license of this computer has run out.",
                     "Press Renew to get Security Edition again, or choose another plan."):
            self.assertIn(text, seen["labels"])       # "Expired" is a licence pill, on the License page now
        self.assertNotIn(app.MSG_PLANS_WHERE, seen["labels"])       # one line above the cards, not two
        self.assertEqual(seen["cut"], [])
        self.assertEqual(opened, [BUY + "security"])
        seen, _opened = self.run_app("student")                     # no such line with a license in use
        self.assertFalse([t for t in seen["labels"] if "Renew" in t])
        # owner change (2026-12-26): the "where a plan is changed" line is no longer shown
        self.assertNotIn(app.MSG_PLANS_WHERE, seen["labels"])

    def test_a_website_that_is_not_there_shows_the_sentence_and_the_button(self):
        for code in ("not_available", "offline", "server_problem"):
            seen, opened = self.run_app("student", app.PLANS_SITE_BUTTON, state=code)
            self.assertEqual(seen["cards"], [], code)
            self.assertIn(app.PLANS_SENTENCES[code], seen["labels"], code)
            self.assertIn("Open the plans page on the website", [b["text"] for b in seen["buttons"]])
            self.assertEqual(opened, [SITE], code)
            for text in ("Plans", "Refresh"):                                     # the page head and controls stay
                self.assertIn(text, seen["labels"] + [b["text"] for b in seen["buttons"]], (code, text))
            self.assertNotIn(app.MSG_PLANS_WHERE, seen["labels"], code)              # the line of the cards is hidden
            self.assertEqual([b["text"] for b in seen["buttons"]].count(app.PLANS_SITE_BUTTON), 1, code)
            for text in seen["labels"]:
                self.assertEqual(problems_in(text), [], text)

    def test_without_plans_the_whole_page_is_seen_without_scrolling_on_a_small_screen(self):
        """No button at the cut bottom edge of the window: the page ends above it."""
        for state in ("offline", "not_available", "server_problem"):
            seen, _opened = self.run_app("student", state=state, screen="1366x768", size="")
            last = [b for b in seen["buttons"] if b["text"] == app.PLANS_SITE_BUTTON]
            self.assertTrue(last and last[-1]["seen"], (state, last, seen["window"]))
            self.assertEqual(seen["cut"], [], state)

    def test_while_the_plans_load_the_page_says_so(self):
        seen, _opened = self.run_app("student", state="loading")
        self.assertEqual(seen["cards"], [])
        self.assertIn("Loading the plans", seen["labels"])
        self.assertIn("Plans", seen["labels"])                       # the page head is shown meanwhile

    def test_a_load_that_never_comes_back_does_not_leave_the_page_on_loading(self):
        seen, opened = self.run_app("student", "Refresh", state="loading", deadline="1")
        self.assertNotIn("Loading the plans", seen["labels"])
        self.assertIn(app.PLANS_SENTENCES["offline"], seen["labels"])
        self.assertTrue([b for b in seen["buttons"] if b["text"] == "Refresh" and b["on"]])
        self.assertEqual(opened, [])

    def test_the_name_the_price_and_the_button_of_every_plan_are_seen_without_scrolling(self):
        """The window as it opens on a 1366 x 768 and on a 1920 x 1080 screen: "on opening that
        screen display 3 plans"."""
        for screen in ("1366x768", "1920x1080"):
            for scenario in ("student", "unlicensed", "expired"):
                seen, _opened = self.run_app(scenario, screen=screen, size="")
                in_cards = [b for b in seen["buttons"] if b["card"]]
                self.assertEqual(len(in_cards), 3, (screen, scenario))
                self.assertTrue(all(b["seen"] for b in in_cards), (screen, scenario, in_cards, seen["window"]))
                self.assertEqual(seen["cut"], [], (screen, scenario))
                self.assertEqual(seen["broken"], [], (screen, scenario))
                # ... and the whole cards, to their last line
                self.assertTrue(all(c["bottom_seen"] for c in seen["cards"]),
                                (screen, scenario, seen["cards"], seen["window"]))

    def test_the_cards_are_whole_also_with_a_license_held_back_and_without_the_settings_service(self):
        """On a 1366 x 768 screen the cards are shown whole, to their last line, also for a
        suspended license and when the settings service cannot be reached."""
        for scenario in ("suspended", "nodaemon"):
            seen, _opened = self.run_app(scenario, screen="1366x768", size="")
            self.assertEqual(len(seen["cards"]), 3, scenario)
            self.assertTrue(all(c["bottom_seen"] for c in seen["cards"]), (scenario, seen["cards"], seen["window"]))
            self.assertEqual(seen["cut"], [], scenario)
            self.assertEqual(seen["broken"], [], scenario)
            self.assertEqual(seen["now_lines"], 1, scenario)          # one line says which plan is in use
        seen, _opened = self.run_app("suspended", screen="1366x768", size="")
        # The plan-now line is on the Plans page; the licence reason itself is on the License page.
        self.assertIn("This computer has Security Edition now. Its license is not active.", seen["labels"])
        self.assertEqual(app.LICENSE_GAPS, {"top": 10, "details": 6, "plans": 8, "cards": 6})

    def test_at_most_one_filled_button_on_the_plans_page(self):
        """The Plans page has one filled button at most, in every state."""
        for scenario, state, want in (("student", "", ["Upgrade"]), ("unlicensed", "", ["Get this plan"]),
                                      ("expired", "", ["Renew"]), ("enterprise", "", []),
                                      ("nodaemon", "", ["Upgrade"]), ("suspended", "", ["Upgrade"]),
                                      ("student", "not_available", [app.PLANS_SITE_BUTTON]),
                                      ("student", "offline", [app.PLANS_SITE_BUTTON]),
                                      ("unlicensed", "server_problem", [app.PLANS_SITE_BUTTON]),
                                      ("student", "loading", [])):
            seen, _opened = self.run_app(scenario, state=state, screen="1366x768", size="")
            filled = [b["text"] for b in seen["buttons"] if b["primary"]]
            self.assertEqual(filled, want, (scenario, state))

    def test_asked_for_the_plans_the_app_opens_the_plans_page(self):
        # Started on the Plans page: the three cards are seen whole.
        seen, _opened = self.run_app("student", page="plans", screen="1366x768", size="")
        self.assertEqual((seen["page"], seen["shown"]), ("plans", "plans"))
        self.assertEqual(len(seen["cards"]), 3)
        self.assertTrue(all(c["bottom_seen"] for c in seen["cards"]), seen["cards"])
        in_cards = [b for b in seen["buttons"] if b["card"]]
        self.assertTrue(all(b["seen"] for b in in_cards), in_cards)
        # Asked for in a window that is already open on another page: the same page opens.
        again, _opened = self.run_app("student", page="ai>plans", screen="1366x768", size="")
        self.assertEqual((again["page"], again["shown"]), ("plans", "plans"))
        self.assertEqual(len(again["cards"]), 3)
        self.assertTrue(all(b["seen"] for b in again["buttons"] if b["card"]), again["buttons"])
        whole, _opened = self.run_app("security", page="updates>plans", screen="1366x768", size="")
        self.assertEqual((whole["page"], whole["shown"]), ("plans", "plans"))
        self.assertTrue(all(c["bottom_seen"] for c in whole["cards"]), whole["cards"])
        self.assertEqual(len(whole["cards"]), 3)
        # The line about the website stands above the cards, so the cards are the last thing of the plans.
        src = APP_PATH.read_text(encoding="utf-8")
        body = src.split("    def _build_plans(self, col):", 1)[1].split("\n    def ", 1)[0]
        self.assertLess(body.index("col.pack_start(self.plans_line"), body.index("col.pack_start(self.plans_box"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
