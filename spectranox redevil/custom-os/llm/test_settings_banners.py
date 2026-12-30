"""The banners of the website, the offers for a group, hidden editions and the messages of the
settings service in the Settings app (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2).

The helpers are those of test_settings_plans.py. Needs no display."""

import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import test_settings_plans as base                                                     # noqa: E402

app = base.app
PLAN = {"label": "Get Security Edition", "target": "edition", "edition": "security"}


def banner(n=1, title="Year end offer", text="Security Edition costs less.", style="offer", button=None, **over):
    return dict({"id": f"b-{n:012x}", "title": title, "text": text, "style": style, "places": ["plans", "licence"],
                 "ends": "", "scope": "all", "button": button}, **over)


def snap(place, *banners, scenario="student"):
    got = base.snap_for(scenario)
    got["banners"] = {place: list(banners)}
    return got


class TheBannersOfAPage(unittest.TestCase):
    def one(self, place, button, scenario="student", cards=()):
        got = app.banners_view(snap(place, banner(button=button), scenario=scenario), place, cards)
        self.assertEqual(len(got), 1)
        return got[0]["button"]

    def test_no_banner_no_strip(self):
        for given in ({}, {"banners": None}, {"banners": []}, {"banners": {"plans": None}}, None, 7,
                      {"banners": {"plans": "text"}}, {"banners": {"plans": [None, 7, [], {}, {"style": []}]}}):
            self.assertEqual(app.banners_view(given, "plans"), [])

    def test_a_button_does_one_of_three_things_or_is_not_there(self):
        self.assertEqual(self.one("licence", {"label": "a", "target": "plans"})["target"], "plans")
        self.assertIsNone(self.one("plans", {"label": "a", "target": "plans"}))              # it is on screen already
        self.assertEqual(self.one("plans", {"label": "a", "target": "notices"})["target"], "notices")
        self.assertEqual(self.one("licence", PLAN), PLAN)
        for odd in ({"label": "a", "target": "https://evil.example.com"}, {"label": "a", "target": "edition"}, "plans", 7,
                    {"label": "a", "target": "edition", "edition": "../x"}, {"label": "a", "target": ["plans"]},
                    {"label": "", "target": "notices"}, {"label": 5, "target": "notices"}, {"target": "notices"}):
            self.assertIsNone(self.one("licence", odd), odd)

    def test_a_plan_that_is_hidden_or_in_use_gets_no_button(self):
        cards = base.view_for("student")["cards"]
        self.assertEqual(self.one("plans", PLAN, cards=cards), PLAN)
        self.assertIsNone(self.one("plans", PLAN, cards=[c for c in cards if c["id"] != "security"]))
        self.assertIsNone(self.one("plans", PLAN, "security", base.view_for("security")["cards"]))
        self.assertIsNone(self.one("licence", PLAN, "security"))

    def test_an_ended_license_can_renew_from_the_license_page(self):
        given = base.expired()
        given["banners"] = {"licence": [banner(button=PLAN)]}
        self.assertEqual(app.banners_view(given, "licence")[0]["button"], PLAN)

    def test_not_more_than_a_page_can_hold(self):
        given = snap("plans", *[banner(n) for n in range(50)])
        self.assertEqual(len(app.banners_view(given, "plans")), app.BANNERS_MOST)


class WhatTheButtonsDo(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(app, "GLib", mock.Mock())
        patcher.start()
        self.addCleanup(patcher.stop)

    def window(self, scenario="student", **kw):
        self.backend = base.Plans(scenario)
        self.backend.ask_messages = mock.Mock(return_value=True)
        return base.Window(self.backend, **kw)

    def test_the_two_pages(self):
        w = self.window(page="license")
        w._banner_pressed("plans")
        self.assertEqual((w.page, w.opened), ("plans", []))
        w._banner_pressed("notices")
        self.assertEqual((w.page, w.opened), ("notices", []))

    def test_anything_else_does_nothing(self):
        w = self.window(page="license")
        for target in ("https://evil.example.com", "", None, "updates", "account"):
            w._banner_pressed(target, "security")
        self.assertEqual((w.page, w.opened, self.backend.asked), ("license", [], 0))

    def test_a_plan_opens_on_the_website_as_its_card_does(self):
        w = self.window(page="license")
        w._banner_pressed("edition", "security")
        self.assertEqual((w.page, w.opened), ("plans", [base.BUY + "security"]))
        w._plans_tick()                                                                 # once, not at every load
        self.assertEqual(w.opened, [base.BUY + "security"])
        w._banner_pressed("edition", "enterprise")                                        # the plans are here already
        self.assertEqual(w.opened[1:], [base.BUY + "enterprise"])

    def test_a_plan_that_is_hidden_or_in_use_opens_nothing(self):
        w = self.window("security", page="license")
        for plan in ("gone", "security"):
            w._banner_pressed("edition", plan)
            self.assertEqual((w.page, w.opened, w._plan_to_open), ("plans", [], ""), plan)

    def test_a_plan_waits_for_plans_that_come_later(self):
        w = self.window(page="license")
        self.backend.answers = [{"ok": False, "code": "offline", "plans": [], "fetched": 0}]
        w._banner_pressed("edition", "security")
        self.assertEqual(w.opened, [])

    def test_opening_notices_asks_the_website_once(self):
        w = self.window(page="license")
        w.show_page("notices")
        self.assertEqual((self.backend.ask_messages.call_count, w.refreshed), (1, 1))
        w.held = []
        w.show_page("license")
        w.show_page("notices")
        w._ask_messages()                                                               # still on its way
        self.assertEqual(len(w.held), 1)
        self.backend.ask_messages.return_value = False                                  # nothing could be asked
        w._finish_bg(w.held[0][1], (True, False))
        self.assertEqual(w.refreshed, 1)
        w._finish_bg(w.held[0][1], (False, RuntimeError("boom")))
        self.assertEqual(w.refreshed, 1)


class Hub:
    class ControlUnavailable(Exception):
        pass

    class ControlError(Exception):
        def __init__(self, code):
            super().__init__(code)
            self.code = code

    def __init__(self, answer):
        self.answer, self.calls = answer, []

    def call(self, op, args=None, timeout=0):
        self.calls.append(op)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class TheServiceAsks(unittest.TestCase):
    def backend(self, answer):
        self.lib = base.FakeLibrary({"ok": True, "code": "ok", "plans": list(app.DEMO_PLANS), "fetched": 5})
        self.hub = Hub(answer)
        return app.LiveBackend(mods={"spectranox_plans": self.lib, "spectranox_guard": base.Guard(),
                                     "spectranox_control": self.hub})

    def test_the_plans_come_from_the_service(self):
        plans = list(app.DEMO_PLANS)[:1]
        b = self.backend({"ok": True, "code": "ok", "plans": plans, "fetched": 9})
        got = b.plans(base.snap_for("student"))
        self.assertEqual((got["plans"], got["fetched"], self.hub.calls, self.lib.fetched), (plans, 9, ["plans.get"], []))
        self.assertIs(b.ask_messages(), True)

    def test_without_the_service_the_app_asks_itself(self):
        for answer in (Hub.ControlUnavailable(), Hub.ControlError("unknown_op"), Hub.ControlError("bad_reply"), None, "x"):
            b = self.backend(answer)
            self.assertTrue(b.plans(base.snap_for("student"))["ok"], answer)
            self.assertEqual(len(self.lib.fetched), 1)
            self.assertIs(b.ask_messages(), False)

    def test_a_service_that_is_slow_is_not_asked_past(self):
        for code, said in (("timeout", "offline"), ("rate", "server_problem")):
            got = self.backend(Hub.ControlError(code)).plans(base.snap_for("student"))
            self.assertEqual((got["ok"], got["code"], got["plans"], self.lib.fetched), (False, said, [], []))

    def test_a_service_that_sends_rubbish(self):
        for answer in ({}, {"ok": True}, {"ok": True, "plans": 7}, {"ok": 1, "plans": "x", "code": []}):
            got = self.backend(answer).plans(base.snap_for("student"))
            self.assertEqual((got["ok"], got["plans"]), (False, []), answer)


class GroupsLengthsAndHiddenPlans(unittest.TestCase):
    """From what the website sends to what the page shows."""

    def shown(self, change, scenario="student", current=None, rank=None):
        lib = base.load_library()
        raw = base.editions()["editions"]
        change(raw)
        plans = lib.read_plans(raw)
        backend = app.LiveBackend(mods={"spectranox_plans": lib, "spectranox_guard": base.Guard(),
                                        "spectranox_control": None})
        snap_ = base.snap_for(scenario)
        snap_["endpoints"] = {"plans_url": base.SITE, "buy_page": base.BUY}
        return app.plans_view(snap_, {"ok": True, "code": "ok", "plans": plans, "fetched": base.NOW},
                              backend.plan_cards(plans, snap_))["cards"]

    def test_the_length_beside_the_price(self):
        for months, words in ((6, "for 6 months"), (1, "a month"), (12, "a year"), (0, ""), (120, "for 120 months")):
            def change(raw, months=months):
                raw[1]["months"] = months
            got = {c["id"]: c for c in self.shown(change)}["security"]
            self.assertEqual((got["price"], got["per"]), (base.RUPEE + "7,499", words))

    def test_the_order_and_the_lines_of_the_website(self):
        def change(raw):
            for n, plan in enumerate(raw):
                plan["order"] = 9 - n
            raw[0]["lines"] = ["One computer", "Good for a start"]
        got = self.shown(change)
        self.assertEqual([c["id"] for c in got], ["enterprise", "security", "student"])
        self.assertEqual([line["text"] for line in got[2]["lines"]], ["One computer", "Good for a start"])

    def test_an_offer_for_a_group_is_on_its_card(self):
        def change(raw):
            raw[1]["offer"] = {"id": "class-a", "label": "Class offer", "price_paise": 499900, "scope": "group"}
        got = {c["id"]: c for c in self.shown(change)}["security"]
        self.assertEqual((got["offer"]["label"], got["offer"]["price"]), ("Class offer", base.RUPEE + "4,999"))

    def test_a_hidden_plan_has_no_card_also_when_this_computer_uses_it(self):
        got = self.shown(lambda raw: raw.pop(1), "security")
        self.assertEqual([(c["id"], c["button"]) for c in got], [("student", "Downgrade"), ("enterprise", "Upgrade")])
        self.assertFalse(any(c["current"] for c in got))


if __name__ == "__main__":
    unittest.main()
