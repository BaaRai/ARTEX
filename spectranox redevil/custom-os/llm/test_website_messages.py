#!/usr/bin/env python3
"""What the website says to this computer (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2): banners,
notices for one user or a group, group offers, the order of the plans and hidden plans.

Three steps, each with the real code: the plans library reads an answer of a stand-in website on
the loopback address, the control service keeps it and merges it into the state, and a caller on
its socket gets it. Rubbish, huge texts, markup and unknown words are tried on every step."""

import datetime
import json
import os
import sys
import threading
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_spectranox_control_daemon as base          # noqa: E402 - its sandbox and its fake parts
import test_spectranox_plans as pt                     # noqa: E402 - its stand-in website
from plain_text_checks import DetailLog, assert_answer_plain  # noqa: E402

hub, guard, dmod = base.hub, base.guard, base.dmod
plans, standin = pt.plans, pt.standin
KH, KH2 = base.KH, base.KH2
DAY = datetime.date(2026, 12, 27)
DEVICE = "a1b2c3d4e5f6a1b2c3d4e5f6"                       # what the sandbox of the service says


def banner(n=1, **over) -> dict:
    row = {"id": f"b-{n:012x}", "title": "Year end offer", "text": "Security Edition costs less until 31 December.",
           "style": "offer", "places": ["plans", "licence", "desktop"], "ends": None, "scope": "all",
           "button": {"label": "See the plans", "target": "plans"}}
    row.update(over)
    return row


def notice(n=1, **over) -> dict:
    row = {"id": f"tn-{n:012x}", "title": "Class on Monday", "body": "Bring your laptop.\nWe start at 10.",
           "severity": "info", "created": "2026-12-27T10:00:00Z", "expires": None, "popup": True, "scope": "group"}
    row.update(over)
    return row


def answer(notices=(), banners=(), editions=None, **over) -> dict:
    data = standin.default_answer()
    data.update(notices=list(notices), banners=list(banners), today="2026-12-27")
    if editions is not None:
        data["editions"] = editions
    data.update(over)
    return data


RUBBISH = (None, 7, True, "text", "x" * 100000, [], [[]], {}, {"id": 5}, {"id": "b-1"}, {"id": None}, 1.5,
           {"id": ["b-000000000001"], "title": {}}, float("inf"))


class ReadingBanners(unittest.TestCase):
    def one(self, **over):
        got = plans.read_banners([banner(**over)])
        return got[0] if got else None

    def test_a_banner_comes_through_as_it_was_written(self):
        got = self.one(ends="2027-01-05", scope="group", button={"label": "Get it", "target": "edition",
                                                                 "edition": "security", "url": "https://evil.in"})
        self.assertEqual(got, {"id": "b-000000000001", "title": "Year end offer",
                               "text": "Security Edition costs less until 31 December.", "style": "offer",
                               "places": ["plans", "licence", "desktop"], "ends": "2027-01-05", "scope": "group",
                               "button": {"label": "Get it", "target": "edition", "edition": "security"}})
        self.assertEqual(plans.read_banners([got]), [got])                    # reading it again changes nothing
        self.assertEqual(plans.read_banners([self.one()]), [self.one()])
        hindi = "\u0928\u090f \u0938\u093e\u0932 \u0915\u0940 \u091b\u0942\u091f"
        self.assertEqual(self.one(title=hindi)["title"], hindi)

    def test_a_banner_that_breaks_a_rule_is_left_out_and_the_others_stay(self):
        good = banner(9)
        bad = {"an id of another shape": {"id": "tn-000000000001"}, "a long id": {"id": "b-" + "0" * 13},
               "no title": {"title": ""}, "a title of spaces": {"title": " \u200b\u202e "},
               "a long title": {"title": "x" * 61}, "a long text": {"text": "x" * 141}, "a huge text": {"text": "x" * 10**5},
               "a text that is a number": {"text": 7}, "markup": {"text": "<b>Hello</b>"},
               "an address": {"text": "Pay at evil.example.com now"}, "a web address": {"text": "http://x"},
               "a host": {"title": "www.evil"}, "a style": {"style": "blink"}, "no style": {"style": None},
               "a place": {"places": ["plans", "boot"]}, "no place": {"places": []}, "places as text": {"places": "plans"},
               "a place that is a list": {"places": [["plans"]]},
               "a scope": {"scope": "world"}, "a day": {"ends": "tomorrow"}, "a day that is not": {"ends": "2027-02-30"},
               "other digits": {"ends": "\u0968\u0966\u0968\u096d-01-05"}, "a day as a number": {"ends": 20270105}}
        for why, over in bad.items():
            with self.subTest(why):
                notes = []
                self.assertEqual([b["id"] for b in plans.read_banners([banner(**over), good], notes)], [good["id"]])
                self.assertEqual(len(notes), 1)
        self.assertEqual([b["id"] for b in plans.read_banners(list(RUBBISH) + [good])], [good["id"]])
        for odd in RUBBISH:
            self.assertEqual(plans.read_banners(odd), [])

    def test_a_button_that_would_do_anything_else_is_ignored_and_the_banner_stays(self):
        for button in (None, {}, "plans", 7, ["plans"], {"label": "Go", "target": "https://evil.example.com"},
                       {"label": "Go", "target": "url", "url": "https://evil.example.com"}, {"label": "Go", "target": None},
                       {"label": "Go", "target": ["plans"]}, {"label": "", "target": "plans"},
                       {"label": "x" * 25, "target": "plans"}, {"label": "<b>Go</b>", "target": "plans"},
                       {"label": "evil.com", "target": "plans"}, {"label": "Get", "target": "edition"},
                       {"label": "Get", "target": "edition", "edition": "../x"},
                       {"label": "Get", "target": "edition", "edition": ["security"]}):
            with self.subTest(button=button):
                got = self.one(button=button)
                self.assertEqual(got["title"], "Year end offer")
                self.assertIsNone(got["button"])

    def test_at_most_six_and_each_one_once_in_the_order_of_the_website(self):
        many = [banner(n) for n in (5, 5, 1, 9, 2, 3, 4, 7, 8)]
        self.assertEqual([b["id"][-1] for b in plans.read_banners(many)], ["5", "1", "9", "2", "3", "4"])

    def test_the_banners_of_one_place_until_their_last_day(self):
        rows = [banner(1, places=["plans"], ends="2026-12-27"), banner(2, places=["licence", "plans"], ends="2026-12-26"),
                banner(3, places=["desktop"]), banner(4, places=["licence"])]
        self.assertEqual([b["id"][-1] for b in plans.banners_at(rows, "plans", DAY)], ["1"])
        self.assertEqual([b["id"][-1] for b in plans.banners_at(rows, "licence", DAY)], ["4"])
        self.assertEqual([b["id"][-1] for b in plans.banners_at(rows, "desktop", DAY)], ["3"])
        self.assertEqual(plans.banners_at(rows, "boot", DAY), [])
        for odd in RUBBISH:
            self.assertEqual(plans.banners_at(odd, "plans"), [])

    def test_the_day_is_the_day_in_india(self):
        with mock.patch.object(plans.datetime, "datetime", wraps=datetime.datetime) as clock:
            clock.now.side_effect = lambda tz: datetime.datetime(2026, 12, 31, 18, 31, tzinfo=datetime.timezone.utc).astimezone(tz)
            self.assertEqual(plans.india_today(), datetime.date(2027, 1, 1))


class ReadingNotices(unittest.TestCase):
    def test_a_notice_comes_through_as_text(self):
        got = plans.read_notices([notice(url="https://spectranox.in/x", url_label="Read it", body="a <b>\r\nb\n\n\n\nc\x07",
                                         expires="2027-01-01T00:00:00Z", severity="critical", scope="user")])
        self.assertEqual(got, [{"id": "tn-000000000001", "title": "Class on Monday", "body": "a <b>\nb\n\nc",
                                "severity": "critical", "created": "2026-12-27T10:00:00Z",
                                "expires": "2027-01-01T00:00:00Z", "popup": True, "scope": "user",
                                "url": "https://spectranox.in/x", "url_label": "Read it"}])
        self.assertEqual(plans.read_notices(got), got)
        self.assertEqual(plans.read_notices(plans.read_notices([notice()])), plans.read_notices([notice()]))

    def test_a_notice_that_breaks_a_rule_is_left_out_and_the_others_stay(self):
        good = notice(9)
        for why, over in {"an id of a banner": {"id": "b-000000000001"}, "no title": {"title": None},
                          "a long title": {"title": "x" * 121}, "a long body": {"body": "x" * 2001}, "no body": {"body": " \n "},
                          "a severity": {"severity": "deadly"}, "a scope": {"scope": "all"}, "a time": {"created": "now"},
                          "no time": {"created": None}, "a time that is not": {"created": "2026-02-30T10:00:00Z"},
                          "a late hour": {"created": "2026-12-27T25:00:00Z"}, "an end": {"expires": "never"},
                          "an end as a number": {"expires": 5}}.items():
            with self.subTest(why):
                self.assertEqual([n["id"] for n in plans.read_notices([notice(**over), good])], [good["id"]])
        self.assertEqual([n["id"] for n in plans.read_notices(list(RUBBISH) + [good])], [good["id"]])
        for odd in RUBBISH:
            self.assertEqual(plans.read_notices(odd), [])

    def test_an_address_that_is_not_a_secure_one_is_dropped_and_the_notice_stays(self):
        for url in ("http://spectranox.in/", "javascript:alert(1)", "https://a:b@spectranox.in/", "https://x y/", 7, [],
                    "https://spectranox.in/" + "x" * 500, "http://127.0.0.1/x", ""):
            got = plans.read_notices([notice(url=url)])
            self.assertEqual(len(got), 1)
            self.assertNotIn("url", got[0], url)

    def test_popup_is_only_true_when_it_says_so_and_twenty_are_the_most(self):
        for value in ("true", 1, None, [True]):
            self.assertIs(plans.read_notices([notice(popup=value)])[0]["popup"], False)
        self.assertEqual(len(plans.read_notices([notice(n) for n in range(1, 40)])), 20)

    def test_characters_that_hide_or_pile_up_are_taken_out(self):
        got = plans.read_notices([notice(title="A\u202eb\u200b\ufeffc\ud800 " + "e" + "\u0301" * 50, body="z")])[0]
        self.assertEqual(got["title"], "Abc e" + "\u0301" * 3)


class TheAnswer(pt.ServerCase):
    def test_banners_and_notices_come_with_the_plans(self):
        self.server.set_plans(answer([notice()], [banner()]))
        res = self.fetch()
        self.assertTrue(res["ok"])
        self.assertEqual([b["id"] for b in res["banners"]], ["b-000000000001"])
        self.assertEqual([n["id"] for n in res["notices"]], ["tn-000000000001"])

    def test_they_come_also_when_there_are_no_plans_to_show(self):
        for over in ({"enabled": False}, {"editions": []}, {"editions": None}, {"editions": [{"id": "x"}]}):
            with self.subTest(over):
                self.server.set_plans(dict(answer([notice()], [banner()]), **over))
                res = self.fetch()
                self.assertFalse(res["ok"])
                self.assertEqual((len(res["banners"]), len(res["notices"])), (1, 1))
                assert_answer_plain({k: res[k] for k in ("ok", "code", "reason")})

    def test_no_answer_is_not_the_same_as_an_answer_without_messages(self):
        for how in ("error", "not-json", "wrong-json", "not-found"):
            self.server.answer = how
            res = self.fetch()
            self.assertEqual((res["banners"], res["notices"]), (None, None), how)

    def test_rubbish_beside_the_plans_never_costs_the_plans(self):
        for odd in RUBBISH[:-1]:
            self.server.set_plans(dict(answer(), notices=odd, banners=odd, today=odd))
            res = self.fetch()
            # A list is an answer, whatever is in it; anything else there is a damaged answer.
            said = [] if isinstance(odd, list) else None
            self.assertEqual((res["ok"], len(res["plans"]), res["banners"], res["notices"]), (True, 3, said, said),
                             str(odd)[:40])

    def test_a_website_that_does_not_send_them_has_none(self):
        self.server.set_plans({k: v for k, v in answer().items() if k not in ("banners", "notices")})
        res = self.fetch()
        self.assertEqual((res["ok"], res["banners"], res["notices"]), (True, [], []))
        self.server.set_plans({**{k: v for k, v in answer().items() if k != "banners"}, "notices": 7})
        res = self.fetch()
        self.assertEqual((res["ok"], res["banners"], res["notices"]), (True, [], None))

    def test_twenty_long_notices_in_another_script_fit_into_one_answer(self):
        body = ("\u0938\u094d\u092a" * 700)[:2000]
        self.server.set_raw(json.dumps(answer([notice(n, body=body) for n in range(1, 21)], [banner()])).encode())
        self.assertEqual(len(self.fetch()["notices"]), 20)

    def test_the_license_is_asked_about_by_its_fingerprint_and_only_when_there_is_one(self):
        with mock.patch.object(hub, "_active_key_hash", return_value=KH):
            self.assertTrue(self.fetch(device="")["ok"])
            self.assertEqual(self.server.received[-1]["path"], "/api/security-os.php?editions=1&licence=" + KH)
            self.server.answer = "error"
            self.fetch()
            self.assertNotIn(KH, self.log.text())
            self.server.answer = "ok"
        for none in ("", None, "AAAAA-BBBBB", KH.upper(), KH + "0", 5):
            with mock.patch.object(hub, "_active_key_hash", return_value=none):
                self.fetch(device="")
                self.assertEqual(self.server.received[-1]["path"], "/api/security-os.php?editions=1", none)
        with mock.patch.object(hub, "_active_key_hash", side_effect=OSError("/var/lib/x")):
            self.assertTrue(self.fetch()["ok"])

    def test_the_day_of_the_website_decides_when_an_offer_ends(self):
        rows = [pt.edition(offer={"id": "ny", "label": "New Year offer", "price_paise": 499900, "ends": "2027-01-05"})]
        for day, there in (("2027-01-05", True), ("2027-01-06", False)):
            self.server.set_plans(answer(editions=rows, today=day))
            self.assertEqual(self.fetch()["plans"][0]["offer"] is not None, there, day)


class ThePlans(unittest.TestCase):
    def test_the_order_of_the_website_counts_then_the_rank(self):
        rows = [pt.edition("a", "Aaa", 1, order=30), pt.edition("b", "Bbb", 2, order=10), pt.edition("c", "Ccc", 3, order=20)]
        self.assertEqual([p["id"] for p in plans.read_plans(rows)], ["b", "c", "a"])
        rows = [pt.edition("a", "Aaa", 3), pt.edition("b", "Bbb", 1, order="x"), pt.edition("c", "Ccc", 2, order=True)]
        self.assertEqual([p["id"] for p in plans.read_plans(rows)], ["b", "c", "a"])
        rows = [pt.edition("a", "Aaa", 3, order=0), pt.edition("b", "Bbb", 1, order=0)]
        self.assertEqual([p["id"] for p in plans.read_plans(rows)], ["b", "a"])

    def test_the_main_choice_and_the_buttons_follow_the_rank_and_not_the_order(self):
        got = plans.read_plans([pt.edition("top", "Top", 3, order=1), pt.edition("low", "Low", 1, order=2),
                                pt.edition("mid", "Mid", 2, order=3)])
        self.assertEqual([c["emphasis"] for c in plans.cards(got, None, pt.ENDPOINTS, False)], [False, True, False])
        self.assertEqual([(c["action"], c["emphasis"]) for c in plans.cards(got, "low", pt.ENDPOINTS)],
                         [("upgrade", False), ("current", False), ("upgrade", True)])

    def test_a_price_without_an_end_and_other_times(self):
        for months, text in ((0, ""), (1, "a month"), (12, "a year"), (6, "for 6 months"), (120, "for 120 months"),
                             (121, ""), (-1, ""), ("12", ""), (None, "")):
            self.assertEqual(plans.read_plans([pt.edition(months=months)])[0]["per_text"], text, months)

    def test_lines_may_be_plain_texts(self):
        got = plans.read_plans([pt.edition(lines=["2 computers", {"kind": "scan", "text": "Your own websites"}, "",
                                                  "x.example.com", 5])])[0]["lines"]
        self.assertEqual(got, [{"kind": "more", "text": "2 computers"}, {"kind": "scan", "text": "Your own websites"}])

    def test_an_offer_for_a_group(self):
        got = plans.read_plans([pt.edition(offer={"id": "class-7", "label": "Class offer", "price_paise": 499900,
                                                  "scope": "group"})])
        offer = plans.cards(got, None, pt.ENDPOINTS, False)[0]["offer"]
        self.assertEqual((offer["scope"], offer["banner"]),
                         ("group", "Class offer: Security Edition for " + pt.RUPEE + "4,999."))

    def test_a_plan_in_use_that_is_hidden_still_gives_the_others_their_buttons(self):
        got = plans.read_plans([pt.edition("student", "Free Edition", 1, free=True), pt.edition("enterprise", "Ultimate", 3)])
        with_rank = plans.cards(got, "security", pt.ENDPOINTS, current_rank=2)
        self.assertEqual([(c["action"], c["current"], c["emphasis"]) for c in with_rank],
                         [("downgrade", False, False), ("upgrade", False, True)])
        for rank in (None, "2", True, -1):
            self.assertEqual([c["action"] for c in plans.cards(got, "security", pt.ENDPOINTS, current_rank=rank)], ["get", "get"])
        # one that has run out has nothing to upgrade from
        self.assertEqual([c["action"] for c in plans.cards(got, "security", pt.ENDPOINTS, True, False, current_rank=2)],
                         ["get", "get"])


@unittest.skipUnless(base.HAS_UNIX, "needs unix sockets with peer credentials")
class TheService(base.ServerCase):
    """The control service with a stand-in website."""

    def setUp(self):
        super().setUp()
        self.site = standin.PlansServer().start()
        self.addCleanup(self.site.stop)
        os.environ["SPECTRANOX_PLANS_API"] = self.site.url           # the sandbox puts the old value back
        self.details = DetailLog(self, guard)

    def says(self, *notices, banners=()):
        self.site.set_plans(answer(notices, banners))
        self.clock.t += 60                                             # past the time an answer is kept
        return self.call("plans.get")

    def told(self, **kw):
        return {n["id"]: n for n in hub.notices(**kw) if n["id"].startswith("tn-")}

    def test_plans_get_gives_the_plans_and_puts_the_messages_into_the_state(self):
        self.activate()
        got = self.says(notice(), banners=[banner()])
        self.assertEqual(sorted(got), ["code", "fetched", "ok", "plans", "reason"])
        self.assertEqual([p["id"] for p in got["plans"]], ["student", "security", "enterprise"])
        self.assertEqual(self.site.received[-1]["path"], f"/api/security-os.php?editions=1&device={DEVICE}&licence={KH}")
        listed = [n for n in self.call("notices.list") if n["id"] == "tn-000000000001"][0]
        self.assertEqual((listed["title"], listed["read"], listed["popup"], listed["source"], listed["url_ok"]),
                         ("Class on Monday", False, True, "website", False))
        with open(hub.STATE_PATH, encoding="utf-8") as fh:             # what the bell and the pop-ups read
            state = json.load(fh)
        self.assertIn("tn-000000000001", [n["id"] for n in state["notices"]])
        self.assertEqual([b["id"] for b in self.call("state")["banners"]], ["b-000000000001"])
        self.assertEqual([b["id"] for b in hub.banners(place="desktop")], ["b-000000000001"])

    def test_a_computer_without_a_license_is_asked_for_too(self):
        self.says(notice(scope="user"), banners=[banner(places=["licence"])])
        self.assertEqual(self.site.received[-1]["path"], "/api/security-os.php?editions=1&device=" + DEVICE)
        self.assertEqual(len(hub.banners(place="licence")), 1)
        self.assertEqual(list(self.told()), ["tn-000000000001"])

    def test_a_notice_of_the_database_and_one_of_the_website_stand_side_by_side(self):
        hub.apply_public({"notices": {"n-1": {"title": "From the database", "body": "x", "created": "2026-12-20T10:00:00Z"}}})
        self.says(notice())
        self.assertEqual([n["id"] for n in hub.notices() if not n["id"].startswith("sys-")], ["tn-000000000001", "n-1"])
        self.says()
        self.assertEqual([n["id"] for n in hub.notices() if not n["id"].startswith("sys-")], ["n-1"])

    def test_a_read_notice_stays_read_and_one_that_is_gone_leaves(self):
        self.says(notice(1), notice(2))
        self.call("notices.ack", {"id": "tn-000000000001"})
        self.assertEqual({k: n["read"] for k, n in self.told().items()}, {"tn-000000000001": True, "tn-000000000002": False})
        self.says(notice(1), notice(2, title="Another title"))
        self.assertEqual({k: n["read"] for k, n in self.told().items()}, {"tn-000000000001": True, "tn-000000000002": False})
        self.says(notice(1))
        self.assertEqual(list(self.told()), ["tn-000000000001"])
        self.says()
        self.assertEqual(self.told(), {})
        self.says(notice(1))                                            # back again: it was read already
        self.assertTrue(self.told()["tn-000000000001"]["read"])

    def test_the_last_answer_stays_when_the_website_does_not_answer(self):
        self.says(notice(), banners=[banner()])
        for how in ("error", "not-json", "wrong-json", "not-found", "huge"):
            self.site.answer = how
            self.clock.t += 60
            got = self.call("plans.get")
            self.assertFalse(got["ok"], how)
            assert_answer_plain(got)
            self.assertEqual((len(self.told()), len(hub.banners(place="plans"))), (1, 1), how)
        for editions in (float("nan"), answer()["editions"]):           # json writes NaN and Infinity as they are
            for banners, notices in ((float("inf"), []), ([], None), ("x", {}), (None, 7)):
                self.site.answer = "ok"
                self.site.set_plans(dict(answer(), editions=editions, banners=banners, notices=notices))
                self.clock.t += 60
                self.call("plans.get")
                self.assertEqual((len(self.told()), len(hub.banners(place="plans"))), (1, 1), (editions, banners, notices))
        hub.rebuild_state()                                             # ... also after a restart of the service
        self.assertEqual((len(self.told()), len(hub.banners(place="plans"))), (1, 1))
        self.site.answer = "ok"
        self.site.set_plans({"success": True, "enabled": True, "editions": []})        # an old website: none
        self.clock.t += 60
        self.call("plans.get")
        self.assertEqual((self.told(), hub.banners(place="plans")), ({}, []))

    def test_an_ended_notice_and_an_ended_banner_leave_without_a_new_answer(self):
        soon = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 2))
        self.says(notice(expires=soon), notice(2, expires="2020-01-01T00:00:00Z"),
                  banners=[banner(ends=(plans.india_today() - datetime.timedelta(1)).isoformat()),
                           banner(2, ends=plans.india_today().isoformat())])
        self.assertEqual(list(self.told()), ["tn-000000000001"])
        self.assertEqual([b["id"][-1] for b in hub.banners(place="plans")], ["2"])
        time.sleep(2.2)
        self.assertEqual(self.told(), {})

    def test_what_was_meant_for_one_license_is_not_shown_with_another(self):
        self.activate(KH)
        self.says(notice(), banners=[banner(1, scope="user"), banner(2, scope="group"), banner(3)])
        self.assertEqual(len(hub.banners(place="plans")), 3)
        self.activate(KH2)
        hub.rebuild_state()
        self.assertEqual(self.told(), {})
        self.assertEqual([b["id"][-1] for b in hub.banners(place="plans")], ["3"])

    def test_the_link_of_a_notice_is_a_button_only_on_a_trusted_host(self):
        hub.write_json(hub.BAKED_CONFIG_PATH, {"trusted_link_hosts": ["spectranox.in"]})
        self.says(notice(1, url="https://spectranox.in/class", url_label="Open"), notice(2, url="https://evil.example.com/"))
        self.assertEqual({k[-1]: n["url_ok"] for k, n in self.told().items()}, {"1": True, "2": False})

    def test_questions_at_the_same_time_share_one_request(self):
        self.site.answer, self.site.delay = "slow", 0.6
        got = []
        threads = [threading.Thread(target=lambda: got.append(self.call("plans.get")["ok"])) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        self.assertEqual((got, len(self.site.received)), ([True] * 6, 1))
        self.clock.t += dmod.SITE_KEEP_SEC + 1
        self.call("plans.get")
        self.assertEqual(len(self.site.received), 2)
        self.activate()                                                 # another license is another question
        self.call("plans.get")
        self.assertEqual(len(self.site.received), 3)

    def test_one_question_ends_before_the_service_gives_up_on_a_request(self):
        self.assertLess(2 * dmod.SITE_FETCH_TIMEOUT, dmod.OP_TIMEOUT)
        self.assertTrue(3000 <= dmod.SITE_ASK_SEC <= 3700)

    def test_a_program_that_asks_without_end_is_held_back(self):
        codes = []
        for _ in range(dmod.USER_RATES["plans.get"] + 2):
            try:
                self.call("plans.get")
                codes.append("ok")
            except hub.ControlError as exc:
                codes.append(exc.code)
        self.assertEqual(codes[-2:], ["rate", "rate"])
        self.assertLessEqual(len(self.site.received), 2)

    def test_a_missing_library_is_a_plain_refusal_and_the_state_still_builds(self):
        self.says(notice(), banners=[banner()])
        with mock.patch.object(dmod, "_optional", return_value=None):
            self.clock.t += 60
            self.assertEqual(self.code_of("plans.get"), "part_missing")
        with mock.patch.object(hub, "_load_sibling", side_effect=ImportError("/usr/local/lib/x")):
            state, _changed = hub.rebuild_state()
            self.assertEqual((state["banners"], hub.banners(place="plans")), ([], []))

    def test_a_damaged_file_of_the_last_answer_is_no_answer(self):
        self.says(notice(), banners=[banner()])
        for raw in ("", "{", "[]", '"x"', '{"notices": 5, "banners": {"a": 1}}', '{"banners": [{"id": "b-1"}], "notices": [null]}'):
            with open(hub.WEBSITE_CACHE, "w", encoding="utf-8") as fh:
                fh.write(raw)
            hub.rebuild_state()
            self.assertEqual((self.told(), hub.banners(place="plans")), ({}, []), raw)
        with open(hub.STATE_PATH, encoding="utf-8") as fh:
            state = json.load(fh)
        for odd in RUBBISH[:-1]:
            hub.write_json(hub.STATE_PATH, dict(state, banners=odd))
            self.assertEqual(hub.banners(place="plans"), [])

    def test_the_kept_answer_is_for_root_and_is_written_only_when_it_changed(self):
        self.says(notice(), banners=[banner()])
        info = os.stat(hub.WEBSITE_CACHE)
        self.assertEqual(info.st_mode & 0o777, 0o600)
        with mock.patch.object(hub, "write_json", side_effect=AssertionError("written again")):
            self.says(notice(), banners=[banner()])


class TheLoop(base.SandboxCase):
    """When the service asks by itself."""

    def run_loop(self, answers, licences=None, until=1):
        """Run site_loop on the fake clock; returns the times it asked."""
        asked, steps = [], iter(answers)
        licences = licences or (lambda t: "")

        def ask():
            asked.append((self.clock.t - 1000.0, hub._active_key_hash()))
            if len(asked) >= until:
                self.daemon.stop.set()
            got = next(steps)
            if isinstance(got, Exception):
                raise got
            return got

        def sleep(seconds):
            self.clock.t += seconds

        self.daemon.sleep = sleep
        with mock.patch.object(self.daemon, "ask_website", ask), \
                mock.patch.object(hub, "_active_key_hash", lambda: licences(self.clock.t - 1000.0)):
            self.daemon.site_loop()
        return asked

    GOOD, NONE = {"notices": [], "banners": []}, {"notices": None, "banners": None}

    def test_at_start_and_about_every_hour(self):
        times = [t for t, _l in self.run_loop([self.GOOD] * 4, until=4)]
        self.assertEqual(times[0], 0.0)
        for a, b in zip(times, times[1:]):
            self.assertTrue(3200 <= b - a <= 4000, times)

    def test_sooner_after_a_failure_and_never_in_a_rush(self):
        times = [t for t, _l in self.run_loop([self.NONE, OSError("boom"), self.NONE, self.NONE, self.NONE, self.NONE,
                                               self.GOOD, self.NONE, self.NONE], until=9)]
        gaps = [round(b - a) for a, b in zip(times, times[1:])]
        self.assertEqual(gaps[:6], [60, 120, 240, 480, 900, 900])
        self.assertGreater(gaps[6], 3000)
        self.assertEqual(gaps[7], 60)

    def test_at_once_after_another_license_was_activated(self):
        asked = self.run_loop([self.GOOD] * 2, licences=lambda t: KH if t >= 30 else "", until=2)
        self.assertEqual(asked, [(0.0, ""), (30.0, KH)])

    def test_the_service_starts_the_loop(self):
        started = []
        with mock.patch.object(dmod.threading, "Thread", side_effect=lambda **kw: started.append(kw["name"]) or mock.Mock()), \
                mock.patch.object(self.daemon, "start_server"):
            self.daemon.start()
        self.assertIn("spx-control-website", started)


if __name__ == "__main__":
    unittest.main()
