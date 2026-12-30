#!/usr/bin/env python3
"""Offers: a lower price for an edition for some days, for everyone or for one person. What is
entered is checked, the plans screens get at most one offer per edition (the person's own before
the one for everyone, never one that is over or has not started), only a role that may change
prices may make one, every change is in the audit log, and the price somebody pays is worked out
by this server.

Firebase is played by tests/fakefirebase.py and the licence database by the stand-in.
Run:  python -m unittest test_offers
"""
from __future__ import annotations

import calendar
import importlib.util
import json
import sys
import time
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fakefirebase                                              # noqa: E402
from siteclient import Website                                   # noqa: E402
from harness import MACHINE_A, MACHINE_B, MACHINE_C, OPENSSL, Case   # noqa: E402
from acenter import offers as offers_mod, security, site as site_mod   # noqa: E402

PROJECT = "spectranox-test"
SECURITY, ULTIMATE = 749900, 1649900
_serial = [0]


def phone() -> str:
    _serial[0] += 1
    return "+9198111%05d" % _serial[0]


def at(day: str, clock: str = "06:30:00") -> float:
    """The moment (UTC) of a day and time written in UTC."""
    return calendar.timegm(time.strptime(f"{day}T{clock}", "%Y-%m-%dT%H:%M:%S"))


class OfferCase(Case):
    TODAY = "2026-12-28"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.fake = fakefirebase.FakeFirebase(PROJECT, openssl=OPENSSL).start()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body

    @classmethod
    def tearDownClass(cls):
        cls.fake.stop()
        super().tearDownClass()

    def setUp(self):
        self.ok(self.root.elevate())
        site = self.app.site
        self.store.set_json_meta(site_mod.SETTINGS_KEY, {})
        for row in site.keys():
            site.delete_key(row["id"])
        site.bad_auth = security.Throttle(20, 600)
        site.bad_token = security.Throttle(30, 600)
        site.by_key = security.Throttle(1200, 600)
        site._nonces.clear()
        site._source = None
        self.ok(self.root.put("/api/settings/site", {"enabled": True, "project_id": PROJECT,
                                                     "keys_url": self.fake.url}))
        made = self.ok(self.root.post("/api/settings/site/keys", {"name": "Website (test)"}))["created"]
        self.web = Website(self.base, made["id"], made["secret"])
        # no offer and no price from an earlier test; the day is the same for every test
        self.store.run("DELETE FROM offers")
        self.store.run("DELETE FROM meta WHERE key=?", (offers_mod.PRICES_KEY,))
        self.day(self.TODAY)
        self.since = (self.store.one("SELECT MAX(seq) AS n FROM audit") or {}).get("n") or 0

    def tearDown(self):
        self.app.offers.clock = time.time

    # ---- shortcuts
    def day(self, day: str, clock: str = "06:30:00"):
        moment = at(day, clock)
        self.app.offers.clock = lambda: moment

    def later(self, days: int) -> str:
        return (date.fromisoformat(self.TODAY) + timedelta(days=days)).isoformat()

    def prices(self, **prices):
        return self.ok(self.root.put("/api/offers/prices", {"prices": prices or {
            "security": SECURITY, "enterprise": ULTIMATE}}))

    def offer(self, **body):
        body = dict({"edition": "security", "label": "New Year offer", "price_paise": 499900}, **body)
        return self.ok(self.root.post("/api/offers", body))

    def listed(self, offer_id: str) -> dict:
        rows = self.ok(self.root.get("/api/offers"))["offers"]
        return next(r for r in rows if r["id"] == offer_id)

    def sent(self, **body) -> dict:
        """What the website is told to show: {edition id: offer}."""
        return self.ok(self.web.call("offers", body))["offers"]

    def charge(self, offer="ny2027", edition="security", **body) -> dict:
        return self.ok(self.web.call("offer-check", dict(body, offer=offer, edition=edition)))

    def person(self) -> tuple:
        """(account id, ID token) of somebody who registered on the website."""
        token = self.fake.token(phone=phone())
        account = self.ok(self.web.call("account", {"id_token": token}))["account"]
        return account["id"], token

    def audit(self, action: str) -> list:
        return self.store.all("SELECT * FROM audit WHERE action=? AND seq>? ORDER BY seq", (action, self.since))


# --------------------------------------------------------------------------- #
class WhatIsEntered(OfferCase):
    def test_an_offer_needs_the_normal_price_of_its_edition(self):
        self.refused(self.root.post("/api/offers", {"edition": "security", "label": "New Year offer",
                                                    "price_paise": 499900}), 400, "no_price")
        page = self.prices()
        self.assertEqual({e["id"]: e["price_paise"] for e in page["editions"]},
                         {"student": None, "security": SECURITY, "enterprise": ULTIMATE})
        self.assertEqual([e["free"] for e in page["editions"]], [True, False, False])
        self.refused(self.root.put("/api/offers/prices", {"prices": {"security": SECURITY}}), 400, "empty")
        self.refused(self.root.put("/api/offers/prices", {"prices": {"platinum": 100}}), 404, "not_found")
        for bad in (0, -5, 7499.0, "7499", True, 10 ** 9 + 1):
            self.refused(self.root.put("/api/offers/prices", {"prices": {"security": bad}}), 400, "bad_price")
        self.refused(self.root.put("/api/offers/prices", {"prices": {}}), 400, "bad_price")
        entry = self.audit("offers.prices")[0]
        self.assertIn("Security Edition Rs 7,499", entry["summary"])
        self.assertIn('"security": 749900', entry["detail"])

    def test_what_is_entered_is_checked_and_nothing_wrong_is_kept(self):
        self.prices()
        good = {"edition": "security", "label": "New Year offer", "price_paise": 499900}
        bad = [
            ({"edition": "platinum"}, "bad_edition"), ({"edition": None}, "bad_edition"),
            ({"edition": "student"}, "no_price"),                         # the Free Edition has no price
            ({"label": ""}, "bad_label"), ({"label": "x" * 41}, "bad_label"),
            ({"label": "<b>Half price</b>"}, "bad_label"), ({"label": "Tom & Jerry"}, "bad_label"),
            ({"label": "See www.example.com"}, "bad_label"), ({"label": "Call 9812345678"}, "bad_label"),
            ({"label": "\u041d\u043e\u0432\u044b\u0439 \u0433\u043e\u0434"}, "bad_label"),
            ({"price_paise": SECURITY}, "not_lower"), ({"price_paise": SECURITY + 1}, "not_lower"),
            ({"price_paise": 0}, "bad_price"), ({"price_paise": -1}, "bad_price"),
            ({"price_paise": 4999.5}, "bad_price"), ({"price_paise": "499900"}, "bad_price"),
            ({"price_paise": True}, "bad_price"),
            ({"id": "NY 2027"}, "bad_id"), ({"id": "x" * 33}, "bad_id"), ({"id": "ny_2027"}, "bad_id"),
            ({"ends": "05-01-2027"}, "bad_date"), ({"ends": "2027-02-30"}, "bad_date"),
            ({"starts": "tomorrow"}, "bad_date"),
            ({"starts": self.later(5), "ends": self.later(4)}, "bad_date"),
            ({"ends": self.later(-1)}, "bad_date"),                       # already over
            ({"scope": "some"}, "bad_scope"),
            ({"scope": "user"}, "bad_target"),                            # nobody named
            ({"scope": "user", "device": "my laptop"}, "bad_target"),
            ({"scope": "user", "license": "abc"}, "bad_target"),
            ({"scope": "user", "user_id": "u-000000000000"}, "bad_target"),   # no such person
        ]
        for change, code in bad:
            with self.subTest(change=change):
                self.refused(self.root.post("/api/offers", dict(good, **change)), 400, code)
        self.assertEqual(self.ok(self.root.get("/api/offers"))["offers"], [])
        self.assertEqual(self.sent(), {})

    def test_a_name_is_taken_only_when_the_laptop_shows_it(self):
        """The same list of names on all three sides: here, the website (reports/admin-role-audience/
        tests/t3.py) and the reader of the laptop itself."""
        self.prices()
        names = json.loads((HERE / "offer-names.json").read_text("utf-8"))
        spec = importlib.util.spec_from_file_location("spx_plans_reader", HERE.parents[3] / "llm" / "spectranox_plans.py")
        reader = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reader)
        today = datetime.strptime(self.app.offers.today(), "%Y-%m-%d").date()

        def shown(offer) -> str:
            plan = {"id": "security", "label": "Security Edition", "rank": 2, "price_paise": SECURITY,
                    "for_sale": True, "months": 12, "lines": [], "offer": offer}
            got = reader.read_plans([plan], today)[0]["offer"]
            return got["label"] if got else ""

        for name in names["shown"]:
            with self.subTest(shown=name):
                offer = self.offer(label=name)["offer"]
                self.assertEqual(shown(self.sent()["security"]), name)
                self.ok(self.root.post(f"/api/offers/{offer}/end"))
        for name in names["refused"]:
            with self.subTest(refused=name):
                self.assertEqual(shown({"id": "x", "label": name, "price_paise": 499900, "scope": "all"}), "")
                self.refused(self.root.post("/api/offers", {"edition": "security", "label": name,
                                                            "price_paise": 499900}), 400, "bad_label")
        self.assertEqual(self.sent(), {})
        # one that was kept before this rule: the laptop still gets the offer, under a plain name
        offer = self.offer()["offer"]
        self.store.run("UPDATE offers SET label=? WHERE id=?", ("New Year 2026-2027", offer))
        self.assertEqual(shown(self.sent()["security"]), "Special offer")

    def test_an_offer_is_kept_as_entered_and_its_short_name_is_unique(self):
        self.prices()
        page = self.offer(id="ny2027", label="  New   Year offer ", ends="2027-01-05")
        self.assertEqual(page["offer"], "ny2027")
        row = self.listed("ny2027")
        self.assertEqual((row["label"], row["price_paise"], row["normal_paise"], row["ends"], row["scope"],
                          row["state"], row["edition_label"], row["whom"]),
                         ("New Year offer", 499900, SECURITY, "2027-01-05", "all", "active", "Security Edition",
                          {"text": "Everyone"}))
        self.refused(self.root.post("/api/offers", {"id": "ny2027", "edition": "enterprise", "label": "Another",
                                                    "price_paise": 999900}), 409, "id_taken")
        # without a short name one is made from the name
        made = self.offer(edition="enterprise", label="Republic Day: 20% off!", price_paise=1299900)["offer"]
        self.assertEqual(made, "republic-day-20-off")
        self.assertRegex(made, r"^[a-z0-9-]{1,32}$")

    def test_two_offers_for_the_same_people_cannot_run_on_the_same_day(self):
        self.prices()
        self.offer(id="ny2027", ends="2027-01-05")
        self.refused(self.root.post("/api/offers", {"edition": "security", "label": "Another", "price_paise": 399900,
                                                    "starts": "2027-01-05", "ends": "2027-01-10"}), 409, "overlap")
        self.offer(id="pongal", label="Pongal offer", starts="2027-01-06", ends="2027-01-16")   # the day after
        self.offer(id="ultimate", edition="enterprise", price_paise=999900)                    # another edition
        self.offer(id="one", scope="user", device=MACHINE_A, price_paise=299900)               # other people
        self.refused(self.root.patch("/api/offers/pongal", {"starts": "2027-01-01"}), 409, "overlap")


# --------------------------------------------------------------------------- #
class Changing(OfferCase):
    def test_an_offer_is_running_coming_up_or_ended(self):
        self.prices()
        self.offer(id="now", ends=self.later(8))
        self.offer(id="soon", label="Next month", starts=self.later(20), ends=self.later(30))
        page = self.ok(self.root.get("/api/offers"))
        self.assertEqual(page["counts"], {"active": 1, "scheduled": 1, "ended": 0})
        self.assertEqual(page["today"], self.TODAY)
        self.assertEqual({r["id"]: r["state"] for r in page["offers"]}, {"now": "active", "soon": "scheduled"})
        self.day(self.later(8), "18:29:59")                 # 23:59:59 in India on the last day
        self.assertEqual(self.listed("now")["state"], "active")
        self.day(self.later(8), "18:30:00")                 # midnight there
        self.assertEqual(self.listed("now")["state"], "ended")
        self.day(self.later(19), "18:30:00")                # the first day of the other one begins
        self.assertEqual(self.listed("soon")["state"], "active")

    def test_changing_and_ending_early_and_the_audit_log(self):
        self.prices()
        self.offer(id="ny2027", ends="2027-01-05")
        self.ok(self.root.patch("/api/offers/ny2027", {"price_paise": 449900, "ends": "2027-01-10"}))
        row = self.listed("ny2027")
        self.assertEqual((row["price_paise"], row["ends"], row["edition"]), (449900, "2027-01-10", "security"))
        self.refused(self.root.patch("/api/offers/ny2027", {"price_paise": 449900}), 400, "empty")
        self.refused(self.root.patch("/api/offers/ny2027", {"price_paise": SECURITY}), 400, "not_lower")
        self.refused(self.root.patch("/api/offers/ny2027", {"edition": "enterprise"}), 400, "bad_edition")
        self.refused(self.root.patch("/api/offers/nothing", {"price_paise": 1}), 404, "not_found")
        self.assertEqual(self.sent()["security"]["price_paise"], 449900)

        self.ok(self.root.post("/api/offers/ny2027/end"))
        row = self.listed("ny2027")
        self.assertEqual((row["state"], row["ended_by"]), ("ended", self.root_email))
        self.assertTrue(row["ended_at"])
        self.assertEqual(self.sent(), {})                                   # gone from the plans screens at once
        self.refused(self.root.post("/api/offers/ny2027/end"), 409, "ended")
        self.refused(self.root.patch("/api/offers/ny2027", {"ends": "2027-02-01"}), 409, "ended")
        self.refused(self.root.post("/api/offers/nothing/end"), 404, "not_found")

        made, changed, ended = (self.audit(a) for a in ("offers.create", "offers.change", "offers.end"))
        self.assertEqual([len(made), len([e for e in changed if e["outcome"] == "ok"]),
                          len([e for e in ended if e["outcome"] == "ok"])], [1, 1, 1])
        self.assertEqual((made[0]["actor"], made[0]["target_type"], made[0]["target_id"], made[0]["outcome"]),
                         (self.root_email, "offer", "ny2027", "ok"))
        self.assertEqual(made[0]["summary"], "Made the offer New Year offer: Security Edition for Rs 4,999 "
                                             "until 2027-01-05, for everyone")
        self.assertIn('"normal_paise": 749900', made[0]["detail"])
        ok_change = next(e for e in changed if e["outcome"] == "ok")
        self.assertIn('"changed": ["ends", "price_paise"]', ok_change["detail"])
        self.assertIn('"price_paise": 499900', ok_change["detail"])          # what it was before
        self.assertIn("before its last day", next(e for e in ended if e["outcome"] == "ok")["summary"])
        # a refused change is in the log too, as failed
        self.assertTrue([e for e in changed if e["outcome"] == "failed"])
        self.assertTrue(self.ok(self.root.get("/api/audit/verify"))["ok"])

    def test_only_a_role_that_may_change_prices_may_make_an_offer(self):
        self.prices()
        self.offer(id="ny2027")
        body = {"edition": "enterprise", "label": "Mine", "price_paise": 100}
        for role in ("license_admin", "policy_admin", "helpdesk", "auditor"):
            with self.subTest(role=role):
                other = self.admin(role)
                self.ok(other.elevate())
                page = self.ok(other.get("/api/offers"))                    # they may look
                self.assertEqual([r["id"] for r in page["offers"]], ["ny2027"])
                self.assertNotIn("choices", page)
                self.refused(other.post("/api/offers", body), 403, "forbidden")
                self.refused(other.patch("/api/offers/ny2027", {"price_paise": 100}), 403, "forbidden")
                self.refused(other.post("/api/offers/ny2027/end"), 403, "forbidden")
                self.refused(other.put("/api/offers/prices", {"prices": {"security": 100}}), 403, "forbidden")
        denied = [e for a in ("offers.create", "offers.change", "offers.end", "offers.prices")
                  for e in self.audit(a) if e["outcome"] == "denied"]
        self.assertEqual(len(denied), 16)
        # a super administrator is asked for the password again first
        second = self.admin("super_admin")
        self.refused(second.post("/api/offers", body), 403, "elevation_required")
        self.refused(second.post("/api/offers/ny2027/end"), 403, "elevation_required")
        self.ok(second.elevate())
        self.assertIn("choices", self.ok(second.get("/api/offers")))
        self.ok(second.post("/api/offers", body))
        # nobody who is not signed in, and the website's key opens only the website's calls
        self.refused(self.browser().get("/api/offers"), 401, "signed_out")
        self.refused(self.browser().call("POST", "/site/v1/offers", {}), 401, "not_authenticated")
        row = self.listed("ny2027")
        self.assertEqual((row["price_paise"], row["state"]), (499900, "active"))
        self.assertEqual(self.ok(self.root.get("/api/offers"))["editions"][1]["price_paise"], SECURITY)


# --------------------------------------------------------------------------- #
class WhatThePlansScreensGet(OfferCase):
    def test_an_offer_for_everyone_goes_to_everyone_in_the_agreed_shape(self):
        self.prices()
        self.offer(id="ny2027", ends="2027-01-05")
        want = {"id": "ny2027", "label": "New Year offer", "price_paise": 499900, "ends": "2027-01-05", "scope": "all"}
        self.assertEqual(self.sent(), {"security": want})
        self.assertEqual(self.sent(device=MACHINE_A), {"security": want})
        self.assertEqual(self.sent(device="not a device id"), {"security": want})
        answer = self.ok(self.web.call("offers", {}))
        self.assertEqual(answer["prices"], {"security": SECURITY, "enterprise": ULTIMATE})
        # no last day: no "ends"
        self.offer(id="open", edition="enterprise", label="Launch price", price_paise=1299900)
        self.assertEqual(self.sent()["enterprise"],
                         {"id": "open", "label": "Launch price", "price_paise": 1299900, "scope": "all"})

    def test_a_person_s_own_offer_wins_over_the_one_for_everyone(self):
        self.prices()
        self.offer(id="ny2027", ends="2027-01-05")
        self.offer(id="for-asha", label="Thank you offer", price_paise=599900, scope="user", device=MACHINE_A)
        mine = self.sent(device=MACHINE_A)["security"]
        # the person's own offer is sent although the one for everyone is cheaper
        self.assertEqual(mine, {"id": "for-asha", "label": "Thank you offer", "price_paise": 599900, "scope": "user"})
        self.assertEqual(self.sent(device=MACHINE_B)["security"]["id"], "ny2027")       # another computer
        self.assertEqual(self.sent()["security"]["id"], "ny2027")                       # no computer named
        # when the person's own offer is over, they get the one for everyone again
        self.ok(self.root.post("/api/offers/for-asha/end"))
        self.assertEqual(self.sent(device=MACHINE_A)["security"]["id"], "ny2027")

    def test_an_offer_for_a_licence_or_an_account_reaches_their_computers_only(self):
        self.prices()
        user_id, token = self.person()
        theirs, other = self.issue(2, "student")
        self.store.set_license_meta(theirs["hash"], user_id=user_id)
        self.activate(theirs["hash"], MACHINE_A)
        self.activate(other["hash"], MACHINE_B)
        self.offer(id="for-licence", scope="user", license=other["hash"], price_paise=399900)
        self.offer(id="for-account", scope="user", user_id=user_id, price_paise=299900, edition="enterprise")
        self.assertEqual({k: v["id"] for k, v in self.sent(device=MACHINE_B).items()}, {"security": "for-licence"})
        self.assertEqual({k: v["id"] for k, v in self.sent(device=MACHINE_A).items()}, {"enterprise": "for-account"})
        self.assertEqual(self.sent(device=MACHINE_C), {})
        self.assertEqual(self.sent(), {})
        # the signed-in person on the website's price page sees their own offer too
        self.assertEqual({k: v["id"] for k, v in self.sent(id_token=token).items()}, {"enterprise": "for-account"})
        row = self.listed("for-account")
        self.assertEqual((row["whom"]["text"], row["whom"]["user"]["id"]), ("One person", user_id))
        self.assertEqual(self.listed("for-licence")["whom"]["license"]["hash"], other["hash"])

    def test_an_offer_that_is_over_or_has_not_started_is_never_sent(self):
        self.prices()
        self.offer(id="ny2027", starts=self.later(2), ends=self.later(8))
        self.offer(id="for-asha", scope="user", device=MACHINE_A, price_paise=399900,
                   starts=self.later(2), ends=self.later(8))
        for device in ("", MACHINE_A):
            with self.subTest(device=device):
                self.day(self.TODAY)
                self.assertEqual(self.sent(device=device), {})                  # not started
                self.day(self.later(1), "18:29:59")
                self.assertEqual(self.sent(device=device), {})                  # one second before its first day
                self.day(self.later(1), "18:30:00")
                self.assertEqual(self.sent(device=device)["security"]["id"], "for-asha" if device else "ny2027")
                self.day(self.later(8), "18:29:59")
                self.assertIn("security", self.sent(device=device))             # the last second of its last day
                self.day(self.later(8), "18:30:00")
                self.assertEqual(self.sent(device=device), {})                  # over
                self.day(self.later(400))
                self.assertEqual(self.sent(device=device), {})

    def test_an_offer_that_is_not_lower_than_the_normal_price_is_never_sent(self):
        self.prices()
        self.offer(id="ny2027")
        self.assertIn("security", self.sent())
        # the website says its normal price is now at or under the offer price
        self.assertEqual(self.sent(prices={"security": 499900}), {})
        self.assertEqual(self.sent(prices={"security": 400000}), {})
        self.assertIn("security", self.sent(prices={"security": 499901}))
        self.assertIn("security", self.sent(prices={"security": "free", "enterprise": -1}))   # not a price: ignored
        # the same when the normal price is lowered here
        self.prices(security=450000)
        self.assertEqual(self.sent(), {})
        row = self.listed("ny2027")
        self.assertEqual((row["state"], row["held"]), ("active", True))
        self.prices(security=None)                                   # no normal price at all
        self.assertEqual(self.sent(), {})


# --------------------------------------------------------------------------- #
class WhatSomebodyPays(OfferCase):
    def test_the_offer_price_is_charged_only_while_the_offer_holds(self):
        self.prices()
        self.offer(id="ny2027", starts=self.later(1), ends=self.later(8))
        self.offer(id="ultimate", edition="enterprise", price_paise=999900)
        got = self.charge()
        self.assertEqual((got["valid"], got["reason"], got["price_paise"], got["list_paise"], got["offer"]),
                         (False, "not_started", SECURITY, SECURITY, None))
        self.assertEqual(got["message"], "This offer has not started yet.")
        self.day(self.later(1))
        got = self.charge()
        self.assertEqual((got["valid"], got["price_paise"], got["list_paise"], got["reason"]),
                         (True, 499900, SECURITY, ""))
        self.assertEqual(got["offer"], {"id": "ny2027", "label": "New Year offer", "price_paise": 499900,
                                        "ends": self.later(8), "scope": "all"})
        # a price in the request is not a price: only this server's records count
        got = self.charge(price_paise=100, total=100, list_paise=100)
        self.assertEqual((got["valid"], got["price_paise"]), (True, 499900))
        # an offer of another edition, or one that does not exist, gives the normal price
        for offer, edition, why, price in (("ultimate", "security", "other_edition", SECURITY),
                                           ("ny2027", "enterprise", "other_edition", ULTIMATE),
                                           ("nothing", "security", "unknown", SECURITY),
                                           ("NY2027", "security", "unknown", SECURITY),
                                           (None, "security", "unknown", SECURITY),
                                           ({"id": "ny2027"}, "security", "unknown", SECURITY),
                                           ("ny2027", "platinum", "other_edition", None),
                                           ("ny2027", None, "other_edition", None)):
            with self.subTest(offer=offer, edition=edition):
                got = self.charge(offer, edition)
                self.assertEqual((got["valid"], got["reason"], got["price_paise"], got["offer"]),
                                 (False, why, price, None))
        # the website's own normal price is the one that counts for "lower"
        self.assertEqual(self.charge(prices={"security": 499900})["reason"], "not_lower")
        got = self.charge(prices={"security": 899900})
        self.assertEqual((got["valid"], got["price_paise"], got["list_paise"]), (True, 499900, 899900))
        # after the last day, and after it was ended by hand
        self.day(self.later(8), "18:30:00")
        got = self.charge()
        self.assertEqual((got["valid"], got["reason"], got["price_paise"]), (False, "ended", SECURITY))
        self.ok(self.root.post("/api/offers/ultimate/end"))
        got = self.charge("ultimate", "enterprise")
        self.assertEqual((got["valid"], got["reason"], got["price_paise"]), (False, "ended", ULTIMATE))

    def test_one_person_s_offer_is_charged_to_that_person_only(self):
        self.prices()
        asha, asha_token = self.person()
        ravi, ravi_token = self.person()
        theirs = self.issue(1, "student")[0]
        self.store.set_license_meta(theirs["hash"], user_id=asha)
        self.activate(theirs["hash"], MACHINE_A)
        self.offer(id="for-account", scope="user", user_id=asha, price_paise=399900)
        self.offer(id="for-licence", scope="user", license=theirs["hash"], price_paise=999900, edition="enterprise")

        got = self.charge("for-account", id_token=asha_token)
        self.assertEqual((got["valid"], got["price_paise"], got["offer"]["scope"]), (True, 399900, "user"))
        got = self.charge("for-licence", "enterprise", id_token=asha_token)
        self.assertEqual((got["valid"], got["price_paise"]), (True, 999900))
        for offer, edition, price in (("for-account", "security", SECURITY), ("for-licence", "enterprise", ULTIMATE)):
            with self.subTest(offer=offer):
                got = self.charge(offer, edition, id_token=ravi_token)              # somebody else
                self.assertEqual((got["valid"], got["reason"], got["price_paise"], got["offer"]),
                                 (False, "not_yours", price, None))
                got = self.charge(offer, edition)                                   # nobody signed in
                self.assertEqual((got["valid"], got["reason"], got["price_paise"]), (False, "unknown", price))
                # naming the owner's computer does not make somebody else the owner
                got = self.charge(offer, edition, id_token=ravi_token, device=MACHINE_A)
                self.assertEqual((got["valid"], got["price_paise"]), (False, price))
                got = self.charge(offer, edition, device=MACHINE_A)
                self.assertEqual((got["valid"], got["price_paise"]), (False, price))
        # a sign-in that is not valid is refused as everywhere, not treated as "nobody"
        self.refused(self.web.call("offer-check", {"offer": "for-account", "edition": "security",
                                                   "id_token": "not.a.token"}), 401)

    def test_an_offer_for_one_computer(self):
        self.prices()
        asha, asha_token = self.person()
        ravi, ravi_token = self.person()
        theirs = self.issue(1, "student")[0]
        self.store.set_license_meta(theirs["hash"], user_id=asha)
        self.activate(theirs["hash"], MACHINE_A)
        self.offer(id="for-a", scope="user", device=MACHINE_A, price_paise=399900)
        self.offer(id="for-c", scope="user", device=MACHINE_C, price_paise=999900, edition="enterprise")
        # computer A is on Asha's licence: the offer is hers, whoever names the computer
        self.assertTrue(self.charge("for-a", id_token=asha_token)["valid"])
        self.assertTrue(self.charge("for-a", id_token=asha_token, device=MACHINE_A)["valid"])
        self.assertFalse(self.charge("for-a", id_token=ravi_token, device=MACHINE_A)["valid"])
        self.assertFalse(self.charge("for-a", device=MACHINE_A)["valid"])
        # computer C has no licence yet: the buyer who comes from it (signed in) gets its offer
        got = self.charge("for-c", "enterprise", id_token=ravi_token, device=MACHINE_C)
        self.assertEqual((got["valid"], got["price_paise"]), (True, 999900))
        self.assertFalse(self.charge("for-c", "enterprise", id_token=ravi_token)["valid"])            # not from it
        self.assertFalse(self.charge("for-c", "enterprise", id_token=ravi_token, device=MACHINE_B)["valid"])
        self.assertFalse(self.charge("for-c", "enterprise", device=MACHINE_C)["valid"])               # not signed in
        self.assertEqual(self.sent(device=MACHINE_C)["enterprise"]["id"], "for-c")                    # but it is shown there

    def test_an_order_at_the_offer_price_is_in_the_audit_log(self):
        self.prices()
        self.offer(id="ny2027")
        self.assertTrue(self.charge()["valid"])                             # a price that is only shown
        self.assertEqual(self.audit("site.offer.used"), [])
        self.assertFalse(self.charge("nothing", order="SX-00000001")["valid"])
        self.assertEqual(self.audit("site.offer.used"), [])
        self.assertTrue(self.charge(order="SX-1A2B3C4D")["valid"])
        entry = self.audit("site.offer.used")[0]
        self.assertEqual((entry["target_type"], entry["target_id"], entry["actor"]),
                         ("offer", "ny2027", "website (Website (test))"))
        self.assertIn('"order": "SX-1A2B3C4D"', entry["detail"])
        self.assertIn('"price_paise": 499900', entry["detail"])

    def test_the_file_for_a_website_that_keeps_its_own_price_list(self):
        self.prices()
        asha, _ = self.person()
        theirs = self.issue(1, "student")[0]
        self.store.set_license_meta(theirs["hash"], user_id=asha)
        self.activate(theirs["hash"], MACHINE_A)
        self.offer(id="ny2027", ends=self.later(8))
        self.offer(id="soon", label="Next month", starts=self.later(20), ends=self.later(30))
        self.offer(id="for-asha", scope="user", user_id=asha, device=MACHINE_C, price_paise=399900, edition="enterprise")
        self.offer(id="gone", label="Old one", edition="enterprise", price_paise=1499900)
        self.ok(self.root.post("/api/offers/gone/end"))
        status, raw = self.root.call("GET", "/api/offers/export", raw=True)
        self.assertEqual(status, 200)
        self.assertIn("attachment", self.root.last_headers.get("Content-Disposition"))
        text = raw.decode("utf-8")
        for private in ("@", "+91", "Spectranox user"):
            self.assertNotIn(private, text)                                 # no names, addresses or numbers
        import json
        got = json.loads(text)
        self.assertEqual((got["format"], got["today"], got["timezone_minutes"]), (1, self.TODAY, 330))
        self.assertEqual(got["prices"], {"security": SECURITY, "enterprise": ULTIMATE})
        by_id = {o["id"]: o for o in got["offers"]}
        self.assertEqual(sorted(by_id), ["for-asha", "ny2027", "soon"])     # the ended one is not in it
        self.assertEqual(by_id["ny2027"], {"id": "ny2027", "edition": "security", "label": "New Year offer",
                                           "price_paise": 499900, "scope": "all", "starts": None,
                                           "ends": self.later(8)})
        self.assertEqual((by_id["soon"]["starts"], by_id["soon"]["ends"]), (self.later(20), self.later(30)))
        self.assertEqual((by_id["for-asha"]["devices"], by_id["for-asha"]["licences"], by_id["for-asha"]["scope"]),
                         (sorted([MACHINE_A, MACHINE_C]), [theirs["hash"]], "user"))
        self.assertNotIn("user_id", by_id["for-asha"])
        self.refused(self.browser().get("/api/offers/export"), 401, "signed_out")


if __name__ == "__main__":
    unittest.main()
