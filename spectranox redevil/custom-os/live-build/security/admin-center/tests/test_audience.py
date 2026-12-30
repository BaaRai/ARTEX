#!/usr/bin/env python3
"""Audiences, and what is sent to them: who something is for (everyone, some groups, one person)
is answered in one place for offers, banners, notices and plans. Groups an administrator fills by
hand and groups that are worked out (by edition, by licence state); the most specific audience
wins; banners open only what is on a fixed list; a notice for everyone still travels as it always
did; the plans are one price list; one answer per computer carries all of it and nothing about
anybody else; only a role that may change prices may change any of it, and every change is in
the audit log.

Firebase is played by tests/fakefirebase.py and the licence database by the stand-in.
Run:  python -m unittest test_audience
"""
from __future__ import annotations

import json
import sys
import unittest
from unittest import mock
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from test_offers import SECURITY, ULTIMATE, OfferCase                # noqa: E402
from harness import MACHINE_A, MACHINE_B, MACHINE_C                  # noqa: E402
from acenter import audience as audience_mod, banners as banners_mod, plans as plans_mod   # noqa: E402

MACHINE_D = "d1b2c3d4e5f6a1b2c3d4e5f6"
ALL = {"kind": "all"}


def groups(*ids) -> dict:
    return {"kind": "groups", "groups": list(ids)}


class AudienceCase(OfferCase):
    def setUp(self):
        super().setUp()
        for table in ("audience_groups", "audience_members", "banners", "targeted_notices", "plan_overrides"):
            self.store.run(f"DELETE FROM {table}")
        self.store.run("DELETE FROM meta WHERE key=?", (plans_mod.PLANS_KEY,))
        # no computer and no owner from an earlier test of the class
        self.store.run("DELETE FROM license_meta")
        self.store.run("DELETE FROM user_devices")
        self.db.write(self.m.ACTIVATIONS, None)
        self.backend.forget()

    # ---- shortcuts
    def group(self, name="Batch 12", *members, **more) -> str:
        made = self.ok(self.root.post("/api/audiences", dict({"name": name}, **more)))["group"]
        if members:
            self.ok(self.root.post(f"/api/audiences/{made}/members",
                                   {"add": [{"kind": k, "ref": r} for k, r in members]}))
        return made

    def banner(self, **body) -> str:
        body = dict({"title": "New Year offer", "text": "Security Edition for less until 5 January.",
                     "places": ["plans"]}, **body)
        return self.ok(self.root.post("/api/banners", body))["banner"]

    def notice(self, audience, **body) -> str:
        body = dict({"title": "Lab closed on Friday", "body": "The exam lab is closed on Friday.",
                     "audience": audience}, **body)
        return self.ok(self.root.post("/api/notices", body))["id"]

    def device(self, **body) -> dict:
        """The one answer for a computer, as the website gets it."""
        return self.ok(self.web.call("for-device", body))

    def licence(self, edition="student", machine=None, owner=None) -> str:
        h = self.issue(1, edition)[0]["hash"]
        if owner:
            self.store.set_license_meta(h, user_id=owner)
        if machine:
            self.activate(h, machine)
        self.backend.forget()
        return h

    def member_of(self, audience, **who) -> bool:
        a = self.app.audiences
        return a.includes(audience, a.who(who.get("device", ""), who.get("user_id", ""), who.get("licence", "")),
                          who.get("paying", False))


# --------------------------------------------------------------------------- #
class Groups(AudienceCase):
    def test_a_group_is_made_renamed_filled_and_removed_only_when_unused(self):
        user_id, _ = self.person()
        lic = self.licence(machine=MACHINE_A)
        gid = self.group("Batch 12", description="Final-year students")
        self.assertRegex(gid, r"^ag-[0-9a-f]{12}$")
        for bad, code in (({"name": ""}, "bad_name"), ({"name": "x" * 61}, "bad_name"),
                          ({"name": "<b>Batch</b>"}, "bad_name"), ({"name": "See www.example.com"}, "bad_name"),
                          ({"name": "batch 12"}, "name_taken"), ({"name": "Ok", "description": "y" * 201}, "bad_description")):
            with self.subTest(bad=bad):
                self.refused(self.root.post("/api/audiences", bad), 409 if code == "name_taken" else 400, code)
        self.ok(self.root.patch(f"/api/audiences/{gid}", {"name": "Batch 12 exam lab"}))
        self.refused(self.root.patch(f"/api/audiences/{gid}", {"name": "Batch 12 exam lab"}), 400, "empty")
        self.refused(self.root.patch("/api/audiences/ag-000000000000", {"name": "Nobody"}), 404, "not_found")

        page = self.ok(self.root.post(f"/api/audiences/{gid}/members", {"add": [
            {"kind": "user", "ref": user_id}, {"kind": "license", "ref": lic}, {"kind": "device", "ref": MACHINE_C}]}))
        self.assertEqual((page["group"]["people"], page["group"]["licences"], page["group"]["devices"],
                          page["group"]["members"]), (1, 1, 1, 3))
        self.assertEqual({m["kind"] for m in page["members"]}, {"user", "license", "device"})
        self.assertEqual(next(m for m in page["members"] if m["kind"] == "user")["user"]["id"], user_id)
        for bad in ({"kind": "user", "ref": "u-000000000000"}, {"kind": "license", "ref": "f" * 32},
                    {"kind": "device", "ref": "my laptop"}, {"kind": "team", "ref": "x"}, "asha"):
            with self.subTest(bad=bad):
                self.refused(self.root.post(f"/api/audiences/{gid}/members", {"add": [bad]}), 400, "bad_member")
        # adding somebody twice changes nothing; removing works once
        self.refused(self.root.post(f"/api/audiences/{gid}/members", {"add": [{"kind": "user", "ref": user_id}]}),
                     400, "empty")
        self.ok(self.root.post(f"/api/audiences/{gid}/members", {"remove": [{"kind": "device", "ref": MACHINE_C}]}))
        self.refused(self.root.post(f"/api/audiences/{gid}/members", {"remove": [{"kind": "device", "ref": MACHINE_C}]}),
                     400, "empty")
        self.refused(self.root.post(f"/api/audiences/{gid}/members", {}), 400, "empty")

        # a group that something still uses stays
        self.prices()
        self.offer(id="for-batch", scope="group", groups=[gid])
        banner = self.banner(audience=groups(gid))
        notice = self.notice(groups(gid))
        override = self.ok(self.root.post("/api/plans/overrides", {"edition": "security", "audience": groups(gid),
                                                                   "price_paise": 599900}))["override"]
        listed = next(g for g in self.ok(self.root.get("/api/audiences"))["groups"] if g["id"] == gid)
        self.assertEqual(len(listed["used_by"]), 4)
        for undo in (lambda: self.root.post("/api/offers/for-batch/end"),
                     lambda: self.root.post(f"/api/banners/{banner}/end"),
                     lambda: self.root.delete(f"/api/notices/{notice}?targeted=1"),
                     lambda: self.root.delete(f"/api/plans/overrides/{override}")):
            self.assertIn("still used by", self.refused(self.root.delete(f"/api/audiences/{gid}"), 409, "in_use")["message"])
            self.ok(undo())
        self.ok(self.root.delete(f"/api/audiences/{gid}"))
        self.assertEqual(self.ok(self.root.get("/api/audiences"))["groups"], [])
        self.assertEqual(self.store.all("SELECT * FROM audience_members"), [])
        self.refused(self.root.delete(f"/api/audiences/{gid}"), 404, "not_found")
        # what was for the removed group is for nobody now, and says so
        self.assertEqual(self.listed("for-batch")["whom"]["groups"][0]["name"], "A removed group")

        made, changed, members, removed = (self.audit(a) for a in ("audience.create", "audience.change",
                                                                   "audience.members", "audience.delete"))
        self.assertEqual((made[0]["summary"], made[0]["target_type"], made[0]["target_id"], made[0]["actor"]),
                         ("Made the group Batch 12", "audience", gid, self.root_email))
        self.assertIn("Renamed the group Batch 12 to Batch 12 exam lab", [e["summary"] for e in changed])
        self.assertIn("3 added, 0 removed", next(e for e in members if e["outcome"] == "ok")["summary"])
        self.assertTrue([e for e in members if e["outcome"] == "failed"])           # a refused change is logged too
        self.assertIn("Removed the group Batch 12 exam lab (2 members)", [e["summary"] for e in removed])
        self.assertTrue([e for e in removed if e["outcome"] == "failed"])           # the tries while it was in use
        self.assertTrue(self.ok(self.root.get("/api/audit/verify"))["ok"])

    def test_who_is_in_a_named_group(self):
        asha, _ = self.person()
        ravi, _ = self.person()
        hers = self.licence(machine=MACHINE_A, owner=asha)
        other = self.licence(machine=MACHINE_B)
        by_person = groups(self.group("People", ("user", asha)))
        by_licence = groups(self.group("Licences", ("license", other)))
        by_device = groups(self.group("Computers", ("device", MACHINE_C)))
        empty = groups(self.group("Nobody yet"))
        # a person: the account itself, and every computer of their licences
        self.assertTrue(self.member_of(by_person, user_id=asha))
        self.assertTrue(self.member_of(by_person, device=MACHINE_A))
        self.assertFalse(self.member_of(by_person, user_id=ravi))
        self.assertFalse(self.member_of(by_person, device=MACHINE_B))
        # a licence: its computers
        self.assertTrue(self.member_of(by_licence, device=MACHINE_B))
        self.assertFalse(self.member_of(by_licence, device=MACHINE_A))
        self.assertFalse(self.member_of(by_licence))
        # a computer that has no licence yet
        self.assertTrue(self.member_of(by_device, device=MACHINE_C))
        self.assertFalse(self.member_of(by_device, device=MACHINE_D))
        self.assertFalse(self.member_of(by_device, device="not a device id"))
        # several groups: being in one is enough; an empty group, an unknown one and rubbish are for nobody
        self.assertTrue(self.member_of(groups(empty["groups"][0], by_device["groups"][0]), device=MACHINE_C))
        for nobody in (empty, groups("ag-000000000000"), groups(), {"kind": "groups"}, groups(7, None),
                       audience_mod.load("not json"), audience_mod.load('{"kind": "everyone"}')):
            with self.subTest(nobody=nobody):
                self.assertFalse(self.member_of(nobody, device=MACHINE_A, user_id=asha))
        self.assertTrue(self.member_of(ALL))
        # for a price the buyer must be signed in; a device id that only came with the request
        # counts for a computer nobody else owns
        self.assertFalse(self.member_of(by_person, device=MACHINE_A, paying=True))
        self.assertTrue(self.member_of(by_person, user_id=asha, paying=True))
        self.assertFalse(self.member_of(by_device, device=MACHINE_C, paying=True))
        self.assertTrue(self.member_of(by_device, device=MACHINE_C, user_id=ravi, paying=True))
        with_a = groups(self.group("Asha's computer", ("device", MACHINE_A)))
        self.assertFalse(self.member_of(with_a, device=MACHINE_A, user_id=ravi, paying=True))
        self.assertTrue(self.member_of(with_a, user_id=asha, paying=True))
        self.assertTrue(self.member_of(ALL, paying=True))

    def test_the_groups_that_are_worked_out_by_edition_and_by_licence_state(self):
        count = lambda: {g["id"]: g["licences"] for g in self.ok(self.root.get("/api/audiences"))["automatic"]}  # noqa: E731
        before = count()
        free = self.licence("student", MACHINE_A)
        sec = self.licence("security", MACHINE_B)
        self.licence("enterprise", MACHINE_C)
        page = self.ok(self.root.get("/api/audiences"))
        self.assertEqual([(g["id"], g["name"]) for g in page["automatic"]],
                         [("edition:student", "Free Edition"), ("edition:security", "Security Edition"),
                          ("edition:enterprise", "Ultimate Security Edition"),
                          ("state:active", "Licence works now"), ("state:ended", "Licence has ended"),
                          ("state:unpaid", "No paid licence")])
        self.assertTrue(all(g["automatic"] for g in page["automatic"]))
        self.assertEqual({k: n - before[k] for k, n in count().items()},
                         {"edition:student": 1, "edition:security": 1, "edition:enterprise": 1,
                          "state:active": 3, "state:ended": 0, "state:unpaid": 1})

        def of(device="", **more):
            return sorted(self.app.audiences.who(device, **more)["automatic"])

        self.assertEqual(of(MACHINE_A), ["edition:student", "state:active", "state:unpaid"])
        self.assertEqual(of(MACHINE_B), ["edition:security", "state:active"])
        self.assertEqual(of(MACHINE_C), ["edition:enterprise", "state:active"])
        self.assertEqual(of(MACHINE_D), ["state:unpaid"])                # a computer without a licence
        self.assertEqual(of(), [])                                       # nobody in particular
        # somebody with two licences counts for the better one, not for both
        asha, _ = self.person()
        self.store.set_license_meta(free, user_id=asha)
        self.assertEqual(of(user_id=asha), ["edition:student", "state:active", "state:unpaid"])
        self.store.set_license_meta(sec, user_id=asha)
        self.assertEqual(of(user_id=asha), ["edition:security", "state:active"])
        # a suspended licence is still theirs (the edition holds) but does not work now
        self.ok(self.root.post(f"/api/licenses/{free}/state", {"action": "suspend", "reason": "Fee not paid"}))
        self.store.set_license_meta(sec, user_id=None)
        self.assertEqual(of(user_id=asha), ["edition:student", "state:unpaid"])
        # revoked: ended, and no edition any more
        self.ok(self.root.post(f"/api/licenses/{free}/state", {"action": "revoke", "reason": "Refunded"}))
        self.assertEqual(of(user_id=asha), ["state:ended", "state:unpaid"])
        self.assertEqual(of(MACHINE_A), ["state:ended", "state:unpaid"])
        self.assertTrue(self.member_of(groups("state:ended"), device=MACHINE_A))
        self.assertFalse(self.member_of(groups("state:active", "edition:student"), device=MACHINE_A))
        # a licence that ended does not count while another one works
        self.store.set_license_meta(sec, user_id=asha)
        self.assertEqual(of(user_id=asha), ["edition:security", "state:active"])
        # an audience may name only groups that exist
        for bad in (groups("edition:platinum"), groups("state:paused"), groups("ag-000000000000"), groups(),
                    groups(*["edition:student"] * 11), {"kind": "groups", "groups": "edition:student"}):
            with self.subTest(bad=bad):
                self.refused(self.root.post("/api/banners", {"title": "T", "text": "Text", "places": ["plans"],
                                                             "audience": bad}), 400, "bad_group")

    def test_people_without_a_paid_licence(self):
        asha, token = self.person()
        paid = self.licence("security", MACHINE_A, owner=asha)
        self.licence("student", MACHINE_B)
        aud = groups("state:unpaid")
        self.banner(title="Ready for more?", audience=aud)
        titles = lambda **who: [b["title"] for b in self.device(**who)["banners"]]      # noqa: E731
        self.assertEqual(titles(device=MACHINE_A), [])
        self.assertEqual(titles(device=MACHINE_B), ["Ready for more?"])
        self.assertEqual(titles(device=MACHINE_D), ["Ready for more?"])                 # no licence at all
        self.assertEqual(titles(), [])                                                  # the public price page
        # a paid licence that is only paused is still paid; one that has ended is not
        self.ok(self.root.post(f"/api/licenses/{paid}/state", {"action": "suspend"}))
        self.assertEqual(titles(id_token=token), [])
        self.assertFalse(self.member_of(aud, user_id=asha, paying=True))
        self.ok(self.root.post(f"/api/licenses/{paid}/state", {"action": "revoke", "reason": "Refunded"}))
        self.assertEqual(titles(id_token=token), ["Ready for more?"])
        self.assertTrue(self.member_of(aud, user_id=asha, paying=True))
        self.assertFalse(self.member_of(aud, device=MACHINE_D, paying=True))            # a price needs a sign-in
        # while the licence database does not answer nobody is taken for a stranger
        broken = dict(self.backend.snapshot(fresh=True), licenses={}, activations={}, errors=["licenses: no answer"])
        with mock.patch.object(self.backend, "snapshot", return_value=broken):
            self.assertEqual(self.app.audiences.who(MACHINE_B)["automatic"], set())

    def test_the_licence_a_computer_names_counts_only_while_nothing_says_otherwise(self):
        sec = self.licence("security")                                   # activated nowhere the console knows
        free = self.licence("student", MACHINE_A)
        who = self.app.audiences.who
        self.assertEqual(sorted(who(MACHINE_B, licence=sec)["automatic"]), ["edition:security", "state:active"])
        self.assertEqual(who(MACHINE_B, licence="f" * 32)["automatic"], {"state:unpaid"})   # no such licence
        self.assertEqual(who(MACHINE_B, licence="rubbish")["automatic"], {"state:unpaid"})
        # computer A is known on the Free Edition licence: naming a better one changes nothing
        self.assertEqual(sorted(who(MACHINE_A, licence=sec)["automatic"]), ["edition:student", "state:active",
                                                                            "state:unpaid"])
        self.assertEqual(who(MACHINE_A, licence=sec)["licences"], {free})
        self.assertEqual(who("", licence=sec)["licences"], set())                       # no computer, no claim
        # and it never decides a price
        self.assertFalse(self.member_of(groups("edition:security"), device=MACHINE_B, licence=sec, paying=True))

    def test_a_computer_that_was_handed_on_gets_nothing_of_the_person_before(self):
        self.prices()
        asha, bela = (self.ok(self.root.post("/api/users", {"name": n}))["user"]["id"] for n in ("Asha", "Bela"))
        first, second = self.licence("security", MACHINE_A, asha), self.licence("security", MACHINE_A, bela)
        self.store.run("INSERT INTO user_devices (hash, machine, user_id, linked) VALUES (?, ?, ?, ?)",
                       (first, MACHINE_A, asha, "2026-12-01T00:00:00Z"))
        for person, title in ((asha, "Private for Asha"), (bela, "Private for Bela")):
            self.notice({"kind": "person", "user_id": person}, title=title)
        self.ok(self.root.post("/api/plans/overrides", {"edition": "security", "price_paise": 111100,
                                                        "audience": {"kind": "person", "user_id": asha}}))

        def gets(**body):
            got = self.device(device=MACHINE_A, **body)
            price = next(e["price_paise"] for e in got["editions"] if e["id"] == "security")
            return sorted(n["title"] for n in got["notices"]), price

        self.assertEqual(gets(licence=second), (["Private for Bela"], SECURITY))
        self.assertEqual(gets(licence=first), (["Private for Asha"], 111100))
        # the old licence is not in use there any more: its connection says nothing
        self.db.write(f"{self.m.ACTIVATIONS}/{first}", None)
        self.backend.forget()
        self.assertEqual(gets(), (["Private for Bela"], SECURITY))
        # a price of the person before is still not given to the one who has the computer now
        self.assertIn(asha, self.app.audiences.who(MACHINE_A, bela)["owners_of_device"])


# --------------------------------------------------------------------------- #
class OffersForGroups(AudienceCase):
    def test_one_person_before_a_group_before_everyone_then_the_lowest_price(self):
        self.prices()
        self.licence("student", MACHINE_A)
        self.licence("student", MACHINE_B)
        gid = self.group("Batch 12", ("device", MACHINE_A), ("device", MACHINE_B))
        self.offer(id="everyone", price_paise=399900)
        page = self.offer(id="batch", label="Batch 12 price", price_paise=599900, scope="group", groups=[gid])
        self.assertEqual(page["offer"], "batch")
        self.offer(id="free-users", label="Upgrade price", price_paise=549900, scope="group", groups=["edition:student"])
        self.offer(id="for-a", label="Thank you offer", price_paise=649900, scope="user", device=MACHINE_A)
        row = self.listed("batch")
        self.assertEqual((row["scope"], row["groups"], row["whom"]),
                         ("group", [gid], {"text": "Groups", "groups": [{"id": gid, "name": "Batch 12", "automatic": False}]}))
        self.assertEqual(self.listed("free-users")["whom"]["groups"],
                         [{"id": "edition:student", "name": "Free Edition", "automatic": True}])
        # the person's own offer, although every other one is cheaper
        self.assertEqual(self.sent(device=MACHINE_A)["security"],
                         {"id": "for-a", "label": "Thank you offer", "price_paise": 649900, "scope": "user"})
        # in two groups: the cheaper of the two group offers, although the one for everyone is cheaper still
        self.assertEqual(self.sent(device=MACHINE_B)["security"],
                         {"id": "free-users", "label": "Upgrade price", "price_paise": 549900, "scope": "group"})
        self.ok(self.root.post("/api/offers/free-users/end"))
        self.assertEqual(self.sent(device=MACHINE_B)["security"]["id"], "batch")
        # in no group: the one for everyone
        self.assertEqual(self.sent(device=MACHINE_C)["security"]["id"], "everyone")
        self.assertEqual(self.sent()["security"]["scope"], "all")
        # leaving the group takes the offer away at once
        self.ok(self.root.post(f"/api/audiences/{gid}/members", {"remove": [{"kind": "device", "ref": MACHINE_B}]}))
        self.assertEqual(self.sent(device=MACHINE_B)["security"]["id"], "everyone")
        entry = self.audit("offers.create")[1]
        self.assertEqual(entry["summary"], "Made the offer Batch 12 price: Security Edition for Rs 5,999, "
                                           "for the group Batch 12")
        self.assertIn(f'"group_ids": "{gid}"', entry["detail"])

    def test_what_is_entered_for_a_group_offer_is_checked(self):
        self.prices()
        gid = self.group()
        good = {"edition": "security", "label": "Group price", "price_paise": 499900, "scope": "group"}
        for bad, code in (({}, "bad_group"), ({"groups": []}, "bad_group"), ({"groups": ["ag-000000000000"]}, "bad_group"),
                          ({"groups": ["edition:platinum"]}, "bad_group"), ({"groups": gid}, "bad_group"),
                          ({"scope": "team", "groups": [gid]}, "bad_scope")):
            with self.subTest(bad=bad):
                self.refused(self.root.post("/api/offers", dict(good, **bad)), 400, code)
        self.offer(id="one", scope="group", groups=[gid, "state:ended"], price_paise=499900)
        # the same groups on the same days: refused; other groups, or everyone: fine
        self.refused(self.root.post("/api/offers", dict(good, groups=["state:ended", gid])), 409, "overlap")
        self.offer(id="two", label="Another", scope="group", groups=[gid], price_paise=399900)
        self.offer(id="three", label="For all", price_paise=699900)
        # changing who it is for, both ways
        self.ok(self.root.patch("/api/offers/two", {"scope": "user", "device": MACHINE_A}))
        row = self.listed("two")
        self.assertEqual((row["scope"], row["groups"], row["device"]), ("user", [], MACHINE_A))
        self.ok(self.root.patch("/api/offers/two", {"scope": "group", "groups": ["edition:student"]}))
        row = self.listed("two")
        self.assertEqual((row["scope"], row["groups"], row["device"]), ("group", ["edition:student"], ""))
        self.ok(self.root.patch("/api/offers/two", {"price_paise": 299900}))             # the groups stay
        self.assertEqual(self.listed("two")["groups"], ["edition:student"])

    def test_a_group_price_is_charged_to_its_members_only_and_only_signed_in(self):
        self.prices()
        asha, asha_token = self.person()
        ravi, ravi_token = self.person()
        self.licence("student", MACHINE_A, owner=asha)
        gid = self.group("Batch 12", ("user", asha))
        self.offer(id="batch", scope="group", groups=[gid], price_paise=399900)
        self.offer(id="upgrade", label="Upgrade price", scope="group", groups=["edition:student"], price_paise=999900,
                   edition="enterprise")
        got = self.charge("batch", id_token=asha_token)
        self.assertEqual((got["valid"], got["price_paise"], got["offer"]["scope"]), (True, 399900, "group"))
        self.assertTrue(self.charge("upgrade", "enterprise", id_token=asha_token)["valid"])
        for offer, edition, price in (("batch", "security", SECURITY), ("upgrade", "enterprise", ULTIMATE)):
            with self.subTest(offer=offer):
                got = self.charge(offer, edition, id_token=ravi_token)
                self.assertEqual((got["valid"], got["reason"], got["price_paise"], got["offer"]),
                                 (False, "not_yours", price, None))
                got = self.charge(offer, edition, id_token=ravi_token, device=MACHINE_A)   # naming her computer
                self.assertEqual((got["valid"], got["price_paise"]), (False, price))
                got = self.charge(offer, edition, device=MACHINE_A)                        # nobody signed in
                self.assertEqual((got["valid"], got["reason"], got["price_paise"]), (False, "unknown", price))

    def test_the_file_for_the_website_lists_who_a_group_comes_to_without_names(self):
        self.prices()
        asha, _ = self.person()
        hers = self.licence("student", MACHINE_A, owner=asha)
        other = self.licence("security", MACHINE_B)
        gid = self.group("Batch 12", ("user", asha), ("device", MACHINE_C))
        self.offer(id="batch", scope="group", groups=[gid], price_paise=399900)
        self.offer(id="upgrade", label="Upgrade price", scope="group", groups=["edition:security"], price_paise=999900,
                   edition="enterprise")
        status, raw = self.root.call("GET", "/api/offers/export", raw=True)
        self.assertEqual(status, 200)
        text = raw.decode("utf-8")
        for private in ("@", "+91", "Batch 12", asha):
            self.assertNotIn(private, text)
        by_id = {o["id"]: o for o in json.loads(text)["offers"]}
        self.assertEqual((by_id["batch"]["scope"], by_id["batch"]["devices"], by_id["batch"]["licences"]),
                         ("group", sorted([MACHINE_A, MACHINE_C]), [hers]))
        self.assertEqual((by_id["upgrade"]["devices"], by_id["upgrade"]["licences"]), ([MACHINE_B], [other]))


# --------------------------------------------------------------------------- #
class BannerRules(AudienceCase):
    def test_what_is_entered_is_checked_and_a_button_never_opens_an_address(self):
        good = {"title": "New Year offer", "text": "Security Edition for less until 5 January.", "places": ["plans"]}
        bad = [
            ({"title": ""}, "bad_title"), ({"title": "x" * 61}, "bad_title"), ({"title": "<b>Sale</b>"}, "bad_title"),
            ({"title": "Visit spectranox.in today"}, "bad_title"), ({"title": 7}, "bad_title"),
            ({"text": ""}, "bad_text"), ({"text": "y" * 141}, "bad_text"), ({"text": "Go to https://example.com"}, "bad_text"),
            ({"text": "Line one\x07"}, "bad_text"),
            ({"style": "loud"}, "bad_style"),
            ({"places": []}, "bad_places"), ({"places": ["plans", "taskbar"]}, "bad_places"), ({"places": "plans"}, "bad_places"),
            ({"button_label": "Buy", "target": "https://example.com/pay"}, "bad_opens"),
            ({"button_label": "Buy", "target": "example.com"}, "bad_opens"),
            ({"button_label": "Buy", "target": "edition:platinum"}, "bad_opens"),
            ({"button_label": "Buy", "target": "settings"}, "bad_opens"),
            ({"button_label": "Buy", "target": {"url": "https://example.com"}}, "bad_opens"),
            ({"button_label": "Buy"}, "bad_opens"),                         # a button that opens nothing
            ({"target": "plans"}, "bad_button"),                             # no text on the button
            ({"button_label": "z" * 25, "target": "plans"}, "bad_button"),
            ({"button_label": "www.example.com", "target": "plans"}, "bad_button"),
            ({"ends": "05-01-2027"}, "bad_date"), ({"starts": self.later(5), "ends": self.later(4)}, "bad_date"),
            ({"ends": self.later(-1)}, "bad_date"),
            ({"audience": {"kind": "some"}}, "bad_scope"), ({"audience": {"kind": "person"}}, "bad_target"),
            ({"audience": {"kind": "person", "device": "my laptop"}}, "bad_target"),
            ({"audience": {"kind": "person", "user_id": "u-000000000000"}}, "bad_target"),
        ]
        for change, code in bad:
            with self.subTest(change=change):
                self.refused(self.root.post("/api/banners", dict(good, **change)), 400, code)
        self.assertEqual(self.ok(self.root.get("/api/banners"))["banners"], [])
        self.assertEqual(self.device(device=MACHINE_A)["banners"], [])
        self.assertEqual(banners_mod.TARGETS, ("plans", "edition", "notices"))
        self.assertEqual((banners_mod.TITLE_MAX, banners_mod.TEXT_MAX), (60, 140))

        # every target of the fixed list, as the OS gets it
        for target, sent in (("plans", {"label": "Look", "target": "plans"}),
                             ("notices", {"label": "Look", "target": "notices"}),
                             ("edition:security", {"label": "Look", "target": "edition", "edition": "security"})):
            with self.subTest(target=target):
                made = self.banner(title="  With a   button ", button_label="Look", target=target)
                got = next(b for b in self.device()["banners"] if b["id"] == made)
                self.assertEqual(got, {"id": made, "title": "With a button", "text": good["text"], "style": "info",
                                       "places": ["plans"], "scope": "all", "button": sent})
        plain = self.banner(style="warning", places=["desktop", "plans", "licence"], ends=self.later(3))
        got = next(b for b in self.device()["banners"] if b["id"] == plain)
        self.assertEqual(got, {"id": plain, "title": "New Year offer", "text": good["text"], "style": "warning",
                               "places": ["plans", "licence", "desktop"], "scope": "all", "ends": self.later(3)})
        row = next(b for b in self.ok(self.root.get("/api/banners"))["banners"] if b["id"] == plain)
        self.assertEqual((row["state"], row["audience"]["text"], row["target"], row["target_label"]),
                         ("active", "Everyone", "", ""))

    def test_the_unseen_signs_that_join_letters_are_kept_and_no_others(self):
        hindi, family = "\u0930\u200d\u092f\u093e \u0915\u094d\u200c\u0937", "\U0001f468\u200d\U0001f469\u200d\U0001f467"
        made = self.banner(title=hindi, text=family + " " + hindi, button_label=hindi, target="plans")
        got = next(b for b in self.device()["banners"] if b["id"] == made)
        self.assertEqual((got["title"], got["text"], got["button"]["label"]), (hindi, family + " " + hindi, hindi))
        good = {"title": "T", "text": "Text", "places": ["plans"]}
        for bad in ("\u200d", " \u200c \u200d ", "a\u202eb", "a\u200bb", "see example.\u200dcom", "w\u200cww.example.org",
                    "<\u200db>"):
            with self.subTest(bad=bad):
                self.refused(self.root.post("/api/banners", dict(good, title=bad)), 400, "bad_title")
        gid = self.group()
        self.notice(groups(gid), title=hindi, body=hindi)
        self.refused(self.root.post("/api/notices", {"title": "\u200d", "body": "x", "audience": groups(gid)}), 400, "empty")

    def test_a_banner_is_running_coming_up_or_ended_and_is_never_deleted(self):
        now = self.banner(ends=self.later(8))
        soon = self.banner(title="Next month", starts=self.later(20), ends=self.later(30))
        page = self.ok(self.root.get("/api/banners"))
        self.assertEqual(page["counts"], {"active": 1, "scheduled": 1, "ended": 0})
        self.assertEqual([b["id"] for b in self.device()["banners"]], [now])
        self.day(self.later(8), "18:29:59")                 # the last second of its last day in India
        self.assertEqual([b["id"] for b in self.device()["banners"]], [now])
        self.day(self.later(8), "18:30:00")
        self.assertEqual(self.device()["banners"], [])
        self.day(self.later(19), "18:30:00")                # the other one's first day begins
        self.assertEqual([b["id"] for b in self.device()["banners"]], [soon])
        self.day(self.TODAY)

        self.ok(self.root.patch(f"/api/banners/{now}", {"text": "Now with a button.", "button_label": "See the plans",
                                                        "target": "plans", "places": ["plans", "desktop"]}))
        self.refused(self.root.patch(f"/api/banners/{now}", {"text": "Now with a button."}), 400, "empty")
        self.refused(self.root.patch(f"/api/banners/{now}", {"target": "https://example.com"}), 400, "bad_opens")
        self.refused(self.root.patch(f"/api/banners/{now}", {"target": ""}), 400, "bad_opens")   # the text has no target
        self.ok(self.root.patch(f"/api/banners/{now}", {"target": "", "button_label": ""}))
        self.assertNotIn("button", self.device()["banners"][0])
        self.refused(self.root.patch("/api/banners/b-000000000000", {"text": "x"}), 404, "not_found")
        self.ok(self.root.post(f"/api/banners/{now}/end"))
        self.assertEqual(self.device()["banners"], [])                       # gone from every screen at once
        self.refused(self.root.post(f"/api/banners/{now}/end"), 409, "ended")
        self.refused(self.root.patch(f"/api/banners/{now}", {"text": "Again"}), 409, "ended")
        self.refused(self.root.delete(f"/api/banners/{now}"), 405)           # there is no way to delete one
        row = next(b for b in self.ok(self.root.get("/api/banners"))["banners"] if b["id"] == now)
        self.assertEqual((row["state"], row["ended_by"]), ("ended", self.root_email))

        made, changed, ended = (self.audit(a) for a in ("banners.create", "banners.change", "banners.end"))
        self.assertEqual((made[0]["actor"], made[0]["target_type"], made[0]["target_id"], made[0]["outcome"]),
                         (self.root_email, "banner", now, "ok"))
        self.assertEqual(made[0]["summary"], f"Made the banner New Year offer until {self.later(8)}, for everyone")
        first = next(e for e in changed if e["outcome"] == "ok")
        self.assertIn('"changed": ["button_label", "places", "target", "text"]', first["detail"])
        self.assertTrue([e for e in changed if e["outcome"] == "failed"])
        self.assertIn("before its last day", next(e for e in ended if e["outcome"] == "ok")["summary"])

    def test_a_banner_reaches_its_audience_only_the_most_specific_first(self):
        asha, token = self.person()
        self.licence("student", MACHINE_A, owner=asha)
        self.licence("security", MACHINE_B)
        gid = self.group("Batch 12", ("device", MACHINE_C))
        everyone = self.banner(title="For everyone")
        free = self.banner(title="For the Free Edition", audience=groups("edition:student"))
        batch = self.banner(title="For Batch 12", audience=groups(gid))
        hers = self.banner(title="For Asha", audience={"kind": "person", "user_id": asha})

        def titles(**who):
            return [(b["title"], b["scope"]) for b in self.device(**who)["banners"]]

        self.assertEqual(titles(device=MACHINE_A), [("For Asha", "user"), ("For the Free Edition", "group"),
                                                    ("For everyone", "all")])
        self.assertEqual(titles(id_token=token), titles(device=MACHINE_A))       # her account, on the website
        self.assertEqual(titles(device=MACHINE_B), [("For everyone", "all")])
        self.assertEqual(titles(device=MACHINE_C), [("For Batch 12", "group"), ("For everyone", "all")])
        self.assertEqual(titles(), [("For everyone", "all")])
        self.assertEqual(titles(device="not a device id"), [("For everyone", "all")])
        # changing who it is for
        self.ok(self.root.patch(f"/api/banners/{hers}", {"audience": groups(gid, "edition:security")}))
        self.assertEqual([t for t, _ in titles(device=MACHINE_B)], ["For Asha", "For everyone"])
        self.assertNotIn("For Asha", [t for t, _ in titles(device=MACHINE_A)])
        # a button cannot open the purchase of an edition that is hidden from this computer
        buy = self.banner(title="Buy it", button_label="Ultimate", target="edition:enterprise")
        self.ok(self.root.post("/api/plans/overrides", {"edition": "enterprise", "audience": groups("edition:student"),
                                                        "for_sale": False}))
        button = lambda machine: next(b for b in self.device(device=machine)["banners"]                # noqa: E731
                                      if b["id"] == buy).get("button")
        self.assertIsNone(button(MACHINE_A))
        self.assertEqual(button(MACHINE_B), {"label": "Ultimate", "target": "edition", "edition": "enterprise"})
        self.ok(self.root.post(f"/api/banners/{buy}/end"))
        # never more than a handful, the newest of each kind first
        for n in range(8):
            self.banner(title=f"Extra {n}")
        got = titles(device=MACHINE_C)
        self.assertEqual(len(got), banners_mod.SENT_MAX)
        self.assertEqual(got[:3], [("For Asha", "group"), ("For Batch 12", "group"), ("Extra 7", "all")])
        del everyone, free, batch


# --------------------------------------------------------------------------- #
class NoticesForSome(AudienceCase):
    def test_a_notice_for_everyone_travels_as_it_always_did(self):
        m = self.m
        before = self.db.read(f"{m.PUBLIC}/notices") or {}
        for body in ({}, {"audience": ALL}, {"audience": None}):
            with self.subTest(body=body):
                made = self.ok(self.root.post("/api/notices", dict({"title": "Maintenance tonight",
                                                                    "body": "The cloud is offline from 22:00."}, **body)))
                self.assertNotIn("targeted", made)
                self.assertRegex(made["id"], r"^n-\d{8}-\d{6}-[0-9a-f]{4}$")
                kept = self.db.read(f"{m.PUBLIC}/notices/{made['id']}")
                self.assertEqual((kept["title"], kept["severity"], kept["popup"]), ("Maintenance tonight", "info", True))
                self.assertNotIn("audience", kept)
        self.assertEqual(len(self.db.read(f"{m.PUBLIC}/notices")), len(before) + 3)
        made = self.ok(self.root.post("/api/notices", {"title": "For two editions", "body": "Text.",
                                                       "editions": ["security", "enterprise"]}))
        self.assertEqual(self.db.read(f"{m.PUBLIC}/notices/{made['id']}")["audience"],
                         {"editions": ["enterprise", "security"]})
        # none of them is kept by the console, and none is sent a second time through the website
        self.assertEqual(self.store.all("SELECT * FROM targeted_notices"), [])
        self.assertEqual(self.device(device=MACHINE_A)["notices"], [])
        page = self.ok(self.root.get("/api/notices"))
        self.assertEqual((len(page["notices"]) - len(before), page["targeted"]), (4, []))
        self.ok(self.root.delete(f"/api/notices/{made['id']}"))
        self.assertIsNone(self.db.read(f"{m.PUBLIC}/notices/{made['id']}"))

    def test_a_notice_for_some_groups_or_one_person_goes_through_the_website_to_them_only(self):
        m = self.m
        asha, token = self.person()
        self.licence("student", MACHINE_A, owner=asha)
        self.licence("security", MACHINE_B)
        public_before = self.db.read(f"{m.PUBLIC}/notices")
        gid = self.group("Batch 12", ("device", MACHINE_C))
        for_group = self.notice(groups(gid, "edition:security"), severity="warning", days=3,
                                url="https://spectranox.in/help", url_label="Read more", popup=False)
        for_her = self.notice({"kind": "person", "user_id": asha}, title="Your invoice is ready", body="It is in your account.")
        self.assertRegex(for_group, r"^tn-[0-9a-f]{12}$")
        self.assertEqual(self.db.read(f"{m.PUBLIC}/notices"), public_before)         # nothing in the licence database
        self.assertEqual(self.device(device=MACHINE_B)["notices"], [{
            "id": for_group, "title": "Lab closed on Friday", "body": "The exam lab is closed on Friday.",
            "severity": "warning", "created": self.store.one("SELECT created FROM targeted_notices WHERE id=?", (for_group,))["created"],
            "popup": False, "scope": "group", "expires": self.later(2) + "T18:30:00Z",
            "url": "https://spectranox.in/help", "url_label": "Read more"}])
        self.assertEqual([n["id"] for n in self.device(device=MACHINE_C)["notices"]], [for_group])
        mine = self.device(device=MACHINE_A)["notices"]
        self.assertEqual([(n["id"], n["scope"], n["popup"], n["severity"]) for n in mine], [(for_her, "user", True, "info")])
        self.assertNotIn("expires", mine[0])
        self.assertNotIn("url", mine[0])
        self.assertEqual(self.device(id_token=token)["notices"], mine)
        self.assertEqual(self.device(device=MACHINE_D)["notices"], [])
        self.assertEqual(self.device()["notices"], [])
        # "show for 3 days": today and two more, until midnight in India
        self.day(self.later(2), "18:29:59")
        self.assertEqual(len(self.device(device=MACHINE_B)["notices"]), 1)
        self.day(self.later(2), "18:30:00")
        self.assertEqual(self.device(device=MACHINE_B)["notices"], [])
        self.day(self.TODAY)

        page = self.ok(self.root.get("/api/notices"))
        self.assertEqual([(n["id"], n["state"], n["audience"]["text"]) for n in page["targeted"]],
                         [(for_her, "active", "One person"), (for_group, "active", "Groups")])
        self.assertEqual(page["targeted"][0]["audience"]["user"]["id"], asha)
        # taken back: gone at once, kept in the list as ended, never deleted
        self.ok(self.root.delete(f"/api/notices/{for_her}?targeted=1"))
        self.assertEqual(self.device(device=MACHINE_A)["notices"], [])
        self.refused(self.root.delete(f"/api/notices/{for_her}?targeted=1"), 409, "ended")
        self.refused(self.root.delete("/api/notices/tn-000000000000?targeted=1"), 404, "not_found")
        kept = self.store.one("SELECT * FROM targeted_notices WHERE id=?", (for_her,))
        self.assertEqual((kept["ended_by"], bool(kept["ended_at"])), (self.root_email, True))

        posted, removed = self.audit("notice.post"), self.audit("notice.remove")
        self.assertEqual([e["summary"] for e in posted if e["outcome"] == "ok"],
                         ["Posted the notice 'Lab closed on Friday' to the groups Batch 12, Security Edition",
                          "Posted the notice 'Your invoice is ready' to one person"])
        self.assertIn('"through": "website"', posted[0]["detail"])
        self.assertEqual([e["summary"] for e in removed if e["outcome"] == "ok"],
                         ["Took back the notice 'Your invoice is ready'"])

    def test_what_is_entered_for_such_a_notice_is_checked(self):
        gid = self.group()
        aud = groups(gid)
        good = {"title": "Lab closed", "body": "Closed on Friday.", "audience": aud}
        for change, code in (({"title": ""}, "empty"), ({"body": "  "}, "empty"), ({"title": "x" * 121}, "too_long"),
                             ({"body": "y" * 2001}, "too_long"), ({"severity": "loud"}, "bad_severity"),
                             ({"url": "http://example.com"}, "bad_url"), ({"url": "javascript:alert(1)"}, "bad_url"),
                             ({"url": "https://"}, "bad_url"),
                             ({"url": "https://spectranox.in/help", "url_label": "z" * 61}, "too_long"),
                             ({"days": 0}, "bad_number"), ({"days": "3"}, "bad_number"), ({"days": 3651}, "bad_number"),
                             ({"ends": self.later(-1)}, "bad_date"), ({"ends": "soon"}, "bad_date"),
                             ({"audience": groups()}, "bad_group"), ({"audience": groups("ag-000000000000")}, "bad_group"),
                             ({"audience": {"kind": "person"}}, "bad_target"), ({"audience": {"kind": "some"}}, "bad_scope"),
                             ({"editions": ["security"]}, "bad_scope"), ({"license": "a" * 32}, "bad_scope")):
            with self.subTest(change=change):
                self.refused(self.root.post("/api/notices", dict(good, **change)), 400, code)
        self.assertEqual(self.store.all("SELECT * FROM targeted_notices"), [])
        self.assertTrue([e for e in self.audit("notice.post") if e["outcome"] == "failed"])


# --------------------------------------------------------------------------- #
class PlansAndPrices(AudienceCase):
    def plans(self) -> dict:
        return {p["id"]: p for p in self.ok(self.root.get("/api/plans"))["plans"]}

    def test_the_plans_and_the_offers_page_share_one_price_list(self):
        got = self.plans()
        self.assertEqual({k: (p["label"], p["price_paise"], p["months"], p["lines"], p["for_sale"], p["free"])
                          for k, p in got.items()},
                         {"student": ("Free Edition", None, 0, [], True, True),
                          "security": ("Security Edition", None, 0, [], True, False),
                          "enterprise": ("Ultimate Security Edition", None, 0, [], True, False)})
        # a price set on the Plans page is the normal price of the Offers page ...
        self.ok(self.root.put("/api/plans/security", {"price_paise": SECURITY}))
        offers = self.ok(self.root.get("/api/offers"))
        self.assertEqual({e["id"]: e["price_paise"] for e in offers["editions"]},
                         {"student": None, "security": SECURITY, "enterprise": None})
        self.offer(id="ny2027")                                     # ... and what an offer is measured against
        self.refused(self.root.post("/api/offers", {"edition": "security", "label": "Dear", "price_paise": SECURITY}),
                     400, "not_lower")
        # ... and a price set on the Offers page is the price of the plan
        self.prices(security=699900, enterprise=ULTIMATE)
        got = self.plans()
        self.assertEqual((got["security"]["price_paise"], got["enterprise"]["price_paise"]), (699900, ULTIMATE))
        self.assertEqual(self.app.offers.prices(), {p["id"]: p["price_paise"] for p in got.values() if p["price_paise"]})
        self.assertEqual(len(self.store.all("SELECT key FROM meta WHERE key LIKE '%price%'")), 1)   # one list, not two
        # lowering the plan's price under a running offer holds the offer back, as it always did
        self.ok(self.root.put("/api/plans/security", {"price_paise": 450000}))
        self.assertEqual(self.sent(), {})
        self.assertTrue(self.listed("ny2027")["held"])
        self.ok(self.root.put("/api/plans/security", {"price_paise": None}))
        self.assertIsNone(self.plans()["security"]["price_paise"])
        self.assertEqual(self.app.offers.prices(), {"enterprise": ULTIMATE})

    def test_what_an_edition_is_sold_as(self):
        self.prices()
        lines = ["2 computers", "On-device AI up to 8B", "Scan your own website"]
        self.ok(self.root.put("/api/plans/security", {"months": 12, "lines": ["  2   computers ", *lines[1:]],
                                                      "order": 1, "price_paise": 799900}))
        self.ok(self.root.put("/api/plans/enterprise", {"for_sale": False, "order": 0}))
        self.ok(self.root.put("/api/plans/student", {"order": 5}))
        got = self.ok(self.root.get("/api/plans"))["plans"]
        self.assertEqual([p["id"] for p in got], ["enterprise", "security", "student"])       # by "order"
        sec = next(p for p in got if p["id"] == "security")
        self.assertEqual((sec["months"], sec["lines"], sec["price_paise"], sec["for_sale"], sec["order"]),
                         (12, lines, 799900, True, 1))
        self.assertFalse(next(p for p in got if p["id"] == "enterprise")["for_sale"])
        for bad, code in (({"months": -1}, "bad_months"), ({"months": 121}, "bad_months"), ({"months": 1.5}, "bad_months"),
                          ({"order": 100}, "bad_order"), ({"for_sale": "yes"}, "bad_value"),
                          ({"lines": ["x"] * 9}, "bad_lines"), ({"lines": ["y" * 81]}, "bad_lines"),
                          ({"lines": ["<i>fast</i>"]}, "bad_lines"), ({"lines": ["see example.com"]}, "bad_lines"),
                          ({"lines": ["Nmap,Burp"]}, "bad_lines"), ({"lines": ["Help on 98123 45678"]}, "bad_lines"),
                          ({"lines": "2 computers"}, "bad_lines"), ({"lines": [""]}, "bad_lines"),
                          ({"price_paise": 0}, "bad_price"), ({"price_paise": "7999"}, "bad_price"),
                          ({"months": 12}, "empty"), ({}, "empty"), ({"label": "x"}, "bad_label"),
                          ({"label": "Ultimate Security Edition"}, "bad_label")):
            with self.subTest(bad=bad):
                self.refused(self.root.put("/api/plans/security", bad), 400, code)
        self.refused(self.root.put("/api/plans/student", {"price_paise": 100}), 400, "bad_price")   # it is free
        self.refused(self.root.put("/api/plans/platinum", {"months": 1}), 404, "not_found")
        # the name is the edition's own name (signed configuration): one name, changed in one place
        self.ok(self.root.put("/api/plans/security", {"label": "Security Edition Plus", "months": 6}))
        self.assertEqual(self.backend.edition_name("security"), "Security Edition Plus")
        sec = self.plans()["security"]
        self.assertEqual((sec["label"], sec["months"]), ("Security Edition Plus", 6))
        self.assertEqual(self.ok(self.web.call("catalog", {}))["editions"][1]["label"], "Security Edition Plus")
        self.ok(self.root.put("/api/plans/security", {"label": "Security Edition"}))
        entries = [e for e in self.audit("plans.change") if e["outcome"] == "ok"]
        self.assertEqual(entries[0]["summary"], "Changed what the Security Edition is sold as "
                                                "(lines, months, order, price_paise); its price is Rs 7,999")
        self.assertEqual((entries[0]["target_type"], entries[0]["target_id"]), ("plan", "security"))
        self.assertIn('"price_paise": 749900', entries[0]["detail"])                 # what it was before
        self.assertTrue([e for e in self.audit("plans.change") if e["outcome"] == "failed"])
        # the public list the website asks for
        cards = self.ok(self.web.call("plans", {}))["editions"]
        self.assertEqual([c["id"] for c in cards], ["security", "student"])          # the one not for sale is left out
        self.assertEqual(cards[0], {"id": "security", "label": "Security Edition", "rank": 2, "free": False,
                                    "price_paise": 799900, "months": 6, "lines": lines, "order": 1, "for_sale": True,
                                    "max_devices": cards[0]["max_devices"], "max_tier": cards[0]["max_tier"]})

    def test_a_group_or_a_person_can_have_another_price_or_a_hidden_or_shown_edition(self):
        self.prices()
        asha, token = self.person()
        self.licence("student", MACHINE_A, owner=asha)
        self.licence("security", MACHINE_B)
        gid = self.group("Batch 12", ("device", MACHINE_A), ("device", MACHINE_C))
        self.ok(self.root.put("/api/plans/enterprise", {"for_sale": False}))
        post = lambda **b: self.root.post("/api/plans/overrides", b)                 # noqa: E731
        for bad, code in (({"edition": "platinum", "audience": groups(gid), "price_paise": 1}, "bad_edition"),
                          ({"edition": "security", "audience": ALL, "price_paise": 1}, "bad_scope"),
                          ({"edition": "security", "price_paise": 1}, "bad_scope"),
                          ({"edition": "security", "audience": groups(gid)}, "empty"),
                          ({"edition": "security", "audience": groups(gid), "price_paise": 0}, "bad_price"),
                          ({"edition": "security", "audience": groups(gid), "for_sale": "no"}, "bad_value"),
                          ({"edition": "student", "audience": groups(gid), "price_paise": 100}, "no_price"),
                          ({"edition": "security", "audience": groups("ag-000000000000"), "price_paise": 1}, "bad_group"),
                          ({"edition": "security", "audience": groups(gid), "price_paise": 1, "note": "<b>"}, "bad_note")):
            with self.subTest(bad=bad):
                self.refused(post(**bad), 400, code)
        batch = self.ok(post(edition="security", audience=groups(gid), price_paise=599900, note="College rate"))["override"]
        self.refused(post(edition="security", audience=groups(gid), price_paise=1), 409, "overlap")
        self.ok(post(edition="security", audience=groups("edition:student"), price_paise=649900))
        hers = self.ok(post(edition="security", audience={"kind": "person", "user_id": asha}, price_paise=699900))["override"]
        self.ok(post(edition="enterprise", audience=groups("edition:security"), for_sale=True))      # shown to them only
        self.ok(post(edition="security", audience=groups("edition:security"), for_sale=False))       # they have it already

        def shown(**who):
            return {c["id"]: c["price_paise"] for c in self.ok(self.web.call("plans", who))["editions"]}

        self.assertEqual(shown(), {"student": None, "security": SECURITY})                    # everybody
        self.assertEqual(shown(device=MACHINE_D), {"student": None, "security": SECURITY})
        self.assertEqual(shown(device=MACHINE_C), {"student": None, "security": 599900})      # in the group
        self.assertEqual(shown(device=MACHINE_A), {"student": None, "security": 699900})      # her own, before her groups'
        self.assertEqual(shown(id_token=token), {"student": None, "security": 699900})
        self.assertEqual(shown(device=MACHINE_B), {"student": None, "enterprise": ULTIMATE})  # hidden and shown
        self.ok(self.root.delete(f"/api/plans/overrides/{hers}"))
        self.assertEqual(shown(device=MACHINE_A), {"student": None, "security": 599900})      # of two groups the lower
        self.ok(self.root.patch(f"/api/plans/overrides/{batch}", {"price_paise": 679900}))
        self.assertEqual(shown(device=MACHINE_A), {"student": None, "security": 649900})
        self.refused(self.root.patch(f"/api/plans/overrides/{batch}", {"price_paise": 679900}), 400, "empty")
        self.refused(self.root.patch(f"/api/plans/overrides/{batch}", {"edition": "enterprise"}), 400, "bad_edition")
        self.refused(self.root.patch(f"/api/plans/overrides/{batch}", {"price_paise": None}), 400, "empty")
        self.refused(self.root.delete("/api/plans/overrides/po-000000000000"), 404, "not_found")
        # an offer is measured against the price that person has: not lower, not sent
        self.offer(id="ny2027", price_paise=660000)
        self.assertEqual(self.device(device=MACHINE_D)["editions"][1]["offer"]["id"], "ny2027")       # 6,600 < 7,499
        self.assertNotIn("offer", self.device(device=MACHINE_A)["editions"][1])                       # 6,600 > 6,499
        self.assertEqual(self.sent(device=MACHINE_A), {})
        self.assertIn("security", self.sent(device=MACHINE_A, prices={"security": SECURITY}))         # the website's own list
        # what the signed-in buyer pays is their price; a device id alone gets the normal one
        got = self.charge("ny2027", id_token=token)
        self.assertEqual((got["valid"], got["reason"], got["price_paise"], got["list_paise"]),
                         (False, "not_lower", 649900, 649900))
        got = self.charge("ny2027", device=MACHINE_A)
        self.assertEqual((got["valid"], got["price_paise"], got["list_paise"]), (True, 660000, SECURITY))
        # a normal price cannot be taken away while somebody has a price of their own for it
        self.refused(self.root.put("/api/plans/security", {"price_paise": None}), 409, "in_use")
        page = self.ok(self.root.get("/api/plans"))
        row = next(o for o in page["overrides"] if o["id"] == batch)
        self.assertEqual((row["edition_label"], row["price_paise"], row["normal_paise"], row["for_sale"], row["note"],
                          row["audience"]["group_refs"][0]["name"]),
                         ("Security Edition", 679900, SECURITY, None, "College rate", "Batch 12"))
        made, changed, removed = (self.audit(a) for a in ("plans.override.create", "plans.override.change",
                                                          "plans.override.delete"))
        ok = [e["summary"] for e in made if e["outcome"] == "ok"]
        self.assertEqual(ok[0], "Plans: the Security Edition costs Rs 5,999 for the group Batch 12")
        self.assertEqual(ok[3], "Plans: the Ultimate Security Edition is shown for the group Security Edition")
        self.assertEqual(ok[4], "Plans: the Security Edition is hidden for the group Security Edition")
        self.assertTrue([e for e in made if e["outcome"] == "failed"])
        self.assertIn("Rs 6,799", next(e for e in changed if e["outcome"] == "ok")["summary"])
        self.assertIn("for one person", next(e for e in removed if e["outcome"] == "ok")["summary"])


# --------------------------------------------------------------------------- #
class OneAnswerPerComputer(AudienceCase):
    def test_everything_for_one_computer_and_nothing_about_anybody_else(self):
        self.prices()
        asha, token = self.person()
        ravi, _ = self.person()
        hers = self.licence("student", MACHINE_A, owner=asha)
        self.licence("security", MACHINE_B, owner=ravi)
        gid = self.group("Batch 12", ("user", asha))
        self.ok(self.root.put("/api/plans/security", {"months": 12, "lines": ["2 computers"]}))
        self.offer(id="ny2027", ends="2027-01-05")
        self.offer(id="batch", label="Batch 12 price", price_paise=399900, scope="group", groups=[gid])
        self.offer(id="for-ravi", label="Only Ravi", price_paise=1099900, edition="enterprise", scope="user", user_id=ravi)
        self.ok(self.root.post("/api/plans/overrides", {"edition": "enterprise", "audience": groups(gid),
                                                        "price_paise": 1499900, "note": "College rate"}))
        banner = self.banner(title="Upgrade and save", button_label="See the Security Edition", target="edition:security",
                             style="offer", places=["plans", "desktop"], audience=groups("edition:student"),
                             ends=self.later(5))
        self.banner(title="Only for Ravi", audience={"kind": "person", "user_id": ravi})
        notice = self.notice(groups(gid))
        self.notice({"kind": "person", "device": MACHINE_B}, title="Only for computer B", body="Text.")

        got = self.device(device=MACHINE_A)
        self.assertEqual(sorted(got), ["banners", "editions", "notices", "today"])
        self.assertEqual(got["today"], self.TODAY)
        self.assertEqual([e["id"] for e in got["editions"]], ["student", "security", "enterprise"])
        self.assertEqual(got["editions"][0]["price_paise"], None)
        self.assertNotIn("offer", got["editions"][0])
        sec = got["editions"][1]
        self.assertEqual({k: sec[k] for k in ("label", "rank", "free", "price_paise", "months", "lines", "for_sale", "offer")},
                         {"label": "Security Edition", "rank": 2, "free": False, "price_paise": SECURITY, "months": 12,
                          "lines": ["2 computers"], "for_sale": True,
                          "offer": {"id": "batch", "label": "Batch 12 price", "price_paise": 399900, "scope": "group"}})
        self.assertEqual(got["editions"][2]["price_paise"], 1499900)                 # her group's price
        self.assertNotIn("offer", got["editions"][2])
        self.assertEqual(got["banners"], [{"id": banner, "title": "Upgrade and save",
                                           "text": "Security Edition for less until 5 January.", "style": "offer",
                                           "places": ["plans", "desktop"], "scope": "group", "ends": self.later(5),
                                           "button": {"label": "See the Security Edition", "target": "edition",
                                                      "edition": "security"}}])
        self.assertEqual([(n["id"], n["scope"]) for n in got["notices"]], [(notice, "group")])
        # the same for her account on the website, and with the licence the computer names
        self.assertEqual(self.device(id_token=token), got)
        self.assertEqual(self.device(device=MACHINE_A, licence=hers), got)
        self.assertEqual(self.device(device=MACHINE_A, license=hers), got)

        # nothing in it says who else there is: no names, addresses, numbers, account ids, notes or group names
        text = json.dumps(got)
        people = self.store.all("SELECT id, name, email, phone FROM users")
        for private in [v for p in people for v in p.values() if v] + ["Ravi", "computer B", "Batch 12\"", gid,
                                                                       "College rate", MACHINE_B, hers, "@", "+91"]:
            self.assertNotIn(private, text)

        # another computer gets its own; a computer nobody knows gets what everybody gets
        other = self.device(device=MACHINE_B)
        self.assertEqual([b["title"] for b in other["banners"]], ["Only for Ravi"])
        self.assertEqual([n["title"] for n in other["notices"]], ["Only for computer B"])
        self.assertEqual((other["editions"][1]["offer"]["id"], other["editions"][2]["offer"]["id"],
                          other["editions"][2]["price_paise"]), ("ny2027", "for-ravi", ULTIMATE))
        unknown = self.device(device=MACHINE_D)
        self.assertEqual((unknown["banners"], unknown["notices"]), ([], []))
        self.assertEqual([e.get("offer", {}).get("id") for e in unknown["editions"]], [None, "ny2027", None])
        self.assertEqual(self.device(), unknown)
        self.assertEqual(self.device(device="'; DROP TABLE offers; --", licence=["x"]), unknown)
        # days are days in India for every part at once
        self.day("2027-01-05", "18:30:00")
        late = self.device(device=MACHINE_A)
        self.assertEqual(late["today"], "2027-01-06")
        self.assertEqual((late["banners"], late["editions"][1]["offer"]["id"]), ([], "batch"))

    def test_only_the_website_may_ask(self):
        self.refused(self.browser().call("POST", "/site/v1/for-device", {"device": MACHINE_A}), 401, "not_authenticated")
        self.refused(self.browser().call("POST", "/site/v1/plans", {}), 401, "not_authenticated")
        self.refused(self.web.call("for-device", {"id_token": "not.a.token"}), 401)   # a bad sign-in is not "nobody"
        calls = self.ok(self.web.call("ping", {}))["calls"]
        self.assertIn("/site/v1/for-device", calls)
        self.assertIn("/site/v1/plans", calls)


# --------------------------------------------------------------------------- #
class WhoMay(AudienceCase):
    def test_only_a_role_that_may_change_prices_may_change_any_of_it(self):
        self.prices()
        gid = self.group()
        banner = self.banner()
        override = self.ok(self.root.post("/api/plans/overrides", {"edition": "security", "audience": groups(gid),
                                                                   "price_paise": 599900}))["override"]
        member = {"add": [{"kind": "device", "ref": MACHINE_A}]}
        changes = [
            ("audience.create", lambda c: c.post("/api/audiences", {"name": "Mine"})),
            ("audience.change", lambda c: c.patch(f"/api/audiences/{gid}", {"name": "Mine"})),
            ("audience.members", lambda c: c.post(f"/api/audiences/{gid}/members", member)),
            ("audience.delete", lambda c: c.delete(f"/api/audiences/{gid}")),
            ("banners.create", lambda c: c.post("/api/banners", {"title": "T", "text": "Text", "places": ["plans"]})),
            ("banners.change", lambda c: c.patch(f"/api/banners/{banner}", {"text": "Mine"})),
            ("banners.end", lambda c: c.post(f"/api/banners/{banner}/end")),
            ("plans.change", lambda c: c.put("/api/plans/security", {"price_paise": 100})),
            ("plans.override.create", lambda c: c.post("/api/plans/overrides", {"edition": "enterprise",
                                                                                "audience": groups(gid), "price_paise": 1})),
            ("plans.override.change", lambda c: c.patch(f"/api/plans/overrides/{override}", {"price_paise": 1})),
            ("plans.override.delete", lambda c: c.delete(f"/api/plans/overrides/{override}")),
        ]
        for role in ("license_admin", "policy_admin", "helpdesk", "auditor"):
            with self.subTest(role=role):
                other = self.admin(role)
                self.ok(other.elevate())
                for path, key in (("/api/audiences", "groups"), ("/api/banners", "banners"), ("/api/plans", "plans")):
                    page = self.ok(other.get(path))                       # they may look
                    self.assertTrue(page[key])
                    self.assertNotIn("choices", page)                     # but not at the lists of people
                self.ok(other.get(f"/api/audiences/{gid}"))
                for action, change in changes:
                    self.refused(change(other), 403, "forbidden")
        denied = {a: len([e for e in self.audit(a) if e["outcome"] == "denied"]) for a, _ in changes}
        self.assertEqual(denied, {a: 4 for a, _ in changes})              # every refused try is in the log
        # a super administrator is asked for the password again first
        second = self.admin("super_admin")
        for action, change in changes:
            self.refused(change(second), 403, "elevation_required")
        self.ok(second.elevate())
        self.assertIn("choices", self.ok(second.get("/api/banners")))
        self.assertEqual(sorted(self.ok(second.get("/api/audiences"))["choices"]), ["groups", "licences", "people"])
        # nothing was changed by any of it
        self.assertEqual(self.ok(self.root.get(f"/api/audiences/{gid}"))["group"]["name"], "Batch 12")
        self.assertEqual(self.ok(self.root.get("/api/banners"))["counts"]["active"], 1)
        self.assertEqual(self.app.offers.prices()["security"], SECURITY)
        self.assertEqual(self.ok(self.root.get("/api/plans"))["overrides"][0]["price_paise"], 599900)
        # nobody who is not signed in
        for path in ("/api/audiences", "/api/banners", "/api/plans", f"/api/audiences/{gid}"):
            self.refused(self.browser().get(path), 401, "signed_out")
        self.assertTrue(self.ok(self.root.get("/api/audit/verify"))["ok"])

    def test_a_notice_for_some_needs_what_a_notice_for_everyone_needs(self):
        gid = self.group()
        body = {"title": "Lab closed", "body": "Closed on Friday.", "audience": groups(gid)}
        helpdesk = self.admin("helpdesk")
        made = self.ok(helpdesk.post("/api/notices", body))["id"]         # no password again, as for any notice
        self.assertIn("choices", self.ok(helpdesk.get("/api/notices")))
        self.ok(helpdesk.delete(f"/api/notices/{made}?targeted=1"))
        auditor = self.admin("auditor")
        self.refused(auditor.post("/api/notices", body), 403, "forbidden")
        self.refused(auditor.delete(f"/api/notices/{made}?targeted=1"), 403, "forbidden")
        self.assertIsNone(self.ok(auditor.get("/api/notices"))["choices"])
        self.assertEqual(len([e for e in self.audit("notice.post") if e["outcome"] == "denied"]), 1)
        self.assertEqual(len([e for e in self.audit("notice.remove") if e["outcome"] == "denied"]), 1)


if __name__ == "__main__":
    unittest.main()
