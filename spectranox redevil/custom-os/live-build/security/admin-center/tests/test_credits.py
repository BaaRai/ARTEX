#!/usr/bin/env python3
"""Credits: an administrator gives AI tools and features a price, for every edition and for one
edition; a device asks this server to charge its licence for one use. The server decides the
price and never lets a balance go below nothing."""
from __future__ import annotations

import json
import secrets
import threading
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from harness import CUSTOM_OS, MACHINE_A, MACHINE_B, Case, accounts, load

from acenter import credits


class Device:
    """What the operating system sends when something that costs credits is about to start."""

    def __init__(self, case: Case, key: str, machine: str):
        self.case, self.machine = case, machine
        self.key_hash = case.m.key_hash(key)
        self.token = accounts.account_token(key, case.m.canonical_key)
        self.http = case.browser()                       # no cookie, no CSRF token: a device has neither

    def spend(self, item="run_nmap", kind="tools", nonce=None, **change):
        body = {"key_hash": self.key_hash, "machine": self.machine, "token": self.token, "kind": kind,
                "item": item, "nonce": nonce or secrets.token_hex(16)}
        body.update(change)
        return self.http.call("POST", "/device/v1/credits/spend", body)


class CreditCase(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body

    def setUp(self):
        for throttle in (self.app.credits.by_ip, self.app.credits.by_device, self.app.credits.wrong_proof):
            throttle._hits.clear()
        self.ok(self.root.elevate())

    def signed(self) -> dict:
        return json.loads(self.db.read(self.m.PUBLIC)["config"]["payload"])

    def prices(self, **body) -> dict:
        return self.ok(self.root.put("/api/credits/prices", body))["prices"]

    def clear_prices(self):
        """No price anywhere, whatever an earlier test left."""
        status, body = self.root.put("/api/credits/prices", {"everyone": {}, "editions": {
            "student": {}, "security": {}, "enterprise": {}}})
        self.assertIn(status, (200, 400), body)          # 400: there was nothing to take away

    def device(self, edition="student", credit=5, machine=MACHINE_A, activate=True) -> Device:
        made = self.issue(1, edition, credits=credit)[0]
        if activate:
            self.activate(made["hash"], machine)
        return Device(self, made["key"], machine)

    def balance(self, dev: Device) -> dict:
        return self.record(dev.key_hash)["credits"]


class Prices(CreditCase):
    def test_prices_are_signed_and_an_edition_s_own_price_wins(self):
        self.clear_prices()
        rev = self.signed()["rev"]
        got = self.prices(everyone={"tools": {"run_nmap": 2, "run_whois": 1, "web_browser": 0},
                                    "features": {"ctf": 10, "models.download": 4}},
                          editions={"security": {"tools": {"run_nmap": 1}},
                                    "enterprise": {"tools": {"run_nmap": 0}, "features": {"ctf": 0}}})
        body = self.signed()
        self.assertEqual(body["rev"], rev + 1)                                   # one signed publication
        self.assertEqual(body["prices"], {"tools": {"run_nmap": 2, "run_whois": 1},   # "0 for everyone" is no price
                                          "features": {"ctf": 10, "models.download": 4}})
        self.assertEqual(body["editions"]["security"]["prices"], {"tools": {"run_nmap": 1}})
        self.assertEqual(body["editions"]["enterprise"]["prices"], {"tools": {"run_nmap": 0}, "features": {"ctf": 0}})
        self.assertEqual(got["editions"]["enterprise"]["tools"], {"run_nmap": 0})
        page = self.ok(self.root.get("/api/credits?fresh=1"))
        self.assertEqual(page["effective"]["student"], {"tools": {"run_nmap": 2, "run_whois": 1},
                                                        "features": {"ctf": 10, "models.download": 4}})
        self.assertEqual(page["effective"]["security"]["tools"], {"run_nmap": 1, "run_whois": 1})
        self.assertEqual(page["effective"]["enterprise"], {"tools": {"run_whois": 1},
                                                           "features": {"models.download": 4}})
        self.assertEqual([e["id"] for e in page["editions"]], ["student", "security", "enterprise"])
        self.assertEqual([e["label"] for e in page["editions"]],
                         ["Free Edition", "Security Edition", "Ultimate Security Edition"])
        kinds = {(i["kind"], i["id"]) for i in page["items"]}
        self.assertIn(("tools", "run_nmap"), kinds)
        self.assertIn(("features", "ctf"), kinds)
        self.assertIn(("features", "models.download"), kinds)
        # the device works out the same list from the signed configuration it verified
        hub = self.m.hub()
        for edition in ("student", "security", "enterprise"):
            self.assertEqual(hub.price_table(hub._vendor_cfg(self.backend.control_defaults(), body), edition),
                             page["effective"][edition])
        entry = self.app.audit.query(action="config.prices", limit=1)[0]
        self.assertEqual(entry["summary"], "Published the credit prices")
        self.assertEqual(entry["detail"]["after"]["everyone"]["tools"]["run_nmap"], 2)
        # a column that is not named stays; a named one is replaced as a whole; an empty one goes
        self.prices(editions={"security": {}})
        body = self.signed()
        self.assertNotIn("prices", body["editions"]["security"])
        self.assertEqual(body["prices"]["tools"]["run_nmap"], 2)
        self.assertEqual(body["editions"]["enterprise"]["prices"]["features"], {"ctf": 0})
        self.prices(everyone={})
        self.assertNotIn("prices", self.signed())

    def test_what_is_entered_is_checked_before_anything_is_signed(self):
        self.clear_prices()
        rev = self.signed()["rev"]
        bad = [{"everyone": {"tools": {"format_disk": 3}}},              # not a tool of the assistant
               {"everyone": {"features": {"ai.offline": 3}}},            # no place where one use starts
               {"everyone": {"tools": {"run_nmap": -1}}},
               {"everyone": {"tools": {"run_nmap": 100001}}},
               {"everyone": {"tools": {"run_nmap": "2"}}},
               {"everyone": {"tools": {"run_nmap": 1.5}}},
               {"everyone": {"tools": {"run_nmap": True}}},
               {"everyone": {"tools": ["run_nmap"]}},
               {"everyone": {"apps": {"x": 1}}},
               {"everyone": "free"},
               {"editions": {"student": {"tools": {"run_nmap": -5}}}},
               {"editions": ["student"]}]
        for body in bad:
            with self.subTest(body=body):
                status, answer = self.root.put("/api/credits/prices", body)
                self.assertEqual(status, 400, answer)
        self.refused(self.root.put("/api/credits/prices", {"editions": {"platinum": {}}}), 404)
        self.refused(self.root.put("/api/credits/prices", {}), 400, "empty")
        self.refused(self.root.put("/api/credits/prices", {"everyone": {}}), 400, "empty")
        self.assertEqual(self.signed()["rev"], rev)

    def test_only_who_may_sign_sets_prices_and_everyone_with_licences_may_see_them(self):
        self.clear_prices()
        rev = self.signed()["rev"]
        for role in ("helpdesk", "auditor", "policy_admin", "license_admin"):
            with self.subTest(role=role):
                client = self.admin(role)
                self.refused(client.put("/api/credits/prices", {"everyone": {"tools": {"run_nmap": 1}}}), 403)
                self.ok(client.get("/api/credits"))
        self.assertEqual(self.signed()["rev"], rev)


class Spending(CreditCase):
    def setUp(self):
        super().setUp()
        self.clear_prices()
        self.prices(everyone={"tools": {"run_nmap": 2}, "features": {"ctf": 3}},
                    editions={"enterprise": {"tools": {"run_nmap": 0}}})

    def test_one_use_is_charged_once_and_never_below_nothing(self):
        dev = self.device(credit=5)
        first = self.ok(dev.spend(nonce="a" * 32))
        self.assertEqual(first, {"charged": 2, "balance": 3})
        self.assertEqual(self.balance(dev)["balance"], 3)
        self.assertEqual(self.balance(dev)["used"], 2)
        again = self.ok(dev.spend(nonce="a" * 32))                       # the same use, asked twice
        self.assertEqual((again["charged"], again["balance"], again["repeat"]), (2, 3, True))
        self.assertEqual(self.balance(dev)["balance"], 3)
        self.assertEqual(self.ok(dev.spend()), {"charged": 2, "balance": 1})
        error = self.refused(dev.spend(), 402, "no_credits")
        self.assertIn("costs 2 credits", error["message"])
        self.assertIn("has 1", error["message"])
        self.assertEqual(self.balance(dev)["balance"], 1)                # nothing was taken
        self.assertEqual(self.ok(dev.spend("run_whois")), {"charged": 0, "balance": 1})    # no price: free
        rows = self.app.store.spends(dev.key_hash)
        self.assertEqual([(r["item"], r["amount"], r["balance"]) for r in rows], [("run_nmap", 2, 1), ("run_nmap", 2, 3)])
        # an administrator adds credits and the next use goes through
        self.ok(self.root.post(f"/api/licenses/{dev.key_hash}/credits", {"op": "add", "amount": 10}))
        self.assertEqual(self.ok(dev.spend("ctf", "features")), {"charged": 3, "balance": 8})

    def test_the_price_is_the_server_s_and_follows_the_edition(self):
        top = self.device("enterprise", credit=50, machine=MACHINE_B)
        self.assertEqual(self.ok(top.spend()), {"charged": 0, "balance": 50})      # included in this edition
        self.assertEqual(self.ok(top.spend("ctf", "features")), {"charged": 3, "balance": 47})
        free = self.device(credit=20)
        self.assertEqual(self.ok(free.spend(price=0, amount=0, balance=999))["charged"], 2)   # its own words count for nothing
        self.prices(editions={"student": {"tools": {"run_nmap": 7}}})
        self.assertEqual(self.ok(free.spend()), {"charged": 7, "balance": 11})      # the new price, at once

    def test_only_the_machine_that_holds_the_licence_can_use_its_credits(self):
        dev = self.device(credit=9)
        self.refused(dev.spend(token="0" * 64), 403, "bad_proof")
        self.refused(dev.spend(token="not a token"), 403, "bad_proof")
        self.refused(dev.spend(token=None), 403, "bad_proof")
        stranger = Device(self, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", MACHINE_A)       # a key that was never issued
        self.refused(stranger.spend(), 403, "license_unknown")
        other = self.device(credit=9, machine=MACHINE_A)
        other.machine = MACHINE_B                                              # a machine that never activated it
        self.refused(other.spend(), 403, "not_activated")
        self.assertEqual(self.balance(dev)["balance"], 9)
        self.assertEqual(self.balance(other)["balance"], 9)
        denied = self.app.audit.query(action="credits.denied", limit=10)
        self.assertGreaterEqual(len(denied), 4)
        self.assertEqual(denied[0]["outcome"], "denied")
        self.assertNotIn(dev.token, json.dumps(denied))
        for body in ({"kind": "apps"}, {"item": "Run Nmap"}, {"item": ""}, {"nonce": "short"}, {"machine": "x"},
                     {"key_hash": "y"}):
            with self.subTest(body=body):
                self.refused(dev.spend(**body), 400, "bad_request")
        self.assertEqual(self.app.store.spends(dev.key_hash), [])

    def test_a_stopped_licence_and_a_blocked_machine_are_not_charged(self):
        dev = self.device(credit=9)
        self.ok(self.root.post(f"/api/devices/{dev.key_hash}/{dev.machine}/state", {"action": "block", "reason": "lost"}))
        self.refused(dev.spend(), 403, "device_blocked")
        self.ok(self.root.post(f"/api/devices/{dev.key_hash}/{dev.machine}/state", {"action": "unblock"}))
        self.assertEqual(self.ok(dev.spend())["balance"], 7)
        self.ok(self.root.post(f"/api/licenses/{dev.key_hash}/state", {"action": "suspend", "reason": "payment"}))
        error = self.refused(dev.spend(), 403, "license_inactive")
        self.assertIn("suspended", error["message"])
        self.ok(self.root.post(f"/api/licenses/{dev.key_hash}/state", {"action": "resume"}))
        self.assertEqual(self.ok(dev.spend())["balance"], 5)
        self.assertEqual(self.balance(dev)["balance"], 5)

    def test_uses_at_the_same_moment_never_take_more_than_there_is(self):
        self.prices(editions={"student": {"tools": {"run_nmap": 1}}})
        dev = self.device(credit=3)
        results = []

        def one():
            status, _body = self.browser().call("POST", "/device/v1/credits/spend", {
                "key_hash": dev.key_hash, "machine": dev.machine, "token": dev.token, "kind": "tools",
                "item": "run_nmap", "nonce": secrets.token_hex(16)})
            results.append(status)

        threads = [threading.Thread(target=one) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(sorted(results), [200] * 3 + [402] * 7)
        self.assertEqual(self.balance(dev)["balance"], 0)
        self.assertEqual(self.balance(dev)["used"], 3)
        self.assertEqual(len(self.app.store.spends(dev.key_hash)), 3)

    def test_guessing_a_licence_s_proof_is_slowed_down_and_seen(self):
        dev = self.device(credit=9)
        for _ in range(10):
            self.refused(dev.spend(token=secrets.token_hex(32)), 403, "bad_proof")
        self.refused(dev.spend(token=secrets.token_hex(32)), 429, "throttled")
        self.refused(dev.spend(), 429, "throttled")                       # the right proof waits too
        self.assertEqual(self.balance(dev)["balance"], 9)
        self.app.soc.scan(force=True)
        kinds = {e["kind"] for e in self.app.soc.console_events(limit=500)}
        self.assertIn("credits.refused", kinds)
        alerts = [a for a in self.app.soc.alerts() if a["rule"] == "credits_refused"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")

    def test_the_figures_count_the_last_24_hours_not_a_calendar_day(self):
        """For an administrator in India the UTC day turns at 05:30: a use from half an hour ago
        must count as recent whatever the calendar says."""
        dev = self.device(credit=50)
        before = self.ok(self.root.get("/api/credits?fresh=1"))["summary"]
        now = datetime.now(timezone.utc)
        for ago, nonce in ((timedelta(minutes=30), "b" * 32), (timedelta(hours=25), "c" * 32),
                           (timedelta(days=8), "d" * 32)):
            ts = (now - ago).strftime("%Y-%m-%dT%H:%M:%SZ")
            self.store.run("INSERT INTO credit_spends (ts, day, hash, machine, kind, item, amount, balance, edition, nonce) "
                           "VALUES (?, ?, ?, ?, 'tools', 'run_nmap', 7, 0, 'student', ?)",
                           (ts, ts[:10], dev.key_hash, dev.machine, nonce))
        after = self.ok(self.root.get("/api/credits?fresh=1"))["summary"]
        self.assertEqual(after["last_day"]["credits"] - before["last_day"]["credits"], 7)
        self.assertEqual(after["last_week"]["credits"] - before["last_week"]["credits"], 14)
        self.assertEqual(after["last_month"]["credits"] - before["last_month"]["credits"], 21)

    def test_the_pages_show_where_credits_went(self):
        dev = self.device(credit=20)
        self.ok(self.root.patch(f"/api/devices/{dev.key_hash}/{dev.machine}", {"name": "Lab PC 4"}))
        before = self.ok(self.root.get("/api/credits?fresh=1"))["summary"]
        self.ok(dev.spend())
        self.ok(dev.spend("ctf", "features"))
        page = self.ok(self.root.get("/api/credits?fresh=1"))
        summary = page["summary"]
        self.assertEqual(summary["last_day"]["credits"] - before["last_day"]["credits"], 5)
        self.assertEqual(summary["last_day"]["uses"] - before["last_day"]["uses"], 2)
        self.assertEqual(summary["last_week"]["credits"] - before["last_week"]["credits"], 5)
        self.assertEqual(summary["held"] - before["held"], -5)             # 20 before, 15 now
        labels = {i["item"]: i["label"] for i in summary["last_month"]["items"]}
        self.assertEqual(labels["ctf"], "CTF engine")
        self.assertEqual(labels["run_nmap"], "Port and service scan (nmap)")
        newest = page["recent"][0]
        self.assertEqual((newest["item"], newest["item_label"], newest["amount"], newest["balance"]),
                         ("ctf", "CTF engine", 3, 15))
        self.assertEqual((newest["hash"], newest["machine"], newest["device_name"], newest["edition_label"]),
                         (dev.key_hash, dev.machine, "Lab PC 4", "Free Edition"))
        mine = self.ok(self.root.get(f"/api/licenses/{dev.key_hash}/spends"))
        self.assertEqual([r["amount"] for r in mine["spends"]], [3, 2])
        self.assertEqual(mine["prices"], {"tools": {"run_nmap": 2}, "features": {"ctf": 3}})
        self.refused(self.root.get("/api/licenses/" + "f" * 32 + "/spends"), 404)
        self.assertNotIn(dev.token, json.dumps(page))


class TheDeviceModule(CreditCase):
    """The operating system's own account module (llm/spectranox_account.py), asking this server."""

    def test_the_os_module_is_charged_and_told_the_balance(self):
        self.clear_prices()
        self.prices(everyone={"tools": {"run_nmap": 2}})
        dev = self.device(credit=3)
        acct = load("spectranox_account_under_credit_test", CUSTOM_OS / "llm" / "spectranox_account.py")
        patches = [mock.patch.object(acct, "_ids", lambda: (dev.key_hash, dev.machine)),
                   mock.patch.object(acct, "stored_token", lambda: dev.token),
                   mock.patch.object(acct, "service_urls", lambda: [self.base])]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.assertEqual(acct.spend("tools", "run_nmap"), {"charged": 2, "balance": 1})
        with self.assertRaises(acct.AccountError) as refused:
            acct.spend("tools", "run_nmap")
        self.assertEqual(refused.exception.code, "no_credits")
        self.assertIn("costs 2 credits", refused.exception.message)
        self.assertEqual(self.balance(dev)["balance"], 1)
        with self.assertRaises(acct.AccountError) as bad:
            acct.spend("apps", "run_nmap")
        self.assertEqual(bad.exception.code, "bad_request")
        with mock.patch.object(acct, "stored_token", lambda: ""):
            with self.assertRaises(acct.AccountError) as none:
                acct.spend("tools", "run_nmap")
        self.assertEqual(none.exception.code, "no_token")


class Helpers(unittest.TestCase):
    def test_what_one_edition_pays(self):
        hub = load("spectranox_control", CUSTOM_OS / "llm" / "spectranox_control.py")
        cfg = {"prices": {"tools": {"run_nmap": 2, "run_whois": 0, "Bad Name": 4, "run_tls_check": "3"},
                          "features": {"models": {"download": 5}, "ctf": 2.0, "updates": -1}},
               "editions": {"top": {"prices": {"tools": {"run_nmap": 0}, "features": {"ctf": 9}}},
                            "odd": {"prices": "none"}}}
        self.assertEqual(hub.price_table(cfg, "nobody"), {"tools": {"run_nmap": 2},
                                                          "features": {"ctf": 2, "models.download": 5}})
        self.assertEqual(hub.price_table(cfg, "top"), {"tools": {}, "features": {"ctf": 9, "models.download": 5}})
        self.assertEqual(hub.price_table(cfg, "odd"), hub.price_table(cfg, "nobody"))
        for nothing in (None, {}, {"prices": []}, {"prices": {"tools": "all"}}):
            self.assertEqual(hub.price_table(nothing, "top"), {"tools": {}, "features": {}})
        self.assertEqual(credits.config_items({}, {"student": {"tools": {"run_nmap": 1}}, "security": {}}),
                         {"prices": None, "editions.student.prices": {"tools": {"run_nmap": 1}},
                          "editions.security.prices": None})


if __name__ == "__main__":
    unittest.main()
