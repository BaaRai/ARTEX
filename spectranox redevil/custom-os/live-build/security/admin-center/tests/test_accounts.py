#!/usr/bin/env python3
"""A user registers on their device after the licence is verified, and later resets a forgotten
system password: the device API, as a device would call it, and what the administrator sees."""
from __future__ import annotations

import json
import time
import unittest

from harness import MACHINE_A, MACHINE_B, MACHINE_C, Case, accounts, security

EMAIL = "asha.rao@example.com"
PHONE = "+919876543210"
DEVICE_PASSWORD = "My-System-Pass-42"


class Device:
    """What the operating system sends. It holds the licence key only while registering."""

    def __init__(self, case: Case, key: str, machine: str):
        self.case, self.machine = case, machine
        self.key_hash = case.m.key_hash(key)
        self.token = accounts.account_token(key, case.m.canonical_key)
        self.http = case.browser()                       # no cookie, no CSRF token: a device has neither

    def call(self, endpoint: str, /, **body):
        return self.http.call("POST", "/device/v1/" + endpoint,
                              dict(body, key_hash=self.key_hash, machine=self.machine))

    def register(self, email=EMAIL, phone=PHONE, password=DEVICE_PASSWORD, name="Asha Rao", token=None):
        return self.call("account/register", token=token or self.token, email=email, phone=phone, name=name,
                         verifier=accounts.password_verifier(password, email))


class Registration(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body

    def setUp(self):
        for throttle in (self.app.accounts.by_ip, self.app.accounts.by_device, self.app.accounts.by_account,
                         self.app.accounts.wrong_proof):
            throttle._hits.clear()

    def new_device(self, machine=MACHINE_A, edition="security", activate=True) -> Device:
        made = self.issue(1, edition)[0]
        if activate:
            self.activate(made["hash"], machine)
        return Device(self, made["key"], machine)

    def test_a_device_registers_its_user_after_the_licence_is_verified(self):
        dev = self.new_device()
        self.assertEqual(self.ok(dev.call("account/status"))["registered"], False)
        done = self.ok(dev.register())
        self.assertTrue(done["created"])
        self.assertEqual(done["account"]["email"], EMAIL)
        status = self.ok(dev.call("account/status"))
        self.assertTrue(status["registered"])
        self.assertEqual(status["email_hint"], "a\u2022\u2022\u2022\u2022\u2022\u2022@example.com")
        self.assertNotIn(EMAIL, json.dumps(status))               # only a hint: the address itself is not given out
        # the administrator sees the user, linked to the licence and the device
        users = self.ok(self.root.get("/api/users"))["users"]
        user = next(u for u in users if u["email"] == EMAIL)
        self.assertEqual((user["phone"], user["source"], user["registered"], user["devices"], user["licenses"]),
                         (PHONE, "device", True, 1, 1))
        detail = self.ok(self.root.get(f"/api/users/{user['id']}"))
        self.assertEqual(detail["devices"][0]["machine"], dev.machine)
        self.assertEqual(detail["licenses"][0]["hash"], dev.key_hash)
        row = next(r for r in self.ok(self.root.get("/api/devices?fresh=1"))["devices"]
                   if r["machine"] == dev.machine and r["hash"] == dev.key_hash)
        self.assertTrue(row["registered"])
        self.assertEqual(row["user"]["email"], EMAIL)
        # nothing about the person went into the licence database that every device can reach
        dump = json.dumps(self.db.read(self.m.ROOT))
        for secret in (EMAIL, PHONE, "Asha"):
            self.assertNotIn(secret, dump)
        # and neither the password nor its verifier is stored or logged
        verifier = accounts.password_verifier(DEVICE_PASSWORD, EMAIL)
        stored = self.store.user(user["id"])
        self.assertTrue(stored["pw_hash"].startswith("scrypt$"))
        self.assertNotIn(verifier, json.dumps(stored))
        self.assertNotIn(verifier, json.dumps(self.app.audit.query(limit=200)))
        self.assertNotIn(DEVICE_PASSWORD, json.dumps(self.app.audit.query(limit=200)))

    def test_a_device_must_prove_its_licence_and_have_activated_it(self):
        dev = self.new_device(MACHINE_B)
        self.refused(dev.register(token="0" * 64), 403, "proof_failed")
        self.refused(dev.register(token="not-a-token"), 403, "proof_failed")
        other = self.issue(1)[0]                                   # another licence's proof does not fit
        self.refused(dev.register(token=accounts.account_token(other["key"], self.m.canonical_key)), 403,
                     "proof_failed")
        stranger = self.new_device(MACHINE_C, activate=False)      # holds a key, never activated on this machine
        self.refused(stranger.register(email="stranger@example.com"), 403, "not_activated")
        ghost = Device(self, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", MACHINE_A)       # a key nobody issued
        self.refused(ghost.register(email="ghost@example.com"), 403, "license_unknown")
        self.assertIsNone(self.store.user_by_email("stranger@example.com"))
        self.assertIsNone(self.store.user_by_email("ghost@example.com"))

    def test_bad_details_are_refused_with_a_sentence_the_device_can_show(self):
        dev = self.new_device(MACHINE_B)
        self.assertIn("e-mail", self.refused(dev.register(email="not an address"), 400, "bad_email")["message"])
        self.assertIn("country code", self.refused(dev.register(email="b@example.com", phone="98765 43210"), 400,
                                                   "bad_phone")["message"])
        status, body = dev.call("account/register", token=dev.token, email="b@example.com", phone=PHONE,
                                verifier="the password itself")
        self.assertEqual((status, body["error"]["code"]), (400, "bad_verifier"))
        self.refused(self.browser().call("POST", "/device/v1/account/status", {"key_hash": "x", "machine": "y"}),
                     400, "bad_request")
        status, _ = self.browser().call("GET", "/device/v1/account/status")
        self.assertEqual(status, 405)

    def test_a_second_device_joins_the_account_only_with_its_password(self):
        first = self.new_device(MACHINE_A)
        self.ok(first.register(email="two@example.com"))
        second = self.new_device(MACHINE_B)
        wrong = self.refused(second.register(email="two@example.com", password="Not-The-Password-1"), 403,
                             "wrong_password")
        self.assertIn("already has an account", wrong["message"])
        self.assertNotIn("reset", wrong["message"])       # a new device cannot reset it: that is not offered
        joined = self.ok(second.register(email="TWO@example.com"))
        self.assertFalse(joined["created"])
        user = self.store.user_by_email("two@example.com")
        self.assertEqual(len(self.store.devices_of_user(user["id"])), 2)
        denied = [e for e in self.app.audit.query(action="account.register", outcome="denied", limit=20)
                  if e["target_id"] == user["id"]]
        self.assertTrue(denied)

    def test_a_revoked_licence_and_a_disabled_account_are_refused(self):
        dev = self.new_device(MACHINE_A)
        self.ok(dev.register(email="off@example.com"))
        user = self.store.user_by_email("off@example.com")
        self.ok(self.root.patch(f"/api/users/{user['id']}", {"status": "disabled"}))
        again = self.new_device(MACHINE_B)
        self.refused(again.register(email="off@example.com"), 403, "account_disabled")
        self.ok(self.root.post(f"/api/licenses/{again.key_hash}/state", {"action": "revoke"}))
        self.refused(again.register(email="new@example.com"), 403, "license_inactive")

    def test_an_account_prepared_by_an_administrator_is_claimed_with_the_licence_it_was_given(self):
        user = self.ok(self.root.post("/api/users", {"name": "Prepared Person", "email": "prep@example.com"}))["user"]
        mine = self.new_device(MACHINE_A)
        self.ok(self.root.patch(f"/api/licenses/{mine.key_hash}", {"user_id": user["id"]}))
        thief = self.new_device(MACHINE_B)
        someone = self.ok(self.root.post("/api/users", {"name": "Someone Else"}))["user"]
        self.ok(self.root.patch(f"/api/licenses/{thief.key_hash}", {"user_id": someone["id"]}))
        self.refused(thief.register(email="prep@example.com"), 403, "reserved")
        done = self.ok(mine.register(email="prep@example.com"))
        self.assertFalse(done["created"])
        self.assertEqual(done["account"]["id"], user["id"])
        self.assertTrue(self.store.user(user["id"])["pw_hash"])

    def test_guessing_is_slowed_down(self):
        dev = self.new_device(MACHINE_A)
        for _ in range(10):
            self.refused(dev.register(token="1" * 64), 403, "proof_failed")
        self.assertEqual(self.refused(dev.register(), 429, "throttled")["code"], "throttled")


class Recovery(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body

    def setUp(self):
        for throttle in (self.app.accounts.by_ip, self.app.accounts.by_device, self.app.accounts.by_account,
                         self.app.accounts.wrong_proof):
            throttle._hits.clear()
        for path in self.outbox.glob("*.json") if self.outbox.exists() else []:
            path.unlink()

    def registered(self, machine=MACHINE_A, email=EMAIL) -> Device:
        made = self.issue(1, "security")[0]
        self.activate(made["hash"], machine)
        dev = Device(self, made["key"], machine)
        self.ok(dev.register(email=email))
        return dev

    def sent(self) -> list:
        return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(self.outbox.glob("*.json"))] \
            if self.outbox.exists() else []

    def test_a_forgotten_password_is_reset_with_a_code_sent_to_the_account(self):
        dev = self.registered(email="reset@example.com")
        before = self.store.user_by_email("reset@example.com")["pw_hash"]
        started = self.ok(dev.call("recovery/start", email="reset@example.com", phone=PHONE))
        self.assertEqual(started["channels"], ["email", "sms"])
        messages = self.sent()
        self.assertEqual({(m["channel"], m["to"]) for m in messages}, {("email", "reset@example.com"), ("sms", PHONE)})
        code = self.last_code()
        self.refused(dev.call("recovery/verify", code="000000" if code != "000000" else "111111"), 403, "wrong_code")
        granted = self.ok(dev.call("recovery/verify", code=code))
        self.assertEqual(granted["email"], "reset@example.com")
        new_verifier = accounts.password_verifier("A-Brand-New-Pass-7", "reset@example.com")
        self.ok(dev.call("recovery/complete", grant=granted["grant"], verifier=new_verifier))
        user = self.store.user_by_email("reset@example.com")
        self.assertNotEqual(user["pw_hash"], before)
        self.assertTrue(security.verify_password(new_verifier, user["pw_hash"]))
        self.assertEqual((user["email_verified"], user["phone_verified"]), (1, 1))
        # the code is spent, and the new password is the one that adds another device now
        self.refused(dev.call("recovery/verify", code=code), 403, "wrong_code")
        actions = [e["action"] for e in self.app.audit.query(target_type="user", target_id=user["id"], limit=20)]
        for name in ("account.recovery.start", "account.recovery.verify", "account.recovery.complete"):
            self.assertIn(name, actions)
        self.assertNotIn(code, json.dumps(self.app.audit.query(limit=200)))

    def test_knowing_the_address_and_the_number_is_not_enough(self):
        dev = self.registered(email="known@example.com")
        self.ok(dev.call("recovery/start", email="known@example.com", phone=PHONE))
        # whoever started it has no code: every guess is refused, and after five the code is dead
        real = self.last_code()
        guesses = [c for c in ("123456", "654321", "111111", "222222", "333333") if c != real]
        while len(guesses) < 5:
            guesses.append("444444")
        for guess in guesses[:5]:
            self.refused(dev.call("recovery/verify", code=guess), 403, "wrong_code")
        self.refused(dev.call("recovery/verify", code=real), 403, "wrong_code")
        self.refused(dev.call("recovery/complete", grant="made-up", verifier="a" * 64), 403, "grant_expired")

    def test_wrong_details_get_the_same_answer_and_nothing_is_sent(self):
        dev = self.registered(email="quiet@example.com")
        good = self.ok(dev.call("recovery/start", email="quiet@example.com", phone=PHONE))
        count = len(self.sent())
        self.assertEqual(count, 2)
        for email, phone in (("quiet@example.com", "+911111111111"), ("other@example.com", PHONE),
                             ("not an address", PHONE), ("", "")):
            answer = self.ok(dev.call("recovery/start", email=email, phone=phone))
            self.assertEqual(answer, good)
        self.assertEqual(len(self.sent()), count)
        unregistered = Device(self, self.issue(1)[0]["key"], MACHINE_C)
        self.assertEqual(self.ok(unregistered.call("recovery/start", email="quiet@example.com", phone=PHONE)), good)
        self.assertEqual(len(self.sent()), count)

    def test_a_code_for_one_device_does_not_work_on_another(self):
        one = self.registered(MACHINE_A, "pair@example.com")
        made = self.issue(1, "security")[0]
        self.activate(made["hash"], MACHINE_B)
        two = Device(self, made["key"], MACHINE_B)
        self.ok(two.register(email="pair@example.com"))
        self.ok(one.call("recovery/start", email="pair@example.com", phone=PHONE))
        code = self.last_code()
        self.refused(two.call("recovery/verify", code=code), 403, "wrong_code")
        grant = self.ok(one.call("recovery/verify", code=code))["grant"]
        self.refused(two.call("recovery/complete", grant=grant, verifier="b" * 64), 403, "grant_expired")

    def test_codes_and_grants_expire(self):
        dev = self.registered(email="late@example.com")
        self.ok(dev.call("recovery/start", email="late@example.com", phone=PHONE))
        code = self.last_code()
        self.store.run("UPDATE recovery_codes SET expires=? WHERE hash=?", (time.time() - 1, dev.key_hash))
        self.refused(dev.call("recovery/verify", code=code), 403, "wrong_code")
        self.app.accounts.by_account._hits.clear()
        self.ok(dev.call("recovery/start", email="late@example.com", phone=PHONE))
        grant = self.ok(dev.call("recovery/verify", code=self.last_code()))["grant"]
        self.store.run("UPDATE recovery_codes SET grant_expires=? WHERE hash=?", (time.time() - 1, dev.key_hash))
        self.refused(dev.call("recovery/complete", grant=grant, verifier="c" * 64), 403, "grant_expired")

    def test_at_most_five_codes_an_hour_go_to_one_device(self):
        dev = self.registered(email="many@example.com")
        for _ in range(8):
            self.app.accounts.by_device._hits.clear()
            self.app.accounts.by_account._hits.clear()
            self.app.accounts.by_ip._hits.clear()
            self.ok(dev.call("recovery/start", email="many@example.com", phone=PHONE))
        emails = [m for m in self.sent() if m["channel"] == "email"]
        self.assertEqual(len(emails), 5)

    def test_the_helpdesk_can_issue_a_code_when_nothing_can_be_sent(self):
        dev = self.registered(email="help@example.com")
        helpdesk = self.admin("helpdesk")
        auditor = self.admin("auditor")
        self.refused(auditor.post(f"/api/devices/{dev.key_hash}/{dev.machine}/recovery-code"), 403, "forbidden")
        issued = self.ok(helpdesk.post(f"/api/devices/{dev.key_hash}/{dev.machine}/recovery-code"))
        self.assertRegex(issued["code"], r"^[A-Z0-9]{4}-[A-Z0-9]{4}$")
        self.assertEqual(issued["user"]["email"], "help@example.com")
        self.assertEqual(issued["valid_minutes"], 15)
        grant = self.ok(dev.call("recovery/verify", code=issued["code"].lower()))["grant"]
        self.ok(dev.call("recovery/complete", grant=grant, verifier=accounts.password_verifier("New-One-12345", "help@example.com")))
        entry = self.app.audit.query(action="account.recovery.issue", limit=1)[0]
        self.assertEqual(entry["actor"], helpdesk.email)
        self.assertNotIn(issued["code"], json.dumps(entry))
        self.assertNotIn(issued["code"].replace("-", ""), json.dumps(entry))
        # a device without an account has nothing to recover
        made = self.issue(1)[0]
        self.activate(made["hash"], MACHINE_C)
        self.refused(helpdesk.post(f"/api/devices/{made['hash']}/{MACHINE_C}/recovery-code"), 409, "not_registered")

    def test_unlinking_a_device_and_removing_a_user(self):
        dev = self.registered(email="gone@example.com")
        user = self.store.user_by_email("gone@example.com")
        self.ok(self.root.post(f"/api/devices/{dev.key_hash}/{dev.machine}/unlink"))
        self.assertFalse(self.ok(dev.call("account/status"))["registered"])
        self.ok(dev.register(email="gone@example.com"))               # the same person registers again
        self.ok(self.root.delete(f"/api/users/{user['id']}"))
        self.assertFalse(self.ok(dev.call("account/status"))["registered"])
        self.assertIsNone(self.store.user_by_email("gone@example.com"))


class Helpers(unittest.TestCase):
    def test_phone_numbers_need_a_country_code(self):
        self.assertEqual(accounts.clean_phone("+91 98765-43210"), "+919876543210")
        self.assertEqual(accounts.clean_phone("0044 20 7946 0958"), "+442079460958")
        for bad in ("9876543210", "+0123456789", "+91 abc", "", None, "+12"):
            self.assertIsNone(accounts.clean_phone(bad), bad)

    def test_the_verifier_depends_on_the_password_and_the_address(self):
        a = accounts.password_verifier("Same-Password-1", "a@example.com")
        self.assertRegex(a, r"^[0-9a-f]{64}$")
        self.assertEqual(a, accounts.password_verifier("Same-Password-1", " A@Example.com "))
        self.assertNotEqual(a, accounts.password_verifier("Same-Password-1", "b@example.com"))
        self.assertNotEqual(a, accounts.password_verifier("Other-Password-1", "a@example.com"))

    def test_hints_hide_most_of_the_address_and_the_number(self):
        self.assertEqual(accounts.mask_email("manoj@example.com"), "m\u2022\u2022\u2022\u2022@example.com")
        self.assertEqual(accounts.mask_phone("+919876543210"), "+91\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u202210")


if __name__ == "__main__":
    unittest.main()
