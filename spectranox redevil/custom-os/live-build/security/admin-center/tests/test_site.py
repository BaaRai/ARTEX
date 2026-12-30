"""The website's door: registration on the website, the licence key shown there, the Free Edition
licence, and a recovery code for a forgotten system password.

Firebase is played by tests/fakefirebase.py (its own key, nothing sent to Google) and the licence
database by the stand-in. Run:  python -m unittest test_site
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import fakefirebase                                              # noqa: E402
from siteclient import Website                                   # noqa: E402
from harness import OPENSSL, Case                                # noqa: E402
from acenter import idtoken, security, site as site_mod          # noqa: E402
from acenter.accounts import account_token                      # noqa: E402

PROJECT = "spectranox-test"
MACHINE = "aaaaaaaaaaaaaaaaaaaaaa01"
MACHINE_2 = "aaaaaaaaaaaaaaaaaaaaaa02"
_serial = [0]


def phone() -> str:
    """A phone number no other test used."""
    _serial[0] += 1
    return "+9198765%05d" % _serial[0]


class SiteCase(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.fake = fakefirebase.FakeFirebase(PROJECT, openssl=OPENSSL).start()

    @classmethod
    def tearDownClass(cls):
        cls.fake.stop()
        super().tearDownClass()

    def setUp(self):
        self.init_config()
        self.ok(self.root.elevate())
        site = self.app.site
        self.store.set_json_meta(site_mod.SETTINGS_KEY, {})
        for row in site.keys():
            site.delete_key(row["id"])
        site.bad_auth = security.Throttle(20, 600)
        site.bad_token = security.Throttle(30, 600)
        site.by_key = security.Throttle(1200, 600)
        site.recovery_by_user = security.Throttle(5, 24 * 3600)
        site._nonces.clear()
        site._source = None
        self.fake.published = [self.fake.signer]
        self.fake.as_jwk, self.fake.down, self.fake.max_age = False, False, 3600
        self.set(enabled=True, project_id=PROJECT, keys_url=self.fake.url)
        made = self.ok(self.root.post("/api/settings/site/keys", {"name": "Website (test)"}))["created"]
        self.web = Website(self.base, made["id"], made["secret"])
        self.since = (self.store.one("SELECT MAX(seq) AS n FROM audit") or {}).get("n") or 0

    def set(self, **changes):
        return self.ok(self.root.put("/api/settings/site", changes))

    def person(self, number=None, **more):
        """(phone number, ID token) of somebody who just verified that number on the website."""
        number = number or phone()
        return number, self.fake.token(phone=number, **more)

    def audit(self, action: str) -> list:
        """What this test wrote to the audit log under one action (the log is shared by a class)."""
        return self.store.all("SELECT * FROM audit WHERE action=? AND seq>? ORDER BY seq", (action, self.since))


# --------------------------------------------------------------------------- #
class TheDoor(SiteCase):
    def test_it_is_closed_until_an_administrator_opens_it(self):
        self.set(enabled=False)
        self.refused(self.web.call("ping"), 503, "off")
        self.set(enabled=True)
        body = self.ok(self.web.call("ping"))
        self.assertEqual((body["ok"], body["key"], body["mode"], body["can_issue"]), (True, "Website (test)", "test", True))
        self.assertIn("/site/v1/account", body["calls"])

    def test_it_cannot_be_opened_without_a_firebase_project(self):
        self.store.set_json_meta(site_mod.SETTINGS_KEY, {})
        self.refused(self.root.put("/api/settings/site", {"enabled": True}), 400, "bad_project")
        self.refused(self.root.put("/api/settings/site", {"project_id": "Not A Project"}), 400, "bad_project")
        self.refused(self.root.put("/api/settings/site", {"keys_url": "http://keys.example/x"}), 400, "bad_url")
        self.refused(self.root.put("/api/settings/site", {"key_window_min": 2}), 400, "bad_value")
        self.refused(self.root.put("/api/settings/site", {"free": {"edition": "platinum"}}), 400, "bad_edition")
        self.refused(self.root.put("/api/settings/site", {"device_signup": "sometimes"}), 400, "bad_value")

    def test_only_a_request_signed_with_the_key_gets_in(self):
        web = self.web
        self.ok(web.call("ping"))
        self.refused(web.call("ping", secret="not-the-secret"), 401, "not_authenticated")
        self.refused(web.call("ping", key_id="sk-000000000000"), 401, "not_authenticated")
        self.refused(web.call("ping", headers={"X-Spectranox-Signature": None}), 401, "not_authenticated")
        self.refused(web.call("ping", stamp=int(time.time()) - 900), 401, "not_authenticated")
        self.refused(web.call("ping", stamp=int(time.time()) + 900), 401, "not_authenticated")
        # the body is part of what was signed
        self.refused(web.call("catalog", {"a": 1}, sent=b'{"a": 2}'), 401, "not_authenticated")
        # the path too: a signature for one call does not open another
        stamp, nonce = str(int(time.time())), secrets.token_urlsafe(18)
        for_ping = "sha256=" + site_mod.sign(web.secret, stamp, nonce, "POST", "/site/v1/ping", b"{}")
        self.refused(web.call("catalog", stamp=stamp, nonce=nonce, signature=for_ping), 401, "not_authenticated")
        # nothing is said about which part was wrong, and every refusal is written down
        reasons = {json.loads(r["detail"])["reason"] for r in self.audit("site.auth")}
        self.assertTrue({"the signature does not match", "the key is unknown or switched off",
                         "the request is too old or its clock is wrong"} <= reasons, reasons)
        self.assertNotIn(web.secret, json.dumps(self.audit("site.auth")))

    def test_a_copied_request_cannot_be_sent_again(self):
        stamp, nonce = int(time.time()), secrets.token_urlsafe(18)
        self.ok(self.web.call("ping", stamp=stamp, nonce=nonce))
        self.refused(self.web.call("ping", stamp=stamp, nonce=nonce), 401, "not_authenticated")
        self.assertIn("the request was sent before", json.dumps(self.audit("site.auth")))

    def test_a_browser_and_a_wrong_method_are_turned_away(self):
        self.refused(self.web.call("ping", headers={"Origin": "https://spectranox.in"}), 403, "server_only")
        self.refused(self.web.call("ping", headers={"Sec-Fetch-Site": "same-origin"}), 403, "server_only")
        status, _ = self.web.call("ping", method="GET")
        self.assertEqual(status, 405)
        self.refused(self.web.call("no-such-call"), 404, "not_found")
        self.refused(self.web.call("ping", sent=b"[1, 2]", body=[1, 2]), 400, "bad_request")

    def test_a_key_can_be_switched_off_tied_to_an_address_and_removed(self):
        key_id = self.web.key_id
        self.ok(self.root.patch(f"/api/settings/site/keys/{key_id}", {"enabled": False}))
        self.refused(self.web.call("ping"), 401, "not_authenticated")
        self.ok(self.root.patch(f"/api/settings/site/keys/{key_id}", {"enabled": True, "allow_ips": "203.0.113.0/24"}))
        self.refused(self.web.call("ping"), 401, "not_authenticated")
        self.assertIn("may not be used from this address", json.dumps(self.audit("site.auth")))
        self.ok(self.root.patch(f"/api/settings/site/keys/{key_id}", {"allow_ips": ["127.0.0.0/8", "203.0.113.7"]}))
        self.ok(self.web.call("ping"))
        self.refused(self.root.patch(f"/api/settings/site/keys/{key_id}", {"allow_ips": "not an address"}), 400, "bad_address")
        self.ok(self.root.delete(f"/api/settings/site/keys/{key_id}"))
        self.refused(self.web.call("ping"), 401, "not_authenticated")

    def test_wrong_signatures_from_one_address_are_slowed_down_and_raise_an_alert(self):
        self.app.site.bad_auth = security.Throttle(6, 600)
        for _ in range(6):
            self.refused(self.web.call("ping", secret="guess"), 401, "not_authenticated")
        self.refused(self.web.call("ping", secret="guess"), 429, "throttled")
        self.refused(self.web.call("ping"), 429, "throttled")            # the right key waits too: same address
        self.app.soc.test_mode = True
        self.app.soc.scan(force=True)
        alerts = [a for a in self.app.soc.alerts(status="active") if a["rule"] == "site_calls"]
        self.assertEqual(len(alerts), 1, self.app.soc.alerts(status="active"))
        self.assertEqual((alerts[0]["severity"], alerts[0]["subject"]), ("high", "127.0.0.1"))

    def test_the_secret_is_shown_once_and_only_to_a_settings_administrator(self):
        self.ok(self.root.elevate())
        made = self.ok(self.root.post("/api/settings/site/keys", {"name": "Second key"}))
        secret = made["created"]["secret"]
        self.assertGreaterEqual(len(secret), 40)
        listing = self.ok(self.root.get("/api/settings/site"))
        self.assertEqual(sorted(k["name"] for k in listing["keys"]), ["Second key", "Website (test)"])
        self.assertNotIn(secret, json.dumps(listing))
        self.assertNotIn(secret, json.dumps(self.store.all("SELECT * FROM audit")))
        if os.name == "posix":
            self.assertEqual(self.app.site.keys_path.stat().st_mode & 0o777, 0o600)
        self.refused(self.root.post("/api/settings/site/keys", {"name": ""}), 400, "bad_name")
        helpdesk = self.admin("helpdesk")
        self.refused(helpdesk.get("/api/settings/site"), 403)
        self.refused(helpdesk.post("/api/settings/site/keys", {"name": "x"}), 403)
        # without a fresh password confirmation even a super administrator is asked for it
        other = self.browser()
        self.ok(other.login(self.root_email))
        status, body = other.post("/api/settings/site/keys", {"name": "Third key"})
        self.assertEqual((status, body["error"]["code"]), (403, "elevation_required"), body)


# --------------------------------------------------------------------------- #
class TheSignIn(SiteCase):
    def test_a_real_sign_in_makes_an_account_with_a_verified_phone(self):
        number, token = self.person()
        body = self.ok(self.web.call("account", {"id_token": token, "name": "  Asha   Rao ", "email": "Asha.Rao@Example.com",
                                                 "consent": {"terms": "2026-12", "at": "2026-12-23T10:00:00Z"}}))
        acc = body["account"]
        self.assertEqual((body["created"], body["linked"], acc["name"], acc["phone"], acc["phone_verified"]),
                         (True, False, "Asha Rao", number, True))
        self.assertEqual((acc["email"], acc["email_verified"]), ("asha.rao@example.com", False))
        self.assertEqual((body["licences"], body["free"]["available"], body["free"]["reason"]), ([], False, "off"))
        row = self.store.user(acc["id"])
        self.assertEqual((row["source"], row["pw_hash"], json.loads(row["consent"])["terms"]), ("website", "", "2026-12"))
        self.assertTrue(row["auth_uid"])
        again = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=number)}))
        self.assertEqual((again["created"], again["account"]["id"]), (False, acc["id"]))
        self.assertEqual(len(self.audit("site.account")), 1)                 # coming back is not written down again
        shown = self.ok(self.root.get("/api/users/" + acc["id"]))["user"]
        self.assertEqual((shown["source"], shown["phone_verified"]), ("website", True))

    def test_what_google_did_not_sign_is_refused(self):
        number = phone()
        good = self.fake.token(phone=number)
        self.ok(self.web.call("account", {"id_token": good}))
        other_key = self.fake.new_signer("forger")
        head, body, sig = good.split(".")
        cases = {
            "token_malformed": [None, "", "abc", "a.b", good + ".x", "x" * 9000],
            "token_bad_signature": [head + "." + body + "." + sig[:-6] + ("AAAAAA" if not sig.endswith("AAAAAA") else "BBBBBB"),
                                    self.fake.token(phone=number, signer=other_key, header={"kid": self.fake.signer.kid})],
            "token_unknown_key": [self.fake.token(phone=number, signer=other_key)],
            "token_wrong_algorithm": [self.fake.token(phone=number, header={"alg": "none"}),
                                      self.fake.token(phone=number, header={"alg": "HS256"})],
            "token_no_key_id": [self.fake.token(phone=number, header={"kid": ""})],
            "token_wrong_project": [self.fake.token(phone=number, aud="another-project")],
            "token_wrong_issuer": [self.fake.token(phone=number, iss="https://securetoken.google.com/another-project"),
                                   self.fake.token(phone=number, iss="https://accounts.google.com")],
            "token_no_user": [self.fake.token(phone=number, sub=""), self.fake.token(phone=number, sub="x" * 200)],
            "token_expired": [self.fake.token(phone=number, exp=int(time.time()) - 600)],
            "token_not_yet_valid": [self.fake.token(phone=number, iat=int(time.time()) + 3600),
                                    self.fake.token(phone=number, auth_time=int(time.time()) + 3600)],
        }
        for code, tokens in cases.items():
            for token in tokens:
                with self.subTest(code=code, token=str(token)[:24]):
                    self.app.site.bad_token = security.Throttle(30, 600)
                    self.refused(self.web.call("account", {"id_token": token}), 401, code)
        # an unsigned header trick: the payload changed, the signature kept
        import base64
        changed = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        changed["phone_number"] = "+10000000000"
        forged = head + "." + base64.urlsafe_b64encode(json.dumps(changed).encode()).rstrip(b"=").decode() + "." + sig
        self.refused(self.web.call("account", {"id_token": forged}), 401, "token_bad_signature")
        self.assertGreaterEqual(len(self.audit("site.token")), 10)

    def test_many_refused_sign_ins_through_one_key_are_slowed_down(self):
        self.app.site.bad_token = security.Throttle(4, 600)
        for _ in range(4):
            self.refused(self.web.call("account", {"id_token": "a.b.c"}), 401, "token_malformed")
        self.refused(self.web.call("account", {"id_token": self.fake.token(phone=phone())}), 429, "throttled")

    def test_a_phone_number_is_needed_and_an_e_mail_only_if_asked(self):
        token = self.fake.token(email="only.mail@example.com", email_verified=True)
        self.refused(self.web.call("account", {"id_token": token}), 403, "phone_required")
        self.set(require_phone=False)
        made = self.ok(self.web.call("account", {"id_token": token}))["account"]
        self.assertEqual((made["email"], made["email_verified"], made["phone"], made["phone_verified"]),
                         ("only.mail@example.com", True, "", False))
        self.set(require_phone=True, require_email=True)
        number = phone()
        self.refused(self.web.call("account", {"id_token": self.fake.token(phone=number)}), 403, "email_required")
        self.refused(self.web.call("account", {"id_token": self.fake.token(phone=number, email="x@example.com")}), 403, "email_required")
        self.ok(self.web.call("account", {"id_token": self.fake.token(phone=number, email="x@example.com", email_verified=True)}))

    def test_an_account_that_exists_is_joined_only_by_what_was_verified(self):
        # made by an administrator, with this phone number: the person who verifies that number gets it
        number = phone()
        admin_made = self.ok(self.root.post("/api/users", {"name": "Dev Kapoor", "email": "dev.k@example.com", "phone": number}))["user"]
        body = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=number)}))
        self.assertEqual((body["linked"], body["created"], body["account"]["id"]), (True, False, admin_made["id"]))
        self.assertEqual((body["account"]["name"], body["account"]["phone_verified"]), ("Dev Kapoor", True))
        # an e-mail address somebody merely typed does not take an account over ...
        self.ok(self.root.post("/api/users", {"name": "Meera Iyer", "email": "meera@example.com"}))
        stranger = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=phone()), "email": "meera@example.com"}))
        self.assertEqual((stranger["created"], stranger["account"]["email"], stranger["email_note"]), (True, "", "in_use"))
        # ... a verified one does
        owner = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=phone(), email="meera@example.com", email_verified=True)}))
        self.assertEqual((owner["linked"], owner["account"]["name"]), (True, "Meera Iyer"))
        # two accounts with one number: neither is guessed at
        twin = phone()
        self.ok(self.root.post("/api/users", {"name": "One", "phone": twin}))
        self.ok(self.root.post("/api/users", {"name": "Two", "phone": twin}))
        fresh = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=twin)}))
        self.assertEqual((fresh["created"], fresh["linked"]), (True, False))

    def test_a_disabled_account_is_told_so(self):
        number, token = self.person()
        acc = self.ok(self.web.call("account", {"id_token": token}))["account"]
        self.ok(self.root.patch("/api/users/" + acc["id"], {"status": "disabled"}))
        self.refused(self.web.call("account", {"id_token": self.fake.token(phone=number)}), 403, "account_disabled")
        self.refused(self.web.call("licences", {"id_token": self.fake.token(phone=number)}), 403, "account_disabled")

    def test_googles_keys_are_fetched_seldom_and_again_when_a_new_one_appears(self):
        self.ok(self.web.call("account", {"id_token": self.fake.token(phone=phone())}))
        before = self.fake.fetches
        for _ in range(5):
            self.ok(self.web.call("account", {"id_token": self.fake.token(phone=phone())}))
        self.assertEqual(self.fake.fetches, before)                      # kept for as long as Google says
        newer = self.fake.new_signer("rotated")
        self.fake.published = [newer]                                    # Google changes its keys about weekly
        self.app.site._source._last_try = 0
        self.ok(self.web.call("account", {"id_token": self.fake.token(phone=phone(), signer=newer)}))
        self.assertEqual(self.fake.fetches, before + 1)
        # the other way Google publishes keys (a JWK set) is read too
        self.fake.as_jwk = True
        self.app.site._source = None
        self.ok(self.web.call("account", {"id_token": self.fake.token(phone=phone(), signer=newer)}))

    def test_when_google_cannot_be_reached_nobody_is_let_in_or_blamed(self):
        self.fake.down = True
        self.app.site._source = None
        self.refused(self.web.call("account", {"id_token": self.fake.token(phone=phone())}), 503, "keys_unavailable")
        self.assertEqual(self.audit("site.token"), [])
        check = self.ok(self.root.post("/api/settings/site/check"))
        self.assertEqual(check["ok"], False)
        self.fake.down = False
        self.app.site._source._last_try = 0
        check = self.ok(self.root.post("/api/settings/site/check"))
        self.assertEqual((check["ok"], check["state"]["keys"]), (True, 1))


# --------------------------------------------------------------------------- #
class TheLicence(SiteCase):
    def test_the_free_edition_licence_is_given_once_per_phone_number(self):
        number, token = self.person()
        self.refused(self.web.call("free", {"id_token": token}), 403, "free_off")
        self.set(free={"enabled": True, "credits": 250})
        offer = self.ok(self.web.call("account", {"id_token": token, "name": "Ishaan Gupta"}))["free"]
        self.assertEqual((offer["available"], offer["edition"], offer["credits"]), (True, "student", 250))
        body = self.ok(self.web.call("free", {"id_token": token}))
        lic = body["licence"]
        self.assertEqual((body["issued"], lic["edition"], lic["state"], lic["credits"], lic["devices"]),
                         (True, "student", "active", 250, []))
        self.assertRegex(lic["key"], r"^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$")
        self.assertEqual(self.m.key_hash(lic["key"]), lic["hash"])
        self.assertEqual(self.store.license_meta_of(lic["hash"])["user_id"], body["account"]["id"])
        self.assertEqual(self.record(lic["hash"])["edition"], "student")             # it is in the licence database
        # asking again gives the same licence, not another one
        again = self.ok(self.web.call("free", {"id_token": self.fake.token(phone=number)}))
        self.assertEqual((again["issued"], again["licence"]["hash"], again["licence"]["key"]), (False, lic["hash"], lic["key"]))
        offer = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=number)}))["free"]
        self.assertEqual((offer["available"], offer["reason"]), (False, "has_one"))
        # the account is removed: the number has still had its licence
        self.ok(self.root.delete("/api/users/" + body["account"]["id"]))
        self.refused(self.web.call("free", {"id_token": self.fake.token(phone=number, uid="another-firebase-user")}), 409, "free_used")
        self.assertEqual(len(self.audit("site.free.issue")), 1)
        self.assertNotIn(number, json.dumps(self.store.all("SELECT * FROM free_claims")))   # only a keyed hash is kept

    def test_the_free_edition_can_be_another_edition_and_has_a_daily_limit(self):
        self.set(free={"enabled": True, "edition": "security", "daily_cap": 2, "credits": 0})
        for _ in range(2):
            lic = self.ok(self.web.call("free", {"id_token": self.fake.token(phone=phone())}))["licence"]
            self.assertEqual((lic["edition"], lic["credits"]), ("security", 0))
        self.refused(self.web.call("free", {"id_token": self.fake.token(phone=phone())}), 429, "free_cap")
        self.assertEqual(len(self.audit("site.free.cap")), 1)
        self.assertEqual(self.ok(self.root.get("/api/settings/site"))["figures"]["free_last_day"], 2)
        # the limit is for any 24 hours: once the first two are older, there is room again
        day_ago = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 25 * 3600))
        self.store.run("UPDATE free_claims SET created=?", (day_ago,))
        self.assertEqual(self.ok(self.root.get("/api/settings/site"))["figures"]["free_last_day"], 0)
        self.ok(self.web.call("free", {"id_token": self.fake.token(phone=phone())}))
        self.store.run("DELETE FROM free_claims")

    def test_a_key_is_shown_only_to_its_owner_and_only_right_after_signing_in(self):
        number, token = self.person()
        acc = self.ok(self.web.call("account", {"id_token": token, "name": "Fatima Sheikh"}))["account"]
        made = self.issue(1, "security", user_id=acc["id"], credits=900)[0]             # an administrator gives a paid licence
        someone_else = self.issue(1, "enterprise")[0]
        plain = self.ok(self.web.call("licences", {"id_token": token}))["licences"]
        self.assertEqual([(l["hash"], l["edition"], l["credits"], l["key_hint"][-5:]) for l in plain],
                         [(made["hash"], "security", 900, made["key"][-5:])])
        self.assertNotIn("key", plain[0])
        self.assertNotIn(made["key"], json.dumps(plain))
        shown = self.ok(self.web.call("licences", {"id_token": token, "reveal": True}))["licences"]
        self.assertEqual([l["key"] for l in shown], [made["key"]])
        self.assertNotIn(someone_else["key"], json.dumps(shown))
        entry = self.audit("site.keys.read")[-1]
        self.assertEqual((entry["target_id"], json.loads(entry["detail"])["hashes"]), (acc["id"], [made["hash"]]))
        self.assertNotIn(made["key"], json.dumps(self.store.all("SELECT * FROM audit")))
        # an hour-old sign-in may look, but not see the key again
        self.set(key_window_min=30)
        old = self.fake.token(phone=number, signed_in_ago=31 * 60)
        self.assertNotIn("key", self.ok(self.web.call("licences", {"id_token": old}))["licences"][0])
        self.refused(self.web.call("licences", {"id_token": old, "reveal": True}), 403, "sign_in_again")
        self.refused(self.web.call("free", {"id_token": old}), 403, "sign_in_again")
        # somebody who never registered has nothing to look at
        self.refused(self.web.call("licences", {"id_token": self.fake.token(phone=phone())}), 404, "no_account")

    def test_the_account_page_lists_the_devices_of_a_licence(self):
        number, token = self.person()
        acc = self.ok(self.web.call("account", {"id_token": token}))["account"]
        made = self.issue(1, "security", user_id=acc["id"])[0]
        self.activate(made["hash"], MACHINE, version="1.0.1")
        self.ok(self.root.patch(f"/api/devices/{made['hash']}/{MACHINE}", {"name": "Home laptop"}))
        devices = self.ok(self.web.call("licences", {"id_token": token}))["licences"][0]["devices"]
        self.assertEqual([(d["machine"], d["name"], d["version"], d["blocked"]) for d in devices],
                         [(MACHINE, "Home laptop", "1.0.1", False)])
        self.assertTrue(devices[0]["last_seen"])

    def test_the_catalog_names_the_editions_and_the_offer(self):
        self.set(free={"enabled": True, "credits": 100})
        body = self.ok(self.web.call("catalog"))
        self.assertEqual([e["id"] for e in body["editions"]], ["student", "security", "enterprise"])
        self.assertEqual(body["free"], {"enabled": True, "edition": "student", "credits": 100})
        self.assertEqual(body["requires"], {"phone": True, "email": False, "fresh_sign_in_minutes": 60})
        self.assertIn("ai.offline", body["editions"][0]["features"])
        self.assertTrue(all(isinstance(e["label"], str) and e["label"] for e in body["editions"]))


# --------------------------------------------------------------------------- #
class TheForgottenPassword(SiteCase):
    def owner_with_device(self):
        number, token = self.person()
        acc = self.ok(self.web.call("account", {"id_token": token}))["account"]
        made = self.issue(1, "student", user_id=acc["id"])[0]
        self.activate(made["hash"], MACHINE)
        return number, token, acc, made

    def test_a_code_from_the_account_page_resets_the_password_on_the_device(self):
        number, token, acc, made = self.owner_with_device()
        body = self.ok(self.web.call("recovery-code", {"id_token": token, "hash": made["hash"], "machine": MACHINE}))
        self.assertRegex(body["code"], r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")
        self.assertEqual(body["valid_minutes"], 15)
        device = self.browser()
        ids = {"key_hash": made["hash"], "machine": MACHINE}
        self.refused(device.post("/device/v1/recovery/verify", dict(ids, code="AAAA-AAAA")), 403, "wrong_code")
        grant = self.ok(device.post("/device/v1/recovery/verify", dict(ids, code=body["code"])))["grant"]
        self.ok(device.post("/device/v1/recovery/complete", dict(ids, grant=grant, verifier="ab" * 32)))
        self.refused(device.post("/device/v1/recovery/verify", dict(ids, code=body["code"])), 403, "wrong_code")   # once
        entry = self.audit("account.recovery.site")[-1]
        self.assertEqual((entry["target_id"], entry["role"]), (acc["id"], "website"))
        self.assertNotIn(body["code"].replace("-", ""), json.dumps(self.store.all("SELECT * FROM audit")))

    def test_only_for_the_persons_own_devices_and_not_too_often(self):
        number, token, acc, made = self.owner_with_device()
        foreign = self.issue(1, "student")[0]
        self.activate(foreign["hash"], MACHINE_2)
        call = lambda **b: self.web.call("recovery-code", dict({"id_token": self.fake.token(phone=number)}, **b))    # noqa: E731
        self.refused(call(hash=foreign["hash"], machine=MACHINE_2), 404, "not_yours")
        self.refused(call(hash=made["hash"], machine=MACHINE_2), 404, "no_device")
        self.refused(call(hash="nonsense", machine=MACHINE), 400, "bad_request")
        self.refused(self.web.call("recovery-code", {"id_token": self.fake.token(phone=number, signed_in_ago=4000),
                                                     "hash": made["hash"], "machine": MACHINE}), 403, "sign_in_again")
        for _ in range(5):
            self.ok(call(hash=made["hash"], machine=MACHINE))
        self.refused(call(hash=made["hash"], machine=MACHINE), 429, "throttled")
        self.set(recovery=False)
        self.app.site.recovery_by_user = security.Throttle(5, 24 * 3600)
        self.refused(call(hash=made["hash"], machine=MACHINE), 403, "recovery_off")

    def test_the_device_no_longer_asks_for_an_account_once_people_register_on_the_website(self):
        device = self.browser()
        made = self.issue(1, "student")[0]
        self.activate(made["hash"], MACHINE)
        ids = {"key_hash": made["hash"], "machine": MACHINE}
        status = self.ok(device.post("/device/v1/account/status", ids))
        self.assertEqual((status["registered"], status["ask"], status["owned"]), (False, False, False))
        token = account_token(made["key"], self.m.canonical_key)
        body = dict(ids, token=token, email="late@example.com", phone="+919812300000", name="Late", verifier="cd" * 32)
        self.refused(device.post("/device/v1/account/register", body), 403, "signup_on_website")
        # an administrator can keep the device's own page, or close the door again: then it asks as before
        self.set(device_signup="ask")
        self.assertEqual(self.ok(device.post("/device/v1/account/status", ids))["ask"], True)
        self.set(device_signup="auto", enabled=False)
        self.assertEqual(self.ok(device.post("/device/v1/account/status", ids))["ask"], True)
        self.set(enabled=True, device_signup="ask")
        self.ok(device.post("/device/v1/account/register", body))
        # a licence that belongs to somebody on the website: nothing to ask on its devices, whatever the setting
        number, id_token = self.person()
        acc = self.ok(self.web.call("account", {"id_token": id_token}))["account"]
        owned = self.issue(1, "student", user_id=acc["id"])[0]
        self.activate(owned["hash"], MACHINE_2)
        status = self.ok(device.post("/device/v1/account/status", {"key_hash": owned["hash"], "machine": MACHINE_2}))
        self.assertEqual((status["registered"], status["ask"], status["owned"]), (False, False, True))
        # and an administrator can still issue a code for such a device
        self.ok(self.root.post(f"/api/devices/{owned['hash']}/{MACHINE_2}/recovery-code"))


# --------------------------------------------------------------------------- #
class WhatLeaves(SiteCase):
    def test_nothing_about_a_person_goes_to_a_siem(self):
        from test_soc import HttpReceiver
        receiver = HttpReceiver()
        self.addCleanup(receiver.close)
        self.app.soc.test_mode = True
        self.ok(self.root.elevate())
        self.ok(self.root.post("/api/soc/connectors", {"type": "webhook", "name": "All", "url": receiver.url + "/all",
                                                       "what": "all", "min_severity": "info"}))
        self.addCleanup(lambda: [self.app.soc.delete_connector(c["id"]) for c in self.app.soc.connectors()])
        self.set(free={"enabled": True})
        number = phone()
        token = self.fake.token(phone=number, email="priya.nair@example.com", email_verified=True)
        acc = self.ok(self.web.call("account", {"id_token": token, "name": "Priya Nair"}))["account"]
        lic = self.ok(self.web.call("free", {"id_token": token}))["licence"]
        self.activate(lic["hash"], MACHINE)
        self.ok(self.web.call("licences", {"id_token": token, "reveal": True}))
        code = self.ok(self.web.call("recovery-code", {"id_token": token, "hash": lic["hash"], "machine": MACHINE}))["code"]
        device = self.browser()
        ids = {"key_hash": lic["hash"], "machine": MACHINE}
        grant = self.ok(device.post("/device/v1/recovery/verify", dict(ids, code=code)))["grant"]
        self.ok(device.post("/device/v1/recovery/complete", dict(ids, grant=grant, verifier="ef" * 32)))
        self.app.soc.scan(force=True)
        self.app.soc.flush()
        sent = b" ".join(g["body"] for g in receiver.got).decode("utf-8")
        kinds = {json.loads(g["body"]).get("kind") for g in receiver.got}
        self.assertTrue({"site.account", "site.free_issued", "site.keys_read", "recovery.issued_site",
                         "recovery.completed"} <= kinds, kinds)
        for private in ("priya", "Priya", number, number[3:], "example.com", lic["key"], code.replace("-", ""), acc["id"]):
            self.assertNotIn(private, sent)
        self.assertIn("website (Website (test))", sent)                  # who acted: the website, by its key's name


# --------------------------------------------------------------------------- #
def iso(seconds_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


class TheWebsiteVouches(SiteCase):
    """The website verifies a person itself (a WhatsApp code) and vouches for them in its signed
    request; there is no Firebase sign-in to check."""

    def setUp(self):
        super().setUp()
        self.set(identity="website")

    def who(self, pid=None, number=None, verified_ago=120, signed_ago=60, **more):
        """What the website sends about somebody who verified their phone and signed in just now."""
        out = {"id": pid or "acct-" + secrets.token_hex(4), "phone": number or phone(), "phone_channel": "whatsapp",
               "phone_verified_at": iso(verified_ago) if verified_ago is not None else None,
               "signed_in_at": iso(signed_ago)}
        out.update(more)
        return {k: v for k, v in out.items() if v is not None}

    def test_the_website_vouches_for_a_person_it_verified(self):
        who = self.who(email="anita.das@example.com", email_verified=True)
        made = self.ok(self.web.call("account", {"person": who, "name": "Anita Das"}))
        acc = made["account"]
        self.assertTrue(made["created"])
        self.assertEqual((acc["name"], acc["phone"], acc["phone_verified"], acc["email"], acc["email_verified"]),
                         ("Anita Das", who["phone"], True, "anita.das@example.com", True))
        self.assertEqual(self.store.user(acc["id"])["auth_uid"], "web:" + who["id"])
        again = self.ok(self.web.call("account", {"person": dict(who, signed_in_at=iso(5))}))
        self.assertEqual((again["account"]["id"], again["created"], again["linked"]), (acc["id"], False, False))
        entry = self.audit("site.account")[-1]
        self.assertEqual(json.loads(entry["detail"])["provider"], "website:whatsapp")
        row = next(u for u in self.ok(self.root.get("/api/users"))["users"] if u["id"] == acc["id"])
        self.assertTrue(row["website"])
        # a number as the account id is taken as text
        number_id = self.ok(self.web.call("account", {"person": dict(self.who(), id=104299)}))["account"]
        self.assertEqual(self.store.user(number_id["id"])["auth_uid"], "web:104299")

    def test_only_a_phone_with_the_time_it_was_verified_counts(self):
        who = self.who(verified_ago=None)
        self.refused(self.web.call("account", {"person": who}), 403, "phone_required")
        self.set(require_phone=False)
        acc = self.ok(self.web.call("account", {"person": who}))["account"]
        self.assertEqual((acc["phone"], acc["phone_verified"]), ("", False))
        self.set(free={"enabled": True})
        self.refused(self.web.call("free", {"person": who}), 403, "phone_required")

    def test_what_the_website_sends_is_checked_before_it_is_used(self):
        before = self.store.one("SELECT COUNT(*) AS n FROM users")["n"]
        bad = [dict(self.who(), id=""), dict(self.who(), id="has space"), dict(self.who(), id="x" * 129),
               dict(self.who(), id=True), dict(self.who(), id=None),
               dict(self.who(), phone="98765 43210"), dict(self.who(), phone="+0123456789"),
               dict(self.who(), phone_verified_at="yesterday"), dict(self.who(), phone_verified_at=iso(-3600)),
               dict(self.who(), phone_verified_at="2026-12-23T10:15:00"),          # no zone
               dict(self.who(), email="not-an-address"), dict(self.who(), email_verified="yes"),
               dict(self.who(), signed_in_at=None), dict(self.who(), signed_in_at=iso(-600)),
               dict(self.who(), signed_in_at="1999-12-31T23:59:59Z"), dict(self.who(), signed_in_at=1766480000)]
        for who in bad:
            with self.subTest(who=who):
                self.refused(self.web.call("account", {"person": who}), 400, "bad_person")
        self.assertEqual(self.store.one("SELECT COUNT(*) AS n FROM users")["n"], before)
        refused = self.audit("site.token")
        self.assertEqual(len(refused), len(bad))
        self.assertEqual(refused[0]["outcome"], "denied")
        # a bad request from the website is its own mistake: it does not lock the key out
        self.ok(self.web.call("account", {"person": self.who()}))
        # a clock a little ahead is allowed for
        self.ok(self.web.call("account", {"person": self.who(signed_ago=-30, verified_ago=-30)}))

    def test_the_way_of_proving_must_be_the_one_chosen(self):
        number, token = self.person()
        self.refused(self.web.call("account", {"id_token": token}), 400, "wrong_identity")
        self.refused(self.web.call("account", {}), 400, "person_missing")
        self.refused(self.web.call("account", {"person": "1042"}), 400, "person_missing")
        self.set(identity="firebase")
        self.refused(self.web.call("account", {"person": self.who()}), 400, "wrong_identity")
        self.ok(self.web.call("account", {"id_token": token}))
        self.refused(self.root.put("/api/settings/site", {"identity": "google"}), 400, "bad_value")

    def test_no_firebase_project_is_needed_then(self):
        self.store.set_json_meta(site_mod.SETTINGS_KEY, {})
        self.refused(self.root.put("/api/settings/site", {"enabled": True}), 400, "bad_project")
        self.set(identity="website", enabled=True)
        self.ok(self.web.call("account", {"person": self.who()}))
        self.refused(self.root.put("/api/settings/site", {"identity": "firebase"}), 400, "bad_project")
        public = self.ok(self.root.get("/api/settings/site"))
        self.assertEqual((public["settings"]["identity"], public["settings"]["enabled"]), ("website", True))

    def test_a_key_is_shown_only_right_after_signing_in(self):
        who = self.who()
        acc = self.ok(self.web.call("account", {"person": who}))["account"]
        made = self.issue(1, "security", user_id=acc["id"])[0]
        self.set(key_window_min=30)
        shown = self.ok(self.web.call("licences", {"person": who, "reveal": True}))["licences"]
        self.assertEqual([l["key"] for l in shown], [made["key"]])
        old = dict(who, signed_in_at=iso(31 * 60))
        self.assertNotIn("key", self.ok(self.web.call("licences", {"person": old}))["licences"][0])
        self.refused(self.web.call("licences", {"person": old, "reveal": True}), 403, "sign_in_again")
        self.refused(self.web.call("recovery-code", {"person": old, "hash": made["hash"], "machine": MACHINE}), 403,
                     "sign_in_again")
        self.refused(self.web.call("licences", {"person": self.who()}), 404, "no_account")

    def test_the_free_edition_once_per_verified_number_and_a_recovery_code(self):
        self.set(free={"enabled": True, "credits": 40})
        who = self.who()
        lic = self.ok(self.web.call("free", {"person": who}))["licence"]
        self.assertEqual((lic["edition"], lic["credits"]), ("student", 40))
        other = self.who(number=who["phone"])                            # another website account, the same number
        self.refused(self.web.call("free", {"person": other}), 409, "free_used")
        self.activate(lic["hash"], MACHINE)
        body = self.ok(self.web.call("recovery-code", {"person": who, "hash": lic["hash"], "machine": MACHINE}))
        device = self.browser()
        ids = {"key_hash": lic["hash"], "machine": MACHINE}
        grant = self.ok(device.post("/device/v1/recovery/verify", dict(ids, code=body["code"])))["grant"]
        self.ok(device.post("/device/v1/recovery/complete", dict(ids, grant=grant, verifier="ab" * 32)))
        status = self.ok(device.post("/device/v1/account/status", ids))
        self.assertEqual((status["owned"], status["ask"]), (True, False))

    def test_people_keep_their_account_when_the_way_is_switched(self):
        number = phone()
        self.set(identity="firebase")
        first = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=number)}))["account"]
        self.set(identity="website")
        moved = self.ok(self.web.call("account", {"person": self.who(pid="7001", number=number)}))
        self.assertEqual((moved["account"]["id"], moved["linked"]), (first["id"], True))
        self.assertEqual(self.store.user(first["id"])["auth_uid"], "web:7001")
        self.set(identity="firebase")
        back = self.ok(self.web.call("account", {"id_token": self.fake.token(phone=number)}))
        self.assertEqual((back["account"]["id"], back["linked"]), (first["id"], True))
        self.set(identity="website")
        # but one website account never takes another website account's place
        stranger = self.ok(self.web.call("account", {"person": self.who(pid="7002", number=number)}))
        self.assertEqual(stranger["account"]["id"], first["id"])         # its Firebase sign-in was last: linked once more
        thief = self.ok(self.web.call("account", {"person": self.who(pid="7003", number=number)}))
        self.assertNotEqual(thief["account"]["id"], first["id"])
        self.assertTrue(thief["created"])

    def test_an_account_an_administrator_made_is_joined_by_what_the_website_verified(self):
        number = phone()
        made = self.ok(self.root.post("/api/users", {"name": "Ravi Kumar", "email": "ravi.kumar@example.com",
                                                     "phone": number}))["user"]
        joined = self.ok(self.web.call("account", {"person": self.who(number=number)}))
        self.assertEqual((joined["account"]["id"], joined["linked"]), (made["id"], True))
        by_mail = self.ok(self.root.post("/api/users", {"name": "Meena", "email": "meena.s@example.com"}))["user"]
        unverified = self.ok(self.web.call("account", {"person": self.who(email="meena.s@example.com", email_verified=False)}))
        self.assertNotEqual(unverified["account"]["id"], by_mail["id"])
        self.assertEqual(unverified["email_note"], "in_use")
        verified = self.ok(self.web.call("account", {"person": self.who(email="meena.s@example.com", email_verified=True)}))
        self.assertEqual(verified["account"]["id"], by_mail["id"])

    def test_many_keys_shown_in_a_short_time_raise_an_alert(self):
        self.app.soc.set_rule("site_keys_burst", {"threshold": 4})
        self.addCleanup(self.app.soc.set_rule, "site_keys_burst", {"reset": True})
        for _ in range(4):
            who = self.who()
            acc = self.ok(self.web.call("account", {"person": who}))["account"]
            self.issue(1, "student", user_id=acc["id"])
            self.ok(self.web.call("licences", {"person": who, "reveal": True}))
        self.app.soc.scan(force=True)
        alerts = [a for a in self.app.soc.alerts() if a["rule"] == "site_keys_burst"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertIn("website (Website (test))", alerts[0]["summary"])

    def test_nothing_the_website_vouched_for_goes_to_a_siem(self):
        from test_soc import HttpReceiver
        receiver = HttpReceiver()
        self.addCleanup(receiver.close)
        self.app.soc.test_mode = True
        self.ok(self.root.elevate())
        self.ok(self.root.post("/api/soc/connectors", {"type": "webhook", "name": "All", "url": receiver.url + "/all",
                                                       "what": "all", "min_severity": "info"}))
        self.addCleanup(lambda: [self.app.soc.delete_connector(c["id"]) for c in self.app.soc.connectors()])
        self.set(free={"enabled": True})
        who = self.who(pid="site-acct-88231", email="kiran.rao@example.com", email_verified=True)
        acc = self.ok(self.web.call("account", {"person": who, "name": "Kiran Rao"}))["account"]
        lic = self.ok(self.web.call("free", {"person": who}))["licence"]
        self.ok(self.web.call("licences", {"person": who, "reveal": True}))
        self.web.call("account", {"person": dict(who, phone="12345")})               # refused: still nothing personal
        self.app.soc.scan(force=True)
        self.app.soc.flush()
        sent = b" ".join(g["body"] for g in receiver.got).decode("utf-8")
        kinds = {json.loads(g["body"]).get("kind") for g in receiver.got}
        self.assertTrue({"site.account", "site.free_issued", "site.keys_read", "site.token_refused"} <= kinds, kinds)
        for private in ("kiran", "Kiran", who["phone"], who["phone"][3:], "example.com", lic["key"], acc["id"],
                        "site-acct-88231", "12345"):
            self.assertNotIn(private, sent)


# --------------------------------------------------------------------------- #
class ReadingKeys(unittest.TestCase):
    """idtoken.py by itself: certificates, key sets and the signature arithmetic."""

    @classmethod
    def setUpClass(cls):
        if not OPENSSL:
            raise unittest.SkipTest("openssl is needed to make a test certificate")
        cls.fake = fakefirebase.FakeFirebase(PROJECT, openssl=OPENSSL)

    @classmethod
    def tearDownClass(cls):
        cls.fake.stop()

    def test_the_key_inside_a_certificate_is_the_key_that_signed(self):
        signer = self.fake.signer
        n, e = idtoken.rsa_key_from_certificate(signer.cert)
        self.assertEqual((n, e), (signer.n, signer.e))
        self.assertEqual(idtoken.rsa_key_from_jwk(signer.jwk()), (signer.n, signer.e))
        signed = b"header.payload"
        good = signer.sign(signed)
        self.assertTrue(idtoken.rsa_verify_sha256(n, e, good, signed))
        self.assertFalse(idtoken.rsa_verify_sha256(n, e, good, b"header.payloae"))
        self.assertFalse(idtoken.rsa_verify_sha256(n, e, good[:-1], signed))
        self.assertFalse(idtoken.rsa_verify_sha256(n, e, b"\x00" * len(good), signed))
        self.assertFalse(idtoken.rsa_verify_sha256(n, 1, good, signed))
        with self.assertRaises(ValueError):
            idtoken.rsa_key_from_certificate("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
        with self.assertRaises(ValueError):
            idtoken.rsa_key_from_certificate("not a certificate")

    def test_a_short_key_is_not_trusted(self):
        weak = fakefirebase.Signer(OPENSSL, self.fake.workdir, "weak", bits=1024)
        signed = b"a.b"
        self.assertFalse(idtoken.rsa_verify_sha256(weak.n, weak.e, weak.sign(signed), signed))
        self.assertEqual(idtoken.KeySource.parse(json.dumps({weak.kid: weak.cert})), {})

    def test_keys_are_kept_as_long_as_the_answer_says_and_only_from_https(self):
        calls = []

        def fetch(url):
            calls.append(url)
            return json.dumps({self.fake.signer.kid: self.fake.signer.cert}), "public, max-age=600"

        source = idtoken.KeySource("https://keys.example/x", fetch=fetch)
        kid = self.fake.signer.kid
        self.assertIsNotNone(source.key(kid, now=1000))
        self.assertIsNotNone(source.key(kid, now=1500))
        self.assertEqual(len(calls), 1)
        self.assertIsNotNone(source.key(kid, now=1601))                  # ten minutes are over
        self.assertEqual(len(calls), 2)
        self.assertIsNone(source.key("another-kid", now=1700))           # looked for once more ...
        self.assertEqual(len(calls), 3)
        self.assertIsNone(source.key("another-kid", now=1710))           # ... but not every time
        self.assertEqual(len(calls), 3)
        for url in ("http://keys.example/x", "ftp://keys.example/x", "http://127.0.0.1:9/x", ""):
            with self.subTest(url=url):
                with self.assertRaises(idtoken.TokenError):
                    plain = idtoken.KeySource(url, fetch=fetch)
                    plain.url = url
                    plain.check_url()
        idtoken.KeySource("http://127.0.0.1:9/x", allow_loopback_http=True).check_url()

    def test_a_token_is_checked_claim_by_claim(self):
        source = idtoken.KeySource("https://keys.example/x",
                                   fetch=lambda url: (json.dumps({self.fake.signer.kid: self.fake.signer.cert}), ""))
        token = self.fake.token(phone="+919800000001", email="a@example.com", email_verified=True)
        who = idtoken.identity(idtoken.verify(token, PROJECT, source))
        self.assertEqual((who["phone"], who["email"], who["email_verified"], who["provider"]),
                         ("+919800000001", "a@example.com", True, "phone"))
        with self.assertRaises(idtoken.TokenError) as ctx:
            idtoken.verify(token, "another-project", source)
        self.assertEqual(ctx.exception.code, "wrong_project")
        with self.assertRaises(idtoken.TokenError) as ctx:
            idtoken.verify(token, "", source)
        self.assertEqual((ctx.exception.code, ctx.exception.status), ("not_configured", 503))
        # a minute of difference between the two clocks is allowed, not more
        late = self.fake.token(phone="+919800000002", exp=int(time.time()) - 30)
        idtoken.verify(late, PROJECT, source)
        with self.assertRaises(idtoken.TokenError):
            idtoken.verify(self.fake.token(phone="+919800000002", exp=int(time.time()) - 90), PROJECT, source)
        odd = idtoken.identity(idtoken.verify(self.fake.token(phone="12345", email="no-at-sign"), PROJECT, source))
        self.assertEqual((odd["phone"], odd["email"]), ("", ""))


if __name__ == "__main__":
    unittest.main()
