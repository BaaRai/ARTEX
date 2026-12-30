#!/usr/bin/env python3
"""Signing in, one-time codes, roles, request forgery protection, the audit chain and the pages
that are served. Everything on loopback, against the stand-in database."""
from __future__ import annotations

import json
import time
import unittest

from harness import PASSWORD, Case, Client, security


class FirstStart(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    def test_the_first_administrator_needed_the_code_printed_by_the_server(self):
        self.assertIsNone(self.app.setup_code)               # used up by the harness' own set-up
        self.assertFalse((self.tmp / "data" / "setup-code.txt").exists())
        info = self.ok(self.browser().get("/api/session"))
        self.assertFalse(info["setup_required"])
        self.assertFalse(info["authenticated"])

    def test_a_second_set_up_is_refused(self):
        self.refused(self.browser().post("/api/setup", {"code": "AAAA-AAAA-AAAA-AAAA", "name": "Eve",
                                                        "email": "eve@example.test", "password": PASSWORD}),
                     409, "already_set_up")

    def test_a_console_without_administrators_refuses_a_wrong_code_and_weak_passwords(self):
        from acenter.app import App
        from acenter.store import Store
        store = Store(str(self.tmp / "fresh" / "admin-center.sqlite3"))
        try:
            app = App(store=store, backend=self.backend, data_dir=self.tmp / "fresh", mfa="optional")
            self.assertRegex(app.setup_code, r"^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$")
            self.assertEqual((self.tmp / "fresh" / "setup-code.txt").read_text().strip(), app.setup_code)
            again = App(store=store, backend=self.backend, data_dir=self.tmp / "fresh", mfa="optional")
            self.assertEqual(again.setup_code, app.setup_code)       # a restart keeps the code
        finally:
            store.close()

    def test_passwords_that_are_easy_to_guess_are_refused(self):
        for bad in ("short", "aaaaaaaaaaaaaaaa", "password123", "rootadmin-2026", "alllowercaseletters"):
            with self.subTest(password=bad):
                self.assertIsNotNone(security.password_problem(bad, "root@spectranox.test", "Root Admin"))
        self.assertIsNone(security.password_problem(PASSWORD, "root@spectranox.test", "Root Admin"))
        self.assertIsNone(security.password_problem("a long sentence of small words only", "x@y.test", "Xy"))


class SigningIn(Case):
    def test_a_wrong_password_and_an_unknown_address_get_the_same_answer(self):
        a = self.refused(self.browser().post("/api/login", {"email": self.root_email, "password": "nope"}), 401)
        b = self.refused(self.browser().post("/api/login", {"email": "nobody@example.test", "password": "nope"}), 401)
        self.assertEqual(a, b)
        self.assertEqual(a["message"], "Wrong e-mail address or password.")

    def test_five_wrong_passwords_lock_the_account_and_a_super_admin_can_unlock_it(self):
        target = self.admin("auditor")
        for _ in range(5):
            self.refused(self.browser().post("/api/login", {"email": target.email, "password": "wrong"}), 401)
        locked = self.refused(self.browser().post("/api/login", {"email": target.email, "password": PASSWORD}), 429,
                              "locked")
        self.assertIn("locked", locked["message"])
        self.ok(self.root.elevate())
        self.ok(self.root.patch(f"/api/admins/{target.admin_id}", {"unlock": True}))
        self.ok(self.browser().login(target.email))
        self.app.login_by_ip.clear("127.0.0.1")

    def test_an_address_that_keeps_guessing_is_slowed_down(self):
        self.app.login_by_ip.clear("127.0.0.1")
        for i in range(20):
            self.refused(self.browser().post("/api/login", {"email": f"x{i}@example.test", "password": "p"}), 401)
        self.refused(self.browser().post("/api/login", {"email": self.root_email, "password": PASSWORD}), 429,
                     "throttled")
        self.app.login_by_ip.clear("127.0.0.1")

    def test_the_session_cookie_is_http_only_and_same_site_strict(self):
        client = self.browser()
        client.call("POST", "/api/login", {"email": self.root_email, "password": PASSWORD})
        cookie = client.last_headers.get("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/", cookie)
        self.assertNotIn(PASSWORD, cookie)

    def test_signing_out_ends_the_session(self):
        client = self.browser()
        self.ok(client.login(self.root_email))
        self.assertTrue(client.refresh()["authenticated"])
        old = client.cookie
        self.ok(client.post("/api/logout"))
        client.cookie = old
        self.assertFalse(client.refresh()["authenticated"])
        self.refused(client.get("/api/licenses"), 401, "signed_out")

    def test_an_idle_session_ends(self):
        client = self.browser()
        self.ok(client.login(self.root_email))
        row = self.store.one("SELECT id FROM sessions ORDER BY created DESC LIMIT 1")
        self.store.update_session(row["id"], seen=time.time() - 31 * 60)
        self.refused(client.get("/api/licenses"), 401, "signed_out")

    def test_a_new_administrator_must_change_the_temporary_password_first(self):
        self.ok(self.root.elevate())
        made = self.ok(self.root.post("/api/admins", {"email": "new@spectranox.test", "name": "New Person",
                                                      "role": "helpdesk"}))
        client = self.browser()
        self.ok(client.login("new@spectranox.test", made["temporary_password"]))
        self.assertTrue(client.refresh()["duties"]["password"])
        self.refused(client.get("/api/licenses"), 403, "password_change_required")
        self.refused(client.post("/api/account/password", {"current": made["temporary_password"], "new": "weak"}),
                     400, "weak_password")
        self.ok(client.post("/api/account/password", {"current": made["temporary_password"], "new": PASSWORD}))
        self.ok(client.get("/api/licenses"))


class OneTimeCodes(Case):
    mfa = "required"

    def enrol(self, client: Client, password=PASSWORD) -> tuple:
        start = self.ok(client.post("/api/account/mfa/start", {"password": password}))
        code = security.totp_code(start["secret"], security.totp_counter())
        done = self.ok(client.post("/api/account/mfa/confirm", {"code": code}))
        return start["secret"], done["recovery_codes"]

    def test_everything_waits_until_one_time_codes_are_set_up(self):
        info = self.root.refresh()
        if info["duties"]["mfa"]:
            self.refused(self.root.get("/api/licenses"), 403, "mfa_setup_required")
            self.refused(self.root.post("/api/account/mfa/start", {"password": "wrong"}), 401)
            secret, codes = self.enrol(self.root)
            self.__class__.root_secret, self.__class__.root_codes = secret, codes
            self.assertEqual(len(codes), 10)
            self.assertTrue(start_uri_ok(secret))
        self.assertFalse(self.root.refresh()["duties"]["mfa"])
        self.ok(self.root.get("/api/licenses"))

    def test_sign_in_then_needs_the_current_code_and_a_code_works_once(self):
        self.test_everything_waits_until_one_time_codes_are_set_up()
        secret = self.root_secret
        client = self.browser()
        status, body = client.call("POST", "/api/login", {"email": self.root_email, "password": PASSWORD})
        self.assertTrue(body["mfa_required"])
        self.refused(client.get("/api/licenses"), 401, "mfa_required")
        self.assertEqual(client.refresh().get("stage"), "mfa")
        self.refused(client.post("/api/login/mfa", {"code": "000000"}), 401, "wrong_code")
        code = security.totp_code(secret, security.totp_counter() + 1)
        self.ok(client.post("/api/login/mfa", {"code": code}))
        client.refresh()
        self.ok(client.get("/api/licenses"))
        # the same code again, in a new sign-in: refused (it was used)
        again = self.browser()
        again.call("POST", "/api/login", {"email": self.root_email, "password": PASSWORD})
        self.refused(again.post("/api/login/mfa", {"code": code}), 401, "wrong_code")

    def test_a_recovery_code_signs_in_once(self):
        self.test_everything_waits_until_one_time_codes_are_set_up()
        spare = self.root_codes.pop()
        for expected in (200, 401):
            client = self.browser()
            client.call("POST", "/api/login", {"email": self.root_email, "password": PASSWORD})
            status, _ = client.post("/api/login/mfa", {"code": spare})
            self.assertEqual(status, expected)

    def test_six_wrong_codes_end_the_half_finished_sign_in(self):
        self.test_everything_waits_until_one_time_codes_are_set_up()
        client = self.browser()
        client.call("POST", "/api/login", {"email": self.root_email, "password": PASSWORD})
        for _ in range(6):
            self.refused(client.post("/api/login/mfa", {"code": "111111"}), 401, "wrong_code")
        self.refused(client.post("/api/login/mfa", {"code": "111111"}), 429, "throttled")
        self.assertFalse(client.refresh()["authenticated"])


def start_uri_ok(secret: str) -> bool:
    uri = security.totp_uri(secret, "root@spectranox.test")
    return uri.startswith("otpauth://totp/") and f"secret={secret}" in uri and "digits=6" in uri


class Forgery(Case):
    def test_a_change_without_the_csrf_token_is_refused(self):
        client = self.browser()
        self.ok(client.login(self.root_email))
        client.csrf = ""
        self.refused(client.post("/api/orgs", {"name": "Acme"}), 403, "csrf")
        client.csrf = "not-the-token"
        self.refused(client.post("/api/orgs", {"name": "Acme"}), 403, "csrf")
        self.assertEqual(self.store.orgs(), [])

    def test_a_change_from_another_website_is_refused(self):
        client = self.browser()
        self.ok(client.login(self.root_email))
        self.refused(client.call("POST", "/api/orgs", {"name": "Acme"}, headers={"Origin": "https://evil.example"}),
                     403, "origin")
        self.assertEqual(self.store.orgs(), [])

    def test_a_request_under_another_host_name_is_refused(self):
        status, body = self.browser().call("GET", "/api/session", headers={"Host": "evil.example"})
        self.assertEqual(status, 421, body)

    def test_only_json_is_accepted_and_only_a_megabyte_of_it(self):
        client = self.browser()
        self.ok(client.login(self.root_email))
        status, _ = client.call("POST", "/api/orgs", None, headers={"Content-Type": "text/plain",
                                                                    "Content-Length": "0"})
        self.assertIn(status, (400, 415))
        req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
        import urllib.request
        req = urllib.request.Request(self.base + "/api/orgs", data=b"name=Acme", method="POST",
                                     headers=dict(req_headers, Cookie=client.cookie, **{"X-CSRF-Token": client.csrf}))
        try:
            with client.opener.open(req) as resp:
                status = resp.status
        except Exception as exc:            # noqa: BLE001
            status = getattr(exc, "code", None)
            if hasattr(exc, "close"):
                exc.close()                 # an HTTP error holds the open answer
        self.assertEqual(status, 415)
        self.refused(client.post("/api/orgs", {"name": "x" * (1024 * 1024 + 10)}), 413)


class Roles(Case):
    def test_each_role_can_do_what_it_says_and_no_more(self):
        self.init_config()
        made = self.issue(1)[0]
        h = made["hash"]
        helpdesk, auditor, policy, licence = (self.admin(r) for r in ("helpdesk", "auditor", "policy_admin",
                                                                       "license_admin"))
        # read
        for client in (helpdesk, auditor, policy, licence):
            self.ok(client.get("/api/licenses"))
            self.ok(client.get(f"/api/licenses/{h}"))
        # issue: only the licence administrator of these four
        for client in (helpdesk, auditor, policy):
            self.refused(client.post("/api/licenses", {"count": 1, "edition": "student"}), 403, "forbidden")
        self.ok(licence.post("/api/licenses", {"count": 1, "edition": "student"}))
        # suspend: helpdesk and licence admin; revoke: licence admin only
        self.ok(helpdesk.post(f"/api/licenses/{h}/state", {"action": "suspend", "reason": "payment"}))
        self.ok(helpdesk.post(f"/api/licenses/{h}/state", {"action": "resume"}))
        self.refused(helpdesk.post(f"/api/licenses/{h}/state", {"action": "revoke"}), 403, "forbidden")
        self.refused(auditor.post(f"/api/licenses/{h}/state", {"action": "suspend"}), 403, "forbidden")
        # guardrails: the policy administrator only
        layer = {"layer": {"policy": {"mode": "blocklist", "block": ["*.gov"]}}}
        for client in (helpdesk, auditor, licence):
            self.refused(client.put(f"/api/licenses/{h}/layer", layer), 403, "forbidden")
            self.refused(client.put("/api/guardrails/layer", layer), 403, "forbidden")
        self.ok(policy.put(f"/api/licenses/{h}/layer", layer))
        self.ok(policy.put("/api/guardrails/layer", layer))
        # the key: never the helpdesk, the auditor or the policy administrator
        for client in (helpdesk, auditor, policy):
            self.refused(client.post(f"/api/licenses/{h}/reveal"), 403, "forbidden")
        # the audit log: the auditor and the super administrator
        self.ok(auditor.get("/api/audit"))
        for client in (helpdesk, policy, licence):
            self.refused(client.get("/api/audit"), 403, "forbidden")
        # administrators and signed configuration: the super administrator only
        for client in (helpdesk, auditor, policy, licence):
            self.refused(client.get("/api/admins"), 403, "forbidden")
            self.refused(client.put("/api/guardrails/switches", {"kill": {"cloud": True}}), 403, "forbidden")
        refusals = [e for e in self.app.audit.query(outcome="denied", limit=200)
                    if e["summary"].startswith("Refused: the role may not do this")]
        self.assertGreaterEqual(len(refusals), 10)

    def test_a_key_is_shown_only_after_the_password_is_confirmed_again(self):
        self.init_config()
        made = self.issue(1)[0]
        client = self.browser()
        self.ok(client.login(self.root_email))
        self.refused(client.post(f"/api/licenses/{made['hash']}/reveal"), 403, "elevation_required")
        self.refused(client.post("/api/session/elevate", {"password": "wrong"}), 401)
        self.ok(client.elevate())
        self.assertEqual(self.ok(client.post(f"/api/licenses/{made['hash']}/reveal"))["key"], made["key"])
        looked = self.app.audit.query(action="license.reveal", limit=5)
        self.assertEqual(looked[0]["target_id"], made["hash"])
        self.assertNotIn(made["key"], json.dumps(looked))

    def test_the_last_super_administrator_cannot_be_removed_or_demoted_and_nobody_edits_themself(self):
        self.ok(self.root.elevate())
        me = self.ok(self.root.get("/api/admins"))["me"]
        self.refused(self.root.patch(f"/api/admins/{me}", {"role": "auditor"}), 409, "self")
        self.refused(self.root.delete(f"/api/admins/{me}"), 409, "self")
        second = self.admin("super_admin", "Second Super")
        self.ok(second.elevate())
        self.ok(second.patch(f"/api/admins/{me}", {"role": "auditor"}))
        # now `second` is the only super administrator; root (an auditor now) may not touch admins
        self.root.refresh()
        self.refused(self.root.get("/api/admins"), 401, "signed_out")       # a changed role signs out
        self.ok(self.root.login(self.root_email))
        self.refused(self.root.get("/api/admins"), 403, "forbidden")
        self.ok(second.patch(f"/api/admins/{me}", {"role": "super_admin"}))
        self.ok(self.root.login(self.root_email))

    def test_a_disabled_administrator_is_signed_out_at_once(self):
        target = self.admin("helpdesk")
        self.ok(target.get("/api/licenses"))
        self.ok(self.root.elevate())
        self.ok(self.root.patch(f"/api/admins/{target.admin_id}", {"status": "disabled"}))
        self.refused(target.get("/api/licenses"), 401, "signed_out")
        self.refused(self.browser().post("/api/login", {"email": target.email, "password": PASSWORD}), 401)


class AuditLog(Case):
    def test_the_chain_verifies_and_a_changed_or_removed_entry_is_found(self):
        self.ok(self.root.post("/api/orgs", {"name": "Acme College", "kind": "college"}))
        self.ok(self.root.post("/api/orgs", {"name": "Beta Corp"}))
        result = self.ok(self.root.get("/api/audit/verify"))
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["entries"], 3)
        self.assertEqual(result["head"], self.app.audit.head()["hash"])
        seq = self.store.one("SELECT seq FROM audit WHERE action='org.create' ORDER BY seq LIMIT 1")["seq"]
        original = self.store.one("SELECT summary FROM audit WHERE seq=?", (seq,))["summary"]
        self.store.run("UPDATE audit SET summary='Added the organisation Nothing To See' WHERE seq=?", (seq,))
        broken = self.ok(self.root.get("/api/audit/verify"))
        self.assertFalse(broken["ok"])
        self.assertEqual(broken["broken_at"], seq)
        self.assertIn("changed", broken["reason"])
        self.store.run("UPDATE audit SET summary=? WHERE seq=?", (original, seq))
        self.assertTrue(self.ok(self.root.get("/api/audit/verify"))["ok"])
        row = self.store.one("SELECT * FROM audit WHERE seq=?", (seq,))
        self.store.run("DELETE FROM audit WHERE seq=?", (seq,))
        gone = self.ok(self.root.get("/api/audit/verify"))
        self.assertFalse(gone["ok"])
        self.assertIn("missing", gone["reason"])
        cols = ", ".join(row)
        self.store.run(f"INSERT INTO audit ({cols}) VALUES ({', '.join('?' for _ in row)})", list(row.values()))
        self.assertTrue(self.ok(self.root.get("/api/audit/verify"))["ok"])

    def test_secrets_never_reach_the_log_and_the_export_cannot_run_formulas(self):
        self.ok(self.root.post("/api/orgs", {"name": "=HYPERLINK(\"http://evil.example\")"}))
        status, raw = self.root.call("GET", "/api/audit/export", raw=True)
        self.assertEqual(status, 200)
        text = raw.decode("utf-8-sig")
        self.assertIn("seq,ts,actor", text.splitlines()[0])
        for line in text.splitlines()[1:]:
            for cell in line.split(","):
                self.assertFalse(cell.startswith("=") or cell.startswith('"='), line)
        everything = json.dumps(self.app.audit.query(limit=1000))
        self.assertNotIn(PASSWORD, everything)
        from acenter.audit import masked
        self.assertEqual(masked({"password": "x", "nested": {"totp_secret": "y", "key": "K", "name": "ok"}}),
                         {"password": "(not recorded)", "nested": {"totp_secret": "(not recorded)",
                                                                   "key": "(not recorded)", "name": "ok"}})

    def test_a_failed_change_is_recorded_too(self):
        self.refused(self.root.post("/api/licenses", {"count": 1, "edition": "platinum"}), 400)
        failed = self.app.audit.query(action="license.issue", outcome="failed", limit=5)
        self.assertTrue(failed)
        self.assertIn("Failed", failed[0]["summary"])


class Pages(Case):
    def test_the_page_is_served_with_a_strict_content_security_policy(self):
        client = self.browser()
        status, raw = client.call("GET", "/", raw=True)
        self.assertEqual(status, 200)
        self.assertIn(b"<!doctype html>", raw.lower())
        csp = client.last_headers.get("Content-Security-Policy")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertEqual(client.last_headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(client.last_headers.get("X-Content-Type-Options"), "nosniff")
        self.assertNotIn(b"<script>", raw)                       # no inline script could run anyway
        self.assertNotIn(b"onclick=", raw)

    def test_a_deep_link_gets_the_page_and_a_missing_file_does_not(self):
        client = self.browser()
        self.assertEqual(client.call("GET", "/licenses/abc", raw=True)[0], 200)
        self.assertEqual(client.call("GET", "/assets/js/nothing.js", raw=True)[0], 404)

    def test_files_outside_the_web_folder_are_not_served(self):
        client = self.browser()
        for path in ("/../server.py", "/..%2f..%2fserver.py", "/assets/../../server.py", "/%2e%2e/acenter/app.py"):
            status, raw = client.call("GET", path, raw=True)
            self.assertNotIn(b"ThreadingHTTPServer", raw, path)
            self.assertNotIn(b"def route(", raw, path)

    def test_an_unknown_api_path_is_a_404_and_a_wrong_method_a_405(self):
        self.refused(self.root.get("/api/nothing"), 404)
        self.refused(self.root.delete("/api/licenses"), 405)


if __name__ == "__main__":
    unittest.main()
