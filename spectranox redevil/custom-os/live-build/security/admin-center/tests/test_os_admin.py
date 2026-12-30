#!/usr/bin/env python3
"""OS administrator on a licence: the field "role" of the licence record. Only a super administrator
sets it, after the password again, and every try is in the audit log; nothing else that rewrites a
licence record loses it, and nothing gives back a role that was taken away.

Run:  python -m unittest test_os_admin
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from harness import MACHINE_A, Case, security          # noqa: E402
from acenter.backend import BackendError               # noqa: E402


class OsAdmin(Case):
    def setUp(self):
        self.ok(self.root.elevate())
        self.h = self.issue(1, "security", label="Order 77")[0]["hash"]

    def switch(self, on, h=None, client=None):
        return (client or self.root).put(f"/api/licenses/{h or self.h}/os-admin", {"on": on})

    def role(self, h=None):
        return (self.record(h or self.h) or {}).get("role")

    def ledger_role(self):
        return self.backend.ctx.ledger()[self.h].get("role")

    def log_of(self):
        return self.app.audit.query(action="license.os_admin", target_id=self.h, limit=20)

    # ---- setting it and taking it away
    def by(self):
        return (self.record(self.h) or {}).get("role_by")

    def test_a_super_administrator_sets_it_and_takes_it_away(self):
        self.assertIsNone(self.role())                                   # nobody is one by default
        self.assertFalse(self.ok(self.root.get(f"/api/licenses/{self.h}"))["license"]["os_admin"])
        self.assertTrue(self.ok(self.switch(True))["license"]["os_admin"])
        self.assertEqual((self.role(), self.ledger_role(), self.by()), ("admin", "admin", "admin_center"))
        self.refused(self.switch(True), 400, "empty")
        rows = self.ok(self.root.get("/api/licenses?fresh=1"))["licenses"]
        self.assertEqual([r["os_admin"] for r in rows if r["hash"] == self.h], [True])
        self.assertFalse(self.ok(self.switch(False))["license"]["os_admin"])
        self.assertNotIn("role", self.record(self.h))                    # gone, not written as ""
        self.assertIsNone(self.ledger_role())
        self.assertEqual(self.by(), "admin_center")                      # taken away by hand, and that is said
        self.refused(self.switch(False), 400, "empty")
        done = [e for e in self.log_of() if e["outcome"] == "ok"]
        self.assertEqual([e["summary"] for e in done], ["Took OS administrator away from licence Order 77",
                                                        "Made licence Order 77 an OS administrator"])
        self.assertEqual([e["detail"] for e in done], [{"before": "admin", "after": ""}, {"before": "", "after": "admin"}])

    def test_the_website_is_told_that_it_was_done_by_hand(self):
        """The website puts back a role that differs from the owner's account unless role_by says it was
        set here (oa_role_put): role and role_by go in one write, also when the role is right already."""
        path, writes, patch = f"{self.m.LICENSES}/{self.h}", [], self.backend.ctx.db.patch
        with mock.patch.object(self.backend.ctx.db, "patch", side_effect=lambda *a: (writes.append(a), patch(*a))):
            for on, role in ((True, "admin"), (False, None)):
                for kept in ("admin", None):                             # as the website wrote it, without role_by
                    with self.subTest(on=on, kept=kept):
                        self.db.write(path + "/role", kept)
                        self.db.write(path + "/role_by", None)
                        self.backend.forget()
                        writes.clear()
                        self.ok(self.switch(on))
                        self.assertEqual([w[1] for w in writes], [{"role": role, "role_by": "admin_center"}])
                        self.assertEqual((self.role(), self.by(), self.ledger_role()), (role, "admin_center", role))
                        self.refused(self.switch(on), 400, "empty")

    def test_a_scrap_of_a_record_gets_no_role(self):
        self.db.write(f"{self.m.LICENSES}/{self.h}", {"group": {"name": "Lab"}})
        self.backend.forget()
        self.assertGreaterEqual(self.switch(True)[0], 400)
        self.assertEqual(self.record(self.h), {"group": {"name": "Lab"}})

    def test_the_page_of_the_person_shows_it(self):
        user = self.ok(self.root.post("/api/users", {"name": "Asha Rao"}))["user"]["id"]
        self.ok(self.root.patch(f"/api/licenses/{self.h}", {"user_id": user}))
        self.ok(self.switch(True))
        got = self.ok(self.root.get(f"/api/users/{user}?fresh=1"))["licenses"]
        self.assertEqual([(r["hash"], r["os_admin"]) for r in got], [(self.h, True)])

    def test_the_password_is_asked_for_again(self):
        client = self.browser()
        self.ok(client.login(self.root_email))
        self.refused(self.switch(True, client=client), 403, "elevation_required")
        self.assertIsNone(self.role())
        self.ok(client.elevate())
        self.ok(self.switch(True, client=client))
        self.assertEqual(self.role(), "admin")

    def test_no_other_role_may_and_the_try_is_in_the_audit_log(self):
        self.assertEqual([r for r in security.ROLES if security.role_allows(r, "licenses.os_admin")], ["super_admin"])
        self.assertIn("licenses.os_admin", security.ELEVATED)
        for role in ("license_admin", "policy_admin", "helpdesk", "auditor"):
            with self.subTest(role=role):
                client = self.admin(role)
                self.ok(client.elevate())
                self.refused(self.switch(True, client=client), 403, "forbidden")
                last = self.app.audit.query(action="license.os_admin", limit=1)[0]
                self.assertEqual((last["outcome"], last["actor"]), ("denied", client.email))
        self.assertIsNone(self.role())
        # and not by the ordinary change of a licence either
        self.ok(self.root.elevate())
        self.refused(self.root.patch(f"/api/licenses/{self.h}", {"role": "admin", "os_admin": True}), 400, "empty")
        self.assertIsNone(self.role())
        with self.assertRaises(BackendError):
            self.backend.console("license", "set", self.h, "role=admin")

    def test_rubbish_and_licences_that_do_not_exist(self):
        for value in ("true", 1, None, "admin", [True], {}):
            with self.subTest(value=value):
                self.refused(self.switch(value), 400, "bad_value")
        ghost = "f" * 32
        self.refused(self.switch(True, ghost), 404, "not_found")
        with self.assertRaises(BackendError):
            self.backend.console("license", "os-admin", ghost, "on")
        self.assertIsNone(self.record(ghost))                            # no record was made by it
        self.db.write(f"{self.m.LICENSES}/{self.h}", None)               # only in the ledger
        self.backend.forget()
        self.refused(self.switch(True), 409, "unpublished")
        self.assertIsNone(self.record(self.h))

    def test_an_odd_value_in_the_database_gives_nothing_and_can_be_cleared(self):
        for odd in ("Admin", "root", "", True, 1, {"admin": True}, "admin "):
            with self.subTest(odd=odd):
                self.db.write(f"{self.m.LICENSES}/{self.h}/role", odd)
                self.assertFalse(self.ok(self.root.get(f"/api/licenses/{self.h}?fresh=1"))["license"]["os_admin"])
        self.assertFalse(self.ok(self.switch(False))["license"]["os_admin"])
        self.assertNotIn("role", self.record(self.h))

    def test_a_super_administrator_of_the_website_counts_and_is_not_made_less(self):
        self.db.write(f"{self.m.LICENSES}/{self.h}/role", "super_admin")
        self.assertTrue(self.ok(self.root.get(f"/api/licenses/{self.h}?fresh=1"))["license"]["os_admin"])
        self.ok(self.switch(True))                                       # from now on by hand, and not made less
        self.refused(self.switch(True), 400, "empty")
        self.backend.console("license", "os-admin", self.h, "on")
        self.assertEqual((self.role(), self.ledger_role()), ("super_admin", "super_admin"))
        self.ok(self.switch(False))
        self.assertIsNone(self.role())

    def test_a_database_that_refuses_the_write_changes_nothing(self):
        with mock.patch.object(self.backend.ctx.db, "patch", side_effect=self.m.AdminError("cannot reach the database")):
            status, _ = self.switch(True)
        self.assertGreaterEqual(status, 400)
        self.assertEqual((self.role(), self.ledger_role()), (None, None))
        self.assertEqual(self.log_of()[0]["outcome"], "failed")

    # ---- it stays through everything else that touches the record
    def test_every_other_change_of_the_licence_keeps_it(self):
        self.init_config()
        self.ok(self.switch(True))
        group = self.ok(self.root.post("/api/groups", {"name": "Lab"}))["group"]["id"]
        self.activate(self.h, MACHINE_A)
        at = f"/api/licenses/{self.h}"
        layer = {"layer": {"features": {"ai.cloud": False}, "policy": {"mode": "blocklist", "block": ["a.example"]}}}
        steps = [
            ("upgrade", lambda: self.root.patch(at, {"edition": "enterprise"})),
            ("downgrade", lambda: self.root.patch(at, {"edition": "student"})),
            ("renew", lambda: self.root.patch(at, {"expires": "2029-01-01"})),
            ("no end", lambda: self.root.patch(at, {"expires": "", "max_devices": 4, "max_tier": "8b"})),
            ("group", lambda: self.root.patch(at, {"group_id": group})),
            ("group rules", lambda: self.root.put(f"/api/groups/{group}/layer", layer)),
            ("own rules", lambda: self.root.put(at + "/layer", layer)),
            ("suspend", lambda: self.root.post(at + "/state", {"action": "suspend"})),
            ("resume", lambda: self.root.post(at + "/state", {"action": "resume"})),
            ("revoke", lambda: self.root.post(at + "/state", {"action": "revoke", "reason": "x"})),
            ("restore", lambda: self.root.post(at + "/state", {"action": "unrevoke"})),
            ("cancel", lambda: self.root.post(at + "/state", {"action": "cancel", "period_end": "2028-01-01"})),
            ("credits", lambda: self.root.post(at + "/credits", {"op": "add", "amount": 5})),
            ("notice", lambda: self.root.post("/api/notices", {"title": "T", "body": "B", "license": self.h})),
            ("block", lambda: self.root.post(f"/api/devices/{self.h}/{MACHINE_A}/state", {"action": "block"})),
            ("remove device", lambda: self.root.post(f"/api/devices/{self.h}/{MACHINE_A}/state", {"action": "remove"})),
            ("publish", lambda: self.root.post("/api/settings/publish-ledger")),
        ]
        for name, step in steps:
            with self.subTest(step=name):
                self.ok(step())
                self.assertEqual((self.role(), self.ledger_role()), ("admin", "admin"))
        self.backend.console("license", "publish", "--force")
        self.assertEqual(self.role(), "admin")

    def test_a_lost_record_gets_it_back_from_the_ledger(self):
        self.ok(self.switch(True))
        for lost in (None, {"group": {"name": "Lab"}}):                  # gone, or only a scrap of it left
            for extra in ([], ["--force"]):
                with self.subTest(lost=lost, extra=extra):
                    self.db.write(f"{self.m.LICENSES}/{self.h}", lost)
                    self.backend.console("license", "publish", *extra)
                    self.assertEqual((self.role(), self.record(self.h)["issued"]), ("admin", True))

    def test_publishing_never_gives_back_what_the_website_took_away(self):
        path = f"{self.m.LICENSES}/{self.h}/role"
        for extra in ([], ["--force"]):
            with self.subTest(extra=extra):
                self.db.write(path, None)
                self.backend.forget()
                self.ok(self.switch(True))
                self.db.write(path, None)                                # the website, for a disabled account
                self.backend.console("license", "publish", *extra)
                self.assertEqual((self.role(), self.ledger_role()), (None, None))
                self.db.write(path, "admin")                             # and what it gave is kept
                self.backend.console("license", "publish", *extra)
                self.assertEqual((self.role(), self.ledger_role()), ("admin", "admin"))

    def test_the_ledger_s_own_rubbish_is_never_published(self):
        ledger = self.backend.ctx.ledger()
        ledger[self.h]["role"] = "owner"
        self.backend.ctx.save_ledger(ledger)
        self.assertNotIn("role", self.m.published_record(ledger[self.h]))
        self.db.write(f"{self.m.LICENSES}/{self.h}", None)
        self.backend.console("license", "publish")
        self.assertNotIn("role", self.record(self.h))

    def test_the_audit_entry_does_not_hold_the_key(self):
        self.ok(self.switch(True))
        entry = json.dumps(self.log_of())
        self.assertNotIn(self.backend.key_of(self.h), entry)


if __name__ == "__main__":
    unittest.main()
