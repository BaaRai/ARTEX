#!/usr/bin/env python3
"""Licences, organisations, users, groups, devices and guardrails, end to end: an administrator
clicks, the stand-in licence database holds what a device would read, and the device's own code
reads it back.
"""
from __future__ import annotations

import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from harness import MACHINE_A, MACHINE_B, MACHINE_C, PASSWORD, Case, layers


class Licences(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for status, body in (cls.root.elevate(), cls.root.post("/api/settings/init")):
            assert status == 200, body

    def test_issuing_gives_keys_once_and_a_record_without_the_key(self):
        org = self.ok(self.root.post("/api/orgs", {"name": "Acme College", "kind": "college"}))["org"]
        made = self.issue(3, "security", credits=250, expires="2027-06-30", label="Batch 12", org_id=org["id"])
        self.assertEqual(len(made), 3)
        for item in made:
            self.assertRegex(item["key"], r"^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$")
            self.assertEqual(self.m.key_hash(item["key"]), item["hash"])
            rec = self.record(item["hash"])
            self.assertEqual(rec["edition"], "security")
            self.assertEqual(rec["credits"]["balance"], 250)
            self.assertEqual(rec["expires"], "2027-06-30")
            self.assertNotIn(item["key"], json.dumps(rec))
            self.assertNotIn("Batch 12", json.dumps(rec))               # the label stays with the vendor
        rows = self.ok(self.root.get("/api/licenses"))["licenses"]
        mine = [r for r in rows if r["label"] == "Batch 12"]
        self.assertEqual(len(mine), 3)
        self.assertEqual(mine[0]["org"]["name"], "Acme College")
        self.assertEqual(mine[0]["state"], "active")
        self.assertEqual(mine[0]["max_devices"], 2)
        self.assertTrue(mine[0]["key_hint"].endswith(made[0]["key"][-5:]) or
                        any(r["key_hint"].endswith(made[0]["key"][-5:]) for r in mine))
        self.assertNotIn(made[0]["key"], json.dumps(rows))             # a list never carries a key
        entry = self.app.audit.query(action="license.issue", limit=1)[0]
        self.assertEqual(sorted(entry["detail"]["hashes"]), sorted(i["hash"] for i in made))
        self.assertNotIn(made[0]["key"], json.dumps(entry))

    def test_the_life_of_a_licence(self):
        h = self.issue(1, "student", credits=10)[0]["hash"]
        lic = self.ok(self.root.patch(f"/api/licenses/{h}", {"edition": "security", "max_devices": 3,
                                                             "max_tier": "8b", "expires": "2028-01-01"}))["license"]
        self.assertEqual((lic["edition"], lic["max_devices"], lic["max_tier"], lic["expires"]),
                         ("security", 3, "8b", "2028-01-01"))
        self.assertEqual(self.record(h)["max_tier"], "8b")
        self.ok(self.root.patch(f"/api/licenses/{h}", {"max_tier": "", "expires": ""}))
        self.assertNotIn("max_tier", self.record(h))
        self.assertNotIn("expires", self.record(h))

        lic = self.ok(self.root.post(f"/api/licenses/{h}/credits", {"op": "add", "amount": 500}))["license"]
        self.assertEqual(lic["credits"]["balance"], 510)
        lic = self.ok(self.root.post(f"/api/licenses/{h}/credits", {"op": "remove", "amount": 10}))["license"]
        self.assertEqual(lic["credits"]["balance"], 500)
        self.refused(self.root.post(f"/api/licenses/{h}/credits", {"op": "remove", "amount": 9999}), 400)
        self.refused(self.root.post(f"/api/licenses/{h}/credits", {"op": "add", "amount": -5}), 400)
        self.refused(self.root.post(f"/api/licenses/{h}/credits", {"op": "add", "amount": "5"}), 400)

        lic = self.ok(self.root.post(f"/api/licenses/{h}/state", {"action": "suspend", "reason": "payment failed"}))
        self.assertEqual(lic["license"]["state"], "suspended")
        self.assertEqual(self.record(h)["status"], "suspended")
        lic = self.ok(self.root.post(f"/api/licenses/{h}/state", {"action": "resume"}))
        self.assertEqual(lic["license"]["state"], "active")
        lic = self.ok(self.root.post(f"/api/licenses/{h}/state", {"action": "cancel", "period_end": "2027-03-01"}))
        self.assertEqual(lic["license"]["state"], "cancelled")
        lic = self.ok(self.root.post(f"/api/licenses/{h}/state", {"action": "revoke", "reason": "refund"}))
        self.assertEqual(lic["license"]["state"], "revoked")
        self.assertTrue(self.record(h)["revoked"])
        lic = self.ok(self.root.post(f"/api/licenses/{h}/state", {"action": "unrevoke"}))
        self.assertNotEqual(lic["license"]["state"], "revoked")
        actions = [e["action"] for e in self.app.audit.query(target_type="license", target_id=h, limit=50)]
        for name in ("license.update", "license.credits", "license.suspend", "license.resume", "license.cancel",
                     "license.revoke", "license.unrevoke"):
            self.assertIn(name, actions)

    def test_an_expired_licence_is_shown_as_expired_from_the_day_after(self):
        h = self.issue(1)[0]["hash"]
        today = time.strftime("%Y-%m-%d", time.gmtime())
        yesterday = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 86400))
        self.ok(self.root.patch(f"/api/licenses/{h}", {"expires": today}))
        self.assertEqual(self.ok(self.root.get(f"/api/licenses/{h}?fresh=1"))["license"]["state"], "active")
        self.ok(self.root.patch(f"/api/licenses/{h}", {"expires": yesterday}))
        self.assertEqual(self.ok(self.root.get(f"/api/licenses/{h}?fresh=1"))["license"]["state"], "expired")

    def test_free_text_cannot_become_a_console_option(self):
        made = self.issue(1, label="--force --dry-run")[0]
        self.assertTrue(self.record(made["hash"]))                    # it was really written
        row = next(r for r in self.ok(self.root.get("/api/licenses"))["licenses"] if r["hash"] == made["hash"])
        self.assertEqual(row["label"], "--force --dry-run")
        self.ok(self.root.post(f"/api/licenses/{made['hash']}/state", {"action": "suspend", "reason": "--help"}))
        self.assertEqual(self.record(made["hash"])["status_reason"], "--help")

    def test_bad_input_is_refused_and_nothing_is_written(self):
        before = len(self.backend.snapshot(fresh=True)["licenses"])
        for body in ({"count": 0, "edition": "student"}, {"count": 501, "edition": "student"},
                     {"count": 1, "edition": "gold"}, {"count": 1, "edition": "student", "expires": "next year"},
                     {"count": 1, "edition": "student", "expires": "2027-02-30"},
                     {"count": 1, "edition": "student", "credits": -1},
                     {"count": 2, "edition": "student", "user_id": "u-000000000000"},
                     {"count": 1, "edition": "student", "group_id": "g-ffffffffffff"}):
            with self.subTest(body=body):
                status, _ = self.root.post("/api/licenses", body)
                self.assertEqual(status, 400)
        self.assertEqual(len(self.backend.snapshot(fresh=True)["licenses"]), before)
        self.refused(self.root.get("/api/licenses/" + "0" * 32), 404)
        self.refused(self.root.patch("/api/licenses/" + "0" * 32, {"edition": "security"}), 404)

    def test_nothing_is_ever_written_under_a_licence_that_does_not_exist(self):
        ghost = "f" * 32
        layer = {"layer": {"policy": {"mode": "allowlist", "allow": ["client.example"]}}}
        self.refused(self.root.put(f"/api/licenses/{ghost}/layer", layer), 404)
        self.refused(self.root.put(f"/api/devices/{ghost}/{MACHINE_A}/layer", layer), 404)
        self.refused(self.root.post(f"/api/licenses/{ghost}/state", {"action": "suspend"}), 404)
        self.refused(self.root.post(f"/api/licenses/{ghost}/credits", {"op": "add", "amount": 5}), 404)
        self.refused(self.root.post(f"/api/devices/{ghost}/{MACHINE_A}/action", {"type": "sync"}), 404)
        group = self.ok(self.root.post("/api/groups", {"name": "Ghosts"}))["group"]
        self.refused(self.root.post(f"/api/groups/{group['id']}/members", {"add": [ghost]}), 409)
        self.assertIsNone(self.record(ghost))            # a key that was never issued still does not exist

    def test_several_licences_at_once(self):
        made = [i["hash"] for i in self.issue(3)]
        group = self.ok(self.root.post("/api/groups", {"name": "Bulk"}))["group"]
        result = self.ok(self.root.post("/api/licenses/bulk", {"hashes": made, "action": "suspend",
                                                               "reason": "term ended"}))
        self.assertEqual(result, {"done": 3, "failed": []})
        self.assertTrue(all(self.record(h)["status"] == "suspended" for h in made))
        self.ok(self.root.post("/api/licenses/bulk", {"hashes": made, "action": "resume"}))
        self.ok(self.root.post("/api/licenses/bulk", {"hashes": made, "action": "credits", "amount": 40}))
        self.assertTrue(all(self.record(h)["credits"]["balance"] == 40 for h in made))
        self.ok(self.root.post("/api/licenses/bulk", {"hashes": made, "action": "group", "value": group["id"]}))
        self.assertTrue(all(self.record(h)["group"]["id"] == group["id"] for h in made))
        mixed = self.ok(self.root.post("/api/licenses/bulk", {"hashes": made[:1] + ["e" * 32], "action": "suspend"}))
        self.assertEqual(mixed["done"], 1)
        self.assertEqual(mixed["failed"][0]["hash"], "e" * 32)


class ConsoleRepair(Case):
    """A fault found in the vendor console while building on it, fixed there."""

    def test_the_ledger_can_be_published_again_for_a_licence_with_capability_switches(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {"features": {"ai.cloud": False,
                                                                                  "models.download": False}}}))
        self.assertEqual(self.backend.ctx.ledger()[h]["features"], {"ai.cloud": False, "models.download": False})
        self.ok(self.root.post(f"/api/licenses/{h}/credits", {"op": "add", "amount": 70}))
        # the record lost its switches (say, a restore from an older copy): publishing brings them back
        self.db.write(f"{self.m.LICENSES}/{h}/features", {"ai": {"byo": True}})
        self.backend.forget()
        self.ok(self.root.post("/api/settings/publish-ledger"))
        rec = self.record(h)
        # ("remote": the Free Edition's own switch since 2026-12-24, written with every published record)
        self.assertEqual(rec["features"], {"ai": {"cloud": False, "byo": True}, "models": {"download": False},
                                           "remote": False})
        self.assertEqual(rec["credits"]["balance"], 70)                    # live credits are kept
        self.assertEqual(self.m.published_record(self.backend.ctx.ledger()[h])["features"],
                         {"ai": {"cloud": False}, "models": {"download": False}, "remote": False})
        self.assertEqual(self.m.nest_features({"a.b.c": 1, "a.d": 2, "e": 3, "": 4}),
                         {"a": {"b": {"c": 1}, "d": 2}, "e": 3})
        self.backend.console("license", "publish", "--force")              # the full rewrite works too
        self.assertEqual(self.record(h)["features"], {"ai": {"cloud": False}, "models": {"download": False},
                                                      "remote": False})


class Directory(Case):
    def test_organisations_users_and_assignment(self):
        self.init_config()
        org = self.ok(self.root.post("/api/orgs", {"name": "Acme College", "kind": "college",
                                                   "contact_email": "it@acme.example"}))["org"]
        self.refused(self.root.post("/api/orgs", {"name": ""}), 400)
        self.refused(self.root.post("/api/orgs", {"name": "X", "contact_email": "not an address"}), 400)
        user = self.ok(self.root.post("/api/users", {"name": "Asha Rao", "email": "Asha.Rao@Example.com",
                                                     "phone": "+91 98765 43210", "org_id": org["id"]}))["user"]
        self.assertEqual(user["email"], "asha.rao@example.com")
        self.assertEqual(user["phone"], "+919876543210")
        self.assertFalse(user["registered"])
        self.refused(self.root.post("/api/users", {"name": "Twin", "email": "asha.rao@example.com"}), 409,
                     "duplicate")
        self.refused(self.root.post("/api/users", {"name": "Bad", "phone": "98765"}), 400, "bad_phone")
        h = self.issue(1)[0]["hash"]
        self.ok(self.root.patch(f"/api/licenses/{h}", {"user_id": user["id"], "org_id": org["id"]}))
        detail = self.ok(self.root.get(f"/api/users/{user['id']}"))
        self.assertEqual([lic["hash"] for lic in detail["licenses"]], [h])
        got = self.ok(self.root.get(f"/api/orgs/{org['id']}"))
        self.assertEqual(got["users"][0]["name"], "Asha Rao")
        self.assertNotIn("pw_hash", json.dumps(got))
        self.assertEqual(got["licenses"][0]["hash"], h)
        self.ok(self.root.delete(f"/api/users/{user['id']}"))
        self.assertIsNone(self.ok(self.root.get(f"/api/licenses/{h}"))["license"]["user"])
        self.ok(self.root.delete(f"/api/orgs/{org['id']}"))
        self.assertIsNone(self.ok(self.root.get(f"/api/licenses/{h}"))["license"]["org"])

    def test_a_list_of_people_is_imported_line_by_line(self):
        text = ("name,email,phone,external_id\n"
                "Ravi Kumar,ravi@example.com,+919000000001,R-01\n"
                "No Mail,,,\n"
                "Bad Mail,not-an-address,,\n"
                ",missing@example.com,,\n"
                "Bad Phone,phone@example.com,12345,\n"
                "Ravi Again,ravi@example.com,,\n"
                "=cmd|' /C calc'!A0,formula@example.com,,\n")
        result = self.ok(self.root.post("/api/users/import", {"csv": text}))
        self.assertEqual(result["added"], 3)
        self.assertEqual([s["line"] for s in result["skipped"]], [4, 5, 6, 7])
        names = {u["name"] for u in self.ok(self.root.get("/api/users"))["users"]}
        self.assertTrue({"Ravi Kumar", "No Mail"} <= names)


class Groups(Case):
    def test_a_group_puts_its_guardrails_on_every_member_licence(self):
        self.init_config()
        a, b, c = (i["hash"] for i in self.issue(3))
        group = self.ok(self.root.post("/api/groups", {"name": "Batch 12", "description": "Exam lab"}))["group"]
        self.ok(self.root.post(f"/api/groups/{group['id']}/members", {"add": [a, b]}))
        self.assertEqual(self.record(a)["group"], {"id": group["id"], "name": "Batch 12"})
        self.assertNotIn("group", self.record(c))
        layer = {"policy": {"mode": "allowlist", "allow": ["lab.example", "10.20.0.0/16"], "enforcement": "tools",
                            "report_violations": True, "note": "Scan only the lab."},
                 "guardrails": {"tools": {"run_system_command": "deny", "manage_packages": "ask"},
                                "limits": {"max_tool_calls_per_session": 30}, "locks": {"audit_log": True}},
                 "features": {"ai.cloud": False}, "config": {"update_channel": "beta"}}
        result = self.ok(self.root.put(f"/api/groups/{group['id']}/layer", {"layer": layer}))
        self.assertEqual(result["updated"], 2)
        node = self.record(a)["group"]
        self.assertEqual(node["policy"]["allow"], ["lab.example", "10.20.0.0/16"])
        self.assertEqual(node["guardrails"]["tools"], {"run_system_command": "deny", "manage_packages": "ask"})
        self.assertEqual(node["features"], {"ai": {"cloud": False}})     # nested: a database key has no dot
        self.assertEqual(node["config"], {"update_channel": "beta"})
        self.assertEqual(self.record(b)["group"], node)
        # a member leaves, a new one joins
        self.ok(self.root.post(f"/api/groups/{group['id']}/members", {"remove": [a], "add": [c]}))
        self.assertNotIn("group", self.record(a))
        self.assertEqual(self.record(c)["group"]["guardrails"], node["guardrails"])
        # renaming reaches the devices; deleting clears the members
        self.ok(self.root.patch(f"/api/groups/{group['id']}", {"name": "Batch 12 (2027)"}))
        self.assertEqual(self.record(b)["group"]["name"], "Batch 12 (2027)")
        self.ok(self.root.delete(f"/api/groups/{group['id']}"))
        self.assertNotIn("group", self.record(b))
        self.assertNotIn("group", self.record(c))

    def test_a_write_that_did_not_arrive_is_made_good_by_the_check(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        group = self.ok(self.root.post("/api/groups", {"name": "Repair"}))["group"]
        self.ok(self.root.post(f"/api/groups/{group['id']}/members", {"add": [h]}))
        self.ok(self.root.put(f"/api/groups/{group['id']}/layer",
                              {"layer": {"guardrails": {"tools": {"run_nmap": "deny"}}}}))
        self.db.write(f"{self.m.LICENSES}/{h}/group", None)                # as if the write had been lost
        self.backend.forget()
        self.assertNotIn("group", self.record(h))
        self.assertEqual(self.ok(self.root.post("/api/settings/reconcile"))["changed"], 1)
        self.assertEqual(self.record(h)["group"]["guardrails"], {"tools": {"run_nmap": "deny"}})
        self.assertEqual(self.ok(self.root.post("/api/settings/reconcile"))["changed"], 0)


class Layers(Case):
    def test_what_is_entered_is_checked_before_anything_is_written(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        bad = [
            {"policy": {"mode": "everything"}},
            {"policy": {"allow": ["not a target !!"]}},
            {"policy": {"enforcement": "kernel"}},
            {"policy": {"allow_private": "yes"}},
            {"policy": {"unknown": 1}},
            {"guardrails": {"tools": {"format_disk": "deny"}}},
            {"guardrails": {"tools": {"run_nmap": "sometimes"}}},
            {"guardrails": {"limits": {"max_tool_calls_per_session": 0}}},
            {"guardrails": {"limits": {"max_tool_calls_per_session": "12"}}},
            {"guardrails": {"locks": {"made_up": True}}},
            {"features": {"ai.telepathy": True}},
            {"features": {"ai.cloud": "off"}},
            {"config": {"update_channel": "Beta Channel!"}},
            {"config": {"diagnostics": "everything"}},
            {"something_else": {}},
        ]
        for layer in bad:
            with self.subTest(layer=layer):
                status, body = self.root.put(f"/api/licenses/{h}/layer", {"layer": layer})
                self.assertEqual(status, 400, body)
        self.assertEqual(layers.read_layer(self.backend, self.record(h)), {})
        # the global layer has no capability switches or configuration: those are signed
        self.refused(self.root.put("/api/guardrails/layer", {"layer": {"features": {"ai.cloud": False}}}), 400)

    def test_targets_are_stored_in_the_device_s_own_spelling(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {"policy": {
            "mode": "allowlist", "allow": ["  HTTPS://Client.Example/login ", "client.example", "10.0.0.5-10.0.0.9"],
            "block": ["*.GOV"]}}}))
        pol = self.record(h)["policy"]
        self.assertEqual(pol["allow"], ["client.example", "10.0.0.5-10.0.0.9"])
        self.assertEqual(pol["block"], ["*.gov"])
        self.assertEqual(pol["rev"], 1)
        self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {"policy": {"mode": "blocklist",
                                                                                 "block": ["*.gov"]}}}))
        self.assertEqual(self.record(h)["policy"]["rev"], 2)
        self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {}}))
        self.assertNotIn("policy", self.record(h))

    def test_the_result_for_a_device_names_the_layer_of_every_setting(self):
        self.init_config()
        h = self.issue(1, "security")[0]["hash"]
        self.activate(h, MACHINE_A)
        self.activate(h, MACHINE_B)
        group = self.ok(self.root.post("/api/groups", {"name": "Lab"}))["group"]
        self.ok(self.root.post(f"/api/groups/{group['id']}/members", {"add": [h]}))
        self.ok(self.root.put("/api/guardrails/layer", {"layer": {
            "policy": {"mode": "blocklist", "block": ["*.gov", "*.mil"], "note": "No government targets."},
            "guardrails": {"tools": {"manage_packages": "ask"}, "locks": {"audit_log": True}}}}))
        self.ok(self.root.put(f"/api/groups/{group['id']}/layer", {"layer": {
            "policy": {"mode": "allowlist", "allow": ["lab.example"]},
            "guardrails": {"tools": {"run_system_command": "deny"}, "limits": {"max_tool_calls_per_session": 40}},
            "features": {"ai.cloud": False, "ai.byo": False}}}))
        self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {
            "policy": {"allow": ["client.example"]}, "features": {"ai.byo": True}}}))
        eff = self.ok(self.root.put(f"/api/devices/{h}/{MACHINE_A}/layer", {"layer": {
            "policy": {"block": ["=admin.client.example"], "enforcement": "network", "report_violations": True},
            "guardrails": {"tools": {"manage_packages": "deny"}, "limits": {"max_tool_calls_per_session": 10},
                           "note": "Exam machine."},
            "features": {"ctf": False}, "config": {"diagnostics": "full"}}}))["effective"]
        self.assertEqual(eff["policy"]["mode"], "allowlist")
        self.assertEqual(eff["policy_from"]["mode"], ["group"])
        self.assertEqual(eff["policy"]["allow"], ["lab.example", "client.example"])
        self.assertEqual(eff["policy_from"]["allow"], {"lab.example": ["group"], "client.example": ["license"]})
        self.assertEqual(eff["policy_from"]["block"]["*.gov"], ["global"])
        self.assertEqual(eff["policy_from"]["block"]["=admin.client.example"], ["device"])
        self.assertEqual(eff["policy"]["enforcement"], "network")
        self.assertEqual(eff["policy_from"]["enforcement"], ["device"])
        self.assertEqual(eff["policy"]["note"], "No government targets.")
        self.assertEqual(eff["guardrails"]["tools"], {"manage_packages": "deny", "run_system_command": "deny"})
        self.assertEqual(eff["guardrails_from"]["tools"], {"manage_packages": ["device"],
                                                           "run_system_command": ["group"]})
        self.assertEqual(eff["guardrails"]["limits"], {"max_tool_calls_per_session": 10})
        self.assertEqual(eff["guardrails_from"]["limits"], {"max_tool_calls_per_session": ["device"]})
        self.assertEqual(eff["guardrails_from"]["locks"], {"audit_log": ["global"]})
        self.assertEqual(eff["features"]["ai.cloud"], False)
        self.assertEqual(eff["features_from"]["ai.cloud"], "group")
        self.assertEqual((eff["features"]["ai.byo"], eff["features_from"]["ai.byo"]), (True, "license"))
        self.assertEqual((eff["features"]["ctf"], eff["features_from"]["ctf"]), (False, "device"))
        self.assertEqual(eff["features_from"]["ai.offline"], "edition")
        self.assertEqual((eff["config"]["diagnostics"], eff["config_from"]["diagnostics"]), ("full", "device"))
        # the other machine of the same licence carries none of the device layer
        other = self.ok(self.root.get(f"/api/devices/{h}/{MACHINE_B}"))["effective"]
        self.assertEqual(other["guardrails"]["tools"], {"manage_packages": "ask", "run_system_command": "deny"})
        self.assertNotIn("=admin.client.example", other["policy"]["block"])
        self.assertTrue(other["features"]["ctf"])
        # and the check a helpdesk can run gives the device's own answer, with the rule and its layer
        ask = lambda target, machine=MACHINE_A: self.ok(self.root.post(                    # noqa: E731
            "/api/guardrails/check", {"hash": h, "machine": machine, "target": target}))
        self.assertTrue(ask("https://lab.example/x")["allowed"])
        self.assertTrue(ask("client.example")["allowed"])
        refused = ask("admin.client.example")
        self.assertFalse(refused["allowed"])
        self.assertEqual((refused["rule"], refused["from"]), ("=admin.client.example", ["device"]))
        self.assertTrue(ask("admin.client.example", MACHINE_B)["allowed"])
        self.assertFalse(ask("other.example")["allowed"])
        self.assertEqual(ask("agency.gov")["from"], ["global"])


class SameAnswerAsTheDevice(Case):
    """The console's "result for this device" must be what the operating system itself computes
    from the same database content. The device's real modules are run here on the records this
    console wrote."""

    def device_view(self, key_hash: str, machine: str) -> dict:
        hub = self.m.hub()
        guard = hub.guard
        tmp = tempfile.TemporaryDirectory(prefix="spx-device-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for sub in ("control", "settings", "run", "etc", "lib", "guard"):
            (root / sub).mkdir()
        sp = hub._SPath
        patches = [(hub, name, sp(str(root / rel))) for name, rel in (
            ("ETC_DIR", "etc"), ("LIB_DIR", "lib"), ("CONTROL_DIR", "control"), ("SETTINGS_DIR", "settings"),
            ("RUN_DIR", "run"), ("BAKED_CONFIG_PATH", "lib/control.json"),
            ("PUBLIC_CACHE", "control/public.json"), ("LICENSE_CACHE", "control/license.json"),
            ("STATE_PATH", "control/state.json"), ("REVS_PATH", "control/revs.json"),
            ("READ_PATH", "control/notices-read.json"), ("ACTIONS_DONE_PATH", "control/actions-done.json"),
            ("AI_SETTINGS_PATH", "settings/ai.json"), ("SECRETS_PATH", "settings/secrets.json"))]
        patches += [(guard, name, root / rel) for name, rel in (
            ("ETC_DIR", "etc"), ("VAR_DIR", "guard"), ("RUN_DIR", "run"), ("CONFIG_PATH", "etc/guard.json"),
            ("OS_VERSION_PATH", "etc/version"), ("LICENSE_STATE_PATH", "guard/license.json"),
            ("PUBLIC_KEY_PATH", self.keydir / "guard-public.pem"))]
        rec = self.record(key_hash)
        status = "active"
        if rec.get("revoked"):
            status = "revoked"
        patches += [
            (guard, "license_status", lambda cfg=None: {"status": status, "activated": True, "reason": ""}),
            (guard, "load_license_state", lambda: {"key_hash": key_hash, "expires": None,
                                                   "activated": "2026-01-01T00:00:00Z"}),
            (guard, "machine_id", lambda: machine), (guard, "report_event", mock.Mock()),
            (hub, "_is_root", lambda: True)]
        (root / "etc" / "version").write_text("1.0.0\n", encoding="utf-8")
        with mock.patch.dict(os.environ, {"SPECTRANOX_GUARD_CONFIG": str(root / "none.json")}):
            for obj, name, value in patches:
                p = mock.patch.object(obj, name, value)
                p.start()
                self.addCleanup(p.stop)
            hub.apply_public(self.db.read(self.m.PUBLIC))
            hub.apply_license(rec)
            state, _ = hub.rebuild_state()
            return {"policy": hub.scope_policy(state), "guardrails": hub.vendor_guardrails(state),
                    "features": state["entitlements"]["features"], "entitlements": state["entitlements"],
                    "docs": state["docs"]}

    def test_policy_guardrails_capabilities_and_configuration_agree(self):
        self.init_config()
        h = self.issue(1, "security")[0]["hash"]
        self.activate(h, MACHINE_A)
        self.activate(h, MACHINE_C)
        group = self.ok(self.root.post("/api/groups", {"name": "Field team"}))["group"]
        self.ok(self.root.post(f"/api/groups/{group['id']}/members", {"add": [h]}))
        self.ok(self.root.put("/api/guardrails/layer", {"layer": {
            "policy": {"block": ["*.gov"], "note": "Global."},
            "guardrails": {"tools": {"web_search_and_download": "ask"}, "locks": {"offensive_filter": True}}}}))
        self.ok(self.root.put(f"/api/groups/{group['id']}/layer", {"layer": {
            "policy": {"mode": "allowlist", "allow": ["client.example", "203.0.113.0/24"], "allow_private": False},
            "guardrails": {"limits": {"max_tool_steps_per_turn": 5}},
            "features": {"models.download": False}, "config": {"update_channel": "beta"}}}))
        self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {
            "guardrails": {"tools": {"run_nmap": "ask"}}, "features": {"ai.byo": False},
            "config": {"diagnostics": "full"}}}))
        self.ok(self.root.put(f"/api/devices/{h}/{MACHINE_A}/layer", {"layer": {
            "policy": {"block": ["203.0.113.9"], "enforcement": "network"},
            "guardrails": {"tools": {"run_nmap": "deny"}, "note": "Kiosk."},
            "features": {"models.download": True}, "config": {"update_channel": "stable"}}}))
        self.ok(self.root.elevate())
        self.ok(self.root.put("/api/guardrails/switches", {"features": {"ctf": False}}))
        self.ok(self.root.put("/api/guardrails/editions/security", {"features": {"ai.local_server": False},
                                                                    "max_tier": "16b"}))
        for machine in (MACHINE_A, MACHINE_C):
            with self.subTest(machine=machine):
                console = self.ok(self.root.get(f"/api/devices/{h}/{machine}?fresh=1"))["effective"]
                device = self.device_view(h, machine)
                self.assertTrue(device["docs"]["config"]["ok"], device["docs"]["config"])   # our signature verifies
                self.assertEqual(console["policy"], device["policy"])
                self.assertEqual(console["guardrails"], device["guardrails"])
                for name, value in console["features"].items():
                    self.assertEqual(device["features"].get(name), value, name)
                self.assertEqual(console["config"]["update_channel"], device["entitlements"]["update_channel"])
                self.assertEqual(console["config"]["diagnostics"], device["entitlements"]["diagnostics"])
                self.assertEqual(console["license"]["max_tier"], device["entitlements"]["max_tier"])
        a = self.device_view(h, MACHINE_A)
        self.assertEqual(a["guardrails"]["tools"]["run_nmap"], "deny")
        self.assertTrue(a["features"]["models.download"])
        self.assertFalse(a["features"]["ctf"])
        self.assertFalse(a["features"]["ai.local_server"])
        self.assertEqual(a["entitlements"]["max_tier"], "16b")

    def test_the_rules_of_an_edition_agree_too(self):
        """An edition is a level of its own, between "all devices" and the group: what is set for
        the Free Edition holds on every Free licence and on no other."""
        self.init_config()
        free = self.issue(1)[0]["hash"]                              # "student" is the Free Edition
        top = self.issue(1, "enterprise")[0]["hash"]
        self.activate(free, MACHINE_A)
        self.activate(top, MACHINE_B)
        self.ok(self.root.put("/api/guardrails/layer", {"layer": {
            "policy": {"block": ["*.gov"]}, "guardrails": {"tools": {"run_nmap": "ask"}}}}))
        self.ok(self.root.elevate())
        self.ok(self.root.put("/api/guardrails/editions/student", {"layer": {
            "policy": {"mode": "allowlist", "allow": ["lab.example", "10.0.0.0/8"],
                       "note": "Free Edition: practice labs only."},
            "guardrails": {"tools": {"run_nmap": "deny", "manage_packages": "deny", "web_browser": "ask"},
                           "limits": {"max_tool_calls_per_session": 30}, "locks": {"audit_log": True},
                           "note": "Not included in the Free Edition."},
            "config": {"update_channel": "stable", "diagnostics": "errors"}}}))
        self.ok(self.root.put(f"/api/licenses/{free}/layer", {"layer": {
            "policy": {"allow": ["client.example"]},
            "guardrails": {"tools": {"manage_packages": "ask"}, "limits": {"max_tool_calls_per_session": 80}}}}))
        console = self.ok(self.root.get(f"/api/devices/{free}/{MACHINE_A}?fresh=1"))["effective"]
        device = self.device_view(free, MACHINE_A)
        self.assertTrue(device["docs"]["config"]["ok"], device["docs"]["config"])
        self.assertEqual(console["policy"], device["policy"])
        self.assertEqual(console["guardrails"], device["guardrails"])
        self.assertEqual(console["config"]["update_channel"], device["entitlements"]["update_channel"])
        self.assertEqual(console["config"]["diagnostics"], device["entitlements"]["diagnostics"])
        # what it comes to, and where each part comes from
        self.assertEqual(console["policy"]["mode"], "allowlist")
        self.assertEqual(console["policy_from"]["mode"], ["edition"])
        self.assertEqual(console["policy"]["allow"], ["lab.example", "10.0.0.0/8", "client.example"])
        self.assertEqual(console["policy_from"]["allow"]["lab.example"], ["edition"])
        self.assertEqual(console["policy_from"]["allow"]["client.example"], ["license"])
        self.assertEqual(console["policy_from"]["block"]["*.gov"], ["global"])
        self.assertEqual(console["policy_from"]["note"], ["edition"])
        self.assertEqual(console["guardrails"]["tools"], {"run_nmap": "deny", "manage_packages": "deny",
                                                          "web_browser": "ask"})
        self.assertEqual(console["guardrails_from"]["tools"]["run_nmap"], ["edition"])
        self.assertEqual(console["guardrails_from"]["tools"]["manage_packages"], ["edition"])   # the licence's
        self.assertEqual(console["guardrails"]["limits"], {"max_tool_calls_per_session": 30})    # "ask" is weaker
        self.assertEqual(console["guardrails_from"]["limits"], {"max_tool_calls_per_session": ["edition"]})
        self.assertEqual(console["guardrails_from"]["locks"], {"audit_log": ["edition"]})
        self.assertEqual(console["config_from"]["update_channel"], "edition")
        self.assertEqual(console["config_from"]["diagnostics"], "edition")
        self.assertEqual(sorted(console["layers"]["edition"]), ["config", "guardrails", "policy"])
        # the Ultimate Security Edition carries none of it
        other = self.ok(self.root.get(f"/api/devices/{top}/{MACHINE_B}?fresh=1"))["effective"]
        theirs = self.device_view(top, MACHINE_B)
        self.assertEqual(other["policy"], theirs["policy"])
        self.assertEqual(other["guardrails"], theirs["guardrails"])
        self.assertEqual(other["policy"]["mode"], "blocklist")
        self.assertEqual(other["policy"]["allow"], [])
        self.assertEqual(other["guardrails"]["tools"], {"run_nmap": "ask"})
        self.assertEqual(other["layers"]["edition"], {})
        # "would this be allowed" for an edition as a whole
        ask = lambda target, edition=None: self.ok(self.root.post(                         # noqa: E731
            "/api/guardrails/check", dict({"target": target}, **({"edition": edition} if edition else {}))))
        self.assertTrue(ask("other.example")["allowed"])                   # every device: only *.gov is blocked
        self.assertFalse(ask("other.example", "student")["allowed"])
        allowed = ask("https://lab.example/login", "student")
        self.assertEqual((allowed["allowed"], allowed["from"], allowed["mode"]), (True, ["edition"], "allowlist"))
        self.assertTrue(ask("other.example", "enterprise")["allowed"])
        self.assertEqual(ask("agency.gov", "student")["from"], ["global"])
        self.refused(self.root.post("/api/guardrails/check", {"target": "x.example", "edition": "platinum"}), 404)

    def test_a_suspended_licence_and_a_blocked_machine_agree_too(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        self.activate(h, MACHINE_A)
        self.activate(h, MACHINE_B)
        self.ok(self.root.post(f"/api/devices/{h}/{MACHINE_A}/state", {"action": "block", "reason": "lost"}))
        blocked = self.ok(self.root.get(f"/api/devices/{h}/{MACHINE_A}?fresh=1"))["effective"]
        device = self.device_view(h, MACHINE_A)
        self.assertTrue(blocked["license"]["device_blocked"])
        self.assertTrue(device["entitlements"]["device_blocked"])
        for name, value in blocked["features"].items():
            self.assertEqual(device["features"].get(name), value, name)
        self.assertFalse(blocked["features"]["ai.cloud"])
        free = self.ok(self.root.get(f"/api/devices/{h}/{MACHINE_B}"))["effective"]
        self.assertTrue(free["features"]["ai.cloud"])
        self.assertTrue(self.device_view(h, MACHINE_B)["features"]["ai.cloud"])


class EditionLevel(Case):
    """What an administrator sets for an edition: its name, what it includes and its own rules."""

    def signed(self) -> dict:
        return json.loads(self.db.read(self.m.PUBLIC)["config"]["payload"])

    def editions(self) -> dict:
        return {e["id"]: e for e in self.ok(self.root.get("/api/guardrails?fresh=1"))["editions"]}

    def parts_of(self, edition: str) -> list:
        """Which parts of an edition's own level the signed configuration holds."""
        entry = (self.signed().get("editions") or {}).get(edition) or {}
        return sorted(k for k in entry if k in layers.EDITION_PARTS)

    def test_the_rules_of_an_edition_are_signed_and_can_be_taken_back(self):
        self.init_config()
        had = self.editions()
        self.issue(2)
        h = self.issue(1, "security")[0]["hash"]
        self.activate(h, MACHINE_A)
        self.ok(self.root.elevate())
        rev = self.signed()["rev"]
        layer = {"policy": {"mode": "blocklist", "block": ["*.GOV", "*.gov"]},
                 "guardrails": {"tools": {"run_system_command": "ask"}}, "config": {"update_channel": "stable"}}
        self.ok(self.root.put("/api/guardrails/editions/student", {"layer": layer}))
        body = self.signed()
        self.assertEqual(body["rev"], rev + 1)
        self.assertEqual(body["editions"]["student"]["policy"], {"mode": "blocklist", "block": ["*.gov"]})
        self.assertEqual(body["editions"]["student"]["guardrails"], {"tools": {"run_system_command": "ask"}})
        self.assertEqual(body["editions"]["student"]["config"], {"update_channel": "stable"})
        rows = self.editions()
        self.assertEqual([e["id"] for e in rows.values()], ["student", "security", "enterprise"])   # by rank
        self.assertEqual(rows["student"]["parts"], ["config", "guardrails", "policy"])
        self.assertEqual(rows["student"]["layer"]["policy"]["block"], ["*.gov"])
        for name, licences, devices in (("student", 2, 0), ("security", 1, 1), ("enterprise", 0, 0)):
            self.assertEqual((rows[name]["licenses"] - had[name]["licenses"],
                              rows[name]["devices"] - had[name]["devices"]), (licences, devices), name)
        self.assertEqual(rows["enterprise"]["parts"], [])
        entry = self.app.audit.query(action="config.edition", limit=1)[0]
        self.assertEqual(entry["detail"]["before"], {})
        self.assertEqual(entry["detail"]["after"]["guardrails"], {"tools": {"run_system_command": "ask"}})
        # the same again changes nothing and is not signed a second time
        self.refused(self.root.put("/api/guardrails/editions/student", {"layer": layer}), 400, "empty")
        self.assertEqual(self.signed()["rev"], rev + 1)
        # one part taken back, then all of it: nothing stale stays in the signed configuration
        self.ok(self.root.put("/api/guardrails/editions/student", {"layer": {"policy": layer["policy"]}}))
        self.assertEqual(self.parts_of("student"), ["policy"])
        self.ok(self.root.put("/api/guardrails/editions/student", {"layer": {}}))
        self.assertEqual(self.parts_of("student"), [])
        self.assertEqual(self.editions()["student"]["parts"], [])

    def test_what_is_entered_for_an_edition_is_checked_first(self):
        self.init_config()
        self.ok(self.root.elevate())
        rev = self.signed()["rev"]
        bad = [{"layer": {"policy": {"mode": "everything"}}},
               {"layer": {"guardrails": {"tools": {"format_disk": "deny"}}}},
               {"layer": {"config": {"diagnostics": "everything"}}},
               {"layer": {"features": {"ai.cloud": False}}},        # what it includes is "features", not a rule
               {"layer": "strict"},
               {"label": "X"}, {"label": "x" * 41}, {"label": "<b>Free</b>"}, {"label": ""},
               {"label": "security edition"}]                       # another edition has this name
        for body in bad:
            with self.subTest(body=body):
                status, answer = self.root.put("/api/guardrails/editions/student", body)
                self.assertEqual(status, 400, answer)
        self.assertEqual(self.signed()["rev"], rev)
        self.refused(self.root.put("/api/guardrails/editions/platinum", {"layer": {}}), 404)

    def test_an_edition_can_be_given_another_name(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        self.ok(self.root.elevate())
        self.ok(self.root.put("/api/guardrails/editions/student", {"label": "  Starter   Edition "}))
        self.assertEqual(self.signed()["editions"]["student"]["label"], "Starter Edition")
        self.assertEqual(self.editions()["student"]["label"], "Starter Edition")
        row = next(r for r in self.ok(self.root.get("/api/licenses?fresh=1"))["licenses"] if r["hash"] == h)
        self.assertEqual((row["edition"], row["edition_label"]), ("student", "Starter Edition"))
        entry = self.app.audit.query(action="config.edition", limit=1)[0]
        self.assertEqual(entry["summary"], "Published signed changes to the Starter Edition")
        self.ok(self.root.put("/api/guardrails/editions/student", {"label": "Free Edition"}))   # its own name again
        self.assertEqual(self.editions()["student"]["label"], "Free Edition")

    def test_only_who_may_sign_changes_an_edition(self):
        self.init_config()
        rev = self.signed()["rev"]
        for role in ("helpdesk", "auditor", "policy_admin", "license_admin"):
            with self.subTest(role=role):
                client = self.admin(role)
                self.refused(client.put("/api/guardrails/editions/student",
                                        {"layer": {"policy": {"mode": "allowlist"}}}), 403)
        self.assertEqual(self.signed()["rev"], rev)
        self.assertEqual(self.parts_of("student"), [])


class Devices(Case):
    def test_devices_appear_with_what_they_reported_and_can_be_blocked_named_and_removed(self):
        self.init_config()
        h = self.issue(1, "security")[0]["hash"]
        self.activate(h, MACHINE_A, version="1.0.2")
        self.activate(h, MACHINE_B, presence=False)
        rows = {r["machine"]: r for r in self.ok(self.root.get("/api/devices?fresh=1"))["devices"] if r["hash"] == h}
        self.assertEqual(set(rows), {MACHINE_A, MACHINE_B})
        self.assertEqual((rows[MACHINE_A]["version"], rows[MACHINE_A]["checkin"]), ("1.0.2", "recent"))
        self.assertEqual(rows[MACHINE_B]["checkin"], "never")
        self.assertFalse(rows[MACHINE_A]["registered"])
        self.ok(self.root.patch(f"/api/devices/{h}/{MACHINE_A}", {"name": "Lab PC 7", "notes": "Room 204"}))
        self.ok(self.root.post(f"/api/devices/{h}/{MACHINE_A}/state", {"action": "block", "reason": "stolen"}))
        self.assertTrue(self.record(h)["devices"][MACHINE_A]["blocked"])
        got = self.ok(self.root.get(f"/api/devices/{h}/{MACHINE_A}?fresh=1"))
        self.assertEqual((got["device"]["name"], got["device"]["blocked"]), ("Lab PC 7", True))
        self.assertEqual(got["license"]["devices"], {"activated": 2, "active": 1, "blocked": 1})
        self.ok(self.root.post(f"/api/devices/{h}/{MACHINE_A}/state", {"action": "unblock"}))
        self.assertFalse(self.record(h)["devices"][MACHINE_A]["blocked"])
        self.ok(self.root.post(f"/api/devices/{h}/{MACHINE_B}/state", {"action": "remove"}))
        self.assertIsNone(self.db.read(f"{self.m.ACTIVATIONS}/{h}/{MACHINE_B}"))
        self.assertIsNone(self.db.read(f"{self.m.ROOT}/machines/{MACHINE_B}"))
        self.assertIsNotNone(self.db.read(f"{self.m.ACTIVATIONS}/{h}/{MACHINE_A}"))
        self.refused(self.root.get(f"/api/devices/{h}/{MACHINE_B}?fresh=1"), 404)
        self.refused(self.root.post(f"/api/devices/{h}/{MACHINE_C}/state", {"action": "block"}), 404)

    def test_a_remote_action_names_the_one_machine(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        self.activate(h, MACHINE_A)
        made = self.ok(self.root.post(f"/api/devices/{h}/{MACHINE_A}/action", {"type": "sync"}))
        action = self.record(h)["actions"][made["id"]]
        self.assertEqual((action["type"], action["machine"]), ("sync", MACHINE_A))
        self.refused(self.root.post(f"/api/devices/{h}/{MACHINE_A}/action", {"type": "wipe"}), 400)
        hub = self.m.hub()
        with mock.patch.object(hub, "_this_machine", lambda: MACHINE_A):
            self.assertEqual([a["id"] for a in hub._collect_actions(self.record(h))], [made["id"]])
        with mock.patch.object(hub, "_this_machine", lambda: MACHINE_B):
            self.assertEqual(hub._collect_actions(self.record(h)), [])

    def test_the_machines_over_the_limit_are_the_newest(self):
        self.init_config()
        h = self.issue(1, "student")[0]["hash"]                 # one device
        self.activate(h, MACHINE_A)
        time.sleep(0.01)
        self.activate(h, MACHINE_B)
        lic = self.ok(self.root.get(f"/api/licenses/{h}?fresh=1"))["license"]
        self.assertTrue(lic["over_limit"])
        self.assertEqual(self.ok(self.root.post("/api/licenses/enforce-devices", {"hash": h}))["blocked"], 1)
        devices = self.record(h)["devices"]
        self.assertTrue(devices[MACHINE_B]["blocked"])
        self.assertNotIn(MACHINE_A, devices)


class BeforeTheFirstConfig(Case):
    def test_signed_changes_wait_for_the_first_configuration(self):
        self.ok(self.root.elevate())
        self.refused(self.root.put("/api/guardrails/switches", {"kill": {"cloud": True}}), 409, "no_config")
        self.refused(self.root.put("/api/guardrails/editions/student", {"max_devices": 2}), 409, "no_config")
        self.ok(self.root.post("/api/settings/init"))
        public = self.db.read(self.m.PUBLIC)
        self.assertEqual(json.loads(public["config"]["payload"])["rev"], 1)
        self.assertEqual(json.loads(public["catalog"]["payload"])["models"], {})
        self.refused(self.root.post("/api/settings/init"), 400)             # a second "first" is refused
        self.ok(self.root.put("/api/guardrails/editions/student", {"max_devices": 2}))
        got = self.ok(self.root.get("/api/guardrails?fresh=1"))
        self.assertEqual(next(e for e in got["editions"] if e["id"] == "student")["max_devices"], 2)


class GlobalSettings(Case):
    def test_the_guardrails_of_every_device_and_the_signed_switches(self):
        fresh = self.browser()
        self.ok(fresh.login(self.root_email))
        self.refused(fresh.put("/api/guardrails/switches", {"kill": {"cloud": True}}), 403, "elevation_required")
        self.init_config()
        self.ok(self.root.elevate())
        public = self.db.read(self.m.PUBLIC)
        rev = json.loads(public["config"]["payload"])["rev"]
        revs = dict(public.get("rev") or {})
        self.ok(self.root.put("/api/guardrails/layer", {"layer": {
            "policy": {"mode": "blocklist", "block": ["*.gov", "*.mil"]},
            "guardrails": {"tools": {"run_system_command": "ask"}, "locks": {"guardrails_on": True}}}}))
        public = self.db.read(self.m.PUBLIC)
        self.assertEqual(public["policy"]["block"], ["*.gov", "*.mil"])
        self.assertEqual(public["guardrails"], {"tools": {"run_system_command": "ask"},
                                                "locks": {"guardrails_on": True}})
        # a polling device fetches the public data only when these counters move
        self.assertEqual(public["rev"]["guardrails"], (revs.get("guardrails") or 0) + 1)
        self.assertEqual(public["rev"]["policy"], (revs.get("policy") or 0) + 1)
        self.ok(self.root.put("/api/guardrails/switches", {"kill": {"cloud": True}, "min_version": "1.0",
                                                           "features": {"ai.byo": False}}))
        env = self.db.read(self.m.PUBLIC)["config"]
        body = json.loads(env["payload"])
        self.assertEqual(body["rev"], rev + 1)
        self.assertEqual(body["kill"], {"cloud": True})
        self.assertEqual(body["min_version"], "1.0")                  # text, not the number 1.0
        self.assertEqual(body["features"], {"ai": {"byo": False}})
        hub = self.m.hub()
        ok, why = hub.guard.verify_signature(hub.signed_message("config", env["payload"]),
                                             base64.b64decode(env["sig"]), self.keydir / "guard-public.pem")
        self.assertTrue(ok, why)
        got = self.ok(self.root.get("/api/guardrails?fresh=1"))
        self.assertEqual(got["signed"]["kill"], {"cloud": True, "byo": False, "downloads": False})
        self.assertEqual(got["signed"]["features"], {"ai.byo": False})
        self.ok(self.root.put("/api/guardrails/switches", {"kill": {"cloud": False}, "min_version": "",
                                                           "features": {"ai.byo": None}}))
        body = json.loads(self.db.read(self.m.PUBLIC)["config"]["payload"])
        self.assertNotIn("min_version", body)
        self.assertEqual(body.get("features") or {}, {"ai": {}} if "ai" in (body.get("features") or {}) else {})
        for bad in ({"min_version": "latest"}, {"kill": {"cloud": "yes"}}, {"features": {"nope": True}}, {}):
            status, _ = self.root.put("/api/guardrails/switches", bad)
            self.assertEqual(status, 400, bad)

    def test_a_server_without_the_signing_key_can_do_everything_but_sign(self):
        self.init_config()
        key = self.keydir / "guard-private.pem"
        hidden = self.keydir / "guard-private.pem.away"
        key.rename(hidden)
        try:
            self.assertFalse(self.backend.signing()["available"])
            self.ok(self.root.elevate())
            self.refused(self.root.put("/api/guardrails/switches", {"kill": {"cloud": True}}), 409, "no_signing_key")
            h = self.issue(1)[0]["hash"]                                   # licences are not signed
            self.ok(self.root.put(f"/api/licenses/{h}/layer", {"layer": {"policy": {"block": ["*.gov"]}}}))
            self.ok(self.root.put("/api/guardrails/layer", {"layer": {"policy": {"block": ["*.mil"]}}}))
        finally:
            hidden.rename(key)

    def test_notices(self):
        self.init_config()
        h = self.issue(1)[0]["hash"]
        made = self.ok(self.root.post("/api/notices", {"title": "Maintenance tonight", "severity": "warning",
                                                       "body": "The cloud is offline from 22:00 to 23:00.",
                                                       "days": 2, "editions": ["student", "security"]}))
        one = self.ok(self.root.post("/api/notices", {"title": "Your invoice", "body": "Attached.", "license": h}))
        public = self.db.read(self.m.PUBLIC)["notices"][made["id"]]
        self.assertEqual(public["audience"], {"editions": ["security", "student"]})
        self.assertIn(one["id"], self.record(h)["notices"])
        rows = self.ok(self.root.get("/api/notices?fresh=1"))["notices"]
        self.assertEqual({r["title"] for r in rows}, {"Maintenance tonight", "Your invoice"})
        self.refused(self.root.post("/api/notices", {"title": "", "body": "x"}), 400)
        self.refused(self.root.post("/api/notices", {"title": "t", "body": "b", "url": "http://plain.example"}), 400)
        self.refused(self.root.post("/api/notices", {"title": "t", "body": "b", "license": "f" * 32}), 404)
        self.ok(self.root.delete(f"/api/notices/{made['id']}"))
        self.ok(self.root.delete(f"/api/notices/{one['id']}?license={h}"))
        self.assertEqual(self.ok(self.root.get("/api/notices?fresh=1"))["notices"], [])

    def test_editions_go_by_their_names_not_their_ids(self):
        """Free Edition, Security Edition, Ultimate Security Edition: the ids (student, security,
        enterprise) are for commands and records and are never what a page or the log shows."""
        self.init_config()
        names = {"student": "Free Edition", "security": "Security Edition", "enterprise": "Ultimate Security Edition"}
        listed = self.ok(self.root.get("/api/licenses"))["editions"]
        self.assertEqual({e["id"]: e["label"] for e in listed}, names)
        self.assertEqual({e["id"]: e["label"] for e in self.ok(self.root.get("/api/guardrails"))["editions"]}, names)
        self.assertEqual({e["id"]: e["label"] for e in self.ok(self.root.get("/api/notices"))["editions"]}, names)
        # who may download a model, in words
        reach = self.app.backend.edition_reach
        self.assertEqual(reach("student"), "Every edition")
        self.assertEqual(reach("security"), "Security Edition and above")
        self.assertEqual(reach("enterprise"), "Ultimate Security Edition only")
        self.assertEqual(reach("no-such-edition"), "Every edition")
        # a licence, a notice and the activity log
        made = self.issue(1, "enterprise")[0]["hash"]
        row = next(r for r in self.ok(self.root.get("/api/licenses?fresh=1"))["licenses"] if r["hash"] == made)
        self.assertEqual((row["edition"], row["edition_label"]), ("enterprise", "Ultimate Security Edition"))
        entry = self.app.audit.query(action="license.issue", limit=1)[0]
        self.assertIn("Issued 1 Ultimate Security Edition licence(s)", entry["summary"])
        note = self.ok(self.root.post("/api/notices", {"title": "For two editions", "body": "Text.",
                                                       "editions": ["student", "enterprise"]}))
        shown = next(r for r in self.ok(self.root.get("/api/notices?fresh=1"))["notices"] if r["id"] == note["id"])
        self.assertEqual(sorted(shown["edition_labels"]), ["Free Edition", "Ultimate Security Edition"])
        self.assertEqual(sorted(shown["editions"]), ["enterprise", "student"])
        posted = self.app.audit.query(action="notice.post", limit=1)[0]["summary"]
        self.assertIn("Free Edition", posted)
        self.assertIn("Ultimate Security Edition", posted)
        self.ok(self.root.elevate())
        self.ok(self.root.put("/api/guardrails/editions/student", {"max_devices": 1}))
        changed = self.app.audit.query(action="config.edition", limit=1)[0]
        self.assertEqual(changed["summary"], "Published signed changes to the Free Edition")
        self.assertEqual(changed["target_label"], "Free Edition")
        for text in (entry["summary"], posted, changed["summary"], changed["target_label"]):
            self.assertNotRegex(text, r"(?i)\b(student|enterprise)\b")
        self.ok(self.root.delete(f"/api/notices/{note['id']}"))

    def test_the_overview_counts_what_is_there(self):
        self.init_config()
        made = [i["hash"] for i in self.issue(2, "security")]
        self.activate(made[0], MACHINE_A)
        self.ok(self.root.post(f"/api/licenses/{made[1]}/state", {"action": "suspend"}))
        got = self.ok(self.root.get("/api/overview?fresh=1"))
        self.assertGreaterEqual(got["licenses"]["total"], 2)
        self.assertGreaterEqual(got["licenses"]["by_state"].get("suspended", 0), 1)
        self.assertGreaterEqual(got["devices"]["total"], 1)
        self.assertGreaterEqual(got["devices"]["unregistered"], 1)
        self.assertEqual(got["service"]["mode"], "test")
        self.assertTrue(got["service"]["signing"]["available"])
        auditor = self.admin("auditor")
        seen = self.ok(auditor.get("/api/overview"))
        self.assertIn("activity", seen)


if __name__ == "__main__":
    unittest.main()
