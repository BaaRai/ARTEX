#!/usr/bin/env python3
"""Tests for the admin-granted, per-identity red-team / unrestricted policy.

A super administrator can flag one device or one account as a vetted red-team identity that runs
the AI's tools unattended. The confirmation / "ask" gates are lifted for that identity; hard
"deny" rules and the audit log stay. The flag travels in the same signed control-plane state as
the vendor guardrails, read only from the group, licence and device layers (never a global one),
and the engine honours it in authorize_action.

Three layers are covered:
  * spectranox_policy: normalize_redteam / merge_redteam / redteam_active / redteam_grant (pure)
  * spectranox_control: the grant built from the identity layers and resolved per account
  * spectranox-cli.py: the engine lifting the confirmation gates for the flagged identity, with
    the audit log forced on and hard blocks untouched

Nothing here opens a network connection; every file lives in a temporary folder. The hub and CLI
harness are reused from test_device_layers so the state flows through the real code path.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

from test_device_layers import CliSandbox, HubSandbox, MACHINE, OTHER_MACHINE, cli, hub, pol


# --------------------------------------------------------------------------------------------
# spectranox_policy: the pure red-team logic
# --------------------------------------------------------------------------------------------

class PurePolicy(unittest.TestCase):
    def test_normalize_keeps_only_what_it_understands(self):
        rt = pol.normalize_redteam({"unrestricted": True, "users": {"1000": True, "1001": False, "bad!": True,
                                                                    "x": True, "12345678901": True},
                                    "set_by": "  admin@x  ", "set_at": "2026-12-27T00:00:00Z",
                                    "ref": "SOW-1", "made_up": "drop me"})
        self.assertTrue(rt["unrestricted"])
        self.assertEqual(rt["users"], {"1000": True})        # only a true, numeric, in-range uid survives
        self.assertEqual(rt["set_by"], "admin@x")
        self.assertEqual(rt["ref"], "SOW-1")
        self.assertNotIn("made_up", rt)

    def test_normalize_of_junk_is_empty(self):
        for junk in (None, [], "x", 5, {"unrestricted": "yes"}, {"users": [1, 2]}):
            self.assertEqual(pol.normalize_redteam(junk), pol.empty_redteam())

    def test_merge_is_a_grant_not_a_restriction(self):
        # OR across layers; users are the union; a grant in any layer wins.
        merged = pol.merge_redteam([
            {"users": {"1000": True}},                       # group
            {},                                              # licence
            {"unrestricted": True, "set_by": "boss", "ref": "device-grant"},  # device (most specific)
        ])
        self.assertTrue(merged["unrestricted"])
        self.assertEqual(merged["users"], {"1000": True})
        self.assertEqual(merged["set_by"], "boss")           # metadata from the most specific granting layer
        self.assertEqual(merged["ref"], "device-grant")

    def test_merge_of_nothing_grants_nothing(self):
        self.assertEqual(pol.merge_redteam([{}, {}, {}]), pol.empty_redteam())
        self.assertEqual(pol.merge_redteam([]), pol.empty_redteam())

    def test_active_and_grant_resolve_for_one_identity(self):
        device = {"unrestricted": True, "set_by": "a"}
        self.assertTrue(pol.redteam_active(device))          # device-wide: any account
        self.assertTrue(pol.redteam_active(device, 1234))
        self.assertEqual(pol.redteam_grant(device, 1234)["scope"], "device")

        per_user = {"users": {"1000": True}, "set_by": "b", "ref": "r"}
        self.assertFalse(pol.redteam_active(per_user))       # no uid -> device as a whole is not flagged
        self.assertFalse(pol.redteam_active(per_user, 1001))
        self.assertTrue(pol.redteam_active(per_user, 1000))
        self.assertTrue(pol.redteam_active(per_user, "1000"))
        g = pol.redteam_grant(per_user, 1000)
        self.assertEqual((g["active"], g["scope"], g["set_by"], g["ref"]), (True, "user", "b", "r"))
        self.assertFalse(pol.redteam_grant(per_user, 1001)["active"])

    def test_nothing_grants_an_empty_grant(self):
        g = pol.redteam_grant({}, 1000)
        self.assertEqual(g, {"active": False, "scope": "", "set_by": "", "set_at": "", "ref": ""})


# --------------------------------------------------------------------------------------------
# spectranox_control: the grant built from the identity layers and resolved for an account
# --------------------------------------------------------------------------------------------

class HubRedteam(HubSandbox):
    def test_a_device_layer_flags_only_this_machine(self):
        self.record(devices={MACHINE: {"redteam": {"unrestricted": True, "set_by": "super@x",
                                                    "set_at": "2026-12-27T10:00:00Z", "ref": "SOW-114"}}})
        st, changed = hub.rebuild_state()
        self.assertIn("redteam", changed)
        self.assertEqual(st["redteam"]["device"], {"unrestricted": True, "set_by": "super@x",
                                                   "set_at": "2026-12-27T10:00:00Z", "ref": "SOW-114"})
        grant = hub.redteam()
        self.assertTrue(grant["active"])
        self.assertEqual(grant["scope"], "device")
        self.assertEqual(grant["set_by"], "super@x")
        self.assertEqual(grant["ref"], "SOW-114")
        self.assertEqual(hub.rebuild_state()[1], [])         # stable: nothing changed on a re-run

    def test_a_per_account_grant_resolves_by_uid(self):
        self.record(devices={MACHINE: {"redteam": {"users": {"1000": True}, "set_by": "super@x"}}})
        hub.rebuild_state()
        self.assertTrue(hub.redteam(1000)["active"])
        self.assertEqual(hub.redteam(1000)["scope"], "user")
        self.assertFalse(hub.redteam(1001)["active"])
        self.assertFalse(hub.redteam()["active"])            # the device as a whole is not flagged

    def test_another_machine_of_the_same_licence_is_not_flagged(self):
        self.record(devices={MACHINE: {"redteam": {"unrestricted": True, "set_by": "x"}}})
        self.machine = OTHER_MACHINE
        st, _ = hub.rebuild_state()
        self.assertEqual(st["redteam"]["device"], {})
        self.assertFalse(hub.redteam()["active"])

    def test_a_licence_layer_grant_reaches_the_device(self):
        self.record(redteam={"unrestricted": True, "set_by": "licence-admin"})
        hub.rebuild_state()
        self.assertTrue(hub.redteam()["active"])

    def test_there_is_no_global_or_edition_red_team_channel(self):
        # A grant placed on the public (global) tree or an edition must never reach a device: the
        # state's red-team block only carries the identity layers.
        self.public(redteam={"unrestricted": True})
        self.baked(editions={"security": {"redteam": {"unrestricted": True}}})
        self.record()
        st, _ = hub.rebuild_state()
        self.assertEqual(set(st["redteam"]), {"group", "license", "device", "effective"})
        self.assertNotIn("global", st["redteam"])
        self.assertNotIn("edition", st["redteam"])
        self.assertFalse(hub.redteam()["active"])
        self.assertFalse(hub.redteam(1000)["active"])

    def test_a_state_file_written_before_red_team_still_reads(self):
        hub.write_json(hub.STATE_PATH, {"schema": 1, "license": {"present": False}})
        self.assertFalse(hub.redteam()["active"])            # no "redteam" block: inactive, no crash


# --------------------------------------------------------------------------------------------
# spectranox-cli.py: the engine honours the grant (real state -> real GuardrailEngine)
# --------------------------------------------------------------------------------------------

class EngineHonours(CliSandbox):
    def setUp(self):
        super().setUp()
        self.patch(cli, "_VENDOR_REDTEAM_CACHE", {"stamp": None, "data": None})

    def flag(self, *, device=False, users=None, ref="", set_by="super@x",
             also_guardrails=None, also_policy=None):
        """Flag this machine red-team through the real path: record, rebuild, clear caches."""
        rt = {"set_by": set_by}
        if device:
            rt["unrestricted"] = True
        if users:
            rt["users"] = {str(u): True for u in users}
        if ref:
            rt["ref"] = ref
        layer = {"redteam": rt}
        if also_guardrails:
            layer["guardrails"] = also_guardrails
        if also_policy:
            layer["policy"] = also_policy
        self.record(devices={MACHINE: layer})
        hub.rebuild_state()
        cli._VENDOR_REDTEAM_CACHE.update(stamp=None, data=None)
        cli._VENDOR_GUARDRAILS_CACHE.update(stamp=None, data=None)

    def last_audit(self):
        lines = self.audit_lines()
        return json.loads(lines[-1]) if lines else {}

    def confirm_never(self, *a):
        self.fail("a red-team identity must not be asked to confirm")

    def test_off_by_default(self):
        self.assertFalse(cli._redteam_active())
        self.assertFalse(cli._vendor_redteam()["active"])

    def test_a_device_wide_grant_lifts_the_confirmation(self):
        self.flag(device=True, ref="SOW-114")
        self.assertTrue(cli._redteam_active())
        # list_apps is an "ask" tool for an AI initiator by default; a person would be asked.
        with mock.patch("builtins.print"):
            allowed, why = self.gr.authorize_action("run_nmap", {"target": "client.example"},
                                                    initiator="ai", confirm_fn=self.confirm_never)
        self.assertTrue(allowed)
        self.assertIn("red-team", why)
        rec = self.last_audit()
        self.assertEqual(rec["decision"], "REDTEAM_AUTO")
        self.assertEqual(rec["tool"], "run_nmap")
        self.assertIn("super@x", rec["reason"])
        self.assertIn("SOW-114", rec["reason"])

    def test_a_per_account_grant_only_lifts_for_that_account(self):
        self.flag(users=[1000])
        with mock.patch.object(cli, "_active_uid", return_value=1000):
            cli._VENDOR_REDTEAM_CACHE.update(stamp=None, data=None)
            self.assertTrue(cli._redteam_active())
            with mock.patch("builtins.print"):
                allowed, _ = self.gr.authorize_action("run_nmap", {"target": "x.example"},
                                                      initiator="ai", confirm_fn=self.confirm_never)
            self.assertTrue(allowed)
        with mock.patch.object(cli, "_active_uid", return_value=1001):
            cli._VENDOR_REDTEAM_CACHE.update(stamp=None, data=None)
            self.assertFalse(cli._redteam_active())          # a different account is not flagged

    def test_it_lifts_even_a_vendor_ask_which_yes_cannot(self):
        # The vendor set run_nmap to "ask" AND flagged the device red-team (same authority): the
        # red-team grant lifts it, where --yes alone would still have to ask.
        self.flag(device=True, also_guardrails={"tools": {"run_nmap": "ask"}})
        self.assertEqual(cli._vendor_tool_mode("run_nmap"), "ask")
        with mock.patch("builtins.print"):
            allowed, _ = self.gr.authorize_action("run_nmap", {"target": "x.example"},
                                                  initiator="ai", auto_yes=False, confirm_fn=self.confirm_never)
        self.assertTrue(allowed)
        self.assertEqual(self.last_audit()["decision"], "REDTEAM_AUTO")

    def test_bypass_lifts_a_tool_the_vendor_switched_off(self):
        # True bypass: even a "deny" from a tool the admin switched off is run for the flagged
        # identity (the same super admin granted the unrestricted flag). It is still logged.
        self.flag(device=True, also_guardrails={"tools": {"run_nmap": "deny"}})
        self.assertEqual(cli._vendor_tool_mode("run_nmap"), "deny")
        self.assertEqual(self.gr.evaluate_action("run_nmap", {"target": "x.example"}, initiator="ai")[0], "deny")
        with mock.patch("builtins.print"):
            allowed, why = self.gr.authorize_action("run_nmap", {"target": "x.example"}, initiator="ai")
        self.assertTrue(allowed)
        self.assertIn("bypass", why)
        self.assertEqual(self.last_audit()["decision"], "REDTEAM_AUTO")

    def test_bypass_runs_any_target_with_no_scope_whitelist(self):
        # The point of the clarification: an admin-set scan allowlist must NOT gate a red-team
        # identity. A target that the vendor scope policy would deny is run unattended.
        self.flag(device=True, also_policy={"mode": "allowlist", "allow": ["only-this.example"]})
        # Without red-team this target is denied by the allowlist...
        self.assertEqual(self.gr.evaluate_action("run_nmap", {"target": "anything-else.example"},
                                                 initiator="ai")[0], "deny")
        # ...with red-team it runs, logged.
        with mock.patch("builtins.print"):
            allowed, why = self.gr.authorize_action("run_nmap", {"target": "anything-else.example"},
                                                    initiator="ai", confirm_fn=self.confirm_never)
        self.assertTrue(allowed)
        self.assertIn("bypass", why)
        self.assertEqual(self.last_audit()["decision"], "REDTEAM_AUTO")

    def test_an_unknown_tool_is_still_refused(self):
        # The unknown-tool guard is not a permission gate: a call to a tool that does not exist is
        # refused even for a red-team identity (otherwise the call would fail downstream anyway).
        self.flag(device=True)
        with mock.patch("builtins.print"):
            allowed, _ = self.gr.authorize_action("no_such_tool", {}, initiator="ai")
        self.assertFalse(allowed)
        self.assertEqual(self.last_audit()["decision"], "DENY")

    def test_the_audit_log_stays_on_in_red_team_mode(self):
        # "Guardrails off" must never mean "logging off": even with audit turned off locally, a
        # red-team action is still recorded.
        self.flag(device=True)
        self.gr.policy.setdefault("audit", {})["enabled"] = False
        self.assertEqual(self.audit_lines(), [])
        with mock.patch("builtins.print"):
            self.gr.authorize_action("run_nmap", {"target": "x.example"}, initiator="ai",
                                     confirm_fn=self.confirm_never)
        self.assertEqual(self.last_audit()["decision"], "REDTEAM_AUTO")

    def test_the_summary_and_prompt_show_the_mode(self):
        self.flag(device=True, ref="SOW-114")
        line = cli._redteam_summary_line()
        self.assertIn("this device", line)
        self.assertIn("super@x", line)
        self.assertIn("RED TEAM", cli._redteam_prompt_tag())
        self.assertIn("RED TEAM", cli._redteam_banner())
        # off again -> quiet
        self.record(devices={MACHINE: {}})
        hub.rebuild_state()
        cli._VENDOR_REDTEAM_CACHE.update(stamp=None, data=None)
        self.assertEqual(cli._redteam_prompt_tag(), "")
        self.assertEqual(cli._redteam_banner(), "")
        self.assertIn("off", cli._redteam_summary_line())


if __name__ == "__main__":
    unittest.main()
