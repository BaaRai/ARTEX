#!/usr/bin/env python3
"""Admin Center: the per-identity red-team / unrestricted grant.

A super administrator flags one device or one account as a vetted red-team identity. The grant
travels in the same signed layers as the guardrails, but only on the identity-scoped layers
(group, licence, device) — never the global or edition layer — so it can never be an all-devices
switch. It is gated to the super administrator with a fresh password confirmation, it is written
into the audit log with who set it, and it surfaces in the "result for this device".

Covers the backend helpers (layers.clean_redteam / clean_layer / read_layer / effective) and the
API, including the role and elevation gate.
"""
from __future__ import annotations

from harness import MACHINE_A, MACHINE_B, PASSWORD, Case, layers
from acenter.layers import LayerError


class RedteamLayers(Case):
    def test_clean_redteam_validates_and_stamps(self):
        out = layers.clean_redteam(self.backend, {"unrestricted": True, "ref": "SOW-114"},
                                   actor="super@x", now="2026-12-27T10:00:00Z")
        self.assertEqual(out, {"unrestricted": True, "ref": "SOW-114",
                               "set_by": "super@x", "set_at": "2026-12-27T10:00:00Z"})

    def test_clean_redteam_per_account(self):
        out = layers.clean_redteam(self.backend, {"users": {"1000": True, "1001": False}}, actor="a", now="t")
        self.assertEqual(out["users"], {"1000": True})       # only the "on" account is kept

    def test_clean_redteam_rejects_bad_input(self):
        for bad in ({"users": {"not-a-uid": True}}, {"users": {"1000": "yes"}}, {"unrestricted": "on"}):
            with self.assertRaises(LayerError):
                layers.clean_redteam(self.backend, bad, actor="a", now="t")
        long_ref = "x" * (self.backend.mod.policy_module().REDTEAM_REF_MAX + 1)
        with self.assertRaises(LayerError):
            layers.clean_redteam(self.backend, {"unrestricted": True, "ref": long_ref}, actor="a", now="t")

    def test_clean_redteam_empty_grant_is_cleared(self):
        self.assertEqual(layers.clean_redteam(self.backend, {}, actor="a", now="t"), {})
        self.assertEqual(layers.clean_redteam(self.backend, {"unrestricted": False, "users": {}}, actor="a"), {})

    def test_clean_layer_accepts_redteam_on_identity_layers_only(self):
        body = {"redteam": {"unrestricted": True}}
        out = layers.clean_layer(self.backend, body, actor="a", now="t")      # device/licence/group default
        self.assertEqual(out["redteam"]["unrestricted"], True)
        # the global and edition routes pass their own parts without "redteam"
        with self.assertRaises(LayerError):
            layers.clean_layer(self.backend, body, parts=("policy", "guardrails"), actor="a")

    def test_read_layer_surfaces_a_stored_grant(self):
        node = {"redteam": {"unrestricted": True, "users": {"1000": True}, "set_by": "x", "set_at": "t", "ref": "r"}}
        read = layers.read_layer(self.backend, node)
        self.assertEqual(read["redteam"]["unrestricted"], True)
        self.assertEqual(read["redteam"]["users"], {"1000": True})
        self.assertEqual(layers.read_layer(self.backend, {"redteam": {"unrestricted": False, "users": {}}}), {})


class RedteamApi(Case):
    def setUp(self):
        self.init_config()
        self.h = self.issue(1, "security")[0]["hash"]
        self.activate(self.h, MACHINE_A)
        self.dev = f"/api/devices/{self.h}/{MACHINE_A}/layer"

    def test_a_super_admin_must_confirm_the_password_first(self):
        # A super admin who has not confirmed their password recently is refused until they do.
        su = self.admin("super_admin")                       # logged in, not elevated
        self.refused(su.put(self.dev, {"layer": {"redteam": {"unrestricted": True}}}),
                     403, "elevation_required")
        self.ok(su.elevate())
        self.ok(su.put(self.dev, {"layer": {"redteam": {"unrestricted": True}}}))

    def test_a_super_admin_can_flag_a_device_and_it_is_audited(self):
        self.ok(self.root.elevate())
        eff = self.ok(self.root.put(self.dev, {"layer": {"redteam": {"unrestricted": True, "ref": "SOW-114"}}}))["effective"]
        self.assertTrue(eff["redteam"]["unrestricted"])
        self.assertEqual(eff["redteam_from"]["unrestricted"], ["device"])
        self.assertEqual(eff["redteam"]["ref"], "SOW-114")
        self.assertEqual(eff["redteam"]["set_by"], self.root_email)
        self.assertTrue(eff["redteam"]["set_at"])
        entry = self.app.audit.query(action="device.guardrails", limit=1)[0]
        self.assertEqual(entry["detail"]["after"]["redteam"]["set_by"], self.root_email)
        self.assertEqual(entry["detail"]["after"]["redteam"]["ref"], "SOW-114")

    def test_a_per_account_grant_shows_the_account(self):
        self.ok(self.root.elevate())
        eff = self.ok(self.root.put(self.dev, {"layer": {"redteam": {"users": {"1000": True}}}}))["effective"]
        self.assertFalse(eff["redteam"]["unrestricted"])
        self.assertEqual(eff["redteam"]["users"], {"1000": True})
        self.assertEqual(eff["redteam_from"]["users"]["1000"], ["device"])

    def test_a_licence_grant_reaches_the_device_result(self):
        self.ok(self.root.elevate())
        self.ok(self.root.put(f"/api/licenses/{self.h}/layer", {"layer": {"redteam": {"unrestricted": True}}}))
        eff = self.ok(self.root.get(f"/api/devices/{self.h}/{MACHINE_A}?fresh=1"))["effective"]
        self.assertTrue(eff["redteam"]["unrestricted"])
        self.assertEqual(eff["redteam_from"]["unrestricted"], ["license"])

    def test_clearing_the_grant_removes_it(self):
        self.ok(self.root.elevate())
        self.ok(self.root.put(self.dev, {"layer": {"redteam": {"unrestricted": True}}}))
        eff = self.ok(self.root.put(self.dev, {"layer": {}}))["effective"]
        self.assertFalse(eff["redteam"]["unrestricted"])
        self.assertEqual(eff["redteam"]["users"], {})

    def test_a_policy_admin_cannot_set_red_team(self):
        pa = self.admin("policy_admin")
        self.ok(pa.elevate())
        # A policy admin may set an ordinary guardrail restriction...
        self.ok(pa.put(self.dev, {"layer": {"guardrails": {"tools": {"run_nmap": "deny"}}}}))
        # ...but not the red-team loosening, even elevated: that is super-admin only.
        self.refused(pa.put(self.dev, {"layer": {"redteam": {"unrestricted": True}}}), 403, "forbidden")

    def test_red_team_cannot_be_set_globally(self):
        self.ok(self.root.elevate())
        self.refused(self.root.put("/api/guardrails/layer", {"layer": {"redteam": {"unrestricted": True}}}), 400)
        # another machine of the same licence is not flagged by a device grant
        self.activate(self.h, MACHINE_B)
        self.ok(self.root.put(self.dev, {"layer": {"redteam": {"unrestricted": True}}}))
        other = self.ok(self.root.get(f"/api/devices/{self.h}/{MACHINE_B}?fresh=1"))["effective"]
        self.assertFalse(other["redteam"]["unrestricted"])
