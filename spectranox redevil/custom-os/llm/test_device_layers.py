#!/usr/bin/env python3
"""Tests for the settings layers a vendor can put on a machine, and how the machine applies them.

Five layers, from the widest to the most specific: every device (global), the edition, the
license's group, the license, and one machine. They carry the scan policy, the AI guardrails,
feature switches and configuration. The admin center writes them; these tests cover the device
side:

  * spectranox_policy.merge_policies / normalize_guardrails / merge_guardrails (pure logic)
  * spectranox_control: reading the layers out of the license record and the public tree
  * spectranox-cli.py: the vendor guardrails as a ceiling over the local guardrail settings

Nothing here opens a network connection; every file lives in a temporary folder.
"""

from __future__ import annotations

import atexit
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent

# The runtime modules read their folders from the environment when they are first loaded. Give
# them a private tree for that moment; every test patches the path constants again.
_ROOT = tempfile.mkdtemp(prefix="spx-layers-")
atexit.register(shutil.rmtree, _ROOT, True)
_ENV_DIRS = {
    "SPECTRANOX_GUARD_ETC": "guard-etc", "SPECTRANOX_GUARD_VAR": "guard-var",
    "SPECTRANOX_GUARD_RUN": "guard-run", "SPECTRANOX_CONTROL_ETC": "control-etc",
    "SPECTRANOX_CONTROL_LIB": "control-lib", "SPECTRANOX_CONTROL_VAR": "control-var",
    "SPECTRANOX_CONTROL_RUN": "control-run",
}
CLI_NAME = "spectranox_cli_under_control_test"


def _load(name: str, filename: str | None = None):
    """Load a module by path once; runtime modules are shared through sys.modules by their name."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, HERE / (filename or name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


_saved_env = {k: os.environ.get(k) for k in _ENV_DIRS}
try:
    for _key, _sub in _ENV_DIRS.items():
        os.environ[_key] = os.path.join(_ROOT, _sub)
    guard = _load("spectranox_guard")
    hub = _load("spectranox_control")
    pol = _load("spectranox_policy")
    for _name in ("spectranox_ai_settings", "spectranox_ai_providers", "spectranox_kali_tools",
                  "spectranox_os_actions"):
        _load(_name)
    cli = _load(CLI_NAME, "spectranox-cli.py")
finally:
    for _key, _value in _saved_env.items():
        if _value is None:
            os.environ.pop(_key, None)
        else:
            os.environ[_key] = _value

KH = "0123456789abcdef0123456789abcdef"
MACHINE = "a1b2c3d4e5f6a1b2c3d4e5f6"
OTHER_MACHINE = "ffffffffffffffffffffffff"


# --------------------------------------------------------------------------------------------
# Pure logic: scan policy layers
# --------------------------------------------------------------------------------------------

class PolicyLayers(unittest.TestCase):
    def test_two_layers_give_exactly_what_merge_policy_gives(self):
        g = {"mode": "blocklist", "block": ["*.gov"], "note": "global note"}
        lic = {"mode": "allowlist", "allow": ["client.example"], "report_violations": True}
        self.assertEqual(pol.merge_policies((g, lic)), pol.merge_policy(g, lic))
        self.assertEqual(pol.merge_policies((g, lic), edition_mode="allowlist"),
                         pol.merge_policy(g, lic, edition_mode="allowlist"))

    def test_four_layers_are_unions_with_the_strictest_mode(self):
        eff = pol.merge_policies([
            {"block": ["*.gov"]},                                       # every device
            {"mode": "allowlist", "allow": ["lab.example"]},            # the license's group
            {"allow": ["client.example"], "enforcement": "tools"},      # the license
            {"allow": ["203.0.113.7"], "block": ["=admin.client.example"], "enforcement": "network",
             "report_violations": True},                                # this machine
        ])
        self.assertEqual(eff["mode"], "allowlist")
        self.assertEqual(eff["allow"], ["lab.example", "client.example", "203.0.113.7"])
        self.assertEqual(eff["block"], ["*.gov", "=admin.client.example"])
        self.assertEqual(eff["enforcement"], "network")
        self.assertTrue(eff["report_violations"])

    def test_a_narrower_layer_cannot_lift_a_block_or_a_mode(self):
        eff = pol.merge_policies([{"mode": "allowlist", "allow": ["client.example"], "block": ["evil.example"]},
                                  {}, {}, {"mode": "open", "allow": ["evil.example"]}])
        self.assertEqual(eff["mode"], "allowlist")
        self.assertFalse(pol.check_target("evil.example", eff).allowed)
        self.assertTrue(pol.check_target("client.example", eff).allowed)
        self.assertFalse(pol.check_target("other.example", eff).allowed)

    def test_a_device_block_holds_on_that_device_only(self):
        base = [{"mode": "open"}, {}, {}]
        with_block = pol.merge_policies(base + [{"block": ["target.example"]}])
        without = pol.merge_policies(base + [{}])
        self.assertFalse(pol.check_target("target.example", with_block).allowed)
        self.assertEqual(with_block["mode"], "blocklist")
        self.assertTrue(pol.check_target("target.example", without).allowed)

    def test_the_note_of_the_most_specific_layer_wins(self):
        layers = [{"note": "global"}, {"note": "group"}, {"note": "  "}, {}]
        self.assertEqual(pol.merge_policies(layers)["note"], "group")
        layers[3] = {"note": "this machine"}
        self.assertEqual(pol.merge_policies(layers)["note"], "this machine")

    def test_allow_private_is_off_when_any_layer_says_so_and_bad_layers_count_as_empty(self):
        eff = pol.merge_policies([{}, None, "nonsense", {"allow_private": False}])
        self.assertFalse(eff["allow_private"])
        self.assertEqual(pol.merge_policies(None)["mode"], "open")
        self.assertEqual(pol.merge_policies([])["mode"], "open")

    def test_invalid_rules_of_every_layer_are_listed(self):
        eff = pol.merge_policies([{"block": ["not a rule !!"]}, {}, {}, {"allow": ["also bad ??"]}])
        self.assertEqual(eff["invalid"], ["not a rule !!", "also bad ??"])


# --------------------------------------------------------------------------------------------
# Pure logic: the vendor's AI guardrails
# --------------------------------------------------------------------------------------------

class GuardrailLayers(unittest.TestCase):
    def test_a_layer_is_reduced_to_what_is_understood(self):
        clean = pol.normalize_guardrails({
            "tools": {"run_nmap": "DENY", "open_app": " ask ", "list_apps": "allow", "Bad Name": "deny",
                      "read_path": "explode", "x": "deny", 7: "deny"},
            "limits": {"max_tool_calls_per_session": 25, "max_tool_steps_per_turn": 0, "unknown": 5},
            "locks": {"guardrails_on": True, "offensive_filter": "yes", "audit_log": False, "made_up": True},
            "note": "  Lab machines only.  ", "extra": {"anything": 1}})
        self.assertEqual(clean["tools"], {"open_app": "ask", "run_nmap": "deny"})
        self.assertEqual(clean["limits"], {"max_tool_calls_per_session": 25})
        self.assertEqual(clean["locks"], {"guardrails_on": True})
        self.assertEqual(clean["note"], "Lab machines only.")
        self.assertEqual(set(clean), {"tools", "limits", "locks", "note"})

    def test_values_that_are_not_whole_numbers_in_range_are_dropped(self):
        for bad in (True, "20", 2.5, -1, 0, 10001, None, [3]):
            with self.subTest(value=bad):
                self.assertEqual(pol.normalize_guardrails({"limits": {"max_tool_calls_per_session": bad}})["limits"], {})
        self.assertEqual(pol.normalize_guardrails({"limits": {"max_tool_calls_per_session": 30.0}})["limits"],
                         {"max_tool_calls_per_session": 30})

    def test_anything_that_is_not_an_object_is_an_empty_layer(self):
        for raw in (None, "deny", 5, ["run_nmap"], {"tools": ["run_nmap"], "limits": 5, "locks": "all", "note": 9}):
            with self.subTest(raw=raw):
                self.assertEqual(pol.normalize_guardrails(raw), pol.empty_guardrails())

    def test_the_note_is_cut_and_the_number_of_tools_is_bounded(self):
        clean = pol.normalize_guardrails({"note": "n" * 2000,
                                          "tools": {f"tool_{i:04d}": "deny" for i in range(500)}})
        self.assertEqual(len(clean["note"]), pol.GUARDRAIL_NOTE_MAX)
        self.assertEqual(len(clean["tools"]), pol.GUARDRAIL_MAX_TOOLS)

    def test_every_layer_applies_and_the_strictest_wins(self):
        eff = pol.merge_guardrails([
            {"tools": {"run_system_command": "ask", "manage_packages": "deny"},
             "limits": {"max_tool_calls_per_session": 60}, "locks": {"audit_log": True}, "note": "global"},
            {"tools": {"run_system_command": "deny"}, "limits": {"max_tool_calls_per_session": 80}},
            {"tools": {"manage_packages": "ask", "open_app": "ask"}, "limits": {"max_tool_steps_per_turn": 4}},
            {"limits": {"max_tool_calls_per_session": 20}, "locks": {"guardrails_on": True}, "note": "device"},
        ])
        self.assertEqual(eff["tools"], {"run_system_command": "deny", "manage_packages": "deny", "open_app": "ask"})
        self.assertEqual(eff["limits"], {"max_tool_calls_per_session": 20, "max_tool_steps_per_turn": 4})
        self.assertEqual(eff["locks"], {"audit_log": True, "guardrails_on": True})
        self.assertEqual(eff["note"], "device")
        self.assertTrue(eff["active"])

    def test_no_layers_restrict_nothing(self):
        for layers in (None, [], [{}, {}, {}, {}], [{"note": "only a note"}]):
            with self.subTest(layers=layers):
                eff = pol.merge_guardrails(layers)
                self.assertFalse(eff["active"])
                self.assertEqual(eff["tools"], {})

    def test_a_narrower_layer_cannot_loosen_a_wider_one(self):
        eff = pol.merge_guardrails([{"tools": {"run_nmap": "deny"}, "limits": {"max_tool_calls_per_session": 5}},
                                    {}, {}, {"tools": {"run_nmap": "allow"},
                                             "limits": {"max_tool_calls_per_session": 9000},
                                             "locks": {"guardrails_on": False}}])
        self.assertEqual(eff["tools"], {"run_nmap": "deny"})
        self.assertEqual(eff["limits"], {"max_tool_calls_per_session": 5})


# --------------------------------------------------------------------------------------------
# The control hub: layers out of the license record
# --------------------------------------------------------------------------------------------

class HubSandbox(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="spx-layers-hub-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for sub in ("control", "settings", "models", "run", "etc", "lib", "guard"):
            (self.root / sub).mkdir()
        sp = hub._SPath
        consts = {
            "ETC_DIR": "etc", "LIB_DIR": "lib", "CONTROL_DIR": "control", "SETTINGS_DIR": "settings",
            "MODELS_STATE_DIR": "models", "RUN_DIR": "run", "BAKED_CONFIG_PATH": "lib/control.json",
            "PUBLIC_CACHE": "control/public.json", "LICENSE_CACHE": "control/license.json",
            "STATE_PATH": "control/state.json", "REVS_PATH": "control/revs.json",
            "READ_PATH": "control/notices-read.json", "ACTIONS_DONE_PATH": "control/actions-done.json",
            "ERRORS_RATE_PATH": "control/errors-rate.json", "STATUS_PATH": "run/status.json",
            "SOCKET_PATH": "run/control.sock", "AI_SETTINGS_PATH": "settings/ai.json",
            "SECRETS_PATH": "settings/secrets.json",
        }
        for name, rel in consts.items():
            self.patch(hub, name, sp(str(self.root / rel)))
        for name, rel in (("ETC_DIR", "etc"), ("VAR_DIR", "guard"), ("RUN_DIR", "run"),
                          ("CONFIG_PATH", "etc/guard.json"), ("OS_VERSION_PATH", "etc/version"),
                          ("LICENSE_STATE_PATH", "guard/license.json"), ("OUTBOX_DIR", "guard/outbox"),
                          ("MACHINE_ID_CACHE", "run/machine-id")):
            self.patch(guard, name, self.root / rel)
        (self.root / "etc" / "version").write_text("1.0.0\n", encoding="utf-8")
        self.machine = MACHINE
        self.patch(guard, "license_status", lambda cfg=None: {"status": "active", "activated": True,
                                                              "reason": "license active"})
        self.patch(guard, "load_license_state", lambda: {"key_hash": KH, "expires": None,
                                                         "activated": "2026-01-01T00:00:00Z"})
        self.patch(guard, "machine_id", lambda: self.machine)
        self.patch(guard, "is_live_boot", lambda: False)
        self.patch(guard, "report_event", mock.Mock(return_value={"spooled": "x", "delivered": False}))
        self.patch(guard, "_queue_put", mock.Mock(return_value=Path("x")))
        self.patch(hub, "_is_root", lambda: True)
        env = mock.patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        for key in ("SPECTRANOX_FIREBASE_URL", "SPECTRANOX_CONTROL_CONFIG", "SPECTRANOX_GUARD_CONFIG"):
            os.environ.pop(key, None)
        os.environ["SPECTRANOX_GUARD_CONFIG"] = str(self.root / "no-guard-config.json")

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def record(self, **extra):
        rec = {"issued": True, "edition": "security", "credits": {"balance": 5, "updated": "x"}}
        rec.update(extra)
        hub.apply_license(rec)

    def public(self, **tree):
        hub.apply_public(tree)

    def baked(self, **cfg):
        """Settings as the image carries them (control.json); a signed config is laid over these."""
        hub.write_json(hub.BAKED_CONFIG_PATH, cfg)


class HubLayers(HubSandbox):
    def test_the_scan_policy_is_built_from_all_four_layers(self):
        self.public(policy={"block": ["*.gov"], "note": "global"})
        self.record(group={"id": "g-batch12", "name": "Batch 12",
                           "policy": {"mode": "allowlist", "allow": ["lab.example"]}},
                    policy={"allow": ["client.example"]},
                    devices={MACHINE: {"policy": {"block": ["=admin.client.example"], "note": "this PC"}},
                             OTHER_MACHINE: {"policy": {"allow": ["never.example"]}}})
        st, changed = hub.rebuild_state()
        self.assertIn("policy", changed)
        p = st["policy"]
        self.assertEqual(p["group"]["allow"], ["lab.example"])
        self.assertEqual(p["device"]["block"], ["=admin.client.example"])
        eff = hub.scope_policy()
        self.assertEqual(eff["mode"], "allowlist")
        self.assertEqual(eff["allow"], ["lab.example", "client.example"])
        self.assertEqual(eff["block"], ["*.gov", "=admin.client.example"])
        self.assertEqual(eff["note"], "this PC")
        self.assertNotIn("never.example", eff["allow"])

    def test_another_machine_of_the_same_license_does_not_get_this_machines_layer(self):
        self.record(devices={MACHINE: {"policy": {"block": ["target.example"]},
                                       "guardrails": {"tools": {"run_nmap": "deny"}},
                                       "features": {"ai": {"cloud": False}}}})
        self.machine = OTHER_MACHINE
        st, _ = hub.rebuild_state()
        self.assertEqual(st["policy"]["device"], {})
        self.assertEqual(hub.scope_policy()["mode"], "open")
        self.assertFalse(hub.vendor_guardrails()["active"])
        self.assertTrue(st["entitlements"]["features"]["ai.cloud"])

    def test_the_guardrails_are_built_from_all_four_layers(self):
        self.public(guardrails={"tools": {"manage_packages": "ask"}, "locks": {"audit_log": True}})
        self.record(group={"id": "g1", "name": "Lab", "guardrails": {"tools": {"run_system_command": "deny"}}},
                    guardrails={"limits": {"max_tool_calls_per_session": 40}},
                    devices={MACHINE: {"guardrails": {"tools": {"manage_packages": "deny"},
                                                      "limits": {"max_tool_calls_per_session": 10},
                                                      "note": "Exam machine"}}})
        st, changed = hub.rebuild_state()
        self.assertIn("guardrails", changed)
        self.assertEqual(st["guardrails"]["group"], {"tools": {"run_system_command": "deny"}})
        eff = hub.vendor_guardrails()
        self.assertEqual(eff["tools"], {"manage_packages": "deny", "run_system_command": "deny"})
        self.assertEqual(eff["limits"], {"max_tool_calls_per_session": 10})
        self.assertEqual(eff["locks"], {"audit_log": True})
        self.assertEqual(eff["note"], "Exam machine")
        self.assertTrue(eff["active"])
        self.assertEqual(hub.rebuild_state()[1], [])          # nothing changed: nothing reported

    def test_a_machine_without_layers_has_no_guardrails_and_an_old_state_file_still_reads(self):
        st, _ = hub.rebuild_state()
        self.assertEqual(st["guardrails"]["effective"],
                         {"tools": {}, "limits": {}, "locks": {}, "note": "", "active": False})
        hub.write_json(hub.STATE_PATH, {"schema": 1, "license": {"present": False},
                                        "policy": {"global": {}, "license": {}, "effective": hub._open_policy()}})
        self.assertFalse(hub.vendor_guardrails()["active"])
        self.assertEqual(hub.load_state()["policy"]["device"], {})

    def test_the_most_specific_layer_wins_for_a_feature_switch(self):
        self.record(group={"id": "g1", "name": "Lab", "features": {"ai": {"cloud": False, "byo": False}}},
                    features={"ai": {"byo": True}, "ctf": False},
                    devices={MACHINE: {"features": {"ctf": True, "models": {"download": False}}}})
        st, _ = hub.rebuild_state()
        feats = st["entitlements"]["features"]
        self.assertFalse(feats["ai.cloud"])            # the group's
        self.assertTrue(feats["ai.byo"])               # the license over the group
        self.assertTrue(feats["ctf"])                  # this machine over the license
        self.assertFalse(feats["models.download"])     # this machine only
        self.assertTrue(feats["ai.offline"])           # untouched: the edition's
        self.assertEqual(st["license"]["feature_sources"],
                         {"ai.cloud": "group", "ai.byo": "license", "ctf": "device", "models.download": "device"})
        self.assertEqual(st["license"]["group"], {"id": "g1", "name": "Lab"})

    def test_the_most_specific_layer_wins_for_configuration(self):
        self.record(group={"id": "g1", "config": {"update_channel": "beta", "diagnostics": "full"}},
                    config={"diagnostics": "errors"},
                    devices={MACHINE: {"config": {"update_channel": "stable", "made_up": 1}}})
        st, _ = hub.rebuild_state()
        self.assertEqual(st["license"]["config"], {"update_channel": "stable", "diagnostics": "errors"})
        self.assertEqual(st["license"]["config_sources"], {"update_channel": "device", "diagnostics": "license"})
        self.assertEqual(st["entitlements"]["update_channel"], "stable")
        self.assertEqual(st["entitlements"]["diagnostics"], "errors")
        self.assertTrue(st["entitlements"]["diagnostics_locked"])

    def test_a_blocked_machine_is_still_blocked_and_keeps_its_restrictions(self):
        self.record(devices={MACHINE: {"blocked": True, "guardrails": {"tools": {"run_nmap": "deny"}}}})
        st, _ = hub.rebuild_state()
        self.assertTrue(st["license"]["device_blocked"])
        self.assertFalse(st["entitlements"]["licensed"])
        self.assertFalse(st["entitlements"]["features"]["ai.cloud"])
        self.assertEqual(hub.vendor_guardrails()["tools"], {"run_nmap": "deny"})

    def test_layers_of_the_wrong_kind_are_ignored(self):
        self.public(guardrails="deny everything", policy=["x"])
        self.record(group="g1", policy="open", guardrails=[1, 2], features="all",
                    devices={MACHINE: "blocked"})
        st, _ = hub.rebuild_state()
        self.assertEqual(hub.scope_policy()["mode"], "open")
        self.assertFalse(hub.vendor_guardrails()["active"])
        self.assertIsNone(st["license"]["group"])
        self.assertFalse(st["license"]["device_blocked"])

    def test_a_remote_action_for_one_machine_is_left_alone_by_the_others(self):
        actions = {"a-all": {"type": "sync", "created": "2026-12-01T00:00:00Z"},
                   "a-mine": {"type": "update_check", "created": "2026-12-01T00:00:01Z", "machine": MACHINE},
                   "a-other": {"type": "diagnostics", "created": "2026-12-01T00:00:02Z", "machine": OTHER_MACHINE},
                   "a-odd": {"type": "sync", "created": "2026-12-01T00:00:03Z", "machine": 7}}
        self.record(actions=actions)
        st, changed = hub.rebuild_state()
        self.assertIn("actions", changed)
        self.assertEqual([a["id"] for a in st["actions"]], ["a-all", "a-mine"])
        self.machine = OTHER_MACHINE
        st, _ = hub.rebuild_state()
        self.assertEqual([a["id"] for a in st["actions"]], ["a-all", "a-other"])

    def test_an_edition_is_a_layer_between_every_device_and_the_group(self):
        self.baked(editions={
            "security": {"policy": {"mode": "allowlist", "allow": ["lab.example"], "note": "Security Edition"},
                         "guardrails": {"tools": {"run_nmap": "ask", "manage_packages": "deny"},
                                        "limits": {"max_tool_calls_per_session": 50}}},
            "student": {"policy": {"block": ["*.edu"]}, "guardrails": {"tools": {"web_browser": "deny"}}}})
        self.public(policy={"block": ["*.gov"]}, guardrails={"tools": {"run_nmap": "deny"}})
        self.record(group={"id": "g1", "name": "Lab", "policy": {"allow": ["client.example"]}},
                    guardrails={"limits": {"max_tool_calls_per_session": 80}, "tools": {"manage_packages": "ask"}})
        st, changed = hub.rebuild_state()
        self.assertIn("policy", changed)
        self.assertIn("guardrails", changed)
        self.assertEqual(st["policy"]["edition"], {"mode": "allowlist", "allow": ["lab.example"],
                                                   "note": "Security Edition"})
        self.assertEqual(st["guardrails"]["edition"]["limits"], {"max_tool_calls_per_session": 50})
        eff = hub.scope_policy()
        self.assertEqual(eff["mode"], "allowlist")                       # the edition's
        self.assertEqual(eff["allow"], ["lab.example", "client.example"])   # the edition's, then the group's
        self.assertEqual(eff["block"], ["*.gov"])                        # another edition's block is not here
        self.assertEqual(eff["note"], "Security Edition")
        rules = hub.vendor_guardrails()
        self.assertEqual(rules["tools"], {"run_nmap": "deny",            # every device over the edition's "ask"
                                          "manage_packages": "deny"})    # the license's "ask" cannot loosen it
        self.assertEqual(rules["limits"], {"max_tool_calls_per_session": 50})
        self.assertEqual(hub.rebuild_state()[1], [])

    def test_each_edition_carries_only_its_own_layer(self):
        self.baked(editions={"student": {"policy": {"block": ["*.edu"]},
                                         "guardrails": {"tools": {"web_browser": "deny"}}},
                             "security": {"guardrails": {"locks": {"audit_log": True}}}})
        self.record(edition="student")
        hub.rebuild_state()
        self.assertEqual(hub.scope_policy()["block"], ["*.edu"])
        self.assertEqual(hub.vendor_guardrails()["tools"], {"web_browser": "deny"})
        self.assertEqual(hub.vendor_guardrails()["locks"], {})
        self.record(edition="enterprise")                                # an upgrade: nothing set for this one
        st, changed = hub.rebuild_state()
        self.assertIn("guardrails", changed)
        self.assertEqual(st["policy"]["edition"], {})
        self.assertEqual(hub.scope_policy()["mode"], "open")
        self.assertFalse(hub.vendor_guardrails()["active"])

    def test_the_edition_is_the_widest_layer_for_configuration(self):
        self.baked(editions={"security": {"config": {"update_channel": "beta", "diagnostics": "full",
                                                     "realtime": "off", "made_up": 1}}})
        self.record()
        st, _ = hub.rebuild_state()
        self.assertEqual(st["license"]["config"], {"update_channel": "beta", "diagnostics": "full"})
        self.assertEqual(st["license"]["config_sources"], {"update_channel": "edition", "diagnostics": "edition"})
        self.assertEqual(st["entitlements"]["update_channel"], "beta")
        self.assertEqual(st["entitlements"]["diagnostics"], "full")
        self.assertTrue(st["entitlements"]["diagnostics_locked"])
        self.record(group={"id": "g1", "config": {"update_channel": "stable"}})
        st, _ = hub.rebuild_state()
        self.assertEqual(st["license"]["config"], {"update_channel": "stable", "diagnostics": "full"})
        self.assertEqual(st["license"]["config_sources"], {"update_channel": "group", "diagnostics": "edition"})

    def test_an_edition_layer_of_the_wrong_kind_is_ignored(self):
        self.baked(editions={"security": {"policy": "allowlist", "guardrails": [1, 2], "config": "beta"}})
        self.record()
        st, _ = hub.rebuild_state()
        self.assertEqual(st["policy"]["edition"], {})
        self.assertEqual(hub.scope_policy()["mode"], "open")
        self.assertFalse(hub.vendor_guardrails()["active"])
        self.assertEqual(st["license"]["config"], {})
        empty = {"policy": {}, "guardrails": {}, "config": {}}
        for cfg, edition in ((None, "security"), ({}, "security"), ({"editions": []}, "security"),
                             ({"editions": {"security": "all"}}, "security"), ({"editions": {}}, None)):
            self.assertEqual(hub.edition_layer(cfg, edition), empty)

    def test_a_state_file_written_before_editions_were_a_layer_still_reads(self):
        hub.write_json(hub.STATE_PATH, {"schema": 1, "license": {"present": False},
                                        "policy": {"global": {}, "group": {}, "license": {}, "device": {},
                                                   "effective": hub._open_policy()},
                                        "guardrails": {"global": {}, "group": {}, "license": {}, "device": {},
                                                       "effective": hub._no_guardrails()}})
        st = hub.load_state()
        self.assertEqual(st["policy"]["edition"], {})
        self.assertEqual(st["guardrails"]["edition"], {})

    def test_what_costs_credits_is_the_list_for_everyone_with_the_edition_s_own_on_top(self):
        self.baked(prices={"tools": {"run_nmap": 2, "run_whois": 1}, "features": {"ctf": 10, "models": {"download": 4}}},
                   editions={"security": {"prices": {"tools": {"run_nmap": 1, "run_whois": 0}}},
                             "enterprise": {"prices": {"tools": {"run_nmap": 0}, "features": {"ctf": 0}}}})
        self.record()                                                    # a Security Edition license
        st, changed = hub.rebuild_state()
        self.assertIn("prices", changed)
        self.assertEqual(st["prices"], {"tools": {"run_nmap": 1}, "features": {"ctf": 10, "models.download": 4}})
        self.assertEqual(hub.prices(), st["prices"])
        self.assertEqual(hub.price_of("tools", "run_nmap"), 1)
        self.assertEqual(hub.price_of("tools", "RUN_NMAP "), 1)
        self.assertEqual(hub.price_of("tools", "run_whois"), 0)          # included in this edition
        self.assertEqual(hub.price_of("features", "models.download"), 4)
        self.assertEqual(hub.price_of("features", "no_such_thing"), 0)
        self.assertEqual(hub.rebuild_state()[1], [])
        self.record(edition="enterprise")
        st, changed = hub.rebuild_state()
        self.assertIn("prices", changed)
        self.assertEqual(st["prices"], {"tools": {"run_whois": 1}, "features": {"models.download": 4}})
        self.record(edition="student")
        self.assertEqual(hub.rebuild_state()[0]["prices"]["tools"], {"run_nmap": 2, "run_whois": 1})

    def test_a_price_list_of_the_wrong_kind_costs_nothing(self):
        self.baked(prices={"tools": {"run_nmap": "2", "run_whois": -1, "list_apps": 100001, "Bad Name": 3,
                                     "find_files": True, "read_path": 1.5},
                           "features": "everything"},
                   editions={"security": {"prices": ["run_nmap"]}})
        self.record()
        st, _ = hub.rebuild_state()
        self.assertEqual(st["prices"], {"tools": {}, "features": {}})
        hub.write_json(hub.STATE_PATH, {"schema": 1, "license": {"present": False}})   # a state from before prices
        self.assertEqual(hub.prices(), {"tools": {}, "features": {}})

    def test_the_balance_the_server_reported_is_shown_at_once(self):
        self.record()                                                    # 5 credits
        hub.rebuild_state()
        self.assertEqual(hub.entitlements()["credits"]["balance"], 5)
        self.assertTrue(hub.note_credits(3))
        st, changed = hub.rebuild_state()
        self.assertIn("entitlements", changed)
        self.assertEqual(st["entitlements"]["credits"]["balance"], 3)
        for bad in (-1, True, "3", None, 2.5):
            self.assertFalse(hub.note_credits(bad))
        self.assertEqual(hub.rebuild_state()[0]["entitlements"]["credits"]["balance"], 3)

    def test_record_layers_names_the_layers_of_any_machine(self):
        rec = {"policy": {"mode": "open"}, "group": {"id": "g"},
               "devices": {MACHINE: {"blocked": True}, OTHER_MACHINE: {"policy": {"block": ["x.example"]}}}}
        self.assertEqual(hub.record_layers(rec, OTHER_MACHINE)["device"], {"policy": {"block": ["x.example"]}})
        self.assertEqual(hub.record_layers(rec)["device"], {"blocked": True})
        self.assertEqual(hub.record_layers(rec, "nobody")["device"], {})
        self.assertEqual(hub.record_layers(None), {"group": {}, "license": {}, "device": {}})


# --------------------------------------------------------------------------------------------
# The AI command line: the vendor guardrails are a ceiling
# --------------------------------------------------------------------------------------------

class CliSandbox(HubSandbox):
    def setUp(self):
        super().setUp()
        self.patch(cli, "get_customization_manager", lambda: None)
        home = mock.patch.object(Path, "home", return_value=self.root)
        home.start()
        self.addCleanup(home.stop)
        self.patch(cli, "_VENDOR_GUARDRAILS_CACHE", {"stamp": None, "data": None})
        self.gr = cli.GuardrailEngine(policy_path=self.root / "policy.json")
        self.gr.policy.setdefault("audit", {})["log_file"] = str(self.root / "audit.jsonl")

    def impose(self, **device_guardrails):
        """Put guardrails on this machine through the real path: record, rebuild, state file."""
        self.record(devices={MACHINE: {"guardrails": device_guardrails}})
        hub.rebuild_state()
        cli._VENDOR_GUARDRAILS_CACHE.update(stamp=None, data=None)

    def audit_lines(self):
        path = self.root / "audit.jsonl"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


class CliCeiling(CliSandbox):
    def test_without_a_state_file_or_without_layers_nothing_is_restricted(self):
        self.assertFalse(cli._vendor_guardrails()["active"])
        self.assertEqual(cli._vendor_tool_mode("run_nmap"), "")
        self.assertEqual(self.gr.evaluate_action("list_apps", {})[0], "allow")
        hub.rebuild_state()
        self.assertEqual(self.gr.evaluate_action("list_apps", {})[0], "allow")
        self.assertEqual(cli._vendor_limit("max_tool_steps_per_turn", 8), 8)

    def test_a_tool_the_vendor_switched_off_never_runs(self):
        self.impose(tools={"list_apps": "deny"}, note="Exam machine: ask your instructor.")
        decision, reason = self.gr.evaluate_action("list_apps", {})
        self.assertEqual(decision, "deny")
        self.assertIn("administrator", reason)
        self.assertIn("Exam machine", reason)
        # neither the master switch, nor a preset, nor --yes, nor bypass mode brings it back
        self.gr.policy["meta"]["enabled"] = False
        self.gr.policy["tools"]["list_apps"] = {"mode": "allow", "ai_initiated_mode": "allow"}
        self.gr.set_permission_mode("bypass", persist=False)
        with mock.patch("builtins.print"):
            allowed, why = self.gr.authorize_action("list_apps", {}, initiator="user", auto_yes=True,
                                                    confirm_fn=lambda *a: True)
        self.assertFalse(allowed)
        self.assertIn("administrator", why)
        self.assertEqual(self.gr.evaluate_action("find_files", {"query": "x"})[0], "allow")   # others untouched

    def test_a_tool_set_to_ask_is_confirmed_by_a_person_every_time(self):
        self.assertEqual(self.gr.evaluate_action("list_apps", {})[0], "allow")
        self.impose(tools={"list_apps": "ask"})
        decision, reason = self.gr.evaluate_action("list_apps", {})
        self.assertEqual(decision, "ask")
        self.assertIn("administrator", reason)
        asked = []

        def confirm(tool, args, why):
            asked.append(tool)
            return True

        self.gr.set_permission_mode("bypass", persist=False)
        with mock.patch("builtins.print"):
            allowed, _ = self.gr.authorize_action("list_apps", {}, auto_yes=True, confirm_fn=confirm)
        self.assertTrue(allowed)
        self.assertEqual(asked, ["list_apps"])            # --yes and bypass mode did not answer for the person

    def test_an_ask_rule_is_refused_when_nobody_can_be_asked(self):
        self.impose(tools={"list_apps": "ask"})
        self.gr.policy["meta"]["non_interactive_fallback"] = "allow"
        with mock.patch("builtins.print"), mock.patch.object(sys.stdin, "isatty", return_value=False):
            allowed, why = self.gr.authorize_action("list_apps", {}, auto_yes=True)
        self.assertFalse(allowed)
        # Nobody said no: the reason says that nobody could be asked (review rv5-12), not "declined".
        self.assertIn("nobody could be asked", why)
        self.assertNotIn("declined", why)

    def test_yes_for_the_rest_of_the_turn_does_not_cover_a_vendor_ask(self):
        self.impose(tools={"list_apps": "ask"})
        with mock.patch("builtins.print"), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", return_value="a"):
            allowed, _ = self.gr.authorize_action("list_apps", {})
        self.assertTrue(allowed)
        self.assertFalse(self.gr._last_turn_approve_all)

    def test_the_vendor_limit_on_tool_calls_holds_with_the_master_switch_off(self):
        self.impose(limits={"max_tool_calls_per_session": 3, "max_tool_steps_per_turn": 2})
        self.gr.policy["meta"]["enabled"] = False
        self.gr.session_tool_calls = 2
        self.assertEqual(self.gr.evaluate_action("list_apps", {})[0], "allow")
        self.gr.session_tool_calls = 3
        decision, reason = self.gr.evaluate_action("list_apps", {})
        self.assertEqual(decision, "deny")
        self.assertIn("3", reason)
        self.assertEqual(cli._vendor_limit("max_tool_steps_per_turn", 8), 2)
        self.assertEqual(cli._vendor_limit("max_tool_steps_per_turn", 1), 1)     # the local one is smaller

    def test_the_master_switch_can_be_locked_on(self):
        self.gr.policy["meta"]["enabled"] = False
        self.assertFalse(self.gr.enabled)
        self.impose(locks={"guardrails_on": True})
        self.assertTrue(self.gr.enabled)

    def test_the_offensive_request_filter_can_be_locked_on(self):
        prompt = "bypass the captcha on this login page"
        self.gr.policy["ai_behavior"]["block_offensive_payload_requests"] = False
        self.assertTrue(self.gr.check_user_prompt(prompt)[0])
        self.impose(locks={"offensive_filter": True})
        allowed, reason = self.gr.check_user_prompt(prompt)
        self.assertFalse(allowed)
        self.assertIn("offensive", reason)
        self.gr.policy["meta"]["enabled"] = False                 # the master switch does not lift it
        self.assertFalse(self.gr.check_user_prompt(prompt)[0])
        self.assertTrue(self.gr.check_user_prompt("explain how a TLS handshake works")[0])

    def test_the_confirmation_after_untrusted_data_can_be_locked_on(self):
        self.gr.policy["ai_behavior"]["confirm_chained_calls_after_untrusted_data"] = False
        call = dict(tool_name="list_apps", tool_args={}, initiator="ai", after_untrusted_data=True)
        self.assertEqual(self.gr.evaluate_action(**call)[0], "allow")
        self.impose(locks={"injection_shield": True})
        decision, reason = self.gr.evaluate_action(**call)
        self.assertEqual(decision, "ask")
        self.assertIn("untrusted", reason)

    def test_the_audit_log_can_be_locked_on(self):
        self.gr.policy["audit"]["enabled"] = False
        self.gr.log_audit("ALLOW", "list_apps", {}, "user", "test")
        self.assertEqual(self.audit_lines(), [])
        self.impose(locks={"audit_log": True})
        self.gr.log_audit("ALLOW", "list_apps", {}, "user", "test")
        lines = self.audit_lines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["tool"], "list_apps")

    def test_a_change_made_by_the_vendor_is_picked_up_without_a_restart(self):
        self.impose(tools={"list_apps": "deny"})
        self.assertEqual(self.gr.evaluate_action("list_apps", {})[0], "deny")
        self.record(devices={MACHINE: {}})
        hub.rebuild_state()                                      # the state file is rewritten
        self.assertEqual(self.gr.evaluate_action("list_apps", {})[0], "allow")


# --------------------------------------------------------------------------------------------
# The AI command line: a tool or a feature that costs credits
# --------------------------------------------------------------------------------------------

class CliCredits(CliSandbox):
    def setUp(self):
        super().setUp()
        self.patch(cli, "_VENDOR_PRICES_CACHE", {"stamp": None, "data": None})
        self.asked = []                                                  # what the control service was asked
        self.answer = {"charged": 2, "balance": 3, "price": 2}
        self.patch(hub, "call", self.control)
        self.gr.policy["tools"]["list_apps"] = {"mode": "allow", "ai_initiated_mode": "allow"}

    def control(self, op, args=None, timeout=15.0):
        self.asked.append((op, args))
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def price(self, credits=5, **tools):
        self.baked(prices={"tools": tools, "features": {"ctf": 4}})
        self.record(credits={"balance": credits, "updated": "x"})
        hub.rebuild_state()
        cli._VENDOR_PRICES_CACHE.update(stamp=None, data=None)

    def run_tool(self, name="list_apps", **kw):
        with mock.patch("builtins.print"):
            return self.gr.authorize_action(name, {}, initiator="user", **kw)

    def test_a_tool_without_a_price_is_never_charged(self):
        self.assertEqual(cli._vendor_price("tools", "list_apps"), 0)
        self.assertTrue(self.run_tool()[0])
        self.price(find_files=3)
        self.assertEqual(cli._vendor_price("tools", "list_apps"), 0)
        self.assertEqual(cli._vendor_price("tools", "find_files"), 3)
        self.assertEqual(cli._vendor_price("features", "ctf"), 4)
        self.assertTrue(self.run_tool()[0])
        self.assertEqual(self.asked, [])

    def test_a_priced_tool_is_charged_once_it_is_approved(self):
        self.price(list_apps=2)
        calls = self.gr.session_tool_calls
        allowed, _reason = self.run_tool()
        self.assertTrue(allowed)
        self.assertEqual(self.asked, [("credits.spend", {"kind": "tools", "item": "list_apps"})])
        self.assertEqual(self.gr.session_tool_calls, calls + 1)

    def test_a_use_the_person_declines_costs_nothing(self):
        self.price(list_apps=2)
        self.gr.policy["tools"]["list_apps"] = {"mode": "ask", "ai_initiated_mode": "ask"}
        allowed, _reason = self.run_tool(confirm_fn=lambda *a: False)
        self.assertFalse(allowed)
        self.assertEqual(self.asked, [])
        allowed, _reason = self.run_tool(confirm_fn=lambda *a: True)
        self.assertTrue(allowed)
        self.assertEqual(len(self.asked), 1)

    def test_too_few_credits_is_said_before_anything_is_asked_or_run(self):
        self.price(1, list_apps=2)
        confirmed = []
        allowed, reason = self.run_tool(confirm_fn=lambda *a: confirmed.append(a) or True)
        self.assertFalse(allowed)
        self.assertIn("costs 2 credits", reason)
        self.assertIn("has 1", reason)
        self.assertEqual((self.asked, confirmed), ([], []))
        self.assertIn("DENY", self.audit_lines()[-1])

    def test_a_charge_the_server_refuses_stops_the_tool(self):
        self.price(list_apps=2)
        calls = self.gr.session_tool_calls
        self.answer = hub.ControlError("no_credits", "This costs 2 credits and this licence has 1. "
                                                     "Add credits under Settings, License.")
        allowed, reason = self.run_tool()
        self.assertFalse(allowed)
        self.assertIn("costs 2 credits", reason)
        self.assertEqual(self.gr.session_tool_calls, calls)              # it did not run: not counted
        self.answer = hub.ControlUnavailable("the control service is not running")
        allowed, reason = self.run_tool()
        self.assertFalse(allowed)
        self.assertIn("could not be charged", reason)
        self.assertIn("not started", reason)
        self.answer = {"ok": True}                                       # an answer that confirms nothing
        self.assertFalse(self.run_tool()[0])
        self.answer = {"charged": 2, "balance": 3}
        self.assertTrue(self.run_tool()[0])

    def test_a_feature_the_edition_does_not_include_is_refused_in_words(self):
        self.record(features={"ctf": False})
        hub.rebuild_state()
        refusal = cli._feature_refusal("ctf", "The CTF engine")
        self.assertIn("The CTF engine is not part of the Security Edition", refusal)
        self.assertEqual(cli._feature_refusal("updates", "Updates"), "")
        self.record()
        hub.rebuild_state()
        self.assertEqual(cli._feature_refusal("ctf", "The CTF engine"), "")


if __name__ == "__main__":
    unittest.main()
