#!/usr/bin/env python3
"""Tests for tool gating (owner change 14) and the cloud-managed file list (changes 10, 15).

Covers spectranox_policy.tool_status / normalize_tools_map, the "tools" layer in
spectranox_control (tools_gating, read from the signed config and cached state), the
cloud_managed_files list the updater reads, and the one fixed refusal sentence. Everything runs in
a temporary sandbox; nothing reads the real /etc or /var folders and nothing contacts a host.
"""

from __future__ import annotations

import atexit
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# Point every env-derived default at a sandbox before the device modules are loaded.
_SANDBOX = tempfile.mkdtemp(prefix="spx-toolgate-")
atexit.register(shutil.rmtree, _SANDBOX, True)
for _name, _sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                    ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                    ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                    ("SPECTRANOX_CONTROL_RUN", "run")):
    os.environ[_name] = os.path.join(_SANDBOX, _sub)
os.environ["SPECTRANOX_GUARD_CONFIG"] = os.path.join(_SANDBOX, "no-guard-config.json")
os.environ.pop("SPECTRANOX_CONTROL_CONFIG", None)


def _load(name: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load("spectranox_policy")
guard = _load("spectranox_guard")
control = _load("spectranox_control")
plain = _load("plain_text_checks")

FIXED = "This tool is temporarily disabled for you. Contact our team to activate it."


class RefusalSentenceTests(unittest.TestCase):

    def test_the_constant_is_the_one_fixed_sentence(self):
        self.assertEqual(policy.TOOL_DISABLED_MESSAGE, FIXED)

    def test_the_refusal_sentence_is_plain(self):
        plain.assert_plain(policy.TOOL_DISABLED_MESSAGE, sentence=True, where="tool refusal")


class ToolStatusTests(unittest.TestCase):

    def test_a_tool_off_globally_is_refused_for_everyone(self):
        tools = {"global": {"run_nmap": False}}
        for uid in (None, 1000, 1001):
            d = policy.tool_status("run_nmap", uid, tools=tools)
            self.assertFalse(d["allowed"], uid)
            self.assertEqual(d["reason"], FIXED)

    def test_a_tool_off_for_one_user_leaves_others_alone(self):
        tools = {"users": {"1000": {"run_nmap": False}}}
        self.assertFalse(policy.tool_status("run_nmap", 1000, tools=tools)["allowed"])
        self.assertEqual(policy.tool_status("run_nmap", 1000, tools=tools)["reason"], FIXED)
        # Another account, and the device as a whole, are not touched.
        self.assertTrue(policy.tool_status("run_nmap", 1001, tools=tools)["allowed"])
        self.assertTrue(policy.tool_status("run_nmap", None, tools=tools)["allowed"])

    def test_a_tool_turned_on_is_allowed_with_no_reason(self):
        tools = {"global": {"run_nmap": True}}
        d = policy.tool_status("run_nmap", 1000, tools=tools)
        self.assertTrue(d["allowed"])
        self.assertEqual(d["reason"], "")

    def test_an_unknown_tool_is_allowed(self):
        for tools in ({}, {"global": {"other": False}}, {"users": {"1000": {"other": False}}}):
            d = policy.tool_status("run_nmap", 1000, tools=tools)
            self.assertTrue(d["allowed"], tools)
            self.assertEqual(d["reason"], "")

    def test_a_per_account_entry_wins_over_the_global_one(self):
        tools = {"global": {"run_nmap": False}, "users": {"1000": {"run_nmap": True}}}
        self.assertTrue(policy.tool_status("run_nmap", 1000, tools=tools)["allowed"])
        # A different account still falls back to the global "off".
        self.assertFalse(policy.tool_status("run_nmap", 1001, tools=tools)["allowed"])

    def test_bad_tool_id_is_allowed_and_never_raises(self):
        for bad in (None, "", 7):
            self.assertTrue(policy.tool_status(bad, 1000, tools={"global": {"x": False}})["allowed"])


class NormalizeToolsMapTests(unittest.TestCase):

    def test_junk_values_and_ids_are_dropped(self):
        raw = {"global": {"run_nmap": False, "ok_tool": True, "num": 1, "bad id": False,
                          "x" * 80: False},
               "users": {"1000": {"run_nmap": True, "str": "no"}, "": {"a": True},
                         "1001": {}, "1002": "nope"}}
        out = policy.normalize_tools_map(raw)
        self.assertEqual(out["global"], {"run_nmap": False, "ok_tool": True})
        self.assertEqual(out["users"], {"1000": {"run_nmap": True}})

    def test_not_a_dict_gives_empty_layers(self):
        for raw in (None, [], "x", 5):
            self.assertEqual(policy.normalize_tools_map(raw), {"global": {}, "users": {}})


class ControlToolsLayerTests(unittest.TestCase):

    def test_the_baked_config_carries_an_empty_tools_map(self):
        self.assertEqual(control.load_config().get("tools"), {"global": {}, "users": {}})

    def test_the_config_layer_reads_the_tools_map_from_the_signed_config(self):
        st = control._default_state()
        st["config"] = {"tools": {"global": {"run_nmap": False},
                                  "users": {"1000": {"web_browser": False}}}}
        st.pop("tools", None)                 # no cached map: it is worked out from the config
        got = control.tools_gating(st)
        self.assertEqual(got["global"], {"run_nmap": False})
        self.assertEqual(got["users"], {"1000": {"web_browser": False}})

    def test_tools_gating_prefers_the_cached_state_map(self):
        st = control._default_state()
        st["tools"] = {"global": {"run_nmap": False}, "users": {}}
        st["config"] = {"tools": {"global": {"run_nmap": True}}}   # ignored while a cache exists
        self.assertEqual(control.tools_gating(st)["global"], {"run_nmap": False})

    def test_tools_layer_normalizes_and_drops_junk(self):
        out = control._tools_layer({"tools": {"global": {"run_nmap": False, "bad id": True}}})
        self.assertEqual(out, {"global": {"run_nmap": False}, "users": {}})

    def test_tool_status_falls_back_to_the_device_map(self):
        # With no tools argument, policy reads the device's control-plane map through the hub.
        st = control._default_state()
        st["tools"] = {"global": {"run_nmap": False}, "users": {}}
        control.write_json(control.STATE_PATH, st, mode=0o644)
        try:
            d = policy.tool_status("run_nmap", 1000)
            self.assertFalse(d["allowed"])
            self.assertEqual(d["reason"], FIXED)
            self.assertTrue(policy.tool_status("other_tool", 1000)["allowed"])
        finally:
            try:
                os.remove(control.STATE_PATH)
            except OSError:
                pass


class CloudManagedFilesTests(unittest.TestCase):

    def test_the_list_includes_the_guardrail_files(self):
        files = control.cloud_managed_files()
        self.assertIn("/etc/spectranox/guardrails.json", files)
        self.assertIn("/etc/spectranox/ethics-legal-policy.json", files)

    def test_the_list_includes_the_knowledge_and_training_files(self):
        files = control.cloud_managed_files()
        # the ethics-and-legalities and the training-config knowledge files (screens 10 and 15)
        self.assertTrue(any(f.endswith("/03_ethics_and_legalities.json") for f in files))
        self.assertTrue(any(f.endswith("/10_training_config_and_tests.json") for f in files))
        self.assertTrue(all(f.startswith(control.KNOWLEDGE_DIR + "/customization/")
                            for f in control.cloud_managed_files("knowledge")))

    def test_kind_narrows_the_list_and_both_are_a_subset_of_all(self):
        allf = set(control.cloud_managed_files())
        g = set(control.cloud_managed_files("guardrails"))
        k = set(control.cloud_managed_files("knowledge"))
        self.assertTrue(g and k)
        self.assertTrue(g <= allf and k <= allf)
        self.assertEqual(allf, g | k)


if __name__ == "__main__":
    unittest.main()
