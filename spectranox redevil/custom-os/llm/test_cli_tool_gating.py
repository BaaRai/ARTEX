#!/usr/bin/env python3
"""The AI terminal honours the admin's tool on/off switch (owner change 14, Excel 2026-12-25).

Wave 1's checker found that the gating was only wired into the desktop launcher, so a tool
the admin turned off still ran when the AI called it. These tests pin that every AI tool runs
through the one check in ``_run_targeted_action``: when the policy says a tool is off, the
dispatcher returns the one fixed sentence and never reaches the tool; when it is on (the
default, or no policy at all) the dispatcher runs as before.
"""
from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path
from unittest import mock
import unittest

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))


def _load_cli():
    spec = importlib.util.spec_from_file_location(
        "spectranox_cli_tool_gating_under_test", LLM_DIR / "spectranox-cli.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cli = _load_cli()

DISABLED = "This tool is temporarily disabled for you. Contact our team to activate it."


def _fake_policy(decider):
    """A stand-in spectranox_policy module whose tool_status uses *decider(tool_id, uid)*."""
    m = types.SimpleNamespace()
    m.tool_status = lambda tool_id, uid=None, **kw: decider(tool_id, uid)
    return m


class ToolGateMessage(unittest.TestCase):
    def test_default_is_allowed_when_no_policy_module(self):
        with mock.patch.object(cli, "get_scope_policy", return_value=None):
            self.assertIsNone(cli._tool_gate_message("run_nmap"))

    def test_empty_tool_id_is_allowed(self):
        self.assertIsNone(cli._tool_gate_message(""))

    def test_allowed_tool_returns_none(self):
        pol = _fake_policy(lambda t, u: {"allowed": True, "reason": ""})
        with mock.patch.object(cli, "get_scope_policy", return_value=pol):
            self.assertIsNone(cli._tool_gate_message("web_browser"))

    def test_disabled_tool_returns_the_fixed_sentence(self):
        pol = _fake_policy(lambda t, u: {"allowed": False, "reason": DISABLED})
        with mock.patch.object(cli, "get_scope_policy", return_value=pol):
            self.assertEqual(cli._tool_gate_message("web_browser"), DISABLED)

    def test_a_broken_policy_leaves_the_tool_on(self):
        def boom(_t, _u):
            raise RuntimeError("policy exploded")
        pol = _fake_policy(boom)
        with mock.patch.object(cli, "get_scope_policy", return_value=pol):
            self.assertIsNone(cli._tool_gate_message("run_nmap"))


class DispatcherStopsDisabledTools(unittest.TestCase):
    def test_disabled_tool_never_reaches_the_runner(self):
        pol = _fake_policy(lambda t, u: {"allowed": t != "web_browser", "reason": DISABLED})
        with mock.patch.object(cli, "get_scope_policy", return_value=pol):
            out, label = cli._run_targeted_action("web_browser", {"url": "http://example.com"}, None, None)
        self.assertIn(DISABLED, out)
        self.assertIn("disabled", label)

    def test_an_allowed_tool_passes_the_gate(self):
        # run_whois is allowed; stub its worker so the test does no real lookup and we only
        # prove the gate let the call through to the tool.
        pol = _fake_policy(lambda t, u: {"allowed": True, "reason": ""})
        marker = ("# ok", "run_whois(example.com)")
        with mock.patch.object(cli, "get_scope_policy", return_value=pol), \
             mock.patch.object(cli, "run_whois_and_dns", return_value={"whois": {}, "dns": {}}), \
             mock.patch.object(cli, "normalize_target", return_value=("example.com", "example.com", "")):
            out, label = cli._run_targeted_action("run_whois", {"target": "example.com"}, None, None)
        self.assertNotIn(DISABLED, out)
        self.assertIn("run_whois", label)


if __name__ == "__main__":
    unittest.main()
