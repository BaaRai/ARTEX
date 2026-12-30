#!/usr/bin/env python3
"""
Faults found by reading the Spectranox AI command line and its helpers (C1-C9).

Every test runs in a temporary folder: a temporary home, knowledge folder and a stand-in for
/etc/spectranox/guardrails.json. Shell scripts run with stub `curl` and `ollama` programs first
in PATH, so nothing reaches a network.
"""

from __future__ import annotations

import contextlib
import copy
import http.client
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
CUSTOM_OS_DIR = LLM_DIR.parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))


def _load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = _load_mod("spectranox_cli_faults_under_test", "spectranox-cli.py")
studio_mod = _load_mod("spectranox_studio_faults_under_test", "spectranox-studio.py")
# What only an administrator of the OS may do is tested here as an administrator; who is one, and
# what everybody else is refused, is tested in test_os_admin_role.py.
cli.os_admin = studio_mod.os_admin = lambda: True
import spectranox_customization as custmod  # noqa: E402
import spectranox_defaults as defaults  # noqa: E402

GR_TOPIC = "guardrails_and_permissions"
TOOLS_TOPIC = "agentic_tools_and_routing"
ECO_TOPIC = "ecosystem_and_os"
WF_TOPIC = "workflows_and_procedures"


class _Isolated(unittest.TestCase):
    """A temporary home, knowledge folder and factory guardrails file for each test."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.kdir = self.root / "knowledge"
        self.kdir.mkdir()
        self.factory = self.root / "etc-spectranox" / "guardrails.json"
        self.user_cfg = self.home / ".config" / "spectranox" / "guardrails.json"
        env = {
            "HOME": str(self.home),
            "SPECTRANOX_KNOWLEDGE_DIR": str(self.kdir),
            "XDG_DATA_HOME": str(self.root / "xdg-data"),
            "XDG_CONFIG_HOME": str(self.root / "xdg-config"),
        }
        patches = [
            mock.patch.dict(os.environ, env),
            mock.patch.object(Path, "home", return_value=self.home),
            mock.patch.object(cli, "candidate_user_homes", return_value=[self.home]),
            mock.patch.object(cli, "FACTORY_GUARDRAILS_PATH", self.factory, create=True),
            mock.patch.object(cli, "ACTIVE_CUSTOMIZATION", None),
            mock.patch.object(cli, "_CUSTOMIZATION_LOADED_DIR", None),
            mock.patch.object(cli, "ACTIVE_GUARDRAILS", None),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        for key in ("SPECTRANOX_GUARDRAILS_FILE", "SUDO_USER", "SPECTRANOX_DEBUG", "OLLAMA_HOST",
                    "SPECTRANOX_MODEL", "DEEPSEEK_DEFAULT_TIER"):
            os.environ.pop(key, None)

    def write_factory(self, policy: dict | None = None) -> dict:
        pol = policy if policy is not None else json.loads((LLM_DIR / "guardrails.default.json").read_text(encoding="utf-8"))
        self.factory.parent.mkdir(parents=True, exist_ok=True)
        self.factory.write_text(json.dumps(pol, indent=2), encoding="utf-8")
        return pol

    def store(self):
        return custmod.CustomizationManager(self.kdir)


# ---------------------------------------------------------------------------
# C1: one rule for which guardrails file the command line reads and writes
# ---------------------------------------------------------------------------

class TestC1GuardrailsFileRule(_Isolated):
    def test_a_guardrail_edit_saved_in_the_studio_reaches_the_command_line_when_the_os_ships_a_factory_copy(self):
        self.write_factory()
        cm = self.store()
        data = cm.get_topic(GR_TOPIC)
        data["config"]["policy"]["tools"]["run_whois"]["mode"] = "deny"
        cm.save_topic(GR_TOPIC, data)
        gr = cli.GuardrailEngine()
        self.assertEqual(gr.policy_path, cm.store_root / "guardrails.json")
        self.assertEqual(gr.policy["tools"]["run_whois"]["mode"], "deny")
        self.assertEqual(gr.evaluate_action("run_whois", {"target": "example.com"})[0], "deny")

    def test_the_file_the_studio_writes_is_found_in_the_fallback_store_when_the_knowledge_folder_is_read_only(self):
        self.write_factory()
        blocker = self.root / "a-regular-file"
        blocker.write_text("not a folder", encoding="utf-8")
        os.environ["SPECTRANOX_KNOWLEDGE_DIR"] = str(blocker / "knowledge")
        cm = custmod.CustomizationManager(blocker / "knowledge")
        self.assertTrue(cm.using_fallback_store)
        data = cm.get_topic(GR_TOPIC)
        data["config"]["policy"]["tools"]["run_tls_check"]["mode"] = "deny"
        cm.save_topic(GR_TOPIC, data)
        gr = cli.GuardrailEngine()
        self.assertEqual(gr.policy_path, self.root / "xdg-data" / "spectranox" / "guardrails.json")
        self.assertEqual(gr.policy["tools"]["run_tls_check"]["mode"], "deny")

    def test_the_users_own_file_in_config_wins_over_the_studio_file_and_the_factory_copy(self):
        self.write_factory()
        cm = self.store()
        cm.save_topic(GR_TOPIC, cm.get_topic(GR_TOPIC))
        self.user_cfg.parent.mkdir(parents=True)
        self.user_cfg.write_text(json.dumps({"tools": {"run_whois": {"mode": "ask"}}}), encoding="utf-8")
        self.assertEqual(cli.default_guardrails_path(), self.user_cfg)

    def test_an_explicit_policy_file_wins_over_every_other_file(self):
        self.write_factory()
        self.user_cfg.parent.mkdir(parents=True)
        self.user_cfg.write_text("{}", encoding="utf-8")
        explicit = self.root / "mine.json"
        self.assertEqual(cli.default_guardrails_path(str(explicit)), explicit)

    def test_the_factory_copy_is_used_when_neither_the_user_nor_the_studio_has_a_file(self):
        self.write_factory()
        self.assertEqual(cli.default_guardrails_path(), self.factory)

    def test_with_no_file_at_all_the_built_in_defaults_apply(self):
        gr = cli.GuardrailEngine()
        self.assertEqual(gr.policy["tools"], cli.DEFAULT_GUARDRAILS_POLICY["tools"])

    def test_tools_added_to_the_factory_copy_by_an_os_update_appear_while_the_users_values_stay(self):
        # An untouched copy written by the store long ago lacks a tool the OS update brought.
        old = json.loads((LLM_DIR / "guardrails.default.json").read_text(encoding="utf-8"))
        del old["tools"]["discover_spectranox_tools"]
        old["tools"]["run_whois"]["mode"] = "deny"            # the user's own choice
        old["network_scope"]["allowed_targets"] = ["lab.test"]  # the user's own list
        (self.kdir / "guardrails.json").write_text(json.dumps(old), encoding="utf-8")
        new = self.write_factory()
        new["tools"]["os_update_tool"] = {"mode": "allow", "ai_initiated_mode": "ask"}
        new["tools"]["run_whois"]["mode"] = "allow"
        new["meta"]["update_key"] = "from-the-update"
        self.write_factory(new)
        with mock.patch.object(cli, "DEFAULT_GUARDRAILS_POLICY", copy.deepcopy(cli.DEFAULT_GUARDRAILS_POLICY)) as builtin:
            builtin["tools"].pop("discover_spectranox_tools", None)
            gr = cli.GuardrailEngine()
        self.assertEqual(gr.policy_path, self.kdir / "guardrails.json")
        self.assertIn("os_update_tool", gr.policy["tools"])
        self.assertIn("discover_spectranox_tools", gr.policy["tools"])
        self.assertEqual(gr.policy["meta"]["update_key"], "from-the-update")
        self.assertEqual(gr.policy["tools"]["run_whois"]["mode"], "deny")
        self.assertEqual(gr.policy["network_scope"]["allowed_targets"], ["lab.test"])

    def test_a_guardrails_edit_made_on_the_command_line_is_seen_by_the_studio(self):
        factory = self.write_factory()
        self.store()
        gr = cli.GuardrailEngine()
        self.assertEqual(gr.policy_path, self.factory)
        with mock.patch("builtins.print"):
            self.assertEqual(cli.handle_guardrails_command(["set", "tools.run_whois.mode", "deny"], gr), 0)
        studio_file = self.kdir / "guardrails.json"
        self.assertEqual(gr.policy_path, studio_file)
        self.assertFalse(self.user_cfg.exists())
        self.assertEqual(json.loads(self.factory.read_text(encoding="utf-8")), factory)
        self.assertEqual(json.loads(studio_file.read_text(encoding="utf-8"))["tools"]["run_whois"]["mode"], "deny")
        fresh = custmod.CustomizationManager(self.kdir)
        self.assertEqual(fresh.get_topic(GR_TOPIC)["config"]["policy"]["tools"]["run_whois"]["mode"], "deny")
        # And the next command line run reads it back.
        self.assertEqual(cli.GuardrailEngine().policy["tools"]["run_whois"]["mode"], "deny")

    def test_a_command_line_edit_goes_to_the_users_config_file_when_that_file_exists(self):
        self.write_factory()
        self.user_cfg.parent.mkdir(parents=True)
        self.user_cfg.write_text("{}", encoding="utf-8")
        gr = cli.GuardrailEngine()
        gr.set_rule("tools.run_whois.mode", "deny")
        self.assertEqual(json.loads(self.user_cfg.read_text(encoding="utf-8"))["tools"]["run_whois"]["mode"], "deny")
        self.assertFalse((self.kdir / "guardrails.json").exists())

    def test_the_rule_is_written_down_in_both_places(self):
        for name in ("spectranox-cli.py", "spectranox_customization.py"):
            text = (LLM_DIR / name).read_text(encoding="utf-8")
            self.assertIn("Which guardrails file is used (one rule", text, name)


# ---------------------------------------------------------------------------
# C2: a tool switched off in the Studio is not offered and not run
# ---------------------------------------------------------------------------

class TestC2DisabledTools(_Isolated):
    def setUp(self) -> None:
        super().setUp()
        ethics = mock.Mock()
        ethics.compact_runtime_directive.return_value = ""
        for p in (mock.patch.object(cli, "get_ethics_policy", return_value=ethics),
                  mock.patch.object(cli, "get_os_actions", return_value=None)):
            p.start()
            self.addCleanup(p.stop)
        self.gr = cli.GuardrailEngine(policy_path=self.root / "policy.json")

    def test_a_tool_switched_off_in_the_studio_is_left_out_of_the_prompt_and_denied(self):
        cm = self.store()
        before = cli.get_active_system_prompt()
        self.assertIn('"tool":"run_whois"', before)
        self.assertNotEqual(self.gr.evaluate_action("run_whois", {"target": "example.com"})[0], "deny")
        cm.toggle_item(TOOLS_TOPIC, "run_whois")
        after = cli.get_active_system_prompt()
        self.assertNotIn('"tool":"run_whois"', after)
        self.assertIn('"tool":"run_nmap"', after)
        self.assertIn('"tool":"run_subdomains"', after)
        decision, reason = self.gr.evaluate_action("run_whois", {"target": "example.com"})
        self.assertEqual(decision, "deny")
        self.assertIn("switched off in the Spectranox Studio", reason)
        self.assertIn("customize toggle agentic_tools_and_routing run_whois", reason)
        self.assertEqual(reason.count(". "), 0, reason)

    def test_a_switched_off_tool_is_denied_without_loading_the_store(self):
        cm = self.store()
        cm.toggle_item(TOOLS_TOPIC, "open_app")
        with mock.patch.object(cli, "get_customization_manager", side_effect=AssertionError("store loaded")):
            self.assertEqual(self.gr.evaluate_action("open_app", {"app": "firefox"})[0], "deny")
            self.assertNotEqual(self.gr.evaluate_action("list_apps", {"query": ""})[0], "deny")

    def test_without_a_store_the_prompt_and_the_decisions_are_unchanged(self):
        with mock.patch.object(cli, "get_customization_manager", return_value=None):
            self.assertEqual(cli._studio_disabled_tools(), set())
            self.assertIn('"tool":"run_whois"', cli.get_active_system_prompt())
            self.assertNotEqual(self.gr.evaluate_action("run_whois", {"target": "example.com"})[0], "deny")


# ---------------------------------------------------------------------------
# C3: banner_tagline, default_nmap_profile, default_ollama_endpoints have an effect
# ---------------------------------------------------------------------------

class TestC3EcosystemSettings(_Isolated):
    def set_eco(self, **values) -> None:
        cm = self.store()
        data = cm.get_topic(ECO_TOPIC)
        data["config"].update(values)
        cm.save_topic(ECO_TOPIC, data)

    def banner(self) -> str:
        out = io.StringIO()
        with mock.patch.object(cli, "_route_banner_note", return_value=""), \
                mock.patch.object(cli, "get_guardrails", return_value=cli.GuardrailEngine(policy_path=self.root / "p.json")), \
                contextlib.redirect_stdout(out):
            cli.print_banner("http://h:1", "1", "demo", ["demo"])
        return out.getvalue()

    def test_a_tagline_set_in_the_studio_is_printed_in_the_banner(self):
        self.set_eco(banner_tagline="Lab four: web targets only")
        self.assertIn("Lab four: web targets only", self.banner())

    def test_the_banner_is_unchanged_with_the_default_tagline_or_without_a_store(self):
        self.store()
        with_default = self.banner()
        with mock.patch.object(cli, "get_customization_manager", return_value=None):
            without = self.banner()
        self.assertEqual(with_default, without)
        # The start-up output is the branding block (name, tagline, tool counts,
        # company, website) followed by the one-line status the command needs. With
        # no studio tagline set, no extra eco tagline line is added.
        self.assertIn("SECURITY OS v1.0", with_default)
        self.assertIn("2,000+ Security Tools", with_default)
        self.assertIn("AI ready: demo", with_default)
        self.assertTrue(with_default.rstrip().endswith("/help"))

    def run_chat(self, argv: list[str]) -> str:
        with mock.patch.object(cli, "detect_ollama", return_value=(None, [], "")), \
                mock.patch.object(cli, "select_chat_model", return_value=None), \
                mock.patch.object(cli, "run_interactive_session") as session:
            self.assertEqual(cli.main(argv), 0)
        return session.call_args.kwargs["nmap_profile"]

    def test_the_stored_nmap_profile_is_used_when_no_profile_is_given(self):
        self.set_eco(default_nmap_profile="web")
        self.assertEqual(self.run_chat(["chat"]), "web")
        self.assertEqual(self.run_chat(["chat", "--nmap-profile", "full"]), "full")

    def test_the_nmap_profile_stays_quick_by_default_and_without_a_store(self):
        self.store()
        self.assertEqual(self.run_chat(["chat"]), "quick")
        with mock.patch.object(cli, "get_customization_manager", return_value=None):
            self.assertEqual(self.run_chat(["chat"]), "quick")

    def probe_order(self) -> list[str]:
        calls: list[str] = []

        def probe(url, timeout=0):
            calls.append(url.rstrip("/"))
            return False, [], ""

        real_exists = Path.exists
        os_config_files = {"/workspace/os-config.env", "/etc/spectranox/os-config.env"}

        def exists(p, *a, **kw):  # the machine's own os-config.env files are left out of the test
            return False if str(p).replace("\\", "/") in os_config_files else real_exists(p, *a, **kw)

        with mock.patch.object(cli, "probe_ollama", side_effect=probe), \
                mock.patch.object(Path, "exists", exists):
            self.assertEqual(cli._detect_ollama_legacy(), (None, [], ""))
        return calls

    def test_stored_ollama_endpoints_are_tried_after_the_environment_and_before_the_built_in_ones(self):
        self.set_eco(default_ollama_endpoints=["http://192.0.2.7:11434"])
        os.environ["OLLAMA_HOST"] = "http://198.51.100.1:11434"
        calls = self.probe_order()
        self.assertEqual(calls, ["http://198.51.100.1:11434", "http://192.0.2.7:11434",
                                 "http://ollama:11434", "http://10.0.2.2:11434", "http://127.0.0.1:11434"])

    def test_the_probe_order_is_unchanged_with_the_default_endpoints_or_without_a_store(self):
        self.store()
        with_default = self.probe_order()
        with mock.patch.object(cli, "get_customization_manager", return_value=None):
            without = self.probe_order()
        self.assertEqual(with_default, without)


# ---------------------------------------------------------------------------
# C4: helper modules that fail to load are reported; root never loads from <knowledge>/bin
# ---------------------------------------------------------------------------

class TestC4ModuleLoadFailures(_Isolated):
    def setUp(self) -> None:
        super().setUp()
        p = mock.patch.object(cli, "MODULE_LOAD_FAILURES", {}, create=True)
        p.start()
        self.addCleanup(p.stop)

    def test_a_lazy_module_that_fails_to_load_is_recorded_with_one_line(self):
        with mock.patch.object(cli, "_load_sibling", side_effect=ImportError("cannot import x\nsecond line")), \
                mock.patch.dict(cli._LAZY_MODULES, {}, clear=False):
            self.assertIsNone(cli._lazy_module("spectranox_missing_for_test"))
        # What is kept for showing is a code; why it did not load is for the root-only detail log.
        self.assertEqual(cli.MODULE_LOAD_FAILURES["spectranox_missing_for_test"], "not_loaded")

    def test_the_customization_and_tool_modules_that_fail_to_import_are_recorded(self):
        with mock.patch.dict(sys.modules, {"spectranox_customization": None, "spectranox_kali_tools": None}), \
                mock.patch.object(cli, "get_os_actions", return_value=None):
            self.assertIsNone(cli.get_customization_manager(reload=True))
            self.assertIsNone(cli.get_spectranox_tools())
        self.assertIn("spectranox_customization", cli.MODULE_LOAD_FAILURES)
        self.assertIn("spectranox_kali_tools", cli.MODULE_LOAD_FAILURES)

    def test_with_the_debug_switch_root_sees_the_failure_once_on_a_terminal(self):
        # The debug switch is the guard's: root, SPECTRANOX_DEBUG=1 and a terminal (all three).
        from plain_text_checks import FakeTerminal
        os.environ["SPECTRANOX_DEBUG"] = "1"
        err = FakeTerminal()
        with mock.patch.dict(sys.modules, {"spectranox_kali_tools": None}), \
                mock.patch.object(cli, "get_os_actions", return_value=None), \
                mock.patch.object(cli._detail_guard(), "_is_root", return_value=True), \
                contextlib.redirect_stderr(err):
            cli.get_spectranox_tools()
            cli.get_spectranox_tools()
        lines = [ln for ln in err.getvalue().splitlines() if "spectranox_kali_tools" in ln]
        self.assertEqual(len(lines), 1, err.getvalue())

    def test_with_the_debug_switch_a_user_without_root_rights_sees_nothing(self):
        from plain_text_checks import FakeTerminal
        os.environ["SPECTRANOX_DEBUG"] = "1"
        for root, stream in ((False, FakeTerminal()), (True, io.StringIO())):   # not root; root without a terminal
            cli.MODULE_LOAD_FAILURES.clear()
            with mock.patch.dict(sys.modules, {"spectranox_kali_tools": None}), \
                    mock.patch.object(cli, "get_os_actions", return_value=None), \
                    mock.patch.object(cli._detail_guard(), "_is_root", return_value=root), \
                    contextlib.redirect_stderr(stream):
                cli.get_spectranox_tools()
            self.assertEqual(stream.getvalue(), "", (root, type(stream).__name__))

    def test_without_spectranox_debug_nothing_is_printed(self):
        err = io.StringIO()
        with mock.patch.dict(sys.modules, {"spectranox_kali_tools": None}), \
                mock.patch.object(cli, "get_os_actions", return_value=None), \
                contextlib.redirect_stderr(err):
            cli.get_spectranox_tools()
        self.assertEqual(err.getvalue(), "")

    def test_the_status_command_lists_each_failed_module_on_one_line(self):
        cli.MODULE_LOAD_FAILURES["spectranox_kali_tools"] = "not_loaded"
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["/status", "/exit"]), \
                mock.patch.object(cli, "detect_ollama", return_value=(None, [], "")), \
                mock.patch.object(cli, "select_chat_model", return_value=None), \
                mock.patch.object(cli, "print_banner"), \
                mock.patch.object(cli, "get_guardrails", return_value=cli.GuardrailEngine(policy_path=self.root / "p.json")), \
                contextlib.redirect_stdout(out):
            cli.run_interactive_session(None, "", None, [])
        # The part is named by what it does; its module file's name (which names the base system) is not shown.
        lines = [ln for ln in out.getvalue().splitlines() if "The Spectranox tools part of Spectranox AI" in ln]
        self.assertEqual(len(lines), 1)
        self.assertIn("is not working on this computer", lines[0])
        self.assertNotIn("ImportError", out.getvalue())
        self.assertNotIn("spectranox_kali_tools", out.getvalue())

    def test_the_status_lines_name_each_part_by_what_it_does(self):
        for module in ("spectranox_kali_tools", "spectranox_os_actions", "spectranox_customization", "spectranox_owasp",
                       "spectranox_no_label_a", "spectranox_no_label_b"):
            cli.MODULE_LOAD_FAILURES[module] = "not_loaded"
        tail = (" of Spectranox AI is not working on this computer. Restart the computer; if it stays that way, "
                "update or reinstall Spectranox.")
        self.assertEqual(cli.module_load_failure_lines(), [       # in the order of the modules' names
            "The AI customization part" + tail,
            "The Spectranox tools part" + tail,
            "A part" + tail,                                      # two parts without a name: said once
            "The desktop actions part" + tail,
            "The report part" + tail,
        ])
        for line in cli.module_load_failure_lines():              # never a module's file name or the reason
            self.assertNotIn("spectranox_", line)

    def test_the_customize_doctor_command_lists_failed_modules(self):
        self.store()
        cli.MODULE_LOAD_FAILURES["spectranox_owasp"] = "not_loaded"
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.handle_customize_command(["doctor"])
        self.assertIn("The report part of Spectranox AI is not working on this computer.", out.getvalue())
        self.assertNotIn("spectranox_owasp", out.getvalue())

    def _search_path_after_load(self, euid: int) -> list[str]:
        bin_dir = self.kdir / "bin"
        bin_dir.mkdir()
        with mock.patch.object(sys, "path", [p for p in sys.path if p != str(bin_dir)]), \
                mock.patch("os.geteuid", return_value=euid, create=True), \
                mock.patch.object(cli, "_OS_ACTIONS_MOD", None):
            cli.get_os_actions()
            cli.get_customization_manager(reload=True)
            return list(sys.path)

    def test_a_root_command_line_never_adds_the_user_writable_knowledge_bin_folder_to_the_search_path(self):
        self.assertNotIn(str(self.kdir / "bin"), self._search_path_after_load(0))

    def test_a_desktop_user_command_line_still_uses_the_knowledge_bin_folder(self):
        self.assertIn(str(self.kdir / "bin"), self._search_path_after_load(1000))


# ---------------------------------------------------------------------------
# C5: the three copies of the guardrail defaults agree
# ---------------------------------------------------------------------------

def _shape_differences(named: dict[str, dict]) -> list[str]:
    diffs: list[str] = []
    names = list(named)
    first = names[0]

    def keys_at(pol: dict, section: str) -> set[str]:
        val = pol.get(section)
        return set(val) if isinstance(val, dict) else set()

    sections = set().union(*(set(p) for p in named.values()))
    for other in names[1:]:
        a, b = named[first], named[other]
        for sec in sorted(sections):
            if (sec in a) != (sec in b):
                diffs.append(f"section {sec}: in {first}={sec in a}, in {other}={sec in b}")
                continue
            ka, kb = keys_at(a, sec), keys_at(b, sec)
            for k in sorted(ka ^ kb):
                diffs.append(f"{sec}.{k}: only in {first if k in ka else other} ({first} vs {other})")
        ta, tb = a.get("tools", {}), b.get("tools", {})
        for tool in sorted(set(ta) & set(tb)):
            for fld in ("mode", "ai_initiated_mode"):
                if ta[tool].get(fld) != tb[tool].get(fld):
                    diffs.append(f"tools.{tool}.{fld}: {first}={ta[tool].get(fld)} {other}={tb[tool].get(fld)}")
    return diffs


class TestAuditOutputHashAndCtfOptions(_Isolated):
    """Two more settings that did nothing: the audit switch for output hashes, and --model on ctf."""

    def audit_lines(self, gr) -> list:
        path = gr.audit_log_path()
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def test_a_tool_run_is_recorded_with_the_hash_of_its_output(self):
        gr = cli.GuardrailEngine(policy_path=self.root / "p.json")
        with mock.patch.object(cli, "get_guardrails", return_value=gr), \
                mock.patch.object(cli, "_run_targeted_action", return_value=("PORT 22 open", "nmap")), \
                mock.patch("builtins.print"):
            out, label = cli.execute_targeted_action("run_nmap", {"target": "10.0.0.5"}, None, None)
        self.assertEqual((out, label), ("PORT 22 open", "nmap"))
        results = [r for r in self.audit_lines(gr) if r["decision"] == "RESULT"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["tool"], "run_nmap")
        import hashlib
        self.assertEqual(results[0]["output_sha256"], hashlib.sha256(b"PORT 22 open").hexdigest())
        self.assertNotIn("PORT 22", json.dumps(results[0]))          # the hash, never the output itself

    def test_the_switch_turns_the_record_off(self):
        gr = cli.GuardrailEngine(policy_path=self.root / "p.json")
        gr.policy.setdefault("audit", {})["log_tool_output_hash"] = False
        with mock.patch.object(cli, "get_guardrails", return_value=gr), \
                mock.patch.object(cli, "_run_targeted_action", return_value=("x", "y")), \
                mock.patch("builtins.print"):
            cli.execute_targeted_action("run_nmap", {"target": "10.0.0.5"}, None, None)
        self.assertEqual([r for r in self.audit_lines(gr) if r["decision"] == "RESULT"], [])

    def test_the_ctf_command_takes_the_model_and_host_options_like_the_others(self):
        seen = {}

        def fake_ctf(*args, **kwargs):
            seen["called"] = True
            return 0

        with mock.patch.object(cli, "detect_ollama", return_value=("http://127.0.0.1:1", ["demo:latest"], "x")), \
                mock.patch.object(cli, "select_chat_model", side_effect=lambda models, requested=None: seen.setdefault("requested", requested) or "demo:latest"), \
                mock.patch("builtins.print"):
            runner = next((n for n in ("run_ctf_engagement", "run_ctf", "handle_ctf_command") if hasattr(cli, n)), None)
            self.assertIsNotNone(runner, "the ctf entry point was renamed: update this test")
            with mock.patch.object(cli, runner, side_effect=fake_ctf):
                rc = cli.main(["--policy", str(self.root / "p.json"), "ctf", "--model", "demo", "--host",
                               "http://127.0.0.1:1", "http://lab.localhost:8088/"])
        self.assertIn(rc, (0, None))
        self.assertTrue(seen.get("called"))
        self.assertEqual(seen.get("requested"), "demo")


class TestC5GuardrailDefaultsAgree(unittest.TestCase):
    def test_the_command_line_the_store_and_the_json_file_have_the_same_tools_modes_and_keys(self):
        named = {
            "spectranox-cli.py": cli.DEFAULT_GUARDRAILS_POLICY,
            "spectranox_defaults.py": defaults.default_guardrails_policy_dict(),
            "guardrails.default.json": json.loads((LLM_DIR / "guardrails.default.json").read_text(encoding="utf-8")),
        }
        diffs = _shape_differences(named)
        self.assertEqual(diffs, [], "\n".join(diffs))

    def test_the_comparison_names_what_differs(self):
        a = copy.deepcopy(cli.DEFAULT_GUARDRAILS_POLICY)
        b = copy.deepcopy(a)
        b["tools"]["run_whois"]["mode"] = "deny"
        del b["meta"]["preset"]
        diffs = _shape_differences({"x": a, "y": b})
        self.assertTrue(any("run_whois.mode" in d for d in diffs))
        self.assertTrue(any("meta.preset" in d for d in diffs))

    def test_every_copy_has_the_permission_mode_the_command_line_reads(self):
        self.assertEqual(defaults.default_guardrails_policy_dict()["meta"]["permission_mode"], "ask")
        js = json.loads((LLM_DIR / "guardrails.default.json").read_text(encoding="utf-8"))
        self.assertEqual(js["meta"]["permission_mode"], "ask")


# ---------------------------------------------------------------------------
# C6a: an explicit `deepseek-ctl use <tier>` choice is honoured by the command line
# ---------------------------------------------------------------------------

class TestC6aActiveTier(_Isolated):
    MODELS = ["spectranox-security-ai:latest", "spectranox-deepseek-8b", "deepseek-r1:8b", "deepseek-r1:7b"]

    def pick(self, models: list[str]) -> str | None:
        return cli._pick_chat_model(models, None, None)

    def write_tier(self, tier: str) -> None:
        f = self.home / ".config" / "spectranox" / "active-tier"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(tier + "\n", encoding="utf-8")

    def test_an_explicit_tier_choice_comes_before_the_latest_default(self):
        self.store()
        self.write_tier("8b")
        self.assertEqual(self.pick(self.MODELS), "spectranox-deepseek-8b")

    def test_an_explicit_tier_choice_finds_a_profile_under_the_old_name(self):
        self.write_tier("7b")
        with mock.patch.object(cli, "get_customization_manager", return_value=None):
            self.assertEqual(self.pick(["spectranox-security-ai:latest", "spectranox-security-ai:7b"]), "spectranox-security-ai:7b")

    def test_an_explicit_tier_with_no_installed_model_falls_back_to_the_usual_order(self):
        self.write_tier("1.5b")
        self.assertEqual(self.pick(self.MODELS), "spectranox-security-ai:latest")

    def test_without_the_tier_file_the_latest_default_still_wins(self):
        self.store()
        self.assertEqual(self.pick(self.MODELS), "spectranox-security-ai:latest")
        os.environ["DEEPSEEK_DEFAULT_TIER"] = "8b"
        self.assertEqual(self.pick(self.MODELS), "spectranox-security-ai:latest")
        with mock.patch.object(cli, "get_customization_manager", return_value=None):
            self.assertEqual(self.pick(self.MODELS), "spectranox-security-ai:latest")


# ---------------------------------------------------------------------------
# C6b, C6c: deepseek-ctl.sh with stub curl and ollama programs
# ---------------------------------------------------------------------------

STUB_CURL = r"""#!/usr/bin/env bash
# Stub curl for tests: logs each request and answers from files; never opens a socket.
method=GET; url=""; data=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -X) method="$2"; shift 2 ;;
    -d) data="$2"; shift 2 ;;
    # deepseek-ctl hands a question over on standard input (a long one does not fit into an argument)
    --data-binary) data="$2"; [[ "$data" == "@-" ]] && data="$(cat)"; shift 2 ;;
    -H|--max-time) shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s %s %s\n' "$method" "$url" "$(printf '%s' "$data" | tr -d '\n')" >> "$STUB_LOG"
case "$url" in
  */api/version) echo '{"version":"0.0-stub"}' ;;
  */api/tags) cat "$STUB_TAGS" ;;
  */api/ps) echo '{"models":[]}' ;;
  */api/create) echo '{"status":"success"}' ;;
  */api/generate) echo '{"response":"stub-answer"}' ;;
  */api/delete) echo '{}' ;;
  *) exit 7 ;;
esac
"""

STUB_OLLAMA = """#!/usr/bin/env bash
printf 'ollama %s\\n' "$*" >> "$STUB_LOG"
exit 0
"""


class _DeepseekCtl(unittest.TestCase):
    SCRIPT = LLM_DIR / "deepseek-ctl.sh"

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name, body in (("curl", STUB_CURL), ("ollama", STUB_OLLAMA)):
            p = self.bin / name
            p.write_text(body, encoding="utf-8", newline="\n")
            p.chmod(0o755)
        self.log = self.root / "requests.log"
        self.log.write_text("", encoding="utf-8")
        self.tags = self.root / "tags.json"
        self.cfg = self.root / "os-config.env"
        self.cfg.write_text("# empty\n", encoding="utf-8")
        self.state = self.root / "xdg-config" / "spectranox"

    def set_models(self, names: list[str]) -> None:
        self.tags.write_text(json.dumps({"models": [{"name": n, "size": 1} for n in names]}), encoding="utf-8")

    def run_ctl(self, *args: str) -> subprocess.CompletedProcess:
        env = {
            "PATH": f"{self.bin}:/usr/bin:/bin",
            "HOME": str(self.root / "home"),
            "XDG_CONFIG_HOME": str(self.root / "xdg-config"),
            "OS_CONFIG_FILE": str(self.cfg),
            "OLLAMA_HOST": "http://ollama-stub.invalid:11434",
            "STUB_LOG": str(self.log),
            "STUB_TAGS": str(self.tags),
        }
        return subprocess.run(["bash", str(self.SCRIPT), *args], env=env, capture_output=True, text=True, timeout=60)

    def requests(self, path: str) -> list[str]:
        return [ln for ln in self.log.read_text(encoding="utf-8").splitlines() if path in ln]


@unittest.skipUnless(Path("/bin/bash").exists() or Path("/usr/bin/bash").exists(), "needs bash")
class TestC6DeepseekCtl(_DeepseekCtl):
    def test_the_script_parses(self):
        res = subprocess.run(["bash", "-n", str(self.SCRIPT)], capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_c6b_a_leftover_use_profile_file_no_longer_switches_to_the_raw_model(self):
        self.set_models(["deepseek-r1:7b", "spectranox-deepseek-7b"])
        self.state.mkdir(parents=True)
        (self.state / "use-profile").write_text("raw\n", encoding="utf-8")
        res = self.run_ctl("ask", "hello")
        self.assertEqual(res.returncode, 0, res.stderr)
        gen = self.requests("/api/generate")
        self.assertEqual(len(gen), 1)
        self.assertIn('"model":"spectranox-deepseek-7b"', gen[0].replace(" ", ""))
        self.assertNotIn("use-profile", self.SCRIPT.read_text(encoding="utf-8"))

    def test_c6b_the_raw_flag_still_uses_the_base_model(self):
        self.set_models(["deepseek-r1:7b", "spectranox-deepseek-7b"])
        res = self.run_ctl("ask", "--raw", "hello")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('"model":"deepseek-r1:7b"', self.requests("/api/generate")[0].replace(" ", ""))

    def test_c6c_new_profiles_are_created_under_the_deepseek_name_never_the_catalog_name(self):
        self.set_models(["deepseek-r1:1.5b", "deepseek-r1:7b", "deepseek-r1:8b",
                         "spectranox-security-ai:latest", "spectranox-security-ai:previous",
                         "spectranox-security-ai:4b-v1.2.0"])
        res = self.run_ctl("apply-profiles")
        self.assertEqual(res.returncode, 0, res.stderr)
        created = [json.loads(ln.split(" ", 2)[2])["model"] for ln in self.requests("/api/create")]
        self.assertEqual(created, ["spectranox-deepseek-1.5b", "spectranox-deepseek-7b", "spectranox-deepseek-8b"])
        self.assertEqual(self.requests("/api/delete"), [])

    def test_c6c_a_profile_that_exists_under_the_old_name_is_still_found_and_used(self):
        self.set_models(["deepseek-r1:7b", "spectranox-security-ai:7b", "spectranox-security-ai:latest"])
        res = self.run_ctl("ask", "hello")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn('"model":"spectranox-security-ai:7b"', self.requests("/api/generate")[0].replace(" ", ""))
        res = self.run_ctl("use", "7b")
        self.assertEqual(res.returncode, 0, res.stderr)
        # "use" no longer prints the engine's name of the model (review rv4-5); the status does.
        self.assertNotIn("spectranox-security-ai", res.stdout)
        self.assertIn("7b -> spectranox-security-ai:7b", self.run_ctl("status").stdout)

    def test_c6_list_and_status_show_the_profile_in_use(self):
        self.set_models(["deepseek-r1:7b", "spectranox-security-ai:7b", "deepseek-r1:8b"])
        res = self.run_ctl("list")
        self.assertEqual(res.returncode, 0, res.stderr)
        # The list is in everyday words and names no model of the engine (review rv4-5): a size
        # whose profile exists (here under the old name) is "yes", one without a profile "yes, not
        # set up yet". Which profile is used is shown by the status below.
        row7 = next(ln for ln in res.stdout.splitlines() if ln.startswith("7b "))
        self.assertRegex(row7, r"^7b\s+yes\s+yes$")
        row8 = next(ln for ln in res.stdout.splitlines() if ln.startswith("8b "))
        self.assertRegex(row8, r"^8b\s+yes, not set up yet$")
        self.assertNotIn("spectranox-security-ai", res.stdout)
        res = self.run_ctl("status")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("7b -> spectranox-security-ai:7b", res.stdout)
        self.assertNotIn("Profile Mode", res.stdout)

    def test_c6c_the_new_name_wins_when_both_profiles_exist(self):
        self.set_models(["deepseek-r1:7b", "spectranox-security-ai:7b", "spectranox-deepseek-7b"])
        self.run_ctl("ask", "hello")
        self.assertIn('"model":"spectranox-deepseek-7b"', self.requests("/api/generate")[0].replace(" ", ""))

    def test_c6c_removing_a_tier_never_deletes_a_catalog_model(self):
        self.set_models(["deepseek-r1:7b", "spectranox-deepseek-7b", "spectranox-security-ai:latest",
                         "spectranox-security-ai:previous"])
        res = self.run_ctl("rm", "7b")
        self.assertEqual(res.returncode, 0, res.stderr)
        deleted = [json.loads(ln.split(" ", 2)[2])["model"] for ln in self.requests("/api/delete")]
        self.assertEqual(sorted(deleted), ["deepseek-r1:7b", "spectranox-deepseek-7b"])

    def test_c6c_the_script_refuses_to_write_a_catalog_alias(self):
        text = self.SCRIPT.read_text(encoding="utf-8")
        self.assertTrue("spectranox-security-ai:latest|spectranox-security-ai:previous" in text,
                        "deepseek-ctl.sh has no guard for the catalog aliases")


# ---------------------------------------------------------------------------
# C7: "customize studio" points at the link the Studio prints, not a bare address
# ---------------------------------------------------------------------------

class TestC7StudioLink(_Isolated):
    def test_the_customize_studio_command_does_not_print_a_bare_address(self):
        self.store()
        out = io.StringIO()
        with mock.patch.object(cli, "_find_studio_script", return_value=LLM_DIR / "spectranox-studio.py"), \
                mock.patch.object(cli.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run, \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(cli.handle_customize_command(["studio", "--port", "17999"]), 0)
        text = out.getvalue()
        self.assertNotIn("http://127.0.0.1", text)
        self.assertIn("link", text)
        self.assertIn("17999", run.call_args.args[0])

    def test_the_readme_and_the_manage_help_do_not_present_a_bare_address(self):
        if not (CUSTOM_OS_DIR / "README.md").exists() or not (CUSTOM_OS_DIR / "manage.ps1").exists():
            self.skipTest("README.md and manage.ps1 are not in this tree (the builder mounts llm and live-build only)")
        readme = (CUSTOM_OS_DIR / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("Studio (127.0.0.1:17425)", readme)
        start = readme.index("### Interactive Web Customization Studio")
        section = readme[start:readme.index("###", start + 5)]
        self.assertIn("token", section)
        manage = (CUSTOM_OS_DIR / "manage.ps1").read_text(encoding="utf-8")
        line = next(ln for ln in manage.splitlines() if ln.strip().startswith("studio [--port"))
        self.assertIn("link", line)
        self.assertNotIn("(127.0.0.1)", line)


# ---------------------------------------------------------------------------
# C8: skipped workflows and the fallback store are shown
# ---------------------------------------------------------------------------

class TestC8ImportAndStoreNotices(_Isolated):
    def bad_bundle(self, cm) -> dict:
        bundle = cm.export_bundle()
        bundle["topics"][WF_TOPIC]["config"]["workflows"].append(
            {"id": "evil", "title": "Evil", "filename": "../../outside.md", "enabled": True})
        return bundle

    def test_customize_import_says_which_workflows_were_skipped(self):
        cm = self.store()
        path = self.root / "bundle.json"
        path.write_text(json.dumps(self.bad_bundle(cm)), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(cli.handle_customize_command(["import", str(path)]), 0)
        lines = [ln for ln in out.getvalue().splitlines() if "evil" in ln]
        self.assertEqual(len(lines), 1, out.getvalue())
        self.assertIn("../../outside.md", lines[0])

    def test_a_clean_import_says_nothing_about_skipped_workflows(self):
        cm = self.store()
        path = self.root / "bundle.json"
        path.write_text(json.dumps(cm.export_bundle()), encoding="utf-8")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            cli.handle_customize_command(["import", str(path)])
        self.assertNotIn("kipped", out.getvalue())

    def fallback_kdir(self) -> Path:
        blocker = self.root / "a-regular-file"
        blocker.write_text("not a folder", encoding="utf-8")
        kdir = blocker / "knowledge"
        os.environ["SPECTRANOX_KNOWLEDGE_DIR"] = str(kdir)
        return kdir

    def test_customize_status_says_when_the_fallback_store_is_used(self):
        self.fallback_kdir()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.handle_customize_command(["status"])
        text = out.getvalue()
        self.assertIn(str(self.root / "xdg-data" / "spectranox"), text)       # the status line "Knowledge Store"
        self.assertIn("Your changes are kept in your home folder, because the shared knowledge folder cannot "
                      "be written to.", text)

    def test_customize_status_says_nothing_about_a_fallback_when_the_store_is_in_place(self):
        self.store()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.handle_customize_command(["status"])
        self.assertNotIn("not writable", out.getvalue())

    def studio(self, kdir: Path):
        server, token, cm, _ = studio_mod.make_studio_server(kdir, host="127.0.0.1", port=0)
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        def req(method: str, path: str, body: dict | None = None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            hdrs = {"Host": f"127.0.0.1:{port}", "X-Spectranox-Token": token}
            data = None
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            try:
                conn.request(method, path, body=data, headers=hdrs)
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()

        return cm, req

    def test_the_studio_overview_says_when_the_fallback_store_is_used(self):
        cm, req = self.studio(self.fallback_kdir())
        st, ov = req("GET", "/api/overview")
        self.assertEqual(st, 200)
        # One plain sentence: no folder and none of the system's own error text.
        self.assertEqual(ov["store_notice"], "Your changes are kept in your home folder, because the shared "
                                             "knowledge folder cannot be written to.")
        self.assertNotIn(str(cm.store_dir), ov["store_notice"])

    def test_the_studio_overview_has_no_notice_for_a_store_in_place(self):
        _, req = self.studio(self.kdir)
        self.assertEqual(req("GET", "/api/overview")[1]["store_notice"], "")

    def test_the_studio_import_result_says_which_workflows_were_skipped(self):
        cm, req = self.studio(self.kdir)
        st, res = req("POST", "/api/import", self.bad_bundle(cm))
        self.assertEqual(st, 200)
        self.assertIn("../../outside.md", res["skipped_notice"])
        st, res = req("POST", "/api/import", cm.export_bundle())
        self.assertEqual(res["skipped_notice"], "")

    def test_the_studio_page_shows_both_notices(self):
        src = (LLM_DIR / "spectranox-studio.py").read_text(encoding="utf-8")
        self.assertIn("OVERVIEW.store_notice", src)
        self.assertIn("r.skipped_notice", src)


# ---------------------------------------------------------------------------
# C9: sign-iso.sh tells how to get the vendor key back
# ---------------------------------------------------------------------------

@unittest.skipUnless(Path("/bin/bash").exists() or Path("/usr/bin/bash").exists(), "needs bash")
class TestC9SignIsoMessage(unittest.TestCase):
    def test_a_missing_vendor_key_names_the_backup_and_the_first_set_up_switch(self):
        script = CUSTOM_OS_DIR / "live-build" / "security" / "sign-iso.sh"
        with tempfile.TemporaryDirectory() as tmp:
            iso = Path(tmp) / "test.iso"
            iso.write_bytes(b"iso")
            keys = Path(tmp) / "keys"
            keys.mkdir()
            res = subprocess.run(["bash", str(script), str(iso), str(keys)], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 1)
        self.assertNotIn("sign-manifest.sh creates it", res.stderr)
        self.assertIn("backup", res.stderr)
        self.assertIn("SPECTRANOX_NEW_VENDOR_KEY=yes", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
