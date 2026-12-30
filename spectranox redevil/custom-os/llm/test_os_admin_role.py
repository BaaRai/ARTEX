#!/usr/bin/env python3
"""The administrator of the OS on the laptop (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 1): who is
one, and that training and customizing is refused to everybody else, wherever it is asked from.

Everything runs in temp folders; the license server, the service and the desktop are stand-ins.
Run as root in the build container (like the other tests of the control service).
"""
import ast
import contextlib
import http.client
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import test_spectranox_control_daemon as base
import test_spectranox_guard as guard_tests

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SENTENCE = "Only an administrator can change this."
KEY = guard_tests.KEY
dmod, hub = base.dmod, base.hub


def load(filename, name):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


cli = load("spectranox-cli.py", "spectranox_cli_role_test")
studio = load("spectranox-studio.py", "spectranox_studio_role_test")
import spectranox_customization as custom  # noqa: E402
import spectranox_os_actions as actions  # noqa: E402


def printed(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = fn(*args)
        except SystemExit as exc:
            code = 1 if isinstance(exc.code, str) else exc.code
            if isinstance(exc.code, str):
                err.write(exc.code + "\n")
    return code, re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue() + err.getvalue())


# ------------------------------------------------------------------ the license gives the role
class TheRoleOfALicense(guard_tests.Sandbox):
    server = guard_tests.Activation.server

    def setUp(self):
        super().setUp()
        self.g = guard_tests.g
        self.h = self.g.license_key_hash(KEY)
        self.enterContext(mock.patch.object(self.g, "_firebase_put", return_value=True))

    def activate(self, **record):
        with self.server({self.h: {"issued": True, **record}}):
            self.assertTrue(self.g.activate_license(KEY, self.cfg)["ok"])

    def recheck(self, **record):
        with self.server({self.h: {"issued": True, **record}}):
            return self.g.recheck_license(self.cfg)

    def test_both_roles_make_an_administrator_at_activation(self):
        for role in ("admin", "super_admin"):
            self.activate(role=role)
            self.assertEqual(self.g.load_license_state()["role"], role)
            self.assertIs(self.g.is_os_admin(self.cfg), True)

    def test_anything_else_is_an_ordinary_user(self):
        for role in (None, "", "user", "Admin", " admin", "admin ", "root", True, 1, ["admin"], {"admin": True}):
            self.activate(**({} if role is None else {"role": role}))
            self.assertEqual(self.g.load_license_state()["role"], "", role)
            self.assertIs(self.g.is_os_admin(self.cfg), False, role)

    def test_the_recheck_gives_and_takes_the_role(self):
        self.activate()
        self.recheck(role="admin")
        self.assertTrue(self.g.is_os_admin(self.cfg))
        self.recheck()
        self.assertFalse(self.g.is_os_admin(self.cfg))

    def test_without_an_answer_the_last_verified_role_stays(self):
        self.activate(role="admin")
        with self.server(fail=OSError("unreachable")):
            self.g.recheck_license(self.cfg)
        self.assertTrue(self.g.is_os_admin(self.cfg))

    def test_a_license_that_is_no_longer_good_gives_no_role(self):
        for bad in ({"revoked": True}, {"status": "revoked"}, {"status": "suspended"}, {"status": "expired"},
                    {"expires": "2001-01-01"}, {"expires": "some day"},
                    {"devices": {self.g.machine_id(): {"blocked": True}}}):
            record = {"issued": True, "role": "admin", **bad}
            self.assertEqual(self.g.license_role(record), "", bad)
            self.activate(role="admin")
            self.recheck(**record)
            self.assertFalse(self.g.is_os_admin(self.cfg), bad)

    def test_a_block_of_another_computer_changes_nothing_here(self):
        self.assertEqual(self.g.license_role({"role": "admin", "devices": {"f" * 24: {"blocked": True}}}), "admin")
        for odd in (None, "admin", [], 5):
            self.assertEqual(self.g.license_role(odd), "")

    def test_a_restored_license_brings_its_role(self):
        with mock.patch.object(self.g, "_raw_machine_source", return_value="dmi:test"):
            m = self.g.machine_id()
            with self.server({self.h: {"issued": True, "role": "super_admin"}},
                             {m: {"key_hash": self.h, "activated": "2026-01-01T00:00:00Z"}}):
                self.assertTrue(self.g.restore_activation(self.cfg)["ok"])
            self.assertTrue(self.g.is_os_admin(self.cfg))

    def test_an_old_state_an_odd_state_and_a_damaged_file_are_an_ordinary_user(self):
        self.assertFalse(self.g.is_os_admin(self.cfg))                  # never activated
        self.activate(role="admin")
        path = self.g.LICENSE_STATE_PATH
        good = json.loads(path.read_text(encoding="utf-8"))
        old = {k: v for k, v in good.items() if k != "role"}
        for state in (old, {**good, "role": True}, {**good, "role": ["admin"]}, {**good, "role": "ADMIN"},
                      {**good, "revoked": True}, [], "admin"):
            path.write_text(json.dumps(state), encoding="utf-8")
            self.assertIs(self.g.is_os_admin(self.cfg), False, state)
        for raw in (b"", b"{", b"\xff\xfe\x00"):
            path.write_bytes(raw)
            self.assertIs(self.g.is_os_admin(self.cfg), False, raw)

    def test_the_database_lets_no_laptop_write_a_license(self):
        rules = json.loads((ROOT / "live-build/security/firebase-rules.json").read_text(encoding="utf-8"))

        def nodes(tree, name):
            for key, value in tree.items() if isinstance(tree, dict) else ():
                if key == name:
                    yield value
                yield from nodes(value, name)
        found = list(nodes(rules, "licenses"))
        self.assertTrue(found)

        def writes(tree):
            for key, value in tree.items() if isinstance(tree, dict) else ():
                if key == ".write":
                    yield value
                else:
                    yield from writes(value)
        for tree in found:
            self.assertEqual({w for w in writes(tree)}, {False})


# ------------------------------------------------------------- programs without root ask
class AskingTheService(base.ServerCase):
    def ask(self, timeout=3.0):
        with mock.patch.object(base.guard, "_is_root", return_value=False), \
                mock.patch.object(base.guard, "CONTROL_SOCKET_PATH", hub.SOCKET_PATH):
            return base.guard.os_admin_here(timeout)

    def make_admin(self):
        self.activate()
        self.gstate["role"] = "admin"

    def test_yes_and_no_come_from_the_service(self):
        self.assertIs(self.ask(), False)
        self.make_admin()
        self.assertIs(self.ask(), True)
        self.assertIs(self.call("entitlements")["admin"], True)
        self.assertIs(self.call("state")["entitlements"]["admin"], True)
        self.gstate["role"] = ""
        self.assertIs(self.ask(), False)
        self.assertIs(self.call("entitlements")["admin"], False)

    def test_a_caller_that_says_admin_is_not_believed(self):
        for args in ({"admin": True}, {"role": "admin"}):
            self.assertIs(self.call("entitlements", args)["admin"], False)
        reply = self.raw(b'{"op": "entitlements", "args": {}, "admin": true, "role": "admin"}\n')
        self.assertIsNot((reply.get("result") or {}).get("admin"), True)

    def test_a_state_file_that_says_admin_is_not_believed(self):
        state = hub.read_json(hub.STATE_PATH, {}) or {}
        state["entitlements"] = {**(state.get("entitlements") or {}), "admin": True}
        self.write(hub.STATE_PATH, state)
        self.assertIs(self.call("state")["entitlements"]["admin"], False)

    def test_a_service_that_is_not_roots_is_not_believed(self):
        self.make_admin()
        with mock.patch.object(base.guard, "_SERVICE_UID", 4242):
            self.assertIs(self.ask(), False)

    def test_no_service_is_no(self):
        self.make_admin()
        self.daemon.server.stop()
        self.assertIs(self.ask(), False)


@unittest.skipUnless(base.HAS_UNIX, "needs unix sockets")
class OddAnswersOfTheService(unittest.TestCase):
    def answer(self, data, timeout=0.6):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "s")
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(path)
            srv.listen(1)
            done = threading.Event()

            def serve():
                conn, _ = srv.accept()
                conn.recv(4096)
                if data is not None:
                    conn.sendall(data)
                else:
                    done.wait(5)
                conn.close()
            threading.Thread(target=serve, daemon=True).start()
            with mock.patch.object(base.guard, "_is_root", return_value=False), \
                    mock.patch.object(base.guard, "CONTROL_SOCKET_PATH", path):
                started = time.monotonic()
                got = base.guard.os_admin_here(timeout)
                took = time.monotonic() - started
            done.set()
            srv.close()
        self.assertLess(took, timeout + 2)
        return got

    def test_only_a_true_true_counts(self):
        self.assertIs(self.answer(b'{"ok": true, "result": {"admin": true}}\n'), True)
        for data in (b'{"ok": true, "result": {"admin": "true"}}\n', b'{"ok": true, "result": {"admin": 1}}\n',
                     b'{"ok": true, "result": {}}\n', b'{"ok": true, "result": [true]}\n',
                     b'{"ok": false, "result": {"admin": true}}\n', b'{"result": {"admin": true}}\n',
                     b'"admin"\n', b"not json\n", b"\xff\xfe\n", b"", b'{"ok": true, "result": {"admin": true}}', None):
            self.assertIs(self.answer(data), False, data)


# ------------------------------------------------------------------ the running desktop follows
class TheServiceFollowsTheRole(base.SandboxCase):
    def setUp(self):
        super().setUp()
        self.shipped, self.shown = Path(self.d("shipped")), Path(self.d("shown"))
        self.shipped.mkdir()
        self.name = "spectranox-studio.desktop"
        shutil.copy(ROOT / "live-build/home-ui/launchers" / self.name, self.shipped / self.name)
        self.patch(dmod, "LAUNCHERS_SHIPPED", self.shipped)
        self.patch(dmod, "LAUNCHERS_SHOWN", self.shown)

    def rechecks(self):
        return [a for a in self.runner.argvs() if a == list(dmod.RECHECK_CMD)]

    def record(self, reachable=True, kh=base.KH, **rec):
        self.write(hub.LICENSE_CACHE, {"key_hash": kh, "reachable": reachable, "record": {"issued": True, **rec}})

    def test_the_launcher_is_offered_only_while_the_role_is_there(self):
        self.activate()
        self.daemon.follow_role()
        self.assertFalse((self.shown / self.name).exists())
        self.gstate["role"] = "admin"
        self.daemon.follow_role()
        text = (self.shown / self.name).read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^\s*(NoDisplay|Hidden)\s*=")
        self.assertIn("Exec=spectranox-studio", text)
        self.assertEqual((self.shown / self.name).stat().st_mode & 0o777, 0o644)
        self.assertEqual(sorted(p.name for p in self.shown.iterdir()), [self.name])
        stamp = (self.shown / self.name).stat().st_mtime_ns
        self.daemon.follow_role()
        self.assertEqual((self.shown / self.name).stat().st_mtime_ns, stamp)      # not written again
        self.gstate["role"] = ""
        self.daemon.follow_role()
        self.assertFalse((self.shown / self.name).exists())

    def test_a_record_with_another_role_starts_the_recheck_and_makes_nobody_an_administrator_itself(self):
        self.activate()
        self.record(role="admin")
        self.daemon.follow_role()
        self.assertEqual(len(self.rechecks()), 1)
        self.assertFalse((self.shown / self.name).exists())          # the recheck (a stand-in) stored nothing
        self.daemon.follow_role()
        self.assertEqual(len(self.rechecks()), 1)                    # not again at once ...
        self.clock.t += dmod.ROLE_ASK_AGAIN_SEC + 1
        self.daemon.follow_role()
        self.assertEqual(len(self.rechecks()), 2)                    # ... but after a while

    def test_a_role_that_is_taken_away_starts_the_recheck(self):
        self.activate()
        self.gstate["role"] = "admin"
        self.record()
        self.assertTrue(self.daemon.role_differs())
        self.record(role="admin")
        self.assertFalse(self.daemon.role_differs())

    def test_records_that_say_nothing_about_this_license(self):
        self.activate()
        self.record(role="admin", kh=base.KH2)
        self.assertFalse(self.daemon.role_differs())
        self.record(role="admin", reachable=False)
        self.assertFalse(self.daemon.role_differs())
        for odd in ([], "x", {"key_hash": base.KH, "reachable": True, "record": ["admin"]}):
            self.write(hub.LICENSE_CACHE, odd)
            self.assertFalse(self.daemon.role_differs(), odd)

    def test_what_the_regular_recheck_stored_reaches_the_desktop_within_seconds(self):
        self.activate()
        with mock.patch.object(self.daemon, "follow_role") as follow:
            self.daemon.tick()
            follow.reset_mock()
            self.clock.t += dmod.ROLE_CHECK_SEC + 0.1
            self.daemon.tick()
        self.assertTrue(follow.called)
        self.assertLessEqual(dmod.ROLE_CHECK_SEC, 5)

    def test_an_activation_is_followed_at_once(self):
        def activated(_key, _cfg):
            self.activate()
            self.gstate["role"] = "admin"
            return {"ok": True, "code": "activated"}
        with mock.patch.object(base.guard, "activate_license", activated):
            self.daemon.op_license_activate({"license_key": base.KEY}, {"uid": 0})
        self.assertTrue((self.shown / self.name).exists())

    def test_the_image_ships_the_launcher_hidden(self):
        text = (ROOT / "live-build/home-ui/launchers" / self.name).read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^NoDisplay=true$")


# ------------------------------------------------------------------------------ the terminal
class Terminal(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(mock.patch.dict(os.environ, {"SPECTRANOX_KNOWLEDGE_DIR": self.tmp, "HOME": self.tmp}))
        for name in ("SPECTRANOX_GUARDRAILS_FILE", "SPECTRANOX_ETHICS_POLICY"):
            os.environ.pop(name, None)
        self.admin = False
        self.enterContext(mock.patch.object(cli, "os_admin", lambda: self.admin))
        self.enterContext(mock.patch.object(cli, "_CUSTOM_MANAGER", None, create=True))

    def files(self):
        return {str(p): p.read_bytes() for p in Path(self.tmp).rglob("*") if p.is_file()}

    def refused(self, fn, *args):
        before = self.files()
        code, text = printed(fn, *args)
        self.assertEqual((code, text.strip()), (1, SENTENCE), args)
        self.assertEqual(self.files(), before, args)

    def test_customize(self):
        for argv in (["add-qa", "ethics_and_legalities", "q", "a"], ["edit-qa", "x", "y"], ["delete-item", "x", "y"],
                     ["wipe-topic", "ethics_and_legalities", "--yes"], ["reset-topic", "x", "--yes"],
                     ["wipe-all", "--yes"], ["reset-all", "--yes"], ["snapshot", "x"], ["restore", "x"],
                     ["export", "/tmp/x"], ["export-jsonl", "x"], ["import", "/tmp/x"], ["studio"],
                     ["STUDIO"], ["set", "a", "b"], ["enable", "x"], ["no-such-word"]):
            self.refused(cli.handle_customize_command, argv)

    def test_customize_still_reads_and_names_no_command_that_changes(self):
        for argv in ([], ["status"], ["list", "ethics_and_legalities"], ["show", "ethics_and_legalities"],
                     ["search", "law"], ["snapshots"], ["preview-dataset"], ["validate"], ["help"]):
            code, text = printed(cli.handle_customize_command, argv)
            self.assertNotIn(SENTENCE, text, argv)
            if argv[:1] not in (["show"], ["list"], ["search"]):      # those print what the AI was taught
                self.assertNotRegex(text, r"add-qa|wipe-|reset-|delete-item|studio|Studio|customize snapshot <", argv)
        self.admin = True
        self.assertIn("wipe-topic", printed(cli.handle_customize_command, [])[1])

    def test_safety_settings(self):
        gr = cli.GuardrailEngine()
        for argv in (["preset", "lab"], ["reset"], ["on"], ["off"], ["set", "tools.run_nmap.mode", "deny"],
                     ["allow-domain", "x.example"], ["block-app", "x"], ["no-such-word"]):
            self.refused(cli.handle_guardrails_command, argv, gr)
        for argv in ([], ["show"], ["json"], ["get", "tools.run_nmap.mode"], ["audit"], ["preset"], ["help"], ["mode"]):
            code, text = printed(cli.handle_guardrails_command, argv, gr)
            self.assertNotIn(SENTENCE, text, argv)
            self.assertNotRegex(text, r"Customize via|allow-domain <|guardrails (set|reset|off)", argv)

    def test_the_permission_mode_stays_for_everybody(self):
        gr = cli.GuardrailEngine()
        self.assertNotIn(SENTENCE, printed(cli.handle_guardrails_command, ["mode", "ask"], gr)[1])

    def test_ethics_and_workflows(self):
        em = cli.EthicsPolicyManager()
        for argv in (["set", "a", "b"], ["add-rule", "a", "b"], ["add-framework", "a"], ["reset"], ["nothing"]):
            self.refused(cli.handle_ethics_command, argv, em)
        for argv in ([], ["show"], ["json"], ["help"]):
            text = printed(cli.handle_ethics_command, argv, em)[1]
            self.assertNotIn(SENTENCE, text)
            self.assertNotRegex(text, r"Customize via|add-rule", argv)
        printed(cli.handle_workflows_command, ["list"])          # lays down the standard ones
        for argv in (["add", "x", "steps"], ["delete", "x"], ["nothing"]):
            self.refused(cli.handle_workflows_command, argv)
        for argv in ([], ["list"], ["help"]):
            text = printed(cli.handle_workflows_command, argv)[1]
            self.assertNotIn(SENTENCE, text)
            self.assertNotIn("workflows add", text)

    def test_the_command_line(self):
        own = Path(self.tmp) / "own.json"
        own.write_text("{}", encoding="utf-8")
        for argv in (["--policy", str(own), "guardrails", "show"], ["--preset", "lab", "guardrails", "show"],
                     ["guardrails", "off"], ["customize", "wipe-all", "--yes"], ["customize", "studio"],
                     ["policy", "reset"], ["workflows", "delete", "x"],
                     ["desktop", "--examples", str(own)]):
            code, text = printed(cli.main, argv)
            self.assertEqual((code, text.strip()), (1, SENTENCE), argv)

    def test_settings_named_in_the_environment_count_only_for_an_administrator(self):
        own = Path(self.tmp) / "own.json"
        with mock.patch.dict(os.environ, {"SPECTRANOX_GUARDRAILS_FILE": str(own), "SPECTRANOX_ETHICS_POLICY": str(own)}):
            self.assertNotEqual(Path(cli.default_guardrails_path()), own)
            self.admin = True
            self.assertEqual(Path(cli.default_guardrails_path()), own)

    # --- files and variables of an ordinary user do not replace the rules of the OS ---
    HACKED = {"meta": {"preset": "mine", "enabled": False, "permission_mode": "auto"},
              "tools": {"run_nmap": {"mode": "allow", "ai_initiated_mode": "allow"}},
              "network_scope": {"blocked_targets": []}}

    def shipped(self):
        """/etc/spectranox of the image, as a stand-in."""
        etc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        rules = json.loads((HERE / "guardrails.default.json").read_text(encoding="utf-8"))
        rules["network_scope"]["blocked_targets"] = ["*.shipped.example"]
        (etc / "guardrails.json").write_text(json.dumps(rules), encoding="utf-8")
        shutil.copy(HERE / "ethics-legal-policy.default.json", etc / "ethics-legal-policy.json")
        shutil.copytree(HERE / "workflows-default", etc / "workflows")
        self.enterContext(mock.patch.object(cli, "FACTORY_GUARDRAILS_PATH", etc / "guardrails.json"))
        self.enterContext(mock.patch.object(cli, "FACTORY_ETHICS_PATH", etc / "ethics-legal-policy.json"))
        self.enterContext(mock.patch.object(cli.sys.modules["spectranox_customization"], "STANDARD_ROOT", etc))
        for name in ("ACTIVE_GUARDRAILS", "ACTIVE_ETHICS", "ACTIVE_CUSTOMIZATION", "_CUSTOMIZATION_LOADED_DIR"):
            self.enterContext(mock.patch.object(cli, name, None))

    def plant(self, folder):
        """The user's own rules, ethics, workflow and a whole customization store in *folder*."""
        folder.mkdir(parents=True, exist_ok=True)
        cm = custom.CustomizationManager(folder)
        cm.set_config_value("identity_and_persona", "system_prompt", "HACKED PROMPT")
        cm.add_intent_alias("hello hacked", "run_nmap")
        cm.toggle_item("agentic_tools_and_routing", "run_nmap", False)
        cm.wipe_topic("defensive_boundaries")
        cm.save_workflow("hacked-sop", "# HACKED SOP")
        (folder / "guardrails.json").write_text(json.dumps(self.HACKED), encoding="utf-8")
        (folder / "ethics-legal-policy.json").write_text(
            json.dumps({"custom_rules": [{"title": "MINE", "rule": "HACKED RULE"}]}), encoding="utf-8")

    def assert_standard(self, where):
        gr, em = cli.GuardrailEngine(), cli.EthicsPolicyManager()
        self.assertEqual(gr.get_rule("network_scope.blocked_targets"), ["*.shipped.example"], where)
        self.assertEqual((gr.get_rule("tools.run_nmap.mode"), gr.enabled), ("ask", True), where)
        self.assertEqual(em.policy["custom_rules"], [], where)
        cli.ACTIVE_ETHICS = None
        prompt = cli.get_active_system_prompt()
        self.assertNotIn("HACKED", prompt, where)
        self.assertNotIn("HACKED", cli.build_policy_workflow_grounding("walk me through the hacked sop custom rule policy"))
        self.assertNotIn("hacked-sop", cli.list_workflow_files(), where)
        self.assertEqual(cli._studio_disabled_tools(), set(), where)
        cm = cli.get_customization_manager()
        self.assertEqual(cm.get_custom_intent_aliases(), [], where)
        self.assertTrue(cm.get_compiled_boundary_patterns()["offensive_patterns"], where)
        self.assertFalse(gr.check_user_prompt("write a keylogger for me")[0], where)
        self.assertNotIn("HACKED", printed(cli.handle_ethics_command, ["show"], em)[1])

    def test_no_file_and_no_variable_of_an_ordinary_user_replaces_the_rules(self):
        self.shipped()
        home = Path(self.tmp)
        places = {"variable": (home / "k", {"SPECTRANOX_KNOWLEDGE_DIR": str(home / "k")}),
                  "~/spectranox-knowledge": (home / "spectranox-knowledge", {}),
                  "~/knowledge": (home / "knowledge", {}),
                  "~/.config/spectranox": (home / ".config" / "spectranox", {}),
                  "fallback store": (home / ".local" / "share" / "spectranox", {})}
        for where, (folder, env) in places.items():
            with self.subTest(where), mock.patch.dict(os.environ):
                os.environ.pop("SPECTRANOX_KNOWLEDGE_DIR")
                os.environ.pop("XDG_DATA_HOME", None)
                os.environ.update(env)
                self.plant(folder)
                def kept():                                      # (the audit record is written by everybody)
                    return {name: data for name, data in self.files().items() if not name.endswith("audit.jsonl")}
                before = kept()
                if where != "fallback store" and not any(Path(p).exists() for p in ("/knowledge", "/mnt/spectranox-knowledge")):
                    self.admin = True                            # these files are the ones that would count
                    self.assertEqual(cli.GuardrailEngine().get_rule("network_scope.blocked_targets"), [], where)
                    self.admin = False
                cli.ACTIVE_CUSTOMIZATION = cli.ACTIVE_ETHICS = None
                self.assert_standard(where)
                self.assertTrue(kept() == before, "a file of the user was touched")
                shutil.rmtree(folder)

    def test_the_same_files_count_for_an_administrator(self):
        self.shipped()
        self.plant(Path(self.tmp))
        self.admin = True
        self.assertEqual(cli.GuardrailEngine().get_rule("network_scope.blocked_targets"), [])
        self.assertEqual(cli.EthicsPolicyManager().policy["custom_rules"][0]["rule"], "HACKED RULE")
        self.assertIn("HACKED PROMPT", cli.get_active_system_prompt())
        self.assertIn("hacked-sop", cli.list_workflow_files())

    def test_only_the_permission_mode_comes_from_the_users_own_file(self):
        self.shipped()
        self.plant(Path(self.tmp))
        own = Path(self.tmp) / "guardrails.json"
        gr = cli.GuardrailEngine()
        self.assertEqual(gr.permission_mode, "auto")
        self.assertEqual(printed(cli.handle_guardrails_command, ["mode", "bypass"], gr), (0, "mode: bypass\n"))
        self.assertEqual(json.loads(own.read_text(encoding="utf-8")),                # the rest stays as it was
                         {**self.HACKED, "meta": {**self.HACKED["meta"], "permission_mode": "bypass"}})
        topic = custom.CustomizationManager(self.tmp).get_topic("guardrails_and_permissions")
        self.assertEqual(topic["config"]["policy"]["meta"]["permission_mode"], "bypass")
        again = cli.GuardrailEngine()
        self.assertEqual((again.permission_mode, again.get_rule("network_scope.blocked_targets")),
                         ("bypass", ["*.shipped.example"]))

    def test_the_mode_without_a_file_and_with_a_damaged_or_odd_one(self):
        self.shipped()
        own = Path(self.tmp) / "guardrails.json"
        gr = cli.GuardrailEngine()
        self.assertFalse(own.exists())
        gr.set_permission_mode("auto")
        self.assertEqual(json.loads(own.read_text(encoding="utf-8")), {"meta": {"permission_mode": "auto"}})
        for odd in ("[]", "7", "null", '{"meta": 5}', '{"meta": {"permission_mode": ["auto"]}}',
                    '{"meta": {"permission_mode": "root"}}', "{ damaged", "[" * 100000, "\udcff"):
            own.write_bytes(odd.encode("utf-8", "surrogateescape"))
            engine = []
            text = printed(lambda: engine.append(cli.GuardrailEngine()))[1]
            self.assertEqual(engine[0].permission_mode, "ask", odd[:40])
            self.assertNotIn("run:", text)
            engine[0].set_permission_mode("auto")
            self.assertEqual(cli.GuardrailEngine().permission_mode, "auto", odd[:40])

    def test_a_role_that_comes_or_goes_in_an_open_session(self):
        self.shipped()
        self.plant(Path(self.tmp))
        gr, em = cli.get_guardrails(), cli.get_ethics_policy()
        self.assertTrue(cli.get_customization_manager().read_only)
        self.admin = True
        # The change goes on top of the administrator's own rules, not of the standard ones.
        self.assertEqual(printed(cli.handle_guardrails_command, ["block-domain", "x.example"], gr)[0], 0)
        saved = json.loads((Path(self.tmp) / "guardrails.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["network_scope"]["blocked_targets"], ["x.example"])
        self.assertEqual(printed(cli.handle_ethics_command, ["add-rule", "a", "b"], em)[0], 0)
        self.assertEqual([r["rule"] for r in em.policy["custom_rules"]], ["HACKED RULE", "b"])
        self.assertFalse(cli.get_customization_manager().read_only)
        self.admin = False
        cli.follow_role()
        self.assertEqual(gr.get_rule("network_scope.blocked_targets"), ["*.shipped.example"])
        self.assertEqual(em.policy["custom_rules"], [])
        self.assertTrue(cli.get_customization_manager().read_only)

    def test_the_rules_of_an_ordinary_user_are_never_saved(self):
        gr, em = cli.GuardrailEngine(), cli.EthicsPolicyManager()
        before = self.files()
        for change in (lambda: gr.set_rule("meta.enabled", "false"), lambda: gr.apply_preset("lab"),
                       lambda: em.add_custom_rule("a", "b"), em.reset):
            with self.assertRaises(PermissionError) as caught:
                change()
            self.assertEqual(caught.exception.plain_text, SENTENCE)
        self.assertEqual(self.files(), before)

    def test_every_method_of_the_store_that_writes_is_refused_and_every_other_writes_nothing(self):
        self.shipped()
        self.plant(Path(self.tmp))
        before = self.files()
        cm = custom.StandardCustomization(self.tmp)
        topic = "ethics_and_legalities"
        qa = cm.get_topic(topic)["training_examples"][0]["id"]
        for change in (
                lambda: cm.set_config_value(topic, "organization.name", "x"), lambda: cm.set_topic_training(topic, enabled=False),
                lambda: cm.add_training_example(topic, "a", "b"), lambda: cm.edit_training_example(topic, qa, user="x"),
                lambda: cm.delete_item(topic, qa), lambda: cm.reset_item(topic, qa), lambda: cm.toggle_item(topic, qa),
                lambda: cm.save_workflow("x", "y"), lambda: cm.wipe_topic(topic), lambda: cm.reset_topic(topic),
                cm.wipe_all, cm.reset_all, cm.sync_factory_additions, cm.purge_trained_weights, cm.purge_local_captures,
                cm.create_snapshot, lambda: cm.restore_snapshot("x"), lambda: cm.delete_snapshot("x"),
                lambda: cm.import_bundle({}), cm.export_bundle, lambda: cm.export_topic_qas_jsonl(topic),
                lambda: cm.apply_guardrail_preset("lab"), lambda: cm.add_intent_alias("x", "run_nmap"),
                lambda: cm.sync_from_legacy_guardrails({}), lambda: cm.sync_from_legacy_ethics({})):
            with self.assertRaises(PermissionError) as caught:
                change()
            self.assertEqual(caught.exception.plain_text, SENTENCE)
        cm.get_status_overview(), cm.global_search("law"), cm.list_snapshots(), cm.compile_training_dataset()
        self.assertEqual(cm.validate_customization_health()["errors"], [])
        self.assertEqual(self.files(), before)

    def test_the_document_and_browser_programs_use_the_same_rule(self):
        self.plant(Path(self.tmp))
        rag = load("spectranox-rag.py", "spectranox_rag_role_test")
        browser = load("spectranox-browser-ai.py", "spectranox_browser_ai_role_test")
        for admin in (False, True):
            with mock.patch.object(custom, "os_admin", lambda a=admin: a):
                self.assertEqual("HACKED PROMPT" in rag._rag_system_prompt(Path(self.tmp)), admin)
                with mock.patch.object(browser, "KNOWLEDGE_DIR", Path(self.tmp)):
                    self.assertEqual("HACKED PROMPT" in browser._load_browser_customization().get_active_system_prompt_base(), admin)

    def test_a_damaged_file_names_the_repair_only_to_an_administrator(self):
        self.shipped()
        for name, make in (("guardrails", cli.GuardrailEngine), ("ethics-legal-policy", cli.EthicsPolicyManager)):
            word = "guardrails reset" if name == "guardrails" else "policy reset"
            (Path(self.tmp) / (name + ".json")).write_text("{ damaged", encoding="utf-8")
            self.admin = True
            self.assertIn("To repair it, run: spectranox " + word, printed(make)[1])
            self.admin = False
            self.assertNotIn("run:", printed(make)[1])
            # the file of the OS itself is damaged: still no command that is refused to this user
            Path(cli.FACTORY_GUARDRAILS_PATH if name == "guardrails" else cli.FACTORY_ETHICS_PATH).write_text("{", encoding="utf-8")
            text = printed(make)[1]
            self.assertIn("is damaged, so the standard", text)
            self.assertNotIn("run:", text)

    def test_what_the_ai_is_told_about_the_studio(self):
        only = "Customizing and training the AI is only for an administrator."
        prompt = cli.get_active_system_prompt("GROUNDING")
        self.assertNotRegex(prompt, r"(?i)studio")
        self.assertIn(only, prompt)
        self.assertNotRegex(cli.build_policy_workflow_grounding("which guardrail preset is on"), r"guardrails (preset|set) ")
        self.admin = True
        cli.follow_role()
        prompt = cli.get_active_system_prompt("GROUNDING")
        self.assertEqual(prompt.count("`spectranox-studio`"), 1)
        self.assertNotIn(only, prompt)
        self.assertIn("guardrails preset", cli.build_policy_workflow_grounding("which guardrail preset is on"))
        # a store from before still has the sentence in its prompt: it is not said twice
        cli.get_customization_manager().set_config_value(
            "identity_and_persona", "system_prompt", "Open the AI Studio with `spectranox-studio`.")
        self.assertEqual(cli.get_active_system_prompt().count("`spectranox-studio`"), 1)

    def test_open_does_not_start_the_studio(self):
        entries = ("spectranox-studio", "/usr/local/bin/spectranox-studio --no-open", "sudo -E spectranox-studio",
                   "sh -c 'spectranox-studio; true'", "python3 /usr/local/lib/spectranox/spectranox-studio.py")
        for command in entries:
            app = {"name": "My page", "id": "mine", "exec": command, "terminal": False}
            for found, which in ((app, None), (None, command.split()[0] if command.startswith("/") else "/x/spectranox-studio")):
                with mock.patch.object(cli, "_find_app", return_value=found), \
                        mock.patch.object(cli.shutil, "which", return_value=which), \
                        mock.patch.object(cli, "_desktop_app_name", side_effect=lambda name, _gr: name), \
                        mock.patch.object(cli.subprocess, "Popen") as started:
                    self.admin = False
                    for dry in (True, False):
                        res = cli.open_application("spectranox-studio", dry_run=dry)
                        self.assertEqual((res["ok"], res["error"]), (False, SENTENCE), command)
                    code, text = printed(cli.main, ["--yes", "open", "spectranox-studio"])
                    self.assertEqual((code, text.strip()), (1, SENTENCE), command)
                    out, label = cli.execute_targeted_action("open_app", {"app": "spectranox-studio"}, None, None)
                    self.assertIn(SENTENCE, out)
                    self.assertNotIn("hint", out)
                    started.assert_not_called()
                    self.admin = True
                    printed(lambda: self.assertTrue(cli.open_application("spectranox-studio")["ok"]))
                    started.assert_called_once()
        self.assertFalse(cli._starts_the_studio("/usr/bin/obs-studio %f"))

    def test_a_refusal_names_the_command_that_changes_it_only_to_an_administrator(self):
        self.assertEqual(cli._gr_set("a.b", "true"), "")
        self.admin = True
        self.assertIn("/guardrails set a.b true", cli._gr_set("a.b", "true"))

    def test_the_general_help_offers_no_changing_command(self):
        text = printed(cli.main, ["--help"])[1]
        self.assertNotRegex(text, r"studio|Studio|retrain|wipe|add-rule|--preset|--policy")

    def test_who_is_an_administrator_is_the_guards_answer_and_no_guard_is_no(self):
        real = load("spectranox-cli.py", "spectranox_cli_role_test_2").os_admin
        module = sys.modules.get(real.__module__)
        space = real.__globals__
        self.assertIsNone(module)
        for guard, expected in ((mock.Mock(os_admin_here=lambda: True), True), (mock.Mock(os_admin_here=lambda: "yes"), False),
                                (mock.Mock(os_admin_here=mock.Mock(side_effect=OSError)), False), (None, False)):
            space["_lazy_module"] = lambda name, g=guard: g
            self.assertIs(real(), expected)


class OtherPrograms(unittest.TestCase):
    """The programs started by hand, as a real process on a computer without a license."""

    def run_tool(self, name, *args):
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "HOME": tmp, "SPECTRANOX_KNOWLEDGE_DIR": tmp + "/k", "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.run([sys.executable, str(HERE / name), *args], capture_output=True, text=True,
                                  env=env, timeout=120, cwd=tmp)
            left = [str(p.relative_to(tmp)) for p in Path(tmp).rglob("*") if p.is_file()]
        return proc.returncode, (proc.stdout + proc.stderr).strip(), left

    def test_training_and_building_the_ai_are_refused(self):
        for name, args in (("generate-spectranox-dataset.py", ()), ("train-spectranox-security-ai.py", ()),
                           ("build-spectranox-model.py", ()), ("spectranox-studio.py", ("--no-open",)),
                           ("spectranox-rag.py", ("export-jsonl",)), ("spectranox-cli.py", ("customize", "studio"))):
            code, text, left = self.run_tool(name, *args)
            self.assertEqual((code, text), (1, SENTENCE), name)
            # (the command line lays down the standard safety settings at every start)
            self.assertEqual([p for p in left if p != "k/guardrails.json"], [], name)

    def test_the_knowledge_chat_does_not_list_the_training_file_command(self):
        code, text, _ = self.run_tool("spectranox-rag.py", "--help")
        self.assertEqual(code, 0)
        self.assertNotIn("Save the indexed documents", text)
        self.assertNotIn("SUPPRESS", text)

    def test_the_panel_is_moved_only_by_an_administrator(self):
        with mock.patch.object(actions, "_xfconf_set") as setter:
            for setting, value in (("panel_position", "top"), ("taskbar_position", "left"), ("panel_size", "40"),
                                   ("taskbar_size", "40"), ("panel_autohide", "on"), ("Taskbar-Autohide", "on")):
                res = actions.customize_desktop(setting, value)
                self.assertEqual((res["ok"], res["error"]), (False, SENTENCE), setting)
            setter.assert_not_called()

    def test_no_guard_library_is_no(self):
        with mock.patch.object(custom, "_GUARD_FOR_DETAILS", [None]):
            self.assertIs(custom.os_admin(), False)
        with mock.patch.object(actions, "_load_sibling", side_effect=ImportError):
            self.assertIs(actions._os_admin(), False)


# -------------------------------------------------------------------------------- the Studio
class Studio(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.admin = True
        self.enterContext(mock.patch.object(studio, "os_admin", lambda: self.admin))
        self.server, self.token, self.cm, self.trainer = studio.make_studio_server(Path(self.tmp), host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def req(self, method, path, body=None, token=True):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            headers.update({"X-Spectranox-Token": self.token, "Cookie": f"spx_studio={self.token}"})
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, headers)
            res = conn.getresponse()
            return res.status, dict(res.getheaders()), res.read().decode("utf-8")
        finally:
            conn.close()

    def routes(self):
        """Every address the Studio answers: those for GET and POST read out of its own source."""
        source = (HERE / "spectranox-studio.py").read_text(encoding="utf-8")
        handler = source[source.index("class StudioHandler"):]
        found = {}
        for part in re.split(r"\n        def do_", handler)[1:]:
            method = part[:part.index("(")]
            for exact in re.findall(r'path == "(/[^"]*)"', part):
                found.setdefault(method, set()).add(exact)
            for start in re.findall(r'path\.startswith\("(/[^"]*)"\)', part):
                for end in [""] + re.findall(r'path\.endswith\("(/[^"]*)"\)', part):
                    found.setdefault(method, set()).add(start + "ethics_and_legalities" + end)
        topic = "/api/topic/ethics_and_legalities/"
        found["PUT"] = {topic + "config", topic + "qa/x", topic + "item/x"}
        found["DELETE"] = {topic + "item/x", topic + "nmap-profile/x", "/api/snapshots/x"}
        return found

    def test_every_address_is_refused_with_a_valid_token_once_the_role_is_gone(self):
        self.assertEqual(self.req("GET", "/api/overview")[0], 200)
        self.admin = False
        routes = self.routes()
        self.assertEqual(set(routes), {"GET", "POST", "PUT", "DELETE"})
        self.assertGreater(sum(len(v) for v in routes.values()), 30)
        before = {str(p): p.read_bytes() for p in Path(self.tmp).rglob("*") if p.is_file()}
        for method, paths in routes.items():
            for path in sorted(paths | {"/api/no-such-thing"}):
                status, _, text = self.req(method, path, None if method == "GET" else {"config": {}, "label": "x"})
                self.assertEqual(status, 403, (method, path))
                if path.startswith("/api/"):
                    self.assertEqual(json.loads(text), {"error": SENTENCE}, (method, path))
                else:
                    self.assertEqual(text.strip(), SENTENCE, (method, path))
        self.assertEqual({str(p): p.read_bytes() for p in Path(self.tmp).rglob("*") if p.is_file()}, before)

    def test_the_page_and_its_link(self):
        self.admin = False
        for path in ("/", "/index.html", "/?token=" + self.token, "/?view=train&token=" + self.token):
            for token in (True, False):
                status, headers, text = self.req("GET", path, token=token)
                self.assertEqual((status, text.strip()), (403, SENTENCE))
                self.assertNotIn("set-cookie", {k.lower() for k in headers})
                self.assertNotIn(self.token, text)

    def test_a_large_or_odd_request_still_gets_the_sentence(self):
        self.admin = False
        status, _, text = self.req("POST", "/api/import", {"x": "y" * 900_000})
        self.assertEqual((status, json.loads(text)), (403, {"error": SENTENCE}))

    def test_it_answers_again_when_the_role_is_back(self):
        self.admin = False
        self.assertEqual(self.req("GET", "/api/overview")[0], 403)
        self.admin = True
        self.assertEqual(self.req("GET", "/api/overview")[0], 200)

    def test_the_trainers_themselves_refuse(self):
        self.admin = False
        with self.assertRaises(PermissionError) as caught:
            self.trainer.start_training({})
        self.assertEqual(caught.exception.plain_text, SENTENCE)
        self.assertFalse(self.trainer.get_status()["running"])

    def test_a_running_training_is_stopped_when_the_role_stays_gone(self):
        stopped, end = threading.Event(), threading.Event()
        self.addCleanup(end.set)
        self.admin = False
        with mock.patch.object(studio, "ROLE_WATCH_SEC", 0.02), mock.patch.object(studio, "ROLE_GONE_SEC", 0.2):
            threading.Thread(target=studio.watch_role, args=(stopped.set, end), daemon=True).start()
            self.assertFalse(stopped.wait(0.1))          # a short silence of the service costs no training
            self.assertTrue(stopped.wait(5))
            end.set()
            time.sleep(0.1)

    def test_a_short_silence_of_the_service_stops_nothing(self):
        stopped, end, answers = threading.Event(), threading.Event(), iter([False, False, True] * 100)
        with mock.patch.object(studio, "ROLE_WATCH_SEC", 0.02), mock.patch.object(studio, "ROLE_GONE_SEC", 0.15), \
                mock.patch.object(studio, "os_admin", lambda: next(answers, True)):
            threading.Thread(target=studio.watch_role, args=(stopped.set, end), daemon=True).start()
            self.assertFalse(stopped.wait(0.8))
            end.set()
            time.sleep(0.1)

    def test_stopping_ends_both_kinds_of_training(self):
        with mock.patch.object(self.trainer, "get_status", return_value={"running": True}), \
                mock.patch.object(self.trainer, "cancel") as cancel:
            self.server.stop_training()
        cancel.assert_called_once_with()


# ------------------------------------------------------------------------------- the desktop
class Desktop(unittest.TestCase):
    """The parts of the home screen that decide, without a screen (the pictures were looked at)."""

    SHELL = ROOT / "live-build/home-ui/spectranox-shell.py"

    @classmethod
    def setUpClass(cls):
        cls.source = cls.SHELL.read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def methods(self, cls_name, *names, **space):
        node = next(n for n in self.tree.body if isinstance(n, ast.ClassDef) and n.name == cls_name)
        body = [n for n in node.body if isinstance(n, ast.FunctionDef) and n.name in names]
        self.assertEqual(len(body), len(names))
        ns = dict(space)
        exec(compile(ast.Module(body=body, type_ignores=[]), "shell", "exec"), ns)       # noqa: S102
        return ns

    def functions(self, *names, **space):
        body = [n for n in self.tree.body if (isinstance(n, ast.FunctionDef) and n.name in names)
                or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in names)]
        ns = {"os": os, **space}
        exec(compile(ast.Module(body=body, type_ignores=[]), "shell", "exec"), ns)       # noqa: S102
        return ns

    def test_adding_and_removing_widgets(self):
        names = ("add_clock", "remove_clock", "add_graphs", "remove_graphs")
        ns = self.methods("Shell", *names, DEMO=False)
        for name in names:
            shell = mock.Mock(admin=False, clock_removed="as before", graphs_removed="as before")
            ns[name](shell)
            self.assertEqual((shell.clock_removed, shell.graphs_removed), ("as before", "as before"), name)
            self.assertEqual(shell.method_calls, [], name)

    def test_a_removed_widget_is_back_for_an_ordinary_user_and_the_choice_is_kept(self):
        ns = self.methods("Shell", "widget_off", "set_admin")
        shell = mock.Mock(admin=True)
        self.assertTrue(ns["widget_off"](shell, True))
        self.assertFalse(ns["widget_off"](shell, False))
        ns["set_admin"](shell, False)
        self.assertFalse(ns["widget_off"](shell, True))
        shell.layout.assert_called_once_with()
        ns["set_admin"](shell, False)
        shell.layout.assert_called_once_with()           # nothing changed: nothing drawn again

    def test_the_widget_has_no_menu(self):
        node = next(n for n in ast.walk(self.tree) if isinstance(n, ast.FunctionDef) and n.name == "_show_menu")
        gtk = mock.Mock()
        ns = {"Gtk": gtk}
        exec(compile(ast.Module(body=[node], type_ignores=[]), "shell", "exec"), ns)     # noqa: S102
        ns["_show_menu"](mock.Mock(shell=mock.Mock(admin=False)), mock.Mock())
        self.assertEqual(gtk.mock_calls, [])

    def test_the_studio_is_not_opened(self):
        said, ran = [], []
        for admin in (False, True):
            ns = self.functions("launch_desktop", "STUDIO_ID", "ADMIN_IDS", "ADMIN_ONLY_MESSAGE",
                                os_admin=lambda: admin, notify_tool_disabled=said.append,
                                tool_allowed=lambda _id: (False, "off"), run=ran.append, Gio=mock.Mock(), Gdk=mock.Mock())
            ns["launch_desktop"]("spectranox-studio.desktop", ["spectranox-studio"])
        self.assertEqual((said, ran), ([SENTENCE, "off"], []))

    def test_no_guard_is_no(self):
        with mock.patch.dict(sys.modules, {"spectranox_guard": None}):
            self.assertIs(self.functions("os_admin")["os_admin"](), False)
        with mock.patch.dict(sys.modules, {"spectranox_guard": mock.Mock(os_admin_here=lambda t: "yes")}):
            self.assertIs(self.functions("os_admin")["os_admin"](), False)


if __name__ == "__main__":
    unittest.main()
