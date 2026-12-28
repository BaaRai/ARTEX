"""Named multi-step automations (spectranox_macros + run_macro handler): resolve by alias/keyword,
expand to an ordered plan, run deterministically with injected deps, and never auto-run an attack.
Side session gracious-ardinghelli. unittest (Windows + Kali builder)."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = _load("spectranox_macros.py", "spectranox_macros")


class Resolve(unittest.TestCase):
    def test_aliases_and_keywords(self):
        cases = {"focus mode": "focus_mode", "demo mode": "focus_mode", "go dark": "privacy_mode",
                 "set up my pentest": "pentest_workspace", "wind down": "wind_down",
                 "morning security check": "security_checkup", "security checkup": "security_checkup"}
        for q, expect in cases.items():
            self.assertEqual(M.resolve_macro(q), expect, q)

    def test_no_match(self):
        self.assertIsNone(M.resolve_macro("quarterly revenue"))
        self.assertIsNone(M.resolve_macro(""))


class DryRunPlan(unittest.TestCase):
    def test_every_macro_expands_to_ordered_steps(self):
        for name in M.MACROS:
            r = M.run_macro(name, dry_run=True)
            self.assertTrue(r["ok"], name)
            self.assertTrue(r["steps"], name)
            self.assertTrue(all(s.get("planned") for s in r["steps"]), name)

    def test_unknown_macro_lists_available(self):
        r = M.run_macro("does-not-exist")
        self.assertFalse(r["ok"])
        self.assertIn("Available", r["error"])


class SafetyInvariant(unittest.TestCase):
    """A macro only sets benign OS state, opens apps, or toggles the defensive cover — there is no
    generic 'run any tool' step, so a macro can never auto-run an attack."""

    def test_steps_are_benign(self):
        self.assertNotIn("run_tool", M._STEP_KINDS)
        for name, m in M.MACROS.items():
            for kind, args in m["steps"]:
                self.assertIn(kind, M._STEP_KINDS, f"{name}:{kind}")


class RunWithFakeExecutor(unittest.TestCase):
    def test_runs_steps_in_order_with_injected_deps(self):
        calls = []

        class FakeOSA:
            def customize_desktop(self, s, v="", **k): calls.append(("customize_desktop", s, v)); return {"ok": True}
            def configure_system(self, s, v="", **k): calls.append(("configure_system", s, v)); return {"ok": True}
            def desktop_control_action(self, a, **k): calls.append(("desktop_control", a)); return {"ok": True}
            def launch_as_desktop_user_detached(self, argv): calls.append(("launch", argv[0])); return True, "ok"

        def fake_opsec(cmd): calls.append(("opsec", cmd)); return {"ok": True}

        r = M.run_macro("focus_mode", osa=FakeOSA(), opsec_fn=fake_opsec)
        self.assertTrue(r["ok"])
        self.assertEqual([c[0] for c in calls], ["customize_desktop", "configure_system", "configure_system"])
        self.assertTrue(all(s["ok"] for s in r["steps"]))


class Handler(unittest.TestCase):
    def setUp(self):
        self.kt = _load("spectranox_kali_tools.py", "spectranox_kali_tools")

    def test_registered_and_runs(self):
        self.assertIn("run_macro", self.kt._PY_TOOL_HANDLERS)
        self.assertIn("run_macro", self.kt.KALI_TOOL_CATALOG)
        r = self.kt.run_kali_tool(name="run_macro", command="focus mode")
        self.assertTrue(r.get("ok"))
        self.assertEqual(r.get("macro"), "focus_mode")

    def test_unknown_lists_available(self):
        r = self.kt.run_kali_tool(name="run_macro", command="blah blah")
        self.assertIn("Available", r.get("message", ""))


import tempfile


class UserMacros(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        os.environ["SPECTRANOX_MACROS_FILE"] = os.path.join(self.tmp, "macros.json")

    def tearDown(self):
        os.environ.pop("SPECTRANOX_MACROS_FILE", None)

    def test_validation_rejects_unsafe_steps(self):
        bad = [
            [{"do": "run_system_command", "command": "rm -rf /"}],   # no raw command kind
            [{"do": "run_tool", "name": "sqlmap", "command": "-u x"}],  # no generic tool runner
            [{"do": "configure_system", "setting": "hostname", "value": "evil"}],  # not allowlisted
            [{"do": "desktop_control", "action": "type_text", "text": "x"}],  # injection action blocked
            [{"do": "launch_app", "binary": "rm -rf /; evil"}],  # bad program name
            [{"do": "configure_system", "setting": "service", "value": "sshd"}],  # not allowlisted
        ]
        for steps in bad:
            ok, msg, clean = M.validate_steps(steps)
            self.assertFalse(ok, steps)

    def test_validation_accepts_benign(self):
        ok, msg, clean = M.validate_steps([
            {"do": "customize_desktop", "setting": "dark_mode", "value": "on"},
            {"do": "launch_app", "binary": "firefox-esr"},
            {"do": "opsec", "command": "on"},
        ])
        self.assertTrue(ok, msg)
        self.assertEqual(len(clean), 3)

    def test_save_resolve_run_delete_roundtrip(self):
        r = M.save_user_macro("my morning", [
            {"do": "customize_desktop", "setting": "dark_mode", "value": "on"},
            {"do": "configure_system", "setting": "do_not_disturb", "value": "on"},
        ])
        self.assertTrue(r["ok"], r)
        self.assertEqual(M.resolve_macro("my morning"), "my_morning")
        self.assertIn("my_morning", M.all_macros())
        plan = M.run_macro("my_morning", dry_run=True)
        self.assertTrue(plan["ok"])
        self.assertEqual(len(plan["steps"]), 2)
        d = M.delete_user_macro("my morning")
        self.assertTrue(d["ok"])
        self.assertNotIn("my_morning", M.all_macros())

    def test_cannot_overwrite_a_preset(self):
        self.assertFalse(M.save_user_macro("focus mode", [{"do": "opsec", "command": "on"}])["ok"])

    def test_handlers_define_and_forget(self):
        kt = _load("spectranox_kali_tools.py", "spectranox_kali_tools")
        import json as J
        spec = J.dumps({"name": "evening", "steps": [{"do": "configure_system", "setting": "keep_awake", "value": "off"}]})
        r = kt.run_kali_tool(name="define_macro", command=spec)
        self.assertTrue(r.get("ok"), r)
        self.assertEqual(M.resolve_macro("evening"), "evening")
        f = kt.run_kali_tool(name="forget_macro", command="evening")
        self.assertTrue(f.get("ok"), f)


if __name__ == "__main__":
    unittest.main()
