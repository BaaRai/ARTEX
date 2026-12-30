#!/usr/bin/env python3
"""Owner's screen changes (Excel, 2026-12-25) for the desktop shell package.

Covers three changes the owner wrote against the running OS:
  * 11 About window  - the dramatic "(Redevil)" tagline is gone; the window shows the plain
                       product name and "Version 1.0".
  * 14 Tool gating   - the desktop launch path asks the scope policy before opening a tool and,
                       when it is off for the user, shows one fixed sentence and opens nothing.
  * 16 Apps menu     - the "Skills Uprise LMS portal" launcher is in the SkillsUprise category
                       and the category's menu layout lists it first.

The shell (live-build/home-ui/spectranox-shell.py) needs GTK and a display; its readers are
plain functions and only they are taken out of the file and run."""
import ast
import os
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain                                          # noqa: E402

OS_DIR = HERE.parent
HOME_UI = OS_DIR / "live-build" / "home-ui"
SHELL = Path(os.environ.get("SPECTRANOX_SHELL_FILE") or HOME_UI / "spectranox-shell.py")
LAUNCHERS = HOME_UI / "launchers"


def shell_source():
    return SHELL.read_text(encoding="utf-8")


def shell_parts(*names, space=None):
    """Compile just the named top-level functions/assignments out of the shell and return a
    namespace holding them, so GTK never has to load."""
    source = shell_source()
    tree = ast.parse(source)
    wanted = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            wanted.append(node)
        elif isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id in names for t in node.targets):
            wanted.append(node)
    ns = {"re": re, "os": os}
    if space:
        ns.update(space)
    exec(compile(ast.Module(body=wanted, type_ignores=[]), str(SHELL), "exec"), ns)   # noqa: S102
    return ns


# ---------------------------------------------------------------- 11  About window
class AboutWindow(unittest.TestCase):
    def setUp(self):
        self.ns = shell_parts("about_name", "about_version")

    def test_the_red_evil_tagline_is_dropped_from_the_name(self):
        about_name = self.ns["about_name"]
        for pretty, shown in (
                ("Spectranox Security OS 1.0 (Redevil)", "Spectranox Security OS"),
                ("Spectranox Security OS 1.0 (redevil)", "Spectranox Security OS"),
                ("Spectranox OS (Red Evil Edition)", "Spectranox OS"),
                ("Spectranox Security OS", "Spectranox Security OS"),
                ("", "Spectranox OS")):
            with self.subTest(pretty=pretty):
                said = about_name(pretty)
                self.assertEqual(said, shown)
                self.assertNotRegex(said.lower(), r"evil|redevil")
                assert_plain(said)

    def test_the_version_line_is_version_one_point_zero(self):
        about_version = self.ns["about_version"]
        for raw, shown in (("1.0 (redevil)", "Version 1.0"), ("1.0", "Version 1.0"),
                           ("", "Version 1.0"), ("2.3 (Redevil)", "Version 2.3")):
            with self.subTest(raw=raw):
                said = about_version(raw)
                self.assertEqual(said, shown)
                self.assertNotRegex(said.lower(), r"evil|redevil")
                assert_plain(said)

    def test_the_window_uses_the_cleaned_name_and_version(self):
        src = shell_source()
        self.assertIn("dlg.set_program_name(about_name(name))", src)
        self.assertIn("dlg.set_version(about_version(version))", src)
        # the author/company credit line (the kernel line) is kept, not dropped
        self.assertIn('dlg.set_comments("Kernel %s" % kernel_version())', src)


# ---------------------------------------------------------------- 14  Tool gating
FIXED_SENTENCE = "This tool is temporarily disabled for you. Contact our team to activate it."


class ToolGating(unittest.TestCase):
    def test_the_fixed_sentence_is_the_agreed_wording_and_plain(self):
        ns = shell_parts("TOOL_DISABLED_MESSAGE")
        self.assertEqual(ns["TOOL_DISABLED_MESSAGE"], FIXED_SENTENCE)
        assert_plain(FIXED_SENTENCE, sentence=True)

    def test_tool_id_drops_the_desktop_suffix(self):
        ns = shell_parts("tool_id_of")
        self.assertEqual(ns["tool_id_of"]("artex.desktop"), "artex")
        self.assertEqual(ns["tool_id_of"]("spectranox-settings"), "spectranox-settings")
        self.assertEqual(ns["tool_id_of"](""), "")

    def _tool_allowed_with_policy(self, policy):
        """Return tool_allowed with a stub spectranox_policy module in place for the call.

        tool_allowed imports spectranox_policy lazily, so the stub only has to sit in
        sys.modules when the returned function is called; tearDown takes it away again."""
        import types
        self._saved_policy = sys.modules.get("spectranox_policy")
        mod = types.ModuleType("spectranox_policy")
        if policy is not None:
            mod.tool_status = policy
        sys.modules["spectranox_policy"] = mod
        return shell_parts("tool_id_of", "tool_allowed", "TOOL_DISABLED_MESSAGE")["tool_allowed"]

    def tearDown(self):
        if hasattr(self, "_saved_policy"):
            if self._saved_policy is not None:
                sys.modules["spectranox_policy"] = self._saved_policy
            else:
                sys.modules.pop("spectranox_policy", None)

    def test_a_tool_turned_off_is_not_allowed_and_carries_the_sentence(self):
        allowed_fn = self._tool_allowed_with_policy(
            lambda tool_id, uid=None: {"allowed": False, "reason": FIXED_SENTENCE})
        ok, reason = allowed_fn("artex.desktop")
        self.assertFalse(ok)
        self.assertEqual(reason, FIXED_SENTENCE)

    def test_a_tool_turned_on_is_allowed(self):
        allowed_fn = self._tool_allowed_with_policy(
            lambda tool_id, uid=None: {"allowed": True, "reason": ""})
        ok, reason = allowed_fn("artex.desktop")
        self.assertTrue(ok)
        self.assertEqual(reason, "")

    def test_a_missing_tool_status_means_allowed_so_nothing_breaks(self):
        allowed_fn = self._tool_allowed_with_policy(None)       # module without tool_status
        ok, reason = allowed_fn("artex.desktop")
        self.assertTrue(ok)
        self.assertEqual(reason, "")

    def test_a_policy_that_raises_means_allowed(self):
        def boom(tool_id, uid=None):
            raise RuntimeError("nope")
        allowed_fn = self._tool_allowed_with_policy(boom)
        ok, reason = allowed_fn("artex.desktop")
        self.assertTrue(ok)

    def test_an_off_tool_shows_the_sentence_and_is_not_opened(self):
        calls = {"notify": [], "gio": 0, "run": []}

        class FakeInfo:
            def __init__(self, *a):
                calls["gio"] += 1

        space = {
            "tool_allowed": lambda ref, uid=None: (False, FIXED_SENTENCE),
            "notify_tool_disabled": lambda reason: calls["notify"].append(reason),
            "run": lambda cmd: calls["run"].append(cmd),
            "Gio": type("G", (), {"DesktopAppInfo": type("D", (), {"new": staticmethod(FakeInfo)})}),
            "Gdk": None,
        }
        ns = shell_parts("launch_desktop", "STUDIO_ID", "ADMIN_IDS", space=space)
        ns["launch_desktop"]("artex.desktop", ["artex"])
        self.assertEqual(calls["notify"], [FIXED_SENTENCE])
        self.assertEqual(calls["gio"], 0)          # the tool was never opened
        self.assertEqual(calls["run"], [])         # not even the fallback

    def test_an_on_tool_opens_normally(self):
        calls = {"notify": [], "launched": 0}

        class FakeCtx:
            pass

        class FakeInfo:
            def launch(self, _files, _ctx):
                calls["launched"] += 1

        class FakeDisplay:
            @staticmethod
            def get_default():
                return type("D", (), {"get_app_launch_context": staticmethod(lambda: FakeCtx())})()

        space = {
            "tool_allowed": lambda ref, uid=None: (True, ""),
            "notify_tool_disabled": lambda reason: calls["notify"].append(reason),
            "run": lambda cmd: None,
            "Gio": type("G", (), {"DesktopAppInfo": type("D", (), {"new": staticmethod(lambda i: FakeInfo())})}),
            "Gdk": type("Gdk", (), {"Display": FakeDisplay}),
        }
        ns = shell_parts("launch_desktop", "STUDIO_ID", "ADMIN_IDS", space=space)
        ns["launch_desktop"]("thunar.desktop", ["thunar"])
        self.assertEqual(calls["launched"], 1)
        self.assertEqual(calls["notify"], [])

    def test_the_launch_path_checks_the_policy_before_opening(self):
        src = shell_source()
        # launch_desktop gates first
        m = re.search(r"def launch_desktop\(.*?\n(?:    .*\n|\n)+", src)
        self.assertIsNotNone(m)
        body = m.group(0)
        self.assertIn("tool_allowed(desktop_id)", body)
        self.assertLess(body.index("tool_allowed"), body.index("Gio.DesktopAppInfo.new"))
        # the dock's no-desktop branch gates too (covers the AI terminal etc.)
        self.assertIn("allowed, reason = tool_allowed(app.get(\"key\", \"\"))", src)


# ---------------------------------------------------------------- 16  Apps menu
class SkillsUpriseMenu(unittest.TestCase):
    def setUp(self):
        self.launcher = LAUNCHERS / "skillsuprise-lms-portal.desktop"
        self.menu = LAUNCHERS / "skillsuprise.menu"

    def _entry(self, path):
        data = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
        return data

    def test_the_lms_portal_launcher_exists_and_opens_the_portal_in_the_browser(self):
        self.assertTrue(self.launcher.is_file(), "LMS portal launcher is missing")
        e = self._entry(self.launcher)
        self.assertEqual(e.get("Type"), "Application")
        self.assertIn("LMS", e.get("Name", ""))
        self.assertIn("X-SkillsUprise", e.get("Categories", ""))
        self.assertIn("skillsuprise", e.get("Exec", "").lower())
        self.assertRegex(e.get("Exec", ""), r"https?://")
        assert_plain(e.get("Name", ""))
        assert_plain(e.get("Comment", ""))

    def test_the_category_menu_lists_the_lms_portal_first(self):
        self.assertTrue(self.menu.is_file(), "SkillsUprise menu category file is missing")
        text = self.menu.read_text(encoding="utf-8")
        self.assertIn("<Name>SkillsUprise</Name>", text)
        self.assertIn("X-SkillsUprise", text)
        layout = re.search(r"<Layout>(.*?)</Layout>", text, re.DOTALL)
        self.assertIsNotNone(layout, "the category needs a <Layout> to set the order")
        inside = layout.group(1)
        first = re.search(r"<Filename>(.*?)</Filename>", inside)
        self.assertIsNotNone(first, "the layout names no first launcher")
        self.assertEqual(first.group(1).strip(), "skillsuprise-lms-portal.desktop")
        # the LMS portal is named before the merge of the rest of the category
        self.assertLess(inside.index("skillsuprise-lms-portal.desktop"), inside.index("<Merge"))


if __name__ == "__main__":
    unittest.main()
