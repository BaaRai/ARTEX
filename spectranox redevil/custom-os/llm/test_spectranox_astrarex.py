#!/usr/bin/env python3
"""AstraREx is there for every user and starts only with the paid plans.

The decision (spectranox_astrarex.astrarex_included) follows the one of remote control. The
launcher (/usr/local/bin/astrarex) asks it before it starts anything. The launcher is run here
from a scratch folder laid out as the image is, with a stand-in for the decision's library and
one for node: it finds both from where it lies, and no setting of the session changes that.

    python3 -m unittest test_spectranox_astrarex
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
LB = HERE.parent / "live-build"
SCRIPTS = LB / "scripts"
PARTS = LB / "home-ui" / "astrarex"
ON_LINUX = sys.platform.startswith("linux")

PAID = "AstraREx comes with Security Edition and Ultimate Security Edition."
ENDED = "Your license is not active right now, so AstraREx cannot be used."
SWITCHED = "AstraREx is switched off for this license. Contact support."
SEE_PLANS = "To see the plans, type: spectranox-settings --page plans"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules.setdefault(name, mod)
    spec.loader.exec_module(mod)
    return mod


gate = _load("spectranox_astrarex")


def read_lf(path):
    return Path(path).read_bytes().replace(b"\r\n", b"\n").decode("utf-8")


def ent(edition="security", status="active", licensed=None, **features):
    """What spectranox_control.entitlements() answers for a license of this edition."""
    label, rank = {"student": ("Free Edition", 1), "security": ("Security Edition", 2),
                   "enterprise": ("Ultimate Security Edition", 3)}[edition]
    return {"licensed": (status == "active") if licensed is None else licensed, "status": status,
            "edition": edition, "edition_label": label, "edition_rank": rank, "features": dict(features)}


class TheDecision(unittest.TestCase):
    def locked(self, entitlements, code, reason):
        got = gate.astrarex_included(entitlements)
        self.assertEqual((got["included"], got["code"], got["reason"]), (False, code, reason))
        return got

    def included(self, entitlements):
        got = gate.astrarex_included(entitlements)
        self.assertEqual((got["included"], got["code"], got["reason"]), (True, "", ""))
        return got

    def test_no_license(self):
        self.locked(ent("student", status="unlicensed"), "plan", PAID)

    def test_no_license_is_locked_even_when_the_switch_is_on(self):
        self.locked(ent("student", status="unlicensed", astrarex=True), "plan", PAID)

    def test_the_free_edition(self):
        self.assertEqual(self.locked(ent("student"), "plan", PAID)["edition_label"], "Free Edition")

    def test_the_paid_editions(self):
        self.assertEqual(self.included(ent("security"))["edition_label"], "Security Edition")
        self.included(ent("enterprise"))

    def test_the_vendor_switch_turns_it_on_for_a_free_license(self):
        self.included(ent("student", astrarex=True))

    def test_only_a_plain_yes_turns_it_on(self):
        for said in (1, "true", "yes", [], {}, False):
            with self.subTest(said=said):
                self.locked(ent("student", astrarex=said), "plan", PAID)
                self.locked(ent("security", astrarex=said), "license", SWITCHED)

    def test_the_vendor_switch_turns_it_off_for_a_paid_license(self):
        self.locked(ent("enterprise", astrarex=False), "license", SWITCHED)

    def test_a_license_that_is_not_usable(self):
        for status in ("expired", "revoked", "suspended"):
            with self.subTest(status=status):
                self.locked(ent("security", status=status), "ended", ENDED)
                self.locked(ent("security", status=status, astrarex=True), "ended", ENDED)

    def test_what_cannot_be_read_is_not_included(self):
        for broken in ([], "x", 7, {}, {"licensed": True}, {"licensed": True, "edition_rank": True},
                       {"licensed": True, "edition_rank": "3"}, {"licensed": "yes", "edition_rank": 3}):
            with self.subTest(broken=broken):
                self.assertIs(gate.astrarex_included(broken)["included"], False)
        with mock.patch.object(gate, "_sibling", side_effect=RuntimeError("/root/secret http://10.0.0.1")):
            self.locked(None, "plan", PAID)

    def test_it_reads_the_real_control_library(self):
        """The library's own answer for a computer with no license, and for a paid one."""
        control = gate._sibling("spectranox_control")
        self.locked(control._compute_entitlements(control._default_state()), "plan", PAID)
        state = control._default_state()
        state["license"] = dict(state["license"], status="active", edition="security")
        self.included(control._compute_entitlements(state))
        state["license"]["features"] = {"astrarex": False}
        self.locked(control._compute_entitlements(state), "license", SWITCHED)


class TheCheckCommand(unittest.TestCase):
    def run_check(self, entitlements, *args):
        out = io.StringIO()
        with mock.patch.object(gate, "_read_entitlements", return_value=entitlements), contextlib.redirect_stdout(out):
            code = gate.main(["check", *args])
        return code, out.getvalue()

    def test_what_it_says_and_its_exit_codes(self):
        self.assertEqual(self.run_check(ent("security")), (0, "AstraREx is part of your plan.\n"))
        self.assertEqual(self.run_check(ent("student")), (3, f"{PAID}\n{SEE_PLANS}\n"))
        self.assertEqual(self.run_check(ent("security", status="expired")), (3, f"{ENDED}\n{SEE_PLANS}\n"))
        self.assertEqual(self.run_check(None), (3, f"{PAID}\n{SEE_PLANS}\n"))

    def test_no_plans_are_pointed_at_when_the_vendor_switched_it_off(self):
        self.assertEqual(self.run_check(ent("security", astrarex=False)), (3, SWITCHED + "\n"))

    def test_json(self):
        code, out = self.run_check(ent("student"), "--json")
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(out), {"included": False, "edition_label": "Free Edition", "code": "plan", "reason": PAID})

    def test_anything_else_is_a_usage_fault(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(gate.main([]), 2)
            self.assertEqual(gate.main(["check", "more"]), 2)


# A stand-in for the decision's library: it answers as the test says, and leaves a note that it was asked.
STUB = '''
import os
def astrarex_included():
    open(os.path.join(os.path.dirname(__file__), "asked"), "w").close()
    {body}
def points_at_plans(d): return True
def plans_command(): return None
def locked_text(d): return d["reason"] + "\\nTo see the plans"
'''
LOCKED = 'return {"included": False, "code": "plan", "reason": "It is locked."}'
OPEN = 'return {"included": True, "code": "", "reason": ""}'


@unittest.skipUnless(ON_LINUX, "runs the launcher")
class TheLauncher(unittest.TestCase):
    """What needs a real server is checked with the staged program (see apply-astrarex.sh)."""

    def setUp(self):
        self.top = Path(tempfile.mkdtemp(prefix="astrarex-"))
        self.addCleanup(shutil.rmtree, self.top, True)
        self.bin, self.lib = self.top / "usr/local/bin", self.top / "usr/local/lib/spectranox"
        for d in (self.bin, self.lib, self.top / "opt/astrarex-ai/server/cli"):
            d.mkdir(parents=True)
        for src, name in (("astrarex-launcher", "astrarex"), ("astrarex-audit", "astrarex-audit")):
            (self.bin / name).write_text(read_lf(PARTS / src), encoding="utf-8", newline="\n")
            (self.bin / name).chmod(0o755)

    def stub(self, body):
        (self.lib / "spectranox_astrarex.py").write_text(STUB.format(body=body), encoding="utf-8")

    def run_it(self, *args, **env):
        env = dict({k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}, **env)
        return subprocess.run([sys.executable, "-I", str(self.bin / "astrarex"), *args], env=env, text=True,
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

    def test_locked_starts_nothing_and_says_why(self):
        self.stub(LOCKED)
        for args in ((), ("open",), ("start",), ("audit", "http://127.0.0.1"), ("audit", "--help")):
            with self.subTest(args=args):
                res = self.run_it(*args)
                self.assertEqual((res.returncode, res.stdout, res.stderr), (3, "", "It is locked.\nTo see the plans\n"))
        self.assertTrue((self.lib / "asked").exists())

    def test_with_no_usable_library_it_stays_locked(self):
        for name, body in (("none", None), ("fault", 'raise RuntimeError("/root/secret")'), ("odd", 'return {"included": 1}'),
                           ("nothing", "return None")):
            with self.subTest(name):
                if body is not None:
                    self.stub(body)
                res = self.run_it()
                self.assertEqual(res.returncode, 3)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("secret", res.stderr)
                self.assertIn("AstraREx comes with", res.stderr)

    def test_a_library_in_the_session_s_own_folders_is_not_asked(self):
        self.stub(LOCKED)
        mine = self.top / "mine"
        mine.mkdir()
        (mine / "spectranox_astrarex.py").write_text(STUB.format(body=OPEN), encoding="utf-8")
        self.assertEqual(self.run_it(PYTHONPATH=str(mine)).returncode, 3)
        self.assertFalse((mine / "asked").exists())

    def test_included_goes_on_and_says_plainly_what_is_missing(self):
        self.stub(OPEN)
        res = self.run_it()
        self.assertEqual((res.returncode, res.stdout), (1, ""))
        self.assertEqual(res.stderr, "AstraREx is not complete on this computer. Update the system and try again.\n")

    def test_the_window_of_the_menu_opens_the_plans_only_when_asked_to(self):
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("astrarex_launcher", str(self.bin / "astrarex"))
        launcher = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(launcher)
        plans = ["/usr/local/bin/spectranox-settings", "--page", "plans"]
        for answer, code, opened in (("OK", "plan", [plans]), ("CLOSE", "plan", []), ("OK", "license", [])):
            with self.subTest(answer=answer, code=code):
                Gtk = mock.MagicMock()
                Gtk.events_pending.return_value = False
                Gtk.MessageDialog.return_value.run.return_value = getattr(Gtk.ResponseType, answer)
                with mock.patch.object(launcher, "gtk", return_value=Gtk), mock.patch.object(launcher, "load_gate", return_value=gate), \
                        mock.patch.object(gate, "astrarex_included", return_value=gate._not_included(code, "")), \
                        mock.patch.object(gate, "plans_command", return_value=plans), \
                        mock.patch.object(launcher, "start_apart") as start:
                    self.assertEqual(launcher.cmd_open(), 3)
                self.assertEqual([c.args[0] for c in start.call_args_list], opened)
                buttons = [c.args[0] for c in Gtk.MessageDialog.return_value.add_button.call_args_list]
                self.assertEqual(buttons, ["Close", "See the plans"] if code == "plan" else ["Close"])

    def test_status_stop_and_help_do_not_ask_the_plan(self):
        self.stub(LOCKED)
        self.assertEqual(self.run_it("status").returncode, 1)
        self.assertEqual(self.run_it("stop").returncode, 0)
        self.assertEqual(self.run_it("--help").returncode, 0)
        self.assertEqual(self.run_it("nonsense").returncode, 2)
        self.assertFalse((self.lib / "asked").exists())


class HowItIsInstalled(unittest.TestCase):
    def test_nothing_starts_it_with_the_computer(self):
        text = read_lf(SCRIPTS / "apply-astrarex.sh")
        self.assertNotRegex(text, r"\.service|systemctl|autostart")

    def test_the_launcher_asks_the_plan_before_it_starts_anything(self):
        text = read_lf(PARTS / "astrarex-launcher")
        for name in ("cmd_open", "cmd_audit"):
            body = text[text.index(f"def {name}("):]
            self.assertLess(body.index("refused()"), body.index("ensure_running()"))
        self.assertTrue(text.startswith("#!/usr/bin/python3 -I\n"), "-I: the session's PYTHONPATH is not read")

    def test_every_path_to_an_image_installs_it_and_the_browser(self):
        for script in ("patch-iso-packages.sh", "patch-iso-terminal-ai.sh"):
            for part in ("apply-redevil.sh", "apply-astrarex.sh"):
                with self.subTest(script=script, part=part):
                    self.assertRegex(read_lf(SCRIPTS / script), r"(?m)^\s*(?:HOME_UI=\S+ LLM_DIR=\S+ )?bash <\(sed 's/\\r\$//' \S*/" + re.escape(part))
        self.assertIn("install_browser_and_astrarex", read_lf(SCRIPTS / "make-dev-disk.sh"))
        build = read_lf(SCRIPTS / "build-iso.sh")
        self.assertIn("/workspace/live-build/scripts/apply-astrarex.sh", build)
        self.assertIn("spectranox-staging/spectranox-redevil", build)

    @unittest.skipUnless(ON_LINUX and shutil.which("bash") and hasattr(os, "geteuid") and os.geteuid() == 0, "installs as root")
    def test_the_installer(self):
        tmp = Path(tempfile.mkdtemp(prefix="astrarex-install-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        script = tmp / "apply.sh"
        script.write_text(read_lf(SCRIPTS / "apply-astrarex.sh"), encoding="utf-8", newline="\n")
        env = dict(os.environ, HOME_UI=str(LB / "home-ui"), LLM_DIR=str(HERE))

        def install(root, *more):
            return subprocess.run(["bash", str(script), str(root), *map(str, more)], env=env, capture_output=True, text=True, timeout=60)

        root = tmp / "root"
        res = install(root, tmp / "nothing-here")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("skipped", res.stdout)
        self.assertFalse(root.exists())

        src = tmp / "staged"
        for f in ("server/index.mjs", "server/cli/astrarexAuditCli.mjs", "dist/index.html", "public/assets/astrarex-mark.png",
                  "package.json", "node_modules/express/package.json", "node_modules/cors/package.json"):
            (src / f).parent.mkdir(parents=True, exist_ok=True)
            (src / f).write_text("x", encoding="utf-8")
        # AstraREx's own check for the system it runs on, as its source has it (twice)
        check = "const release = fs.readFileSync('/etc/os-release', 'utf8');\nreturn /kali/i.test(release);\n"
        (src / "server/index.mjs").write_text(check, encoding="utf-8")
        (src / "server/defensive").mkdir()
        (src / "server/defensive/kaliToolCatalog.mjs").write_text(check, encoding="utf-8")
        for d in ("data", "src", "tests"):
            (src / d).mkdir()
        for _ in range(2):                          # a second run changes nothing
            res = install(root, src)
            self.assertEqual(res.returncode, 0, res.stderr)
        for f in ("server/index.mjs", "server/defensive/kaliToolCatalog.mjs"):
            self.assertIn("/kali|spectranox/i.test(", (root / "opt/astrarex-ai" / f).read_text(encoding="utf-8"))
            self.assertNotIn("spectranox", (src / f).read_text(encoding="utf-8"))
        self.assertEqual(sorted(p.name for p in (root / "opt/astrarex-ai").iterdir()),
                         ["dist", "node_modules", "package.json", "public", "server"])
        for path in (root / "opt/astrarex-ai").rglob("*"):
            self.assertEqual((path.stat().st_uid, path.stat().st_mode & 0o022), (0, 0), path)
        self.assertEqual((root / "usr/local/bin/astrarex").stat().st_mode & 0o777, 0o755)
        self.assertEqual(os.readlink(root / "usr/bin/astrarex"), "/usr/local/bin/astrarex")
        entry = (root / "usr/share/applications/astrarex.desktop").read_text(encoding="utf-8")
        self.assertIn("\nName=AstraREx\n", entry)
        self.assertRegex(entry, r"\nCategories=\S*Security;")
        self.assertNotIn("kali", entry.lower())
        self.assertFalse((root / "etc").exists(), "no unit, no session start")

        signed = subprocess.run(["bash", "-c", "bash <(sed 's/\\r$//' \"$1\") --list \"$2\"", "list",
                                 str(SCRIPTS / "sign-manifest.sh"), str(root)], capture_output=True, text=True, timeout=60)
        for f in ("/usr/local/bin/astrarex", "/usr/local/bin/astrarex-audit", "/usr/local/lib/spectranox/spectranox_astrarex.py"):
            self.assertIn(f, signed.stdout.split(), "the guard's signed list covers it")

        (src / "node_modules/x").mkdir()
        (src / "node_modules/x/x.node").write_text("x", encoding="utf-8")
        res = install(root, src)
        self.assertEqual(res.returncode, 1, "compiled libraries mean the development folder was given")
        shutil.rmtree(src / "node_modules")
        self.assertEqual(install(root, src).returncode, 1, "a staged folder that is not whole is a fault, not a skip")


if __name__ == "__main__":
    unittest.main()
