#!/usr/bin/env python3
"""The owner's excel changes of 2026-12-25 to the Settings app
(live-build/home-ui/spectranox-settings.py), for the "settings" package.

One change per screen, from the owner's screenshots 01, 02, 03, 04, 05, 07, 08:

  1 (Updates)      the product name on the Updates page reads "Spectranox Security OS".
  2 (Privacy)      the Diagnostics section is redrawn with an icon per choice, and a training
                   opt-in checkbox is added: off by default, it stores training_opt_in through the
                   control service and SENDS NOTHING from here.
  2+3 (own pages)  Remote control and Feedback are their own side-nav pages now, moved out of the
                   Privacy page.
  8 (own pages)    Plans and Credits are their own side-nav pages (Plans tested in full in
                   test_settings_plans.py).
  5 (About)        the Integrity row shows a PERCENTAGE, never a count of files; a "Released" row
                   shows the release date in plain form.

What is tested here:
  - the view functions and constants, without a display;
  - that storing the training opt-in sends nothing (only settings.set is asked for);
  - the real window on a virtual display, when one can be started: each new page opens from its
    side-nav item, the training checkbox is off by default and ticking it stores the flag, and the
    About page shows a percentage and the release date.

NOTHING here turns training on anywhere but in the demo backend, and no request leaves the
machine: the demo backend touches no network.
"""
import ast
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain                                        # noqa: E402

APP_PATH = Path(os.environ.get("SPECTRANOX_SETTINGS_APP_FILE")
                or HERE / ".." / "live-build" / "home-ui" / "spectranox-settings.py")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load("spectranox_settings_excel", APP_PATH)
SRC = APP_PATH.read_text(encoding="utf-8")
TREE = ast.parse(SRC)
NOW = 1798100000.0


def method_src(name):
    return SRC.split(f"    def {name}(self", 1)[1].split("\n    def ", 1)[0]


# =============================================================================
# Owner change 1: the product name on the Updates page
# =============================================================================
class TheProductName(unittest.TestCase):
    def test_the_updates_page_says_spectranox_security_os(self):
        build = method_src("_build_updates")
        render = method_src("_render_updates")
        self.assertIn("Signed updates for Spectranox Security OS", build)
        self.assertIn('self.kv(card, "Spectranox Security OS"', render)   # the row label (the card title)
        self.assertNotIn('"Spectranox OS"', build + render)              # nothing here says only "Spectranox OS"


# =============================================================================
# Owner change 2: the training opt-in and the redrawn diagnostics
# =============================================================================
class TheTrainingOptIn(unittest.TestCase):
    def test_it_is_off_by_default(self):
        self.assertIs(app.DEFAULT_SETTINGS["training_opt_in"], False)
        self.assertEqual(app.training_view({}), {"on": False})
        self.assertEqual(app.training_view(None), {"on": False})
        self.assertEqual(app.training_view({"settings": {}}), {"on": False})
        # a demo device: off until it is ticked
        snap = app.DemoBackend("security", now=NOW).snapshot()
        self.assertIs(snap["settings"]["training_opt_in"], False)
        self.assertEqual(app.training_view(snap), {"on": False})

    def test_ticking_it_is_read_back_as_on(self):
        self.assertEqual(app.training_view({"settings": {"training_opt_in": True}}), {"on": True})
        # only a real True counts as on
        for bad in (1, "true", "yes", None, 0):
            self.assertEqual(app.training_view({"settings": {"training_opt_in": bad}}), {"on": False}, bad)

    def test_the_label_and_the_note_are_plain(self):
        assert_plain(app.TRAINING_LABEL, where="label")
        assert_plain(app.TRAINING_ABOUT, sentence=True, where="about")
        self.assertIn("prompts", app.TRAINING_LABEL)
        self.assertIn("training", app.TRAINING_LABEL)

    def test_storing_the_flag_sends_nothing_only_settings_set_is_asked_for(self):
        """The handler saves the flag through the settings service and asks for nothing else: no
        upload, no feedback, no cloud call. (The website training endpoint is the owner's cloud
        side and is not built here.)"""
        handler = method_src("_on_training")
        self.assertIn('self._save({"training_opt_in": bool(button.get_active())}', handler)
        save = method_src("_save")
        self.assertIn('self.op("settings.set"', save)
        # the whole privacy page never uploads prompts or replies anywhere
        page = method_src("_build_privacy") + handler
        for word in ("feedback.send", "cloud.link", "urllib", "requests", "http", "upload", "POST"):
            self.assertNotIn(word, page, word)

    def test_a_demo_device_stores_the_flag_through_the_settings_service(self):
        """End to end on the demo backend: settings.set keeps the flag, and reading it back is on.
        The demo backend touches no network, so this stores consent and sends nothing."""
        be = app.DemoBackend("security", now=NOW)
        self.assertIs(be.snapshot()["settings"]["training_opt_in"], False)
        reply = be.call("settings.set", {"settings": {"training_opt_in": True}})
        self.assertIs(reply["settings"]["training_opt_in"], True)
        self.assertEqual(app.training_view(be.snapshot()), {"on": True})
        # and off again
        be.call("settings.set", {"settings": {"training_opt_in": False}})
        self.assertEqual(app.training_view(be.snapshot()), {"on": False})

    def test_each_diagnostics_choice_has_a_relevant_icon(self):
        self.assertEqual(set(app.DIAG_ICONS), {"off", "errors", "full"})
        for icon in app.DIAG_ICONS.values():
            self.assertIn(icon, app.DRAWN_ICONS, icon)
        # the redrawn section uses an icon-bearing row, not the plain radio row
        build = method_src("_build_privacy")
        self.assertIn("self._diag_row(card, prev, DIAG_ICONS.get(lid", build)
        self.assertIn("make_icon(icon_or(icon", method_src("_diag_row"))


# =============================================================================
# Owner changes 2+3 and 8: the new pages
# =============================================================================
class TheNewPages(unittest.TestCase):
    def test_the_side_nav_has_the_new_items_in_sensible_groups(self):
        for pid in ("plans", "credits", "remote", "feedback"):
            self.assertIn(pid, app.PAGE_IDS, pid)
        titles = dict((p[0], p[1]) for p in app.PAGES)
        self.assertEqual(titles["plans"], "Plans")
        self.assertEqual(titles["credits"], "Credits")
        self.assertEqual(titles["remote"], "Remote control")
        self.assertEqual(titles["feedback"], "Feedback")
        self.assertEqual(titles["privacy"], "Privacy")           # no longer "Privacy and feedback"
        # Plans and Credits sit with the License; Feedback with Privacy. Remote control sits
        # with AI at the top (owner's order: Remote control right below AI).
        self.assertEqual(app.PAGE_GROUP["plans"], app.PAGE_GROUP["license"])
        self.assertEqual(app.PAGE_GROUP["credits"], app.PAGE_GROUP["license"])
        self.assertEqual(app.PAGE_GROUP["remote"], app.PAGE_GROUP["ai"])
        self.assertEqual(app.PAGE_GROUP["feedback"], app.PAGE_GROUP["privacy"])
        # Remote control is the second nav item, straight after AI.
        self.assertEqual([p[0] for p in app.PAGES][:2], ["ai", "remote"])

    def test_each_new_page_is_built_on_its_own_column(self):
        for pid, builder in (("plans", "_build_plans"), ("credits", "_build_credits"),
                             ("remote", "_build_remote"), ("feedback", "_build_feedback")):
            self.assertIn(f'self.{builder}(self.columns["{pid}"])', SRC, pid)
        # the Privacy page no longer builds remote or feedback into itself
        priv = method_src("_build_privacy")
        self.assertNotIn("_build_remote", priv)
        self.assertNotIn("Send feedback", priv)

    def test_the_credits_page_shows_the_balance_and_the_way_to_buy(self):
        render = method_src("_render_credits")
        self.assertIn('self.button("Buy credits"', render)
        self.assertIn('cr["text"]', render)                      # the balance
        # the data is the licence view's credits, the same the License page used to show
        snap = app.DemoBackend("security", now=NOW).snapshot()
        cr = app.license_view(snap)["credits"]
        for text in (cr["text"], cr["sub"]):
            assert_plain(text, where="credits")


# =============================================================================
# Owner change 5: the About page
# =============================================================================
class TheAboutPage(unittest.TestCase):
    def test_the_integrity_row_is_a_percentage_never_a_count(self):
        self.assertEqual(app.integrity_view({"ok": True, "checked": 2048})[1],
                         "Verified: all files match the vendor signature (100%)")
        self.assertEqual(app.integrity_view({"ok": False, "checked": 200, "mismatches": ["a", "b"],
                                             "missing": []})[1],
                         "Verified: 99% of files match the vendor signature")
        self.assertEqual(app.integrity_view({"ok": False, "checked": 4, "mismatches": ["a"],
                                             "missing": ["b"]})[1],
                         "Verified: 50% of files match the vendor signature")
        # never the raw number of files
        for checked in (2048, 200, 4, 1000000):
            for res in ({"ok": True, "checked": checked},
                        {"ok": False, "checked": checked, "mismatches": ["a"], "missing": []}):
                self.assertNotIn(str(checked), app.integrity_view(res)[1], res)
                self.assertNotIn(",", app.integrity_view(res)[1])        # no grouped count like "2,048"

    def test_the_release_date_is_shown_in_plain_form(self):
        self.assertEqual(app.fmt_release("2026-12-25"), "25 December 2026")
        self.assertEqual(app.fmt_release("2027-01-01"), "1 January 2027")
        for bad in ("", None, "25/12/2026", "2026-13-01", "2026-12-40", "tomorrow", 20261225, "<b>x</b>"):
            self.assertEqual(app.fmt_release(bad), "", repr(bad))
        av = app.about_view({"os_version": "1.0.0"}, release="2026-12-25")
        self.assertEqual(av["released"], "25 December 2026")
        self.assertEqual(app.about_view({"os_version": "1.0.0"})["released"], "")   # no row when absent

    def test_the_release_date_constant_is_read_from_the_defaults(self):
        got = app.os_release_date()
        # Package B ships RELEASE_DATE in spectranox_defaults; when present it is a plain date.
        if got is not None:
            self.assertEqual(app.fmt_release(got), "25 December 2026")
        # the About page builds the Released row from this, falling back to no row
        render = method_src("_render_about")
        self.assertIn("about_view(self.snap, os_release_date())", render)
        self.assertIn('if av["released"]:', render)
        self.assertIn('self.kv(box, "Released", av["released"])', render)


# =============================================================================
# The real window on a virtual display
# =============================================================================
DRIVER = r'''
import importlib.util, json, os, sys
spec = importlib.util.spec_from_file_location("settings_under_test", sys.argv[1])
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
app._import_gtk()
Gtk, GLib = app.Gtk, app.GLib
page, action, scenario = sys.argv[2:5]
held = {}
first = app.SettingsWindow.__init__
def init(self, *a, **k):
    first(self, *a, **k)
    held["w"] = self
app.SettingsWindow.__init__ = init

def has(w, name):
    return w.get_style_context().has_class(name)

def act():
    w = held["w"]
    if action == "tick-training":
        w.train_check.set_active(True)
    return False

def probe(tag):
    w = held["w"]
    out = {"page": w.page, "shown": w.stack.get_visible_child_name(),
           "side": [r.pid for r in w.sidebar_list.get_children()],
           "labels": [], "titles": [], "sections": [], "cut": [],
           "train_on": None, "train_seen": None,
           "training_stored": bool((w.snap or {}).get("settings", {}).get("training_opt_in"))}
    wh = w.win.get_allocated_height()
    def f(x):
        if not x.get_mapped():
            return
        if isinstance(x, Gtk.Label):
            out["labels"].append(x.get_text())
            if has(x, "page-title"):
                out["titles"].append(x.get_text())
            if has(x, "section"):
                out["sections"].append(x.get_text())
            lay = x.get_layout()
            if lay.is_ellipsized():
                out["cut"].append(x.get_text())
        if isinstance(x, Gtk.CheckButton) and x is getattr(w, "train_check", None):
            y = x.translate_coordinates(w.win, 0, 0)
            out["train_on"] = x.get_active()
            out["train_seen"] = bool(y) and 0 <= y[1] and y[1] + x.get_allocated_height() <= wh
        if isinstance(x, Gtk.Container):
            for c in x.get_children():
                f(c)
    f(w.columns[w.page])
    print(tag + " " + json.dumps(out), flush=True)
    return False

GLib.timeout_add(1500, act)
GLib.timeout_add(2600, probe, "PROBE")
GLib.timeout_add(4200, probe, "LATER")
sys.exit(app.main(["spectranox-settings", "--page", page, "--demo", scenario, "--quit-after", "5"]))
'''


def _display_tools():
    if not shutil.which("Xvfb"):
        return False
    try:
        import gi                                                                  # noqa: F401
    except Exception:                                                              # noqa: BLE001
        return False
    return True


@unittest.skipUnless(_display_tools(), "no virtual display or no GTK here")
class TheRealWindow(unittest.TestCase):
    DISPLAY = ":151"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.driver = os.path.join(cls.tmp.name, "driver.py")
        with open(cls.driver, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(DRIVER)
        if os.path.exists("/tmp/.X11-unix/X" + cls.DISPLAY[1:]):
            raise unittest.SkipTest("the display of this test is in use")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_app(self, page="privacy", action="", scenario="security", screen="1366x768"):
        sock = "/tmp/.X11-unix/X" + self.DISPLAY[1:]
        xvfb = subprocess.Popen(["Xvfb", self.DISPLAY, "-screen", "0", screen + "x24", "-nolisten", "tcp"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(80):
                if os.path.exists(sock):
                    break
                threading.Event().wait(0.1)
            self.assertTrue(os.path.exists(sock), "the virtual display did not start")
            env = dict(os.environ, DISPLAY=self.DISPLAY, PYTHONDONTWRITEBYTECODE="1", NO_AT_BRIDGE="1",
                       GDK_BACKEND="x11", SPECTRANOX_RELEASE_DATE="2026-12-25")
            env.pop("SPECTRANOX_SETTINGS_DEMO", None)
            done = subprocess.run([sys.executable, self.driver, str(APP_PATH), page, action, scenario],
                                  env=env, capture_output=True, text=True, timeout=90)
        finally:
            xvfb.terminate()
            try:
                xvfb.wait(10)
            except subprocess.TimeoutExpired:
                xvfb.kill()
                xvfb.wait(10)
        seen = {tag: json.loads(line[len(tag) + 1:]) for line in done.stdout.splitlines()
                for tag in ("PROBE", "LATER") if line.startswith(tag + " ")}
        self.assertEqual(sorted(seen), ["LATER", "PROBE"], done.stdout[-1500:] + done.stderr[-1500:])
        self.assertNotIn("Traceback", done.stderr)
        return seen

    def test_the_side_list_has_every_page_in_order(self):
        side = self.run_app(page="about")["PROBE"]["side"]
        self.assertEqual(side, ["ai", "remote", "license", "plans", "credits", "updates", "notices",
                                "targets", "privacy", "feedback", "cover", "protocols", "time", "about"])

    def test_each_new_page_opens_with_its_own_title(self):
        for page, title in (("plans", "Plans"), ("credits", "Credits"), ("remote", "Remote control"),
                            ("feedback", "Feedback"), ("privacy", "Privacy")):
            seen = self.run_app(page=page)["PROBE"]
            self.assertEqual((seen["page"], seen["shown"]), (page, page), page)
            self.assertIn(title, seen["titles"], page)
            self.assertEqual(seen["cut"], [], page)

    def test_the_privacy_page_has_diagnostics_and_the_training_box_off(self):
        seen = self.run_app(page="privacy")["PROBE"]
        self.assertIn("Diagnostics", seen["sections"])
        self.assertIn(app.TRAINING_SECTION, seen["sections"])
        self.assertIn(app.TRAINING_LABEL, seen["labels"])
        self.assertEqual((seen["train_on"], seen["train_seen"]), (False, True))
        # remote control and feedback are not on this page any more
        self.assertNotIn(app.REMOTE_TEXT["switch"], seen["labels"])
        self.assertNotIn("Send feedback", seen["labels"])

    def test_ticking_the_training_box_stores_the_flag(self):
        # A no-action run leaves it off and unstored (the "before" state).
        off = self.run_app(page="privacy")["LATER"]
        self.assertEqual((off["train_on"], off["training_stored"]), (False, False))
        # Ticking it (act runs before both probes) stores the flag through the settings service.
        seen = self.run_app(page="privacy", action="tick-training")
        self.assertTrue(seen["LATER"]["train_on"])
        self.assertTrue(seen["LATER"]["training_stored"])

    def test_the_about_page_shows_a_percentage_and_the_release_date(self):
        seen = self.run_app(page="about")["LATER"]
        self.assertIn("Released", seen["labels"])
        self.assertIn("25 December 2026", seen["labels"])
        verified = [t for t in seen["labels"] if "the vendor signature" in t]
        self.assertTrue(verified, seen["labels"])
        for t in verified:
            self.assertIn("%", t)                                   # a percentage, never a count of files
            self.assertNotIn(",", t)


if __name__ == "__main__":
    unittest.main(verbosity=2)
