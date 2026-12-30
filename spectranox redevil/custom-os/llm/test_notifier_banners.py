"""The banner of the website on the desktop and the pop-ups of the website's notices
(live-build/home-ui/spectranox-notifier.py, docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2).

The real windows are shown on a display that exists only in memory (Xvfb).
SPECTRANOX_TEST_SHOTS=<folder> keeps pictures, SPECTRANOX_TEST_SIZES names the screen sizes."""

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_spectranox_notifier as base                 # noqa: E402

N = base.N


def banner(n, title="Year end offer", text="Security Edition costs less until 31 December.", style="offer",
           places=("desktop",), button=None, **over):
    return dict({"id": f"b-{n:012x}", "title": title, "text": text, "style": style, "places": list(places), "ends": None,
                 "scope": "all", "button": button}, **over)


PLAN = {"label": "Get Security Edition", "target": "edition", "edition": "security"}
RUBBISH = [None, 7, "x" * 9000, [], {}, {"id": []}, banner(5, title="<b>Bold</b>"), banner(6, text="x" * 9000),
           banner(7, style="blink"), banner(8, places=["boot"]), banner(9, ends="2020-01-01"), banner(10, id="../../x")]


class CardsOfAState(unittest.TestCase):
    def cards(self, raw, closed=()):
        return N.desktop_banners({"banners": raw}, closed)

    def test_the_three_buttons(self):
        for button, want in ((PLAN, ("Get Security Edition", "edition", "security")),
                             ({"label": "Read more", "target": "notices"}, ("Read more", "notices", "")),
                             ({"label": "See the plans", "target": "plans"}, ("See the plans", "plans", "")),
                             (None, ("", "", ""))):
            card = self.cards([banner(1, button=button)])[0]
            self.assertEqual((card["button"], card["target"], card["edition"]), want)

    def test_an_unknown_button_does_nothing(self):
        for button in ({"label": "Go", "target": "https://evil.example.com"}, {"label": "Go", "target": "edition"},
                       {"label": "Go", "target": "edition", "edition": "--page x; rm"}, {"label": "Go"}, 7, ["plans"]):
            for card in self.cards([banner(1, button=button)]):
                self.assertEqual((card["button"], card["target"], card["edition"]), ("", "", ""), button)

    def test_only_banners_of_the_desktop_that_were_not_closed(self):
        raw = [banner(1, places=["plans", "licence"]), banner(2), banner(3, places=["plans", "desktop"])]
        self.assertEqual([c["id"] for c in self.cards(raw)], ["b-%012x" % 2, "b-%012x" % 3])
        self.assertEqual([c["id"] for c in self.cards(raw, ["b-%012x" % 2])], ["b-%012x" % 3])

    def test_rubbish_gives_no_card(self):
        self.assertEqual([c["title"] for c in self.cards(RUBBISH + [banner(1, title="Kept")])], ["Kept"])
        for state in (None, [], 7, {}, {"banners": None}, {"banners": {}}, {"banners": "x"}, {"banners": 7}):
            self.assertEqual(N.desktop_banners(state), [])

    def test_without_the_plans_library_there_is_no_card(self):
        with mock.patch.object(N, "PLANS_LIB_DIRS", ("/nowhere",)), mock.patch.object(N, "_plans_lib", None):
            self.assertEqual(self.cards([banner(1)]), [])


class RememberedForTheUser(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        patch = mock.patch.dict(os.environ, {"XDG_STATE_HOME": self.home})
        patch.start()
        self.addCleanup(patch.stop)

    def test_it_is_kept_in_the_users_own_folder(self):
        self.assertTrue(N.save_for_user(["b-1"], N.BANNERS_CLOSED_NAME))
        path = N.user_path(N.BANNERS_CLOSED_NAME)
        self.assertEqual(path, os.path.join(self.home, "spectranox", "banners-closed.json"))
        self.assertEqual(N.load_shown(path), ["b-1"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)

    def test_a_folder_that_cannot_be_made_or_a_relative_one(self):
        Path(self.home, "file").write_text("x")
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": os.path.join(self.home, "file")}):
            self.assertFalse(N.save_for_user(["b-1"], N.BANNERS_CLOSED_NAME))
        with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "here", "HOME": self.home}):
            self.assertTrue(os.path.isabs(N.user_path("x")))

    def test_the_settings_app_is_asked_for_the_right_page(self):
        with mock.patch.object(N.subprocess, "Popen") as ran:
            N.open_settings("plans")
            N.open_settings("notices", "")
            N.open_settings("edition", "security")
        self.assertEqual([c.args[0] for c in ran.call_args_list],
                         [["spectranox-settings", "--page", "plans"], ["spectranox-settings", "--page", "notices"],
                          ["spectranox-settings", "--get-plan", "security"]])


DRIVER = r"""
import json, os, sys, time
sys.path.insert(0, sys.argv[1])
import test_notifier_banners as T
N = T.N
out, shots, size = sys.argv[2:5]
m = N.load_gui()
if m is None:
    json.dump({"skip": "no display"}, open(out, "w")); raise SystemExit(0)
GLib, Gtk, Gdk = m["GLib"], m["Gtk"], m["Gdk"]
opened, quiet = [], [False]
N.open_settings = lambda page, plan="": opened.append([page, plan])
N.read_dnd = lambda: quiet[0]
clock = [1000.0]
N.time = type("Clock", (), {"monotonic": staticmethod(lambda: clock[0])})
os.makedirs(os.path.dirname(N.STATE_PATH), exist_ok=True)
version = [0]


def state(banners=(), notices=()):
    version[0] += 1
    with open(N.STATE_PATH + ".new", "w") as fh:
        json.dump({"banners": list(banners), "notices": list(notices), "n": version[0]}, fh)
    os.replace(N.STATE_PATH + ".new", N.STATE_PATH)


def pump(seconds=0.25):
    end = time.time() + seconds
    while time.time() < end:
        while Gtk.events_pending():
            Gtk.main_iteration()
        time.sleep(0.01)


def look(agent, seconds=0.0):
    clock[0] += seconds
    agent.check()
    agent.check_banner()
    pump()
    return shown(agent)


def shown(agent):
    win = agent.banner
    if win is None:
        return None
    x, y = win.get_position()
    return {"id": win.toast["id"], "title": win.toast["title"], "at": [x, y], "geom": list(win.geom), "s": win.s,
            "button": list(win.button) if win.button else None, "type": win.get_type_hint().value_nick,
            "focus": win.get_accept_focus(), "regions": [r[4] for r in win.regions]}


def ended(agent):
    # the session of this agent is over
    agent.monitor.cancel()
    agent.check = agent.check_banner = lambda *_a, **_k: None


def press(win, key):
    region = next(r for r in win.regions if r[4] == key)
    event = type("E", (), {"x": region[0] + region[2] / 2, "y": region[1] + region[3] / 2, "button": 1})
    win._on_press(None, event)
    win._on_release(None, event)
    pump()


def picture(name):
    if not shots:
        return
    pump(0.3)
    root = Gdk.get_default_root_window()
    Gdk.pixbuf_get_from_window(root, 0, 0, root.get_width(), root.get_height()).savev(
        os.path.join(shots, name + "-" + size + ".png"), "png", [], [])


back = None
if shots:                                                    # something behind the card in the pictures
    back = Gtk.Window(type=Gtk.WindowType.POPUP)
    w, h = (int(v) for v in size.split("x"))
    back.set_default_size(w, h)
    area = Gtk.DrawingArea()
    def paint(_a, cr):
        cr.set_source_rgb(0.02, 0.05, 0.14); cr.paint()
        cr.set_source_rgb(0.05, 0.05, 0.07); cr.rectangle(0, 0, w, 38 * min(w / 1672, h / 941)); cr.fill()
    area.connect("draw", paint)
    back.add(area); back.show_all(); pump()

r = {}
state()
agent = N.Notifier(m)
agent.start()
r["nothing"] = look(agent)
state([T.banner(1, button=T.PLAN), T.banner(2, "New class dates", "The next classes start on 12 January.", "info",
                                           button={"label": "Read more", "target": "notices"})])
r["first"] = look(agent)
picture("card-offer")
r["again"] = look(agent, 300)
press(agent.banner, "button")
r["opened"] = list(opened)
r["after_button"] = look(agent, 5)
r["before_the_gap"] = look(agent, 500)
r["after_the_gap"] = look(agent, 200)
picture("card-info")
press(agent.banner, "close")
r["opened_after_close"] = len(opened)
r["both_closed"] = look(agent, 5000)
r["stored"] = N.load_shown(N.user_path(N.BANNERS_CLOSED_NAME))
os.unlink(N.shown_path()) if os.path.exists(N.shown_path()) else None
ended(agent)
second = N.Notifier(m)                                       # the next session
second.start()
r["next_session"] = look(second, 5000)

state([T.banner(3, "Prices change soon", "New prices start on 1 January.", "warning",
                button={"label": "See the plans", "target": "plans"})])
r["third"] = look(second, 5000)
notice = {"id": "tn-00000000000a", "title": "Your class starts on Monday",
          "body": "Bring your laptop. The first lesson begins at 10:00.", "severity": "info", "popup": True, "read": False}
state([T.banner(3, "Prices change soon", "New prices start on 1 January.", "warning",
                button={"label": "See the plans", "target": "plans"})], [notice])
r["under_a_toast"] = look(second)
r["toast"] = list(second.current.geom)
picture("card-under-toast")
second._closed(second.current)
pump()
r["toast_gone"] = shown(second)
quiet[0] = True
r["do_not_disturb"] = look(second, 61)
quiet[0] = False
r["disturb_again"] = look(second, 61)
state([], [notice])
r["taken_back"] = look(second)
r["not_remembered"] = "b-%012x" % 3 in second.closed
os.unlink(N.shown_path())
ended(second)
third = N.Notifier(m)
third.start()
look(third)
r["popup_again"] = third.current is not None
state([], [notice, dict(notice, id="n-1", title="Plain")])
look(third)
r["other_popup"] = third.current.toast["id"] if third.current else ""
if third.current:
    third._closed(third.current)

for name, raw in (("long", T.banner(20, "The longest title that a banner of this website may have now", (
        "Every word of a long banner stays readable, whatever the size of the screen is, and nothing of it is cut away or "
        "drawn over the page. ")[:140], "warning", button={"label": "Get Security Edition now", "target": "plans"})),
                  ("wide", T.banner(21, "W" * 60, "W" * 140, "info", button={"label": "W" * 24, "target": "plans"})),
                  ("markup", T.banner(22, "Books &amp; pens", "Classes & practice", "info"))):
    state([raw])
    r[name] = look(third, 5000)
    if third.banner is not None:
        win = third.banner
        probe = m["cairo"].Context(m["cairo"].ImageSurface(m["cairo"].FORMAT_ARGB32, 1, 1))
        picture("card-" + name)
        r[name]["cut"] = win.is_cut(probe) if hasattr(win, "is_cut") else None
state(T.RUBBISH)
r["rubbish"] = look(third, 5000)
for broken in ("{", "[]", "null", '{"banners": 5, "notices": {}}'):
    open(N.STATE_PATH, "w").write(broken)
    r.setdefault("broken", []).append(look(third, 5000))
json.dump(r, open(out, "w"))
"""


@unittest.skipUnless(shutil.which("Xvfb"), "no in-memory display (Xvfb) on this machine")
class TheCardOnTheDesktop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = []
        shots = os.environ.get("SPECTRANOX_TEST_SHOTS", "")
        for size in os.environ.get("SPECTRANOX_TEST_SIZES", "1366x768,1920x1080").split(","):
            with tempfile.TemporaryDirectory() as tmp:
                read_fd, write_fd = os.pipe()
                xvfb = subprocess.Popen(["Xvfb", "-displayfd", str(write_fd), "-screen", "0", size + "x24", "-nolisten",
                                         "tcp"], pass_fds=(write_fd,), stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL)
                os.close(write_fd)
                try:
                    with os.fdopen(read_fd) as fh:
                        display = fh.readline().strip()
                    env = dict(os.environ, DISPLAY=":" + display, SPECTRANOX_CONTROL_VAR=tmp, XDG_RUNTIME_DIR=tmp,
                               XDG_STATE_HOME=os.path.join(tmp, "state"), NO_AT_BRIDGE="1", GDK_BACKEND="x11")
                    out = os.path.join(tmp, "out.json")
                    done = subprocess.run([sys.executable, "-B", "-c", DRIVER, HERE, out, shots, size], env=env,
                                          capture_output=True, text=True, timeout=120)
                    if not os.path.exists(out):
                        raise AssertionError(done.stderr[-3000:])
                    with open(out, encoding="utf-8") as fh:
                        shown = json.load(fh)
                finally:
                    xvfb.terminate()
                    xvfb.wait()
            if "skip" in shown:
                raise unittest.SkipTest(shown["skip"])
            cls.runs.append((tuple(int(v) for v in size.split("x")), shown))

    def test_no_banner_no_card(self):
        for _size, r in self.runs:
            for name in ("nothing", "rubbish"):
                self.assertIsNone(r[name], name)
            self.assertEqual(r["broken"], [None] * 4)

    def test_it_is_quiet_and_under_the_top_bar(self):
        for (width, height), r in self.runs:
            card = r["first"]
            x, y, w, h = card["geom"]
            self.assertEqual((card["title"], card["type"], card["focus"]), ("Year end offer", "dock", False))
            self.assertGreaterEqual(y, int(N.BAR_H * card["s"]))
            self.assertLessEqual(x + w, width)
            self.assertLess(h, height / 3)
            self.assertEqual(card["regions"], ["close", "button"])          # nothing happens beside them
            self.assertEqual(r["again"], card)                              # it stays, and does not move

    def test_the_button_opens_the_plan_and_the_next_banner_waits(self):
        for _size, r in self.runs:
            self.assertEqual(r["opened"], [["edition", "security"]])
            self.assertIsNone(r["after_button"])
            self.assertIsNone(r["before_the_gap"])
            self.assertEqual(r["after_the_gap"]["title"], "New class dates")
            self.assertEqual(r["opened_after_close"], 1)                    # the x opens nothing

    def test_a_closed_banner_never_comes_back(self):
        for _size, r in self.runs:
            self.assertIsNone(r["both_closed"])
            self.assertEqual(r["stored"], ["b-%012x" % 1, "b-%012x" % 2])
            self.assertIsNone(r["next_session"])

    def test_it_makes_room_for_a_toast(self):
        for _size, r in self.runs:
            toast, card = r["toast"], r["under_a_toast"]["geom"]
            self.assertGreaterEqual(card[1], toast[1] + toast[3])
            self.assertEqual(r["toast_gone"]["geom"], r["third"]["geom"])

    def test_do_not_disturb_hides_it_and_what_is_taken_back_goes(self):
        for _size, r in self.runs:
            self.assertIsNone(r["do_not_disturb"])
            self.assertEqual(r["disturb_again"]["title"], "Prices change soon")
            self.assertIsNone(r["taken_back"])
            self.assertFalse(r["not_remembered"])                           # nobody closed it

    def test_a_notice_of_the_website_pops_up_once_in_all_sessions(self):
        for _size, r in self.runs:
            self.assertFalse(r["popup_again"])
            self.assertEqual(r["other_popup"], "n-1")                       # the others: as before

    def test_long_words_and_signs_are_whole(self):
        for (width, height), r in self.runs:
            for name in ("long", "wide", "markup"):
                x, y, w, h = r[name]["geom"]
                self.assertIs(r[name]["cut"], False, name)
                self.assertLessEqual(x + w, width)
                self.assertLess(y + h, height)
                if r[name]["button"]:
                    bx, by, bw, bh = r[name]["button"]
                    self.assertLessEqual(bx + bw, w)
                    self.assertLessEqual(by + bh, h - 8)
            self.assertEqual(r["markup"]["title"], "Books &amp; pens")


if __name__ == "__main__":
    unittest.main()
