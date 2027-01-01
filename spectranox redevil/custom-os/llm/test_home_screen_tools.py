#!/usr/bin/env python3
"""The home screen shows the Spectranox tools: the cover light and the remote control light in
the top bar, the launchers in the Applications menu, the session start of the remote link and
the AI Chat page in the menu of the dock's AI slot.

The shell (live-build/home-ui/spectranox-shell.py) needs GTK and a display; its readers are
plain functions and only they are taken out of the file and run. The installer
(live-build/scripts/apply-home-ui.sh) is run on a scratch root, the picture harness
(live-build/scripts/test-home-ui.sh) on a scratch test system: never on this machine's own
folders, and no cover, remote link or network is touched."""
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain                                          # noqa: E402

OS_DIR = HERE.parent
HOME_UI = OS_DIR / "live-build" / "home-ui"
SHELL = HOME_UI / "spectranox-shell.py"
LAUNCHERS = HOME_UI / "launchers"
SCRIPTS = OS_DIR / "live-build" / "scripts"
APPLY = SCRIPTS / "apply-home-ui.sh"
HARNESS = SCRIPTS / "test-home-ui.sh"
ON_LINUX = sys.platform.startswith("linux")
PLAIN_NAMES = ("technical word",)        # see names_are_plain()


def shell_source() -> str:
    return SHELL.read_text(encoding="utf-8")


def shell_parts(*names):
    """The named functions and plain values of the shell, compiled from its source alone."""
    source = shell_source()
    tree = ast.parse(source)
    body = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            body.append(node)
        elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets):
            body.append(node)
    space = {}
    exec(compile(ast.Module(body=body, type_ignores=[]), str(SHELL), "exec"), space)    # noqa: S102
    missing = [n for n in names if n not in space]
    if missing:
        raise AssertionError("not found in the shell: %s" % ", ".join(missing))
    return space


def desktop_entry(path: Path) -> dict:
    keys = {}
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines and lines[0] == "[Desktop Entry]", path
    for line in lines[1:]:
        if line and not line.startswith("#"):
            key, _, value = line.partition("=")
            keys[key] = value
    return keys


class Scratch(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="home-tools-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)


# ----------------------------------------------------------------------------- the cover light

class TheCoverLight(Scratch):
    def setUp(self):
        super().setUp()
        parts = shell_parts("cover_light", "COVER_TIPS")
        self.cover_light, self.tips = parts["cover_light"], parts["COVER_TIPS"]
        self.file = self.tmp / "run" / "opsec-indicator.json"
        self.file.parent.mkdir()
        self.seen = self.tmp / "state" / "spectranox" / "cover-light-seen"

    def write(self, **data):
        self.file.write_text(json.dumps(data), encoding="utf-8")

    def look(self, cache=None, now=None):
        return self.cover_light({} if cache is None else cache, str(self.file), str(self.seen), now)

    def test_a_desktop_that_never_used_the_switch_shows_no_light(self):
        self.assertEqual(self.look()[0], "hidden")
        self.assertFalse(self.seen.exists(), "nothing is remembered before the switch was used")

    def test_cover_on_through_tor(self):
        self.write(state="covered", mode="tor", checked=1000.0)
        kind, tip = self.look(now=1010.0)
        self.assertEqual((kind, self.tips[tip]), ("covered", "Cover is on: traffic goes through Tor"))

    def test_cover_on_names_tor_only_when_it_is_tor(self):
        self.write(state="covered", mode="vpn", checked=1000.0)
        self.assertEqual(self.tips[self.look(now=1010.0)[1]], "Cover is on: traffic goes through the VPN")
        for mode in ("proxychains", "", None, 7):
            with self.subTest(mode=mode):
                self.write(state="covered", mode=mode, checked=1000.0)
                kind, tip = self.look(now=1010.0)
                self.assertEqual((kind, self.tips[tip]), ("covered", "Cover is on"))

    def test_locked(self):
        self.write(state="locked", mode="tor", checked=1000.0)
        kind, tip = self.look(now=1010.0)
        self.assertEqual((kind, self.tips[tip]), ("locked", "Locked: no traffic leaves this computer"))

    def test_off_is_shown_once_the_switch_was_used_and_stays_after_a_restart(self):
        self.write(state="exposed", mode="tor", checked=1000.0)
        kind, tip = self.look(now=1010.0)
        self.assertEqual((kind, self.tips[tip]), ("off", "Cover is off"))
        self.assertTrue(self.seen.exists())
        self.file.unlink()                       # a restart: the state file is gone, a new shell starts
        kind, tip = self.look(cache={}, now=5000.0)
        self.assertEqual((kind, self.tips[tip]), ("off", "Cover is off"))

    def test_a_missing_or_unreadable_file_never_says_covered(self):
        for text in ("", "{", "[]", '"covered"', '{"state": "COVERED-ish"}', '{"state": 1}', "\x00\x01"):
            with self.subTest(text=text):
                self.file.write_text(text, encoding="utf-8")
                self.assertEqual(self.look(now=10.0)[0], "off")
        self.file.write_bytes(b"\xff\xfe" + b"x" * 70000)
        self.assertEqual(self.look(now=10.0)[0], "off")

    def test_not_checked_for_ten_minutes_is_said_so(self):
        for state in ("covered", "locked"):
            with self.subTest(state=state):
                self.write(state=state, mode="tor", checked=1000.0)
                self.assertEqual(self.look(now=1000.0 + 599)[0], state)
                kind, tip = self.look(now=1000.0 + 601)
                self.assertEqual((kind, self.tips[tip]), ("stale", "Cover has not been checked lately"))
        self.write(state="exposed", mode="tor", checked=1000.0)
        self.assertEqual(self.look(now=99999.0)[0], "off", "off is off, however old")

    def test_without_a_check_time_the_age_of_the_file_counts(self):
        self.write(state="covered", mode="tor")
        os.utime(self.file, (2000.0, 2000.0))
        self.assertEqual(self.look(now=2100.0)[0], "covered")
        self.assertEqual(self.look(now=2000.0 + 601)[0], "stale")
        self.write(state="covered", mode="tor", checked=True)       # not a time
        os.utime(self.file, (2000.0, 2000.0))
        self.assertEqual(self.look(now=2000.0 + 601)[0], "stale")

    def test_the_form_the_switch_wrote_at_first_is_understood(self):
        self.file.write_text(json.dumps({"indicator": "LOCKED (NOT COVERED)", "mode": "tor"}), encoding="utf-8")
        os.utime(self.file, (2000.0, 2000.0))
        self.assertEqual(self.look(now=2001.0)[0], "locked")
        self.file.write_text(json.dumps({"indicator": "COVERED", "mode": "tor"}), encoding="utf-8")
        os.utime(self.file, (3000.0, 3000.0))
        self.assertEqual(self.look(now=3001.0)[0], "covered")

    def test_the_file_is_read_again_only_when_it_changed(self):
        source = shell_source()
        tree = ast.parse(source)
        node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "cover_light")
        opened = []

        def counting_open(path, *a, **kw):
            opened.append(str(path))
            return open(path, *a, **kw)

        space = {"open": counting_open}
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(SHELL), "exec"), space)    # noqa: S102
        self.write(state="covered", mode="tor", checked=1000.0)
        cache = {}
        for _ in range(5):
            self.assertEqual(space["cover_light"](cache, str(self.file), str(self.seen), 1010.0)[0], "covered")
        self.assertEqual(opened.count(str(self.file)), 1)
        self.write(state="locked", mode="tor", checked=1000.0, note="longer")
        self.assertEqual(space["cover_light"](cache, str(self.file), str(self.seen), 1010.0)[0], "locked")
        self.assertEqual(opened.count(str(self.file)), 2)

    def test_it_reads_the_agreed_file_and_never_raises(self):
        self.assertIn('path = "/run/spectranox/opsec-indicator.json"', shell_source())
        self.assertEqual(self.cover_light(None), ("hidden", "off"))
        self.assertEqual(self.cover_light({}, str(self.tmp / "none"), "\x00", "soon")[0], "hidden")
        self.write(state="covered", mode="tor", checked=1000.0)
        self.assertEqual(self.look(now="soon")[0], "hidden")

    def test_every_sentence_is_plain(self):
        self.assertEqual(set(self.tips), {"covered", "covered-tor", "covered-vpn", "locked", "off", "stale"})
        for text in self.tips.values():
            assert_plain(text)


# ----------------------------------------------------------------------------- the remote control widget

class TheRemoteControlWidget(Scratch):
    """Remote control as a desktop widget (owner, 2027-01-01): its state, the switch and the way
    to a phone. Not on the desktop until it is added; the picture tests never show it."""

    def setUp(self):
        super().setUp()
        self.src = shell_source()
        self.widget = self.src.split("class RemoteWidget(DesktopWidget):", 1)[1].split(
            "# ----------------------------------------------------------------------------- dock", 1)[0]

    def test_it_is_there_only_after_it_was_added(self):
        parts = shell_parts("remote_widget_added", "load_widget_state", "save_widget_state")
        added, load, save = parts["remote_widget_added"], parts["load_widget_state"], parts["save_widget_state"]
        path = str(self.tmp / "desktop-widgets.json")
        self.assertIs(added(load(path, key="remote")), False)                 # no file: not there
        save(path, 60, 300, False, key="clock")
        self.assertIs(added(load(path, key="remote")), False)                 # other widgets do not add it
        save(path, 60, 590, False, key="remote")
        self.assertIs(added(load(path, key="remote")), True)
        save(path, 200, 100, True, key="remote")
        self.assertIs(added(load(path, key="remote")), False)                 # taken off again
        self.assertEqual(load(path, key="clock"), (60, 300, False))           # the clock kept its own place
        (self.tmp / "broken.json").write_text("{", encoding="utf-8")
        self.assertIs(added(load(str(self.tmp / "broken.json"), key="remote")), False)

    def test_the_shell_wires_it_like_the_other_widgets(self):
        for needle in ("self.remote = RemoteWidget(self)",
                       "self.remote_x, self.remote_y, self.remote_added = self.load_remote()",
                       'load_widget_state(widgets_config_path(), key="remote")',
                       "self.shell.remote_moved(screen_x, screen_y)", "self.shell.remove_remote()",
                       'remote_item = Gtk.CheckMenuItem(label="Remote control")',
                       "self.shell.toggle_remote()",
                       "if self.remote_added and not DEMO:"):       # picture tests: the desktop as it always was
            with self.subTest(needle=needle):
                self.assertIn(needle, self.src)
        # adding and removing is for administrators, as for the clock
        for name in ("remove_remote", "add_remote"):
            body = self.src.split(f"    def {name}(self):", 1)[1].split("\n    def ", 1)[0]
            self.assertIn("if not self.admin:\n            return", body, name)

    def test_the_state_is_the_one_of_the_light_and_costs_nothing_more(self):
        self.assertIn('kind = self.shell.lights.get("remote", "hidden")', self.widget)
        text = shell_parts("REMOTE_WIDGET_TEXT")["REMOTE_WIDGET_TEXT"]
        self.assertEqual((text["hidden"], text["waiting"], text["online"]), ("Off", "On, connecting", "Connected"))
        for value in text.values():
            assert_plain(value)
        # the library is loaded only when the switch is used, never at the start of the desktop
        head = self.src.split("class RemoteWidget(DesktopWidget):", 1)[0]
        self.assertNotIn("import spectranox_remote", self.src)
        self.assertEqual(head.count("spec_from_file_location(name, path)"), 1)

    def test_the_switch_asks_the_library_and_never_raises(self):
        switch = shell_parts("remote_switch", "REMOTE_LIBRARY")["remote_switch"]
        asked = []
        lib = self.tmp / "spectranox_remote.py"
        lib.write_text("ASKED = []\ndef remote_set_on(on):\n    ASKED.append(on)\n"
                       "    return {'ok': on, 'code': 'connecting' if on else 'license'}\n", encoding="utf-8")
        sys.modules.pop("spectranox_remote", None)
        try:
            self.assertIs(switch(True, str(lib)), True)
            self.assertIs(switch(False, str(lib)), False)                     # a refusal is not "done"
            self.assertEqual(sys.modules["spectranox_remote"].ASKED, [True, False])
            sys.modules.pop("spectranox_remote", None)
            self.assertIs(switch(True, str(self.tmp / "missing.py")), False)  # no library: nothing happens
            self.assertNotIn("spectranox_remote", sys.modules)
            lib.write_text("raise RuntimeError('broken')\n", encoding="utf-8")
            self.assertIs(switch(True, str(lib)), False)
            self.assertNotIn("spectranox_remote", sys.modules)
        finally:
            sys.modules.pop("spectranox_remote", None)
        del asked

    def test_a_refused_switch_and_the_phone_button_open_the_settings_page(self):
        parts = shell_parts("REMOTE_PAGE_COMMAND", "REMOTE_PHONE_COMMAND")
        self.assertEqual(parts["REMOTE_PAGE_COMMAND"], ["spectranox-settings", "--page", "remote"])
        self.assertEqual(parts["REMOTE_PHONE_COMMAND"], ["spectranox-settings", "--page", "remote", "--phone"])
        self.assertIn("if want and not done:", self.widget)
        self.assertIn("run(REMOTE_PAGE_COMMAND)", self.widget)
        self.assertIn("run(REMOTE_PHONE_COMMAND)", self.widget)
        settings = (HERE.parent / "live-build" / "home-ui" / "spectranox-settings.py").read_text(encoding="utf-8")
        self.assertIn('ap.add_argument("--phone", action="store_true"', settings)
        self.assertIn('self._phone_wanted = bool(getattr(opts, "phone", False)) and opts.page == "remote"', settings)

    def test_a_click_is_not_a_drag(self):
        self.assertIn("far = drag is not None and (abs(ev.x_root - drag[0]) > 4 or abs(ev.y_root - drag[1]) > 4)",
                      self.widget)
        self.assertIn("if ev.button == 1 and not far and r and r[4] == pressed and r[5]:", self.widget)


# ----------------------------------------------------------------------------- the remote control light

class TheRemoteControlLight(Scratch):
    def setUp(self):
        super().setUp()
        parts = shell_parts("remote_light", "REMOTE_TIPS")
        self.remote_light, self.tips = parts["remote_light"], parts["REMOTE_TIPS"]
        self.file = self.tmp / "remote-link.json"

    def look(self, cache=None):
        return self.remote_light({} if cache is None else cache, str(self.file))

    def test_no_file_means_off_and_nothing_is_shown(self):
        self.assertEqual(self.look(), "hidden")

    def test_on_and_reachable(self):
        self.file.write_text(json.dumps({"on": True, "online": True, "updated": 1}), encoding="utf-8")
        self.assertEqual(self.tips[self.look()], "Remote control is on")

    def test_on_and_waiting_for_the_website(self):
        self.file.write_text(json.dumps({"on": True, "online": False, "updated": 1}), encoding="utf-8")
        self.assertEqual(self.tips[self.look()], "Remote control is on, waiting for the website")

    def test_off_or_anything_but_a_plain_yes_shows_nothing(self):
        for data in ({"on": False, "online": True}, {"online": True}, {"on": "yes"}, {"on": 1}, {}):
            with self.subTest(data=data):
                self.file.write_text(json.dumps(data), encoding="utf-8")
                self.assertEqual(self.look(), "hidden")

    def test_it_follows_the_file_and_goes_out_when_the_file_goes(self):
        cache = {}
        self.file.write_text(json.dumps({"on": True, "online": False, "updated": 1}), encoding="utf-8")
        self.assertEqual(self.look(cache), "waiting")
        self.file.write_text(json.dumps({"on": True, "online": True, "updated": 22}), encoding="utf-8")
        self.assertEqual(self.look(cache), "online")
        self.file.write_text("{", encoding="utf-8")                  # caught half written: as it was
        self.assertEqual(self.look(cache), "online")
        self.file.write_text(json.dumps({"on": False, "online": False, "updated": 333}), encoding="utf-8")
        self.assertEqual(self.look(cache), "hidden")
        self.file.write_text(json.dumps({"on": True, "online": True, "updated": 4444}), encoding="utf-8")
        self.assertEqual(self.look(cache), "online")
        self.file.unlink()
        self.assertEqual(self.look(cache), "hidden")

    def test_it_reads_the_agreed_file_and_never_raises(self):
        source = shell_source()
        self.assertIn('_os.environ.get("XDG_RUNTIME_DIR")', source)
        self.assertIn('path = _os.path.join(base, "spectranox", "remote-link.json")', source)
        self.assertEqual(self.remote_light(None), "hidden")
        self.assertEqual(self.remote_light({}, "\x00"), "hidden")

    def test_every_sentence_is_plain(self):
        self.assertEqual(set(self.tips), {"online", "waiting"})
        for text in self.tips.values():
            assert_plain(text)


# ----------------------------------------------------------------------------- where the shell shows them

class TheShellShowsThem(unittest.TestCase):
    def setUp(self):
        self.source = shell_source()

    def test_the_icons_of_the_bar_stay_where_they_were(self):
        for line in ('icon("power", w - 29.4 * s, 27, "power",',
                     'icon("bell-off" if st.dnd else "bell", w - 73.3 * s, 25.5, "bell", self.on_bell,',
                     "x = w - 139 * s",
                     "vol_cx = x - 13.2 * s",
                     'icon(vname, vol_cx + 0.6 * s, 29, "volume", self.on_volume, vtip)',
                     "wifi_cx = vol_cx - 47.6 * s",
                     'icon("wifi", wifi_cx, 27.5, "net", self.on_network, tip)',
                     'icon("shield", wifi_cx - 52 * s, 28.5, "shield", self.on_security, "Spectranox security tools")'):
            with self.subTest(line=line):
                self.assertEqual(self.source.count(line), 1)

    def test_a_terminal_launcher_sits_right_after_places(self):
        # Order on the left of the bar: Applications, then Places, then the Terminal icon.
        self.assertLess(self.source.index("x_apps = 222 * s"), self.source.index("x_places = 284 * s"))
        self.assertLess(self.source.index("x_places = 284 * s"), self.source.index('draw_svg(cr, "terminal"'))
        self.assertIn("x_term = x_places + places_w + 28 * s", self.source)
        self.assertEqual(self.source.count('draw_svg(cr, "terminal", x_term, icy, 25 * s)'), 1)
        # clicking it opens the terminal, and its tooltip names what it does
        self.assertIn('lambda ev, r: open_terminal(), "Open Terminal"))', self.source)
        self.assertIn(', "terminal",\n', self.source)
        assert_plain("Open Terminal")

    def test_the_terminal_launcher_opens_the_same_terminal_as_the_dock(self):
        parts = shell_parts("TERMINAL_IDS", "TERMINAL_CMD")
        self.assertEqual(parts["TERMINAL_IDS"], ["xfce4-terminal-emulator.desktop", "qterminal.desktop"])
        self.assertEqual(parts["TERMINAL_CMD"], ["exo-open", "--launch", "TerminalEmulator"])
        # open_terminal reuses those same launchers/command the dock's Terminal slot is built from
        tree = ast.parse(self.source)
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "open_terminal")
        body = ast.get_source_segment(self.source, fn)
        self.assertIn("TERMINAL_IDS", body)
        self.assertIn("launch_desktop(did, TERMINAL_CMD)", body)
        self.assertIn("run(TERMINAL_CMD)", body)
        self.assertIn('dict(key="terminal", tip="Terminal", ids=TERMINAL_IDS,', self.source)
        self.assertIn("cmd=TERMINAL_CMD,", self.source)

    def test_the_lights_sit_left_of_the_icons_on_their_centre_line(self):
        self.assertIn("lx = wifi_cx - 52 * s - LIGHT_GAP * s", self.source)
        self.assertIn('draw_light(cr, lx, icy, s, "cover", cover_kind)', self.source)
        self.assertIn('draw_light(cr, lx, icy, s, "remote", remote_kind)', self.source)
        values = shell_parts("LIGHT_GAP", "LIGHT_STEP")
        # the shield's picture is 28.5 wide and a light 17.2: they never touch, nor do two lights
        self.assertGreaterEqual(values["LIGHT_GAP"], 28.5 / 2 + 17.2 / 2 + 8)
        self.assertGreaterEqual(values["LIGHT_STEP"], 17.2 + 8)

    def test_a_light_is_drawn_only_while_it_has_something_to_say(self):
        self.assertIn('if cover_kind != "hidden":', self.source)
        self.assertIn('if remote_kind != "hidden":', self.source)

    def test_each_light_says_its_sentence_and_the_cover_light_opens_settings(self):
        self.assertIn('"cover", self.on_cover, COVER_TIPS[cover_tip]))', self.source)
        self.assertIn('"remote", None, REMOTE_TIPS[remote_kind]))', self.source)
        tree = ast.parse(self.source)
        bar = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "TopBar")
        on_cover = next(n for n in bar.body if isinstance(n, ast.FunctionDef) and n.name == "on_cover")
        self.assertIn('launch_desktop("spectranox-settings.desktop", ["spectranox-settings"])',
                      ast.get_source_segment(self.source, on_cover))

    def test_every_state_has_its_own_sign_not_only_its_own_colour(self):
        tree = ast.parse(self.source)
        draw = ast.get_source_segment(self.source, next(
            n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "draw_light"))
        for branch in ('if name == "remote":', 'if kind == "online":', 'elif kind == "covered":',
                       'elif kind == "locked":', 'elif kind == "stale":'):
            self.assertIn(branch, draw)
        self.assertIn('draw_text(cr, "?"', draw)

    def test_the_state_is_looked_at_every_five_seconds_and_drawn_on_a_change(self):
        self.assertEqual(shell_parts("LIGHTS_EVERY")["LIGHTS_EVERY"], 5)
        self.assertIn("GLib.timeout_add_seconds(LIGHTS_EVERY, self.poll_lights)", self.source)
        tree = ast.parse(self.source)
        shell = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Shell")
        poll = ast.get_source_segment(self.source, next(
            n for n in shell.body if isinstance(n, ast.FunctionDef) and n.name == "poll_lights"))
        self.assertIn("cover_light(self._cover_cache)", poll)
        self.assertIn("remote_light(self._remote_cache)", poll)
        self.assertIn("if lights != self.lights:", poll)
        self.assertIn("return True", poll)

    def test_the_shield_menu_names_the_new_tools(self):
        ids = shell_parts("CHAT_PAGE_ID", "STUDIO_ID", "COVER_ID")
        self.assertEqual(ids["CHAT_PAGE_ID"], "spectranox-chat-page.desktop")
        for name in ("CHAT_PAGE_ID", "STUDIO_ID", "COVER_ID"):
            self.assertTrue((LAUNCHERS / ids[name]).is_file(), ids[name])
        for entry in ('("AI Chat page", CHAT_PAGE_ID)', '("AI Studio", STUDIO_ID)', '("Cover (OPSEC)", COVER_ID)'):
            self.assertIn(entry, self.source)
        self.assertIn('("Spectranox Security AI", "spectranox-ai-chat.desktop")', self.source)


class TheAiSlotOfTheDock(unittest.TestCase):
    def setUp(self):
        self.source = shell_source()
        self.menu = shell_parts("ai_slot_menu")["ai_slot_menu"]

    def test_its_menu_offers_the_chat_page_beside_the_terminal(self):
        self.assertEqual(self.menu(True), [("Open AI in the terminal", "terminal"), ("Open AI Chat page", "chat")])
        self.assertEqual(self.menu(False), [("Open AI in the terminal", "terminal")])
        for words, _what in self.menu(True):
            assert_plain(words)

    def test_a_right_click_opens_the_menu_and_the_slot_still_opens_the_terminal(self):
        self.assertIn('if app.get("ai") and ev is not None and ev.button == 3:\n'
                      "            self.dock.ai_menu(app, ev)\n            return", self.source)
        self.assertIn('"-e", "bash -lc \'sudo spectranox; exec bash\'"]', self.source)
        self.assertIn('dict(key="ai", tip="Spectranox AI (superuser)", ids=[], ai=True, classes=set(),', self.source)
        self.assertIn('opens = {"terminal": lambda: self.shell.activate_app(app, None), "chat": open_chat_page}',
                      self.source)
        self.assertIn('launch_desktop(CHAT_PAGE_ID, ["spectranox-chat", "--open"])', self.source)

    def test_the_dock_keeps_its_slots(self):
        tree = ast.parse(self.source)
        apps = next(n for n in tree.body if isinstance(n, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == "DOCK_APPS" for t in n.targets))
        keys = [kw.value.value for call in apps.value.elts for kw in call.keywords if kw.arg == "key"]
        self.assertEqual(keys, ["files", "terminal", "firefox", "code", "wireshark", "burp", "ai"])


# ----------------------------------------------------------------------------- the launchers

def names_are_plain(test, entry):
    """Name and Comment are read in the menu. "OPSEC" is the tool's own name, asked for by it."""
    for key in ("Name", "GenericName", "Comment"):
        test.assertTrue(entry.get(key), key)
        assert_plain(entry[key])


class TheLauncherFiles(unittest.TestCase):
    def test_there_are_exactly_these(self):
        self.assertEqual(sorted(p.name for p in LAUNCHERS.glob("*.desktop")),
                         ["skillsuprise-lms-portal.desktop", "spectranox-chat-page.desktop",
                          "spectranox-cover.desktop", "spectranox-studio.desktop"])
        self.assertEqual([p.name for p in (LAUNCHERS / "autostart").glob("*")], ["spectranox-remote-link.desktop"])

    def test_none_takes_the_name_of_a_launcher_the_image_already_has(self):
        # spectranox-ai-chat.desktop is the terminal AI of the image: the page must not replace it
        for taken in ("spectranox-ai-chat.desktop", "spectranox-settings.desktop", "spectranox-rag-chat.desktop",
                      "spectranox-root-terminal.desktop", "spectranox-ai-models.desktop"):
            self.assertFalse((LAUNCHERS / taken).exists(), taken)

    def test_every_launcher_is_whole(self):
        for path in sorted(LAUNCHERS.glob("*.desktop")):
            with self.subTest(launcher=path.name):
                raw = path.read_bytes()
                self.assertNotIn(b"\r", raw)
                self.assertTrue(raw.endswith(b"\n"))
                entry = desktop_entry(path)
                self.assertEqual(entry["Type"], "Application")
                names_are_plain(self, entry)
                self.assertRegex(entry["Icon"], r"^[A-Za-z0-9._-]+$")
                others = [n for n in entry["X-Spectranox-IconFallback"].split(";") if n]
                self.assertTrue(others, "a picture to fall back on")
                for other in others:
                    self.assertRegex(other, r"^[A-Za-z0-9._-]+$")
                self.assertIn(entry["Terminal"], ("true", "false"))
                cats = entry["Categories"].split(";")
                self.assertTrue("X-AIToolsFrameworks" in cats or "X-SkillsUprise" in cats,
                                "a Spectranox AI-tools or SkillsUprise menu group")
                self.assertTrue(entry["Categories"].endswith(";"))
                self.assertTrue(entry["TryExec"])
                self.assertNotIn("%", entry["Exec"])

    def test_the_chat_page(self):
        entry = desktop_entry(LAUNCHERS / "spectranox-chat-page.desktop")
        self.assertEqual(entry["Name"], "Spectranox AI Chat")
        self.assertEqual(entry["Exec"], "spectranox-chat --open")
        self.assertEqual(entry["TryExec"], "spectranox-chat")
        self.assertEqual(entry["Terminal"], "false")

    def test_the_studio_starts_as_its_own_command_does_in_a_terminal_that_shows_its_link(self):
        entry = desktop_entry(LAUNCHERS / "spectranox-studio.desktop")
        self.assertEqual(entry["Name"], "Spectranox AI Studio")
        self.assertEqual(entry["Exec"], "spectranox-studio")
        self.assertEqual(entry["Terminal"], "true")
        studio = (HERE / "spectranox-studio.py").read_text(encoding="utf-8")
        self.assertIn('ap.add_argument("--no-open"', studio)       # it opens the browser by itself
        self.assertIn("Press Ctrl+C to stop.", studio)

    def test_the_cover_entry_shows_the_state_and_the_commands_and_switches_nothing(self):
        entry = desktop_entry(LAUNCHERS / "spectranox-cover.desktop")
        self.assertEqual(entry["Name"], "Cover (OPSEC)")
        self.assertEqual(entry["Terminal"], "true")
        command = entry["Exec"]
        self.assertTrue(command.startswith('bash -c "') and command.endswith('"'))
        script = command[len('bash -c "'):-1]
        for sign in ('"', "\\", "$", "`"):
            self.assertNotIn(sign, script, "nothing a desktop entry would have to escape")
        steps = [step.strip() for step in script.split(";")]
        ran = [step for step in steps if step and not step.startswith("echo")]
        self.assertEqual(ran, ["spectranox opsec status", "exec bash"], "only the state is asked for")
        said = [step[len("echo"):].strip().strip("'") for step in steps if step.startswith("echo")]
        for wanted in ("sudo spectranox opsec on", "sudo spectranox opsec off", "spectranox opsec status"):
            self.assertTrue(any(wanted in line for line in said), wanted)
        for line in said:
            if line:
                assert_plain(line)

    @unittest.skipUnless(ON_LINUX and shutil.which("bash"), "runs the entry's own lines with a stand-in command")
    def test_the_cover_entrys_lines_run_as_written(self):
        tmp = Path(tempfile.mkdtemp(prefix="cover-entry-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        asked = tmp / "asked.txt"
        for name, body in (("spectranox", 'echo "$*" >> "%s"\necho "STATE LINE"\n' % asked),
                           ("sudo", 'echo "sudo $*" >> "%s"\n' % asked)):
            (tmp / name).write_text("#!/bin/sh\n" + body, encoding="utf-8", newline="\n")
            (tmp / name).chmod(0o755)
        script = desktop_entry(LAUNCHERS / "spectranox-cover.desktop")["Exec"][len('bash -c "'):-1]
        self.assertTrue(script.endswith("; exec bash"))
        res = subprocess.run(["bash", "-c", script[:-len("; exec bash")]], capture_output=True, text=True, timeout=30,
                             env=dict(os.environ, PATH="%s:%s" % (tmp, os.environ.get("PATH", ""))),
                             stdin=subprocess.DEVNULL)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(asked.read_text().splitlines(), ["opsec status"], "status only: nothing was switched")
        self.assertIn("STATE LINE", res.stdout)
        self.assertIn("  sudo spectranox opsec on        turn the cover on", res.stdout)
        self.assertEqual(res.stderr, "")

    def test_the_stand_by_start_of_the_remote_link(self):
        entry = desktop_entry(LAUNCHERS / "autostart" / "spectranox-remote-link.desktop")
        self.assertEqual(entry["Exec"], "spectranox-chat --link")
        self.assertEqual(entry["X-GNOME-Autostart-enabled"], "true")
        self.assertNotIn("OnlyShowIn", entry)
        self.assertEqual(entry["NoDisplay"], "true")
        assert_plain(entry["Name"])
        assert_plain(entry["Comment"])


# ----------------------------------------------------------------------------- the installer

@unittest.skipUnless(ON_LINUX and shutil.which("bash"), "runs the installer on a scratch root")
class TheInstaller(Scratch):
    def install(self, root, src=HOME_UI, chat_file="/nonexistent/none"):
        env = dict(os.environ, SPECTRANOX_CHAT_FILE=str(chat_file))
        return subprocess.run(["bash", APPLY.as_posix(), str(root), str(src)], capture_output=True, text=True,
                              timeout=300, env=env, stdin=subprocess.DEVNULL)

    def root_with_icons(self, *names):
        root = self.tmp / ("root-" + "-".join(names) if names else "root-bare")
        for name in names:
            where = root / "usr/share/icons/hicolor/scalable/apps"
            where.mkdir(parents=True, exist_ok=True)
            (where / (name + ".svg")).write_text("<svg/>", encoding="utf-8")
        root.mkdir(parents=True, exist_ok=True)
        return root

    def source_without_chat(self):
        """A copy of the home screen sources that has no conversation program beside it."""
        src = self.tmp / "deep" / "er" / "home-ui"
        src.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(HOME_UI, src, ignore=shutil.ignore_patterns("__pycache__"))
        return src

    def test_the_launchers_reach_the_applications_folder(self):
        root = self.root_with_icons("spectranox-ai", "spectranox-shield", "skillsuprise")
        res = self.install(root)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("Installed 4 launchers", res.stdout)
        for path in sorted(LAUNCHERS.glob("*.desktop")):
            with self.subTest(launcher=path.name):
                dest = root / "usr/share/applications" / path.name
                self.assertEqual(dest.read_bytes(), path.read_bytes().replace(b"\r", b""))
                self.assertEqual(dest.stat().st_mode & 0o777, 0o644)
        self.assertFalse((root / "usr/share/applications/spectranox-remote-link.desktop").exists())
        self.assertFalse((root / "usr/share/applications/spectranox-ai-chat.desktop").exists())
        self.assertTrue((root / "usr/local/share/spectranox-shell/shell.py").is_file(), "the home screen itself")

    def test_a_picture_the_system_lacks_is_replaced_by_the_first_it_has(self):
        root = self.root_with_icons("spectranox-shield")            # no spectranox-ai
        self.assertEqual(self.install(root).returncode, 0)
        apps = root / "usr/share/applications"
        self.assertEqual(desktop_entry(apps / "spectranox-chat-page.desktop")["Icon"], "spectranox-shield")
        self.assertEqual(desktop_entry(apps / "spectranox-studio.desktop")["Icon"], "spectranox-shield")
        self.assertEqual(desktop_entry(apps / "spectranox-cover.desktop")["Icon"], "spectranox-shield")
        root = self.root_with_icons("utilities-terminal")
        self.assertEqual(self.install(root).returncode, 0)
        apps = root / "usr/share/applications"
        self.assertEqual(desktop_entry(apps / "spectranox-chat-page.desktop")["Icon"], "utilities-terminal")
        self.assertEqual(desktop_entry(apps / "spectranox-cover.desktop")["Icon"], "utilities-terminal")
        root = self.root_with_icons()                                 # no pictures at all yet: left as written
        self.assertEqual(self.install(root).returncode, 0)
        self.assertEqual(desktop_entry(root / "usr/share/applications/spectranox-chat-page.desktop")["Icon"],
                         "spectranox-ai")

    def test_pictures_are_also_found_among_the_pixmaps(self):
        root = self.root_with_icons()
        (root / "usr/share/pixmaps").mkdir(parents=True)
        (root / "usr/share/pixmaps/spectranox-shield.png").write_bytes(b"png")
        self.assertEqual(self.install(root).returncode, 0)
        self.assertEqual(desktop_entry(root / "usr/share/applications/spectranox-studio.desktop")["Icon"],
                         "spectranox-shield")

    def test_without_launchers_the_installer_stops(self):
        src = self.source_without_chat()
        for path in (src / "launchers").glob("*.desktop"):
            path.unlink()
        res = self.install(self.root_with_icons(), src)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("no launchers found", res.stderr)

    def test_the_stand_by_entry_starts_the_remote_link_with_the_session(self):
        root = self.root_with_icons()
        res = self.install(root, self.source_without_chat())
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("(the stand-by entry)", res.stdout)
        dest = root / "etc/xdg/autostart/spectranox-remote-link.desktop"
        self.assertEqual(dest.read_text(encoding="utf-8"),
                         (LAUNCHERS / "autostart" / "spectranox-remote-link.desktop").read_text(encoding="utf-8"))
        self.assertEqual(dest.stat().st_mode & 0o777, 0o644)
        self.assertTrue((root / "etc/xdg/autostart/spectranox-shell.desktop").is_file())

    def chat_program(self, body):
        path = self.tmp / ("chat-%d.py" % len(list(self.tmp.glob("chat-*.py"))))
        path.write_text(body, encoding="utf-8", newline="\n")
        return path

    def test_the_conversation_programs_own_entry_is_installed_when_it_offers_one(self):
        text = ("[Desktop Entry]\nType=Application\nName=Spectranox Remote Control\n"
                "Exec=/usr/local/bin/spectranox-chat --link --quiet\nX-GNOME-Autostart-enabled=true\n")
        chat = self.chat_program("def autostart_entry():\n    return %r\n\n\nif __name__ == '__main__':\n"
                                 "    raise SystemExit('the program itself must not start')\n" % text)
        root = self.root_with_icons()
        res = self.install(root, self.source_without_chat(), chat)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("(the conversation program's own entry)", res.stdout)
        self.assertEqual((root / "etc/xdg/autostart/spectranox-remote-link.desktop").read_text(encoding="utf-8"), text)
        self.assertEqual(list(self.tmp.glob("__pycache__")), [], "nothing is left beside the program")

    def test_an_entry_that_is_not_one_is_not_installed(self):
        standby = (LAUNCHERS / "autostart" / "spectranox-remote-link.desktop").read_text(encoding="utf-8")
        src = self.source_without_chat()
        for n, body in enumerate((
                "def autostart_entry():\n    return 'rm -rf /'\n",
                "def autostart_entry():\n    return '[Desktop Entry]\\nExec=xterm\\n'\n",
                "def autostart_entry():\n    return '[Desktop Entry]\\nExec=spectranox-chat --link\\nExec=xterm\\n'\n",
                "def autostart_entry():\n    return '[Desktop Entry]\\nExec=spectranox-chat\\n' + 'x' * 5000\n",
                "def autostart_entry():\n    return 7\n",
                "def autostart_entry():\n    raise OSError('broken')\n",
                "import sys\nsys.exit(3)\ndef autostart_entry():\n    return ''\n",
                "# no such function here\n")):
            with self.subTest(body=body):
                root = self.root_with_icons(str(n))
                res = self.install(root, src, self.chat_program(body))
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertIn("(the stand-by entry)", res.stdout)
                self.assertEqual((root / "etc/xdg/autostart/spectranox-remote-link.desktop").read_text(
                    encoding="utf-8"), standby)

    def test_the_projects_own_conversation_program_gives_an_entry_that_starts_it(self):
        # whichever of the two is installed from the project as it stands: it starts the link
        root = self.root_with_icons()
        env = dict(os.environ)
        env.pop("SPECTRANOX_CHAT_FILE", None)
        res = subprocess.run(["bash", APPLY.as_posix(), str(root), str(HOME_UI)], capture_output=True, text=True,
                             timeout=300, env=env, stdin=subprocess.DEVNULL)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        entry = desktop_entry(root / "etc/xdg/autostart/spectranox-remote-link.desktop")
        self.assertIn("spectranox-chat", entry["Exec"])
        self.assertEqual(list((HERE / "__pycache__").glob("spectranox_chat_for_autostart*")), [])


# ----------------------------------------------------------------------------- the picture harness

class ThePictureHarness(Scratch):
    def setUp(self):
        super().setUp()
        self.text = HARNESS.read_text(encoding="utf-8")

    def test_it_can_show_the_fixed_reference_values_and_set_the_lights(self):
        self.assertNotIn("\r", self.text)
        self.assertIn('CMD="${1:?start|shot|run|stop|demo|lights}"', self.text)
        self.assertIn("SPECTRANOX_SHELL_DEMO=1 nohup python3 /usr/local/share/spectranox-shell/shell.py", self.text)
        # anchored, so the pattern never matches the shell that runs it (several home screens would draw at once)
        self.assertIn("pkill -f '^python3 /usr/local/share/spectranox-shell/shell.py'", self.text)

    def test_the_lights_are_written_only_into_a_started_test_system(self):
        lights = self.text[self.text.index("  lights)"):]
        guard = lights.index('if [ -z "$REAL" ] || [ "$REAL" = "/" ] || ! mountpoint -q "$REAL/run"; then')
        for write in ("mkdir -p", "printf ", "rm -f", "mv "):
            self.assertGreater(lights.index(write), guard, write)
        self.assertIn('COVER_FILE="$REAL/run/spectranox/opsec-indicator.json"', lights)
        self.assertIn('REMOTE_FILE="$REAL/run/user/1000/spectranox/remote-link.json"', lights)
        self.assertNotIn('"$ROOT/run', lights)

    @unittest.skipUnless(ON_LINUX and shutil.which("bash"), "runs the harness on a scratch folder")
    def test_a_folder_that_is_no_started_test_system_gets_nothing(self):
        root = self.tmp / "not-started"
        (root / "run").mkdir(parents=True)
        res = subprocess.run(["bash", HARNESS.as_posix(), "lights", str(root), "cover=covered", "remote=on"],
                             capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("nothing written", res.stderr)
        self.assertEqual(list((root / "run").iterdir()), [])

    def test_what_it_writes_is_what_the_shell_reads(self):
        self.assertIn("""printf '{"state": "%s", "mode": "tor", "checked": %s}\\n' "$STATE" "$CHECKED\"""", self.text)
        self.assertIn("""printf '{"on": true, "online": %s, "updated": %s}\\n' "$ONLINE" "$NOW\"""", self.text)
        cover = shell_parts("cover_light")["cover_light"]
        remote = shell_parts("remote_light")["remote_light"]
        for state, checked, kind in (("covered", 1000, "covered"), ("locked", 1000, "locked"),
                                     ("covered", 1000 - 3600, "stale"), ("exposed", 1000, "off")):
            path = self.tmp / "cover.json"
            path.write_text('{"state": "%s", "mode": "tor", "checked": %s}\n' % (state, checked), encoding="utf-8")
            self.assertEqual(cover({}, str(path), str(self.tmp / "seen"), 1005.0)[0], kind)
        for online, kind in (("true", "online"), ("false", "waiting")):
            path = self.tmp / "remote.json"
            path.write_text('{"on": true, "online": %s, "updated": 1000}\n' % online, encoding="utf-8")
            self.assertEqual(remote({}, str(path)), kind)


# ----------------------------------------------------------------------------- the clock widget
#
# The old clock block is now TWO independent movable desktop widgets: the clock (big time and
# date) and the system graphs (the CPU and RAM rows). The user can drag each one, take it off the
# desktop and add it back on its own, and each keeps its own place and hidden state under its own
# key ("clock" / "graphs") in the one saved file in the user's config folder. At their default
# places the two together look exactly like the old single block. These tests load only the file's
# plain readers and writers (no GTK), and check the source for the drag, remove, add-back and
# look-unchanged wiring.

class TheMovableClockWidget(Scratch):
    def setUp(self):
        super().setUp()
        parts = shell_parts("load_widget_state", "save_widget_state", "clamp_widget_origin")
        self.load = parts["load_widget_state"]
        self.save = parts["save_widget_state"]
        self.clamp = parts["clamp_widget_origin"]
        self.file = self.tmp / "desktop-widgets.json"

    # -- where it is remembered, and that a broken or missing file never breaks the desktop
    def test_nothing_saved_yet_gives_the_default(self):
        self.assertEqual(self.load(str(self.file)), (None, None, False))

    def test_a_saved_place_is_read_back(self):
        self.assertTrue(self.save(str(self.file), 410, 250, False))
        self.assertEqual(self.load(str(self.file)), (410, 250, False))

    def test_removed_is_remembered_and_keeps_the_place(self):
        self.save(str(self.file), 410, 250, True)
        self.assertEqual(self.load(str(self.file)), (410, 250, True))
        # adding it back clears the hidden flag but keeps where it was
        self.save(str(self.file), 410, 250, False)
        self.assertEqual(self.load(str(self.file)), (410, 250, False))

    def test_a_missing_or_broken_file_falls_back_to_the_default(self):
        self.assertEqual(self.load(str(self.tmp / "none.json")), (None, None, False))
        for text in ("", "{", "[]", '"x"', '{"clock": 1}', '{"clock": {"x": "a"}}', "\x00\x01"):
            with self.subTest(text=text):
                self.file.write_text(text, encoding="utf-8")
                self.assertEqual(self.load(str(self.file)), (None, None, False))

    def test_a_true_boolean_is_not_read_as_a_place(self):
        self.file.write_text(json.dumps({"clock": {"x": True, "y": False, "removed": True}}), encoding="utf-8")
        self.assertEqual(self.load(str(self.file)), (None, None, True))

    def test_saving_the_clock_keeps_any_other_widget_in_the_file(self):
        self.save(str(self.file), 10, 20, False, key="clock")
        self.save(str(self.file), 99, 88, True, key="weather")
        self.save(str(self.file), 30, 40, False, key="clock")
        self.assertEqual(self.load(str(self.file), key="clock"), (30, 40, False))
        self.assertEqual(self.load(str(self.file), key="weather"), (99, 88, True))

    # -- the clock and the system graphs are two independent widgets in the one file
    def test_both_widgets_live_independently_in_one_file(self):
        self.save(str(self.file), 10, 20, False, key="clock")
        self.save(str(self.file), 700, 480, False, key="graphs")
        self.assertEqual(self.load(str(self.file), key="clock"), (10, 20, False))
        self.assertEqual(self.load(str(self.file), key="graphs"), (700, 480, False))
        # the JSON shape is {"clock": {...}, "graphs": {...}}
        data = json.loads(self.file.read_text(encoding="utf-8"))
        self.assertEqual(set(data), {"clock", "graphs"})

    def test_each_widget_keeps_its_own_removed_flag(self):
        self.save(str(self.file), 10, 20, True, key="clock")       # clock taken off
        self.save(str(self.file), 700, 480, False, key="graphs")   # graphs still on
        self.assertEqual(self.load(str(self.file), key="clock")[2], True)
        self.assertEqual(self.load(str(self.file), key="graphs")[2], False)

    def test_removing_one_widget_leaves_the_other_untouched(self):
        self.save(str(self.file), 10, 20, False, key="clock")
        self.save(str(self.file), 700, 480, False, key="graphs")
        self.save(str(self.file), 10, 20, True, key="clock")       # take the clock off only
        self.assertEqual(self.load(str(self.file), key="clock"), (10, 20, True))
        self.assertEqual(self.load(str(self.file), key="graphs"), (700, 480, False))  # unchanged

    def test_a_missing_key_falls_back_to_its_own_default(self):
        self.save(str(self.file), 10, 20, False, key="clock")      # only the clock is saved
        self.assertEqual(self.load(str(self.file), key="graphs"), (None, None, False))
        self.assertEqual(self.load(str(self.file), key="clock"), (10, 20, False))

    def test_a_write_onto_a_broken_file_still_succeeds(self):
        self.file.write_text("{ not json", encoding="utf-8")
        self.assertTrue(self.save(str(self.file), 5, 6, False))
        self.assertEqual(self.load(str(self.file)), (5, 6, False))

    def test_a_write_that_cannot_happen_is_swallowed(self):
        # a path whose parent is a file, not a folder: the writer returns False and never raises
        blocker = self.tmp / "afile"
        blocker.write_text("x", encoding="utf-8")
        self.assertFalse(self.save(str(blocker / "sub" / "w.json"), 1, 2, False))

    # -- dragging stays on screen and never slips under the top bar
    def test_clamp_keeps_at_least_an_edge_on_screen(self):
        far_up = self.clamp(-5000, -5000, 330, 280, 0, 0, 1920, 1080, 38)
        self.assertGreaterEqual(far_up[1], 38, "never under the top bar")
        self.assertGreater(far_up[0], -330, "a strip stays reachable on the left")
        far_down = self.clamp(90000, 90000, 330, 280, 0, 0, 1920, 1080, 38)
        self.assertLess(far_down[0], 1920)
        self.assertLess(far_down[1], 1080)

    def test_clamp_leaves_a_place_already_on_screen_alone(self):
        self.assertEqual(self.clamp(400, 400, 330, 280, 0, 0, 1920, 1080, 38), (400, 400))

    def test_clamp_honours_a_monitor_that_is_not_at_the_origin(self):
        x, y = self.clamp(-5000, -5000, 330, 280, 1920, 0, 1920, 1080, 38)
        self.assertGreaterEqual(y, 0 + 38)
        self.assertGreaterEqual(x, 1920 - (330 - 56))


class TheClockWidgetWiring(unittest.TestCase):
    """The shell source wires the clock and the system graphs up as two independent movable,
    removable, re-addable widgets, and the default look and places are left exactly as they were
    (so the two together are pixel-for-pixel the old block and the picture tests still match)."""

    def setUp(self):
        self.src = shell_source()

    def between(self, start_marker, end_marker):
        """The source between two class/def markers, so a needle can be pinned to one widget."""
        a = self.src.index(start_marker)
        b = self.src.index(end_marker, a + len(start_marker))
        return self.src[a:b]

    def test_the_default_places_and_sizes_are_unchanged(self):
        clock = self.between("class ClockWidget(", "class GraphsWidget(")
        self.assertIn("X0, Y0 = 60, 300", clock)   # the clock keeps its old origin
        self.assertIn("W, H = 330, 170", clock)     # and is shortened to just time + date
        graphs = self.between("class GraphsWidget(", "# ---")
        self.assertIn("X0, Y0 = 60, 470", graphs)   # the graphs sit directly below the clock
        self.assertIn("W, H = 330, 110", graphs)

    def test_each_widget_catches_clicks_only_over_its_own_block(self):
        # both widgets share the one base class, which shapes its clicks to its own drawn block
        self.assertIn("class DesktopWidget(Surface):", self.src)
        # the base, the clock, the system graphs and the remote control widget
        self.assertEqual(self.src.count("def content_bounds(self, s, gw):"), 4)
        self.assertIn("self.input_shape_combine_region(cairo.Region(cairo.RectangleInt(x, y, w, h)))", self.src)
        # when it is hidden it lets every click through again
        self.assertIn("self.input_shape_combine_region(cairo.Region())", self.src)
        self.assertIn('self.connect("realize", self._shape_clicks)', self.src)

    def test_the_drag_handlers_are_present_and_each_widget_saves_its_own_move(self):
        for needle in ("def _on_press(self, _w, ev):", "def _on_motion(self, _w, ev):",
                       "def _on_release(self, _w, _ev):", "self.move(nx, ny)",
                       "self.widget_moved(self.geom[0], self.geom[1])",
                       "self.shell.clock_moved(screen_x, screen_y)",
                       "self.shell.graphs_moved(screen_x, screen_y)"):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.src)

    def test_right_click_offers_to_remove_each_widget_in_plain_words(self):
        self.assertIn('REMOVE_LABEL = "Remove clock"', self.src)
        self.assertIn('REMOVE_LABEL = "Remove system graphs"', self.src)
        self.assertIn("menu_item(self.REMOVE_LABEL, lambda: self.remove_self())", self.src)
        self.assertIn("self.shell.remove_clock()", self.src)
        self.assertIn("self.shell.remove_graphs()", self.src)
        for text in ("Remove clock", "Remove system graphs"):
            assert_plain(text)

    def test_the_shield_menu_can_add_each_widget_back_on_its_own(self):
        self.assertIn('Gtk.CheckMenuItem(label="Clock")', self.src)
        self.assertIn('Gtk.CheckMenuItem(label="System graphs")', self.src)
        # the Widgets row now carries a picture, so it is built through the icon helper
        self.assertIn('menu_item_icon("Widgets", ("view-grid", "applications-other"), submenu=widgets)', self.src)
        self.assertIn("self.shell.toggle_clock()", self.src)
        self.assertIn("self.shell.toggle_graphs()", self.src)
        for text in ("Clock", "System graphs", "Widgets"):
            assert_plain(text)

    def test_the_shell_loads_remembers_removes_and_adds_back_both(self):
        for needle in ("def load_clock(self):", "def save_clock(self):", "def clock_moved(self",
                       "def remove_clock(self):", "def add_clock(self):", "def toggle_clock(self):",
                       "self.clock_x, self.clock_y, self.clock_removed = self.load_clock()",
                       "def load_graphs(self):", "def save_graphs(self):", "def graphs_moved(self",
                       "def remove_graphs(self):", "def add_graphs(self):", "def toggle_graphs(self):",
                       "self.graphs_x, self.graphs_y, self.graphs_removed = self.load_graphs()"):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.src)

    def test_each_widget_is_saved_under_its_own_key(self):
        # the clock reads and writes under key "clock" (kept, so old saved places still load),
        # the system graphs under the new key "graphs"
        self.assertIn('load_widget_state(widgets_config_path(), key="clock")', self.src)
        self.assertIn('load_widget_state(widgets_config_path(), key="graphs")', self.src)
        self.assertRegex(self.src, r"def save_clock\(self\):[\s\S]{0,260}self\.clock_removed,"
                                   r"[\s\S]{0,40}key=\"clock\"\)")
        self.assertRegex(self.src, r"def save_graphs\(self\):[\s\S]{0,260}self\.graphs_removed,"
                                   r"[\s\S]{0,40}key=\"graphs\"\)")

    def test_the_shell_owns_and_repaints_both_widgets(self):
        self.assertIn("self.clock = ClockWidget(self)", self.src)
        self.assertIn("self.graphs = GraphsWidget(self)", self.src)
        self.assertIn("for win in (self.clock, self.graphs, self.bar, self.dock):", self.src)
        self.assertIn("for win in (self.bar, self.clock, self.graphs, self.remote, self.dock):", self.src)
        # both repaint on the same fast system tick that drives the sparklines
        self.assertRegex(self.src, r'if what == "fast":\s*\n\s*self\.clock\.area\.queue_draw\(\)'
                                   r'\s*\n\s*self\.graphs\.area\.queue_draw\(\)')

    def test_the_place_is_kept_in_the_users_own_config_folder(self):
        self.assertIn("GLib.get_user_config_dir()", self.src)
        self.assertIn('"spectranox", "desktop-widgets.json"', self.src)

    def test_demo_mode_ignores_the_saved_file_and_uses_the_default(self):
        # load_clock / load_graphs return the default under DEMO without touching the saved file,
        # and layout places each widget at the default and shows it under DEMO.
        self.assertRegex(self.src, r"def load_clock\(self\):[\s\S]{0,400}if DEMO:\s*\n\s*"
                                   r"return \(ClockWidget\.X0, ClockWidget\.Y0, False\)")
        self.assertRegex(self.src, r"def load_graphs\(self\):[\s\S]{0,400}if DEMO:\s*\n\s*"
                                   r"return \(GraphsWidget\.X0, GraphsWidget\.Y0, False\)")
        self.assertRegex(self.src, r"if DEMO:[\s\S]{0,260}geo\.x \+ cw\.X0 \* s, geo\.y \+ cw\.Y0 \* s, False")
        self.assertRegex(self.src, r"if DEMO:[\s\S]{0,260}geo\.x \+ gwc\.X0 \* s, geo\.y \+ gwc\.Y0 \* s, False")

    def test_the_drawing_of_each_part_is_unchanged(self):
        clock = self.between("class ClockWidget(", "class GraphsWidget(")
        graphs = self.between("class GraphsWidget(", "# ---")
        # the clock widget draws the time and the date exactly as before, and no CPU/RAM row
        self.assertIn("draw_text(cr, t_text, X(79.5), Y(378.6), CLOCK_FONT, 78.6 * s", clock)
        self.assertIn("draw_text(cr, d_text, X(self.DATE_X), Y(418), UI_FONT", clock)
        self.assertNotIn('"CPU", st.cpu', clock)
        self.assertNotIn('"RAM", st.ram', clock)
        # the CPU and RAM rows are now drawn by the system-graphs widget, at the same design places
        self.assertIn('self.row(cr, s, X, Y, "CPU", st.cpu, st.cpu_hist, 493)', graphs)
        self.assertIn('self.row(cr, s, X, Y, "RAM", st.ram, st.ram_hist, 530.6)', graphs)


# ----------------------------------------------------------------------------- menu and bar icons
#
# Every row of the Spectranox OS menu, the Places menu and the AI menu carries a small picture
# on its left; the Applications and Places labels in the bar carry one too; and a screen-recording
# camera button sits right of the Terminal icon. These tests read the shell source (the menu
# builders need GTK and a display, so they are not run) and run the plain, GTK-free helpers.


def shell_nodes(*names):
    """The named functions, classes and plain values of the shell, compiled from its source so a
    class like ScreenRecorder can be run without importing GTK."""
    source = shell_source()
    tree = ast.parse(source)
    body = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names:
            body.append(node)
        elif isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id in names for t in node.targets):
            body.append(node)
    space = {"signal": __import__("signal"), "time": __import__("time")}
    exec(compile(ast.Module(body=body, type_ignores=[]), str(SHELL), "exec"), space)       # noqa: S102
    missing = [n for n in names if n not in space]
    if missing:
        raise AssertionError("not found in the shell: %s" % ", ".join(missing))
    return space


def method_source(src, cls_name, method_name):
    tree = ast.parse(src)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls_name)
    fn = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == method_name)
    return ast.get_source_segment(src, fn)


class TheMenusHaveAnIconOnEveryRow(unittest.TestCase):
    def setUp(self):
        self.src = shell_source()

    def test_the_icon_helper_picks_the_first_picture_the_set_has(self):
        # the helper falls back to the first name when the icon theme cannot be asked (no display)
        pick = shell_parts("_menu_icon_name")["_menu_icon_name"]
        self.assertEqual(pick("user-home"), "user-home")
        self.assertEqual(pick(("user-home", "folder")), "user-home")
        self.assertEqual(pick(("", "folder")), "folder")      # empty names are skipped
        self.assertEqual(pick(()), "")
        self.assertEqual(pick(""), "")

    def test_the_helper_builds_a_row_with_an_image_and_a_label(self):
        helper = method_source(self.src, "TopBar", "on_system")  # just to confirm the method exists
        self.assertTrue(helper)
        tree = ast.parse(self.src)
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "menu_item_icon")
        body = ast.get_source_segment(self.src, fn)
        self.assertIn("Gtk.Image()", body)
        self.assertIn("image.set_from_icon_name(name, Gtk.IconSize.MENU)", body)
        self.assertIn("item.set_submenu(submenu)", body)        # a row can also hold a sub-menu
        self.assertIn('item.connect("activate"', body)

    def test_every_spectranox_os_menu_row_has_an_icon(self):
        body = (method_source(self.src, "TopBar", "on_system")
                + method_source(self.src, "TopBar", "widgets_item"))
        for label in ("About Spectranox OS", "Spectranox Settings", "Settings", "Task Manager",
                      "Find Applications", "Widgets", "Lock Screen", "Log Out…"):
            with self.subTest(label=label):
                self.assertIn('menu_item_icon("%s"' % label, body)
                assert_plain(label)
        self.assertNotIn("menu_item(", body.replace("menu_item_icon(", ""))  # no plain row left
        # the clock and system-graphs check-boxes and their wiring are kept
        self.assertIn('Gtk.CheckMenuItem(label="Clock")', body)
        self.assertIn("self.shell.toggle_clock()", body)
        self.assertIn('Gtk.CheckMenuItem(label="System graphs")', body)
        self.assertIn("self.shell.toggle_graphs()", body)

    def test_every_places_menu_row_has_an_icon(self):
        body = method_source(self.src, "TopBar", "on_places")
        for needle in ('menu_item_icon("Home", ("user-home"',
                       'menu_item_icon(os.path.basename(path), (d_icon, "folder")',
                       'menu_item_icon(name, ("folder-bookmark", "folder")',
                       'menu_item_icon("Computer", ("computer",)',
                       'menu_item_icon("File System", ("drive-harddisk"',
                       'menu_item_icon("Network", ("network-workgroup"',
                       'menu_item_icon("Trash", ("user-trash"',
                       'menu_item_icon("Spectranox Knowledge"'):
            with self.subTest(needle=needle):
                self.assertIn(needle, body)
        self.assertNotIn("menu_item(", body.replace("menu_item_icon(", ""))  # no plain row left
        # each special folder is paired with its own picture
        for icon in ("user-desktop", "folder-documents", "folder-download", "folder-music",
                     "folder-pictures", "folder-videos"):
            self.assertIn('"%s"' % icon, body)

    def test_every_ai_menu_row_has_an_icon(self):
        body = method_source(self.src, "TopBar", "on_security")
        # the row builder uses the icon helper, with a picture looked up by what the row opens
        self.assertIn("menu.append(menu_item_icon(label, icons.get(did", body)
        # a picture is mapped for every one of the nine tools
        for did in ('"spectranox-ai-chat.desktop"', "CHAT_PAGE_ID", "STUDIO_ID", "COVER_ID",
                    '"spectranox-ai-recon.desktop"', '"skillsuprise-anonsurf.desktop"',
                    '"spectranox-ai-models.desktop"', '"spectranox-rag-chat.desktop"',
                    '"spectranox-settings.desktop"'):
            with self.subTest(did=did):
                self.assertRegex(body, r"icons = \{[\s\S]*%s:" % re.escape(did))
        # the key pictures the task asked for
        self.assertIn('"spectranox-shield"', body)              # the AI itself: a shield
        self.assertIn('"utilities-terminal"', body)             # the recon terminal
        self.assertIn('"user-invisible"', body)                 # cover / AnonSurf: a mask
        self.assertIn('"accessories-dictionary"', body)         # knowledge chat: a book


class TheBarLabelsAndRecordButton(unittest.TestCase):
    def setUp(self):
        self.src = shell_source()

    def test_the_svg_set_has_the_new_pictures(self):
        tree = ast.parse(self.src)
        svg = next(n for n in tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "SVG" for t in n.targets))
        keys = {k.value for k in svg.value.keys}
        for name in ("apps", "record", "record-on"):
            self.assertIn(name, keys)

    def test_the_two_bar_labels_carry_a_picture(self):
        self.assertIn('draw_svg(cr, "apps", x_apps, icy, 15.5 * s)', self.src)
        self.assertIn('draw_svg(cr, "folder", x_places - 14 * s, icy, 18 * s)', self.src)
        # Applications is an icon-only button; Places carries its folder icon left of its label
        self.assertLess(self.src.index('draw_svg(cr, "apps"'), self.src.index('draw_svg(cr, "folder", x_places'))
        self.assertLess(self.src.index('draw_svg(cr, "folder", x_places'),
                        self.src.index('draw_text(cr, "Places"'))
        self.assertIn('hover_bg(x_apps - 17 * s, x_apps + 17 * s, "apps")', self.src)
        self.assertIn('hover_bg(x_places - 24 * s, x_places + places_w + 10 * s, "places")', self.src)

    def test_the_terminal_icon_and_clock_are_still_there(self):
        # the earlier work must survive: the Terminal launcher and the movable clock widget
        self.assertEqual(self.src.count('draw_svg(cr, "terminal", x_term, icy, 25 * s)'), 1)
        self.assertIn('lambda ev, r: open_terminal(), "Open Terminal"))', self.src)
        self.assertIn("X0, Y0 = 60, 300", self.src)
        self.assertIn('REMOVE_LABEL = "Remove clock"', self.src)
        self.assertIn("self.shell.remove_clock()", self.src)

    def test_the_record_button_sits_right_of_the_terminal_icon(self):
        self.assertIn("x_rec = x_term + 36 * s", self.src)
        self.assertLess(self.src.index('draw_svg(cr, "terminal", x_term'), self.src.index("x_rec = x_term + 36 * s"))
        self.assertIn('draw_svg(cr, "record-on" if recording else "record", x_rec, icy, 24 * s)', self.src)
        self.assertIn("recording = self.shell.recording()", self.src)
        self.assertIn('lambda ev, r: self.shell.toggle_recording(),', self.src)
        for tip in ("Start screen recording", "Stop screen recording"):
            self.assertIn('"%s"' % tip, self.src)
            assert_plain(tip)

    def test_the_shell_wires_the_recorder_up(self):
        for needle in ("self.recorder = ScreenRecorder()", "def recording(self):",
                       "return self.recorder.is_recording()", "def toggle_recording(self):",
                       "self.recorder.toggle()", "self.bar.area.queue_draw()"):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.src)


class TheScreenRecorder(Scratch):
    def setUp(self):
        super().setUp()
        self.parts = shell_nodes("ScreenRecorder", "record_command", "record_output_path",
                                 "videos_dir", "_spawn_detached", "RECORD_SAID")
        self.videos = self.tmp / "Videos"

    class FakeProc:
        def __init__(self):
            self.signals = []
            self.terminated = False
            self.code = None

        def poll(self):
            return self.code

        def send_signal(self, sig):
            self.signals.append(sig)

        def terminate(self):
            self.terminated = True

    def recorder(self, has_ffmpeg=True, has_audio=False):
        spawned = []

        def spawn(cmd):
            spawned.append(cmd)
            return self.FakeProc()

        when = time.struct_time((2026, 12, 26, 14, 3, 9, 4, 360, 0))
        rec = self.parts["ScreenRecorder"](
            spawn=spawn, has_ffmpeg=lambda: has_ffmpeg, has_audio=lambda: has_audio,
            out_dir=lambda: str(self.videos), clock=lambda: when)
        return rec, spawned

    def test_a_click_starts_a_recording_and_a_second_click_stops_it(self):
        rec, spawned = self.recorder()
        self.assertFalse(rec.is_recording())
        out = rec.start()
        self.assertTrue(rec.is_recording())
        self.assertEqual(len(spawned), 1)
        self.assertEqual(spawned[0][0], "ffmpeg")
        self.assertIn("x11grab", spawned[0])
        self.assertTrue(out.endswith(".mp4"))
        self.assertTrue(out.startswith(str(self.videos)))
        proc = rec.proc
        stopped = rec.stop()
        self.assertFalse(rec.is_recording())
        self.assertEqual(stopped, out)
        self.assertEqual(proc.signals, [__import__("signal").SIGINT])  # interrupt so the mp4 is finished

    def test_toggle_alternates_start_and_stop(self):
        rec, spawned = self.recorder()
        first = rec.toggle()
        self.assertTrue(rec.is_recording())
        self.assertEqual(rec.toggle(), first)     # stop returns the path it had been writing
        self.assertFalse(rec.is_recording())
        rec.toggle()
        self.assertTrue(rec.is_recording())
        self.assertEqual(len(spawned), 2)         # a fresh recording the second time

    def test_a_second_start_while_running_does_nothing(self):
        rec, spawned = self.recorder()
        rec.start()
        self.assertIsNone(rec.start())
        self.assertEqual(len(spawned), 1)

    def test_without_ffmpeg_nothing_starts(self):
        rec, spawned = self.recorder(has_ffmpeg=False)
        self.assertIsNone(rec.start())
        self.assertFalse(rec.is_recording())
        self.assertEqual(spawned, [])

    def test_every_screen_size_can_be_recorded(self):
        """The video format takes even sizes only; a 1920x935 screen recorded nothing (2026-12-26)."""
        for sound in (True, False):
            cmd = self.parts["record_command"]("/x.mp4", display=":9", have_audio=sound)
            self.assertEqual(cmd[cmd.index("-vf") + 1], "crop=trunc(iw/2)*2:trunc(ih/2)*2")

    def test_without_a_sound_input_the_picture_is_still_recorded(self):
        rec, spawned = self.recorder(has_audio=True)
        out = rec.start()
        self.assertIsNone(rec.check())
        rec.proc.code = 1                                   # the recorder found no sound input
        self.assertIsNone(rec.check())
        self.assertTrue(rec.is_recording())
        self.assertEqual((len(spawned), "pulse" in spawned[1], spawned[1][-1]), (2, False, out))
        rec.proc.code = 1                                   # and it fails again: no third try
        self.assertEqual(rec.check(), "failed")
        self.assertFalse(rec.is_recording())
        self.assertEqual(len(spawned), 2)

    def test_the_end_of_a_recording_is_told_truly(self):
        for size, want in ((10, "saved"), (0, "failed")):
            rec, _ = self.recorder()
            self.videos.mkdir(exist_ok=True)
            path = Path(rec.start())
            path.write_bytes(b"x" * size)
            proc = rec.proc
            rec.stop()
            self.assertIsNone(rec.check())                  # still being finished
            proc.code = 255
            self.assertEqual(rec.check(), want)
            self.assertEqual(path.exists(), size > 0)       # no empty file is left
            self.assertIsNone(rec.check())                  # said once
        for text in self.parts["RECORD_SAID"].values():
            assert_plain(text)

    def test_sound_is_added_only_when_there_is_a_sound_server(self):
        with_audio, _ = self.recorder(has_audio=True)
        without_audio, _ = self.recorder(has_audio=False)
        a = self.parts["record_command"]("/x.mp4", display=":9", have_audio=True)
        b = self.parts["record_command"]("/x.mp4", display=":9", have_audio=False)
        self.assertIn("pulse", a)
        self.assertNotIn("pulse", b)
        self.assertEqual(a[-1], "/x.mp4")
        self.assertEqual(a[:7], ["ffmpeg", "-y", "-f", "x11grab", "-framerate", "25", "-i"])

    def test_the_file_name_is_a_tidy_timestamp_in_the_videos_folder(self):
        when = time.struct_time((2026, 12, 26, 14, 3, 9, 4, 360, 0))
        path = self.parts["record_output_path"](str(self.videos), when)
        self.assertEqual(os.path.basename(path), "Screen recording 2026-12-26 14-03-09.mp4")

    def test_the_videos_folder_is_made_when_it_is_missing(self):
        target = self.tmp / "fresh" / "Videos"
        self.assertFalse(target.exists())
        out = self.parts["videos_dir"](home=str(target))
        self.assertEqual(out, str(target))
        self.assertTrue(target.is_dir())

    def test_it_never_raises_and_never_shows_a_path(self):
        # a spawner that fails leaves the recorder stopped, not half started
        rec = self.parts["ScreenRecorder"](spawn=lambda cmd: None, has_ffmpeg=lambda: True,
                                           has_audio=lambda: False, out_dir=lambda: str(self.videos),
                                           clock=lambda: time.localtime())
        self.assertIsNone(rec.start())
        self.assertFalse(rec.is_recording())


# ----------------------------------------------------------------------------- the system monitor
#
# The top bar carries a compact multiload-style monitor indicator (a CPU and a RAM sparkline) just
# left of the shield; clicking it opens a full system-monitor window with CPU, Memory and Processes
# sections. These tests read the shell source (the window needs GTK and a display, so it is not
# built here) and run the plain, GTK-free size helpers.


class TheMonitorIndicator(unittest.TestCase):
    def setUp(self):
        self.source = shell_source()

    def method_src(self, cls, name):
        tree = ast.parse(self.source)
        klass = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls)
        fn = next(n for n in klass.body if isinstance(n, ast.FunctionDef) and n.name == name)
        return ast.get_source_segment(self.source, fn)

    def test_it_sits_left_of_the_shield_and_the_lights_move_left_of_it(self):
        shield = self.source.index(
            'icon("shield", wifi_cx - 52 * s, 28.5, "shield", self.on_security, "Spectranox security tools")')
        indicator = self.source.index("self.draw_sys_indicator(cr, wifi_cx - 52 * s - MON_GAP * s, icy, s)")
        lights = self.source.index("lx = wifi_cx - 52 * s - LIGHT_GAP * s")
        # order along the bar: shield icon, then the monitor indicator, then (further left) the lights
        self.assertLess(shield, indicator)
        self.assertLess(indicator, lights)
        # the lights step is far enough left that the first light clears the whole indicator block
        vals = shell_parts("MON_W", "MON_GAP", "LIGHT_GAP", "LIGHT_STEP")
        self.assertGreaterEqual(vals["LIGHT_GAP"], vals["MON_GAP"] + vals["MON_W"] + 13)

    def test_it_is_a_pair_of_live_sparklines_drawn_from_systemstate(self):
        body = self.method_src("TopBar", "draw_sys_indicator")
        # the two cells read CPU (red) and RAM (blue) straight from the SystemState history
        self.assertIn("st.cpu_hist, RED", body)
        self.assertIn("st.ram_hist, BLUE", body)
        self.assertIn("draw_sparkline(", body)
        self.assertIn("vmax=100.0", body)        # multiload style: the value is a share of the whole

    def test_a_click_opens_the_monitor_and_it_has_a_tooltip(self):
        body = self.method_src("TopBar", "draw_sys_indicator")
        self.assertIn('"sysmon",', body)
        self.assertIn("lambda ev, r: self.shell.open_system_monitor(), \"System monitor\"", body)
        assert_plain("System monitor")

    def test_the_monitor_is_a_utility_open_to_everyone(self):
        # a system monitor is never gated behind the admin tool checks
        for body in (self.method_src("TopBar", "draw_sys_indicator"),
                     self.method_src("Shell", "open_system_monitor")):
            self.assertNotIn("tool_allowed", body)
            self.assertNotIn("gating_active", body)
            self.assertNotIn("notify_tool_disabled", body)

    def test_the_graphs_the_indicator_and_the_window_share_the_sparkline_helper(self):
        # one helper draws all three, so the look stays in step
        self.assertEqual(self.source.count("def draw_sparkline("), 1)
        self.assertIn("draw_sparkline(cr, vals, X(226), X(352.2)", self.method_src("GraphsWidget", "row"))
        self.assertIn("draw_sparkline(", self.method_src("TopBar", "draw_sys_indicator"))
        self.assertIn("draw_sparkline(cr, vals, gx0, gx0 + gw", self.method_src("MonitorGraph", "_draw"))
        # the system-graphs widget keeps its own blue dot, so its graph is pixel-for-pixel what it was
        self.assertIn("dot_rgb=(0.118, 0.565, 1.0)", self.method_src("GraphsWidget", "row"))


class TheSystemMonitorWindow(unittest.TestCase):
    def setUp(self):
        self.source = shell_source()

    def method_src(self, cls, name):
        tree = ast.parse(self.source)
        klass = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls)
        fn = next(n for n in klass.body if isinstance(n, ast.FunctionDef) and n.name == name)
        return ast.get_source_segment(self.source, fn)

    def class_src(self, name):
        tree = ast.parse(self.source)
        klass = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)
        return ast.get_source_segment(self.source, klass)

    def test_the_shell_opens_one_window_and_focuses_it_again(self):
        self.assertIn("self._monitor = None", self.source)
        body = self.method_src("Shell", "open_system_monitor")
        self.assertIn("if mon is not None:", body)
        self.assertIn("mon.present()", body)
        self.assertIn("self._monitor = SystemMonitor(self)", body)
        self.assertIn("except Exception:", body)        # building it never takes down the shell

    def test_it_reuses_systemstate_and_psutil(self):
        src = self.class_src("SystemMonitor")
        # seeded from the same history the clock graphs use
        self.assertIn("st.cpu_hist", src)
        self.assertIn("st.ram_hist", src)
        for call in ("psutil.cpu_percent", "psutil.cpu_count", "psutil.virtual_memory",
                     "psutil.swap_memory", "psutil.process_iter", "psutil.getloadavg", "psutil.boot_time"):
            self.assertIn(call, src)

    def test_it_builds_cpu_memory_and_process_sections(self):
        src = self.class_src("SystemMonitor")
        for method in ("_cpu_page", "_mem_page", "_proc_page"):
            self.assertIn("def %s(self)" % method, src)
        self.assertIn('Gtk.Label(label="CPU")', src)
        self.assertIn('Gtk.Label(label="Memory")', src)
        self.assertIn('Gtk.Label(label="Processes")', src)
        self.assertIn("Gtk.TreeView(", src)
        for title in ("PID", "Name", "User", "CPU %", "MEM %"):
            self.assertIn('"%s"' % title, src)
        # per-core and load average on the CPU page; swap on the memory page
        self.assertIn("load %.2f, %.2f, %.2f", src)
        self.assertIn("self.cores", src)
        self.assertIn("swap_hist", src)

    def test_the_cpu_graph_fills_from_the_right_like_mate(self):
        # a not-yet-full history is anchored at the right edge, not stretched across the width
        self.assertIn("slots=MON_SPAN", self.method_src("MonitorGraph", "_draw"))
        self.assertEqual(shell_parts("MON_SPAN")["MON_SPAN"], 60)

    def test_the_end_process_button_is_guarded(self):
        body = self.method_src("SystemMonitor", "_end_process")
        self.assertIn("try:", body)
        self.assertIn("except Exception:", body)
        self.assertIn("pid <= 1", body)            # never the init process
        self.assertIn("os.getpid()", body)         # never the shell itself
        self.assertIn(".terminate()", body)
        assert_plain("End process")

    def test_it_stops_its_timer_and_clears_itself_on_close(self):
        src = self.class_src("SystemMonitor")
        self.assertIn('self.connect("destroy", self._on_destroy)', src)
        self.assertIn("self._timer = GLib.timeout_add(1000, self._tick)", src)
        destroy = self.method_src("SystemMonitor", "_on_destroy")
        self.assertIn("GLib.source_remove(self._timer)", destroy)
        self.assertIn("self.shell._monitor = None", destroy)

    def test_it_never_crashes_the_shell(self):
        tick = self.method_src("SystemMonitor", "_tick")
        self.assertIn("try:", tick)
        self.assertIn("except Exception:", tick)
        self.assertIn("return True", tick)          # a bad sample keeps the timer alive
        draw = self.method_src("MonitorGraph", "_on_draw")
        self.assertIn("except Exception:", draw)

    def test_the_size_words_are_plain(self):
        parts = shell_parts("fmt_bytes", "fmt_uptime")
        fmt_bytes, fmt_uptime = parts["fmt_bytes"], parts["fmt_uptime"]
        self.assertEqual(fmt_bytes(0), "0 B")
        self.assertEqual(fmt_bytes(2048), "2 KB")
        self.assertEqual(fmt_bytes(1610612736), "1.5 GB")
        self.assertEqual(fmt_bytes("bad"), "?")
        self.assertEqual(fmt_uptime(0), "00:00")
        self.assertEqual(fmt_uptime(3660), "01:01")
        self.assertEqual(fmt_uptime(93840), "1d 02:04")
        for value in (fmt_bytes(1610612736), fmt_uptime(93840), fmt_uptime(3660)):
            assert_plain(value)


if __name__ == "__main__":
    unittest.main()
