#!/usr/bin/env python3
"""The Cover page and the Remote control section of the Settings app
(live-build/home-ui/spectranox-settings.py).

COVER. A page beside the Emergency protocols, on the same model: it shows the state of the
cover (the OPSEC switch, llm/spectranox_opsec_switch.py) and explains it, and it NEVER starts
anything. A command is shown and can be copied to the clipboard, nothing more.

REMOTE CONTROL. A page of its own: the chat with Spectranox AI, drawn with the window's own widgets,
above a switch that asks the remote-link library (llm/spectranox_remote.py: remote_is_on,
remote_set_on, remote_status), one paragraph on what is sent and a state line. For a license with
remote control the page starts the chat service (spectranox-chat), the only program it may start;
for any other license it shows an example and starts nothing.

What is tested here:
1. the state the page reads from the switch's file, for every kind of file, and that it is the
   state the switch's own reader gives;
2. the banner of each state, the three commands, and that every sentence is plain;
3. that the sentences of the page are true: each one is held against the switch's own code;
4. that the page starts no process, and Copy copies exactly the command;
5. the Remote control section as data: the sentence for every answer of the library, a
   library that is missing, incomplete or failing, and the stand-in;
6. the switch and the button of the window, with a stand-in window, and the chat: which license
   sees what, starting and ending the service, and the conversation against the real chat server
   (make_chat_server) with a stand-in for the AI;
7. the real window on a virtual display, when one can be started: the four states, a file that
   changes while the page is shown, the Remote control page with the switch, the button and the
   chat, that no process was started in the demo, and the working chat with a real service.

NEVER run "opsec on" or "opsec off" for these tests, and never turn remote control on with the
real library (it starts a program). The states come from SPECTRANOX_COVER_STATE and
SPECTRANOX_REMOTE_STATE (read by the stand-in only) and from a file named in
SPECTRANOX_OPSEC_INDICATOR.
"""
import ast
import importlib.util
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import hashlib
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain                                        # noqa: E402

# A scratch copy can be tested by naming it here (used to show that a test fails when a change is undone).
APP_PATH = Path(os.environ.get("SPECTRANOX_SETTINGS_APP_FILE")
                or HERE / ".." / "live-build" / "home-ui" / "spectranox-settings.py")
SWITCH_PATH = HERE / "spectranox_opsec_switch.py"
REMOTE_PATH = HERE / "spectranox_remote.py"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load("spectranox_settings_cover", APP_PATH)
SRC = APP_PATH.read_text(encoding="utf-8")
TREE = ast.parse(SRC)
SWITCH_SRC = SWITCH_PATH.read_text(encoding="utf-8")
NOW = 1798100000.0
STATES = ("off", "covered", "locked", "stale")
COMMANDS = {"on": "sudo spectranox opsec on", "off": "sudo spectranox opsec off",
            "status": "spectranox opsec status"}
NOT_TEXT = {"state", "kind", "icon", "fallback", "command"}
OLD_ICONS = {"ai", "key", "plans", "updates", "bell", "target", "shield", "info", "download", "cloud", "lock",
             "chevron", "dot", "check", "warning"}


def texts_of(value, key=""):
    """Every text a person reads inside a view."""
    if key in NOT_TEXT:
        return
    if isinstance(value, str):
        if value:
            yield value
    elif isinstance(value, dict):
        for k, item in value.items():
            yield from texts_of(item, k)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from texts_of(item, key)


def view(state="off", mode="tor", age=120.0, was="covered"):
    return app.cover_view({"state": state, "mode": mode, "age": age, "was": was if state == "stale" else ""})


def functions(*names, prefix=None):
    found = {}
    for node in ast.walk(TREE):
        if isinstance(node, ast.FunctionDef) and (node.name in names or (prefix and node.name.startswith(prefix))):
            found[node.name] = node
    return found


# =============================================================================
# 1. The state, from the switch's file
# =============================================================================
class TheStateFromTheFile(unittest.TestCase):
    def state(self, data, now=NOW):
        return app.cover_state(data, now)

    def test_no_file_or_anything_else_than_covered_or_locked_is_off(self):
        for data in (None, {}, [], "covered", 7, {"state": "exposed", "mode": "tor", "checked": NOW},
                     {"state": "COVERED", "checked": NOW}, {"state": "on", "checked": NOW},
                     {"state": None}, {"state": ["covered"]}, {"mode": "tor", "checked": NOW}):
            self.assertEqual(self.state(data), {"state": "off", "was": "", "mode": "", "age": None}, data)

    def test_covered_and_locked_when_checked_in_the_last_ten_minutes(self):
        for said in ("covered", "locked"):
            for ago in (0, 1, 59, 120, 599, 600):
                got = self.state({"state": said, "mode": "tor", "checked": NOW - ago})
                self.assertEqual(got, {"state": said, "was": "", "mode": "tor", "age": float(ago)}, (said, ago))
        self.assertEqual(app.COVER_MAX_AGE, 600)

    def test_checked_more_than_ten_minutes_ago_is_not_checked_lately(self):
        for said in ("covered", "locked"):
            for ago in (601, 900, 86400, 10 ** 8):
                got = self.state({"state": said, "mode": "vpn", "checked": NOW - ago})
                self.assertEqual(got, {"state": "stale", "was": said, "mode": "vpn", "age": float(ago)}, (said, ago))

    def test_a_time_that_cannot_be_right_is_not_checked_lately_and_no_age_is_claimed(self):
        for checked in (None, "", "1798100000", True, False, 0, -5, float("nan"), float("inf"), [NOW], NOW + 61,
                        NOW + 10 ** 6):
            got = self.state({"state": "covered", "mode": "tor", "checked": checked})
            self.assertEqual(got, {"state": "stale", "was": "covered", "mode": "tor", "age": None}, checked)
        # a clock that is a little behind the check still counts, as with the switch
        got = self.state({"state": "locked", "mode": "tor", "checked": NOW + 60})
        self.assertEqual((got["state"], got["age"]), ("locked", 0.0))

    def test_the_word_for_the_tunnel(self):
        for mode, want in (("tor", "tor"), ("vpn", "vpn"), ("proxychains", "proxychains"), ("", "tor"),
                           (None, "tor"), (7, "tor"), ("wireguard", "other"), ("<b>x</b>", "other")):
            self.assertEqual(self.state({"state": "covered", "mode": mode, "checked": NOW})["mode"], want, mode)

    def test_it_is_the_state_the_switchs_own_reader_gives(self):
        """The same file read by read_indicator() of the switch and by the page."""
        switch = _load("spectranox_opsec_switch_for_settings_test", SWITCH_PATH)
        self.assertEqual(switch.INDICATOR_MAX_AGE, app.COVER_MAX_AGE)
        self.assertEqual(switch._INDICATOR_PATH, app.COVER_INDICATOR)
        cases = [None, {"state": "exposed"}, {"state": "nonsense", "checked": NOW}]
        for said in ("covered", "locked"):
            for ago in (-61, -60, 0, 300, 600, 601, 5000):
                cases.append({"state": said, "mode": "tor", "checked": NOW - ago})
            cases += [{"state": said}, {"state": said, "checked": "x"}, {"state": said, "checked": True}]
        for data in cases:
            with mock.patch.object(switch, "_read_json", return_value=data if isinstance(data, dict) else {}):
                theirs = switch.read_indicator(NOW)
            mine = self.state(data)
            want = "off" if theirs["state"] == "exposed" else (theirs["state"] if theirs["fresh"] else "stale")
            self.assertEqual(mine["state"], want, data)
            if mine["state"] == "stale":
                self.assertEqual(mine["was"], theirs["state"], data)
        # ... and the words for how long ago and for the tunnel are the switch's
        for seconds in (0, 59, 60, 119, 120, 3540, 7199, 7200, 86400, 172799, 172800, 10 ** 7):
            self.assertEqual(app._cover_ago(seconds), switch._ago(seconds), seconds)
        for mode in ("tor", "vpn", "proxychains"):
            self.assertEqual(app.COVER_MODES[mode], switch._mode_name(mode))
        self.assertEqual((switch.CMD_ON, switch.CMD_OFF), (COMMANDS["on"], COMMANDS["off"]))


class ReadingTheFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "opsec-indicator.json")

    def write(self, text):
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write(text)

    def test_the_file_of_the_switch_or_the_one_a_test_names(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(app.COVER_INDICATOR_ENV, None)
            self.assertEqual(app.cover_indicator_path(), "/run/spectranox/opsec-indicator.json")
            os.environ[app.COVER_INDICATOR_ENV] = self.path
            self.assertEqual(app.cover_indicator_path(), self.path)
            self.write(json.dumps({"state": "covered", "mode": "tor", "checked": NOW - 30}))
            self.assertEqual(app.read_cover_indicator(NOW)["state"], "covered")
        self.assertEqual(app.COVER_INDICATOR_ENV, "SPECTRANOX_OPSEC_INDICATOR")

    def test_a_missing_or_unreadable_file_is_off(self):
        off = {"state": "off", "was": "", "mode": "", "age": None}
        self.assertEqual(app.read_cover_indicator(NOW, self.path), off)                   # not there
        self.assertEqual(app.read_cover_indicator(NOW, self.tmp.name), off)               # a folder
        for text in ("", "not json", "[1, 2]", '"covered"', '{"state": "covered"', "\x00\x01",
                     json.dumps({"state": "exposed", "mode": "", "checked": NOW})):
            self.write(text)
            self.assertEqual(app.read_cover_indicator(NOW, self.path), off, text)
        with open(self.path, "wb") as fh:
            fh.write(b"\xff\xfe{}")
        self.assertEqual(app.read_cover_indicator(NOW, self.path), off)
        # a file far longer than the switch writes is not the switch's
        self.write(json.dumps({"state": "covered", "mode": "tor", "checked": NOW, "more": "x" * 5000}))
        self.assertEqual(app.read_cover_indicator(NOW, self.path), off)

    def test_each_state_of_the_file(self):
        for said, ago, want in (("covered", 10, "covered"), ("locked", 10, "locked"), ("covered", 700, "stale"),
                                ("locked", 700, "stale"), ("exposed", 10, "off")):
            self.write(json.dumps({"state": said, "mode": "tor", "checked": int(NOW - ago)}))
            self.assertEqual(app.read_cover_indicator(NOW, self.path)["state"], want, (said, ago))

    def test_the_file_is_only_read(self):
        self.write(json.dumps({"state": "covered", "mode": "tor", "checked": NOW}))
        before = (os.stat(self.path).st_mtime_ns, open(self.path, encoding="utf-8").read())
        opened = []
        real = open

        def watch(path, mode="r", *a, **k):
            opened.append((str(path), mode))
            return real(path, mode, *a, **k)
        with mock.patch("builtins.open", watch), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("started a process")), \
                mock.patch("os.system", side_effect=AssertionError("started a process")):
            app.read_cover_indicator(NOW, self.path)
        self.assertEqual(opened, [(self.path, "rb")])
        self.assertEqual((os.stat(self.path).st_mtime_ns, real(self.path, encoding="utf-8").read()), before)

    def test_a_state_for_a_picture_is_used_by_the_stand_in_only(self):
        for state in STATES:
            self.assertEqual(app.read_cover_indicator(NOW, self.path, forced=state)["state"], state)
        self.assertEqual(app.read_cover_indicator(NOW, self.path, forced="nonsense")["state"], "off")
        with mock.patch.dict(os.environ, {app.COVER_STATE_ENV: "covered"}):
            self.assertEqual(app.read_cover_indicator(NOW, self.path)["state"], "off")    # the variable alone: nothing
        # The window hands the variable on only when it runs as the stand-in.
        self.assertIn('self._cover_forced = os.environ.get(COVER_STATE_ENV, "").strip().lower() if demo else ""', SRC)
        self.assertEqual(SRC.count("COVER_STATE_ENV"), 2)


# =============================================================================
# 2. What the page says
# =============================================================================
class TheBannerOfEachState(unittest.TestCase):
    def test_the_four_banners(self):
        want = {
            "off": ("info", "Cover is off", COMMANDS["on"]),
            "covered": ("good", "Covered", COMMANDS["off"]),
            "locked": ("warn", "Locked, not covered", COMMANDS["off"]),
            "stale": ("warn", "Cover has not been checked lately", ""),
        }
        for state, (kind, title, command) in want.items():
            b = view(state)["banner"]
            self.assertEqual((b["state"], b["kind"], b["title"], b["command"], b["link"]),
                             (state, kind, title, command, ""), state)
            self.assertEqual(bool(b["caption"]), bool(command), state)
            self.assertIn(b["icon"], app.DRAWN_ICONS)
            self.assertIn(b["fallback"], OLD_ICONS)

    def test_what_each_banner_says(self):
        self.assertEqual(view("off")["banner"]["text"],
                         "Nothing is sent through the cover. This computer uses the internet directly.")
        self.assertEqual(view("covered", age=120)["banner"]["text"],
                         "Your traffic goes out through Tor, and anything that tries another way is blocked. "
                         "This was checked 2 minutes ago.")
        self.assertEqual(view("covered", "vpn", 30)["banner"]["text"],
                         "Your traffic goes out through your VPN, and anything that tries another way is blocked. "
                         "This was checked less than a minute ago.")
        self.assertIn("through the proxy,", view("covered", "proxychains")["banner"]["text"])
        self.assertIn("through the tunnel,", view("covered", "other")["banner"]["text"])
        self.assertEqual(view("locked", age=60)["banner"]["text"],
                         "The cover is on and the firewall was closed at the last check, but that check could "
                         "not confirm that you are covered. This was checked 1 minute ago.")
        self.assertEqual(view("stale", age=1500)["banner"]["text"],
                         "The last check, 25 minutes ago, said covered. That may have changed since.")
        self.assertEqual(view("stale", age=7300, was="locked")["banner"]["text"],
                         "The last check, about 2 hours ago, said locked, not covered. That may have changed since.")
        self.assertEqual(view("stale", age=None, was="covered")["banner"]["text"],
                         "The last check said covered, but when that was is not known. That may have changed since.")

    def test_a_new_check_needs_sudo_and_the_banner_says_so(self):
        """Typed without sudo the state command reads the same file as this page. The banner of
        "not checked lately" therefore offers no command and says how to get a new check."""
        self.assertIn("def _status_from_indicator()", SWITCH_SRC)
        body = SWITCH_SRC.split("\ndef status() -> dict:", 1)[1].split("\ndef ", 1)[0]
        self.assertRegex(body, r"if not _is_root\(\):[\s\S]{0,300}?return _status_from_indicator\(\)")
        self.assertIn('CMD_STATUS = "sudo spectranox opsec status"', SWITCH_SRC)
        b = view("stale")["banner"]
        self.assertEqual((b["command"], b["caption"]), ("", ""))
        self.assertIn("with sudo in front of it", b["note"])
        self.assertIn("with sudo in front of it", view("locked")["banner"]["note"])
        row = [r for r in view()["commands"]["rows"] if r["command"] == COMMANDS["status"]][0]
        self.assertIn("With sudo in front of it, it runs a new check", row["text"])
        self.assertEqual(view("off")["banner"]["note"], "")
        self.assertEqual(view("covered")["banner"]["note"], "")

    def test_only_the_banner_differs_between_the_states(self):
        rest = []
        for state in STATES:
            v = view(state)
            v.pop("banner")
            rest.append(json.dumps(v, sort_keys=True))
        self.assertEqual(len(set(rest)), 1)

    def test_a_state_that_is_not_known_is_shown_as_off(self):
        for ind in (None, {}, {"state": "armed"}, {"state": 7}, "covered"):
            self.assertEqual(app.cover_view(ind)["banner"]["title"], "Cover is off", ind)


class WhatThePageSays(unittest.TestCase):
    def test_the_head_says_that_the_page_never_starts_anything(self):
        head = view()["head"]
        self.assertEqual(head["title"], "Cover")
        self.assertIn("This page shows the state and never starts anything.", head["desc"])
        self.assertIn("You turn it on and off yourself in a terminal.", head["desc"])

    def test_what_the_cover_does_as_an_icon_list(self):
        rows = view()["does"]["rows"]
        self.assertEqual(view()["does"]["section"], "What the cover does")
        self.assertEqual([r["title"] for r in rows][:4],
                         ["Your traffic goes through Tor", "A block stops anything that would go around it",
                          "The network card shows a different address", "Name look-ups go through the tunnel"])
        self.assertEqual(len(rows), 5)
        self.assertEqual(len({r["icon"] for r in rows}), 5)                 # every row has its own icon

    def test_what_it_means_for_your_work(self):
        part = view()["means"]
        self.assertEqual(part["section"], "What it means for your work")
        titles = [r["title"] for r in part["rows"]]
        self.assertEqual(titles[:2], ["Scans of machines on your own network stop", "Incoming connections stop"])
        self.assertIn("A restart turns the cover off", titles)

    def test_the_three_commands(self):
        self.assertEqual(app.COVER_COMMANDS, COMMANDS)
        rows = view()["commands"]["rows"]
        self.assertEqual([r["command"] for r in rows], [COMMANDS["on"], COMMANDS["off"], COMMANDS["status"]])
        self.assertEqual([r["title"] for r in rows], ["Turn the cover on", "Turn the cover off", "See the state"])
        for state in STATES:
            shown = [r["command"] for r in view(state)["commands"]["rows"]] + [view(state)["banner"]["command"]]
            for command in shown:
                self.assertIn(command, list(COMMANDS.values()) + [""], state)

    def test_the_commands_are_written_in_one_place_only(self):
        table = [n for n in ast.walk(TREE) if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "COVER_COMMANDS" for t in n.targets)]
        self.assertEqual(len(table), 1)
        inside = {id(n) for n in ast.walk(table[0])}
        for node in ast.walk(TREE):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in inside:
                self.assertNotRegex(node.value, r"spectranox\s+opsec|opsec\s+(on|off|status)", node.value)

    def test_the_switch_knows_the_three_words(self):
        for word in ("on", "off", "status"):
            self.assertRegex(SWITCH_SRC, r'sub\.add_parser\("%s"' % word)
        for line in COMMANDS.values():
            words = line.split()
            self.assertEqual(words[-3:-1], ["spectranox", "opsec"], line)
            self.assertNotIn("--", line)                         # no option on this page: the plain switch
        self.assertEqual([c.split()[0] for c in COMMANDS.values()], ["sudo", "sudo", "spectranox"])

    def test_every_text_is_plain_in_every_state(self):
        seen = set()
        for state in STATES:
            for mode in ("tor", "vpn", "proxychains", "other"):
                for age in (None, 0, 59, 60, 130, 601, 7300, 10 ** 6):
                    for was in ("covered", "locked"):
                        seen.update(texts_of(view(state, mode, age, was)))
        self.assertGreater(len(seen), 60)
        for text in seen:
            assert_plain(text, where=text)
            self.assertNotIn("{", text)
        for state in STATES:
            b = view(state)["banner"]
            for key in ("text", "note"):
                if b[key]:
                    assert_plain(b[key], sentence=True, where=b[key])
        for part in ("does", "means", "commands"):
            for row in view()[part]["rows"]:
                assert_plain(row["text"], sentence=True, where=row["text"])
        assert_plain(view()["head"]["desc"], sentence=True)

    def test_a_caption_that_ends_with_a_colon_stands_above_a_command(self):
        for state in STATES:
            b = view(state)["banner"]
            if b["caption"]:
                self.assertTrue(b["caption"].endswith("in a terminal:"), b["caption"])
                self.assertTrue(b["command"])

    def test_the_icons_are_ones_the_window_can_draw(self):
        for state in STATES:
            v = view(state)
            for part in ("does", "means", "commands"):
                for row in v[part]["rows"]:
                    self.assertIn(row["icon"], app.DRAWN_ICONS)
                    self.assertEqual(row["fallback"], app.COVER_ICON_FALLBACK[row["icon"]])
        self.assertLessEqual(set(app.COVER_ICON_FALLBACK.values()), OLD_ICONS)
        self.assertIn(dict((p[0], p[2]) for p in app.PAGES)["cover"], app.DRAWN_ICONS)


# =============================================================================
# 3. The sentences are true: each one against the switch's own code
# =============================================================================
class TrueToTheSwitch(unittest.TestCase):
    def rows(self):
        v = view()
        return {r["title"]: r["text"] for part in ("does", "means", "commands") for r in v[part]["rows"]}

    def between(self, start, end):
        return SWITCH_SRC.split(start, 1)[1].split(end, 1)[0]

    def test_the_command_on_this_page_goes_through_tor(self):
        self.assertIn('choices=("tor", "vpn", "proxychains"), default="tor"', SWITCH_SRC)
        tor = self.between("def _tor_transport_up(", "\ndef ")
        self.assertIn('"-p", "tcp", "--syn",', tor)                    # every ordinary connection is handed to Tor
        self.assertIn('"-j", "REDIRECT", "--to-ports", str(TOR_TRANS_PORT)', tor)
        self.assertIn("The other side sees an address of Tor, not yours.", self.rows()["Your traffic goes through Tor"])

    def test_the_firewall_is_closed_first_and_stays_closed(self):
        cover = self.between("def cover(", "\ndef ")
        self.assertLess(cover.index("_arm_killswitch(plan)"), cover.index("_tor_transport_up(plan)"))
        arm = self.between("def _arm_killswitch(", "\ndef ")
        for policy in ('"-P", "OUTPUT", "DROP"', '"-P", "INPUT", "DROP"', '"-P", "FORWARD", "DROP"'):
            self.assertIn(policy, arm)
        self.assertIn("nothing leaks", SWITCH_SRC)
        text = self.rows()["A block stops anything that would go around it"]
        self.assertIn("The firewall is closed first, before Tor is started.", text)
        self.assertIn("If Tor stops working the block stays, so nothing leaks", text)

    def test_the_card_gets_another_address_and_the_real_one_comes_back(self):
        cover = self.between("def cover(", "\ndef ")
        self.assertIn('if not skip_mac and iface and mode != "vpn":', cover)
        self.assertIn("_randomize_mac(plan, iface)", cover)
        self.assertIn("def _restore_mac(", SWITCH_SRC)
        self.assertIn("Your network card address, the name look-ups and the firewall are back as", SWITCH_SRC)
        text = self.rows()["The network card shows a different address"]
        self.assertIn("The real one is put back when you turn the cover off.", text)
        off = self.rows()["Turn the cover off"]
        for fact in ("the firewall", "the name look-ups", "the address of the network card", "back as they were"):
            self.assertIn(fact, off)

    def test_name_look_ups_go_through_tor_and_a_check_makes_sure(self):
        tor = self.between("def _tor_transport_up(", "\ndef ")
        self.assertIn('"-p", "udp", "--dport", "53",', tor)
        self.assertIn('str(TOR_DNS_PORT)', tor)
        self.assertIn('need = ["killswitch", "tunnel_up", "tunnel_reachable", "dns_direct_blocked", "direct_blocked"]',
                      SWITCH_SRC)
        self.assertIn("a check makes sure that no look-up goes out any other way",
                      self.rows()["Name look-ups go through the tunnel"])

    def test_covered_is_said_only_after_every_check_and_locked_otherwise(self):
        self.assertIn('checks["covered"] = all(checks.get(k, False) for k in need)', SWITCH_SRC)
        judge = self.between("def _judge(", "\ndef ")
        self.assertIn('return "LOCKED (NOT COVERED)"', judge)
        self.assertIn('if not checks.get("killswitch"):', judge)       # locked only with the firewall closed
        text = self.rows()["It says covered only after it has checked"]
        self.assertIn("Only when Tor is connected and every check has passed does it say COVERED.", text)
        self.assertIn("the firewall stays closed and it says LOCKED, not covered", text)
        # The banner of "locked" says "was closed at the last check", which is all the file can know.
        self.assertIn("the firewall was closed at the last check", view("locked")["banner"]["text"])

    def test_machines_on_the_own_network_and_incoming_connections(self):
        arm = self.between("def _arm_killswitch(", "\ndef ")
        allowed_in = re.findall(r'plan\.run\(\[ipt, "-A", "INPUT", (.+?), "-j", "ACCEPT"\]\)', arm)
        # in: this computer talking to itself, answers to its own connections, and the address lease
        self.assertEqual(len(allowed_in), 3, allowed_in)
        self.assertIn('"-i", "lo"', allowed_in[0])
        self.assertIn("ESTABLISHED,RELATED", allowed_in[1])
        self.assertIn('"--dport", "68"', allowed_in[2])
        tor = self.between("def _tor_transport_up(", "\ndef ")
        accepts = re.findall(r'plan\.run\(\[ipt, "-A", "OUTPUT", (.+?), "-j", "ACCEPT"\]\)', tor)
        # out: Tor's own account and the two doors of Tor on this computer; nothing for the own network
        self.assertEqual(len(accepts), 3, accepts)
        self.assertIn("--uid-owner", accepts[0])
        self.assertTrue(all('"127.0.0.1"' in a for a in accepts[1:]), accepts)
        self.assertNotRegex(tor + arm, r"192\.168|10\.0\.0\.0/8|172\.16")
        rows = self.rows()
        self.assertIn("does not reach the other machines on your own network",
                      rows["Scans of machines on your own network stop"])
        self.assertIn("Nothing from outside can open a connection to this computer", rows["Incoming connections stop"])

    def test_only_ordinary_connections_get_out(self):
        self.assertIn("All other UDP (QUIC, NTP, ...) deliberately falls", SWITCH_SRC)
        self.assertIn("Ping, and scans that send other kinds of traffic, are dropped.",
                      self.rows()["Ping and some kinds of scan do not get out"])

    def test_a_restart_turns_it_off_and_off_puts_back_what_is_left(self):
        switch = _load("spectranox_opsec_switch_for_settings_test", SWITCH_PATH)
        self.assertIn("a restart turns it off. Websites may not open until what it left behind is put back.",
                      switch.MSG_EXPOSED_RESTART_LEFT)
        self.assertIn('"sudo spectranox opsec off"', switch.MSG_EXPOSED_RESTART_LEFT)
        text = self.rows()["A restart turns the cover off"]
        self.assertIn("After a restart this computer uses the internet directly again.", text)
        self.assertIn("it puts back what the restart left behind", text)

    def test_on_and_off_need_administrator_rights(self):
        self.assertIn("Turning OPSEC on needs administrator rights.", SWITCH_SRC)
        self.assertIn("Turning OPSEC off needs administrator rights.", SWITCH_SRC)
        rows = self.rows()
        for title in ("Turn the cover on", "Turn the cover off"):
            self.assertTrue(rows[title].startswith("Needs administrator rights."), title)


# =============================================================================
# 4. The page starts nothing; Copy copies the exact command
# =============================================================================
class TheCoverPageNeverStartsAProcess(unittest.TestCase):
    BANNED = {"subprocess", "Popen", "system", "popen", "spawn", "spawnv", "execv", "execvp", "fork",
              "posix_spawn", "check_call", "check_output", "call", "run", "run_bg", "op", "open_url", "startfile",
              "Thread", "eval", "exec", "__import__", "load_module", "_open_chat", "chat_command"}
    DRAWING = {"_build_cover", "_render_cover", "_cover_read", "_open_cover", "_cover_tick"}
    DATA = {"cover_view", "cover_state", "read_cover_indicator", "_cover_item", "_cover_ago", "cover_indicator_path"}

    def setUp(self):
        self.page = functions(*(self.DRAWING | self.DATA))

    def test_the_functions_of_the_page_are_all_found(self):
        self.assertEqual(set(self.page), self.DRAWING | self.DATA)
        # every function of the window whose name holds "cover" is one of them
        named = {n.name for n in ast.walk(TREE) if isinstance(n, ast.FunctionDef)
                 and re.search(r"(^|_)cover(_|$)", n.name)}
        self.assertEqual(named, self.DRAWING | self.DATA)

    def test_no_function_of_the_page_can_start_anything(self):
        for name, fn in self.page.items():
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    f = node.func
                    called = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                    self.assertNotIn(called, self.BANNED, f"{name} calls {called}")
                if isinstance(node, ast.Name):
                    self.assertNotIn(node.id, ("subprocess", "shutil", "threading", "socket"), f"{name} uses {node.id}")
                    if node.id == "os":
                        self.assertIn(name, ("cover_indicator_path",), f"{name} uses os")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.fail(f"{name} imports something")

    def test_the_drawing_calls_only_the_page_and_the_drawing_helpers(self):
        drawing = {"px", "page_head", "section", "card", "sig", "_proto_wide_row", "_proto_banner"}
        for name in self.DRAWING:
            for node in ast.walk(self.page[name]):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                    called = node.func.attr
                    self.assertTrue(called in drawing or called in self.DRAWING, f"{name} calls self.{called}")

    def test_one_file_is_opened_and_only_for_reading(self):
        opens = []
        for name, fn in self.page.items():
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "open":
                    opens.append((name, ast.unparse(node.args[1]) if len(node.args) > 1 else "'r'"))
        self.assertEqual(opens, [("read_cover_indicator", "'rb'")])

    def test_the_view_touches_nothing(self):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("started a process")), \
                mock.patch("subprocess.run", side_effect=AssertionError("started a process")), \
                mock.patch("os.system", side_effect=AssertionError("started a process")), \
                mock.patch("builtins.open", side_effect=AssertionError("opened a file")):
            for state in STATES:
                view(state)
                app.read_cover_indicator(NOW, forced=state)


class Clip:
    def __init__(self):
        self.got, self.stored = [], 0

    def set_text(self, text, length):
        self.got.append((text, length))

    def store(self):
        self.stored += 1


class CopyWindow:
    def __init__(self, demo=None):
        self.demo = demo
        self.clip = Clip()

    def _proto_clipboard(self):
        return self.clip

    _copy_command = app.SettingsWindow._copy_command


class CopyCopiesTheExactCommand(unittest.TestCase):
    def test_each_command_goes_to_the_clipboard_as_it_is(self):
        for command in COMMANDS.values():
            w = CopyWindow()
            with mock.patch("builtins.print") as said:
                self.assertTrue(w._copy_command(command))
            self.assertEqual((w.clip.got, w.clip.stored), ([(command, -1)], 1))
            said.assert_not_called()
        w = CopyWindow(demo="student")
        with mock.patch("builtins.print") as said:
            w._copy_command(COMMANDS["status"])
        said.assert_called_once_with("COPY spectranox opsec status", flush=True)

    def test_anything_else_is_not_copied(self):
        for other in ("sudo spectranox opsec on --via vpn", "spectranox opsec on", "sudo spectranox opsec status",
                      "sudo spectranox opsec off; reboot", " sudo spectranox opsec on", "SUDO SPECTRANOX OPSEC ON",
                      "spectranox opsec", "spectranox-chat --open", None, 3, b"spectranox opsec status"):
            w = CopyWindow(demo="student")
            with mock.patch("builtins.print") as said:
                self.assertFalse(w._copy_command(other), other)
            self.assertEqual((w.clip.got, w.clip.stored), ([], 0), other)
            said.assert_not_called()

    def test_what_may_be_copied_is_the_commands_of_the_two_pages(self):
        self.assertEqual(app.COPY_COMMANDS, frozenset(app.PROTOCOL_COMMANDS.values()) | frozenset(COMMANDS.values()))
        self.assertEqual(len(app.COPY_COMMANDS), 9)

    def test_the_tooltip_names_a_terminal_not_the_root_terminal(self):
        self.assertEqual(app.COVER_TEXT["copy_tooltip"], "Copy this command, then paste it in a terminal")
        body = SRC.split("    def _proto_copy_button(self, command):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('COVER_TEXT["copy_tooltip"] if command in COVER_COMMANDS.values()', body)


class ThePageInTheWindow(unittest.TestCase):
    def test_it_stands_beside_the_emergency_protocols(self):
        ids = list(app.PAGE_IDS)
        self.assertEqual(ids.index("cover") + 1, ids.index("protocols"))
        self.assertEqual(app.PAGE_GROUP["cover"], app.PAGE_GROUP["protocols"])
        self.assertEqual(dict((p[0], p[1]) for p in app.PAGES)["cover"], "Cover")
        self.assertEqual(app.parse_args(["--page", "cover", "--demo", "student"]).page, "cover")
        self.assertIn('self._build_cover(self.columns["cover"])', SRC)

    def test_the_file_is_read_again_every_five_seconds_while_the_page_is_shown(self):
        self.assertEqual(app.COVER_REFRESH_SECONDS, 5)
        glib = mock.Mock()
        glib.timeout_add_seconds.return_value = 77

        class W:
            _open_cover = app.SettingsWindow._open_cover
            _cover_tick = app.SettingsWindow._cover_tick
            _page_shown = app.SettingsWindow._page_shown

            def __init__(self):
                self.page, self._cover_timer, self.rendered = "cover", None, 0

            def _render_cover(self):
                self.rendered += 1
        with mock.patch.object(app, "GLib", glib):
            w = W()
            w._page_shown("cover")
            glib.timeout_add_seconds.assert_called_once_with(5, w._cover_tick)
            self.assertEqual((w.rendered, w._cover_timer), (1, 77))
            self.assertTrue(w._cover_tick())                 # still on the page: read again, go on
            self.assertTrue(w._cover_tick())
            self.assertEqual(w.rendered, 3)
            w._page_shown("cover")                           # shown again: one clock only
            self.assertEqual(glib.timeout_add_seconds.call_count, 1)
            w.page = "ai"
            self.assertFalse(w._cover_tick())                # the page was left: the clock stops
            self.assertEqual((w.rendered, w._cover_timer), (4, None))
            w.page = "cover"
            w._page_shown("cover")
            self.assertEqual(glib.timeout_add_seconds.call_count, 2)

    def test_the_banner_is_drawn_again_only_when_it_changed(self):
        body = SRC.split("    def _render_cover(self):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('self.cover_slot.update(self.sig("cover", banner)', body)
        self.assertIn("read_cover_indicator(forced=self._cover_forced)", SRC)


# =============================================================================
# 5. Remote control: what the section shows, as data
# =============================================================================
class TheRemoteControlTexts(unittest.TestCase):
    def test_the_switch_and_the_fixed_sentence(self):
        t = app.REMOTE_TEXT
        self.assertEqual(t["section"], "Remote control")
        self.assertEqual(t["switch"], "Let me use this computer's AI from the Spectranox website")
        self.assertEqual(t["unavailable"], "Remote control is not available on this computer right now.")
        self.assertEqual(t["embed_fail"], "The chat could not be shown.")
        self.assertNotIn("open", t)           # no launch button: the chat is a screen of this window

    def test_the_paragraph_says_what_is_sent_and_that_actions_still_ask(self):
        about = app.REMOTE_TEXT["about"]
        for fact in ("your conversations with the AI on this computer are saved to your Spectranox account",
                     "a message you send from the website is carried to this computer",
                     "Every action that needs your approval still asks Allow or Deny",
                     "It is off until you turn it on."):
            self.assertIn(fact, about)
        self.assertIn("you can turn it off at any time", app.NEVER_SENT)        # said beside the diagnostics
        # ... as the library and its rules say
        lib = REMOTE_PATH.read_text(encoding="utf-8")
        self.assertIn("their conversations are copied to their own private area", lib)
        self.assertIn("under the same rules, limits and approvals as a message typed", lib)
        self.assertIn("It is OFF until the user turns it on", lib)
        rules = HERE / ".." / "live-build" / "security" / "REMOTE-CONTROL.md"
        if rules.is_file():
            self.assertIn("An action that needs approval waits for Allow or Deny", rules.read_text(encoding="utf-8"))

    def test_every_text_is_plain(self):
        for key, text in app.REMOTE_TEXT.items():
            assert_plain(text, where=key)
        for key in ("about", "unavailable", "embed_fail"):
            assert_plain(app.REMOTE_TEXT[key], sentence=True, where=key)
        for _kind, text in app.REMOTE_SENTENCES.values():
            assert_plain(text, sentence=True, where=text)

    def test_the_sentences_of_the_states_are_the_librarys(self):
        lib = REMOTE_PATH.read_text(encoding="utf-8")
        names = {"off": "MSG_OFF", "on": "MSG_ON", "connecting": "MSG_CONNECTING", "account": "MSG_NO_ACCOUNT",
                 "license": "MSG_LICENSE", "unreachable": "MSG_UNREACHABLE", "no_access": "MSG_NO_ACCESS",
                 "ended": "MSG_ENDED"}
        self.assertEqual(set(app.REMOTE_SENTENCES), set(names))
        for code, name in names.items():
            self.assertIn(f'{name} = "{app.REMOTE_SENTENCES[code][1]}"', lib, code)
        self.assertEqual({c: k for c, (k, _t) in app.REMOTE_SENTENCES.items()},
                         {"off": "", "on": "good", "connecting": "busy", "account": "error", "license": "error",
                          "unreachable": "error", "no_access": "error", "ended": "error"})


class TheRemoteView(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(app.remote_view({"on": False, "online": False, "account": False, "code": "off"}),
                         {"available": True, "on": False, "kind": "", "text": "Remote control is off.",
                          "locked": False, "tag": False, "upgrade": False})
        self.assertEqual(app.DemoRemote().status()["on"], False)

    def test_each_answer_of_the_library(self):
        for status, want in (
                ({"on": True, "online": True, "code": "on"}, (True, "good", "Remote control is on and connected.")),
                ({"on": True, "online": False, "code": "connecting"},
                 (True, "busy", "Remote control is on. It is connecting.")),
                ({"on": True, "online": False, "code": "account"},
                 (True, "error", "You are not signed in to an account.")),
                ({"on": True, "online": False, "code": "unreachable"},
                 (True, "error", "The website cannot be reached right now.")),
                ({"on": True, "online": False, "code": "no_access"},
                 (True, "error", "Remote control cannot be used from this user account."))):
            got = app.remote_view(status)
            self.assertEqual((got["available"], got["on"], got["kind"], got["text"]), (True,) + want, status)

    def test_an_answer_without_a_code_or_with_one_that_does_not_fit(self):
        """The agreed answer has "on", "online", "account" and "reason": the sentence is this
        window's own for what on and online say. A text handed in is never shown."""
        for status, want in (({"on": False}, "Remote control is off."),
                             ({"on": True, "online": True}, "Remote control is on and connected."),
                             ({"on": True, "online": False}, "Remote control is on. It is connecting."),
                             ({"on": True, "online": "yes"}, "Remote control is on. It is connecting."),
                             ({"on": True, "online": False, "code": "off"}, "Remote control is on. It is connecting."),
                             ({"on": False, "online": False, "code": "on"}, "Remote control is off."),
                             ({"on": True, "online": False, "code": "on"}, "Remote control is on. It is connecting."),
                             ({"on": True, "online": True, "code": "KeyError: 'x'"},
                              "Remote control is on and connected."),
                             ({"on": False, "code": 7, "reason": "Traceback (most recent call last)"},
                              "Remote control is off.")):
            got = app.remote_view(status)
            self.assertEqual(got["text"], want, status)
            assert_plain(got["text"], sentence=True)

    def test_no_answer_is_the_fixed_sentence_and_an_inactive_switch(self):
        for status in (None, {}, [], "on", {"on": "yes"}, {"on": 1}, {"online": True}, {"on": None}):
            self.assertEqual(app.remote_view(status),
                             {"available": False, "on": False, "kind": "", "locked": False, "tag": False,
                              "upgrade": False,
                              "text": "Remote control is not available on this computer right now."}, status)

    def test_what_is_said_after_the_switch_was_moved(self):
        self.assertIsNone(app.remote_set_view({"ok": True, "code": "connecting", "reason": "x"}, True))
        self.assertIsNone(app.remote_set_view({"ok": True, "code": "off"}, False))
        self.assertEqual(app.remote_set_view({"ok": False, "code": "license"}, True),
                         ("error", "Your license does not include remote control."))
        self.assertEqual(app.remote_set_view({"ok": False, "code": "no_access"}, True),
                         ("error", "Remote control cannot be used from this user account."))
        fixed = ("error", "Remote control is not available on this computer right now.")
        for answer in (None, {}, {"ok": "yes"}, {"ok": False}, {"ok": False, "code": "off"},
                       {"ok": False, "code": "OSError: [Errno 13]", "reason": "/var/lib/spectranox/chat"}):
            self.assertEqual(app.remote_set_view(answer, True), fixed, answer)


class RemoteControlIsForThePaidPlans(unittest.TestCase):
    """What the section shows for a license without remote control. The library decides
    (remote_included); the window only shows it."""

    def setUp(self):
        self.glib = mock.Mock()
        self.glib.timeout_add_seconds.return_value = 9
        patcher = mock.patch.object(app, "GLib", self.glib)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_texts(self):
        p = app.REMOTE_PAID
        self.assertEqual(p["tag"], "Paid feature")
        self.assertEqual(p["button"], "See plans and upgrade")
        self.assertEqual(p["plan"], "Remote control and the AI Chat page come with Security Edition and "
                                    "Ultimate Security Edition.")
        lib = REMOTE_PATH.read_text(encoding="utf-8")
        self.assertEqual(p["license"], "Remote control is switched off for this license. Contact support.")
        for code, name in (("plan", "MSG_PAID"), ("license", "MSG_SWITCHED_OFF"), ("ended", "MSG_ENDED")):
            self.assertIn(f'{name} = "{p[code]}"', lib, code)                # the library's own sentences
            assert_plain(p[code], sentence=True, where=code)
        for key in ("tag", "button"):
            assert_plain(p[key], where=key)
        self.assertEqual(app.REMOTE_PLAN_CODES, ("plan", "license", "ended"))

    def test_the_answer_of_the_library_as_a_code(self):
        self.assertEqual(app.remote_plan_code({"included": True, "code": "", "reason": ""}), "")
        for code in app.REMOTE_PLAN_CODES:
            self.assertEqual(app.remote_plan_code({"included": False, "code": code}), code)
        # an answer that cannot be read is "not included", never "included"
        for answer in (None, {}, "yes", {"included": "yes"}, {"included": 1}, {"included": False},
                       {"included": False, "code": "KeyError"}, {"included": False, "code": 7}):
            self.assertEqual(app.remote_plan_code(answer), "plan", answer)

    def test_a_plan_without_it_is_locked_whatever_else_the_answer_says(self):
        for plan in app.REMOTE_PLAN_CODES:
            for status in ({"on": False, "online": False, "code": "off", "plan": plan},
                           {"on": True, "online": True, "code": "on", "plan": plan},
                           {"on": True, "online": False, "code": "connecting", "plan": plan}):
                self.assertEqual(app.remote_view(status),
                                 {"available": False, "on": False, "kind": "", "text": app.REMOTE_PAID[plan],
                                  "locked": True, "tag": plan == "plan", "upgrade": plan != "license"}, status)
        # the library's own refusal says the same without the plan
        self.assertEqual(app.remote_view({"on": False, "code": "license"})["locked"], True)
        self.assertEqual(app.remote_view({"on": False, "code": "ended"})["text"], app.REMOTE_PAID["ended"])

    def test_a_license_it_was_switched_off_for_is_not_offered_an_upgrade(self):
        """Security or Ultimate with remote control switched off by the vendor: the plan has it
        already. The line says so; no "Paid feature" tag and no button to the plans."""
        got = app.remote_view({"on": False, "online": False, "code": "license", "plan": "license"})
        self.assertEqual(got, {"available": False, "on": False, "kind": "", "locked": True, "tag": False,
                               "upgrade": False,
                               "text": "Remote control is switched off for this license. Contact support."})
        for word in ("plan", "upgrade", "Edition", "paid", "Paid"):
            self.assertNotIn(word, got["text"])
        # only a plan that does not have it gets the tag and the button; an ended license the button
        want = {"plan": (True, True), "license": (False, False), "ended": (False, True)}
        for plan, (tag, upgrade) in want.items():
            got = app.remote_view({"on": False, "code": "off", "plan": plan})
            self.assertEqual((got["tag"], got["upgrade"]), (tag, upgrade), plan)
        # a refusal that does not say which of the two it is: the sentence true for both, no upgrade
        got = app.remote_view({"on": False, "code": "license"})
        self.assertEqual((got["text"], got["tag"], got["upgrade"], got["available"]),
                         ("Your license does not include remote control.", False, False, False))
        # the window: asked of the library's one function, a switched-off license hides the button
        for edition_plan, shown in (("license", False), ("plan", True), ("ended", True)):
            w = Window(Counting("off", edition_plan))
            w._page_shown("remote")
            self.assertIs(w.remote_upgrade.visible, shown, edition_plan)
            self.assertIs(w.remote_tag.visible, edition_plan == "plan", edition_plan)
            self.assertEqual(w.chat_panel.examples[-1]["upgrade"], shown, edition_plan)   # and so does the chat
            self.assertEqual(w.chats_started, 0, edition_plan)
        body = SRC.split("    def _show_remote(self, status, said=None):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('self.remote_upgrade.set_visible(rv["upgrade"])', body)
        # an included plan is not locked
        for status in ({"on": False, "code": "off", "plan": ""}, {"on": False, "code": "off"},
                       {"on": True, "online": True, "code": "on", "plan": ""},
                       {"on": False, "code": "off", "plan": "nonsense"}):
            got = app.remote_view(status)
            self.assertEqual((got["locked"], got["tag"], got["available"]), (False, False, True), status)

    def test_the_window_asks_the_one_function_of_the_library(self):
        asked = []

        def lib(answer):
            return library(remote_is_on=lambda: False, remote_set_on=lambda _w: {"ok": False, "code": "license"},
                           remote_status=lambda: {"on": False, "online": False, "account": False, "code": "off"},
                           remote_included=lambda: (asked.append(1), answer)[1])
        free = {"included": False, "edition_label": "Free Edition", "code": "plan", "reason": "said by the library"}
        rc = app.RemoteControl(loader=lambda: lib(free))
        self.assertEqual(rc.status(), {"on": False, "online": False, "account": False, "code": "off", "plan": "plan"})
        self.assertEqual(len(asked), 1)
        self.assertTrue(app.remote_view(rc.status())["locked"])
        self.assertNotIn("said by the library", json.dumps(app.remote_view(rc.status())))
        paid = {"included": True, "edition_label": "Security Edition", "code": "", "reason": ""}
        self.assertEqual(app.RemoteControl(loader=lambda: lib(paid)).status()["plan"], "")
        self.assertEqual(app.RemoteControl(loader=lambda: lib(None)).status()["plan"], "plan")   # not readable: locked
        body = SRC.split("class RemoteControl:", 1)[1].split("\nclass ", 1)[0]
        self.assertIn("remote_plan_code(mod.remote_included())", body)
        # the window itself never works the plan out from the license
        for name in ("remote_view", "remote_plan_code"):
            fn = SRC.split(f"def {name}(", 1)[1].split("\ndef ", 1)[0]
            self.assertNotIn("edition", fn.split('"""', 2)[2], name)
            self.assertNotIn("rank", fn.split('"""', 2)[2], name)

    def test_the_stand_in_follows_the_demo_license(self):
        want = {"student": "plan", "downloading": "plan", "nodaemon": "plan", "unlicensed": "plan",
                "security": "", "enterprise": "", "suspended": "ended", "expired": "ended"}
        self.assertEqual(set(want), set(app.SCENARIOS))
        for scenario, plan in want.items():
            self.assertEqual(app.demo_remote_plan(scenario), plan, scenario)
            self.assertEqual(app.demo_remote_plan(scenario, "nonsense"), plan, scenario)
        self.assertEqual(app.demo_remote_plan("student", "included"), "")       # a picture may ask for a plan
        self.assertEqual(app.demo_remote_plan("security", "plan"), "plan")
        self.assertEqual(app.demo_remote_plan("security", "ended"), "ended")
        for plan in app.REMOTE_PLAN_CODES:
            for state in ("off", "on", "connecting"):
                r = app.DemoRemote(state, plan)
                self.assertTrue(app.remote_view(r.status())["locked"], (state, plan))
                self.assertEqual(r.set_on(True), {"ok": False, "code": "ended" if plan == "ended" else "license"})
                self.assertIs(r.status()["on"], False)

    def test_the_locked_section_in_the_window(self):
        for plan in app.REMOTE_PLAN_CODES:
            r = Counting("off", plan)
            w = Window(r)
            w._page_shown("remote")
            self.assertEqual((w.remote_switch.sensitive, w.remote_switch.active, w.remote_switch.state),
                             (False, False, False), plan)
            self.assertEqual(w.chat_panel.examples, [app.remote_view(r.status())], plan)   # the example
            self.assertEqual((w.chats_started, w._chat_mode), (0, "example"), plan)        # and no service
            self.assertIs(w.remote_upgrade.visible, plan != "license", plan)
            self.assertIs(w.remote_tag.visible, plan == "plan", plan)
            self.assertEqual((w.remote_status.kind, w.remote_status.text), ("", app.REMOTE_PAID[plan]), plan)
            # a switch that is moved anyway: the library refuses, and the section stays locked
            w._on_remote_switch(None, True)
            self.assertEqual(r.sets, [True])
            self.assertEqual((w.remote_switch.sensitive, w.remote_switch.active), (False, False), plan)
            self.assertEqual(w.remote_status.text, app.REMOTE_PAID[plan], plan)

    def test_an_included_plan_changes_nothing(self):
        w = Window(Counting("off"))
        w._page_shown("remote")
        self.assertIs(w.remote_switch.sensitive, True)
        self.assertEqual((w.chats_started, w.chat_panel.examples), (1, []))  # the working chat
        self.assertEqual((w.remote_tag.visible, w.remote_upgrade.visible), (False, False))
        self.assertEqual(w.remote_status.text, "Remote control is off.")
        # the library is away: one plain line in place of the chat, nothing about plans is shown
        w = Window(Counting("unavailable"))
        w._page_shown("remote")
        self.assertIs(w.remote_switch.sensitive, False)
        self.assertEqual((w.chats_started, w.chat_panel.examples), (0, []))
        self.assertEqual(w.chat_panel.notes[-1][0], app.REMOTE_TEXT["embed_fail"])
        self.assertEqual((w.remote_tag.visible, w.remote_upgrade.visible), (False, False))

    def test_the_plan_is_followed_while_the_page_is_shown(self):
        r = Counting("off", "plan")
        w = Window(r)
        w._page_shown("remote")
        self.assertIs(w.remote_upgrade.visible, True)
        self.assertEqual((w._chat_mode, w.chats_started), ("example", 0))
        r.plan = ""                                                         # the person bought a plan
        self.assertTrue(w._remote_tick())
        self.assertIs(w.remote_switch.sensitive, True)
        self.assertEqual((w.remote_tag.visible, w.remote_upgrade.visible), (False, False))
        self.assertEqual((w._chat_mode, w.chats_started), ("chat", 1))      # the working chat, at once
        w._remote_tick()
        self.assertEqual(w.chats_started, 1)                                # and only one service
        w.remote.state = "unavailable"                                      # the library fails for a moment:
        w._remote_tick()
        self.assertEqual((w._chat_mode, w.chats_started), ("chat", 1))      # an open chat stays
        w.remote.state = "off"
        r.plan = "ended"                                                    # ... and it ran out
        w._remote_tick()
        self.assertEqual((w.remote_switch.sensitive, w.remote_upgrade.visible),
                         (False, True))
        self.assertEqual((w._chat_mode, w.chats_started, w.stopped), ("example", 1, 2))   # and the service ended
        self.assertEqual(w.chat_panel.examples[-1]["text"], app.REMOTE_PAID["ended"])

    def test_see_plans_and_upgrade_shows_the_plans_and_starts_nothing(self):
        w = Window(Counting("off", "plan"))
        w._page_shown("remote")
        with mock.patch.object(app.subprocess, "Popen", side_effect=AssertionError("started a process")):
            w._see_plans()
        self.assertEqual(w.pages, ["plans"])
        self.assertEqual(app.REMOTE_PLANS_PAGE, "plans")
        self.assertIn(app.REMOTE_PLANS_PAGE, app.PAGE_IDS)        # Plans is its own page now (owner change 8)
        body = SRC.split("    def _build_remote(self, col):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('self.button(REMOTE_PAID["button"], "secondary", self._see_plans, write=False)', body)
        self.assertIn('self.remote_tag = self.chip(REMOTE_PAID["tag"], "warn", icon="lock")', body)
        self.assertIn("self.remote_tag.set_no_show_all(True)", body)         # not there for an included plan
        self.assertIn("self.remote_upgrade.set_no_show_all(True)", body)
        # the chat is a screen in the page itself, not a launch button; its red button goes the same way
        self.assertIn('self.chat_embed = _cls(Gtk.Box(', body)
        self.assertIn("col.pack_start(self.chat_embed", body)
        self.assertIn("p.on_upgrade, p.on_again = self._see_plans, self._chat_again", body)
        # the switch and the embed are built for every plan: switched off, never left out
        self.assertNotIn("if ", body)


def library(**functions):
    mod = types.SimpleNamespace()
    for name, fn in functions.items():
        setattr(mod, name, fn)
    return mod


class TheLibraryBehindTheSwitch(unittest.TestCase):
    def good(self, on=False, online=False, code="off", log=None):
        log = [] if log is None else log
        return library(remote_is_on=lambda: on,
                       remote_set_on=lambda want: (log.append(want), {"ok": True, "code": "connecting" if want
                                                                      else "off", "reason": "said by the library"})[1],
                       remote_status=lambda: {"on": on, "online": online, "account": True, "code": code,
                                              "reason": "said by the library"},
                       remote_included=lambda: {"included": True, "edition_label": "Security Edition",
                                                "code": "", "reason": ""})

    def test_the_three_functions_are_the_agreed_ones(self):
        self.assertEqual(app.REMOTE_FUNCTIONS, ("remote_is_on", "remote_set_on", "remote_status",
                                                "remote_included"))
        self.assertEqual(app.REMOTE_MODULE, "spectranox_remote")
        lib = REMOTE_PATH.read_text(encoding="utf-8")
        for name in app.REMOTE_FUNCTIONS:
            self.assertIn(f"def {name}(", lib)
        # loaded the way the window loads its other libraries
        self.assertIn("self._loader = loader or (lambda: load_module(REMOTE_MODULE))", SRC)

    def test_the_answers_are_handed_on_without_their_texts(self):
        log = []
        rc = app.RemoteControl(loader=lambda: self.good(True, True, "on", log))
        self.assertEqual(rc.status(), {"on": True, "online": True, "account": True, "code": "on", "plan": ""})
        self.assertEqual(rc.set_on(True), {"ok": True, "code": "connecting"})
        self.assertEqual(rc.set_on(0), {"ok": True, "code": "off"})
        self.assertEqual(log, [True, False])
        self.assertNotIn("said by the library", json.dumps([rc.status(), rc.set_on(False)]))

    def test_a_library_that_is_missing_or_incomplete_gives_no_answer(self):
        self.assertIsNone(app.RemoteControl(loader=lambda: None).status())
        self.assertIsNone(app.RemoteControl(loader=lambda: None).set_on(True))
        for missing in app.REMOTE_FUNCTIONS:
            mod = self.good()
            delattr(mod, missing)
            rc = app.RemoteControl(loader=lambda m=mod: m)
            self.assertIsNone(rc.status(), missing)
            self.assertIsNone(rc.set_on(True), missing)
            self.assertFalse(app.remote_view(rc.status())["available"], missing)
        mod = self.good()
        mod.remote_status = "not a function"
        self.assertIsNone(app.RemoteControl(loader=lambda: mod).status())

    def test_a_library_that_fails_gives_no_answer_and_the_detail_goes_to_the_log(self):
        def broken(*_a):
            raise PermissionError(13, "Permission denied", "/var/lib/spectranox/chat/link.json")
        kept = []
        mod = library(remote_is_on=broken, remote_set_on=broken, remote_status=broken, remote_included=broken)
        rc = app.RemoteControl(loader=lambda: mod, detail=lambda code, text: kept.append((code, text)))
        self.assertIsNone(rc.status())
        self.assertIsNone(rc.set_on(True))
        self.assertEqual([c for c, _t in kept], ["remote", "remote"])
        self.assertIn("link.json", kept[0][1])                         # the detail is for root's log ...
        shown = app.remote_view(rc.status())
        self.assertEqual(shown["text"], app.REMOTE_TEXT["unavailable"])   # ... the page says its fixed sentence
        self.assertEqual(app.remote_set_view(rc.set_on(True), True), ("error", app.REMOTE_TEXT["unavailable"]))

    def test_answers_of_the_wrong_shape(self):
        for answer in (None, "on", ["on"], 1):
            mod = library(remote_is_on=lambda: False, remote_set_on=lambda _w, a=answer: a,
                          remote_status=lambda a=answer: a, remote_included=lambda: {"included": True})
            rc = app.RemoteControl(loader=lambda m=mod: m)
            self.assertIsNone(rc.status(), answer)
            self.assertIsNone(rc.set_on(True), answer)
        # "on" missing in the status: remote_is_on() says it
        mod = library(remote_is_on=lambda: True, remote_set_on=lambda _w: {}, remote_status=lambda: {"online": False},
                      remote_included=lambda: {"included": True})
        self.assertEqual(app.RemoteControl(loader=lambda: mod).status()["on"], True)
        mod.remote_is_on = lambda: "yes"
        self.assertIsNone(app.RemoteControl(loader=lambda: mod).status())

    def test_the_real_library_on_a_computer_where_nothing_was_turned_on(self):
        """Reading only: remote_status() of the real library, with its files in an empty folder.
        remote_set_on(True) is never called here: it starts a program."""
        with tempfile.TemporaryDirectory() as tmp:
            env = {"SPECTRANOX_CHAT_VAR": os.path.join(tmp, "chat"), "XDG_RUNTIME_DIR": os.path.join(tmp, "run")}
            os.makedirs(env["XDG_RUNTIME_DIR"], mode=0o700)
            with mock.patch.dict(os.environ, env):
                lib = _load("spectranox_remote_for_settings_test", REMOTE_PATH)
                with mock.patch("subprocess.Popen", side_effect=AssertionError("started a process")):
                    rc = app.RemoteControl(loader=lambda: lib)
                    status = rc.status()
                    shown = app.remote_view(status)
            self.assertEqual(os.listdir(tmp), ["run"])                 # nothing was written
        self.assertIsInstance(status, dict)
        self.assertIs(status["on"], False)                             # off until the user turns it on
        self.assertIs(shown["on"], False)
        if shown["locked"]:                                            # this computer has no paid license
            self.assertIn(status["plan"], app.REMOTE_PLAN_CODES)
            self.assertEqual((shown["available"], shown["text"]), (False, app.REMOTE_PAID[status["plan"]]))
        else:
            self.assertEqual((shown["available"], shown["text"]), (True, "Remote control is off."))


class TheStandIn(unittest.TestCase):
    def test_it_is_off_and_keeps_what_the_switch_says(self):
        r = app.DemoRemote()
        self.assertEqual(app.remote_view(r.status())["text"], "Remote control is off.")
        self.assertEqual(r.set_on(True), {"ok": True, "code": "connecting"})
        self.assertEqual(app.remote_view(r.status())["text"], "Remote control is on. It is connecting.")
        self.assertEqual(r.set_on(False), {"ok": True, "code": "off"})
        self.assertFalse(r.status()["on"])

    def test_the_picture_script_knows_the_states(self):
        script = (HERE / ".." / "live-build" / "scripts" / "test-settings-ui.sh").read_text(encoding="utf-8")
        self.assertIn('case "${COVER_STATE:-}" in ""|' + "|".join(STATES) + ") ;;", script)
        self.assertIn('case "${REMOTE_STATE:-}" in ""|' + "|".join(app.REMOTE_STAND_INS) + ") ;;", script)
        self.assertIn("SPECTRANOX_COVER_STATE='${COVER_STATE:-}' SPECTRANOX_REMOTE_STATE='${REMOTE_STATE:-}'", script)
        self.assertEqual((app.COVER_STATE_ENV, app.REMOTE_STATE_ENV),
                         ("SPECTRANOX_COVER_STATE", "SPECTRANOX_REMOTE_STATE"))
        self.assertEqual(app.COVER_STATES, STATES)

    def test_its_states_for_the_pictures(self):
        self.assertEqual(app.REMOTE_STAND_INS, ("off", "on", "connecting", "account", "license", "unreachable",
                                                "no_access", "unavailable"))
        for state in app.REMOTE_STAND_INS:
            got = app.remote_view(app.DemoRemote(state).status())
            self.assertEqual(got["available"], state not in ("unavailable", "license"), state)
            self.assertEqual(got["locked"], state == "license", state)
            self.assertEqual(got["on"], state not in ("off", "license", "unavailable"), state)
        self.assertIsNone(app.DemoRemote("unavailable").set_on(True))
        r = app.DemoRemote("license")
        self.assertEqual(r.set_on(True), {"ok": False, "code": "license"})
        self.assertFalse(r.status()["on"])
        self.assertEqual(app.DemoRemote("nonsense").state, "off")

    def test_the_window_uses_the_stand_in_only_in_its_demo_mode(self):
        self.assertIn("self.remote = (DemoRemote(os.environ.get(REMOTE_STATE_ENV, \"\").strip().lower(),\n"
                      "                                  demo_remote_plan(demo, os.environ.get(REMOTE_PLAN_ENV, \"\")"
                      ".strip().lower()))\n"
                      "                       if demo else RemoteControl(", SRC)
        self.assertEqual(SRC.count("REMOTE_STATE_ENV"), 2)
        self.assertEqual(SRC.count("REMOTE_PLAN_ENV"), 2)                 # the stand-in only
        with mock.patch("builtins.open", side_effect=AssertionError("opened a file")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("started a process")):
            r = app.DemoRemote("off")
            r.set_on(True)
            r.status()


# =============================================================================
# 6. The switch and the button of the window
# =============================================================================
class Status:
    def __init__(self):
        self.kind, self.text, self.history = "", "", []

    def set(self, kind, text):
        self.kind, self.text = kind, text
        self.history.append((kind, text))


class Switch:
    def __init__(self):
        self.sensitive, self.active, self.state = None, False, False

    def set_sensitive(self, v):
        self.sensitive = v

    def set_active(self, v):
        self.active = v

    def set_state(self, v):
        self.state = v


class Widget:
    """A button or a tag: what the window sets on it."""

    def __init__(self):
        self.sensitive, self.visible = None, None

    def set_sensitive(self, v):
        self.sensitive = v

    def set_visible(self, v):
        self.visible = v


class Backend:
    def __init__(self):
        self.details = []

    def _detail(self, code, text):
        self.details.append((code, text))


class FakePanel:
    """A stand-in for ChatPanel: what the chat was told to show."""

    def __init__(self):
        self.notes, self.examples, self.links, self.items, self.lines = [], [], [], [], []
        self.chats = self.cleared = 0
        self.title = self.current = None
        self.state = ("", False)
        self.rows, self.busy_asks, self.sending = [], [], []
        self.asks_open = self.empty = None

    def show_note(self, text, busy=False, again=False):
        self.notes.append((text, busy, again))

    def show_example(self, rv):
        self.examples.append(rv)

    def show_chat(self):
        self.chats += 1

    def set_link(self, link):
        self.links.append(link)

    def set_title(self, text):
        self.title = text

    def set_conversations(self, rows, current):
        self.rows, self.current = rows, current

    def open_conversation(self, sid, title, empty):
        self.current, self.title, self.empty, self.items = sid, title, empty, []

    def add_items(self, items, first=False):
        self.items += items

    def set_state(self, state, busy):
        self.state = (state, busy)

    def set_line(self, kind, text):
        self.lines.append((kind, text))

    def set_sending(self, on):
        self.sending.append(on)

    def sent(self):
        self.cleared += 1

    def set_ask_busy(self, ask, busy):
        self.busy_asks.append((ask, busy))

    def set_asks_open(self, is_open):
        self.asks_open = is_open


class Window:
    """A stand-in for SettingsWindow: the real methods of the section, background work done at once."""

    for _name in ("_open_remote", "_remote_tick", "_load_remote", "_on_remote_status", "_show_remote",
                  "_on_remote_switch", "_finish_bg", "_page_shown", "_see_plans",
                  "_chat_shown", "_chat_on_screen", "_chat_follow"):
        locals()[_name] = getattr(app.SettingsWindow, _name)
    del _name

    def _start_chat(self):
        # The real method starts the chat service (tested with ChatWin and in the real window).
        self.chats_started += 1
        self._chat_mode = "chat"

    def _stop_chat_server(self):
        self.stopped += 1

    def __init__(self, remote, demo=None, page="remote"):
        self.remote, self.demo, self.page = remote, demo, page
        self.backend = Backend()
        self.remote_switch, self.remote_status = Switch(), Status()
        self.remote_tag, self.remote_upgrade = Widget(), Widget()
        self.remote_phone, self.phone_note = Widget(), Widget()
        self.chat_panel, self.chat_flow = FakePanel(), mock.Mock()
        self.chats_started = self.stopped = 0
        self._remote_timer = None
        self._remote_busy = self._remote_asking = self._remote_sync = False
        self._remote_locked = False
        self._chat_mode = ""
        self.held = None
        self.pages = []

    def show_page(self, pid):
        self.pages.append(pid)

    def run_bg(self, fn, done=None):
        if self.held is not None:
            self.held.append((fn, done))
            return
        try:
            res = (True, fn())
        except Exception as exc:                                                   # noqa: BLE001
            res = (False, exc)
        self._finish_bg(done, res)


class Counting(app.DemoRemote):
    def __init__(self, state="off", plan=""):
        super().__init__(state, plan)
        self.asked, self.sets = 0, []

    def status(self):
        self.asked += 1
        return super().status()

    def set_on(self, on):
        self.sets.append(on)
        return super().set_on(on)


class TheSwitchOfTheWindow(unittest.TestCase):
    def setUp(self):
        self.glib = mock.Mock()
        self.glib.timeout_add_seconds.return_value = 9
        patcher = mock.patch.object(app, "GLib", self.glib)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_showing_the_page_reads_the_state_and_keeps_reading_while_it_is_shown(self):
        r = Counting()
        w = Window(r)
        w._page_shown("remote")
        self.assertEqual(r.asked, 1)
        self.assertEqual((w.remote_switch.sensitive, w.remote_switch.active, w.remote_switch.state),
                         (True, False, False))
        self.assertEqual((w.remote_status.kind, w.remote_status.text), ("", "Remote control is off."))
        self.glib.timeout_add_seconds.assert_called_once_with(app.REMOTE_REFRESH_SECONDS, w._remote_tick)
        self.assertTrue(w._remote_tick())
        self.assertEqual(r.asked, 2)
        w.page = "ai"
        self.assertFalse(w._remote_tick())                          # the page was left
        self.assertEqual((r.asked, w._remote_timer), (2, None))
        self.assertEqual(SRC.count("self._open_remote()"), 1)       # no other page asks about remote control

    def test_moving_the_switch_asks_the_library_and_shows_what_it_answered(self):
        r = Counting()
        w = Window(r)
        w._page_shown("remote")
        self.assertTrue(w._on_remote_switch(None, True))            # the switch moves when the answer is there
        self.assertEqual(r.sets, [True])
        self.assertEqual(w.remote_status.history[-2:], [("busy", "Turning remote control on"),
                                                        ("busy", "Remote control is on. It is connecting.")])
        self.assertEqual((w.remote_switch.sensitive, w.remote_switch.active, w.remote_switch.state),
                         (True, True, True))
        self.assertFalse(w._remote_busy)
        w._on_remote_switch(None, False)
        self.assertEqual(r.sets, [True, False])
        self.assertEqual(w.remote_status.history[-2:], [("busy", "Turning remote control off"),
                                                        ("", "Remote control is off.")])
        self.assertEqual((w.remote_switch.active, w.remote_switch.state), (False, False))

    def test_a_refusal_is_said_and_the_switch_goes_back(self):
        class NoAccount(Counting):
            def set_on(self, on):
                self.sets.append(on)
                return {"ok": False, "code": "account"}
        r = NoAccount()
        w = Window(r)
        w._page_shown("remote")
        w._on_remote_switch(None, True)
        self.assertEqual((w.remote_status.kind, w.remote_status.text),
                         ("error", "You are not signed in to an account."))
        self.assertEqual((w.remote_switch.active, w.remote_switch.state, w.remote_switch.sensitive),
                         (False, False, True))

    def test_a_setting_that_could_not_be_kept_is_said_though_the_state_is_simply_off(self):
        class NoAccess(Counting):
            def set_on(self, on):
                self.sets.append(on)
                return {"ok": False, "code": "no_access"}
        r = NoAccess()
        w = Window(r)
        w._page_shown("remote")
        w._on_remote_switch(None, True)
        self.assertEqual((w.remote_status.kind, w.remote_status.text),
                         ("error", "Remote control cannot be used from this user account."))
        self.assertEqual((w.remote_switch.active, w.remote_switch.state), (False, False))

    def test_without_the_library_the_switch_is_inactive_with_the_fixed_sentence(self):
        for remote in (Counting("unavailable"), app.RemoteControl(loader=lambda: None)):
            w = Window(remote)
            w._page_shown("remote")
            self.assertEqual((w.remote_switch.sensitive, w.remote_switch.active, w.remote_switch.state),
                             (False, False, False))
            self.assertEqual((w.remote_status.kind, w.remote_status.text),
                             ("", "Remote control is not available on this computer right now."))

    def test_a_library_that_breaks_while_the_switch_is_moved(self):
        r = Counting()
        w = Window(r)
        w._page_shown("remote")
        r.state = "unavailable"
        w._on_remote_switch(None, True)
        self.assertEqual(w.remote_status.text, "Remote control is not available on this computer right now.")
        self.assertEqual((w.remote_switch.sensitive, w.remote_switch.active), (False, False))
        self.assertFalse(w._remote_busy)

    def test_the_window_setting_the_switch_itself_asks_nobody(self):
        r = Counting()
        w = Window(r)
        w._remote_sync = True
        self.assertFalse(w._on_remote_switch(None, True))
        self.assertEqual(r.sets, [])

    def test_one_change_at_a_time_and_no_reading_in_between(self):
        r = Counting()
        w = Window(r)
        w._page_shown("remote")
        w.held = []
        w._on_remote_switch(None, True)                             # on its way
        self.assertTrue(w._remote_busy)
        self.assertIs(w.remote_switch.sensitive, False)
        self.assertTrue(w._on_remote_switch(None, False))           # a second move waits
        w._load_remote()                                            # and the clock does not ask meanwhile
        self.assertEqual(len(w.held), 1)
        fn, done = w.held.pop()
        w.held = None
        w._finish_bg(done, (True, fn()))
        self.assertEqual(r.sets, [True])
        self.assertEqual(w.remote_status.text, "Remote control is on. It is connecting.")

    def test_the_switch_does_not_depend_on_the_settings_service(self):
        body = SRC.split("    def _build_remote(self, col):", 1)[1].split("\n    def ", 1)[0]
        self.assertNotIn("self.write(", body)
        self.assertIn("write=False", body)
        self.assertIn("self.remote_switch.set_sensitive(False)", body)      # until the library has answered
        self.assertIn('self.remote_switch.connect("state-set", self._on_remote_switch)', body)
        self.assertNotIn('self.button(t["open"]', body)                      # no launch button: the chat is in the page
        self.assertIn('self.chat_embed = _cls(Gtk.Box(', body)

    def test_remote_control_is_its_own_page_now(self):
        # Owner changes 2+3: Remote control and Feedback are their own side-nav pages; the Privacy
        # page keeps only the privacy/diagnostics content (and the training opt-in).
        self.assertIn("remote", app.PAGE_IDS)
        self.assertIn("feedback", app.PAGE_IDS)
        self.assertIn('self._build_remote(self.columns["remote"])', SRC)
        self.assertIn('self._build_feedback(self.columns["feedback"])', SRC)
        priv = SRC.split("    def _build_privacy(self, col):", 1)[1].split("\n    def ", 1)[0]
        self.assertNotIn("self._build_remote(col)", priv)         # not a section of the Privacy page any more
        self.assertIn('self.section(col, "Diagnostics")', priv)
        remote = SRC.split("    def _build_remote(self, col):", 1)[1].split("\n    def ", 1)[0]
        # owner change (2027-01-01): no description under the title; the switch sits at the right
        # edge of the title row, with the way to a phone beside it
        self.assertIn('head.pack_start(mk_label(t["section"], "page-title")', remote)
        self.assertNotIn("self.page_head(", remote)
        self.assertNotIn('"page-desc"', remote)
        self.assertIn("head.pack_end(self.remote_switch", remote)
        self.assertIn("head.pack_end(self.remote_phone", remote)
        self.assertNotIn("self.card(", remote)                    # no card with a paragraph any more
        self.assertIn('self.remote_switch.set_tooltip_text(t["switch"] + "\\n\\n" + t["about"])', remote)


class ThePhoneLink(unittest.TestCase):
    """The way to a phone: the address of the website's page, as words and as a code to scan.
    Nothing on this computer listens for the phone; the code holds that address and nothing else."""

    def test_the_address_is_the_websites_page_or_the_one_the_service_names(self):
        self.assertEqual(app.REMOTE_PHONE_PAGE, "https://spectranox.in/portal/security-os/remote")
        self.assertEqual(app.remote_page(None), app.REMOTE_PHONE_PAGE)
        self.assertEqual(app.remote_page({}), app.REMOTE_PHONE_PAGE)
        self.assertEqual(app.remote_page({"remote_page": "https://spectranox.in/r"}), "https://spectranox.in/r")
        for bad in ("http://spectranox.in/r", "javascript:alert(1)", "https://a b.c/", "https://user@evil.example/",
                    "file:///etc/passwd", 7, ""):
            self.assertEqual(app.remote_page({"remote_page": bad}), app.REMOTE_PHONE_PAGE, bad)
        # no name, key or number of this computer is put into it
        body = SRC.split("    def _fill_phone(self):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn('url = remote_page(((self.snap or {}).get("endpoints")))', body)
        for word in ("machine", "device_id", "token", "key", "uid"):
            self.assertNotIn(word, body, word)

    def test_the_code_is_the_one_a_camera_reads(self):
        # This exact picture was read back by a code reader (zbar) and is equal, square for
        # square, to the one of the reference library (python-qrcode) for the same text.
        grid = app.qr_matrix(app.REMOTE_PHONE_PAGE)
        text = "\n".join("".join("1" if c else "0" for c in row) for row in grid)
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), "d07d40bf00807d62e672568511f0db5be5e43b54f956fb850fe2846762919440")

    def test_the_shape_of_the_code(self):
        for length, version in ((1, 1), (14, 1), (15, 2), (26, 2), (27, 3), (42, 3), (43, 4), (62, 4), (63, 5),
                                (84, 5), (85, 6), (106, 6)):
            grid = app.qr_matrix("a" * length)
            size = 17 + 4 * version
            self.assertEqual((len(grid), {len(row) for row in grid}), (size, {size}), length)
            for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):       # the three corner squares
                self.assertTrue(all(grid[cy][cx + d] and grid[cy + d][cx] for d in (-1, 0, 1)), length)
                self.assertTrue(all(grid[cy - 3][cx + d] and grid[cy + 3][cx + d] for d in range(-3, 4)), length)
                self.assertFalse(any(grid[cy - 2][cx + d] for d in range(-2, 3)), length)
            self.assertEqual([grid[6][x] for x in range(8, size - 8)], [x % 2 == 0 for x in range(8, size - 8)])
            self.assertIs(grid[size - 8][8], True)                      # the one square that is always dark
        for text in ("", "a" * 107, None, 7):
            self.assertIsNone(app.qr_matrix(text))
        self.assertEqual(len(app.qr_matrix("\u00e9" * 53)), 17 + 4 * 6)  # counted in bytes, not letters
        self.assertIsNone(app.qr_matrix("\u00e9" * 54))

    def test_the_check_words(self):
        # the standard's own example (ISO 18004, version 1-M, "01234567")
        data = [0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11]
        self.assertEqual(app._qr_check_words(data, 10), [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55])

    def test_the_phone_button_shows_for_a_license_that_has_it(self):
        def shown(state, plan=""):
            w = Window(Counting(state, plan))
            w._show_remote(w.remote.status())
            return w.remote_phone.visible, w.phone_note.visible
        self.assertEqual(shown("off"), (True, True))              # off: the pop-up says to turn it on first
        self.assertEqual(shown("on"), (True, False))
        self.assertEqual(shown("connecting"), (True, False))
        for plan in app.REMOTE_PLAN_CODES:
            self.assertIs(shown("off", plan)[0], False, plan)     # nothing to connect to
        self.assertIs(shown("unavailable")[0], False)

    def test_the_pop_up_starts_nothing_and_needs_no_other_program(self):
        for name in ("_phone_button", "_fill_phone", "_draw_phone_code", "_copy_phone_link"):
            body = SRC.split(f"    def {name}(self", 1)[1].split("\n    def ", 1)[0]
            for word in ("subprocess", "Popen", "os.system", "qrencode", "urlopen", "_open_site"):
                self.assertNotIn(word, body, (name, word))
        for key in ("phone", "phone_title", "phone_step_1", "phone_step_2", "phone_step_3", "phone_off",
                    "phone_link", "phone_copy", "phone_copied"):
            assert_plain(app.REMOTE_TEXT[key], where=key)


class FakeProc:
    """A stand-in for the chat-server process: hands out the lines it was given, one per readline."""

    def __init__(self, lines):
        self._lines = list(lines)
        self.stdout = self
        self.terminated = self.killed = 0

    def readline(self):
        return self._lines.pop(0) if self._lines else ""

    def terminate(self):
        self.terminated += 1

    def send_signal(self, _sig):
        self.terminated += 1

    def kill(self):
        self.killed += 1

    def wait(self, timeout=None):
        return 0


class HowTheChatServiceEnds(unittest.TestCase):
    """The service is asked to finish, so its own last steps run (it hands the connection to the
    website back); one that does not listen is still ended."""

    def run_and_end(self, code):
        proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True,
                                start_new_session=True)
        self.addCleanup(proc.stdout.close)
        self.assertEqual(proc.stdout.readline(), "ready\n")
        app.SettingsWindow._end_process(proc)
        proc.wait(timeout=5)
        return proc.stdout.read()

    def test_its_last_steps_run(self):
        self.assertEqual(self.run_and_end(
            "import time\ntry:\n print('ready', flush=True); time.sleep(60)\n"
            "except KeyboardInterrupt: pass\nfinally: print('handed back', flush=True)"), "handed back\n")

    def test_one_that_does_not_listen_is_ended(self):
        self.assertEqual(self.run_and_end(
            "import signal, time\nsignal.signal(signal.SIGINT, signal.SIG_IGN)\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\nprint('ready', flush=True); time.sleep(60)"), "")


class ChatWin:
    """A stand-in for SettingsWindow: the real methods that start, follow and end the chat service,
    the real ChatFlow, and a stand-in for what is drawn. Background work is done at once."""

    for _name in ("_start_chat", "_spawn_chat_server", "_on_chat_server", "_stop_chat_server", "_chat_failed",
                  "_chat_again", "_chat_shown", "_chat_on_screen", "_chat_follow", "_close_chat"):
        locals()[_name] = getattr(app.SettingsWindow, _name)
    del _name
    _end_process = staticmethod(app.SettingsWindow._end_process)

    def __init__(self, demo=None):
        self.backend, self.demo, self.page = Backend(), demo, "remote"
        self._chat_mode, self._chat_proc, self._chat_run = "", None, 0
        self._chat_lock = threading.Lock()
        self.chat_panel = FakePanel()
        self.chat_flow = app.ChatFlow(self.chat_panel, self.run_bg, self._chat_on_screen,
                                      lambda: self._chat_failed("gone"), self._load_remote, self.backend._detail)
        self.asked = 0

    def _load_remote(self):
        self.asked += 1

    def run_bg(self, fn, done=None):                     # at once, no thread, like the real one's effect
        try:
            res = (True, fn())
        except Exception as exc:                         # noqa: BLE001
            res = (False, exc)
        if done is not None:
            done(*res)


PAID = app.remote_view({"on": False, "online": False, "code": "off", "plan": ""})
ADDRESS = "Spectranox AI page: http://127.0.0.1:1/?token=secret-key\n"        # nothing listens there


class TheChatService(unittest.TestCase):
    def test_the_server_command_has_no_open_flag(self):
        # The service is started on a free port the OS picks ("--port 0"); the one thing
        # that matters here is that it carries no "--open" flag, so no browser window is launched.
        self.assertEqual(app.REMOTE_CHAT_SERVER_COMMAND, ("spectranox-chat", "--port", "0"))
        self.assertNotIn("--open", app.REMOTE_CHAT_SERVER_COMMAND)
        chat = (HERE / "spectranox-chat.py").read_text(encoding="utf-8")
        # started without --open the server prints its local address; --open would launch a browser
        self.assertIn('print(f"Spectranox AI page: {url}")', chat)
        self.assertIn('ap.add_argument("--open", action="store_true"', chat)
        with mock.patch.object(app.shutil, "which", return_value="/usr/local/bin/spectranox-chat"):
            self.assertEqual(app.chat_server_command(), ["/usr/local/bin/spectranox-chat", "--port", "0"])
        with mock.patch.object(app.shutil, "which", return_value=None), \
                mock.patch.object(app.os, "access", return_value=False):
            self.assertIsNone(app.chat_server_command())
        with mock.patch.object(app.shutil, "which", return_value=None), \
                mock.patch.object(app.os, "access", side_effect=lambda p, _m: p == "/usr/local/bin/spectranox-chat"):
            self.assertEqual(app.chat_server_command(), ["/usr/local/bin/spectranox-chat", "--port", "0"])

    def test_only_a_loopback_http_address_is_taken_from_the_output(self):
        self.assertEqual(app.parse_chat_url("Spectranox AI page: http://127.0.0.1:17444/?token=abc"),
                         "http://127.0.0.1:17444/?token=abc")
        self.assertEqual(app.parse_chat_url("Spectranox AI page:   http://localhost:5000/ \n"),
                         "http://localhost:5000/")
        for bad in (None, 3, "", "something else\n", "Spectranox AI page: https://127.0.0.1:1/",
                    "Spectranox AI page: http://evil.example.com/", "Spectranox AI page: http://10.0.0.5/",
                    "Spectranox AI page: ftp://127.0.0.1/",
                    "Spectranox AI page: http://127.0.0.1/?t=" + "x" * 3000,
                    "a Spectranox AI page: http://127.0.0.1/"):
            self.assertIsNone(app.parse_chat_url(bad), bad)

    def started(self, proc, w=None):
        w = w or ChatWin()
        glib = mock.patch.object(app, "GLib", mock.Mock())
        glib.start()
        self.addCleanup(glib.stop)
        with mock.patch.object(app, "chat_server_command", return_value=["/usr/local/bin/spectranox-chat"]), \
                mock.patch.object(app.subprocess, "Popen", return_value=proc) as popen:
            w._chat_follow(PAID)
        return w, popen

    def test_it_starts_the_service_without_open_and_talks_to_the_address_it_prints(self):
        proc = FakeProc([ADDRESS])
        w, popen = self.started(proc)
        args, kwargs = popen.call_args
        self.assertEqual(args, (["/usr/local/bin/spectranox-chat"],))       # no --open: no browser is launched
        self.assertNotIn("--open", args[0])
        self.assertNotIn("shell", kwargs)
        self.assertTrue(kwargs["start_new_session"])
        self.assertIs(kwargs["stdout"], app.subprocess.PIPE)                 # its address is read from stdout
        self.assertEqual(popen.call_count, 1)
        self.assertEqual((w._chat_mode, w.chat_panel.chats), ("chat", 1))
        self.assertEqual((w.chat_flow.client._base, w.chat_flow.client._token), ("http://127.0.0.1:1", "secret-key"))
        self.assertIs(w._chat_proc, proc)

    def test_a_license_without_remote_control_starts_nothing(self):
        for plan in app.REMOTE_PLAN_CODES:
            w = ChatWin()
            rv = app.remote_view(app.DemoRemote("off", plan).status())
            with mock.patch.object(app.subprocess, "Popen", side_effect=AssertionError("started a process")), \
                    mock.patch.object(app, "ChatClient", side_effect=AssertionError("asked a service")):
                w._chat_shown()
                w._chat_follow(rv)
                w._chat_follow(rv)
            self.assertEqual((w._chat_mode, w._chat_proc, w.chat_panel.chats), ("example", None, 0), plan)
            self.assertEqual(w.chat_panel.examples[-1], rv, plan)
            self.assertEqual(w.backend.details, [], plan)

    def test_the_demo_has_a_conversation_and_no_process(self):
        w = ChatWin(demo="security")
        with mock.patch.object(app, "GLib", mock.Mock()), \
                mock.patch.object(app.subprocess, "Popen", side_effect=AssertionError("started a process")):
            w._chat_follow(PAID)
        self.assertIsInstance(w.chat_flow.client, app.DemoChat)
        self.assertEqual([i["t"] for i in w.chat_panel.items], ["user", "tool", "ai", "user", "note", "ask"])

    def failed(self, w):
        self.assertEqual(w._chat_mode, "failed")
        self.assertEqual(w.chat_panel.notes[-1], (app.REMOTE_TEXT["embed_fail"], False, True))   # and "Try again"
        self.assertIsNone(w.chat_flow.client)
        self.assertEqual({c for c, _t in w.backend.details}, {"chat"})       # the detail goes to root's log only
        for _code, text in w.backend.details:
            for secret in ("secret-key", "127.0.0.1", "token"):
                self.assertNotIn(secret, text)

    def test_a_service_that_prints_no_address_shows_the_plain_line_and_is_stopped(self):
        for lines in ([], ["Spectranox AI page: http://127.0.0.1:1/\n"], ["Spectranox AI page: http://127.0.0.1/?token=x\n"]):
            proc = FakeProc(lines)
            w, _popen = self.started(proc)
            self.failed(w)
            self.assertGreaterEqual(proc.terminated, 1)                      # the half-started service is ended
            self.assertIsNone(w._chat_proc)

    def test_the_program_missing_shows_the_plain_line_and_starts_nothing(self):
        w = ChatWin()
        with mock.patch.object(app, "chat_server_command", return_value=None), \
                mock.patch.object(app.subprocess, "Popen", side_effect=AssertionError("started a process")):
            w._chat_follow(PAID)
            self.failed(w)
            w._chat_follow(PAID)                                             # not tried again and again by itself
        self.assertEqual(len(w.backend.details), 1)
        w._chat_again()                                                      # the button asks the license first
        self.assertEqual((w._chat_mode, w.asked), ("", 1))
        self.assertEqual(w.chat_panel.notes[-1], (app.CHAT_TEXT["opening"], True, False))
        w2, _popen = self.started(FakeProc([ADDRESS]), w)
        self.assertEqual(w2._chat_mode, "chat")

    def test_a_service_that_stops_answering_ends_in_the_plain_line(self):
        proc = FakeProc([ADDRESS])
        w, _popen = self.started(proc)                                       # nothing listens: the first question fails
        self.assertEqual((w._chat_mode, w.chat_flow.fails), ("chat", 1))
        self.assertEqual(w.chat_panel.lines[-1], ("error", app.CHAT_TEXT["not_ready"]))
        for _ in range(app.CHAT_LOST_AFTER - 1):
            w.chat_flow.refresh()
        self.failed(w)
        self.assertGreaterEqual(proc.terminated, 1)

    def test_closing_the_window_ends_the_service(self):
        self.assertIn('self.win.connect("destroy", lambda _w: self._close_chat())', SRC)
        proc = FakeProc([ADDRESS])
        w, _popen = self.started(proc)
        self.assertIs(w._chat_proc, proc)
        w._close_chat()
        self.assertGreaterEqual(proc.terminated, 1)
        self.assertEqual((w._chat_proc, w.chat_flow.client, w._chat_mode), (None, None, "closed"))
        with mock.patch.object(app.subprocess, "Popen", side_effect=AssertionError("started a process")):
            w._chat_follow(PAID)                                             # an answer that comes too late

    def test_a_license_that_changes_ends_the_service_and_starts_it_again(self):
        proc = FakeProc([ADDRESS])
        w, _popen = self.started(proc)
        w._chat_follow(app.remote_view(app.DemoRemote("off", "ended").status()))
        self.assertGreaterEqual(proc.terminated, 1)
        self.assertEqual((w._chat_mode, w._chat_proc, w.chat_flow.client), ("example", None, None))
        again = FakeProc([ADDRESS])
        self.started(again, w)
        self.assertEqual((w._chat_mode, again.terminated), ("chat", 0))
        self.assertIs(w._chat_proc, again)

    def test_a_service_that_starts_after_the_chat_was_closed_is_ended_at_once(self):
        w, proc = ChatWin(), FakeProc([ADDRESS])
        run = w._chat_run
        w._close_chat()                                                      # while the start is on its way
        with mock.patch.object(app, "chat_server_command", return_value=["x"]), \
                mock.patch.object(app.subprocess, "Popen", return_value=proc):
            with self.assertRaises(OSError):
                w._spawn_chat_server(run)
        self.assertGreaterEqual(proc.terminated, 1)
        self.assertIsNone(w._chat_proc)
        w._on_chat_server(False, OSError("late"), run)                       # says nothing any more
        self.assertEqual((w.chat_panel.notes, w.backend.details), ([], []))

    def test_the_client_talks_to_this_computer_only_and_keeps_its_key_to_itself(self):
        for bad in ("http://10.0.0.5:80/?token=a", "https://127.0.0.1:80/?token=a", "http://127.0.0.1/?token=a",
                    "http://127.0.0.1:80/"):
            with self.assertRaises(app.ChatError):
                app.ChatClient(bad)
        with mock.patch.dict(os.environ, {"http_proxy": "http://192.0.2.1:9", "HTTP_PROXY": "http://192.0.2.1:9"}):
            c = app.ChatClient("http://127.0.0.1:1/?token=secret-key")
        self.assertEqual([h for h in c._opener.handlers if isinstance(h, app.urllib.request.ProxyHandler)
                          and h.proxies], [])
        self.assertNotIn("secret-key", repr(c))
        with self.assertRaises(app.ChatError) as got:
            c.sessions()
        self.assertEqual(got.exception.code, "failed")
        for secret in ("secret-key", "127.0.0.1"):
            self.assertNotIn(secret, str(got.exception))
        self.assertIn("timeout=CHAT_TIMEOUT", SRC)

    def test_the_whole_app_starts_a_process_in_two_places_only(self):
        """The browser (open_url) and the AI Chat server (_spawn_chat_server). No shell anywhere,
        and no browser: the chat is drawn with the window's own widgets."""
        starts = []
        for fn in ast.walk(TREE):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                            and node.func.attr in ("Popen", "run", "call", "check_call", "check_output", "system",
                                                   "popen", "execv", "execvp", "spawnv", "posix_spawn") \
                            and isinstance(node.func.value, ast.Name) and node.func.value.id in ("subprocess", "os"):
                        starts.append((fn.name, node.func.attr, [k.arg for k in node.keywords]))
        self.assertEqual([(name, call) for name, call, _k in starts],
                         [("open_url", "Popen"), ("_spawn_chat_server", "Popen")])
        for _name, _call, keywords in starts:
            self.assertNotIn("shell", keywords)
        self.assertNotIn("shell=True", SRC)
        self.assertNotIn("--open", SRC)                 # the browser-launch flag is gone from this page
        self.assertNotIn("webbrowser", SRC)             # no external browser is opened from here
        for word in ("webkit", "WebView", "load_uri", "load_html"):
            self.assertNotIn(word.lower(), SRC.lower())  # and no web page inside the window
        body = SRC.split("    def _spawn_chat_server(self, run):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn("subprocess.Popen(cmd, stdin=subprocess.DEVNULL", body)
        self.assertIn("cmd = chat_server_command()", body)
        self.assertIn("stdout=subprocess.PIPE", body)   # the server's address is read from stdout


class TheChatTexts(unittest.TestCase):
    PAGE = (HERE / "spectranox-chat.py").read_text(encoding="utf-8")

    def test_every_text_is_plain(self):
        for key, text in app.CHAT_TEXT.items():
            assert_plain(text, where=key)
            if text.endswith("."):
                assert_plain(text, sentence=True, where=key)
        for text in texts_of({k: v for k, v in app.CHAT_EXAMPLE.items() if k != "findings"}):
            assert_plain(text, allow=("example.com",), where=text)

    def test_the_example_is_the_one_of_the_chat_page(self):
        x = app.CHAT_EXAMPLE
        for key in ("title", "badge", "user", "ai", "scan", "percent", "checks", "count", "up_title", "up_text",
                    "up_button"):
            self.assertIn(">" + x[key] + "<", self.PAGE, key)
        for kind, word, text in x["findings"]:
            self.assertIn(f'<span class="sev {kind}">{word}</span><span class="ft">{text}</span>', self.PAGE)
        self.assertEqual([w for _k, w, _t in x["findings"]], ["High", "Medium", "Low"])
        self.assertIn(app.CHAT_TEXT["ask_here"], self.PAGE)
        self.assertIn(app.CHAT_TEXT["empty"], self.PAGE)
        self.assertIn(f"SAY_MAX = {app.CHAT_SAY_MAX}\n", self.PAGE.replace("\r\n", "\n"))

    def test_words_of_the_conversation(self):
        self.assertEqual(app.chat_words("<b>&amp;</b>\r\nx\ty"), "<b>&amp;</b>\nx\ty")       # as they are
        self.assertEqual(app.chat_words("a\u202eb\x00c\u200bd\x1b[0m"), "abcd[0m")
        self.assertEqual(app.chat_words("rm \u202eb", mark=True), "rm \ufffdb")              # an ask shows that it was there
        self.assertEqual((app.chat_words(None), app.chat_words(3)), ("", "3"))

    def test_the_name_of_a_conversation(self):
        store = _load("spectranox_chat_store_under_test", HERE / "spectranox_chat.py")
        cut = store._clip("Is my disk nearly full? " * 9, store.TITLE_MAX)      # what the store makes of a long one
        self.assertIn("[", cut)
        self.assertRegex(app.chat_title(cut), r"^Is my disk nearly full\?[^\[\]]*…$")
        self.assertEqual((app.chat_title("a [b]\n c"), app.chat_title("")), ("a [b] c", app.CHAT_TEXT["new"]))

    def test_no_text_of_the_chat_is_ever_set_as_markup(self):
        panel = SRC.split("class ChatPanel:", 1)[1].split("\nclass ", 1)[0]
        for body in (panel, SRC.split("def mk_label(", 1)[1].split("\ndef ", 1)[0]):
            self.assertNotIn("markup(", body)

    def test_only_a_press_of_a_button_answers_a_question(self):
        """ChatFlow.answer is handed to the panel once, and the panel calls it from the two buttons."""
        self.assertEqual(SRC.count("f.answer"), 1)
        self.assertEqual(SRC.count("self.on_answer("), 1)
        self.assertIn("lambda a=allow: self.on_answer(ask, a), t[key])", SRC)
        self.assertEqual(SRC.count(".answer(sid, ask"), 1)


class TheConversation(unittest.TestCase):
    """ChatFlow against the real chat server (make_chat_server), a real store, and a stand-in AI."""

    def setUp(self):
        self.page = _load("spectranox_chat_page_under_test", HERE / "spectranox-chat.py")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = self.page._chat_store_mod().ChatStore(Path(self.tmp.name) / "chat")
        self.ran, self.gate = [], threading.Event()
        self.gate.set()
        runner = self.page.ChatRunner(self.store, turn_fn=self.turn, detect_fn=lambda: (None, None))
        self.included = {"included": True, "code": "", "reason": "", "heading": ""}
        self.httpd, url = self.page.make_chat_server(self.store, runner, port=0,
                                                     plan=types.SimpleNamespace(info=lambda: dict(self.included)))
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.addCleanup(self.gate.set)
        glib = mock.patch.object(app, "GLib", mock.Mock())
        self.glib = glib.start()
        self.addCleanup(glib.stop)
        self.view, self.on_screen, self.held, self.calls = FakePanel(), True, None, []
        self.flow = app.ChatFlow(self.view, self.run_bg, lambda: self.on_screen, lambda: self.calls.append("lost"),
                                 lambda: self.calls.append("refused"), lambda c, x: self.calls.append((c, x)))
        self.client = app.ChatClient(url)

    def turn(self, user_text, history, ollama_url, model, confirm_fn=None, emit=None, **_kw):
        self.gate.wait(10)
        words = "done"
        if "ask" in user_text:
            emit({"t": "tool", "name": "look", "args": {"a": "<b>&"}, "text": "seen"})
            emit({"t": "note", "text": "a note"})
            allowed = confirm_fn("run_command", {"command": "ls"}, "to look")
            self.ran.append(allowed)
            words = "ran" if allowed else "did not run"
        return list(history) + [{"role": "assistant", "content": words}]

    def run_bg(self, fn, done=None):
        if self.held is not None:
            self.held.append((fn, done))
            return
        try:
            res = (True, fn())
        except Exception as exc:                                                   # noqa: BLE001
            res = (False, exc)
        done(*res)

    def until(self, check, what):
        for _ in range(400):
            self.flow.poll()
            if check():
                return
            threading.Event().wait(0.02)
        self.fail(f"never: {what}; {self.view.items} {self.view.state} {self.calls}")

    def kinds(self):
        return [i["t"] for i in self.view.items]

    def test_empty_then_the_first_message_makes_the_conversation(self):
        self.flow.begin(self.client)
        self.assertEqual((self.view.chats, self.view.rows, self.flow.sid), (1, [], None))
        self.flow.new()
        self.assertEqual((self.view.empty, self.store.list_sessions()), (True, []))  # no empty one is left behind
        self.glib.timeout_add.assert_not_called()                                    # nothing open: nothing is read
        self.flow.send("   ")
        self.assertEqual(self.store.list_sessions(), [])
        self.flow.send("hello <b>&")
        self.assertEqual(self.view.cleared, 1)
        self.glib.timeout_add.assert_called_once_with(app.CHAT_POLL_MS, self.flow.tick)
        self.until(lambda: self.kinds() == ["user", "ai"] and self.view.state == ("idle", False), "the answer")
        self.assertEqual([i["text"] for i in self.view.items], ["hello <b>&", "done"])
        self.assertEqual((self.view.title, self.view.rows[0]["title"]), ("hello <b>&", "hello <b>&"))
        self.assertEqual((self.view.lines[-1], self.view.asks_open, self.calls), (("", ""), False, []))
        self.assertEqual(self.view.sending, [True, False])

    def ask(self, text="ask me"):
        self.flow.begin(self.client)
        self.flow.new()
        self.flow.send(text)
        self.until(lambda: "ask" in self.kinds() and self.view.state == ("waiting", True), "the question")
        return self.view.items[-1]["ask"]

    def test_allow_and_deny_send_the_answer_that_was_pressed(self):
        for allow, words in ((True, "ran"), (False, "did not run")):
            self.ran.clear()
            ask = self.ask()
            self.assertEqual(self.kinds(), ["user", "tool", "note", "ask"])
            self.assertEqual((self.view.lines[-1], self.view.asks_open), (("warn", app.CHAT_TEXT["is_waiting"]), True))
            for _ in range(5):
                self.flow.poll()
            self.assertEqual(self.ran, [])                                   # nothing is approved by itself
            self.flow.answer(ask, allow)
            self.assertEqual(self.view.busy_asks[-1], (ask, True))
            self.until(lambda: self.kinds()[-1] == "ai" and self.view.state == ("idle", False), "the end")
            self.assertEqual((self.ran, self.view.items[-1]["text"]), ([allow], words))
            self.assertEqual([(i["ask"], i["allow"]) for i in self.view.items if i["t"] == "answer"], [(ask, allow)])
            self.flow.answer(ask, not allow)                                 # a second answer changes nothing
            self.assertEqual(self.view.lines[-1], ("error", app.CHAT_TEXT["answered"]))
            self.assertEqual(self.ran, [allow])
            self.flow.end()

    def test_stop_while_a_question_waits(self):
        self.ask()
        self.flow.stop()
        self.until(lambda: self.view.state == ("idle", False), "the end")
        self.assertEqual((self.ran, self.view.asks_open), ([False], False))  # denied, and it cannot be answered now
        self.assertIn(("busy", app.CHAT_TEXT["stopping"]), self.view.lines)

    def test_working_is_shown_and_a_second_message_waits(self):
        self.gate.clear()
        self.flow.begin(self.client)
        self.flow.send("one")
        self.until(lambda: self.view.state == ("working", True), "working")
        self.assertEqual(self.view.lines[-1], ("busy", app.CHAT_TEXT["is_working"]))
        self.flow.send("two")
        self.assertEqual((self.view.lines[-1], self.view.cleared), (("error", app.CHAT_TEXT["busy"]), 1))
        self.gate.set()
        self.until(lambda: self.kinds() == ["user", "ai"], "the answer")

    def test_the_newest_conversation_is_opened_and_another_can_be_chosen(self):
        old = self.store.create("old")
        self.store.add_user(old, "first")
        meta = self.store.meta(old)
        self.store._write_meta(old, dict(meta, updated=5))
        new = self.store.create("new")
        self.store.add_user(new, "second")
        self.flow.begin(self.client)
        self.assertEqual((self.flow.sid, [i["text"] for i in self.view.items]), (new, ["second"]))
        self.held = []
        self.flow.poll()
        self.flow.poll()
        self.assertEqual(len(self.held), 1)                                  # never two readings at once
        self.flow.open(old, "old")
        self.assertEqual(len(self.held), 1)
        held, self.held = self.held, None
        self.run_bg(*held[0])                                                # the late answer is not drawn here
        self.assertEqual((self.view.current, [i["text"] for i in self.view.items]), (old, ["first"]))

    def test_reading_stops_when_the_page_is_left_and_goes_on_when_it_is_back(self):
        sid = self.store.create("x")
        self.store.add_user(sid, "one")
        self.flow.begin(self.client)
        self.assertTrue(self.flow.tick())
        self.on_screen = False
        with mock.patch.object(self.client, "read", side_effect=AssertionError("read while away")):
            self.assertFalse(self.flow.tick())
        self.store.add_ai(sid, "two")
        self.on_screen = True
        self.flow.resume()
        self.flow.resume()
        self.assertEqual(self.glib.timeout_add.call_count, 2)                # one timer at a time
        self.flow.poll()
        self.assertEqual([i["text"] for i in self.view.items], ["one", "two"])
        self.flow.end()
        self.assertFalse(self.flow.tick())

    def test_a_license_that_changed_is_asked_again_and_the_services_words_are_not_shown(self):
        self.store.create("x")
        self.flow.begin(self.client)
        self.included = {"included": False, "code": "plan", "reason": "words of the service", "upgrade": True}
        self.flow.send("hello")
        self.assertIn("refused", self.calls)
        self.assertEqual(self.view.lines[-1], ("error", app.CHAT_TEXT["not_sent"]))
        self.assertNotIn("words of the service", repr(self.view.lines) + repr(self.calls))
        self.assertEqual(self.view.cleared, 0)                               # what was typed is kept

    def test_a_service_that_is_away_and_one_that_is_not_ready(self):
        sid = self.store.create("x")
        self.flow.begin(self.client)
        with mock.patch.object(self.store, "exists", side_effect=OSError("/var/lib/secret")):
            for _ in range(5):
                self.flow.poll()                                             # "not ready": it is still there
        self.assertNotIn("lost", self.calls)
        self.assertEqual(self.view.lines[-1], ("error", app.CHAT_TEXT["not_ready"]))
        self.flow.poll()
        self.assertEqual((self.view.lines[-1], self.flow.sid), (("", ""), sid))
        self.store.delete(sid)                                               # a conversation that is gone
        self.flow.poll()
        self.assertEqual((self.flow.sid, self.view.empty), (None, True))
        with mock.patch.object(self.client._opener, "open", side_effect=ConnectionRefusedError(111, "at 127.0.0.1")):
            for _ in range(app.CHAT_LOST_AFTER):
                self.flow.refresh()
        self.assertEqual(self.calls.count("lost"), 1)
        self.assertNotIn("127.0.0.1", repr(self.calls))
        self.assertNotIn("/var/lib", repr(self.calls))

    def test_a_step_of_another_program_that_ended_badly_long_ago_does_not_block(self):
        sid = self.store.create("x")
        self.store.add_ask(sid, "deadbeef", "n", {}, "w")
        self.store.set_state(sid, "waiting")
        self.flow.begin(self.client)
        self.assertEqual((self.view.state, self.view.asks_open), (("waiting", False), True))
        self.store._write_meta(sid, dict(self.store.meta(sid), updated=5))
        self.flow.poll()
        self.assertEqual((self.view.state, self.view.asks_open), (("idle", False), False))


# =============================================================================
# 7. The real window on a virtual display
# =============================================================================

DRIVER = r'''
import importlib.util, json, os, sys, time
started = []
WATCHED = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty", "os.spawn",
           "os.startfile", "pty.spawn")
sys.addaudithook(lambda event, args: started.append([event, repr(args)[:200]]) if event in WATCHED else None)
spec = importlib.util.spec_from_file_location("settings_under_test", sys.argv[1])
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
app._import_gtk()
Gtk, Gdk, GLib = app.Gtk, app.Gdk, app.GLib
page, size, action, wait = sys.argv[2], sys.argv[3], sys.argv[4], float(sys.argv[5])
held = {}
first = app.SettingsWindow.__init__
def init(self, *a, **k):
    first(self, *a, **k)
    held["w"] = self
app.SettingsWindow.__init__ = init

def has(w, c):
    return w.get_style_context().has_class(c)

def walk(w, f):
    f(w)
    if isinstance(w, Gtk.Container):
        for c in w.get_children():
            walk(c, f)

def inside(w, *classes):
    p = w.get_parent()
    while p is not None and not any(has(p, c) for c in classes):
        p = p.get_parent()
    return p

def find(kind, cls=None, label=None):
    found = []
    def f(x):
        if isinstance(x, kind) and x.get_mapped() and (cls is None or has(x, cls)) \
                and (label is None or x.get_label() == label):
            found.append(x)
    walk(held["w"].columns[held["w"].page], f)
    return found

def to_remote():
    # Remote control is its own page now (owner changes 2+3).
    held["w"].show_page("remote")

def act():
    w = held["w"]
    if action == "allcopy":
        for b in find(Gtk.Button, "copy"):
            b.clicked()
    elif action.startswith("write:"):
        # the switch wrote its file while the page is shown
        with open(os.environ["SPECTRANOX_OPSEC_INDICATOR"], "w") as fh:
            json.dump({"state": action[6:], "mode": "tor", "checked": int(time.time())}, fh)
    elif action in ("remote", "toggle", "upgrade", "upgradenow"):
        to_remote()
        if action == "toggle":
            w.remote_switch.set_active(not w.remote_switch.get_active())     # what a click on the switch does
        if action == "upgrade":
            find(Gtk.Button, None, app.REMOTE_PAID["button"])[0].clicked()
        if action == "upgradenow":
            GLib.timeout_add(500, lambda: find(Gtk.Button, "chat-upgrade")[0].clicked())
    return False

def probe(tag):
    w = held["w"]
    col = w.columns[w.page]
    out = {"labels": [], "cut": [], "banner": None, "banner_labels": [], "chips": [], "chips_out": [],
           "copy": [], "primary": [], "sections": [], "icons": 0, "switch": None, "buttons": [],
           "chat": [], "entry": None}
    wh = w.win.get_allocated_height()
    def f(x):
        if not x.get_mapped():
            return
        if isinstance(x, Gtk.Label):
            out["labels"].append(x.get_text())
            lay = x.get_layout()
            if lay.is_ellipsized() or lay.get_pixel_size()[0] > x.get_allocated_width() + 1:
                out["cut"].append(x.get_text())
            if has(x, "section"):
                out["sections"].append(x.get_text())
            if inside(x, "proto-banner") is not None:
                out["banner_labels"].append(x.get_text())
        if isinstance(x, Gtk.DrawingArea):
            out["icons"] += 1
        if isinstance(x, Gtk.Switch):
            y = x.translate_coordinates(w.win, 0, 0)[1]
            out["switch"] = {"on": x.get_sensitive(), "active": x.get_active(), "state": x.get_state(),
                             "seen": 0 <= y and y + x.get_allocated_height() <= wh,
                             "write": any(x is ww for ww, _c in w.writes)}
        if isinstance(x, Gtk.Box):
            a = x.get_allocation()
            if has(x, "proto-banner"):
                out["banner"] = {"kinds": [k for k in ("good", "warn", "info", "danger") if has(x, k)],
                                 "bottom": x.translate_coordinates(w.win, 0, 0)[1] + a.height}
            if has(x, "cmd"):
                box = inside(x, "card", "proto-banner")
                pa = box.get_allocation()
                kids = x.get_children()
                out["chips"].append({"text": kids[0].get_text(), "copy": len(kids) > 1,
                                     "selectable": kids[0].get_selectable()})
                if a.x < pa.x or a.x + a.width > pa.x + pa.width - 4:
                    out["chips_out"].append(kids[0].get_text())
        if isinstance(x, Gtk.Entry) and has(x, "chat-entry"):
            y = x.translate_coordinates(w.win, 0, 0)[1]
            out["entry"] = {"on": x.get_sensitive(), "hint": x.get_placeholder_text(),
                            "seen": 0 <= y and y + x.get_allocated_height() <= wh}
        if isinstance(x, Gtk.Button):
            kinds = [c for c in x.get_style_context().list_classes() if c.startswith("chat-")]
            if kinds:
                words = []
                walk(x, lambda y: words.append(y.get_text()) if isinstance(y, Gtk.Label) else None)
                y = x.translate_coordinates(w.win, 0, 0)[1]
                out["chat"].append({"kind": kinds[0], "text": " ".join(words), "on": x.get_sensitive(),
                                    "seen": 0 <= y and y + x.get_allocated_height() <= wh,
                                    "write": any(x is ww for ww, _c in w.writes)})
            if has(x, "copy"):
                words = []
                walk(x, lambda y: words.append(y.get_text()) if isinstance(y, Gtk.Label) else None)
                out["copy"].append({"label": words[0], "on": x.get_sensitive(), "tip": x.get_tooltip_text(),
                                    "write": any(x is ww for ww, _c in w.writes),
                                    "command": inside(x, "cmd").get_children()[0].get_text()})
            elif x.get_label():
                y = x.translate_coordinates(w.win, 0, 0)[1]
                out["buttons"].append({"text": x.get_label(), "on": x.get_sensitive(), "primary": has(x, "primary"),
                                       "seen": 0 <= y and y + x.get_allocated_height() <= wh,
                                       "write": any(x is ww for ww, _c in w.writes)})
    walk(col, f)
    out["page"] = w.page
    out["shown"] = w.stack.get_visible_child_name()
    out["side"] = [r.pid for r in w.sidebar_list.get_children()]
    out["daemon"] = bool((w.snap or {}).get("daemon"))
    out["clipboard"] = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).wait_for_text()
    out["started"] = list(started)
    print(tag + " " + json.dumps(out), flush=True)
    return False

GLib.timeout_add(1800, act)
GLib.timeout_add(2900, probe, "PROBE")
GLib.timeout_add(int(wait * 1000), probe, "LATER")
argv = ["spectranox-settings", "--page", page, "--demo", sys.argv[6], "--quit-after", str(wait + 0.5)]
sys.exit(app.main(argv + (["--size", size] if size else [])))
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
    """The page and the section as GTK really lays them out. Each run is the app itself in its
    demo mode; a hook counts every process the app starts."""
    DISPLAY = os.environ.get("SPECTRANOX_TEST_DISPLAY", ":147")     # groups that run side by side name their own
    runs = {}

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

    def run_app(self, page="cover", cover="", remote="", screen="1366x768", size="", action="", wait=4.4,
                scenario="student", indicator=None, plan=""):
        key = (page, cover, remote, screen, size, action, wait, scenario, json.dumps(indicator), plan)
        if key in self.runs:
            return self.runs[key]
        sock = "/tmp/.X11-unix/X" + self.DISPLAY[1:]
        xvfb = subprocess.Popen(["Xvfb", self.DISPLAY, "-screen", "0", screen + "x24", "-nolisten", "tcp"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(80):
                if os.path.exists(sock):
                    break
                threading.Event().wait(0.1)
            self.assertTrue(os.path.exists(sock), "the virtual display did not start")
            path = os.path.join(self.tmp.name, "opsec-indicator.json")
            if os.path.exists(path):
                os.remove(path)
            if indicator is not None:
                with open(path, "w", encoding="utf-8") as fh:
                    json.dump(indicator, fh)
            env = dict(os.environ, DISPLAY=self.DISPLAY, PYTHONDONTWRITEBYTECODE="1", NO_AT_BRIDGE="1",
                       GDK_BACKEND="x11", SPECTRANOX_COVER_STATE=cover, SPECTRANOX_REMOTE_STATE=remote,
                       SPECTRANOX_REMOTE_PLAN=plan, SPECTRANOX_OPSEC_INDICATOR=path)
            env.pop("SPECTRANOX_SETTINGS_DEMO", None)
            done = subprocess.run([sys.executable, self.driver, str(APP_PATH), page, size, action, str(wait),
                                   scenario], env=env, capture_output=True, text=True, timeout=90)
        finally:
            xvfb.terminate()
            try:
                xvfb.wait(10)
            except subprocess.TimeoutExpired:
                xvfb.kill()
                xvfb.wait(10)
            for _ in range(50):
                if not os.path.exists(sock):
                    break
                threading.Event().wait(0.1)
        lines = done.stdout.splitlines()
        seen = {tag: json.loads(line[len(tag) + 1:]) for line in lines for tag in ("PROBE", "LATER")
                if line.startswith(tag + " ")}
        self.assertEqual(sorted(seen), ["LATER", "PROBE"], done.stdout[-1500:] + done.stderr[-1500:])
        self.assertNotIn("Traceback", done.stderr)
        self.assertNotIn(app.MSG_TERMINAL_PART, done.stderr)
        seen["copied"] = [line[5:] for line in lines if line.startswith("COPY ")]
        seen["opened"] = [line for line in lines if line.startswith("OPEN ")]
        seen["would_start"] = [line[6:] for line in lines if line.startswith("START ")]
        self.runs[key] = seen
        return seen

    # ---- Cover
    def test_each_state_shows_its_banner(self):
        for state in STATES:
            want = app.cover_view(app.read_cover_indicator(forced=state))["banner"]
            seen = self.run_app(cover=state, action="allcopy")["PROBE"]
            self.assertEqual((seen["page"], seen["shown"]), ("cover", "cover"), state)
            self.assertEqual(seen["banner"]["kinds"], [want["kind"]], state)
            said = seen["banner_labels"]
            self.assertEqual(said[:2], [want["title"], want["text"]], state)
            rest = [t for t in said[2:] if t not in ("Copy", "Copied")]
            self.assertEqual(rest, [t for t in (want["caption"], want["command"], want["note"]) if t], state)
            self.assertLess(seen["banner"]["bottom"], 768 * 0.45, state)       # whole on the first screen
        self.assertEqual(self.run_app(cover="stale", action="allcopy")["PROBE"]["banner_labels"][0],
                         "Cover has not been checked lately")
        self.assertEqual(self.run_app(cover="off", action="allcopy")["PROBE"]["banner_labels"][0], "Cover is off")

    def test_every_text_of_the_view_is_on_the_page_and_none_is_cut_off(self):
        for screen in ("1366x768", "1920x1080"):
            for state in STATES:
                seen = self.run_app(cover=state, screen=screen, action="allcopy")["LATER"]
                labels = set(seen["labels"])
                v = app.cover_view(app.read_cover_indicator(forced=state))
                for text in texts_of(v):
                    if text in (v["copy"]["done"], v["copy"]["tooltip"]):
                        continue
                    self.assertIn(text, labels, (screen, state, text))
                self.assertEqual(seen["cut"], [], (screen, state))
                self.assertEqual(seen["chips_out"], [], (screen, state))
                self.assertEqual(seen["sections"], ["What the cover does", "What it means for your work",
                                                    "The commands to type"], (screen, state))
                self.assertGreater(seen["icons"], 12, (screen, state))
                for text in seen["labels"]:
                    assert_plain(text, where=text)

    def test_the_side_list_has_cover_beside_the_emergency_protocols(self):
        side = self.run_app(cover="off", action="allcopy")["PROBE"]["side"]
        self.assertEqual(side[side.index("cover") + 1], "protocols")
        self.assertEqual(side[side.index("cover") - 1], "feedback")   # Feedback is its own page now

    def test_copy_copies_the_exact_command_of_its_own_chip(self):
        seen = self.run_app(cover="covered", action="allcopy")
        first, later = seen["PROBE"], seen["LATER"]
        shown = [c["command"] for c in first["copy"]]
        self.assertEqual(shown, [COMMANDS["off"], COMMANDS["on"], COMMANDS["off"], COMMANDS["status"]])
        self.assertEqual(seen["copied"], shown)
        self.assertEqual(first["clipboard"], COMMANDS["status"])
        self.assertEqual({c["label"] for c in first["copy"]}, {"Copied"})
        self.assertEqual({c["label"] for c in later["copy"]}, {"Copy"})
        self.assertEqual({c["tip"] for c in first["copy"]}, {"Copy this command, then paste it in a terminal"})
        self.assertTrue(all(c["selectable"] and c["copy"] for c in first["chips"]))
        self.assertEqual(len(self.run_app(cover="stale", action="allcopy")["copied"]), 3)    # none in that banner
        self.assertEqual(self.run_app(cover="off", action="allcopy")["copied"][0], COMMANDS["on"])

    def test_the_page_follows_the_file_while_it_is_shown(self):
        """No file: off. The switch writes "covered" while the page is open: within five
        seconds the banner says so, with nothing pressed."""
        seen = self.run_app(action="write:covered", wait=8.6)
        self.assertEqual(seen["PROBE"]["banner_labels"][0], "Cover is off")
        self.assertEqual(seen["LATER"]["banner"]["kinds"], ["good"])
        self.assertEqual(seen["LATER"]["banner_labels"][:2],
                         ["Covered", "Your traffic goes out through Tor, and anything that tries another way is "
                                     "blocked. This was checked less than a minute ago."])
        seen = self.run_app(action="write:exposed", wait=8.6,
                            indicator={"state": "locked", "mode": "vpn", "checked": 1})
        self.assertEqual(seen["PROBE"]["banner_labels"][0], "Cover has not been checked lately")   # an old file
        self.assertEqual(seen["LATER"]["banner_labels"][0], "Cover is off")

    def test_the_page_works_without_the_settings_service(self):
        seen = self.run_app(cover="locked", action="allcopy", scenario="nodaemon")
        first = seen["PROBE"]
        self.assertFalse(first["daemon"])
        self.assertEqual(first["banner"]["kinds"], ["warn"])
        self.assertEqual(len(first["copy"]), 4)
        for b in first["copy"]:
            self.assertTrue(b["on"], b)
            self.assertFalse(b["write"], b)
        self.assertEqual(len(seen["copied"]), 4)

    def test_no_process_is_ever_started_by_the_cover_page(self):
        runs = [self.run_app(cover=state, action="allcopy") for state in STATES]
        runs += [self.run_app(action="write:covered", wait=8.6),
                 self.run_app(cover="locked", action="allcopy", scenario="nodaemon")]
        for seen in runs:
            self.assertEqual(seen["LATER"]["started"], [])
            self.assertEqual((seen["opened"], seen["would_start"]), ([], []))
            self.assertEqual(seen["LATER"]["primary"], [])
            self.assertEqual([b for b in seen["LATER"]["buttons"]], [])        # the page has Copy buttons only

    # ---- Remote control
    def test_the_remote_control_page(self):
        for screen in ("1366x768", "1920x1080"):
            seen = self.run_app(page="remote", remote="off", screen=screen, action="remote",
                                scenario="security")["PROBE"]
            t = app.REMOTE_TEXT
            for text in (t["section"], "Remote control is off."):
                self.assertIn(text, seen["labels"], (screen, text))
            # owner change (2027-01-01): the long description is not on the page any more (it is
            # the switch's own hint and the small print of the phone pop-up)
            for text in (t["switch"], t["about"]):
                self.assertNotIn(text, seen["labels"], (screen, text))
            self.assertIn(t["phone"], seen["labels"], screen)     # the way to a phone, in the title row
            self.assertIs(seen["switch"]["seen"], True, screen)   # the switch is always on screen now
            self.assertEqual((seen["page"], seen["shown"]), ("remote", "remote"), screen)
            self.assertEqual(seen["sections"], [], screen)      # a page of its own, built with a page head
            sw = {k: v for k, v in seen["switch"].items() if k != "seen"}
            self.assertEqual(sw, {"on": True, "active": False, "state": False, "write": False}, screen)
            # no "Open the AI Chat page" button: the chat is a screen in the page itself
            self.assertEqual([b for b in seen["buttons"] if b["text"] == "Open the AI Chat page"], [], screen)
            self.working_chat(seen, screen)
            self.assertEqual(seen["cut"], [], screen)
            self.assertLessEqual(len([b for b in seen["buttons"] if b["primary"]]), 1, screen)
            for text in (t["switch"], t["about"], "Remote control is off.", t["section"]):
                assert_plain(text, where=text)
            # a plan that includes it: no tag, no line about plans, no button to the plans
            self.assertNotIn(app.REMOTE_PAID["tag"], seen["labels"], screen)
            self.assertEqual([b for b in seen["buttons"] if b["text"] == app.REMOTE_PAID["button"]], [], screen)
            for code in app.REMOTE_PLAN_CODES:
                self.assertNotIn(app.REMOTE_PAID[code], seen["labels"], (screen, code))

    def test_the_switch_turns_remote_control_on(self):
        seen = self.run_app(page="remote", remote="off", action="toggle", scenario="security")
        self.assertEqual(seen["PROBE"]["switch"]["active"], True)
        self.assertEqual(seen["PROBE"]["switch"]["state"], True)
        self.assertIn("Remote control is on. It is connecting.", seen["PROBE"]["labels"])
        self.assertNotIn("Remote control is off.", seen["PROBE"]["labels"])
        back = self.run_app(page="remote", remote="on", action="toggle", scenario="security")["PROBE"]
        self.assertEqual((back["switch"]["active"], back["switch"]["state"]), (False, False))
        self.assertIn("Remote control is off.", back["labels"])

    def test_a_license_without_remote_control_keeps_the_switch_off_and_says_why(self):
        """Switched off for a paid license: the section is locked with the library's sentence."""
        seen = self.run_app(page="remote", remote="license", action="toggle", scenario="security")
        first = seen["PROBE"]
        self.assertEqual((first["switch"]["active"], first["switch"]["state"], first["switch"]["on"]),
                         (False, False, False))
        self.assertIn("Remote control is switched off for this license. Contact support.", first["labels"])
        self.assertNotIn("Your license does not include remote control.", first["labels"])
        # the plan has it already: no "Paid feature" tag and no button to the plans
        self.assertNotIn(app.REMOTE_PAID["tag"], first["labels"])
        self.assertEqual([b for b in first["buttons"] if b["text"] == app.REMOTE_PAID["button"]], [])
        self.example_chat(first, "license", {"text": app.REMOTE_PAID["license"], "tag": False, "upgrade": False})
        self.assertEqual(seen["would_start"], [])

    def test_without_the_library_the_switch_is_inactive(self):
        for scenario in ("student", "nodaemon"):
            seen = self.run_app(page="remote", remote="unavailable", action="remote", scenario=scenario)["PROBE"]
            self.assertEqual((seen["switch"]["on"], seen["switch"]["active"]), (False, False), scenario)
            self.assertIn("Remote control is not available on this computer right now.", seen["labels"], scenario)
        # The settings service being away does not switch the section off: it has its own library.
        seen = self.run_app(page="remote", remote="connecting", action="remote", scenario="nodaemon",
                            plan="included")["PROBE"]
        self.assertEqual((seen["switch"]["on"], seen["switch"]["active"]), (True, True))
        self.assertIn("Remote control is on. It is connecting.", seen["labels"])

    def working_chat(self, seen, where):
        """The stand-in conversation of a license with remote control, in the page itself."""
        c = app.CHAT_TEXT
        for text in ("Is my disk nearly full?", c["ai"], c["allow_this"], "sudo apt update", c["waiting"],
                     c["is_waiting"], c["recent"], "Check my network"):
            self.assertIn(text, seen["labels"], (where, text))
        self.assertNotIn(app.CHAT_EXAMPLE["up_title"], seen["labels"], where)
        self.assertEqual(seen["entry"], {"on": True, "hint": c["ask_here"], "seen": True}, where)
        got = {b["kind"]: b for b in seen["chat"]}
        self.assertEqual(set(got), {"chat-new", "chat-conv", "chat-allow", "chat-deny", "chat-stop"}, where)
        for b in seen["chat"]:
            self.assertEqual((b["on"], b["seen"], b["write"]), (True, True, False), (where, b))

    def example_chat(self, seen, where, rv):
        """What a license without remote control sees: the example, the way to the plans, and a
        message bar that is there and switched off, all without scrolling."""
        x = app.CHAT_EXAMPLE
        for text in (x["mark"], x["title"], x["badge"], x["user"], x["ai"], x["scan"], x["percent"], x["checks"],
                     x["count"], app.CHAT_TEXT["off"]) + tuple(w for f in x["findings"] for w in f[1:]):
            self.assertIn(text, seen["labels"], (where, text))
        self.assertEqual(x["up_title"] in seen["labels"], rv["tag"], where)
        self.assertEqual(x["up_text"] in seen["labels"], rv["tag"], where)
        self.assertGreaterEqual(seen["labels"].count(rv["text"]), 1 if rv["tag"] else 2, where)
        self.assertEqual(seen["entry"], {"on": False, "hint": app.CHAT_TEXT["ask_here"], "seen": True}, where)
        up = [b for b in seen["chat"] if b["kind"] == "chat-upgrade"]
        self.assertEqual([(b["text"], b["on"], b["seen"], b["write"]) for b in up],
                         [(x["up_button"], True, True, False)] if rv["upgrade"] else [], where)
        # nothing that would do nothing: the only other button is the send button, switched off
        self.assertEqual([(b["kind"], b["on"]) for b in seen["chat"] if b["kind"] != "chat-upgrade"],
                         [("chat-send", False)], where)

    def test_the_chat_is_in_the_page_and_no_browser_is_launched(self):
        for action in ("remote", "toggle"):
            seen = self.run_app(page="remote", remote="off", action=action, scenario="security")
            self.working_chat(seen["PROBE"], action)
            self.assertEqual([b for b in seen["PROBE"]["buttons"]
                              if b["text"] == "Open the AI Chat page"], [], action)
            self.assertEqual(seen["LATER"]["started"], [], action)           # the stand-in starts nothing at all
            self.assertEqual((seen["opened"], seen["would_start"]), ([], []), action)

    # ---- Remote control is for the paid plans
    def locked_section(self, seen, screen, line, tag):
        t, paid = app.REMOTE_TEXT, app.REMOTE_PAID
        self.assertEqual((seen["page"], seen["shown"]), ("remote", "remote"), screen)
        self.assertIn(t["section"], seen["labels"], screen)                  # the page head
        self.assertIn(line, seen["labels"], (screen, line))                  # shown, not hidden
        # owner change (2027-01-01): no description on the page; the switch is in the title row
        for text in (t["switch"], t["about"], t["phone"]):                   # and no phone to connect
            self.assertNotIn(text, seen["labels"], (screen, text))
        self.assertIs(seen["switch"]["seen"], True, screen)
        self.assertEqual(paid["tag"] in seen["labels"], tag, screen)
        sw = {k: v for k, v in seen["switch"].items() if k != "seen"}
        self.assertEqual(sw, {"on": False, "active": False, "state": False, "write": False}, screen)
        self.assertEqual([b for b in seen["buttons"] if b["text"] == "Open the AI Chat page"], [], screen)
        self.example_chat(seen, screen, {"text": line, "tag": tag, "upgrade": True})
        up = [b for b in seen["buttons"] if b["text"] == paid["button"]]
        self.assertEqual(len(up), 1, screen)
        self.assertEqual((up[0]["on"], up[0]["primary"], up[0]["write"]), (True, False, False), screen)
        self.assertEqual(seen["cut"], [], screen)
        self.assertLessEqual(len([b for b in seen["buttons"] if b["primary"]]), 1, screen)
        for said in ("Remote control is off.", "Remote control is on. It is connecting.",
                     "Remote control is on and connected."):
            self.assertNotIn(said, seen["labels"], (screen, said))

    def test_the_free_plan_sees_the_section_switched_off_with_the_way_to_the_plans(self):
        for screen in ("1366x768", "1920x1080"):
            for scenario in ("student", "unlicensed"):
                seen = self.run_app(page="remote", remote="off", screen=screen, action="remote",
                                    scenario=scenario)["PROBE"]
                self.locked_section(seen, (screen, scenario), app.REMOTE_PAID["plan"], tag=True)
        # whatever the stand-in says the link does: a plan without it never shows it as on
        seen = self.run_app(page="remote", remote="on", action="remote", scenario="student")["PROBE"]
        self.locked_section(seen, "on", app.REMOTE_PAID["plan"], tag=True)

    def test_a_license_that_ended_says_so_and_is_switched_off_too(self):
        for scenario in ("expired", "suspended"):
            seen = self.run_app(page="remote", remote="off", action="remote", scenario=scenario)["PROBE"]
            self.locked_section(seen, scenario, app.REMOTE_PAID["ended"], tag=False)

    def test_a_locked_plan_sees_the_example_and_nothing_is_started(self):
        """A free or ended plan sees the example of a scan with the way to upgrade. The switch (real
        remote control) stays off, no service runs and no browser is launched."""
        for scenario in ("student", "unlicensed", "expired"):
            seen = self.run_app(page="remote", remote="off", action="remote", scenario=scenario)
            plan = app.demo_remote_plan(scenario)
            self.example_chat(seen["PROBE"], scenario, app.remote_view(app.DemoRemote("off", plan).status()))
            self.assertEqual(seen["would_start"], [], scenario)                  # no browser launched
            self.assertEqual(seen["LATER"]["started"], [], scenario)             # no process at all
            self.assertEqual(seen["PROBE"]["switch"]["active"], False, scenario)  # remote control itself stays off

    def test_upgrade_now_opens_the_plans_page(self):
        for scenario in ("student", "expired"):
            seen = self.run_app(page="remote", remote="off", action="upgradenow", scenario=scenario, wait=6.0)
            later = seen["LATER"]
            self.assertEqual((later["page"], later["shown"]), ("plans", "plans"), scenario)
            self.assertIn(app.PLANS_HEADING, later["labels"], scenario)
            self.assertEqual((later["started"], seen["opened"], seen["would_start"]), ([], [], []), scenario)

    def test_the_paid_plans_see_the_section_as_before(self):
        for scenario in ("security", "enterprise"):
            seen = self.run_app(page="remote", remote="off", action="remote", scenario=scenario)["PROBE"]
            self.assertEqual(seen["switch"]["on"], True, scenario)
            self.assertNotIn(app.REMOTE_PAID["tag"], seen["labels"], scenario)
            self.assertIn("Remote control is off.", seen["labels"], scenario)
            self.working_chat(seen, scenario)
            self.assertEqual([b for b in seen["buttons"] if b["text"] == "Open the AI Chat page"], [], scenario)
            self.assertEqual([b for b in seen["buttons"] if b["text"] == app.REMOTE_PAID["button"]], [], scenario)

    def test_see_plans_and_upgrade_goes_to_the_plans_page(self):
        seen = self.run_app(page="remote", remote="off", action="upgrade", scenario="student", wait=6.0)
        later = seen["LATER"]
        self.assertEqual((later["page"], later["shown"]), ("plans", "plans"))
        self.assertIn(app.PLANS_HEADING, later["labels"])
        self.assertEqual((later["started"], seen["opened"], seen["would_start"]), ([], [], []))

    def test_a_switch_that_is_moved_anyway_stays_off_and_nothing_is_started(self):
        seen = self.run_app(page="remote", remote="off", action="toggle", scenario="student")
        for probe in (seen["PROBE"], seen["LATER"]):
            self.assertEqual((probe["switch"]["active"], probe["switch"]["state"], probe["switch"]["on"]),
                             (False, False, False))
            self.assertIn(app.REMOTE_PAID["plan"], probe["labels"])
        self.assertEqual((seen["LATER"]["started"], seen["would_start"]), ([], []))


# The chat as the window really draws it, with a real service process: this script is started in
# place of spectranox-chat. The server, the store and the approvals are the real ones; only the AI
# is a stand-in.
SERVICE = r'''
import importlib.util, sys
spec = importlib.util.spec_from_file_location("page", sys.argv[1])
page = importlib.util.module_from_spec(spec)
sys.modules["page"] = page
spec.loader.exec_module(page)
def turn(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
    words = "Plain <b>&amp; words</b> of the AI."
    if "disk" in user_text:
        emit({"t": "tool", "name": "disk_space", "args": {"folder": "/home"}, "text": "<i>41 GB</i> & more"})
        emit({"t": "note", "text": "A <u>note</u> &"})
        ok = confirm_fn("run_command", {"command": "echo '<b>&'"}, "It needs <a>your</a> yes &")
        words = "The step was run." if ok else "The step was not run."
    return list(history) + [{"role": "assistant", "content": words}]
store = page._chat_store_mod().ChatStore(sys.argv[2])
httpd, url = page.make_chat_server(store, page.ChatRunner(store, turn_fn=turn, detect_fn=lambda: (None, None)), port=0)
print(f"Spectranox AI page: {url}")
httpd.serve_forever()
'''

CHAT_DRIVER = r'''
import importlib.util, json, os, subprocess, sys, time
spec = importlib.util.spec_from_file_location("settings_under_test", sys.argv[1])
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
app._import_gtk()
Gtk, GLib = app.Gtk, app.GLib
held, asked, out = {}, [], {}
command = [sys.executable, "-B", sys.argv[2], sys.argv[3], sys.argv[4]]
pictures = sys.argv[5]
app.chat_server_command = lambda: list(command)
real_ask = app.ChatClient._ask
app.ChatClient._ask = lambda self, method, path, body=None: (asked.append([method, path]), real_ask(self, method, path, body))[1]
first = app.SettingsWindow.__init__
def init(self, *a, **k):
    first(self, *a, **k)
    held["w"] = self
app.SettingsWindow.__init__ = init

def walk(w, f):
    f(w)
    if isinstance(w, Gtk.Container):
        for c in w.get_children():
            walk(c, f)

def labels():
    found = []
    walk(held["w"].chat_embed, lambda x: found.append(x) if isinstance(x, Gtk.Label) and x.get_mapped() else None)
    return found

def texts():
    return [x.get_text() for x in labels()]

def buttons(cls):
    found = []
    walk(held["w"].chat_embed, lambda x: found.append(x) if isinstance(x, Gtk.Button) and x.get_mapped()
         and x.get_style_context().has_class(cls) else None)
    return found

def cut():
    bad = []
    for x in labels():
        if x.get_ellipsize() == app.Pango.EllipsizeMode.NONE \
                and x.get_layout().get_pixel_size()[0] > x.get_allocated_width() + 1:
            bad.append(x.get_text())
    return bad

def picture(name):
    if pictures:
        subprocess.run(["import", "-window", "root", os.path.join(pictures, name + ".png")])

def pause(seconds):
    end = time.monotonic() + seconds
    return lambda: time.monotonic() >= end

def say(text):
    entry = held["w"].chat_panel.entry
    entry.set_text(text)
    entry.emit("activate")                      # what Enter does

def steps():
    w, c = held["w"], app.CHAT_TEXT
    w.demo = None                               # from here on the real chat, with the service above
    w.show_page("remote")
    yield "opened", lambda: w._chat_mode == "chat" and c["none"] in texts()
    proc = w._chat_proc
    out["empty"] = texts()
    picture("live-empty")
    say("Is my disk nearly full? <b>&")
    yield "asked", lambda: buttons("chat-allow") and c["waiting"] in texts()
    yield "settled", pause(0.6)
    out["ask"], out["ask_cut"] = texts(), cut()
    out["markup"] = [x.get_text() for x in labels() if x.get_use_markup()]
    out["ask_buttons"] = [len(buttons(k)) for k in ("chat-allow", "chat-deny", "chat-stop", "chat-send")]
    adj = w.chat_panel.scroll.get_vadjustment()
    out["at_the_end"] = adj.get_value() >= adj.get_upper() - adj.get_page_size() - 2
    picture("live-ask")
    buttons("chat-allow")[0].clicked()
    yield "allowed", lambda: "The step was run." in texts() and c["ready"] in texts()
    out["allowed"] = texts()
    w.chat_panel.entry.set_text("Check the disk again")
    buttons("chat-send")[0].clicked()
    yield "asked again", lambda: buttons("chat-deny")
    buttons("chat-deny")[0].clicked()
    yield "denied", lambda: "The step was not run." in texts() and c["ready"] in texts()
    out["denied"] = texts()
    buttons("chat-new")[0].clicked()
    say("hello " + "a-very-long-word-without-an-end" * 12 + "\u202e")
    yield "answered", lambda: "Plain <b>&amp; words</b> of the AI." in texts() and len(buttons("chat-conv")) == 2 \
        and c["ready"] in texts()
    yield "settled", pause(0.6)
    out["hello"], out["hello_cut"] = texts(), cut()
    out["wide"] = w.chat_embed.get_allocated_width() <= w.columns["remote"].get_allocated_width()
    picture("live-long-word")
    # by its name: two conversations changed in the same second may stand in either order
    [b for b in buttons("chat-conv") if "disk" in b.get_child().get_children()[1].get_text()][0].clicked()
    yield "the first one is open again", lambda: "The step was not run." in texts()
    w.show_page("ai")
    yield "left", pause(1.6)
    before = len(asked)
    yield "away", pause(2.4)
    out["asked_while_away"] = len(asked) - before
    out["alive_while_away"] = proc.poll() is None
    w.show_page("remote")
    yield "back", lambda: len(asked) >= before + 4
    w.remote.plan = "plan"                      # the license no longer has it
    w._load_remote()
    yield "example", lambda: app.CHAT_EXAMPLE["up_title"] in texts()
    out["ended_with_the_license"] = proc.poll() is not None
    before = len(asked)
    yield "nothing is asked", pause(1.5)
    out["asked_by_the_example"] = len(asked) - before
    w.remote.plan = ""
    w._load_remote()
    yield "chat again", lambda: w._chat_mode == "chat" and len(buttons("chat-conv")) == 2
    w._chat_proc.kill()                         # the service dies
    yield "lost", lambda: app.REMOTE_TEXT["embed_fail"] in texts()
    out["lost"] = texts()
    picture("live-lost")
    again = []
    walk(w.chat_embed, lambda x: again.append(x) if isinstance(x, Gtk.Button) else None)
    again[0].clicked()
    yield "tried again", lambda: w._chat_mode == "chat" and len(buttons("chat-conv")) == 2
    last = w._chat_proc
    w.win.destroy()
    out["ended_with_the_window"] = last.poll() is not None
    out["done"] = True

def drive():
    run, state = steps(), {"check": None, "name": "", "until": 0}
    def go():
        try:
            if state["check"] is not None and not state["check"]():
                if time.monotonic() < state["until"]:
                    return True
                raise RuntimeError("never: " + state["name"])
            state["name"], state["check"] = next(run)
            state["until"] = time.monotonic() + 20
            return True
        except StopIteration:
            pass
        except Exception as exc:
            out["trouble"] = repr(exc)
            if held["w"]._chat_mode != "closed":
                out["texts"] = texts()
        print("CHAT " + json.dumps(out), flush=True)
        held["w"]._stop_chat_server()
        os._exit(0)
    GLib.timeout_add(40, go)
    return False

GLib.timeout_add(1200, drive)
sys.exit(app.main(["spectranox-settings", "--page", "ai", "--demo", "security"]))
'''


@unittest.skipUnless(_display_tools(), "no virtual display or no GTK here")
class TheRealChat(unittest.TestCase):
    """The working chat in the real window, with a real service process behind it. One run, looked
    at by several tests. SPECTRANOX_CHAT_PICTURES names a folder for pictures of it."""
    DISPLAY = os.environ.get("SPECTRANOX_TEST_DISPLAY", ":148")
    seen = None

    @classmethod
    def setUpClass(cls):
        sock = "/tmp/.X11-unix/X" + cls.DISPLAY[1:]
        if os.path.exists(sock):
            raise unittest.SkipTest("the display of this test is in use")
        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for name, text in (("driver.py", CHAT_DRIVER), ("service.py", SERVICE)):
                files[name] = os.path.join(tmp, name)
                with open(files[name], "w", encoding="utf-8", newline="\n") as fh:
                    fh.write(text)
            xvfb = subprocess.Popen(["Xvfb", cls.DISPLAY, "-screen", "0", "1366x768x24", "-nolisten", "tcp"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                for _ in range(80):
                    if os.path.exists(sock):
                        break
                    threading.Event().wait(0.1)
                env = dict(os.environ, DISPLAY=cls.DISPLAY, PYTHONDONTWRITEBYTECODE="1", NO_AT_BRIDGE="1",
                           GDK_BACKEND="x11", SPECTRANOX_REMOTE_STATE="on", SPECTRANOX_REMOTE_PLAN="included")
                done = subprocess.run([sys.executable, files["driver.py"], str(APP_PATH), files["service.py"],
                                       str(HERE / "spectranox-chat.py"), os.path.join(tmp, "chat"),
                                       os.environ.get("SPECTRANOX_CHAT_PICTURES", "")],
                                      env=env, capture_output=True, text=True, timeout=150)
            finally:
                xvfb.terminate()
                xvfb.wait(10)
        lines = [line[5:] for line in done.stdout.splitlines() if line.startswith("CHAT ")]
        cls.seen = json.loads(lines[0]) if lines else {"trouble": done.stdout[-1500:] + done.stderr[-1500:]}
        cls.stderr = done.stderr

    def setUp(self):
        self.assertNotIn("trouble", self.seen, self.seen)
        self.assertNotIn("Traceback", self.stderr)
        self.assertNotIn(app.MSG_TERMINAL_PART, self.stderr)
        self.assertTrue(self.seen["done"])

    def test_it_opens_empty_with_one_plain_line(self):
        for text in (app.CHAT_TEXT["empty"], app.CHAT_TEXT["new"], app.CHAT_TEXT["connected"]):
            self.assertIn(text, self.seen["empty"])

    def test_each_kind_of_message_is_drawn_and_its_text_is_shown_as_it_is(self):
        for text in ("Is my disk nearly full? <b>&",                                      # user
                     "disk_space", '{"folder": "/home"}', "<i>41 GB</i> & more",          # tool
                     "A <u>note</u> &",                                                   # note
                     app.CHAT_TEXT["allow_this"], "run_command", '{"command": "echo \'<b>&\'"}',
                     "It needs <a>your</a> yes &"):                                       # ask
            self.assertIn(text, self.seen["ask"])
        self.assertIn("Plain <b>&amp; words</b> of the AI.", self.seen["hello"])          # ai
        self.assertEqual((self.seen["markup"], self.seen["ask_cut"], self.seen["at_the_end"]), ([], [], True))

    def test_allow_and_deny(self):
        self.assertEqual(self.seen["ask_buttons"], [1, 1, 1, 0])               # Allow, Deny and Stop; no Send meanwhile
        self.assertIn(app.CHAT_TEXT["allowed"], self.seen["allowed"])
        self.assertIn(app.CHAT_TEXT["denied"], self.seen["denied"])
        self.assertIn(app.CHAT_TEXT["allowed"], self.seen["denied"])           # the first answer still stands
        self.assertNotIn(app.CHAT_TEXT["not_run"], self.seen["denied"])

    def test_a_long_word_does_not_widen_the_page(self):
        self.assertEqual((self.seen["hello_cut"], self.seen["wide"]), ([], True))
        self.assertNotIn("\u202e", "".join(self.seen["hello"]))

    def test_nothing_is_read_while_another_page_is_shown(self):
        self.assertEqual((self.seen["asked_while_away"], self.seen["alive_while_away"]), (0, True))

    def test_the_service_ends_with_the_license_and_with_the_window(self):
        self.assertIs(self.seen["ended_with_the_license"], True)
        self.assertEqual(self.seen["asked_by_the_example"], 0)
        self.assertIs(self.seen["ended_with_the_window"], True)

    def test_a_service_that_dies_gives_the_plain_line_and_a_way_to_try_again(self):
        self.assertEqual(self.seen["lost"], [app.REMOTE_TEXT["embed_fail"], app.CHAT_TEXT["again"]])


if __name__ == "__main__":
    unittest.main(verbosity=2)
