#!/usr/bin/env python3
"""The Emergency protocols page of the Settings app (live-build/home-ui/spectranox-settings.py).

The owner's request (24 December 2026): the page about lockdown and doomsday is designed, with
icons and content that belong to it, not plain text. The page explains and shows the state. It
never starts a protocol: a command is shown and can be copied to the clipboard, nothing more.

What is tested here:
1. the banner of each of the four states (colour class, icon, title, text, command, link);
2. every fact of the page before the redesign is still on it;
3. the texts are the design brief's, word for word, and the page holds no other sentence;
4. every text is plain (docs/ERROR-MESSAGES.md);
5. the six commands: written once, and each one is read by the real command's own parser
   (parsing only: nothing is run, here or anywhere in this file);
6. Copy hands exactly the command to the clipboard and nothing else is accepted;
7. the page's code starts no process;
8. every icon can be drawn, and a missing icon falls back to one the window always had;
9. the rule for cards side by side, and the style rules;
10. the real window on a virtual display, when one can be started: each state's banner, the
    two cards, no text cut off, a click on Copy, a click on the link, a window without the
    settings service, a narrow window, and that no process was started at any point.

NEVER run a real lockdown or doomsday for these tests. The states are shown through
SPECTRANOX_PROTO_STATE.
"""
import ast
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from plain_text_checks import assert_plain                                        # noqa: E402

# A scratch copy can be tested by naming it here (used to show that a test fails when a fix is undone).
APP_PATH = Path(os.environ.get("SPECTRANOX_SETTINGS_APP_FILE")
                or HERE / ".." / "live-build" / "home-ui" / "spectranox-settings.py")
COMMAND_PATH = HERE / "spectranox-protocol.py"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load("spectranox_settings_protocols", APP_PATH)
STATES = ("normal", "locked", "carried", "armed")

# The texts of the design brief (reports/doomsday-screens-2026-12-24/settings-page-texts.json,
# copied here because the report folder is not part of the OS), with one change of 24 December
# 2026: where the brief said "permanent" or "until its owner recovers it with the recovery code"
# without a condition, the sentence is now true in every case the command knows (class
# TrueInEveryCaseTheCommandKnows below). The banners got a "note", the Doomsday card "undo_lines".
BRIEF = json.loads(r'''
{
  "_note": "Exact texts of the new Emergency protocols page (Settings app). The brief settings-page-brief.md says where each one goes. Keys ending in _cmd are commands the page shows and copies; the page never runs them.",
  "commands": {
    "lockdown_start": "sudo protocol lockdown",
    "lockdown_plan": "sudo protocol lockdown --dry-run",
    "lockdown_stop": "sudo protocol lockdown stop",
    "doomsday_start": "sudo protocol doomsday",
    "doomsday_plan": "sudo protocol doomsday --dry-run",
    "doomsday_stop": "sudo protocol doomsday stop"
  },
  "boot_word": "spectranox-noactivate",
  "copy_button": "Copy",
  "copy_button_done": "Copied",
  "copy_tooltip": "Copy this command, then paste it in the root terminal",
  "head": {
    "title": "Emergency protocols",
    "desc": "Two emergency switches on this computer that cut it off from every network: wired, wireless and everything between. You run them yourself from a root terminal. This page explains them and never starts one."
  },
  "banner": {
    "normal": {
      "title": "Normal",
      "text": "No lockdown is in force. Networking is under the usual control.",
      "caption": "",
      "cmd": "",
      "note": "",
      "link": ""
    },
    "locked": {
      "title": "Lockdown active",
      "text": "All networks and ports are down.",
      "caption": "To bring them back, run this in the root terminal:",
      "cmd": "sudo protocol lockdown stop",
      "note": "",
      "link": ""
    },
    "carried": {
      "title": "Lockdown interrupted by a restart",
      "text": "A lockdown was in force when this computer was last shut down. The start-up clears it by itself.",
      "caption": "If the network is still off, run this in the root terminal:",
      "cmd": "sudo protocol lockdown stop",
      "note": "",
      "link": ""
    },
    "armed": {
      "title": "Doomsday armed",
      "text": "This computer is under the doomsday lockdown. It is cut off from every network until its owner recovers it. If this system was started from a USB stick that keeps no changes (a live USB without persistence), a restart ends the lock.",
      "caption": "To recover with the recovery code, run this in the root terminal:",
      "cmd": "sudo protocol doomsday stop",
      "note": "If recovery was switched off when doomsday was started, there is no recovery code and this command refuses. On an installed system only reinstalling it then brings the network back.",
      "link": "See the recovery steps"
    }
  },
  "section_protocols": "The two protocols",
  "block_titles": {
    "off": "What it switches off",
    "stays": "What stays",
    "start": "How to start",
    "undo": "How to undo"
  },
  "step_open_terminal": "Open the root terminal: Applications menu, then System, then Spectranox Root Terminal.",
  "step_run": "Run this command:",
  "plan_caption": "To see the plan first, changing nothing:",
  "lockdown": {
    "tag": "Reversible",
    "title": "Lockdown",
    "promise": "Use it when you want this computer off every network right now, and back on later.",
    "off": [
      ["wifi", "Wi-Fi", "Airplane mode is turned on and every radio is blocked."],
      ["bluetooth", "Bluetooth", "Blocked with the other radios."],
      ["mobile", "Mobile data", "Blocked with the other radios."],
      ["wired", "Wired network", "Every network link is brought down."],
      ["wall", "All traffic and ports", "Everything is dropped except this computer talking to itself. Nothing goes in or out."]
    ],
    "stays": [
      ["files", "Your files", "Nothing is deleted."],
      ["screen", "This session", "Your desktop and the programs you have open keep running, without a network."]
    ],
    "start_step_3": "It says what it is about to do and asks \"Proceed?\". Answer y to go on. Any other answer cancels.",
    "undo_caption": "Run this in the root terminal:",
    "undo_lines": [
      "It puts back exactly what was on before. It never switches on something that was off.",
      "A restart clears the lockdown by itself.",
      "Networks of containers, virtual machines and VPNs may need a restart of their own service."
    ]
  },
  "doomsday": {
    "tag": "Made to last",
    "title": "Doomsday",
    "promise": "Use it when this computer must not go online again until its owner recovers it.",
    "off_strip_title": "Everything lockdown switches off",
    "off_strip_text": "Wi-Fi, Bluetooth, mobile data, the wired network, all traffic and ports. Here they stay off: no simple command brings them back.",
    "off": [
      ["driver", "Network drivers", "Unloaded, blocked, and their files deleted. On a system installed to disk the start-up image is rebuilt too, so they cannot load early either."],
      ["ai", "Network and local AI services", "Held off, so they cannot be started."],
      ["key", "The license of this computer", "Deactivated."],
      ["restart", "After a restart, on an installed system", "It stays cut off, even if a new network card is fitted later."]
    ],
    "stays": [
      ["files", "Your files", "Only the network driver files are deleted, and a copy of them is kept for recovery."],
      ["screen", "This session, until you restart", "On an installed system the computer then stops at the activation screen, with no network to pass it and no login."]
    ],
    "live_title": "On a live USB without persistence",
    "live_text": "There, nothing written to the system survives a restart, so doomsday holds only until the next restart. On an installed system it is permanent. The command says which case applies before you confirm.",
    "start_step_3": "Read what it is about to do, then type DOOMSDAY to confirm. Anything else cancels.",
    "start_step_4": "With recovery on, it shows your recovery code, only this once. Write it down on paper, then type the last 4 characters of the code to show that you have it. Nothing is changed before that. With recovery switched off, no code is shown and it starts at once.",
    "undo_caption": "Only its owner can undo it, with the recovery code. Run this in the root terminal:",
    "undo_lines": [
      "If recovery is switched off on this computer there is no recovery code. The command then refuses, and on an installed system only reinstalling it brings the network back.",
      "On a live USB without persistence a restart ends it, with or without the code."
    ],
    "undo_link": "See the recovery steps"
  },
  "recovery": {
    "section": "Recovering from doomsday",
    "code_title": "Your recovery code",
    "code_text": "With recovery on, it is shown once, when you start doomsday, and it is not kept anywhere in readable form. Write it down on paper and keep the paper safe. On an installed system there is no supported way back without the code (or the vendor master code).",
    "before_title": "Before a restart",
    "before_text": "Run this in the root terminal. It asks for the recovery code.",
    "after_title": "After a restart",
    "after_text": "Doomsday also deactivates the license. On an installed system the computer then stops at the activation screen after a restart, with no network to pass it and no login. To get back in:",
    "after_steps": [
      "At the boot menu press e, add this word to the end of the line that starts with 'linux', and start with Ctrl+X:",
      "Open the Spectranox Root Terminal.",
      "Run this command. It asks for the recovery code:",
      "Restart once more."
    ],
    "after_note": "Write these four steps down with your recovery code: on an installed system you cannot open this page after a restart. The command shows them too, when doomsday is armed.",
    "back_title": "What recovery brings back",
    "back_text": "The drivers, the services, local AI and the license, and what was on before. If recovery is interrupted, run the command again.",
    "live_title": "On a live USB without persistence",
    "live_text": "A restart starts the system fresh, so the lock ends there and nothing has to be recovered."
  },
  "good": {
    "section": "Good to know",
    "who_title": "Who can run them",
    "who_text": "Only an administrator (root / sudo). Doomsday also asks you to type DOOMSDAY to confirm.",
    "plan_title": "See the plan first",
    "plan_text": "Add --dry-run to any command to print exactly what it would do, changing nothing.",
    "oneway_title": "If recovery is switched off on this computer",
    "oneway_text": "Then doomsday is one-way: no recovery code is shown, and on an installed system only reinstalling it brings the network back. The command says so before you confirm.",
    "limits_heading": "What they do not protect against",
    "limits": [
      ["A driver built into the kernel", "A network driver compiled into the kernel cannot be deleted or blocked. The interface is still brought down and the firewall still drops its traffic, so it cannot connect. The driver itself stays."],
      ["Someone with the computer in hand", "A person who can start another operating system from a USB stick and open this disk can undo a doomsday lock. Full-disk encryption and Secure Boot are what stop that. These protocols do not replace them."],
      ["Raw frames on a link forced back up", "The firewall filters IP traffic. A tool that writes raw packets straight onto a link that someone forced back up is not filtered. That is why the links themselves are taken down and kept down."]
    ]
  }
}
''')

COMMANDS = {
    "lockdown_start": "sudo protocol lockdown",
    "lockdown_plan": "sudo protocol lockdown --dry-run",
    "lockdown_stop": "sudo protocol lockdown stop",
    "doomsday_start": "sudo protocol doomsday",
    "doomsday_plan": "sudo protocol doomsday --dry-run",
    "doomsday_stop": "sudo protocol doomsday stop",
}
# The icons the window had before this page.
OLD_ICONS = {"ai", "key", "plans", "updates", "bell", "target", "shield", "info", "download", "cloud", "lock",
             "chevron", "dot", "check", "warning"}
NEW_ICONS = {"wifi", "netoff", "bluetooth", "mobile", "wired", "wall", "driver", "files", "screen", "terminal",
             "paper", "person", "usb", "copy", "restart"}
# Icons added for the excel changes (2026-12-25): the Credits, Remote control and Feedback nav items.
EXCEL_ICONS = {"coin", "globe", "chat"}
# The icons of the chat screen on the Remote control page.
CHAT_ICONS = {"send", "stop", "wave", "pencil"}
# Keys of the view that are not texts a person reads.
NOT_TEXT = {"state", "kind", "icon", "fallback", "id", "tag_kind", "danger"}
# The functions that make up the page.
PAGE_FUNCTIONS = {"protocols_view", "protocol_cards_side_by_side", "_build_protocols", "_render_protocols",
                  "_copy_command", "command_chip", "icon_row", "steps"}


def texts_of(value, key=""):
    """Every text a person reads inside a view (or inside the brief's table)."""
    if key in NOT_TEXT or key == "_note":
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


def icons_of(value):
    """Every (icon, fallback) pair inside a view."""
    if isinstance(value, dict):
        if "icon" in value:
            yield value["icon"], value["fallback"]
        for item in value.values():
            yield from icons_of(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from icons_of(item)


def commands_of(value):
    """Every command a view shows."""
    if isinstance(value, dict):
        for k, item in value.items():
            if k in ("command", "plan_command"):
                if item:
                    yield item
            else:
                yield from commands_of(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from commands_of(item)


def brief_texts():
    """The brief's texts. Its icon names (the first word of each row) are not texts."""
    table = json.loads(json.dumps(BRIEF))
    for card in ("lockdown", "doomsday"):
        for key in ("off", "stays"):
            table[card][key] = [row[1:] for row in table[card][key]]
    return set(texts_of(table))


# =============================================================================
# 1. The banner of each state
# =============================================================================
class TheBannerOfEachState(unittest.TestCase):
    WANT = {
        "normal": ("good", "shield", "check", "Normal",
                   "No lockdown is in force. Networking is under the usual control.", "", "", "", ""),
        "locked": ("warn", "netoff", "warning", "Lockdown active", "All networks and ports are down.",
                   "To bring them back, run this in the root terminal:", "sudo protocol lockdown stop", "", ""),
        "carried": ("info", "restart", "info", "Lockdown interrupted by a restart",
                    "A lockdown was in force when this computer was last shut down. The start-up clears it "
                    "by itself.", "If the network is still off, run this in the root terminal:",
                    "sudo protocol lockdown stop", "", ""),
        "armed": ("danger", "lock", "warning", "Doomsday armed",
                  "This computer is under the doomsday lockdown. It is cut off from every network until its "
                  "owner recovers it. If this system was started from a USB stick that keeps no changes (a live "
                  "USB without persistence), a restart ends the lock.",
                  "To recover with the recovery code, run this in the root terminal:",
                  "sudo protocol doomsday stop",
                  "If recovery was switched off when doomsday was started, there is no recovery code and this "
                  "command refuses. On an installed system only reinstalling it then brings the network back.",
                  "See the recovery steps"),
    }

    def test_each_state_has_its_own_banner(self):
        for state in STATES:
            b = app.protocols_view(state)["banner"]
            got = tuple(b[k] for k in ("kind", "icon", "fallback", "title", "text", "caption", "command", "note",
                                       "link"))
            self.assertEqual(got, self.WANT[state], state)
            self.assertEqual(b["state"], state)

    def test_four_states_four_colours(self):
        kinds = [app.protocols_view(s)["banner"]["kind"] for s in STATES]
        self.assertEqual(kinds, ["good", "warn", "info", "danger"])
        # Red is for doomsday only; the lockdown that can be undone is amber.
        self.assertEqual([s for s in STATES if app.protocols_view(s)["banner"]["kind"] == "danger"], ["armed"])

    def test_normal_offers_nothing_and_only_armed_leads_to_the_recovery_steps(self):
        b = app.protocols_view("normal")["banner"]
        self.assertEqual((b["command"], b["caption"], b["link"]), ("", "", ""))
        self.assertEqual([s for s in STATES if app.protocols_view(s)["banner"]["link"]], ["armed"])

    def test_a_state_that_is_not_known_is_shown_as_normal(self):
        for odd in ("", "garbage", None, "ARMED"):
            self.assertEqual(app.protocols_view(odd)["banner"]["state"], "normal")

    def test_only_the_banner_differs_between_the_states(self):
        rest = []
        for state in STATES:
            view = app.protocols_view(state)
            view.pop("banner")
            rest.append(json.dumps(view, sort_keys=True))
        self.assertEqual(len(set(rest)), 1)

    def test_the_state_comes_from_the_flags(self):
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.multiple(app, PROTO_ARMED=os.path.join(d, "armed"),
                                    PROTO_LOCKED=os.path.join(d, "locked"),
                                    PROTO_CARRIED=os.path.join(d, "carried")), \
                mock.patch.dict(os.environ):
            os.environ.pop("SPECTRANOX_PROTO_STATE", None)
            seen = [app.protocols_view(app._protocol_state())["banner"]["title"]]
            for flag in (app.PROTO_CARRIED, app.PROTO_LOCKED, app.PROTO_ARMED):
                open(flag, "w").close()
                seen.append(app.protocols_view(app._protocol_state())["banner"]["title"])
            self.assertEqual(seen, ["Normal", "Lockdown interrupted by a restart", "Lockdown active",
                                    "Doomsday armed"])


# =============================================================================
# 2. and 3. The facts and the words
# =============================================================================
class WhatThePageSays(unittest.TestCase):
    FACTS = (
        "Airplane mode", "every radio", "network link is brought down", "except this computer talking to itself",
        "Nothing goes in or out", "exactly what was on before", "never switches on something that was off",
        "Nothing is deleted", "restart clears the lockdown by itself",
        "must not go online again until its owner recovers it", "files deleted", "start-up image is rebuilt",
        "local AI", "license", "new network card", "live USB without persistence",
        "holds only until the next restart", "says which case applies before you confirm", "vendor master code",
        "activation screen", "press e", "spectranox-noactivate", "'linux'", "Ctrl+X",
        "asks for the recovery code", "Applications menu", "Spectranox Root Terminal", "--dry-run", "root / sudo",
        "type DOOMSDAY", "built into the kernel", "Full-disk encryption and Secure Boot", "raw packets",
        "last 4 characters", "Restart once more",
        # More of the page before the redesign, and what the command itself says today.
        "wired, wireless and everything between", "off every network right now, and back on later",
        "On an installed system it is permanent", "The interface is still brought down",
        "another operating system from a USB stick", "The firewall filters IP traffic", "one-way",
        "Proceed?", "only this once", "on paper", "containers, virtual machines and VPNs",
        "run the command again", "never starts one",
    )

    def test_every_fact_is_on_the_page(self):
        for state in STATES:
            page = " ".join(texts_of(app.protocols_view(state)))
            for fact in self.FACTS:
                self.assertIn(fact, page, (state, fact))

    def test_the_texts_are_the_briefs_and_there_is_no_other_sentence(self):
        want = brief_texts()
        self.assertGreater(len(want), 95)
        got = set()
        for state in STATES:
            got |= set(texts_of(app.protocols_view(state)))
        self.assertEqual(sorted(got - want), [])          # nothing was added
        self.assertEqual(sorted(want - got), [])          # nothing was left out
        self.assertEqual(app.PROTOCOL_TEXT["boot_word"], "spectranox-noactivate")

    def test_the_briefs_own_file_holds_the_texts_of_the_page(self):
        """reports/doomsday-screens-2026-12-24/settings-page-texts.json was brought in line with
        the page on 24 December 2026 (it held the sentences from before the two checks)."""
        path = HERE / ".." / "reports" / "doomsday-screens-2026-12-24" / "settings-page-texts.json"
        if not path.is_file():
            self.skipTest("the report folder is not here")
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), BRIEF)
        brief = (path.parent / "settings-page-brief.md").read_text(encoding="utf-8")
        self.assertIn("## Sentences changed after the checks of 24 December 2026", brief)
        for key in ("start_step_4", "code_text", "after_note"):
            table = app.PROTOCOL_TEXT["doomsday" if key == "start_step_4" else "recovery"]
            self.assertIn(table[key], brief, key)
        self.assertNotIn('self.chip("Permanent", "danger")', brief)

    def test_the_two_cards_have_the_same_blocks_in_the_same_order(self):
        lock, doom = app.protocols_view("normal")["cards"]
        self.assertEqual((lock["id"], doom["id"]), ("lockdown", "doomsday"))
        self.assertEqual((lock["tag"], doom["tag"]), ("Reversible", "Made to last"))
        self.assertEqual((lock["danger"], doom["danger"]), (False, True))
        self.assertEqual((lock["tag_kind"], doom["tag_kind"]), ("blue", "danger"))
        for card in (lock, doom):
            self.assertEqual(list(card["blocks"]), ["off", "stays", "start", "undo"])
            self.assertEqual(list(card["blocks"].values()),
                             ["What it switches off", "What stays", "How to start", "How to undo"])
        self.assertEqual([r["title"] for r in lock["off"]],
                         ["Wi-Fi", "Bluetooth", "Mobile data", "Wired network", "All traffic and ports"])
        self.assertEqual([r["title"] for r in doom["off"]],
                         ["Everything lockdown switches off", "Network drivers", "Network and local AI services",
                          "The license of this computer", "After a restart, on an installed system"])
        self.assertEqual([x["icon"] for x in doom["off"][0]["strip"]],
                         ["wifi", "bluetooth", "mobile", "wired", "wall"])
        self.assertEqual(doom["stays"][-1]["title"], "On a live USB without persistence")
        self.assertEqual((len(lock["steps"]), len(doom["steps"])), (3, 4))
        self.assertEqual(lock["steps"][0], doom["steps"][0])                # the same way to the root terminal
        self.assertEqual((len(lock["undo"]["lines"]), len(doom["undo"]["lines"])), (3, 2))
        self.assertEqual((lock["undo"]["link"], doom["undo"]["link"]), ("", "See the recovery steps"))

    def test_the_recovery_section_starts_with_the_code_and_has_the_four_steps(self):
        rec = app.protocols_view("armed")["recovery"]
        self.assertEqual(rec["section"], "Recovering from doomsday")
        self.assertEqual([r["title"] for r in rec["rows"]],
                         ["Your recovery code", "Before a restart", "After a restart", "What recovery brings back",
                          "On a live USB without persistence"])
        steps = rec["rows"][2]["steps"]
        self.assertEqual(len(steps), 4)
        self.assertEqual((steps[0]["word"], steps[0]["command"]), ("spectranox-noactivate", ""))
        self.assertEqual(steps[2]["command"], "sudo protocol doomsday stop")
        self.assertIn("four steps", rec["rows"][2]["note"])

    def test_good_to_know_and_the_three_limits(self):
        good = app.protocols_view("normal")["good"]
        self.assertEqual([r["title"] for r in good["rows"]],
                         ["Who can run them", "See the plan first", "If recovery is switched off on this computer"])
        self.assertEqual(good["limits_heading"], "What they do not protect against")
        self.assertEqual([r["title"] for r in good["limits"]],
                         ["A driver built into the kernel", "Someone with the computer in hand",
                          "Raw frames on a link forced back up"])
        self.assertEqual({r["kind"] for r in good["limits"]}, {"warn"})


class TrueInEveryCaseTheCommandKnows(unittest.TestCase):
    """Found by the check of 24 December 2026: the red banner said "It stays cut off from every
    network until its owner recovers it with the recovery code." The command knows two cases in
    which that is not so (llm/spectranox-protocol.py): on a live system without persistence the
    lock holds only until a restart, and with recovery switched off there is no recovery code
    and "doomsday stop" refuses. The window cannot tell which case applies: it can only see
    that the flag files exist (the record of an armed doomsday is readable by root only). So
    every sentence says what holds in all of them, or names its condition."""

    def page(self, state="armed"):
        return list(texts_of(app.protocols_view(state)))

    def test_the_command_knows_these_two_cases(self):
        command = COMMAND_PATH.read_text(encoding="utf-8")
        self.assertIn("without persistence", command)
        self.assertIn("UNTIL A RESTART", command)
        self.assertIn('res.get("one_way")', command)
        self.assertIn("There is no recovery code for a one-way lock", command)
        engine = (HERE / "spectranox_doomsday.py").read_text(encoding="utf-8")
        self.assertIn('"one_way": True', engine)
        self.assertRegex(engine, r"_save_armed[\s\S]{0,400}mode=0o600")        # root only: the window cannot read it

    def test_the_window_looks_only_at_whether_the_flags_exist(self):
        src = APP_PATH.read_text(encoding="utf-8")
        body = src.split("def _protocol_state():", 1)[1].split("\n\n\n", 1)[0]
        self.assertEqual(body.count("os.path.exists("), 3)
        self.assertNotIn("open(", body)

    def test_the_armed_banner_makes_no_promise_without_its_condition(self):
        b = app.protocols_view("armed")["banner"]
        whole = " ".join((b["text"], b["caption"], b["note"]))
        self.assertNotIn("It stays cut off from every network until its owner recovers it with the recovery code",
                         whole)
        # a live system without persistence: a restart ends it
        self.assertIn("a live USB without persistence", b["text"])
        self.assertIn("a restart ends the lock", b["text"])
        # recovery switched off: no code, and the command refuses
        self.assertIn("there is no recovery code", b["note"])
        self.assertIn("this command refuses", b["note"])
        self.assertIn("reinstalling", b["note"])
        # the command is offered for the case in which it works
        self.assertEqual(b["caption"], "To recover with the recovery code, run this in the root terminal:")
        # no fact of the banner was taken away
        for fact in ("under the doomsday lockdown", "cut off from every network", "until its owner recovers it"):
            self.assertIn(fact, b["text"])
        self.assertEqual((b["command"], b["link"]), ("sudo protocol doomsday stop", "See the recovery steps"))

    def test_the_other_banners_have_no_note(self):
        for state in ("normal", "locked", "carried"):
            self.assertEqual(app.protocols_view(state)["banner"]["note"], "", state)

    def test_permanent_is_only_said_of_an_installed_system(self):
        said = [t for t in self.page() if "permanent" in t.lower()]
        self.assertEqual(len(said), 1, said)
        self.assertIn("On an installed system it is permanent.", said[0])
        self.assertIn("holds only until the next restart", said[0])
        self.assertNotIn("Permanent", [c["tag"] for c in app.protocols_view("armed")["cards"]])

    def test_what_holds_after_a_restart_names_the_installed_system_or_the_live_usb(self):
        """Every sentence about the time after a restart says for which system it holds."""
        doom = app.protocols_view("armed")["cards"][1]
        rec = {r["title"]: r for r in app.protocols_view("armed")["recovery"]["rows"]}
        rows = {r["title"]: r["text"] for r in doom["off"] + doom["stays"]}
        self.assertIn("It stays cut off", rows["After a restart, on an installed system"])
        self.assertTrue(rows["This session, until you restart"].startswith("On an installed system the computer "
                                                                           "then stops at the activation screen"))
        self.assertIn("On an installed system the computer then stops at the activation screen after a restart",
                      rec["After a restart"]["text"])
        self.assertIn("Doomsday also deactivates the license.", rec["After a restart"]["text"])
        for text in self.page():
            if "activation screen" in text:
                self.assertIn("installed system", text, text)

    def test_how_to_undo_says_when_the_code_does_not_exist_and_when_none_is_needed(self):
        undo = app.protocols_view("normal")["cards"][1]["undo"]
        self.assertEqual(undo["caption"], "Only its owner can undo it, with the recovery code. Run this in the "
                                          "root terminal:")
        self.assertEqual(len(undo["lines"]), 2)
        self.assertIn("there is no recovery code", undo["lines"][0])
        self.assertIn("The command then refuses", undo["lines"][0])
        self.assertIn("a restart ends it, with or without the code", undo["lines"][1])

    def test_one_way_says_that_no_code_is_shown(self):
        good = {r["title"]: r["text"] for r in app.protocols_view("normal")["good"]["rows"]}
        text = good["If recovery is switched off on this computer"]
        for fact in ("one-way", "no recovery code is shown", "on an installed system only reinstalling it",
                     "The command says so before you confirm"):
            self.assertIn(fact, text)

    def test_step_4_says_what_happens_with_recovery_on_and_with_recovery_off(self):
        """Found by the check after the last round: step 4 of "How to start" said "It shows your
        recovery code" without a condition. With recovery switched off the command shows no code
        and asks for no characters (the whole block is under "if recoverable:")."""
        command = COMMAND_PATH.read_text(encoding="utf-8")
        block = command.split("    code = None\n    if recoverable:", 1)[1].split("    eng = D.Doomsday(", 1)[0]
        self.assertIn("_code_box(code)", block)                      # shown only with recovery on
        self.assertIn("Type the last 4 characters of the code", block)
        step = app.protocols_view("normal")["cards"][1]["steps"][3]["text"]
        self.assertEqual(step, app.PROTOCOL_TEXT["doomsday"]["start_step_4"])
        self.assertTrue(step.startswith("With recovery on, it shows your recovery code, only this once."), step)
        self.assertTrue(step.endswith("With recovery switched off, no code is shown and it starts at once."), step)
        for fact in ("Write it down on paper", "type the last 4 characters of the code",
                     "Nothing is changed before that."):
            self.assertIn(fact, step)                                 # no fact of the step was taken away
        self.assertNotIn("It shows your recovery code", step)

    def test_the_two_recovery_sentences_name_the_installed_system(self):
        """The same check: "Without the code ... there is no supported way back" and "after a
        restart you cannot open this page" are not true on a live system without persistence,
        where a restart ends the lock (the command leaves its own sentence out there)."""
        command = COMMAND_PATH.read_text(encoding="utf-8")
        self.assertIn("would not be true there", command)
        self.assertRegex(command, r"if recoverable and persistent:\s+_note\(YEL, \"It is OWNER-RECOVERABLE")
        rec = {r["title"]: r for r in app.protocols_view("armed")["recovery"]["rows"]}
        code = rec["Your recovery code"]["text"]
        self.assertTrue(code.startswith("With recovery on, it is shown once, when you start doomsday"), code)
        self.assertIn("On an installed system there is no supported way back without the code (or the vendor "
                      "master code).", code)
        self.assertNotIn("Without the code (or the vendor master code) there is no supported way back", code)
        for fact in ("not kept anywhere in readable form", "Write it down on paper and keep the paper safe."):
            self.assertIn(fact, code)
        note = rec["After a restart"]["note"]
        self.assertIn("on an installed system you cannot open this page after a restart", note)
        self.assertNotIn("after a restart you cannot open this page", note)
        self.assertIn("The command shows them too, when doomsday is armed.", note)
        # Every sentence of the page about "no way back", "cannot open" or a code that is shown
        # names its case in the same text.
        for text in self.page():
            if re.search(r"no supported way back|cannot open this page", text):
                self.assertIn("n an installed system", text, text)
            if re.search(r"shows your recovery code|it is shown once", text):
                self.assertIn("With recovery on", text, text)

    def test_every_sentence_with_until_or_only_reinstalling_holds_in_every_case(self):
        """The whole list, so that a new sentence of this kind is looked at before it is added."""
        said = sorted(t for t in set(self.page()) if re.search(r"\buntil\b|only reinstalling", t))
        self.assertEqual(said, sorted([
            # the banner: the condition follows in the same text
            app.PROTOCOL_TEXT["banner"]["armed"]["text"],
            app.PROTOCOL_TEXT["banner"]["armed"]["note"],
            # what doomsday is for (a purpose, not a state)
            "Use it when this computer must not go online again until its owner recovers it.",
            # the session goes on until the person restarts: so in every case
            "This session, until you restart",
            # names both cases itself
            app.PROTOCOL_TEXT["doomsday"]["live_text"],
            app.PROTOCOL_TEXT["doomsday"]["undo_lines"][0],
            app.PROTOCOL_TEXT["good"]["oneway_text"],
        ]))


# =============================================================================
# 4. Plain words
# =============================================================================
class EveryTextIsPlain(unittest.TestCase):
    def test_every_text_in_every_state(self):
        seen = 0
        for state in STATES:
            for text in texts_of(app.protocols_view(state)):
                seen += 1
                assert_plain(text, where=f"{state}: {text}")
                self.assertNotIn("\u2014", text)                       # no long dash
                self.assertNotIn("->", text)
                if text.endswith(":"):                                  # a caption above a command
                    continue
                if text.endswith((".", "?", "!")):
                    assert_plain(text, sentence=True, where=f"{state}: {text}")
                else:                                                   # a title, a tag, a button, a command
                    self.assertLessEqual(len(text), 60, text)
        self.assertGreater(seen, 400)

    def test_a_caption_that_ends_with_a_colon_stands_above_a_command(self):
        for state in STATES:
            view = app.protocols_view(state)
            b = view["banner"]
            self.assertEqual(b["caption"].endswith(":"), bool(b["command"]), state)
            for card in view["cards"]:
                self.assertTrue(card["plan_caption"].endswith(":") and card["plan_command"])
                self.assertTrue(card["undo"]["caption"].endswith(":") and card["undo"]["command"])
                for step in card["steps"]:
                    self.assertEqual(step["text"].endswith(":"), bool(step["command"] or step["word"]), step)
            for row in view["recovery"]["rows"]:
                for step in row.get("steps", ()):
                    self.assertEqual(step["text"].endswith(":"), bool(step["command"] or step["word"]), step)

    def test_no_shouting_but_the_word_to_type(self):
        for text in texts_of(app.protocols_view("armed")):
            for word in re.findall(r"\b[A-Z]{4,}\b", text):
                self.assertIn(word, ("DOOMSDAY", "VPNs"), text)


# =============================================================================
# 5. The commands
# =============================================================================
class TheCommands(unittest.TestCase):
    def test_the_six_commands(self):
        self.assertEqual(app.PROTOCOL_COMMANDS, COMMANDS)
        self.assertEqual(BRIEF["commands"], COMMANDS)

    def test_every_command_the_page_shows_is_one_of_them(self):
        for state in STATES:
            shown = list(commands_of(app.protocols_view(state)))
            self.assertGreaterEqual(len(shown), 8, state)
            for command in shown:
                self.assertIn(command, COMMANDS.values(), state)
        self.assertEqual(set(commands_of(app.protocols_view("armed"))), set(COMMANDS.values()))

    def test_the_banner_offers_the_command_that_ends_its_state(self):
        offered = {s: app.protocols_view(s)["banner"]["command"] for s in STATES}
        self.assertEqual(offered, {"normal": "", "locked": COMMANDS["lockdown_stop"],
                                   "carried": COMMANDS["lockdown_stop"], "armed": COMMANDS["doomsday_stop"]})

    def test_the_commands_are_written_in_one_place_only(self):
        tree = ast.parse(APP_PATH.read_text(encoding="utf-8"))
        table = [n for n in ast.walk(tree) if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "PROTOCOL_COMMANDS" for t in n.targets)]
        self.assertEqual(len(table), 1)
        inside = {id(n) for n in ast.walk(table[0])}
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in inside:
                self.assertNotRegex(node.value, r"sudo\s+protocol|protocol\s+(lockdown|doomsday)", node.value)

    def test_the_real_command_reads_each_of_them(self):
        """Parsing only: build_parser() makes the parser, parse_args() reads the words. Nothing is run."""
        command = _load("spectranox_protocol_parser_only", COMMAND_PATH)
        parser = command.build_parser()
        want = {"lockdown_start": ("lockdown", "", False), "lockdown_plan": ("lockdown", "", True),
                "lockdown_stop": ("lockdown", "stop", False), "doomsday_start": ("doomsday", "", False),
                "doomsday_plan": ("doomsday", "", True), "doomsday_stop": ("doomsday", "stop", False)}
        for key, line in app.PROTOCOL_COMMANDS.items():
            words = line.split()
            self.assertEqual(words[:2], ["sudo", "protocol"], line)
            got = parser.parse_args(words[2:])
            self.assertEqual((got.cmd, got.action, got.dry_run), want[key], line)
            self.assertFalse(got.yes or got.force, line)          # the page never shows a way past the questions


# =============================================================================
# 6. Copy
# =============================================================================
class Clip:
    def __init__(self, broken=False):
        self.got, self.stored, self.broken = [], 0, broken

    def set_text(self, text, length):
        if self.broken:
            raise RuntimeError("no clipboard here")
        self.got.append((text, length))

    def store(self):
        self.stored += 1


class Window:
    """A stand-in window: only what _copy_command uses."""

    def __init__(self, demo=None, broken=False):
        self.demo = demo
        self.clip = Clip(broken)

    def _proto_clipboard(self):
        return self.clip

    _copy_command = app.SettingsWindow._copy_command


class CopyCopiesTheExactCommand(unittest.TestCase):
    def test_each_command_goes_to_the_clipboard_as_it_is(self):
        for command in COMMANDS.values():
            w = Window()
            with mock.patch("builtins.print") as said:
                self.assertTrue(w._copy_command(command))
            self.assertEqual(w.clip.got, [(command, -1)])
            self.assertEqual(w.clip.stored, 1)
            said.assert_not_called()                              # the real window prints nothing

    def test_anything_else_is_not_copied(self):
        for other in ("", "sudo protocol lockdown ", " sudo protocol lockdown", "sudo protocol doomsday --yes",
                      "sudo protocol doomsday stop; reboot", "protocol lockdown", "rm -rf /", "spectranox-noactivate",
                      "SUDO PROTOCOL LOCKDOWN", None, 7, b"sudo protocol lockdown", ["sudo protocol lockdown"]):
            w = Window(demo="student")
            with mock.patch("builtins.print") as said:
                self.assertFalse(w._copy_command(other), other)
            self.assertEqual((w.clip.got, w.clip.stored), ([], 0), other)
            said.assert_not_called()

    def test_the_demo_says_what_was_copied(self):
        w = Window(demo="student")
        with mock.patch("builtins.print") as said:
            w._copy_command(COMMANDS["doomsday_stop"])
        said.assert_called_once_with("COPY sudo protocol doomsday stop", flush=True)

    def test_a_clipboard_that_fails_shows_nothing_and_says_so_to_the_button(self):
        w = Window(demo="student", broken=True)
        with mock.patch("builtins.print") as said, mock.patch("sys.stderr") as err:
            self.assertFalse(w._copy_command(COMMANDS["lockdown_stop"]))
        said.assert_not_called()
        err.write.assert_not_called()


# =============================================================================
# 7. The page starts nothing
# =============================================================================
class ThePageNeverStartsAProcess(unittest.TestCase):
    BANNED_NAMES = {"subprocess", "Popen", "system", "popen", "spawn", "spawnv", "spawnl", "execv", "execvp",
                    "execl", "fork", "posix_spawn", "check_call", "check_output", "call", "run", "run_bg", "op",
                    "open_url", "startfile", "Thread", "eval", "exec", "__import__", "load_module"}

    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(APP_PATH.read_text(encoding="utf-8"))
        cls.page = {}
        for node in ast.walk(cls.tree):
            if isinstance(node, ast.FunctionDef) and node.name != "_protocol_state" \
                    and (node.name in PAGE_FUNCTIONS or node.name.startswith("_proto")):
                cls.page[node.name] = node

    def test_the_functions_of_the_page_are_all_found(self):
        for name in PAGE_FUNCTIONS | {"_proto_banner", "_proto_cards", "_proto_card", "_proto_copy_button",
                                      "_proto_clipboard", "_proto_show_recovery", "_proto_wide_row",
                                      "_proto_icon_row", "_proto_strip_row", "_proto_tile", "_proto_on_width",
                                      "_proto_item"}:
            self.assertIn(name, self.page)
        self.assertNotIn("_protocol_state", self.page)        # it reads three flags; it is not drawing code

    def test_no_function_of_the_page_can_start_anything(self):
        for name, fn in self.page.items():
            for node in ast.walk(fn):
                if isinstance(node, ast.Call):
                    f = node.func
                    called = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
                    self.assertNotIn(called, self.BANNED_NAMES, f"{name} calls {called}")
                if isinstance(node, ast.Name):
                    self.assertNotIn(node.id, ("subprocess", "os", "shutil", "threading", "socket"),
                                     f"{name} uses {node.id}")
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    self.fail(f"{name} imports something")

    def test_the_page_calls_only_its_own_parts_and_the_drawing_helpers(self):
        """Every method of the window the page calls is one of the page, or one that only draws."""
        drawing = {"px", "page_head", "section", "card", "hair", "chip", "button", "sig", "steps", "command_chip",
                   "icon_row"}
        for name, fn in self.page.items():
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "self":
                    called = node.func.attr
                    self.assertTrue(called in drawing or called in self.page, f"{name} calls self.{called}")

    def test_a_button_of_the_page_is_never_given_something_that_runs(self):
        """The link buttons scroll the page; the Copy buttons call _copy_command. Nothing else is wired."""
        wired = []
        for fn in self.page.values():
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                        and node.func.attr in ("connect", "button", "idle_add", "timeout_add"):
                    wired.append(ast.unparse(node))
        text = "\n".join(wired)
        for banned in ("subprocess", "Popen", "system(", "open_url", "backend", "run_bg", ".op("):
            self.assertNotIn(banned, text)
        self.assertEqual(text.count("self._proto_show_recovery"), 2)          # the banner and the Doomsday card

    def test_the_view_touches_nothing(self):
        with mock.patch("subprocess.Popen", side_effect=AssertionError("started a process")), \
                mock.patch("subprocess.run", side_effect=AssertionError("started a process")), \
                mock.patch("os.system", side_effect=AssertionError("started a process")), \
                mock.patch("builtins.open", side_effect=AssertionError("opened a file")):
            for state in STATES:
                app.protocols_view(state)


# =============================================================================
# 8. Icons
# =============================================================================
class Icons(unittest.TestCase):
    def test_the_icons_the_window_can_draw(self):
        # 'clock' came with the Date and time page (llm/test_settings_time_zone.py)
        self.assertEqual(set(app.DRAWN_ICONS), OLD_ICONS | NEW_ICONS | EXCEL_ICONS | CHAT_ICONS | {"clock"})
        self.assertEqual(len(NEW_ICONS), 15)

    def test_every_icon_of_the_page_is_known_and_has_a_fallback_the_window_always_had(self):
        used = set()
        for state in STATES:
            for icon, fallback in icons_of(app.protocols_view(state)):
                used.add(icon)
                self.assertIn(icon, app.DRAWN_ICONS)
                self.assertIn(fallback, OLD_ICONS, icon)
                self.assertNotEqual(icon, fallback)
                self.assertEqual(app.PROTOCOL_ICON_FALLBACK[icon], fallback)
        self.assertEqual(used | {"copy"}, set(app.PROTOCOL_ICON_FALLBACK))
        self.assertLessEqual(NEW_ICONS, used | {"copy"})                  # every new icon is used
        self.assertLessEqual(set(app.PROTOCOL_ICON_FALLBACK.values()), OLD_ICONS)

    def test_the_fallbacks_are_the_briefs(self):
        want = {"shield": "check", "netoff": "warning", "restart": "info", "lock": "warning", "wifi": "dot",
                "bluetooth": "dot", "mobile": "dot", "wired": "dot", "wall": "shield", "driver": "dot",
                "ai": "dot", "key": "dot", "files": "check", "screen": "check", "usb": "info", "paper": "key",
                "terminal": "info", "check": "dot", "person": "info", "warning": "info", "copy": "dot"}
        self.assertEqual(app.PROTOCOL_ICON_FALLBACK, want)

    def test_a_missing_icon_falls_back(self):
        self.assertEqual(app.icon_or("no-such-icon", "dot"), "dot")
        self.assertEqual(app.icon_or("wifi", "dot"), "wifi")
        self.assertEqual(app.icon_or("", "info"), "info")
        self.assertEqual(app.icon_or(None, "info"), "info")
        with mock.patch.object(app, "DRAWN_ICONS", frozenset(OLD_ICONS)):       # a window without the new icons
            for state in STATES:
                for icon, fallback in icons_of(app.protocols_view(state)):
                    self.assertIn(app.icon_or(icon, fallback), OLD_ICONS, icon)
            self.assertEqual(app.icon_or("copy", "dot"), "dot")

    def test_every_icon_of_the_page_goes_through_the_fallback(self):
        """In the page's drawing code an icon is made only from icon_or(...)."""
        tree = ast.parse(APP_PATH.read_text(encoding="utf-8"))
        made = 0
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("_proto"):
                for call in ast.walk(node):
                    if isinstance(call, ast.Call) and getattr(call.func, "id", "") in ("make_icon", "draw_icon"):
                        made += 1
                        arg = call.args[0] if call.func.id == "make_icon" else call.args[1]
                        text = ast.unparse(arg)
                        self.assertTrue(text.startswith("icon_or(") or text == "name", text)
        self.assertGreaterEqual(made, 4)

    def test_every_icon_draws_something_and_an_unknown_name_draws_nothing(self):
        try:
            import cairo
        except Exception:                                                          # noqa: BLE001
            self.skipTest("no cairo here")

        def ink(name, size=32):
            surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, size, size)
            cr = cairo.Context(surf)
            with mock.patch.object(app, "cairo", cairo):
                app.draw_icon(cr, name, size, (1, 1, 1, 1))
            surf.flush()
            data = bytes(surf.get_data())
            return sum(1 for i in range(3, len(data), 4) if data[i] > 40), data

        pictures = {}
        for name in sorted(app.DRAWN_ICONS):
            count, data = ink(name)
            self.assertGreater(count, 25, name)                      # not an empty square
            self.assertLess(count, 32 * 32 * 0.6, name)              # and not a filled one
            pictures[name] = data
        self.assertEqual(ink("no-such-icon")[0], 0)
        self.assertEqual(pictures["restart"], pictures["updates"])  # the same drawing under a second name
        del pictures["restart"]
        self.assertEqual(len(set(pictures.values())), len(pictures))      # no two icons look the same
        self.assertGreater(ink("netoff")[0], ink("wifi")[0])               # the same sign, struck through


# =============================================================================
# 9. The layout rule and the style
# =============================================================================
class LayoutAndStyle(unittest.TestCase):
    def test_side_by_side_from_640_design_px(self):
        f = app.protocol_cards_side_by_side
        self.assertTrue(f(702, 0.816))
        self.assertFalse(f(500, 0.816))
        self.assertTrue(f(640, 1.0))
        self.assertFalse(f(639, 1.0))

    def test_and_never_when_the_two_cards_need_more_room_than_there_is(self):
        """A command is never broken into two lines, so a card has a least width (the window
        measures it). Two cards that do not fit stand one above the other."""
        f = app.protocol_cards_side_by_side
        self.assertTrue(f(702, 0.816, 680))
        self.assertFalse(f(702, 0.816, 703))
        self.assertFalse(f(676, 1.148, 894))         # a 900 px wide window on a 1920 x 1080 screen
        self.assertTrue(f(987, 1.148, 894))
        self.assertFalse(f(500, 0.816, 0))           # the 640 rule still holds for a small need

    def test_the_column_is_as_wide_as_the_plans_page(self):
        self.assertEqual(app.PAGE_WIDTH["protocols"], 860)
        self.assertEqual(app.PAGE_WIDTH["plans"], 860)      # the plans page shows three cards side by side
        self.assertIn("protocols", app.PAGE_IDS)

    def rules(self):
        out = {}
        for block in app.settings_css(1.0).split("}"):
            if "{" in block:
                sel, body = block.split("{", 1)
                for one in sel.split(","):
                    out[one.strip()] = out.get(one.strip(), "") + body
        return out

    def test_the_new_classes_are_there(self):
        rules = self.rules()
        for sel in (".proto-banner", ".proto-banner.good", ".proto-banner.warn", ".proto-banner.info",
                    ".proto-banner.danger", ".proto-title", ".proto-title.good", ".proto-title.warn",
                    ".proto-title.info", ".proto-title.danger", ".accent", ".proto-tile", ".proto-tile.good",
                    ".proto-tile.warn", ".proto-tile.info", ".proto-tile.danger", ".card.proto.danger",
                    ".proto-block", ".chip.danger", ".cmd", "button.copy", "button.copy:hover", ".step-num",
                    ".proto-text", ".proto-row-title"):
            self.assertIn(".spx-settings " + sel, rules, sel)
        self.assertIn("rgba(77,235,158,0.10)", rules[".spx-settings .proto-banner.good"])
        self.assertIn("rgba(255,200,87,0.10)", rules[".spx-settings .proto-banner.warn"])
        self.assertIn("rgba(29,143,255,0.10)", rules[".spx-settings .proto-banner.info"])
        self.assertIn("rgba(255,115,133,0.10)", rules[".spx-settings .proto-banner.danger"])
        self.assertIn("rgba(255,115,133,0.55)", rules[".spx-settings .card.proto.danger"])
        self.assertIn("font-size: 16px", rules[".spx-settings .proto-title"])
        self.assertIn("letter-spacing: 1px", rules[".spx-settings .proto-block"])
        self.assertIn("border-radius: 999px", rules[".spx-settings .step-num"])

    def test_each_state_colour_is_used_for_its_own_state_only(self):
        colours = {"good": ("#4deb9e", "77,235,158"), "warn": ("#ffc857", "255,200,87"),
                   "info": ("#1d8fff", "29,143,255"), "danger": ("#ff7385", "255,115,133")}
        seen = {k: 0 for k in colours}
        for sel, body in self.rules().items():
            if not re.search(r"\.proto-|\.card\.proto|\.chip\.danger", sel):
                continue
            for kind, marks in colours.items():
                if any(m in body for m in marks):
                    self.assertIn("." + kind, sel, body)             # red only in a rule for "danger", and so on
                    seen[kind] += 1
        self.assertEqual({k: v >= 3 for k, v in seen.items()}, {k: True for k in colours})
        self.assertGreaterEqual(seen["danger"], 5)       # banner, title, tile, card outline, tag

    def test_no_gradient_no_shadow_no_new_font(self):
        for sel, body in self.rules().items():
            if re.search(r"proto|\.cmd|button\.copy|step-num", sel):
                for banned in ("gradient", "box-shadow", "font-family", "text-shadow"):
                    self.assertNotIn(banned, body, sel)


# =============================================================================
# 10. The real window on a virtual display
# =============================================================================

DRIVER = r'''
import importlib.util, json, os, sys
started = []
WATCHED = ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty", "os.spawn",
           "os.startfile", "pty.spawn")
sys.addaudithook(lambda event, args: started.append([event, repr(args)[:200]]) if event in WATCHED else None)
spec = importlib.util.spec_from_file_location("settings_under_test", sys.argv[1])
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
app._import_gtk()
Gtk, Gdk, GLib = app.Gtk, app.Gdk, app.GLib
scenario, size, action = sys.argv[2], sys.argv[3], sys.argv[4]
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

def buttons(kind):
    found = []
    walk(held["w"].columns["protocols"],
         lambda x: found.append(x) if isinstance(x, Gtk.Button) and has(x, kind) and x.get_mapped() else None)
    return found

def act():
    if action == "allcopy":
        for b in buttons("copy"):
            b.clicked()
    elif action == "link":
        buttons("proto-link")[0].clicked()
    elif action == "link2":
        buttons("proto-link")[-1].clicked()
    return False

def probe(tag):
    w = held["w"]
    col = w.columns["protocols"]
    out = {"labels": [], "cut": [], "banner": None, "banner_labels": [], "cards": [], "blocks": {},
           "chips": [], "chips_out": [], "copy": [], "links": [], "icons": 0, "tiles": []}
    def f(x):
        if not x.get_mapped():
            return
        if isinstance(x, Gtk.Label):
            out["labels"].append(x.get_text())
            lay = x.get_layout()
            if lay.is_ellipsized() or lay.get_pixel_size()[0] > x.get_allocated_width() + 1:
                out["cut"].append(x.get_text())
            if has(x, "proto-block"):
                out["blocks"].setdefault(x.get_text(), []).append(x.translate_coordinates(col, 0, 0)[1])
            if inside(x, "proto-banner") is not None:
                out["banner_labels"].append(x.get_text())
        if isinstance(x, Gtk.DrawingArea):
            out["icons"] += 1
        if isinstance(x, Gtk.Box):
            a = x.get_allocation()
            if has(x, "proto-banner"):
                out["banner"] = {"kinds": [k for k in ("good", "warn", "info", "danger") if has(x, k)],
                                 "bottom": x.translate_coordinates(w.win, 0, 0)[1] + a.height}
            if has(x, "proto-tile"):
                out["tiles"].append([k for k in ("good", "warn", "info", "danger") if has(x, k)])
            if has(x, "card") and has(x, "proto"):
                out["cards"].append({"x": a.x, "y": a.y, "w": a.width, "h": a.height, "danger": has(x, "danger")})
            if has(x, "cmd"):
                box = inside(x, "card", "proto-banner")
                pa = box.get_allocation()
                kids = x.get_children()
                out["chips"].append({"text": kids[0].get_text(), "copy": len(kids) > 1,
                                     "selectable": kids[0].get_selectable()})
                if a.x < pa.x or a.x + a.width > pa.x + pa.width - 4:
                    out["chips_out"].append(kids[0].get_text())
        if isinstance(x, Gtk.Button) and has(x, "copy"):
            words = []
            walk(x, lambda y: words.append(y.get_text()) if isinstance(y, Gtk.Label) else None)
            out["copy"].append({"label": words[0], "on": x.get_sensitive(), "tip": x.get_tooltip_text(),
                                "write": any(x is ww for ww, _c in w.writes),
                                "command": inside(x, "cmd").get_children()[0].get_text()})
        if isinstance(x, Gtk.Button) and has(x, "proto-link"):
            out["links"].append({"label": x.get_label(), "on": x.get_sensitive(),
                                 "write": any(x is ww for ww, _c in w.writes)})
    walk(col, f)
    sw, outer = w.scrollers["protocols"]
    adj = sw.get_vadjustment()
    out["scroll"] = adj.get_value()
    out["recovery_top"] = w.proto_recovery_section.translate_coordinates(outer, 0, 0)[1]
    out["column"] = col.get_allocated_width()
    out["window"] = w.win.get_allocated_width()
    out["scale"] = w.s
    out["daemon"] = bool((w.snap or {}).get("daemon"))
    out["clipboard"] = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).wait_for_text()
    out["started"] = list(started)
    print(tag + " " + json.dumps(out), flush=True)
    return False

GLib.timeout_add(2000, act)
GLib.timeout_add(3000, probe, "PROBE")
GLib.timeout_add(4700, probe, "LATER")
sys.exit(app.main(["spectranox-settings", "--page", "protocols", "--demo", scenario, "--quit-after", "5.2",
                   "--size", size]))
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
    """The page as GTK really lays it out. Each run is the app itself in its demo mode, with the
    state forced through SPECTRANOX_PROTO_STATE; a hook counts every process the app starts."""
    DISPLAY = ":149"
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

    def run_app(self, state, screen="1366x768", size=None, action="", scenario="student"):
        key = (state, screen, size, action, scenario)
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
            env = dict(os.environ, DISPLAY=self.DISPLAY, PYTHONDONTWRITEBYTECODE="1", NO_AT_BRIDGE="1",
                       GDK_BACKEND="x11", SPECTRANOX_PROTO_STATE=state)
            env.pop("SPECTRANOX_SETTINGS_DEMO", None)
            done = subprocess.run([sys.executable, self.driver, str(APP_PATH), scenario, size or screen, action],
                                  env=env, capture_output=True, text=True, timeout=90)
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
        self.runs[key] = seen
        return seen

    def test_each_state_shows_its_banner(self):
        for state in STATES:
            want = app.protocols_view(state)["banner"]
            seen = self.run_app(state, action="allcopy")["PROBE"]
            self.assertEqual(seen["banner"]["kinds"], [want["kind"]], state)
            self.assertEqual(seen["tiles"][0], [want["kind"]], state)            # the icon tile has the colour too
            said = seen["banner_labels"]
            self.assertEqual(said[:2], [want["title"], want["text"]], state)
            if want["command"]:
                self.assertEqual(said[2:4], [want["caption"], want["command"]], state)
            else:
                self.assertEqual(len(said), 2, state)
            # What holds when the sentence above does not: in the banner itself, under the command.
            self.assertEqual([t for t in said[4:] if t not in ("Copy", "Copied", want["link"])],
                             [want["note"]] if want["note"] else [], state)
            self.assertEqual([x["label"] for x in seen["links"]][:-1],
                             [want["link"]] if want["link"] else [], state)
            # The whole banner is on the first screen at 1366x768.
            self.assertLess(seen["banner"]["bottom"], 768 * 0.45, state)
            self.assertEqual(seen["scroll"], 0, state)

    def test_every_text_of_the_view_is_on_the_page_and_none_is_cut_off(self):
        for state in STATES:
            seen = self.run_app(state, action="allcopy")["LATER"]
            labels = set(seen["labels"])
            view = app.protocols_view(state)
            blocks = set(view["cards"][0]["blocks"].values())
            for text in texts_of(view):
                if text in (view["copy"]["done"], view["copy"]["tooltip"]) or text in view["banner"]["link"]:
                    continue
                self.assertIn(text.upper() if text in blocks else text, labels, (state, text))
            self.assertEqual(seen["cut"], [], state)
            self.assertEqual(seen["chips_out"], [], state)                       # every command fits its card
            for text in seen["labels"]:
                assert_plain(text, where=text)

    def test_two_cards_side_by_side_with_their_blocks_on_the_same_lines(self):
        for screen in ("1366x768", "1920x1080"):
            seen = self.run_app("normal", screen=screen, action="allcopy" if screen == "1366x768" else "")["PROBE"]
            cards = seen["cards"]
            self.assertEqual([c["danger"] for c in cards], [False, True], screen)   # the red outline: Doomsday only
            self.assertEqual(cards[0]["y"], cards[1]["y"], screen)
            self.assertEqual(cards[0]["h"], cards[1]["h"], screen)
            self.assertLessEqual(abs(cards[0]["w"] - cards[1]["w"]), 1, screen)
            self.assertGreater(cards[1]["x"], cards[0]["x"] + cards[0]["w"], screen)
            self.assertEqual(sorted(seen["blocks"]), ["HOW TO START", "HOW TO UNDO", "WHAT IT SWITCHES OFF",
                                                      "WHAT STAYS"], screen)
            for title, tops in seen["blocks"].items():
                self.assertEqual(len(tops), 2, title)
                self.assertEqual(tops[0], tops[1], (screen, title))
            self.assertEqual(seen["tiles"][1:], [["info"], ["danger"]], screen)
            self.assertEqual(seen["cut"], [], screen)
            self.assertEqual(seen["chips_out"], [], screen)
            self.assertGreater(seen["icons"], 40, screen)

    def test_a_narrow_window_puts_the_cards_one_above_the_other(self):
        """A 900 px wide window on a 1920 x 1080 screen: two cards with their commands do not fit."""
        seen = self.run_app("armed", screen="1920x1080", size="900x768")["PROBE"]
        cards = seen["cards"]
        self.assertLess(seen["column"], 2 * 400 * seen["scale"])
        self.assertLessEqual(seen["window"], self.run_app("armed", screen="1920x1080", size="900x768",
                                                          scenario="security")["PROBE"]["window"])
        self.assertLess(seen["window"], 1100)          # the page did not push the window wider
        self.assertEqual([c["danger"] for c in cards], [False, True])
        self.assertEqual(cards[0]["x"], cards[1]["x"])
        self.assertGreaterEqual(cards[1]["y"], cards[0]["y"] + cards[0]["h"])       # Lockdown above Doomsday
        self.assertEqual(seen["cut"], [])
        self.assertEqual(seen["chips_out"], [])

    def test_one_above_the_other_the_doomsday_card_is_whole(self):
        """The same narrow window on a screen tall enough to show both cards (the picture
        final-armed-stacked-doomsday-card.png): the Doomsday card keeps its red outline, no text
        is cut and every command is on one line inside it."""
        seen = self.run_app("armed", screen="1920x3600", size="900x3500")["PROBE"]
        lock, doom = seen["cards"]
        self.assertEqual((lock["danger"], doom["danger"]), (False, True))
        self.assertEqual(lock["x"], doom["x"])
        self.assertEqual(lock["w"], doom["w"])
        self.assertGreaterEqual(doom["y"], lock["y"] + lock["h"])
        self.assertLess(doom["y"] + doom["h"], 3500)                  # the whole card is inside the window
        self.assertGreater(doom["h"], lock["h"])                      # it has more to say
        self.assertEqual(seen["cut"], [])
        self.assertEqual(seen["chips_out"], [])
        self.assertEqual(seen["scroll"], 0)

    def test_copy_copies_the_exact_command_of_its_own_chip(self):
        seen = self.run_app("armed", action="allcopy")
        first, later = seen["PROBE"], seen["LATER"]
        shown = [c["command"] for c in first["copy"]]
        self.assertEqual(seen["copied"], shown)                    # one line per button, each its own command
        self.assertEqual(set(shown), set(COMMANDS.values()))
        self.assertEqual(len(shown), 9)                            # banner 1, each card 3, recovery 2
        self.assertEqual(first["clipboard"], shown[-1])            # what is on the clipboard is the command
        self.assertEqual({c["label"] for c in first["copy"]}, {"Copied"})     # one second after the click
        self.assertEqual({c["label"] for c in later["copy"]}, {"Copy"})       # and back after two seconds
        self.assertEqual({c["tip"] for c in first["copy"]}, {app.PROTOCOL_TEXT["copy_tooltip"]})
        # The word for the boot menu is shown without a button: nothing can be pasted there.
        plain = [c for c in first["chips"] if not c["copy"]]
        self.assertEqual([c["text"] for c in plain], ["spectranox-noactivate"])
        self.assertTrue(all(c["selectable"] for c in first["chips"]))
        normal = self.run_app("normal", action="allcopy")
        self.assertEqual(len(normal["copied"]), 8)                 # no command in the banner of "normal"

    def test_the_links_lead_to_the_recovery_steps(self):
        for action in ("link", "link2"):
            seen = self.run_app("armed", action=action)["PROBE"]
            self.assertEqual([x["label"] for x in seen["links"]], ["See the recovery steps"] * 2)
            self.assertGreater(seen["scroll"], 300, action)
            self.assertLess(abs(seen["recovery_top"] - seen["scroll"]), 40, action)      # the section is at the top
            self.assertEqual(self.run_app("armed", action=action)["opened"], [])

    def test_the_page_works_without_the_settings_service(self):
        """While doomsday is armed the settings service is not running: the page still shows
        everything and its buttons still work."""
        seen = self.run_app("armed", action="allcopy", scenario="nodaemon")
        first = seen["PROBE"]
        self.assertFalse(first["daemon"])
        self.assertEqual(first["banner"]["kinds"], ["danger"])
        self.assertEqual(len(first["copy"]), 9)
        for b in first["copy"] + first["links"]:
            self.assertTrue(b["on"], b)
            self.assertFalse(b["write"], b)                        # not among the controls that get disabled
        self.assertEqual(len(seen["copied"]), 9)
        self.assertEqual(first["clipboard"], COMMANDS["doomsday_stop"])

    def test_the_usual_window_on_a_small_screen_shows_everything(self):
        """1366 x 768 with the window as wide as it opens by itself there (963 px)."""
        seen = self.run_app("locked", size="963x604")["PROBE"]
        self.assertLessEqual(seen["window"], 970)
        self.assertEqual(seen["cut"], [])
        self.assertEqual(seen["chips_out"], [])
        self.assertEqual(len(seen["cards"]), 2)
        self.assertEqual(seen["banner"]["kinds"], ["warn"])

    def test_no_process_is_ever_started(self):
        """Opening the page in every state, pressing every Copy button and both links starts nothing."""
        runs = [self.run_app(state, action="allcopy") for state in STATES]
        runs += [self.run_app("armed", action="link"), self.run_app("armed", action="link2"),
                 self.run_app("armed", action="allcopy", scenario="nodaemon")]
        for seen in runs:
            self.assertEqual(seen["LATER"]["started"], [])
            self.assertEqual(seen["opened"], [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
