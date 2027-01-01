#!/usr/bin/env python3
"""Spectranox Settings: the window where the user decides how Spectranox AI works.

Nine pages: AI (on this device or online, model size, engine, online provider),
License (with the plans and their prices, loaded from the website), Updates, Notices,
Permitted targets, Privacy and feedback (with remote control), Cover, Emergency protocols,
About.

The program has three layers:
1. Backends. LiveBackend talks to the control daemon (spectranox_control.call);
   when the daemon cannot be reached it reads the world-readable state and
   settings files directly and reports itself read-only. DemoBackend is a
   deterministic stand-in (scenarios for pictures and tests: no socket, no
   files, no network).
2. Pure view functions that turn backend data into what a page shows (texts,
   states, actions). They need no display and are unit tested.
3. The GTK 3 layer, which only renders view models. gi is imported inside
   main(), so the module loads without a display.

Every daemon call and every slow call runs in a worker thread and returns to
the GTK thread through GLib.idle_add.

Error messages (docs/ERROR-MESSAGES.md): the window shows its own plain sentence
for the code of a failure and never the text it was handed; see "Plain messages"
below. The detail goes to the root-only detail log through the guard.
"""
import argparse
import copy
import http.client
import importlib.util
import inspect
import json
import math
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from datetime import date as _date, datetime, timedelta as _timedelta, timezone

APP_ID = "in.spectranox.Settings"
APP_VERSION = "1.0.0"
PRGNAME = "spectranox-settings"
HERE = os.path.dirname(os.path.abspath(__file__))
MODULE_DIRS = (HERE, "/usr/local/lib/spectranox", os.path.join(HERE, "..", "..", "llm"))
ASSET_DIRS = ("/usr/local/share/spectranox-activation", os.path.join(HERE, "activation"))

# The `protocol` command's state is read from these flag files (existence only; the
# records themselves are root-only). Module-level + env-overridable so the armed /
# locked / carried states can be rendered for a screenshot and tested without really
# being in them. /var/lib/spectranox/doomsday is 0700, so the "carried" flag is only
# visible to root; it degrades to not-showing for the desktop user, which is fine.
PROTO_ARMED = os.environ.get("SPECTRANOX_PROTO_ARMED", "/etc/spectranox/doomsday.armed")
PROTO_LOCKED = os.environ.get("SPECTRANOX_PROTO_LOCKED", "/run/spectranox/doomsday.locked")
PROTO_CARRIED = os.environ.get("SPECTRANOX_PROTO_CARRIED", "/var/lib/spectranox/doomsday/lockdown.json")


def _protocol_state():
    """One of "armed", "locked", "carried", "normal". SPECTRANOX_PROTO_STATE forces a
    value (for demo screenshots and tests); otherwise the flag files decide."""
    forced = os.environ.get("SPECTRANOX_PROTO_STATE", "").strip().lower()
    if forced in ("armed", "locked", "carried", "normal"):
        return forced
    if os.path.exists(PROTO_ARMED):
        return "armed"
    if os.path.exists(PROTO_LOCKED):
        return "locked"
    if os.path.exists(PROTO_CARRIED):
        return "carried"
    return "normal"


# ---- The Emergency protocols page: what it shows, as data (no GTK here) ----
# The page explains the two protocols and shows the state. It never starts one: a command is
# shown and can be copied to the clipboard, nothing more. These six commands are written here
# and nowhere else in this file.
PROTOCOL_COMMANDS = {
    "lockdown_start": "sudo protocol lockdown",
    "lockdown_plan": "sudo protocol lockdown --dry-run",
    "lockdown_stop": "sudo protocol lockdown stop",
    "doomsday_start": "sudo protocol doomsday",
    "doomsday_plan": "sudo protocol doomsday --dry-run",
    "doomsday_stop": "sudo protocol doomsday stop",
}

# Every text of the page (the words of the design brief of 24 December 2026). Where the brief
# said "permanent" or "until its owner recovers it" without a condition, the sentence was made
# true for every case the command knows (llm/spectranox-protocol.py): on a live USB without
# persistence a restart ends doomsday, and with recovery switched off there is no recovery
# code and "doomsday stop" refuses. This window cannot tell which case applies (the record of
# an armed doomsday is readable by root only), so it says what holds in all of them, or names
# the case in the sentence itself (step 4 of "How to start", "Your recovery code", the note
# under the four steps).
PROTOCOL_TEXT = \
{'boot_word': 'spectranox-noactivate',
 'copy_button': 'Copy',
 'copy_button_done': 'Copied',
 'copy_tooltip': 'Copy this command, then paste it in the root terminal',
 'head': {'title': 'Emergency protocols',
          'desc': 'Two emergency switches on this computer that cut it off from every network: wired, wireless and '
                  'everything between. You run them yourself from a root terminal. This page explains them and never '
                  'starts one.'},
 'banner': {'normal': {'title': 'Normal',
                       'text': 'No lockdown is in force. Networking is under the usual control.',
                       'caption': '',
                       'note': '',
                       'link': ''},
            'locked': {'title': 'Lockdown active',
                       'text': 'All networks and ports are down.',
                       'caption': 'To bring them back, run this in the root terminal:',
                       'note': '',
                       'link': ''},
            'carried': {'title': 'Lockdown interrupted by a restart',
                        'text': 'A lockdown was in force when this computer was last shut down. The start-up clears '
                                'it by itself.',
                        'caption': 'If the network is still off, run this in the root terminal:',
                        'note': '',
                        'link': ''},
            'armed': {'title': 'Doomsday armed',
                      'text': 'This computer is under the doomsday lockdown. It is cut off from every network until '
                              'its owner recovers it. If this system was started from a USB stick that keeps no '
                              'changes (a live USB without persistence), a restart ends the lock.',
                      'caption': 'To recover with the recovery code, run this in the root terminal:',
                      'note': 'If recovery was switched off when doomsday was started, there is no recovery code and '
                              'this command refuses. On an installed system only reinstalling it then brings the '
                              'network back.',
                      'link': 'See the recovery steps'}},
 'section_protocols': 'The two protocols',
 'block_titles': {'off': 'What it switches off',
                  'stays': 'What stays',
                  'start': 'How to start',
                  'undo': 'How to undo'},
 'step_open_terminal': 'Open the root terminal: Applications menu, then System, then Spectranox Root Terminal.',
 'step_run': 'Run this command:',
 'plan_caption': 'To see the plan first, changing nothing:',
 'lockdown': {'tag': 'Reversible',
              'title': 'Lockdown',
              'promise': 'Use it when you want this computer off every network right now, and back on later.',
              'off': [['wifi', 'Wi-Fi', 'Airplane mode is turned on and every radio is blocked.'],
                      ['bluetooth', 'Bluetooth', 'Blocked with the other radios.'],
                      ['mobile', 'Mobile data', 'Blocked with the other radios.'],
                      ['wired', 'Wired network', 'Every network link is brought down.'],
                      ['wall',
                       'All traffic and ports',
                       'Everything is dropped except this computer talking to itself. Nothing goes in or out.']],
              'stays': [['files', 'Your files', 'Nothing is deleted.'],
                        ['screen',
                         'This session',
                         'Your desktop and the programs you have open keep running, without a network.']],
              'start_step_3': 'It says what it is about to do and asks "Proceed?". Answer y to go on. Any other '
                              'answer cancels.',
              'undo_caption': 'Run this in the root terminal:',
              'undo_lines': ['It puts back exactly what was on before. It never switches on something that was off.',
                             'A restart clears the lockdown by itself.',
                             'Networks of containers, virtual machines and VPNs may need a restart of their own '
                             'service.']},
 'doomsday': {'tag': 'Made to last',
              'title': 'Doomsday',
              'promise': 'Use it when this computer must not go online again until its owner recovers it.',
              'off_strip_title': 'Everything lockdown switches off',
              'off_strip_text': 'Wi-Fi, Bluetooth, mobile data, the wired network, all traffic and ports. Here they '
                                'stay off: no simple command brings them back.',
              'off': [['driver',
                       'Network drivers',
                       'Unloaded, blocked, and their files deleted. On a system installed to disk the start-up image '
                       'is rebuilt too, so they cannot load early either.'],
                      ['ai', 'Network and local AI services', 'Held off, so they cannot be started.'],
                      ['key', 'The license of this computer', 'Deactivated.'],
                      ['restart',
                       'After a restart, on an installed system',
                       'It stays cut off, even if a new network card is fitted later.']],
              'stays': [['files',
                         'Your files',
                         'Only the network driver files are deleted, and a copy of them is kept for recovery.'],
                        ['screen',
                         'This session, until you restart',
                         'On an installed system the computer then stops at the activation screen, with no network '
                         'to pass it and no login.']],
              'live_title': 'On a live USB without persistence',
              'live_text': 'There, nothing written to the system survives a restart, so doomsday holds only until '
                           'the next restart. On an installed system it is permanent. The command says which case '
                           'applies before you confirm.',
              'start_step_3': 'Read what it is about to do, then type DOOMSDAY to confirm. Anything else cancels.',
              'start_step_4': 'With recovery on, it shows your recovery code, only this once. Write it down on '
                              'paper, then type the last 4 characters of the code to show that you have it. '
                              'Nothing is changed before that. With recovery switched off, no code is shown and '
                              'it starts at once.',
              'undo_caption': 'Only its owner can undo it, with the recovery code. Run this in the root terminal:',
              'undo_lines': ['If recovery is switched off on this computer there is no recovery code. The command '
                             'then refuses, and on an installed system only reinstalling it brings the network back.',
                             'On a live USB without persistence a restart ends it, with or without the code.'],
              'undo_link': 'See the recovery steps'},
 'recovery': {'section': 'Recovering from doomsday',
              'code_title': 'Your recovery code',
              'code_text': 'With recovery on, it is shown once, when you start doomsday, and it is not kept '
                           'anywhere in readable form. Write it down on paper and keep the paper safe. On an '
                           'installed system there is no supported way back without the code (or the vendor '
                           'master code).',
              'before_title': 'Before a restart',
              'before_text': 'Run this in the root terminal. It asks for the recovery code.',
              'after_title': 'After a restart',
              'after_text': 'Doomsday also deactivates the license. On an installed system the computer then stops '
                            'at the activation screen after a restart, with no network to pass it and no login. To '
                            'get back in:',
              'after_steps': ['At the boot menu press e, add this word to the end of the line that starts with '
                              "'linux', and start with Ctrl+X:",
                              'Open the Spectranox Root Terminal.',
                              'Run this command. It asks for the recovery code:',
                              'Restart once more.'],
              'after_note': 'Write these four steps down with your recovery code: on an installed system you '
                            'cannot open this page after a restart. The command shows them too, when doomsday is '
                            'armed.',
              'back_title': 'What recovery brings back',
              'back_text': 'The drivers, the services, local AI and the license, and what was on before. If recovery '
                           'is interrupted, run the command again.',
              'live_title': 'On a live USB without persistence',
              'live_text': 'A restart starts the system fresh, so the lock ends there and nothing has to be '
                           'recovered.'},
 'good': {'section': 'Good to know',
          'who_title': 'Who can run them',
          'who_text': 'Only an administrator (root / sudo). Doomsday also asks you to type DOOMSDAY to confirm.',
          'plan_title': 'See the plan first',
          'plan_text': 'Add --dry-run to any command to print exactly what it would do, changing nothing.',
          'oneway_title': 'If recovery is switched off on this computer',
          'oneway_text': 'Then doomsday is one-way: no recovery code is shown, and on an installed system only '
                         'reinstalling it brings the network back. The command says so before you confirm.',
          'limits_heading': 'What they do not protect against',
          'limits': [['A driver built into the kernel',
                      'A network driver compiled into the kernel cannot be deleted or blocked. The interface is '
                      'still brought down and the firewall still drops its traffic, so it cannot connect. The driver '
                      'itself stays.'],
                     ['Someone with the computer in hand',
                      'A person who can start another operating system from a USB stick and open this disk can undo '
                      'a doomsday lock. Full-disk encryption and Secure Boot are what stop that. These protocols do '
                      'not replace them.'],
                     ['Raw frames on a link forced back up',
                      'The firewall filters IP traffic. A tool that writes raw packets straight onto a link that '
                      'someone forced back up is not filtered. That is why the links themselves are taken down and '
                      'kept down.']]}}

# The banner of each state: its colour class, its icon, the icon used when that one cannot be
# drawn, and the command it offers.
PROTOCOL_BANNERS = {
    "normal": ("good", "shield", "check", ""),
    "locked": ("warn", "netoff", "warning", "lockdown_stop"),
    "carried": ("info", "restart", "info", "lockdown_stop"),
    "armed": ("danger", "lock", "warning", "doomsday_stop"),
}

# The icon drawn in place of each icon of the page when that one cannot be drawn. Every
# value is an icon this window has had from the start.
PROTOCOL_ICON_FALLBACK = {
    "shield": "check", "netoff": "warning", "restart": "info", "lock": "warning", "wifi": "dot",
    "bluetooth": "dot", "mobile": "dot", "wired": "dot", "wall": "shield", "driver": "dot", "ai": "dot",
    "key": "dot", "files": "check", "screen": "check", "usb": "info", "paper": "key", "terminal": "info",
    "check": "dot", "person": "info", "warning": "info", "copy": "dot",
}


def _proto_item(icon, title, text, **more):
    item = {"icon": icon, "fallback": PROTOCOL_ICON_FALLBACK[icon], "title": title, "text": text}
    item.update(more)
    return item


def protocols_view(state):
    """The whole Emergency protocols page as data, for one of the four states. Only the banner
    differs between the states."""
    t, cmd = PROTOCOL_TEXT, PROTOCOL_COMMANDS
    if state not in PROTOCOL_BANNERS:
        state = "normal"
    kind, icon, fallback, key = PROTOCOL_BANNERS[state]
    said = t["banner"][state]
    banner = {"state": state, "kind": kind, "icon": icon, "fallback": fallback, "title": said["title"],
              "text": said["text"], "caption": said["caption"], "command": cmd.get(key, ""),
              "note": said["note"], "link": said["link"]}

    def step(text, command="", word=""):
        return {"text": text, "command": command, "word": word}

    lock, doom = t["lockdown"], t["doomsday"]
    lockdown = {
        "id": "lockdown", "kind": "info", "danger": False, "icon": "netoff",
        "fallback": PROTOCOL_ICON_FALLBACK["netoff"], "tag": lock["tag"], "tag_kind": "blue",
        "title": lock["title"], "promise": lock["promise"], "blocks": dict(t["block_titles"]),
        "off": [_proto_item(*row) for row in lock["off"]],
        "stays": [_proto_item(*row) for row in lock["stays"]],
        "steps": [step(t["step_open_terminal"]), step(t["step_run"], cmd["lockdown_start"]),
                  step(lock["start_step_3"])],
        "plan_caption": t["plan_caption"], "plan_command": cmd["lockdown_plan"],
        "undo": {"caption": lock["undo_caption"], "command": cmd["lockdown_stop"],
                 "lines": list(lock["undo_lines"]), "link": ""},
    }
    strip = [{"icon": name, "fallback": PROTOCOL_ICON_FALLBACK[name]}
             for name in ("wifi", "bluetooth", "mobile", "wired", "wall")]
    doomsday = {
        "id": "doomsday", "kind": "danger", "danger": True, "icon": "lock",
        "fallback": PROTOCOL_ICON_FALLBACK["lock"], "tag": doom["tag"], "tag_kind": "danger",
        "title": doom["title"], "promise": doom["promise"], "blocks": dict(t["block_titles"]),
        "off": [_proto_item("wifi", doom["off_strip_title"], doom["off_strip_text"], strip=strip)]
               + [_proto_item(*row) for row in doom["off"]],
        "stays": [_proto_item(*row) for row in doom["stays"]]
                 + [_proto_item("usb", doom["live_title"], doom["live_text"])],
        "steps": [step(t["step_open_terminal"]), step(t["step_run"], cmd["doomsday_start"]),
                  step(doom["start_step_3"]), step(doom["start_step_4"])],
        "plan_caption": t["plan_caption"], "plan_command": cmd["doomsday_plan"],
        "undo": {"caption": doom["undo_caption"], "command": cmd["doomsday_stop"],
                 "lines": list(doom["undo_lines"]), "link": doom["undo_link"]},
    }
    rec, good = t["recovery"], t["good"]
    after = rec["after_steps"]
    recovery = {"section": rec["section"], "rows": [
        _proto_item("paper", rec["code_title"], rec["code_text"]),
        _proto_item("terminal", rec["before_title"], rec["before_text"], command=cmd["doomsday_stop"]),
        _proto_item("restart", rec["after_title"], rec["after_text"],
                    steps=[step(after[0], word=t["boot_word"]), step(after[1]),
                           step(after[2], cmd["doomsday_stop"]), step(after[3])],
                    note=rec["after_note"]),
        _proto_item("check", rec["back_title"], rec["back_text"]),
        _proto_item("usb", rec["live_title"], rec["live_text"]),
    ]}
    know = {"section": good["section"], "rows": [
        _proto_item("person", good["who_title"], good["who_text"]),
        _proto_item("terminal", good["plan_title"], good["plan_text"]),
        _proto_item("lock", good["oneway_title"], good["oneway_text"]),
    ], "limits_heading": good["limits_heading"],
        "limits": [_proto_item("warning", title, text, kind="warn") for title, text in good["limits"]]}
    return {"head": dict(t["head"]), "banner": banner, "section": t["section_protocols"],
            "cards": [lockdown, doomsday], "recovery": recovery, "good": know,
            "copy": {"button": t["copy_button"], "done": t["copy_button_done"], "tooltip": t["copy_tooltip"]}}


def protocol_cards_side_by_side(column_px, s, need_px=0):
    """The two protocol cards stand side by side when the page column is at least 640 design px
    wide, and at least as wide as the two cards need (`need_px`, measured by the window: the
    commands are never broken into two lines, so a card cannot be narrower than its longest one)."""
    return column_px >= max(round(640 * s), need_px)


# ---- The Cover page: what it shows, as data (no GTK here) ----
# The cover is the OPSEC switch of the OS (llm/spectranox_opsec_switch.py). The page shows its
# state and explains it. It never starts anything: a command is shown and can be copied to the
# clipboard, nothing more. These three commands are written here and nowhere else in this file.
COVER_COMMANDS = {
    "on": "sudo spectranox opsec on",
    "off": "sudo spectranox opsec off",
    "status": "spectranox opsec status",
}
# The file the switch writes for other programs, readable by every user:
# {"state": "covered" | "locked" | "exposed", "mode": text, "checked": seconds since 1970}.
COVER_INDICATOR = "/run/spectranox/opsec-indicator.json"
COVER_INDICATOR_ENV = "SPECTRANOX_OPSEC_INDICATOR"      # another file, for a test
COVER_STATE_ENV = "SPECTRANOX_COVER_STATE"              # the stand-in only: the state for a picture
COVER_MAX_AGE = 600             # covered or locked, but checked longer ago: "not checked lately"
COVER_EARLY = 60                # a check time this far ahead of the clock still counts
COVER_REFRESH_SECONDS = 5       # the file is read again this often while the page is shown
COVER_FILE_MOST = 4096          # a longer file is not the switch's
COVER_STATES = ("off", "covered", "locked", "stale")
# What the traffic goes through, by the switch's word for it. Any other word: "the tunnel".
COVER_MODES = {"tor": "Tor", "vpn": "your VPN", "proxychains": "the proxy"}
COVER_MODE_OTHER = "the tunnel"

COVER_TEXT = {
    "head": {"title": "Cover",
             "desc": "One switch that sends what this computer does on the internet through Tor and blocks "
                     "everything that would go around it. You turn it on and off yourself in a terminal. This "
                     "page shows the state and never starts anything."},
    "copy_tooltip": "Copy this command, then paste it in a terminal",
    "banner": {
        "off": {"title": "Cover is off",
                "text": "Nothing is sent through the cover. This computer uses the internet directly.",
                "caption": "To turn the cover on, run this in a terminal:", "note": ""},
        "covered": {"title": "Covered",
                    "text": "Your traffic goes out through {name}, and anything that tries another way is "
                            "blocked. {checked}",
                    "caption": "To use the internet directly again, run this in a terminal:", "note": ""},
        "locked": {"title": "Locked, not covered",
                   "text": "The cover is on and the firewall was closed at the last check, but that check "
                           "could not confirm that you are covered. {checked}",
                   "caption": "To use the internet directly again, run this in a terminal:",
                   "note": "To see why, type the state command further down with sudo in front of it."},
        "stale": {"title": "Cover has not been checked lately",
                  "text": "{checked} That may have changed since.",
                  "caption": "",
                  "note": "For a check right now, type the state command further down with sudo in front of it."},
    },
    # "{checked}" of the banners.
    "checked": "This was checked {ago}.",
    "checked_unknown": "When this was checked is not known.",
    "stale_said": {"covered": "The last check, {ago}, said covered.",
                   "locked": "The last check, {ago}, said locked, not covered."},
    "stale_unknown": {"covered": "The last check said covered, but when that was is not known.",
                      "locked": "The last check said locked, not covered, but when that was is not known."},
    "does_section": "What the cover does",
    "does": [
        ["cloud", "Your traffic goes through Tor",
         "The connections of your programs are sent through the Tor network. The other side sees an address "
         "of Tor, not yours."],
        ["wall", "A block stops anything that would go around it",
         "The firewall is closed first, before Tor is started. What cannot go through Tor does not go out at "
         "all. If Tor stops working the block stays, so nothing leaks: the internet simply stops until you "
         "turn the cover off."],
        ["driver", "The network card shows a different address",
         "The network around you sees a random address of the card in place of the real one. The real one is "
         "put back when you turn the cover off."],
        ["target", "Name look-ups go through the tunnel",
         "The names of websites are looked up through Tor as well, and a check makes sure that no look-up "
         "goes out any other way."],
        ["check", "It says covered only after it has checked",
         "Only when Tor is connected and every check has passed does it say COVERED. If a check does not "
         "pass, the firewall stays closed and it says LOCKED, not covered."],
    ],
    "means_section": "What it means for your work",
    "means": [
        ["wired", "Scans of machines on your own network stop",
         "While the cover is on, this computer does not reach the other machines on your own network. Scan "
         "them before you turn it on, or after you turn it off."],
        ["netoff", "Incoming connections stop",
         "Nothing from outside can open a connection to this computer. A tool that waits for a connection "
         "back gets none."],
        ["warning", "Ping and some kinds of scan do not get out",
         "Tor carries ordinary connections, such as the ones a browser makes. Ping, and scans that send "
         "other kinds of traffic, are dropped."],
        ["restart", "A restart turns the cover off",
         "After a restart this computer uses the internet directly again. If websites do not open then, run "
         "the command that turns the cover off once: it puts back what the restart left behind."],
    ],
    "commands_section": "The commands to type",
    "commands": [
        ["terminal", "Turn the cover on",
         "Needs administrator rights. It closes the firewall, starts Tor, checks that nothing leaks and "
         "then says whether you are covered.", "on"],
        ["terminal", "Turn the cover off",
         "Needs administrator rights. It puts the firewall, the name look-ups and the address of the network "
         "card back as they were.", "off"],
        ["terminal", "See the state",
         "Says what the last check found. With sudo in front of it, it runs a new check and lists what "
         "passed.", "status"],
    ],
}

# The banner of each state: its colour class, its icon, the icon used when that one cannot be
# drawn, and the command it offers.
COVER_BANNERS = {
    "off": ("info", "info", "dot", "on"),
    "covered": ("good", "shield", "check", "off"),
    "locked": ("warn", "lock", "warning", "off"),
    "stale": ("warn", "restart", "info", ""),
}
# The icon drawn in place of each icon of the page when that one cannot be drawn.
COVER_ICON_FALLBACK = {
    "cloud": "dot", "wall": "shield", "driver": "dot", "target": "dot", "check": "dot", "wired": "dot",
    "netoff": "warning", "warning": "info", "restart": "info", "terminal": "info",
}


def cover_indicator_path():
    """The file of the switch, or the file a test names in SPECTRANOX_OPSEC_INDICATOR."""
    return os.environ.get(COVER_INDICATOR_ENV) or COVER_INDICATOR


def _cover_ago(seconds):
    """How long ago, in the words the switch itself uses."""
    minutes = int(max(0, seconds) // 60)
    if minutes < 1:
        return "less than a minute ago"
    if minutes == 1:
        return "1 minute ago"
    if minutes < 120:
        return f"{minutes} minutes ago"
    if minutes < 48 * 60:
        return f"about {minutes // 60} hours ago"
    return "more than a day ago"


def cover_state(data, now=None):
    """What the indicator says, as {"state", "was", "mode", "age"}.

    *data* is what the file held (anything). state: "off" (the file is missing, cannot be read,
    or says anything but covered or locked), "covered", "locked", or "stale" (covered or locked,
    but checked more than ten minutes ago, or at a time that cannot be right). "was" is what a
    stale file said; "age" the seconds since the check, None when the file does not say."""
    said = data.get("state") if isinstance(data, dict) else None
    if said not in ("covered", "locked"):
        return {"state": "off", "was": "", "mode": "", "age": None}
    mode = data.get("mode") if isinstance(data.get("mode"), str) else ""
    mode = mode if mode in COVER_MODES else ("tor" if not mode else "other")
    checked = data.get("checked")
    if isinstance(checked, bool) or not isinstance(checked, (int, float)) or not math.isfinite(checked) \
            or checked <= 0:
        return {"state": "stale", "was": said, "mode": mode, "age": None}
    age = (time.time() if now is None else now) - checked
    if not -COVER_EARLY <= age <= COVER_MAX_AGE:
        return {"state": "stale", "was": said, "mode": mode, "age": age if age > 0 else None}
    return {"state": said, "was": "", "mode": mode, "age": max(0.0, age)}


def read_cover_indicator(now=None, path=None, forced=""):
    """The state of the cover from the switch's file. Only reads; anything that goes wrong
    means "off": the page never says more than the file does. *forced* (the stand-in, for
    pictures) is one of COVER_STATES and is used in place of the file."""
    if forced in COVER_STATES:
        return {"off": {"state": "off", "was": "", "mode": "", "age": None},
                "covered": {"state": "covered", "was": "", "mode": "tor", "age": 120.0},
                "locked": {"state": "locked", "was": "", "mode": "tor", "age": 180.0},
                "stale": {"state": "stale", "was": "covered", "mode": "tor", "age": 1500.0}}[forced]
    data = None
    try:
        with open(path or cover_indicator_path(), "rb") as fh:
            raw = fh.read(COVER_FILE_MOST + 1)
        if len(raw) <= COVER_FILE_MOST:
            data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        data = None
    return cover_state(data, now)


def _cover_item(icon, title, text, **more):
    item = {"icon": icon, "fallback": COVER_ICON_FALLBACK[icon], "title": title, "text": text}
    item.update(more)
    return item


def cover_view(ind):
    """The whole Cover page as data, for what read_cover_indicator() found. Only the banner
    differs between the states."""
    t = COVER_TEXT
    ind = ind if isinstance(ind, dict) else {}
    state = ind.get("state") if ind.get("state") in COVER_BANNERS else "off"
    kind, icon, fallback, key = COVER_BANNERS[state]
    said = t["banner"][state]
    age = ind.get("age")
    known = isinstance(age, (int, float)) and not isinstance(age, bool)
    if state == "stale":
        was = ind.get("was") if ind.get("was") in ("covered", "locked") else "locked"
        checked = t["stale_said"][was].format(ago=_cover_ago(age)) if known else t["stale_unknown"][was]
    else:
        checked = t["checked"].format(ago=_cover_ago(age)) if known else t["checked_unknown"]
    name = COVER_MODES.get(ind.get("mode"), COVER_MODE_OTHER)
    banner = {"state": state, "kind": kind, "icon": icon, "fallback": fallback, "title": said["title"],
              "text": said["text"].format(name=name, checked=checked), "caption": said["caption"],
              "command": COVER_COMMANDS.get(key, ""), "note": said["note"], "link": ""}
    return {"head": dict(t["head"]), "banner": banner,
            "does": {"section": t["does_section"], "rows": [_cover_item(*row) for row in t["does"]]},
            "means": {"section": t["means_section"], "rows": [_cover_item(*row) for row in t["means"]]},
            "commands": {"section": t["commands_section"],
                         "rows": [_cover_item(i, title, text, command=COVER_COMMANDS[key])
                                  for i, title, text, key in t["commands"]]},
            "copy": {"button": PROTOCOL_TEXT["copy_button"], "done": PROTOCOL_TEXT["copy_button_done"],
                     "tooltip": t["copy_tooltip"]}}


# Every command a Copy button of this window may put on the clipboard.
COPY_COMMANDS = frozenset(PROTOCOL_COMMANDS.values()) | frozenset(COVER_COMMANDS.values())


# ---- Remote control (a section of the Privacy and feedback page): what it shows, as data ----
# The work is done by the remote-link library (llm/spectranox_remote.py): remote_is_on(),
# remote_set_on(bool) and remote_status(). This window shows its own sentence for the code of
# an answer, never a text it was handed. When the library or one of the three functions is
# missing or fails, the switch is shown inactive with REMOTE_TEXT["unavailable"].
REMOTE_MODULE = "spectranox_remote"
REMOTE_FUNCTIONS = ("remote_is_on", "remote_set_on", "remote_status", "remote_included")
REMOTE_REFRESH_SECONDS = 5
REMOTE_STATE_ENV = "SPECTRANOX_REMOTE_STATE"            # the stand-in only: the state for a picture
REMOTE_PLAN_ENV = "SPECTRANOX_REMOTE_PLAN"              # the stand-in only: the plan for a picture
# The chat with Spectranox AI is a screen of this window, drawn with its own widgets. For a license
# with remote control the chat service runs in the background: it keeps the conversations, runs the
# AI, asks before every action that needs approval and checks the license. This window only shows
# what the service answers and hands on what the person types. The service is started as a fixed
# list of arguments, never through a shell. For any other license nothing is started: the screen
# shows an example and the way to the plans.
REMOTE_CHAT_SERVER_COMMAND = ("spectranox-chat", "--port", "0")  # port 0: any free port
REMOTE_CHAT_DIRS = ("/usr/local/bin", "/usr/bin")
CHAT_URL_PREFIX = "Spectranox AI page:"        # the line the chat service prints its address on
CHAT_URL_WAIT = 12.0                           # seconds to wait for that line before giving up
CHAT_HEIGHT = 560                              # design px: the height of the chat screen on a tall page
CHAT_MIN_HEIGHT = 400                          # design px: the least it gets; it takes the rest of the page
CHAT_LIST_WIDTH = 214                          # design px: the list of conversations beside it
CHAT_POLL_MS = 1000                            # how often an open conversation is read
CHAT_TIMEOUT = 8.0                             # seconds one question to the service may take
CHAT_ANSWER_MAX = 16 * 1024 * 1024             # bytes read of one answer
CHAT_SAY_MAX = 4000                            # characters of one message (the service's own limit)
CHAT_SHOWN_MAX = 200                           # messages drawn of a long conversation: the newest
CHAT_LOST_AFTER = 3                            # readings that fail in a row before the chat gives up
CHAT_STEP_MAX = 1800                           # seconds a step of another program counts as running
CHAT_TEXT = {
    "ai": "Spectranox AI",
    "ask_here": "Ask Spectranox AI…",
    "send": "Send",
    "stop": "Stop",
    "new": "New conversation",
    "recent": "Recent conversations",
    "none": "No conversations yet",
    "empty": "Ask Spectranox AI to do something to start.",
    "opening": "Opening the chat",
    "again": "Try again",
    "ready": "Ready",
    "working": "Working",
    "waiting": "Waiting for you",
    "off": "Not connected",
    "on": "On",
    "connected": "Connected",
    "earlier": "Only the newest messages are shown here.",
    "allow_this": "Allow this?",
    "allow": "Allow",
    "deny": "Deny",
    "allowed": "Allowed",
    "denied": "Denied",
    "not_run": "Not answered. The step was not run.",
    "is_working": "Spectranox AI is working.",
    "is_waiting": "Spectranox AI needs your answer above.",
    "stopping": "Stopping. The step that is running now ends first.",
    "busy": "Spectranox AI is still working. Wait until it is done, then send your message.",
    "not_sent": "Your message could not be sent. Try again.",
    "not_answered": "Your answer could not be saved. Try again.",
    "answered": "This question already has an answer.",
    "not_stopped": "The step could not be stopped. Try again.",
    "not_ready": "Spectranox is not ready yet. Try again in a moment.",
}
# The example a license without remote control sees: the same words as the chat page of the service.
CHAT_EXAMPLE = {
    "mark": "Example",
    "title": "Website scan",
    "badge": "Finished",
    "user": "Scan example.com. Tell me what an attacker could break into.",
    "ai": "I'm testing example.com the way an attacker would.",
    "scan": "Scan of example.com",
    "percent": "100%",
    "checks": "200 of 200 checks complete",
    "count": "3 findings",
    "findings": (("hi", "High", "Attackers can read customer data through the login page"),
                 ("med", "Medium", "An outdated plugin has a known weakness"),
                 ("lo", "Low", "Two browser protections are switched off")),
    "up_title": "Upgrade to use Spectranox AI",
    "up_text": "Use our exclusive AI models trained to do the job",
    "up_button": "Upgrade Now",
}
REMOTE_TEXT = {
    "section": "Remote control",
    "switch": "Let me use this computer's AI from the Spectranox website",
    "about": "When this is on, your conversations with the AI on this computer are saved to your Spectranox "
             "account, and a message you send from the website is carried to this computer and answered by "
             "the AI here. Every action that needs your approval still asks Allow or Deny. It is off until "
             "you turn it on.",
    "unavailable": "Remote control is not available on this computer right now.",
    "busy_on": "Turning remote control on",
    "busy_off": "Turning remote control off",
    "embed_fail": "The chat could not be shown.",
    "phone": "Connect a phone",
    "phone_title": "Use this computer from your phone",
    "phone_step_1": "Scan this code with your phone's camera.",
    "phone_step_2": "Sign in with your Spectranox account.",
    "phone_step_3": "Choose this computer and type your message.",
    "phone_off": "Remote control is off. Turn it on first, then your phone can reach this computer.",
    "phone_link": "Or open this address in any browser:",
    "phone_copy": "Copy link",
    "phone_copied": "Copied",
}
# The sentence and its colour for each code of the library (equal to the library's own sentences).
REMOTE_SENTENCES = {
    "off": ("", "Remote control is off."),
    "on": ("good", "Remote control is on and connected."),
    "connecting": ("busy", "Remote control is on. It is connecting."),
    "account": ("error", "You are not signed in to an account."),
    "license": ("error", "Your license does not include remote control."),
    "unreachable": ("error", "The website cannot be reached right now."),
    "no_access": ("error", "Remote control cannot be used from this user account."),
    "ended": ("error", "Your license is not active right now, so remote control and the AI Chat page "
                       "cannot be used."),
}
REMOTE_STAND_INS = ("off", "on", "connecting", "account", "license", "unreachable", "no_access", "unavailable")
# Remote control and the AI Chat page are for the paid plans. The library decides
# (remote_included()); for a license without them the section stays on the page with its
# switch and its button switched off, says why in one line and leads to the plans.
# "plan": the plan does not have it; "license": switched off for this license; "ended": the
# license is not usable right now. The sentences are equal to the library's own.
# Only a plan without it is offered the plans: a license it was switched off for has the plan
# already, so it gets no "Paid feature" tag and no button, only the line to contact support.
REMOTE_PAID = {
    "tag": "Paid feature",
    "button": "See plans and upgrade",
    "plan": "Remote control and the AI Chat page come with Security Edition and Ultimate Security Edition.",
    "license": "Remote control is switched off for this license. Contact support.",
    "ended": "Your license is not active right now, so remote control and the AI Chat page cannot be used.",
}
REMOTE_PLAN_CODES = ("plan", "license", "ended")
REMOTE_PLANS_PAGE = "plans"                             # where the button leads: the License page, at the plans
REMOTE_PLAN_STAND_INS = ("included",) + REMOTE_PLAN_CODES


def remote_plan_code(included):
    """An answer of the library's remote_included() as "" (included) or one of
    REMOTE_PLAN_CODES. An answer that cannot be read counts as "plan": not included."""
    if not isinstance(included, dict) or not isinstance(included.get("included"), bool):
        return "plan"
    if included["included"]:
        return ""
    code = included.get("code")
    return code if isinstance(code, str) and code in REMOTE_PLAN_CODES else "plan"


def demo_remote_plan(scenario, forced=""):
    """The plan of the stand-in: what a picture asks for (*forced*), else what the demo
    license would give: Security and Ultimate include it, a license that ended does not until
    it is usable again, the Free edition and a computer with no license do not."""
    if forced in REMOTE_PLAN_STAND_INS:
        return "" if forced == "included" else forced
    if scenario in ("security", "enterprise"):
        return ""
    return "ended" if scenario in ("suspended", "expired") else "plan"


def remote_view(status):
    """What the Remote control section shows for an answer of remote_status() (or None when
    the library could not be used): {"available", "on", "kind", "text", "locked", "tag", "upgrade"}.
    "locked": the license does not include remote control; the switch is
    shown switched off and "text" says why. "upgrade": the button to the plans is shown (not for
    a license the vendor switched it off for: its plan has it already). "tag": the small
    "Paid feature" tag beside the heading (only for a plan that does not have it)."""
    if not isinstance(status, dict) or not isinstance(status.get("on"), bool):
        return {"available": False, "on": False, "kind": "", "text": REMOTE_TEXT["unavailable"],
                "locked": False, "tag": False, "upgrade": False}
    on = status["on"]
    code = status.get("code") if isinstance(status.get("code"), str) else ""
    plan = status.get("plan") if status.get("plan") in REMOTE_PLAN_CODES else ""
    if not plan and code == "ended":
        plan = code                                     # the library's own word for the same thing
    if plan:
        return {"available": False, "on": False, "kind": "", "text": REMOTE_PAID[plan],
                "locked": True, "tag": plan == "plan", "upgrade": plan != "license"}
    if code == "license":
        # Not included, and it is not known whether the plan lacks it or it was switched off:
        # the one sentence that is true for both, and no word about upgrading.
        return {"available": False, "on": False, "kind": "", "text": REMOTE_SENTENCES["license"][1],
                "locked": True, "tag": False, "upgrade": False}
    online = status.get("online") is True
    if code not in REMOTE_SENTENCES or (on and code == "off") or (not on and code in ("on", "connecting")) \
            or (code == "on" and not online):
        # No code, or one that does not go with the rest of the answer: what on and online say.
        code = "off" if not on else ("on" if online else "connecting")
    kind, text = REMOTE_SENTENCES[code]
    return {"available": True, "on": on, "kind": kind, "text": text, "locked": False, "tag": False,
            "upgrade": False}


def remote_set_view(answer, wanted):
    """(kind, sentence) for an answer of remote_set_on(wanted), or None when the answer is a
    plain "done" and the state line says the rest."""
    if not isinstance(answer, dict) or not isinstance(answer.get("ok"), bool):
        return ("error", REMOTE_TEXT["unavailable"])
    if answer["ok"]:
        return None
    code = answer.get("code") if isinstance(answer.get("code"), str) else ""
    if code in REMOTE_SENTENCES and REMOTE_SENTENCES[code][0] == "error":
        return ("error", REMOTE_SENTENCES[code][1])
    return ("error", REMOTE_TEXT["unavailable"])


# ---- The phone: the website's remote control page, as an address and as a code to scan ----
# Nothing on this computer listens for the phone. The phone opens the website, the person signs in
# there, and the website carries the messages (security/REMOTE-CONTROL.md). So the code holds the
# address of that page and nothing else: no name, no key, nothing of this computer.
REMOTE_PHONE_PAGE = "https://spectranox.in/portal/security-os/remote"
QR_SIZE = 168                                   # design px: the code with its white edge
QR_EDGE = 3                                     # modules of white around the code
# version: (code words in all, check words of one block, blocks), error correction level M
QR_LEVEL_M = {1: (26, 10, 1), 2: (44, 16, 1), 3: (70, 26, 1), 4: (100, 18, 2), 5: (134, 24, 2), 6: (172, 16, 4)}


def remote_page(endpoints):
    """The address of the website's remote control page: the one the settings service names, else
    the page of the Spectranox website."""
    eps = endpoints if isinstance(endpoints, dict) else {}
    return web_address(eps.get("remote_page")) or REMOTE_PHONE_PAGE


def _qr_check_words(data, count):
    """The Reed-Solomon check words of one block (field of 256, polynomial 0x11D)."""
    def mul(a, b):
        z = 0
        for i in range(7, -1, -1):
            z = (z << 1) ^ ((z >> 7) * 0x11D)
            z ^= ((b >> i) & 1) * a
        return z
    gen = [0] * (count - 1) + [1]
    root = 1
    for _ in range(count):
        for j in range(count):
            gen[j] = mul(gen[j], root)
            if j + 1 < count:
                gen[j] ^= gen[j + 1]
        root = mul(root, 2)
    rem = [0] * count
    for b in data:
        factor = b ^ rem.pop(0)
        rem.append(0)
        rem = [r ^ mul(g, factor) for r, g in zip(rem, gen)]
    return rem


def _qr_penalty(grid):
    """How hard a drawn code is to read (the standard's four rules): the lowest wins."""
    size = len(grid)
    score = 0
    lines = [row for row in grid] + [[grid[y][x] for y in range(size)] for x in range(size)]
    for line in lines:
        run, last = 0, None
        for cell in line:
            if cell == last:
                run += 1
                if run == 5:
                    score += 3
                elif run > 5:
                    score += 1
            else:
                run, last = 1, cell
        text = "".join("1" if c else "0" for c in line)
        score += 40 * (text.count("10111010000") + text.count("00001011101"))
    for y in range(size - 1):
        for x in range(size - 1):
            if grid[y][x] == grid[y][x + 1] == grid[y + 1][x] == grid[y + 1][x + 1]:
                score += 3
    dark = sum(sum(1 for c in row if c) for row in grid)
    score += 10 * (abs(dark * 20 - size * size * 10) // (size * size))
    return score


def qr_matrix(text):
    """*text* as a code a phone's camera reads: rows of True (dark) and False, or None when the
    text is empty or too long for a small code (over 106 bytes). Bytes, error correction level M,
    versions 1 to 6; drawn by this window itself, so no other program is needed."""
    try:
        raw = text.encode("utf-8")
    except (AttributeError, UnicodeError):
        return None
    version = next((v for v in sorted(QR_LEVEL_M)
                    if len(raw) <= QR_LEVEL_M[v][0] - QR_LEVEL_M[v][1] * QR_LEVEL_M[v][2] - 2), None)
    if not raw or version is None:
        return None
    total, check, blocks = QR_LEVEL_M[version]
    room = total - check * blocks
    bits = [0, 1, 0, 0] + [(len(raw) >> i) & 1 for i in range(7, -1, -1)]
    for b in raw:
        bits += [(b >> i) & 1 for i in range(7, -1, -1)]
    bits += [0] * min(4, room * 8 - len(bits))
    bits += [0] * (-len(bits) % 8)
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    words += [(0xEC, 0x11)[i % 2] for i in range(room - len(words))]
    each = room // blocks
    parts = [words[i * each:(i + 1) * each] for i in range(blocks)]
    checks = [_qr_check_words(part, check) for part in parts]
    stream = [part[i] for i in range(each) for part in parts] + [c[i] for i in range(check) for c in checks]
    size = 17 + 4 * version
    dark = [[False] * size for _ in range(size)]
    fixed = [[False] * size for _ in range(size)]

    def put(x, y, on):
        dark[y][x] = bool(on)
        fixed[y][x] = True

    for i in range(size):                               # the two dotted lines
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):   # the three corner squares
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                x, y = cx + dx, cy + dy
                if 0 <= x < size and 0 <= y < size:
                    put(x, y, max(abs(dx), abs(dy)) not in (2, 4))
    if version > 1:                                     # the small square near the fourth corner
        c = size - 7
        for dy in range(-2, 3):
            for dx in range(-2, 3):
                put(c + dx, c + dy, max(abs(dx), abs(dy)) != 1)

    def put_format(mask):
        rem = mask                                      # level M is 00
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        word = ((mask << 10) | rem) ^ 0x5412
        for i in range(6):
            put(8, i, (word >> i) & 1)
        put(8, 7, (word >> 6) & 1)
        put(8, 8, (word >> 7) & 1)
        put(7, 8, (word >> 8) & 1)
        for i in range(9, 15):
            put(14 - i, 8, (word >> i) & 1)
        for i in range(8):
            put(size - 1 - i, 8, (word >> i) & 1)
        for i in range(8, 15):
            put(8, size - 15 + i, (word >> i) & 1)
        put(8, size - 8, True)

    put_format(0)                                       # keeps these places free of the text
    i, right = 0, size - 1
    while right >= 1:
        if right == 6:
            right = 5
        for vert in range(size):
            for j in (0, 1):
                x = right - j
                y = size - 1 - vert if ((right + 1) & 2) == 0 else vert
                if not fixed[y][x] and i < len(stream) * 8:
                    dark[y][x] = bool((stream[i >> 3] >> (7 - (i & 7))) & 1)
                    i += 1
        right -= 2
    rules = (lambda x, y: (x + y) % 2 == 0, lambda x, y: y % 2 == 0, lambda x, y: x % 3 == 0,
             lambda x, y: (x + y) % 3 == 0, lambda x, y: (x // 3 + y // 2) % 2 == 0,
             lambda x, y: x * y % 2 + x * y % 3 == 0, lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
             lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0)
    best = None
    for mask, rule in enumerate(rules):
        put_format(mask)
        grid = [[dark[y][x] != (rule(x, y) and not fixed[y][x]) for x in range(size)] for y in range(size)]
        score = _qr_penalty(grid)
        if best is None or score < best[0]:
            best = (score, grid)
    return best[1]


class RemoteControl:
    """The remote-link library behind the three functions this window uses. Every call answers
    None when the library is missing, a function is missing, or the call fails."""

    def __init__(self, loader=None, detail=None):
        self._loader = loader or (lambda: load_module(REMOTE_MODULE))
        self._detail = detail or (lambda code, text: None)

    def _lib(self):
        mod = self._loader()
        if mod is None or not all(callable(getattr(mod, name, None)) for name in REMOTE_FUNCTIONS):
            return None
        return mod

    def status(self):
        mod = self._lib()
        if mod is None:
            return None
        try:
            got = mod.remote_status()
            if not isinstance(got, dict):
                return None
            on = got.get("on")
            if not isinstance(on, bool):
                on = mod.remote_is_on()
            # the one decision of the library: does this license include remote control
            plan = remote_plan_code(mod.remote_included())
            return {"on": on, "online": got.get("online"), "account": got.get("account"),
                    "code": got.get("code"), "plan": plan} if isinstance(on, bool) else None
        except Exception as exc:  # noqa: BLE001 - the page says its fixed sentence, root's log the rest
            self._detail("remote", "reading the state of remote control: " + _exc_text(exc))
            return None

    def set_on(self, on):
        mod = self._lib()
        if mod is None:
            return None
        try:
            got = mod.remote_set_on(bool(on))
            return {"ok": got.get("ok"), "code": got.get("code")} if isinstance(got, dict) else None
        except Exception as exc:  # noqa: BLE001
            self._detail("remote", "changing remote control: " + _exc_text(exc))
            return None


class DemoRemote:
    """The stand-in for pictures and tests: no file, no library, nothing started."""

    def __init__(self, state="off", plan=""):
        self.state = state if state in REMOTE_STAND_INS else "off"
        self.plan = plan if plan in REMOTE_PLAN_CODES else ("license" if self.state == "license" else "")

    def _refusal(self):
        return "ended" if self.plan == "ended" else "license"

    def status(self):
        if self.state == "unavailable":
            return None
        if self.plan:
            return {"on": False, "online": False, "account": False, "code": self._refusal(), "plan": self.plan}
        if self.state == "off":
            return {"on": False, "online": False, "account": False, "code": self.state, "plan": ""}
        return {"on": True, "online": self.state == "on", "account": True, "code": self.state, "plan": ""}

    def set_on(self, on):
        if self.state == "unavailable":
            return None
        if on and self.plan:
            return {"ok": False, "code": self._refusal()}
        self.state = "connecting" if on else "off"
        return {"ok": True, "code": self.state}


def chat_server_command():
    """The fixed list of arguments that starts the chat service with no browser (no browser-launch
    flag), or None when the program is not on this computer. The service prints its local address."""
    name = REMOTE_CHAT_SERVER_COMMAND[0]
    found = shutil.which(name)
    if not found:
        found = next((os.path.join(d, name) for d in REMOTE_CHAT_DIRS
                      if os.access(os.path.join(d, name), os.X_OK)), None)
    return [found] + list(REMOTE_CHAT_SERVER_COMMAND[1:]) if found else None


def parse_chat_url(line):
    """The local address the chat service prints ("Spectranox AI page: http://127.0.0.1:PORT/?token=..."),
    or None for any other line. Only a plain http address on the loopback is accepted, so no line
    of output can ever send a message anywhere but to this computer."""
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith(CHAT_URL_PREFIX):
        return None
    url = line[len(CHAT_URL_PREFIX):].strip()
    if len(url) > 2000:
        return None
    try:
        parts = urllib.parse.urlparse(url)
    except ValueError:
        return None
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost"):
        return None
    return url


def chat_words(value, mark=False):
    """A text of the conversation as it is drawn: plain words, line ends kept, without the
    characters that are not seen but change how a line is read. *mark*: show a sign where one was
    taken out (what the person is asked to allow must not look shorter than it is)."""
    text = str(value if value is not None else "").replace("\r\n", "\n").replace("\u00a0", " ")
    if mark:
        return "".join(c if c in "\n\t" or _printable(c) else "\ufffd" for c in text)
    return _printable(text, keep="\n\t")


def chat_title(value):
    """The name of a conversation on one line. A long first message is cut by the store with a note
    in brackets; a name only needs the sign that it goes on."""
    text = re.sub(r"\s*\[\.\.\. [^\]]*\]?$", "…", " ".join(chat_words(value).split()))
    return text or CHAT_TEXT["new"]


class ChatError(Exception):
    """A question the chat service did not answer. Its words are for the detail log only."""

    def __init__(self, code, detail=""):
        super().__init__(detail or code)
        self.code = code            # "license", "unavailable", "gone" or "failed"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None                 # the service never sends anyone elsewhere


class ChatClient:
    """The questions this window asks the chat service on this computer. Every call may wait, so
    none is made on the GTK thread. The address and the key are never shown and never logged."""

    def __init__(self, url):
        parts = urllib.parse.urlparse(url)
        token = (urllib.parse.parse_qs(parts.query).get("token") or [""])[0]
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost") \
                or not parts.port or not token:
            raise ChatError("failed", "the address of the chat service is not usable")
        self._base = f"http://{parts.hostname}:{parts.port}"
        self._token = token
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _ask(self, method, path, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(self._base + path, data=data, method=method, headers={
            "X-Spectranox-Token": self._token, "Content-Type": "application/json"})
        try:
            with self._opener.open(req, timeout=CHAT_TIMEOUT) as resp:
                got = json.loads(resp.read(CHAT_ANSWER_MAX).decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            exc.close()
            code = {403: "license", 404: "gone", 503: "unavailable"}.get(exc.code, "failed")
            raise ChatError(code, "the chat service said no: " + code) from None
        except (OSError, http.client.HTTPException):
            raise ChatError("failed", "the chat service did not answer") from None
        except ValueError:
            raise ChatError("failed", "the chat service gave an answer that cannot be read") from None
        if not isinstance(got, dict):
            raise ChatError("failed", "the chat service gave an answer of the wrong shape")
        return got

    @staticmethod
    def _path(sid, what=""):
        return "/api/sessions/" + urllib.parse.quote(str(sid), safe="") + what

    def sessions(self):
        """[{"sid", "title"}], the newest first."""
        rows = self._ask("GET", "/api/sessions").get("sessions")
        return [{"sid": r["sid"], "title": str(r.get("title") or "")} for r in rows
                if isinstance(r, dict) and isinstance(r.get("sid"), str) and r["sid"]] \
            if isinstance(rows, list) else []

    def read(self, sid, after=0):
        """{"title", "state", "updated", "busy", "items"} of one conversation."""
        got = self._ask("GET", self._path(sid, f"?after={int(after)}"))
        meta = got.get("meta") if isinstance(got.get("meta"), dict) else {}
        items = got.get("items") if isinstance(got.get("items"), list) else []
        updated = meta.get("updated")
        return {"title": str(meta.get("title") or ""), "state": str(meta.get("state") or "idle"),
                "updated": updated if isinstance(updated, (int, float)) else 0,
                "busy": got.get("busy") is True,
                "items": [it for it in items if isinstance(it, dict) and isinstance(it.get("n"), int)]}

    def create(self):
        sid = self._ask("POST", "/api/sessions", {}).get("sid")
        if not isinstance(sid, str) or not sid:
            raise ChatError("failed", "the chat service made no conversation")
        return sid

    def say(self, sid, text):
        return self._ask("POST", self._path(sid, "/say"), {"text": text})

    def answer(self, sid, ask, allow):
        return self._ask("POST", self._path(sid, "/answer"), {"ask": ask, "allow": allow is True})

    def stop(self, sid):
        return self._ask("POST", self._path(sid, "/stop"), {})


class DemoChat:
    """The stand-in for pictures and tests: conversations in memory, nothing asked or started."""

    def __init__(self):
        self._rows = {
            "d1": {"title": "Is my disk nearly full?", "state": "waiting", "items": [
                {"t": "user", "text": "Is my disk nearly full?"},
                {"t": "tool", "name": "disk_space", "args": "/home", "text": "Used 41 GB of 120 GB (34%)"},
                {"t": "ai", "text": "No. 34% of your disk is used and 79 GB are free."},
                {"t": "user", "text": "Then update the list of programs."},
                {"t": "note", "text": "This step needs your approval."},
                {"t": "ask", "ask": "a1", "name": "run_command", "args": "sudo apt update",
                 "why": "It changes the list of programs on this computer."}]},
            "d2": {"title": "Scan example.com", "state": "idle", "items": [
                {"t": "user", "text": "Scan example.com"},
                {"t": "ai", "text": "The scan is finished. Nothing was found."}]},
            "d3": {"title": "Check my network", "state": "idle", "items": [
                {"t": "user", "text": "Check my network"},
                {"t": "ai", "text": "Your network is connected and works."}]},
        }
        for row in self._rows.values():
            for n, item in enumerate(row["items"], 1):
                item["n"] = n

    def _add(self, sid, **item):
        items = self._rows[sid]["items"]
        items.append(dict(item, n=len(items) + 1))

    def sessions(self):
        return [{"sid": sid, "title": row["title"]} for sid, row in self._rows.items()]

    def read(self, sid, after=0):
        row = self._rows[sid]
        return {"title": row["title"], "state": row["state"], "updated": time.time(),
                "busy": row["state"] != "idle", "items": [dict(i) for i in row["items"] if i["n"] > after]}

    def create(self):
        sid = f"d{len(self._rows) + 1}"
        self._rows = {sid: {"title": "", "state": "idle", "items": []}, **self._rows}
        return sid

    def say(self, sid, text):
        row = self._rows[sid]
        if row["state"] != "idle":
            return {"ok": False, "why": "busy"}
        row["title"] = row["title"] or text[:80]
        self._add(sid, t="user", text=text)
        self._add(sid, t="ai", text="This is a stand-in answer.")
        return {"ok": True}

    def answer(self, sid, ask, allow):
        row = self._rows[sid]
        if any(i["t"] == "answer" and i["ask"] == ask for i in row["items"]):
            return {"ok": False, "why": "no_such_ask"}
        self._add(sid, t="answer", ask=ask, allow=allow is True)
        self._add(sid, t="ai", text="The step was run." if allow is True else "The step was not run.")
        row["state"] = "idle"
        return {"ok": True}

    def stop(self, sid):
        self._rows[sid]["state"] = "idle"
        return {"ok": True}


class ChatFlow:
    """What happens in the chat: which conversation is open, reading it while it is on screen,
    sending, answering and stopping. It draws nothing itself: *view* does (ChatPanel). Every
    question to the service runs through *run_bg*; the answers come back on the GTK thread.

    *on_screen* says whether the chat is seen now, *lost* is called when the service is gone,
    *refused* when it says that the license does not include the chat."""

    def __init__(self, view, run_bg, on_screen, lost, refused, detail):
        self.view, self.run_bg, self.on_screen = view, run_bg, on_screen
        self.lost, self.refused, self.detail = lost, refused, detail
        self.client = None
        self.ticking = False
        self._reset()

    def _reset(self):
        self.sid = None
        self.seen = 0
        self.turn = getattr(self, "turn", 0) + 1    # changes with every conversation that is opened
        self.first = False                          # open the newest conversation when the list is there
        self.reading = self.listing = self.sending = False
        self.fails = 0
        self.busy = self.stopping = False
        self.state = "idle"
        self.said = self.trouble = ""

    # -- the life of the chat
    def begin(self, client):
        self._reset()
        self.client = client
        self.first = True
        self.view.show_chat()
        self._show_state()
        self.refresh()

    def end(self):
        self.client = None
        self._reset()

    def resume(self):
        """The page is on screen again."""
        if self.client is not None:
            self.refresh()
            self._keep_reading()

    def _ask(self, fn, done):
        """Run fn(client) in the background; its answer counts only for the chat it was asked in."""
        client = self.client

        def back(ok, value):
            if self.client is client:
                done(ok, value)
        self.run_bg(lambda: fn(client), back)

    def _failed(self, exc):
        code = getattr(exc, "code", "failed")
        self.detail("chat", _exc_text(exc))
        if code == "license":
            self.refused()
        return code

    # -- the list of conversations
    def refresh(self):
        if self.client is None or self.listing:
            return
        self.listing = True
        self._ask(lambda c: c.sessions(), self._on_list)

    def _on_list(self, ok, value):
        self.listing = False
        if not ok:
            self._read_failed(value)
            return
        self._read_worked()
        self.view.set_conversations(value, self.sid)
        if self.first:
            self.first = False
            if value and self.sid is None and not self.sending:
                self.open(value[0]["sid"], value[0]["title"])

    # -- one conversation
    def open(self, sid, title=""):
        self.first = False
        self.turn += 1
        self.sid, self.seen = sid, 0
        self.busy = self.stopping = False
        self.state, self.said = "idle", ""
        self.view.open_conversation(sid, title or CHAT_TEXT["new"], empty=False)
        self._show_state()
        self.poll()
        self._keep_reading()

    def new(self):
        """An empty screen. The conversation itself is made with its first message, so a click
        never leaves an empty one behind."""
        self.first = False
        self.turn += 1
        self.sid, self.seen = None, 0
        self.busy = self.stopping = False
        self.state, self.said = "idle", ""
        self.view.open_conversation(None, CHAT_TEXT["new"], empty=True)
        self._show_state()

    def _keep_reading(self):
        if not self.ticking and self.client is not None and self.sid is not None and self.on_screen():
            self.ticking = True
            GLib.timeout_add(CHAT_POLL_MS, self.tick)

    def tick(self):
        if self.client is None or self.sid is None or not self.on_screen():
            self.ticking = False
            return False
        self.poll()
        return True

    def poll(self):
        if self.client is None or self.sid is None or self.reading:
            return                                  # one reading at a time
        self.reading = True
        turn, sid, seen = self.turn, self.sid, self.seen

        def done(ok, value):
            self.reading = False
            if turn != self.turn:                   # another conversation was opened meanwhile
                self.poll()
            elif ok:
                self._read_worked()
                self._show(value)
            elif self._read_failed(value) == "gone":
                self.new()
                self.refresh()
        self._ask(lambda c: c.read(sid, seen), done)

    def _read_worked(self):
        self.fails = 0
        if self.trouble:
            self.trouble = ""
            self._show_state()

    def _read_failed(self, exc):
        code = self._failed(exc)
        if code == "failed":
            self.fails += 1
            if self.fails >= CHAT_LOST_AFTER:
                self.lost()
                return code
        if code in ("failed", "unavailable"):
            self.trouble = CHAT_TEXT["not_ready"]
            self._show_state()
        return code

    def _show(self, got):
        items = [it for it in got["items"] if it["n"] > self.seen]
        first = self.seen == 0
        if items:
            self.seen = max(it["n"] for it in items)
        self.busy = got["busy"]
        if not self.busy:
            self.stopping = False
        self.state = got["state"] if got["state"] in ("working", "waiting") else "idle"
        if not self.busy and time.time() - got["updated"] > CHAT_STEP_MAX:
            self.state = "idle"                     # a step that ended badly long ago
        if self.busy and self.state == "idle":
            self.state = "working"
        self.view.set_title(got["title"] or CHAT_TEXT["new"])
        if first or items:
            self.view.add_items(items, first)
        self.view.set_asks_open(self.state != "idle")
        self._show_state()

    def _show_state(self):
        t = CHAT_TEXT
        self.view.set_state(self.state, self.busy)
        if self.said:
            self.view.set_line("error", self.said)
        elif self.trouble:
            self.view.set_line("error", self.trouble)
        elif self.stopping:
            self.view.set_line("busy", t["stopping"])
        elif self.state == "waiting":
            self.view.set_line("warn", t["is_waiting"])
        elif self.state == "working":
            self.view.set_line("busy", t["is_working"])
        else:
            self.view.set_line("", "")

    def _say_line(self, text):
        self.said = text
        self._show_state()

    # -- what the person does
    def send(self, text):
        text = str(text or "").strip()[:CHAT_SAY_MAX]
        if not text or self.client is None or self.sending:
            return
        self.first = False
        self.sending = True
        self._say_line("")
        self.view.set_sending(True)
        turn, sid = self.turn, self.sid

        def work(client):
            made = sid or client.create()
            try:
                return made, client.say(made, text), None
            except ChatError as exc:
                return made, {}, exc

        def done(ok, value):
            self.sending = False
            self.view.set_sending(False)
            made, got, exc = value if ok else (None, {}, value)
            sent = got.get("ok") is True
            if sent:
                self.view.sent()
            if turn == self.turn:
                if made and made != self.sid:
                    self.open(made)                 # the first message made the conversation
                if exc is not None:
                    self._failed(exc)
                if not sent:
                    self._say_line(CHAT_TEXT["busy" if got.get("why") == "busy" else "not_sent"])
                self.poll()
            self.refresh()
        self._ask(work, done)

    def answer(self, ask, allow):
        """The person pressed Allow or Deny. Nothing else ever calls this."""
        if self.client is None or self.sid is None:
            return
        turn, sid = self.turn, self.sid
        self._say_line("")
        self.view.set_ask_busy(ask, True)

        def done(ok, value):
            if turn != self.turn:
                return
            if not ok:
                self._failed(value)
                self.view.set_ask_busy(ask, False)
                self._say_line(CHAT_TEXT["not_answered"])
            elif value.get("ok") is not True:
                self.view.set_ask_busy(ask, False)
                self._say_line(CHAT_TEXT["answered"])
            self.poll()
        self._ask(lambda c: c.answer(sid, ask, allow is True), done)

    def stop(self):
        if self.client is None or self.sid is None or not self.busy or self.stopping:
            return
        turn, sid = self.turn, self.sid
        self.stopping = True
        self._say_line("")

        def done(ok, value):
            if turn != self.turn:
                return
            if not ok:
                self._failed(value)
                self.stopping = False
                self._say_line(CHAT_TEXT["not_stopped"])
            self.poll()
        self._ask(lambda c: c.stop(sid), done)


# Owner changes 2+3 and 8: Plans, Credits, Remote control and Feedback each have their own
# side-nav item and page, so nothing is piled into one place. The License page keeps the licence
# details and the Spectranox Cloud connection; the Privacy page keeps only privacy/diagnostics.
# Remote control sits right below AI (owner's order), grouped with it at the top.
PAGES = (("ai", "AI", "ai"), ("remote", "Remote control", "globe"),
         ("license", "License", "key"),
         ("plans", "Plans", "plans"), ("credits", "Credits", "coin"),
         ("updates", "Updates", "updates"),
         ("notices", "Notices", "bell"), ("targets", "Permitted targets", "target"),
         ("privacy", "Privacy", "shield"),
         ("feedback", "Feedback", "chat"),
         ("cover", "Cover", "wall"),
         ("protocols", "Emergency protocols", "warning"),
         ("time", "Date and time", "clock"), ("about", "About", "info"))
PAGE_IDS = tuple(p[0] for p in PAGES)
PAGE_GROUP = {"ai": 0, "remote": 0, "license": 1, "plans": 1, "credits": 1, "updates": 1, "notices": 1,
              "targets": 2, "privacy": 2, "feedback": 2,
              "cover": 3, "protocols": 3, "time": 4, "about": 4}
# Plans is now a page of its own; "--page plans" opens it. No page name stands in for another.
PAGE_ALIASES = {}
# The widest a page's column gets, in design px. The Plans page shows the three plans side by
# side, the Emergency protocols page two cards.
PAGE_WIDTH = {"plans": 860, "protocols": 860, "cover": 860, "remote": 860}
PAGE_WIDTH_DEFAULT = 700
SCENARIOS = ("student", "security", "enterprise", "unlicensed", "suspended", "expired", "downloading",
             "nodaemon")
DAEMON_DOWN_TEXT = ("The Spectranox settings service cannot be reached: showing the last known state, "
                    "changes are disabled")

# Colours of the license screen (the house style of this window).
PAGE_BG = "#00020e"
SIDEBAR_BG = "#020716"          # a shade lighter than the page, so the sidebar reads as a pane of its own
SIDEBAR_LINE = "#11264f"
CARD_BG = "#010818"
LINE = "#1b3a7a"
PRIMARY = "#013cfd"
PRIMARY_HOVER = "#144fff"
PRIMARY_PRESSED = "#002edb"
CYAN = "#19f1f2"
TEXT = "#ffffff"
SOFT = "#9eb3c7"
ERROR = "#ff7385"
GOOD = "#4deb9e"
WARN = "#ffc857"
ROW_HOVER = "rgba(60,110,255,0.16)"
ROW_SELECTED = "rgba(29,94,255,0.42)"
HAIR = "rgba(27,58,122,0.6)"
CHIP_BLUE = "rgba(1,60,253,0.25)"
# The colours of the chat screen (the chat page of the service has the same ones).
CHAT_BG = "#0a0e16"
CHAT_PANEL = "#0d1220"          # its head, its list and its message bar
CHAT_CARD = "#111826"
CHAT_LINE = "#1b2233"
CHAT_BLUE = "#2f6bf6"           # the person's own messages, send
CHAT_BLUE_HOVER = "#2a5fe0"
CHAT_BLUE_INK = "#9db8ff"       # blue words and signs on the dark ground
CHAT_TEXT_INK = "#c4cfe0"       # what the AI says
CHAT_RED = "#ef4444"            # Upgrade Now, the target
CHAT_GREEN = "#22c55e"          # Allow
ACCENT = "#1d8fff"              # the blue of the SPECTRANOX wordmark: the plan to move up to

BAD_STATUSES = ("revoked", "expired", "stale", "suspended")
ACTIVE_STAGES = ("queued", "downloading", "verifying", "installing")
STAGE_TEXT = {"queued": "Waiting to start", "downloading": "Downloading", "verifying": "Verifying",
              "installing": "Installing"}
PROVIDER_ORDER = ("spectranox", "openai", "anthropic", "custom")
KEY_PROVIDERS = ("openai", "anthropic", "custom")
LICENSE_KEY_RE = re.compile(r"[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}")

# Baked defaults (equal to spectranox_control.DEFAULTS); used by the demo and as a fallback.
TIERS = (
    {"id": "1.5b", "label": "1.5B", "params_b": 1.5, "file_mb": 1100, "vram_mb": 2900, "ram_mb": 2800},
    {"id": "2b", "label": "2B", "params_b": 2, "file_mb": 1650, "vram_mb": 4000, "ram_mb": 3600},
    {"id": "4b", "label": "4B", "params_b": 4, "file_mb": 2500, "vram_mb": 5100, "ram_mb": 4500},
    {"id": "8b", "label": "8B", "params_b": 8, "file_mb": 5000, "vram_mb": 7500, "ram_mb": 6800},
    {"id": "16b", "label": "16B", "params_b": 16, "file_mb": 9900, "vram_mb": 13000, "ram_mb": 12200},
    {"id": "24b", "label": "24B", "params_b": 24, "file_mb": 14400, "vram_mb": 16500, "ram_mb": 15900},
    {"id": "48b", "label": "48B", "params_b": 48, "file_mb": 29000, "vram_mb": 32500, "ram_mb": 30800},
    {"id": "72b", "label": "72B", "params_b": 72, "file_mb": 47400, "vram_mb": 49400, "ram_mb": 48000},
    {"id": "92b", "label": "92B", "params_b": 92, "file_mb": 56000, "vram_mb": 58000, "ram_mb": 56300},
)
EDITION_FEATURES = {"ai.offline": True, "ai.local_server": True, "ai.byo": True, "ai.cloud": True,
                    "ai.cap_custom_local": True, "ctf": True, "updates": True, "models.download": True}
EDITIONS = {
    "student": {"label": "Free Edition", "rank": 1, "max_tier": "4b", "max_devices": 1},
    "security": {"label": "Security Edition", "rank": 2, "max_tier": "24b", "max_devices": 2},
    "enterprise": {"label": "Ultimate Security Edition", "rank": 3, "max_tier": "92b", "max_devices": 5},
}
PROVIDER_PRESETS = {
    "spectranox": {"label": "Spectranox Cloud", "api": "openai"},
    "openai": {"label": "OpenAI", "api": "openai", "base_url": "https://api.openai.com/v1", "default_model": ""},
    "anthropic": {"label": "Claude (Anthropic)", "api": "anthropic", "base_url": "https://api.anthropic.com",
                  "default_model": "claude-opus-5-5", "api_version": "2026-10-21"},
    "custom": {"label": "Custom server", "api": "openai", "base_url": "", "default_model": ""},
}
DEFAULT_SETTINGS = {
    "schema": 1, "configured": False, "mode": "offline",
    "offline": {"source": "auto", "tier": "auto", "model": "",
                "server": {"kind": "ollama", "base_url": "", "model": ""}, "num_ctx": 0, "keep_alive": ""},
    "online": {"provider": "spectranox", "fallback_offline": True},
    "providers": {"spectranox": {"model": "auto"}, "openai": {"base_url": "", "model": ""},
                  "anthropic": {"base_url": "", "model": "", "effort": ""},
                  "custom": {"kind": "openai", "base_url": "", "model": "", "label": "", "allow_insecure": False}},
    "diagnostics": "default", "models_dir": "", "updated": None,
    # Owner change 2 (training opt-in): off until the person ticks the box on the Privacy page.
    # Ticking it only records consent; nothing is sent from here. Kept in step with
    # spectranox_ai_settings.DEFAULT_SETTINGS, which the live service must also carry for the
    # flag to persist on a real device.
    "training_opt_in": False,
}
DIAG_LEVELS = (
    ("off", "Off", "Nothing is sent on its own. Feedback that you send yourself is still delivered."),
    ("errors", "Error reports",
     "When a Spectranox program fails: the program name, the kind of error, a short cleaned-up message, "
     "where in the code it happened, the edition, the AI mode and model size, and the Python version."),
    ("full", "Error reports and usage summary",
     "Error reports, plus a summary of this device now and then: the versions, the edition, a hardware "
     "summary and the AI settings in use (mode, model size and provider name)."),
)
NEVER_SENT = ("Never sent: your prompts, the targets you scan, file contents, user and host names, "
              "or your license key. The one exception is remote control: if you turn it on, your "
              "conversations are saved to your account so you can reach them from the website. It "
              "is off until you turn it on, and you can turn it off at any time.")
FEEDBACK_CATEGORIES = (("general", "General"), ("bug", "Something is broken"), ("idea", "An idea"),
                       ("model", "AI model answers"), ("license", "License or credits"))
# Owner change 2: a relevant icon beside each diagnostics choice, so the section reads clearly.
DIAG_ICONS = {"off": "lock", "errors": "warning", "full": "info"}
# Owner change 2: the training opt-in. Off by default; ticking it only records consent. Nothing
# is sent from the OS in this work: the website training endpoint is the owner's cloud side.
TRAINING_SECTION = "Help improve Spectranox AI"
TRAINING_LABEL = "Help improve Spectranox AI: use my prompts and the AI's replies for training."
TRAINING_ABOUT = ("Off until you turn it on. When it is on, you agree that your prompts and the AI's replies on "
                  "this computer may be used to improve Spectranox AI. You can turn it off at any time.")
TRAINING_BUSY = "Saving"
TRAINING_FAILED = "That choice could not be saved on this computer. Try again."


def training_view(snap):
    """Whether the training opt-in is on, from the saved settings. Off until the person ticks it."""
    settings = snap.get("settings") if isinstance(snap, dict) and isinstance(snap.get("settings"), dict) \
        else DEFAULT_SETTINGS
    return {"on": settings.get("training_opt_in") is True}


# =============================================================================
# Module loading (the runtime modules live beside this file once installed)
# =============================================================================

_MODULE_LOCK = threading.Lock()


def load_module(name):
    """A Spectranox runtime module loaded by file path once per process, or None."""
    with _MODULE_LOCK:
        if name in sys.modules:
            return sys.modules[name]
        for base in MODULE_DIRS:
            path = os.path.join(base, name + ".py")
            if not os.path.isfile(path):
                continue
            try:
                spec = importlib.util.spec_from_file_location(name, path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
                return mod
            except Exception:
                sys.modules.pop(name, None)
                return None
        return None


def asset(name):
    for folder in ASSET_DIRS:
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            return path
    return None


# =============================================================================
# Formatting (pure)
# =============================================================================

def parse_time(value):
    """Seconds since the epoch for an ISO time, a plain date or a number; None otherwise."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        text += "T00:00:00+00:00"
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def iso_time(ts):
    return datetime.fromtimestamp(float(ts), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def plural(n, word):
    n = int(n)
    return f"{n} {word}" + ("" if n == 1 else "s")


def fmt_date(value):
    ts = parse_time(value)
    if ts is None:
        return ""
    dt = datetime.fromtimestamp(ts, timezone.utc)
    return f"{dt.day} {dt.strftime('%b')} {dt.year}"


def _span(seconds):
    seconds = abs(seconds)
    if seconds < 3600:
        return plural(max(1, int(seconds // 60)), "minute")
    if seconds < 86400:
        return plural(int(seconds // 3600), "hour")
    return plural(int(seconds // 86400), "day")


def relative_time(value, now=None):
    """'just now', '5 minutes ago', 'yesterday', 'in 3 days', 'on 2 Mar 2026'; 'never' when unknown."""
    ts = parse_time(value)
    if ts is None:
        return "never"
    now = time.time() if now is None else float(now)
    delta = now - ts
    if delta < -60:
        if -delta >= 30 * 86400:
            return "on " + fmt_date(ts)
        return "in " + _span(delta)
    if delta < 45:
        return "just now"
    if delta < 86400:
        return _span(delta) + " ago"
    if delta < 2 * 86400:
        return "yesterday"
    if delta < 30 * 86400:
        return _span(delta) + " ago"
    return "on " + fmt_date(ts)


def _one_decimal(value):
    text = f"{value:.1f}"
    return text[:-2] if text.endswith(".0") else text


def fmt_mb(mb):
    """A size given in MiB as '850 MB', '2.4 GB' or '212 GB'."""
    if mb is None or isinstance(mb, bool):
        return ""
    try:
        mb = float(mb)
    except (TypeError, ValueError):
        return ""
    if mb < 1024:
        return f"{int(round(mb))} MB"
    gb = mb / 1024.0
    if gb < 10:
        return f"{_one_decimal(gb)} GB"
    if gb < 1000:
        return f"{int(round(gb))} GB"
    return f"{_one_decimal(gb / 1024.0)} TB"


def fmt_bytes(n):
    """Bytes as '512 bytes', '12 KB', '340 MB' or '1.2 GB'."""
    try:
        n = max(0, int(n or 0))
    except (TypeError, ValueError):
        n = 0
    if n < 1024:
        return plural(n, "byte")
    if n < 1024 ** 2:
        return f"{int(round(n / 1024))} KB"
    if n < 1024 ** 3:
        return f"{int(round(n / 1024 ** 2))} MB"
    return f"{n / 1024 ** 3:.1f} GB"


def fmt_speed(bps):
    try:
        bps = float(bps or 0)
    except (TypeError, ValueError):
        return ""
    if bps <= 0:
        return ""
    if bps < 1024 ** 2:
        return f"{max(1, int(round(bps / 1024)))} KB/s"
    mb = bps / 1024 ** 2
    return f"{mb:.1f} MB/s" if mb < 10 else f"{int(round(mb))} MB/s"


def fmt_count(n):
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return "0"


def group_id(text, size=4):
    """A device ID grouped in fours, as the license screen shows it."""
    text = str(text or "")
    return "-".join(text[i:i + size] for i in range(0, len(text), size))


def version_tuple(v):
    parts = []
    for piece in re.split(r"[.\-+]", str(v or "")):
        # Only plain digits, and not more than a number can sensibly have: Python refuses to
        # read a text of thousands of digits, and signs such as a raised 2 count as digits too.
        parts.append(int(piece) if piece.isascii() and piece.isdigit() and len(piece) <= 18 else 0)
    return tuple(parts) or (0,)


def version_newer(a, b):
    """True when version a is newer than version b."""
    if not a:
        return False
    return version_tuple(a) > version_tuple(b)


def short_cpu(name):
    text = re.sub(r"\((?:R|TM|tm|r)\)", "", str(name or ""))
    text = re.sub(r"\s+CPU\s*@.*$", "", text)
    text = re.sub(r"\s+@\s*[\d.]+\s*GHz.*$", "", text)
    text = re.sub(r"\s+\d+-Core Processor$", "", text)
    return re.sub(r"\s+", " ", text).strip()


def sentence(text):
    text = str(text or "").strip()
    if text and text[-1] not in ".!?":
        text += "."
    return text


# =============================================================================
# Plain messages (pure)
#
# The owner's rule (docs/ERROR-MESSAGES.md): a message says in plain everyday words what did
# not work and what the person can do, and it is true. It never holds the text of an
# exception, a file path of the OS, an address of a Spectranox server, what a server
# answered, or the name of an internal part.
#
# So this window never shows an error text that a library, the settings service or Python
# handed to it. A failure has a short code; the sentence for every code is written here, and
# a code this window does not know gets one fixed sentence. What was really said goes to the
# root-only detail log (Backend._detail) and nowhere else. No code here compares the words of
# a message: only codes and plain data fields.
# =============================================================================

MSG_TRY_AGAIN = "That did not work. Try again. If it keeps happening, restart the computer."
MSG_NOT_REACHED = ("The Spectranox settings service could not be reached. Try again. If it keeps happening, "
                   "restart the computer.")
MSG_UNREADABLE = "The Spectranox settings service gave an answer this window could not read. Try again."
MSG_KEY_FORMAT = "That is not a complete license key. A key has 25 letters and numbers."
MSG_ADDRESS = ("That address was not accepted, so it was not saved. It must start with https:// or http:// "
               "and name the server.")
# A test saves nothing, so its sentences do not say "not saved" or "nothing was changed".
MSG_TEST_ADDRESS = ("The test did not start because the address or the model name was not accepted. "
                    "The address must start with https:// or http:// and name the server.")
MSG_TEST_MODEL = "The test did not start because the model name was not accepted. Check it and try again."
MSG_UPDATE_NOT_STARTED = "The update could not be started. Try again, or restart the computer."
MSG_UPDATE_STARTED = ("The update was started. It runs in the background, and this page does not show how "
                      "it goes. Press Check now in a few minutes to see whether it is installed.")
MSG_NOT_REMOVED = ("The model was not removed. If Spectranox AI uses this model, choose another one under "
                   "Model size first, then try again.")
MSG_FEEDBACK_NOT_SAVED = "Your feedback could not be saved. Try again."
MSG_TERMINAL_READ = "the settings could not be read. Try again."
MSG_TERMINAL_PART = "a part of the window could not be shown. Close the window and open it again."
MSG_TERMINAL_NO_WINDOW = "the window could not be opened on this screen."

# A failed request to the settings service: the code it failed with -> the sentence.
ERROR_SENTENCES = {
    "unavailable": MSG_NOT_REACHED,
    "part_missing": ("This cannot be done because a part of Spectranox is missing on this computer. "
                     "Contact Spectranox support."),
    "timeout": "No answer came in time. Wait a moment and try again.",
    "denied": "This user account is not allowed to do that.",
    "bad_args": "That value was not accepted, so nothing was changed. Check it and try again.",
    "rate": "Too many tries in a short time. Wait a minute and try again.",
    "too_large": MSG_UNREADABLE,
    "bad_reply": MSG_UNREADABLE,
    "website_no_license": "Enter your license key first. Then you can connect your website account.",
    "website_not_set_up": "Connecting to the website is not set up for this system yet.",
    "website_offline": "The website could not be reached. Check the internet connection and try again.",
    "website_service_problem": "The website is not working right now. Try again in a few minutes.",
    "website_refused": "The website did not accept this. Try again later, or contact support.",
    "website_not_saved": "This could not be saved on this computer. Restart the computer and try again.",
}
# The same, where the request that failed lets the window say more.
OP_ERROR_SENTENCES = {
    ("settings.set", "bad_args"): "That value was not accepted, so nothing was saved. Check it and try again.",
    ("secrets.set", "bad_args"): "That API key was not accepted, so it was not saved. Check it and paste it "
                                 "again.",
    ("cloud.link", "bad_args"): MSG_KEY_FORMAT,
    ("license.activate", "bad_args"): MSG_KEY_FORMAT,
    ("license.activate", "rate"): "Wait a few seconds before trying another license key.",
    ("feedback.send", "bad_args"): "The feedback was not accepted as it is. Write a few words and try again.",
    ("feedback.send", "rate"): "Too much feedback was sent in a short time. Wait a minute and try again.",
    ("policy.check", "bad_args"): "That target could not be read. Type a host name, an address or a web "
                                  "address.",
    ("models.cancel", "not_found"): "That download is no longer running.",
    ("models.download", "bad_args"): "This model cannot be downloaded right now. Try again later.",
    # a download that costs credits, and the charge was not made
    ("models.download", "no_credits"): ("The download did not start: your license does not have enough "
                                        "credits for it. Buy credits on the License page."),
    ("models.download", "offline"): ("The download did not start: the account service could not be reached. "
                                     "Check the internet connection and try again."),
    ("models.download", "service_problem"): ("The download did not start: the account service is not working "
                                             "right now. Try again in a few minutes."),
    ("models.download", "no_token"): ("The download did not start: this computer has no proof of its license "
                                      "yet. Enter the license key again on the License page."),
    ("models.download", "throttled"): "Too many tries in a short time. Wait a few minutes and try again.",
    # the website account (docs/WEBSITE-SIGN-IN.md)
    ("website.unlink", "website_offline"): ("Not disconnected: the website could not be reached. Check the "
                                            "internet connection and try again."),
    ("models.use", "not_installed"): "This model is not installed on this device. Download it first.",
    ("update.apply", "failed"): MSG_UPDATE_NOT_STARTED,
    ("update.apply", "auto_off"): ("Automatic updates are switched off, so nothing was installed. To install "
                                   "an update now, run 'sudo spectranox-update apply --force' in a terminal."),
    ("update.check", "timeout"): "The update check took too long. Check the internet connection and try "
                                 "again.",
}
# Requests that ask an AI provider: their failures carry the codes of the AI settings
# (AI_SETTING_CODES, told by ai_problem) or of the provider (told by provider_problem), unless
# the code is one that only the settings service itself gives.
SERVICE_ONLY_CODES = frozenset(("unavailable", "part_missing", "denied", "bad_args", "too_large", "bad_reply"))
AI_OPS = {"ai.models": "The models could not be loaded. Try again.",
          "ai.test": "The connection test failed. Try again."}
AI_SETTING_CODES = frozenset(("license", "tier", "feature", "address", "not_installed", "cloud_link",
                              "credits", "gateway", "key", "model"))
MSG_AI_SETTINGS = ("Spectranox AI cannot use the current settings.",
                   "Choose again on this page where the AI should run.")

# What a text from outside this window must not carry: the marks of an exception, an internal
# path, an address, a server's reply, an internal name, a long key or hash.
_INTERNAL_RE = re.compile(
    r"\b[A-Z][A-Za-z0-9]*(?:Error|Exception|Warning)\b|\bTraceback\b|\bNoneType\b|\b[Ee]rrno\b"
    r"|\(char \d+\)|line \d+,? column \d+|\b0x[0-9a-fA-F]+\b|<[\w.]+ (?:object|instance) at |<class '"
    r"|[:=]\s*(?:True|False|None)\b|\{['\"][\w-]+['\"]\s*:"
    r"|(?<![\w.~-])/(?:etc|usr|var|run|proc|tmp|opt|home|root|dev|sys|lib|lib64|bin|sbin|boot|mnt|media|srv)"
    r"(?:/|\b)"
    r"|\b[A-Za-z][A-Za-z0-9+.-]*://|(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
    r"|\b[A-Za-z][\w.-]*:\d{2,5}\b|\blocalhost\b"
    r"|\bHTTPS? ?\d{3}\b|\bHTTP Error\b|\bHTTP/\d|\bstatus(?: code)? \d{3}\b"
    r"|\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b|\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b"
    r"|\b[a-z][a-z0-9_]+(?:\.[a-z][a-z0-9_]+)+\b|\b[A-Za-z_][\w.]*\(\)"
    r"|\b[0-9a-fA-F]{16,}\b")


# The same in plain-looking words: what the system says when something fails, the names of
# tools, and the names of the systems this OS is built from. In small or capital letters.
_FAULT_WORDS_RE = re.compile(
    r"permission denied|access denied|no such file|no space left|read-only file system|is a directory"
    r"|not a directory|file exists|operation not permitted|resource busy|too many open files"
    r"|input/output error|connection (?:refused|reset|aborted|timed out|closed)|timed out|time-?out\b"
    r"|network is unreachable|no route to host|broken pipe|name or service not known|temporary failure"
    r"|could not resolve|command not found|\bnot found\b|segmentation fault|core dumped|\bsignal \d+"
    r"|exit (?:code|status)|\b(?:code|status|answered|returned|got an?) [1-5]\d\d\b"
    r"|verif(?:y|ication) failed|handshake|certificate|decode|\bjson\b|\btls\b|\bssl\b|\bdns\b"
    r"|\bstderr\b|\bstdout\b|\bsudo\b|\bopenssl\b|\bsystemctl\b|\bsystemd\b|\bapt(?:-get)?\b|\bdpkg\b"
    r"|\bnft\b|\bcurl\b|\bwget\b|nvidia-smi|\bpython\b|cannot open display"
    r"|ka" r"li|off" r"sec|offensive security|back" r"track|\bdebian\b|gnu/linux"   # (names in two pieces)
    r"|</?[a-z][^>]*>", re.IGNORECASE)          # and the tags of a web page


def looks_internal(text):
    """True when *text* carries something of the OS's insides (see _INTERNAL_RE), or the
    words of a system fault, a tool or a base system (see _FAULT_WORDS_RE)."""
    text = str(text or "")
    return bool(_INTERNAL_RE.search(text) or _FAULT_WORDS_RE.search(text))


def _printable(text, keep=""):
    """*text* without the characters that are not seen but change how a line is read (control
    characters, marks that turn the direction of the text, zero-width signs)."""
    return "".join(c for c in str(text or "") if c in keep or (c.isprintable()
                                                               and unicodedata.category(c) != "Cf"))


def plain_label(text, fallback="", limit=40):
    """A short name that comes with the data (an edition, a model size, a provider, an update
    channel), or *fallback* when it is not a plain name: only letters, digits, spaces and
    . + - ( ) & , ' are let through, at most *limit* characters, nothing of the OS's insides."""
    text = " ".join(str(text or "").split())
    if not text or len(text) > limit or not text[0].isalnum() or looks_internal(text):
        return fallback
    if not all(c.isalnum() or c in " .+-()&,'" for c in text):
        return fallback
    return text


def plain_version(text):
    """A version number that comes with the data, or '' when it does not look like one."""
    text = str(text or "").strip()
    if not _VERSION_RE.fullmatch(text) or _FAULT_WORDS_RE.search(text) or re.search(r"[0-9a-fA-F]{16,}", text):
        return ""
    return text


def plain_notes(text, limit=600):
    """The vendor's words about a release, or '' when they are not plain words."""
    text = _printable(text, keep="\n").strip()[:limit]
    return "" if looks_internal(text) else text


def shown(text, fallback=""):
    """A plain remark from a library (why a model fits, why a size is recommended), or
    *fallback* when it is empty or carries something of the OS's insides. Never used for an
    error: an error gets this window's own sentence for its code."""
    text = _printable(text).strip()
    if not text or len(text) > 300 or looks_internal(text):
        return fallback
    return text


def _exc_text(exc):
    """The kind and the words of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"


def _code_of(error):
    """The short code a failure of the settings service carries ("error" when it has none)."""
    code = getattr(error, "code", "")
    return code if isinstance(code, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,39}", code) else "error"


def provider_name(pid, snap=None):
    presets = snap.get("presets") if isinstance(snap, dict) and isinstance(snap.get("presets"), dict) else {}
    for table in (presets, PROVIDER_PRESETS):
        entry = table.get(pid)
        label = plain_label(entry.get("label")) if isinstance(entry, dict) else ""
        if label:
            return label
    return "this provider"


def _chosen_provider(snap):
    """Which AI source the saved settings choose: a provider id, "local_server" or "builtin"."""
    s = snap.get("settings") if isinstance(snap, dict) and isinstance(snap.get("settings"), dict) else {}
    if s.get("mode") == "online":
        return str((s.get("online") or {}).get("provider") or "spectranox")
    return "local_server" if (s.get("offline") or {}).get("source") == "local_server" else "builtin"


def ai_problem_code(snap):
    """This window's own reading of the snapshot: why the AI cannot run with the saved
    settings. '' when it finds nothing. Used when the settings service gives no code."""
    if not isinstance(snap, dict):
        return ""
    ent = _ent(snap)
    if license_off(ent):
        return "license"
    s = snap.get("settings") if isinstance(snap.get("settings"), dict) else {}
    secrets = snap.get("secrets") if isinstance(snap.get("secrets"), dict) else {}
    provs = s.get("providers") if isinstance(s.get("providers"), dict) else {}
    pid = _chosen_provider(snap)
    f = features(ent)
    if pid == "builtin":
        if not f.get("ai.offline"):
            return "feature"
        tier = (s.get("offline") or {}).get("tier")
        row = next((r for r in snap.get("tiers") or [] if isinstance(r, dict) and r.get("id") == tier), None)
        if row is not None and row.get("state") == "locked":
            return "tier"
        if row is not None and not row.get("installed"):
            return "not_installed"
        return ""
    if pid == "local_server":
        if not f.get("ai.offline") or not f.get("ai.local_server"):
            return "feature"
        return "" if ((s.get("offline") or {}).get("server") or {}).get("base_url") else "address"
    if pid == "spectranox":
        if not cloud_allowed(ent):
            return "feature"
        lic = (snap.get("state") or {}).get("license") if isinstance(snap.get("state"), dict) else {}
        lic = lic if isinstance(lic, dict) else {}
        linked = bool(secrets["spectranox"].get("linked")) if isinstance(secrets.get("spectranox"), dict) \
            else bool(lic.get("cloud_linked"))
        if not linked:
            return "cloud_link"
        if lic.get("credits") is not None and ((ent.get("credits") or {}).get("balance") or 0) <= 0:
            return "credits"
        return ""
    if not byo_allowed(ent):
        return "feature"
    conf = provs.get(pid) if isinstance(provs.get(pid), dict) else {}
    if pid == "custom":
        if not conf.get("base_url"):
            return "address"
        return "" if conf.get("model") else "model"
    info = secrets.get(pid) if isinstance(secrets.get(pid), dict) else None
    if info is not None and not info.get("set"):
        return "key"
    preset = snap.get("presets") if isinstance(snap.get("presets"), dict) else PROVIDER_PRESETS
    if not conf.get("model") and not (preset.get(pid) or {}).get("default_model"):
        return "model"
    return ""


def ai_problem(code, snap=None, provider=None):
    """(what is wrong, what to do) for a problem with the AI settings, in this window's own
    words. *code* is the code of the AI settings; anything else gives the fixed pair."""
    snap = snap if isinstance(snap, dict) else {}
    ent = _ent(snap)
    pid = str(provider or _chosen_provider(snap))
    s = snap.get("settings") if isinstance(snap.get("settings"), dict) else {}
    if code == "license":
        if ent.get("device_blocked"):
            return ("This device has been blocked by the license owner, so the AI assistant is off.",
                    "Ask the license owner or Spectranox support to unblock this device.")
        status = ent.get("status")
        if place_code(ent):
            return (f"The AI assistant is off: {PLACE_OFF[place_code(ent)]}.", "Open the License page to see what to do.")
        if status == "revoked":
            return ("The license on this device has been revoked, so the AI assistant is off.",
                    "Contact the person who gave you the license, or enter another key on the License page.")
        if status == "expired":
            return ("The license on this device has expired, so the AI assistant is off.",
                    "Renew the license, then connect to the internet.")
        if status == "suspended":
            return ("The license on this device has been suspended, so the AI assistant is off.",
                    "Contact Spectranox support to restore it.")
        if status == "stale":
            return ("This device has not been able to check its license for too long, so the AI assistant "
                    "is paused.", "Connect to the internet. The license is checked again within a few minutes.")
        return ("The AI assistant is off because of the license on this device.",
                "Open the License page to see why.")
    if code == "tier":
        return ("Your edition does not include this model size.",
                "Choose a smaller size under Model size, or upgrade your edition.")
    if code == "feature":
        if pid == "spectranox":
            if kill(ent).get("cloud"):
                return ("Spectranox Cloud is switched off by Spectranox for now.",
                        "Choose another provider under Online provider, or choose On this device.")
            return ("Your license does not include Spectranox Cloud.",
                    "Choose another provider under Online provider, or choose On this device.")
        if pid in KEY_PROVIDERS:
            if kill(ent).get("byo"):
                return ("Online AI providers are switched off by Spectranox for now.",
                        "Choose On this device at the top of this page.")
            return ("Your license does not include your own online AI provider.",
                    "Choose Spectranox Cloud under Online provider, or choose On this device.")
        if pid == "local_server" and features(ent).get("ai.offline"):
            return ("Your license does not include another AI server.",
                    "Choose Automatic or Built-in engine only under Engine.")
        return ("Your license does not include the AI model on this device.",
                "Choose Online at the top of this page, or upgrade your edition.")
    if code == "address":
        if pid == "local_server":
            if ((s.get("offline") or {}).get("server") or {}).get("base_url"):
                return ("The address of the other AI server is not on this computer or your local network.",
                        "For a server on the internet choose Online, then Custom server under Online "
                        "provider.")
            return ("No address is set for the other AI server.", "Type its address under Engine.")
        return ("No address is set for the custom server.", "Type its address under Online provider.")
    if code == "not_installed":
        tid = (s.get("offline") or {}).get("tier")
        tiers = snap.get("tiers") or TIERS
        what = f"The {tier_label(tid, tiers)} model" if tid in tier_ids(tiers) else "The chosen model"
        return (f"{what} is not installed on this device.",
                "Download it under Model size, or choose another size.")
    if code == "cloud_link":
        return ("This device is not connected to Spectranox Cloud yet.",
                "Press Connect with your license key under Online provider.")
    if code == "credits":
        return ("Your Spectranox Cloud credits are used up.",
                "Buy credits on the License page, or choose On this device.")
    if code == "gateway":
        return ("Spectranox Cloud cannot be reached right now.",
                "Connect to the internet and try again in a few minutes.")
    if code == "key":
        return (f"No API key is saved for {provider_name(pid, snap)}.",
                "Paste your key under Online provider and press Save key.")
    if code == "model":
        return (f"No model is chosen for {provider_name(pid, snap)}.",
                "Type a model name under Online provider, or press Load models.")
    return MSG_AI_SETTINGS


def provider_problem(code, provider=None):
    """One sentence for a provider that was asked and did not answer well. *provider* is a
    provider id, "local_server" or "builtin". '' for a code this window does not know."""
    pid = str(provider or "")
    cloud, local = pid == "spectranox", pid in ("local_server", "builtin")
    if code == "auth":
        if cloud:
            return ("Spectranox Cloud did not accept this device. Disconnect it on the License page and "
                    "connect it again with your license key.")
        if local:
            return "The AI server did not accept the sign-in. Check its settings."
        return "The provider did not accept the API key. Check the key and save it again."
    if code == "credits":
        if cloud:
            return "Your Spectranox Cloud credits are used up. Buy credits on the License page."
        return "The account at this provider has no credit left. Add credit there, or choose another provider."
    if code == "rate":
        return "The AI service is limiting requests right now. Wait a minute and try again."
    if code == "not_found":
        return "The server does not have the chosen model. Choose another model."
    if code == "server":
        if local:
            return "The AI server had a problem. Try again, or restart that server."
        return "The AI service had a problem on its side. Try again in a minute."
    if code == "network":
        if pid == "local_server":
            return ("The other AI server could not be reached. Check that it is running and that its "
                    "address under Engine is right.")
        if pid == "builtin":
            return "The AI engine on this computer is not answering. Restart the computer and try again."
        if cloud:
            return "Spectranox Cloud could not be reached. Check the internet connection and try again."
        if pid == "custom":
            return ("The custom server could not be reached. Check the internet connection and the address "
                    "under Online provider.")
        return "The provider could not be reached. Check the internet connection and try again."
    if code == "timeout":
        return "No answer came in time. Try again."
    if code == "blocked":
        return "The AI service does not allow this license or device to use that model. Choose another model."
    if code in ("bad_request", "refused"):
        return "The AI service did not accept the request. Choose another model and try again."
    if code == "config":
        return "The connection settings are not complete. Check the address and the model."
    return ""


# The result of "Enter a license key": the code of the answer -> the sentence.
ACTIVATION_SENTENCES = {
    "offline": "No connection to the activation server. Connect to the internet and try again.",
    "blocked": ("This network does not let the computer reach the activation server. Try another network, "
                "for example a phone hotspot."),
    "denied": "The activation server did not accept the request. Contact the person who gave you the key.",
    "server_problem": "The activation server is not working right now. Try again in a few minutes.",
    "not_set_up": "Activation is not set up on this computer. Contact support.",
    "format": "That is not a complete key. A key has 25 letters and numbers.",
    "unknown": "This license key is not recognised. Check it and try again.",
    "revoked": "This license key has been revoked. Contact the person who gave it to you.",
    "expired": "This license key has expired.",
    "device_removed": "This computer was removed from your license. Enter your license key to use it again.",
    "device_blocked": "This license cannot be used on this computer right now. Contact support.",
    "throttled": "Too many tries. Wait 5 minutes and try again.",
    "storage": ("Your key was accepted, but this computer could not save the activation. Restart the "
                "computer and try again."),
    "demo": "This is a demonstration: no license server is asked, so the key was not checked.",
}
MSG_NOT_ACTIVATED = "The key could not be activated. Try again."


# A computer without a place in its license (docs/COMPUTER-LIMIT.md): the key is used on as many
# computers as the plan allows, or this one was removed on the website. The license is fine.
PLACE_CODES = ("device_limit", "device_removed")
PLACE_OFF = {"device_limit": "your license is used on as many computers as your plan allows",
             "device_removed": "this computer was removed from your license"}
PLACE_PILLS = {"device_limit": ("Too many computers", "error"), "device_removed": ("Removed", "error")}


def device_limit_sentence(limit=None):
    if type(limit) is not int or not 1 <= limit <= 100000:
        return "This key is already used on as many computers as your plan allows."
    return f"This key is already used on {plural(limit, 'computer')}, the most your plan allows."


def place_code(ent):
    """Why this computer has no place in its license, or "". The settings service names it."""
    code = ent.get("license_code") if isinstance(ent, dict) and ent.get("status") == "revoked" else ""
    return code if code in PLACE_CODES else ""


def computers_page(endpoints):
    """The person's own page of the website with the list of computers, or ""."""
    eps = endpoints if isinstance(endpoints, dict) else {}
    buy = web_address(eps.get("buy_page")).rstrip("/")
    if buy.endswith("/buy"):
        return buy[:-len("/buy")] + "#computers"
    return web_address(eps.get("account_url")) or plans_site(eps)


def activation_view(value):
    """(kind, sentence) for the answer of license.activate."""
    v = value if isinstance(value, dict) else {}
    if v.get("ok") is True:
        return ("good", "The license key was activated on this device.")
    code = str(v.get("code") or "")
    if code == "device_limit":
        return ("error", device_limit_sentence(v.get("limit")))
    if code == "expired":
        lic = v.get("license") if isinstance(v.get("license"), dict) else {}
        day = fmt_date(lic.get("expires"))
        if day:
            return ("error", f"This license key expired on {day}.")
    return ("error", ACTIVATION_SENTENCES.get(code, MSG_NOT_ACTIVATED))


# The result of "Connect with your license key": the code of the answer -> the sentence.
CLOUD_LINK_SENTENCES = {
    "format": MSG_KEY_FORMAT,
    "no_license": "No license is activated on this device. Activate it first on the License page.",
    "wrong_key": "That is not the license key activated on this device.",
    "not_saved": ("This device could not be connected to Spectranox Cloud. Try again. If it keeps happening, "
                  "restart the computer."),
}
MSG_NOT_LINKED = ("This device could not be connected to Spectranox Cloud. Check that this is the license key "
                  "activated on this device, then try again.")


def cloud_link_view(value):
    """(kind, sentence) for the answer of cloud.link."""
    v = value if isinstance(value, dict) else {}
    if v.get("ok") is True:
        return ("good", "This device is now connected to Spectranox Cloud.")
    return ("error", CLOUD_LINK_SENTENCES.get(str(v.get("code") or ""), MSG_NOT_LINKED))


# The model manager kept a model it was asked to remove: the code of its answer -> the sentence.
NOT_REMOVED_SENTENCES = {
    "not_installed": "This model is not installed, so there was nothing to remove.",
    "in_use": ("The model was not removed because Spectranox AI uses it. Choose another model under Model "
               "size, then remove it."),
    "is_default": ("The model was not removed because Spectranox AI uses it when nothing else is chosen. "
                   "Install or choose another model under Model size, then remove it."),
    "not_removed": "The model could not be removed. Restart the computer and try again.",
}


def remove_view(value):
    """(kind, sentence) for the answer of models.remove. The model manager answers
    {"ok": false} when it kept the model; only a real removal may be called one."""
    v = value if isinstance(value, dict) else {}
    if v.get("ok") is True or v.get("removed") is True:
        return ("good", "The model was removed from this device.")
    return ("error", NOT_REMOVED_SENTENCES.get(str(v.get("code") or ""), MSG_NOT_REMOVED))


def feedback_view(value):
    """(kind, sentence) for the answer of feedback.send."""
    v = value if isinstance(value, dict) else {}
    if v.get("queued") is True:
        return ("good", "Thank you. Your feedback is sent with the next connection.")
    if v.get("code") == "empty":
        return ("error", "Write a few words first.")
    return ("error", MSG_FEEDBACK_NOT_SAVED)


def update_started_view(value):
    """(kind, sentence) for the answer of update.apply. The service only starts the updater;
    nothing tells this window how it ends, so the sentence promises no message."""
    if isinstance(value, dict) and value.get("started") is True:
        return ("good", MSG_UPDATE_STARTED)
    return ("error", MSG_UPDATE_NOT_STARTED)


# A download that ended with a fault: the code in its record -> the sentence.
_NOT_NOW = "The last download could not start: this model cannot be downloaded right now. Try again later."
JOB_FAILURE_SENTENCES = {
    # the download itself
    "offline": "The last download failed: no internet connection. Connect and press Download again.",
    "server_problem": "The last download failed: the download server did not answer as it should. Try again "
                      "later.",
    "disk_full": "The last download failed: there was not enough free disk space.",
    "damaged": "The last download failed: the file arrived damaged. Press Download to try again.",
    "not_confirmed": ("The last download was not installed because it could not be confirmed as a real "
                      "Spectranox model. Press Download to try again."),
    "not_saved": "The last download could not be saved on this computer. Restart the computer and try again.",
    "install": "The model was downloaded but could not be installed. Restart the computer and try again.",
    "interrupted": ("The last download stopped because the computer was restarted. Press Download to start "
                    "it again."),
    # before it began
    "no_list": ("The last download could not start: the list of models has not arrived yet. Connect to the "
                "internet and try again."),
    "unknown_model": "The last download could not start: this model is not offered for this computer.",
    "list_fault": _NOT_NOW,
    "no_address": _NOT_NOW,
    "check_failed": "The last download could not start: this model could not be checked. Try again.",
    "not_in_license": "The last download could not start: downloading models is not included in your license.",
    "no_models_in_edition": "The last download could not start: your edition does not include models to "
                            "download.",
    "paused": ("The last download could not start: model downloads are paused by Spectranox at the moment. "
               "Try again later."),
    "needs_link": ("The last download could not start: this model is downloaded with your license. Connect "
                   "this device to Spectranox Cloud on the License page first."),
    "cloud_offline": ("The last download could not start: Spectranox Cloud could not be reached. Check the "
                      "internet connection and try again."),
    "cloud_refused": "The last download could not start: your license does not include it. Open the License "
                     "page.",
    "cloud_busy": "The last download could not start: Spectranox Cloud is busy. Try again later.",
    "folder": ("The last download could not start: the folder chosen for model downloads cannot be used. "
               "Change that folder, then try again."),
}
MSG_JOB_FAILED = "The last download did not finish. Press Download to try again."


def job_failure_text(job):
    code = str(job.get("code") or "") if isinstance(job, dict) else ""
    return JOB_FAILURE_SENTENCES.get(code, MSG_JOB_FAILED)


# The banner over every page when the settings service gave no settings: the code -> the text.
BANNER_TEXTS = {
    "unavailable": DAEMON_DOWN_TEXT,
    "timeout": ("The Spectranox settings service did not answer in time: showing the last known state, "
                "changes are disabled"),
    "denied": ("This user account may not change the Spectranox settings: showing the last known state, "
               "changes are disabled"),
    "part_missing": ("A part of Spectranox Settings is missing on this computer: showing what can be read, "
                     "changes are disabled"),
}
BANNER_OTHER = ("The settings could not be read from the Spectranox settings service: showing the last "
                "known state, changes are disabled")


def banner_view(snap):
    """The text of the banner, '' when the settings service answered."""
    if not isinstance(snap, dict) or snap.get("daemon"):
        return ""
    return BANNER_TEXTS.get(str(snap.get("reason") or "unavailable"), BANNER_OTHER)


def with_settings(snap, partial):
    """A copy of *snap* whose settings also hold *partial* (what a form holds but has not
    saved yet), so a test of unsaved values is explained by those values."""
    def merge(base, over):
        out = dict(base) if isinstance(base, dict) else {}
        for k, v in (over or {}).items():
            out[k] = merge(out.get(k), v) if isinstance(v, dict) else v
        return out
    out = dict(snap) if isinstance(snap, dict) else {}
    out["settings"] = merge(out.get("settings"), partial if isinstance(partial, dict) else {})
    return out


def plan_name(plan):
    """The name of the plan of a license. The license record holds the plan as a word or as
    a small record; only its name is for the screen."""
    if isinstance(plan, dict):
        plan = next((plan.get(k) for k in ("name", "label", "title") if isinstance(plan.get(k), str)), "")
    if isinstance(plan, str):
        return shown(plan)[:60]
    return ""


# =============================================================================
# Plans (pure): what the License page shows of the plans
# =============================================================================
# The plans and their prices come from the website through the shared library
# (spectranox_plans: fetch and cards). This window decides nothing about a license here:
# it shows the plans and sends the person to the website, where a plan is changed.
#
# The names and the lines of a plan are shown as the library hands them on. The library has
# cleaned them already (llm/spectranox_plans.py, clean_text): looking at them a second time
# here replaced names the website had changed and left out ordinary lines.

PLANS_REFRESH_SECONDS = 60          # used when the library does not say (its REFRESH_SECONDS)
PLANS_FETCH_TIMEOUT = 10.0          # used when the library does not say (the timeout of its fetch)
PLANS_DEADLINE_SPARE = 5.0          # added to the library's own last moment (2 x timeout)
PLANS_WAITING_MOST = 3              # loads that never came back, after which no new one is started
PLANS_PER_ROW = 3
PLANS_MOST = 6
PLAN_LINES_MOST = 12
PLAN_BUTTONS = {"current": "Your plan", "upgrade": "Upgrade", "downgrade": "Downgrade", "get": "Get this plan",
                "renew": "Renew"}
# The free (student) edition's acquire button reads "Start For Free" (kept equal to the shared
# library's spectranox_plans.FREE_BUTTON).
PLAN_FREE_BUTTON = "Start For Free"
PLAN_CHIPS = {"current": "Your plan", "renew": "Your plan until now", "best": "Recommended"}


def _plan_get_button(is_free):
    """The acquire button for a plan: "Start For Free" for the free edition, else "Get this plan"."""
    return PLAN_FREE_BUTTON if is_free else PLAN_BUTTONS["get"]
PLAN_LINE_KINDS = ("computers", "model", "online", "offline", "scan", "more")
PLAN_LIMIT_KINDS = ("offline",)     # a line that names a limit: a neutral dot, not a check mark
PLAN_ENDED_STATUSES = ("expired", "revoked")        # the license is there, but can no longer be used
PLANS_SITE_BUTTON = "Open the plans page on the website"
PLANS_FORCE_ENV = "SPECTRANOX_PLANS_STATE"      # the stand-in only: offline, server_problem, not_available,
                                                # loading (an answer that never comes)
PLANS_DEADLINE_ENV = "SPECTRANOX_PLANS_DEADLINE"    # the stand-in only: seconds until a load is given up
PLANS_OFFER_ENV = "SPECTRANOX_PLANS_OFFER"      # the stand-in only: "all", "group" or "user" puts an offer on
                                                # the Security Edition (without it the stand-in has no offer)
PLANS_SERVICE_SECONDS = 19.0        # the settings service is back before this when it asks the website

# An offer: a lower price for a time, for everyone or for one user. The website decides it, the
# shared library believes it or leaves it out (spectranox_plans._offer); this window shows it.
PLAN_OFFER_LABEL_MOST = 40
PLAN_OFFER_SCOPES = ("all", "group", "user")
PLAN_OFFER_ONLY_YOU = "This offer is only for you."
PLAN_OFFER_FIELDS = ("label", "price_text", "was_text", "ends_text", "save_text", "save_paise", "scope", "banner")
PLAN_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
               "October", "November", "December")
_PLAN_OFFER_ID_RE = re.compile(r"[a-z0-9-]{1,32}")
_PLAN_ENDS_RE = re.compile(r"Ends (?:[1-9]|[12][0-9]|3[01]) (?:" + "|".join(PLAN_MONTHS) + r")(?: 2[0-9]{3})?")
_PLAN_DAY_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")

# One sentence of this window for each code of the library. Never the text that came with it.
PLANS_SENTENCES = {
    "offline": "The plans could not be loaded because this computer could not reach Spectranox. Check the "
               "internet connection and press Refresh.",
    "server_problem": "The plans could not be loaded right now. Press Refresh to try again, or open the plans "
                      "page on the website.",
    "not_available": "The plans cannot be shown here yet. Open the plans page on the website to see them.",
}
MSG_PLANS = PLANS_SENTENCES["server_problem"]
MSG_PLANS_OLD = "The prices could not be checked just now. These are the plans from the last check."
MSG_PLANS_LOADING = "Loading the plans"
MSG_PLANS_CHECKING = "Checking the plans and prices"
MSG_PLANS_OPENED = "The website is opening in the browser. You finish the change there."
MSG_PLANS_NO_BROWSER = "The browser could not be opened. Try again."
MSG_PLANS_WHERE = "A plan is changed on the Spectranox website. The button of a plan opens it in the browser."
PLANS_HEADING = "Plans"
PLAN_NOW_NONE = "This computer has no license yet."
PLAN_NOW_NOT_ACTIVE = "Its license is not active."      # short: one line beside "Prices checked"
# A license that is there but can no longer be used: what happened to it, by its status.
PLAN_NOW_ENDED = {"expired": "The license of this computer has run out.",
                  "revoked": "The license of this computer was taken back."}
PLAN_ENDED_CHOOSE = "Choose a plan to use this computer with a license again."

_PLAN_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,39}")
_PLAN_PATH_RE = re.compile(r"[A-Za-z0-9_-]{1,40}")
_PLAN_PRICE_RE = re.compile(r"\u20b9 ?[0-9]{1,3}(?:,[0-9]{2,3})*(?:\.[0-9]{2})?")
_PLAN_PER_RE = re.compile(r"a year|a month|for (?:[1-9][0-9]?|1[01][0-9]|120) months")
_TEST_HOSTS = ("127.0.0.1", "localhost", "10.0.2.2")

# What the stand-in shows: the plans as the shared library reads them from the website's own
# wording of 24 December 2026 (live-build/scripts/mock-plans-server.py serves the same). The
# real page loads every name, line and price from the website.
DEMO_PLANS = (
    {"id": "student", "label": "Free Edition", "rank": 1, "free": True, "for_sale": False,
     "price_text": "Free", "per_text": "", "offer": None,
     "lines": [{"kind": "computers", "text": "1 computer"},
               {"kind": "model", "text": "On-device AI up to 8B"},
               {"kind": "offline", "text": "Works on your computer only, no online AI"},
               {"kind": "scan", "text": "Scan our practice targets"}]},
    {"id": "security", "label": "Security Edition", "rank": 2, "free": False, "for_sale": True,
     "price_text": "\u20b97,499", "per_text": "a year", "offer": None,
     "lines": [{"kind": "computers", "text": "2 computers"},
               {"kind": "model", "text": "On-device AI up to 32B"},
               {"kind": "online", "text": "Online AI, 1M tokens a month"},
               {"kind": "scan", "text": "Scan your own websites, up to 10 a month"}]},
    {"id": "enterprise", "label": "Ultimate Security Edition", "rank": 3, "free": False, "for_sale": True,
     "price_text": "\u20b916,499", "per_text": "a year", "offer": None,
     "lines": [{"kind": "computers", "text": "5 computers"},
               {"kind": "model", "text": "On-device AI up to 92B"},
               {"kind": "online", "text": "Online AI, 10M tokens a month"},
               {"kind": "scan", "text": "Scan unlimited websites you may test"}]},
)
DEMO_PLANS_URL = "https://spectranox.in/securityos/license"
DEMO_BUY_PAGE = "https://spectranox.in/portal/security-os/buy/"
# The offer the stand-in can show (PLANS_OFFER_ENV): which plan, its name, the two prices in
# paise, and for how many days from the day of the stand-in it still runs.
DEMO_OFFER = {"plan": "security", "id": "ny2027", "label": "New Year offer", "price_paise": 499900,
              "was_paise": 749900, "days": 10}


def plan_rupees(paise):
    """749900 -> "₹7,499", grouped the Indian way, as the shared library writes a price
    (spectranox_plans.price_text). A test holds the two equal."""
    rupees, rest = divmod(int(paise), 100)
    digits = str(rupees)
    head, tail = digits[:-3], digits[-3:]
    groups = []
    while len(head) > 2:
        groups.insert(0, head[-2:])
        head = head[:-2]
    if head:
        groups.insert(0, head)
    return "\u20b9" + ",".join(groups + [tail]) + (f".{rest:02d}" if rest else "")


def plan_amount(text):
    """The paise of a price as the library writes it ("₹7,499" -> 749900), None when it is not one."""
    if not isinstance(text, str) or not _PLAN_PRICE_RE.fullmatch(text):
        return None
    whole, _, rest = text.lstrip("\u20b9 ").replace(",", "").partition(".")
    return int(whole) * 100 + int(rest or 0)


def plan_ends_text(ends, today=None):
    """"Ends 5 January" for the last day of an offer, with the year when that day is more than
    half a year away; '' without a last day. As the shared library writes it (ends_text)."""
    if not isinstance(ends, _date):
        return ""
    text = f"Ends {ends.day} {PLAN_MONTHS[ends.month - 1]}"
    if isinstance(today, _date) and (ends - today).days > 180:
        text += f" {ends.year}"
    return text


def offer_sentence(label, plan_label, price, ends, scope):
    """The one sentence of the strip above the cards:
    "New Year offer: Security Edition for ₹4,999. Ends 5 January."."""
    text = f"{label.rstrip(' .:;,!?')}: {plan_label} for {price}."
    if ends:
        text += f" {ends}."
    if scope == "user":
        text += " " + PLAN_OFFER_ONLY_YOU
    return text


def plan_day(value):
    """A day written as "2027-01-05" as a date, else None."""
    m = _PLAN_DAY_RE.fullmatch(value) if isinstance(value, str) else None
    if not m:
        return None
    try:
        return _date(int(m.group(1)), int(m.group(2)), int(m.group(3)))
    except ValueError:
        return None


def demo_offer(plan, scope, today):
    """The offer of the stand-in on *plan*, as the shared library would hand it on for a
    website that sent DEMO_OFFER; *today* is the day of the stand-in (a date)."""
    ends = today + _timedelta(days=DEMO_OFFER["days"])
    cut, was = DEMO_OFFER["price_paise"], DEMO_OFFER["was_paise"]
    offer = {"id": DEMO_OFFER["id"], "label": DEMO_OFFER["label"], "price_text": plan_rupees(cut),
             "was_text": plan_rupees(was), "ends_text": plan_ends_text(ends, today),
             "save_text": "Save " + plan_rupees(was - cut), "save_paise": was - cut,
             "scope": scope if scope in PLAN_OFFER_SCOPES else "all", "ends": ends.isoformat()}
    offer["banner"] = offer_sentence(offer["label"], plan["label"], offer["price_text"], offer["ends_text"],
                                     offer["scope"])
    return offer


def web_address(url):
    """*url* when the browser may be sent there from the plans, else ''. A secure web
    address with a host and nothing hidden in it; plain http only to this computer's own
    test addresses."""
    if not isinstance(url, str) or not 8 < len(url) <= 300:
        return ""
    if url != _printable(url) or any(c.isspace() or c in "\\\"'<>`{}|^" for c in url):
        return ""
    m = re.fullmatch(r"(https?)://([^/?#]*)([/?#].*)?", url)
    if not m or "@" in m.group(2):
        return ""
    host = m.group(2).rsplit(":", 1)[0] if re.search(r":\d{1,5}$", m.group(2)) else m.group(2)
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
        return ""
    if m.group(1) == "http" and host.lower() not in _TEST_HOSTS:
        return ""
    return url


# ---- The website, already signed in (docs/WEBSITE-SIGN-IN.md) ----
# A button that opens a page of the website first asks the settings service for an address that
# signs the person in. After SITE_WAIT_MS, or when that does not work, the ordinary page opens.
SITE_WAIT_MS = 4000
SITE_OPENING = "Opening"
WEBSITE_STATE_ENV = "SPECTRANOX_WEBSITE_STATE"          # the stand-in only: the state for a picture
WEBSITE_POLL_SECONDS = 3            # while the person connects this laptop in the browser
WEBSITE_NAME_MOST = 32
_SITE_TICKET_RE = re.compile(r"https?://[^/?#]+(?:/[A-Za-z0-9._/-]*)?/os#t=[0-9a-f]{64}")
_WEBSITE_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-\u2022*]{1,40}@[A-Za-z0-9.\-]{1,60}\.[A-Za-z]{2,24}")


def site_target(url, endpoints):
    """The name the website knows the page *url* by ("plans", "buy:security",
    "buy:security:new-year"), or "" when it is another page: that one opens as it is."""
    eps = endpoints if isinstance(endpoints, dict) else {}
    if not web_address(url):
        return ""
    if url in [eps.get(key) for key in ("plans_url", "upgrade_url", "buy_url")]:
        return "plans"
    page = web_address(eps.get("buy_page"))
    if not page or not url.startswith(page):
        return ""
    m = re.fullmatch(r"/?([a-z]{1,40})(?:\?offer=([a-z0-9-]{1,32}))?", url[len(page.rstrip("/")):])
    if not m:
        return ""
    return "buy:" + m.group(1) + (":" + m.group(2) if m.group(2) else "")


def site_ticket(answer):
    """The address in an answer of the settings service, or "" when it is not one that signs in."""
    url = web_address(answer.get("url")) if isinstance(answer, dict) else ""
    return url if url and _SITE_TICKET_RE.fullmatch(url) else ""


def value_waits(state):
    """Is the person connecting this laptop in the browser right now?"""
    return isinstance(state, dict) and state.get("waiting") is True and state.get("linked") is not True


def website_view(state, busy="", note=""):
    """The "Website account" card. *state* is None (not known yet), an answer of website.status,
    or {"code"} of a failure. *busy* is "connect", "disconnect" or ""; *note* a sentence about the
    last press that did not work."""
    st = state if isinstance(state, dict) else {}
    code = str(st.get("code") or "")
    out = {"text": "Not connected", "sub": "Connect once, and the website opens with you signed in.",
           "warn": False, "buttons": [("connect", "Connect", True)]}
    if state is None:
        out.update(text="Checking the connection", sub="This takes a moment.",
                   buttons=[("connect", "Connect", False)])
    elif st.get("linked") is True:
        name = " ".join(_printable(st.get("name") if isinstance(st.get("name"), str) else "").split())
        name = name if len(name) <= WEBSITE_NAME_MOST else name[:WEBSITE_NAME_MOST - 1].rstrip() + "\u2026"
        email = st.get("email") if isinstance(st.get("email"), str) else ""
        email = email if _WEBSITE_EMAIL_RE.fullmatch(email) and re.search("[*\u2022]", email.split("@")[0]) else ""
        out.update(text=name or "Connected", sub=email or "This laptop is connected to your website account.",
                   buttons=[("account", "Open account", True), ("disconnect", "Disconnect", True)])
    elif st.get("waiting") is True:
        out.update(text="Finish in the browser", sub="Sign in there and press Connect.",
                   buttons=[("connect", "Open again", True)])
    elif code:
        out.update(sub=error_message(BackendError(code), "website.status"))
        if code in ("website_offline", "website_service_problem", "website_refused", "timeout", "rate",
                    "unavailable", "error"):
            out.update(text="Not known right now", buttons=[("check", "Check again", True)])
        else:
            out.update(buttons=[("connect", "Connect", False)])
    if busy:
        words = {"connect": SITE_OPENING, "account": SITE_OPENING, "disconnect": "Disconnecting"}
        out["buttons"] = [(key, words[key] if key == busy else text, False) for key, text, _on in out["buttons"]]
    elif note:
        out.update(sub=note, warn=True)
    return out


def plans_site(endpoints):
    """The address of the plans page on the website ('' when none is known)."""
    eps = endpoints if isinstance(endpoints, dict) else {}
    for key in ("plans_url", "upgrade_url", "buy_url"):
        url = web_address(eps.get(key))
        if url:
            return url
    return ""


def current_plan(snap):
    """(the id of the edition this computer has, True when it has a license, True when that
    license can be used).

    A license that was never entered counts as no plan: every plan is then one to get. A
    license that has run out or was taken back is still the plan of this computer, but it can
    no longer be used: its card says "Renew". A license that is only held back (suspended, a
    check that is overdue) keeps its plan."""
    ent = _ent(snap)
    status = str(ent.get("status") or "unlicensed")
    eid = ent.get("edition")
    if status == "unlicensed" or not isinstance(eid, str) or not _PLAN_ID_RE.fullmatch(eid):
        return None, False, True
    return eid, True, status not in PLAN_ENDED_STATUSES or bool(place_code(ent))


def stand_in_buy_address(buy_page, plan_id, offer_id=""):
    """The page of the website that sells one plan, as the shared library builds it
    (buy_address): the id is one piece of the path, never a part of the host name. With the id
    of an offer the address ends in "?offer=<id>", so that the website charges that price."""
    page = web_address(buy_page)
    if not page or not isinstance(plan_id, str) or not _PLAN_PATH_RE.fullmatch(plan_id) or \
            "?" in page or "#" in page:
        return ""
    m = re.fullmatch(r"(https?://[^/]*)(/.*)?", page)
    path = m.group(2) or ""
    url = m.group(1) + (path if path.endswith("/") else path + "/") + plan_id
    if isinstance(offer_id, str) and _PLAN_OFFER_ID_RE.fullmatch(offer_id):
        url += "?offer=" + offer_id
    return url


def stand_in_card_offer(plan, today=None):
    """The offer of a plan as a card carries it (the library's _card_offer), or None: no
    offer, a plan that is free or not sold here, or an offer whose last day has passed."""
    offer = plan.get("offer")
    if not isinstance(offer, dict) or not plan.get("for_sale") or plan.get("free") is True:
        return None
    if isinstance(today, _date) and offer.get("ends"):
        ends = plan_day(offer.get("ends"))
        if ends is None or ends < today:
            return None
    try:
        return {key: offer[key] for key in PLAN_OFFER_FIELDS}
    except KeyError:
        return None


def stand_in_cards(plans, current_id, endpoints, licensed=True, usable=True, today=None, current_rank=None):
    """The cards the shared library makes from the plans (spectranox_plans.cards), for the
    stand-in backend, which loads no library. A test holds the two equal."""
    eps = endpoints if isinstance(endpoints, dict) else {}
    plans_page = web_address(eps.get("plans_url"))
    plans = [p for p in plans if isinstance(p, dict)] if isinstance(plans, (list, tuple)) else []
    mine = None
    if licensed and isinstance(current_id, str):
        mine = next((p for p in plans if p.get("id") == current_id), None)
        if mine is None and current_id and usable and type(current_rank) is int and 0 <= current_rank <= 1000:
            mine = {"id": current_id, "rank": current_rank}      # in use, and hidden on the website
    renew = mine is not None and not usable
    if renew:
        main = mine                                    # the plan to renew
    elif mine is not None:                             # the next plan above the one in use
        main = min((p for p in plans if p["rank"] > mine["rank"]), key=lambda p: p["rank"], default=None)
    else:                                              # no license: the lowest plan that is sold
        main = min((p for p in plans if p.get("for_sale")), key=lambda p: p["rank"], default=None)
    out = []
    for p in plans:
        if mine is None:
            action = "get"
        elif p["id"] == mine["id"]:
            action = "renew" if renew else "current"
        elif p["rank"] > mine["rank"]:
            action = "upgrade"
        elif p["rank"] < mine["rank"]:
            action = "downgrade"
        else:
            action = "get"
        offer = stand_in_card_offer(p, today)
        offer_id = p["offer"]["id"] if offer else ""
        url = ""
        if action != "current":
            own = stand_in_buy_address(eps.get("buy_page"), p["id"], offer_id) if p.get("for_sale") else ""
            url = own or plans_page
        is_free = p.get("free") is True
        button = _plan_get_button(is_free) if action == "get" else PLAN_BUTTONS[action]
        out.append({"id": p["id"], "label": p["label"], "price_text": p["price_text"], "per_text": p["per_text"],
                    "lines": [dict(line) for line in p["lines"]], "current": action in ("current", "renew"),
                    "action": action, "button": button, "url": url, "free": is_free, "offer": offer,
                    "emphasis": p is main})
    return out


def plan_offer_view(card, price):
    """The offer of a card as the page shows it, or None when the card has none that can be
    shown. *price* is the price of the card as the page shows it.

    The page checks what is its own: the two prices are prices, the lower one is lower, the
    normal one is the price of the card, the saving is the difference, the last day reads
    "Ends 5 January", and the name is a short text without a sign that is not seen."""
    offer = card.get("offer")
    was = plan_amount(price)
    if not isinstance(offer, dict) or was is None or card.get("free") is True:
        return None
    label = offer.get("label")
    if not isinstance(label, str) or not label.strip() or label != _printable(label).strip() or \
            len(label) > PLAN_OFFER_LABEL_MOST or any(c in label for c in "<>&\n\t"):
        return None
    cut = plan_amount(offer.get("price_text"))
    if cut is None or not 0 < cut < was or offer.get("was_text") != price:
        return None
    if offer.get("save_text") != "Save " + plan_rupees(was - cut):
        return None
    ends = offer.get("ends_text")
    if not isinstance(ends, str) or (ends and not _PLAN_ENDS_RE.fullmatch(ends)):
        return None
    scope = offer.get("scope")
    if scope not in PLAN_OFFER_SCOPES:
        return None
    return {"label": label, "price": offer["price_text"], "was": price, "ends": ends,
            "save": offer["save_text"], "saved": was - cut, "scope": scope}


def offer_banner(views):
    """The sentence of the strip above the cards, from the offer that saves the most money
    (the first of them when two save the same); '' when no card has an offer."""
    best = None
    for v in views:
        o = v.get("offer")
        if o and (best is None or o["saved"] > best[1]["saved"]):
            best = (v, o)
    if best is None:
        return ""
    v, o = best
    return offer_sentence(o["label"], v["label"], o["price"], o["ends"], o["scope"])


def plan_card_view(card, site=""):
    """One card of the plans from a card of the library, or None when it is not one.

    The name and the lines are shown as they were sent: the library has cleaned them, and
    nothing here changes, replaces or leaves out a text. A price is the library's own writing
    of a number ("Free", "Price on request", a rupee amount); anything else is not shown as a
    price. An address is checked again before the browser is sent there."""
    if not isinstance(card, dict) or not isinstance(card.get("id"), str) or \
            not _PLAN_ID_RE.fullmatch(card["id"]):
        return None
    label = card.get("label")
    if not isinstance(label, str) or not label.strip():
        return None                                     # a plan without a name is not a card
    price = _printable(card.get("price_text") if isinstance(card.get("price_text"), str) else "").strip()
    if price not in ("Free", "Price on request") and not _PLAN_PRICE_RE.fullmatch(price):
        price = "Price on the website"
    per = card.get("per_text") if isinstance(card.get("per_text"), str) else ""
    if price in ("Free", "Price on request", "Price on the website") or not _PLAN_PER_RE.fullmatch(per):
        per = ""
    lines = []
    for line in (card.get("lines") if isinstance(card.get("lines"), (list, tuple)) else ()):
        if len(lines) >= PLAN_LINES_MOST:
            break
        if not isinstance(line, dict) or not isinstance(line.get("text"), str) or not line["text"].strip():
            continue
        kind = line.get("kind") if line.get("kind") in PLAN_LINE_KINDS else "more"
        lines.append({"kind": kind, "text": line["text"], "limit": kind in PLAN_LIMIT_KINDS})
    action = card.get("action") if card.get("action") in PLAN_BUTTONS else "get"
    url = "" if action == "current" else (web_address(card.get("url")) or site)
    is_free = card.get("free") is True
    button = _plan_get_button(is_free) if action == "get" else PLAN_BUTTONS[action]
    return {"id": card["id"], "label": label, "price": price, "per": per, "lines": lines, "action": action,
            "offer": plan_offer_view(card, price),
            "button": button, "current": action in ("current", "renew"), "url": url,
            "enabled": bool(url), "chip": "", "free": is_free,
            # The main choice is the one the library names ("emphasis"), and no other.
            "recommended": card.get("emphasis") is True, "style": "secondary"}


def plans_view(snap, loaded, cards=None, stale=False):
    """What the License page shows of the plans.

    *loaded* is the last answer of the backend ({"ok", "code", "plans", "fetched"}), or None
    while the first one is on its way. *cards* are the library's cards for the plans that are
    shown: of this answer, or of the last good one when *stale* (a later check did not work).
    """
    snap = snap if isinstance(snap, dict) else {}
    site = plans_site(snap.get("endpoints"))
    current, has, usable = current_plan(snap)
    views = []
    for card in (cards if isinstance(cards, (list, tuple)) else ()):
        v = plan_card_view(card, site)
        if v is not None and v["id"] not in [x["id"] for x in views]:
            views.append(v)
        if len(views) >= PLANS_MOST:
            break
    # One plan at most is the plan of this computer, and one at most is the main choice: the
    # one the library named, never a step down and never the plan that is in use.
    if not has:
        # A computer without a license runs as the Free Edition (the License page says so): the
        # free plan is the plan in use here, and "Start For Free" has nothing left to start.
        # The license screen keeps that button: there the free license is still to be fetched.
        for v in views:
            if v.get("free"):
                v.update(current=True, action="current", button=PLAN_BUTTONS["current"], url="", enabled=False)
                break
    mine = led = False
    for v in views:
        if v["current"] and (mine or not (has or v.get("free"))):
            v.update(current=False, action="get", button=_plan_get_button(v.get("free")), url=site, enabled=bool(site))
        mine = mine or v["current"]
        if v["recommended"] and (led or v["action"] in ("downgrade", "current")):
            v["recommended"] = False
        led = led or v["recommended"]
        v["style"] = "primary" if v["recommended"] else "secondary"
        # The mark of a card: the plan of this computer, or the main choice.
        v["chip"] = PLAN_CHIPS.get(v["action"]) or (PLAN_CHIPS["best"] if v["recommended"] else "")
    ent = _ent(snap)
    status = str(ent.get("status") or "unlicensed")
    name = next((v["label"] for v in views if v["current"]), "")
    ended = ""
    if not has:
        now_line = f"This computer has {name} now." if name else PLAN_NOW_NONE
    elif not usable:
        now_line = PLAN_NOW_ENDED.get(status) or PLAN_NOW_ENDED["expired"]
        if views:
            # Short enough for one line beside the link to the website; that the plan was the
            # plan of this computer is said by its card ("Your plan until now").
            ended = f"Press Renew to get {name} again, or choose another plan." if name else PLAN_ENDED_CHOOSE
    else:
        name = name or plain_label(ent.get("edition_label"), "", 60) or \
            EDITIONS.get(current, {}).get("label") or ""
        now_line = f"This computer has {name} now." if name else "This computer has a license."
        if place_code(ent):
            now_line = f"Your plan is {name}." if name else "You have a license."
        if status in ("suspended", "stale") or ent.get("device_blocked") or place_code(ent):
            now_line += " " + PLAN_NOW_NOT_ACTIVE
    out = {"state": "ready", "heading": PLANS_HEADING, "now": now_line, "ended": ended, "cards": views,
           "offer_banner": offer_banner(views), "note": "", "checked": "", "site": site, "site_button": PLANS_SITE_BUTTON, "where": ""}
    if views:
        if stale:
            out["note"] = MSG_PLANS_OLD
        return out
    out["cards"] = []
    if loaded is None:
        out.update(state="loading", note=MSG_PLANS_LOADING)
        return out
    code = loaded.get("code") if isinstance(loaded, dict) else ""
    if isinstance(loaded, dict) and loaded.get("ok"):
        code = "not_available"          # an answer without one plan that can be shown
    out.update(state="problem", note=PLANS_SENTENCES.get(code) or MSG_PLANS)
    return out


# ---- Banners of the website (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2) ----
# The settings service asks the website and keeps what came back; the shared library checked
# every word of it. A button does three things only: show the plans, open one plan on the
# website the way the button of its card does, or show the notices.
BANNERS_ENV = "SPECTRANOX_BANNERS"              # the stand-in only: styles for a picture ("offer,info,warning")
BANNER_LOOKS = {"info": ("info", "info"), "offer": ("good", "coin"), "warning": ("warn", "warning")}
BANNERS_MOST = 6


def banners_view(snap, place, cards=()):
    """The banners of one page ("plans" or "licence"), the first one first. *cards* are the cards of
    the Plans page. A button that would lead nowhere is left out: "plans" on the page of the plans,
    and a plan that is hidden or in use there."""
    given = snap.get("banners") if isinstance(snap, dict) else None
    given = given.get(place) if isinstance(given, dict) else None
    out = []
    for b in given[:BANNERS_MOST] if isinstance(given, list) else ():
        if not isinstance(b, dict) or not isinstance(b.get("style"), str) or b["style"] not in BANNER_LOOKS:
            continue
        title, text = (b.get(key) if isinstance(b.get(key), str) else "" for key in ("title", "text"))
        if not title or not text:
            continue
        button = b.get("button") if isinstance(b.get("button"), dict) else {}
        label, target, edition = (button.get(key) for key in ("label", "target", "edition"))
        if not isinstance(label, str) or not label.strip():
            button = None
        elif target == "notices":
            button = {"label": label, "target": target, "edition": ""}
        elif target == "plans" and place != "plans":
            button = {"label": label, "target": target, "edition": ""}
        elif target == "edition" and isinstance(edition, str) and _PLAN_ID_RE.fullmatch(edition):
            there = next((c for c in cards if c["id"] == edition), None)
            current, _has, usable = current_plan(snap)
            leads = there is not None and there["enabled"] if place == "plans" else not (edition == current and usable)
            button = {"label": label, "target": target, "edition": edition} if leads else None
        else:
            button = None
        out.append({"id": str(b.get("id") or ""), "style": b["style"], "title": title, "text": text, "button": button})
    return out


def demo_banners(styles):
    """The banners of the stand-in, one for each style that is asked for ("long": the longest
    words a banner can have)."""
    known = {
        "offer": ("Year end offer", "Security Edition costs less until 31 December.",
                  {"label": "Get Security Edition", "target": "edition", "edition": "security"}),
        "info": ("New class dates", "The next classes start on 12 January.",
                 {"label": "Read more", "target": "notices"}),
        "warning": ("Prices change soon", "New prices start on 1 January.",
                    {"label": "See the plans", "target": "plans"}),
        "long": ("W" * 60, " ".join(["Everyone"] * 15) + " today", {"label": "Get Security Edition now",
                                                                    "target": "edition", "edition": "security"}),
        "plain": ("Welcome", "Thank you for using Spectranox.", None)}
    out = []
    for n, name in enumerate(s.strip() for s in styles.split(",")):
        if name in known:
            title, text, button = known[name]
            out.append({"id": f"b-{n:012x}", "title": title, "text": text, "ends": "", "scope": "all",
                        "style": name if name in BANNER_LOOKS else "info", "places": ["plans", "licence"],
                        "button": button})
    return out


def plans_checked_text(loaded, now=None):
    """'Prices checked just now' for the answer the page shows ('' when it shows none)."""
    if not isinstance(loaded, dict) or not loaded.get("ok"):
        return ""
    ts = loaded.get("fetched")
    if isinstance(ts, bool) or not isinstance(ts, (int, float)) or ts <= 0:
        return ""
    return "Prices checked " + relative_time(ts, now)


# =============================================================================
# View models (pure)
# =============================================================================

def _ent(snap):
    ent = snap.get("ent") if isinstance(snap, dict) else None
    return ent if isinstance(ent, dict) else {}


def features(ent):
    f = ent.get("features") if isinstance(ent, dict) else None
    return f if isinstance(f, dict) else {}


def kill(ent):
    k = ent.get("kill") if isinstance(ent, dict) else None
    return k if isinstance(k, dict) else {}


def cloud_allowed(ent):
    return bool(features(ent).get("ai.cloud")) and not kill(ent).get("cloud")


def byo_allowed(ent):
    return bool(features(ent).get("ai.byo")) and not kill(ent).get("byo")


def downloads_allowed(ent):
    return bool(features(ent).get("models.download")) and not kill(ent).get("downloads")


def license_off(ent):
    """Why the license switches the AI features off ('' when it does not)."""
    if not isinstance(ent, dict):
        return ""
    if ent.get("device_blocked"):
        return "this device is blocked"
    status = ent.get("status")
    if status == "stale":
        return "the license check is overdue"
    if place_code(ent):
        return PLACE_OFF[place_code(ent)]
    if status in BAD_STATUSES:
        return f"this license is {status}"
    return ""


def fmt_progress(done, total):
    """'0.9 GB of 2.4 GB' (one unit for both numbers when the total is a gigabyte or more)."""
    try:
        done, total = max(0, int(done or 0)), max(0, int(total or 0))
    except (TypeError, ValueError):
        return ""
    if total >= 1024 ** 3:
        return f"{done / 1024 ** 3:.1f} GB of {total / 1024 ** 3:.1f} GB"
    return f"{fmt_bytes(done)} of {fmt_bytes(total)}"


def tier_ids(tiers):
    return [str(r.get("id")) for r in tiers or [] if isinstance(r, dict) and r.get("id")]


def tier_label(tid, tiers=TIERS):
    for r in tiers or []:
        if isinstance(r, dict) and r.get("id") == tid:
            return plain_label(r.get("label")) or plain_label(str(tid or "").upper(), "Unnamed")
    return plain_label(str(tid or "").upper(), "Unnamed")


def edition_needed(tid, editions, tiers):
    """The label of the smallest edition that includes tier *tid*, or ''."""
    ids = tier_ids(tiers) or [t["id"] for t in TIERS]
    if tid not in ids:
        return ""
    rank = ids.index(tid)
    eds = editions if isinstance(editions, dict) and editions else EDITIONS
    for key, ed in sorted(eds.items(), key=lambda kv: (kv[1] or {}).get("rank", 99)):
        cap = (ed or {}).get("max_tier")
        if cap in ids and ids.index(cap) >= rank:
            return plain_label(ed.get("label")) or plain_label(key)
    return ""


def job_for(model_id, jobs):
    """The newest job for *model_id* (jobs are listed newest first)."""
    if not model_id:
        return None
    for job in jobs or []:
        if isinstance(job, dict) and job.get("model_id") == model_id:
            return job
    return None


def active_job(model_id, jobs):
    job = job_for(model_id, jobs)
    return job if job and job.get("stage") in ACTIVE_STAGES else None


def job_fraction(job):
    total = job.get("total_bytes") or 0
    done = job.get("done_bytes") or 0
    try:
        return max(0.0, min(1.0, float(done) / float(total))) if total else 0.0
    except (TypeError, ValueError):
        return 0.0


def job_status(job):
    stage = job.get("stage")
    if stage == "downloading" and job.get("total_bytes"):
        return f"Downloading, {int(job_fraction(job) * 100)}%"
    return STAGE_TEXT.get(stage, "Working" if stage else "")


def default_tier(tiers, jobs=(), wanted=None):
    """The tile selected when the page opens."""
    ids = tier_ids(tiers)
    if wanted in ids:
        return wanted
    for r in tiers or []:
        if r.get("model_id") and active_job(r.get("model_id"), jobs):
            return r["id"]
    for key in ("active", "recommended"):
        for r in tiers or []:
            if r.get(key):
                return r["id"]
    return ids[0] if ids else None


def tile_view(row, ent, editions, tiers, jobs=(), selected=None):
    """What one model-size tile shows."""
    state = row.get("state")
    size = fmt_mb(row.get("size_mb"))
    version = plain_version(row.get("installed_version"))
    status, note, badge, where = "", "", None, None
    if state in ("active", "installed", "update"):
        status = f"Installed, version {version}" if version else "Installed"
        if state == "active":
            badge = {"text": "In use", "kind": "blue"}
        elif state == "update":
            badge = {"text": "Update available", "kind": "warn"}
        where = {"text": "On this device", "icon": "download"}
    elif state == "available":
        status = f"Download, {size}" if size else "Ready to download"
        if not row.get("disk_ok", True):
            badge = {"text": "Not enough disk space", "kind": "warn"}
        if row.get("fit") in ("gpu", "cpu"):
            where = {"text": "On this device", "icon": "download"}
    elif state == "too_large":
        status = "Needs more memory than this device has"
        if row.get("cloud") and cloud_allowed(ent):
            note = "Runs in Spectranox Cloud"
            where = {"text": "Cloud", "icon": "cloud"}
    elif state == "locked":
        needed = edition_needed(row.get("id"), editions, tiers)
        status = f"{needed} needed" if needed else "Not included in your edition"
    elif state == "unreleased":
        status = "Not released yet"
    else:
        status = "Not available" if state else ""
    job = active_job(row.get("model_id"), jobs)
    if job:
        status = job_status(job)
    return {"id": row.get("id"), "label": plain_label(row.get("label")) or tier_label(row.get("id")),
            "state": state,
            "status": status, "note": note, "badge": badge, "where": where,
            "recommended": bool(row.get("recommended")), "selected": row.get("id") == selected,
            "dim": state in ("locked", "unreleased"), "lock": state == "locked",
            "tooltip": shown(row.get("lock_reason"))}


def detail_view(row, ent, endpoints=None, jobs=(), writable=True):
    """The strip under the tile grid: sentences, progress and actions for the selected tier."""
    endpoints = endpoints if isinstance(endpoints, dict) else {}
    state = row.get("state")
    label = plain_label(row.get("label")) or tier_label(row.get("id"))
    size = fmt_mb(row.get("size_mb"))
    lines, actions, progress = [], [], None
    ai_ok = bool(features(ent).get("ai.offline"))
    dl_ok = downloads_allowed(ent)
    mid = row.get("model_id")
    reason = sentence(shown(row.get("fit_reason")))

    def act(aid, text, style="primary", write=True, enabled=True):
        actions.append({"id": aid, "label": text, "style": style, "write": write,
                        "enabled": bool(enabled and (writable or not write))})

    if state == "active":
        if reason:
            lines.append((reason, "info"))
        lines.append(("Spectranox AI uses this model now.", "good"))
    elif state in ("installed", "update"):
        if reason:
            lines.append((reason, "info"))
        if state == "update":
            newer, have = plain_version(row.get("version")), plain_version(row.get("installed_version"))
            lines.append((f"Version {newer} is available; version {have} is installed." if newer and have
                          else "A newer version of this model is available.", "warn"))
            act("download", f"Update ({size})" if size else "Update", enabled=dl_ok)
        act("use", "Use this model", "primary" if state == "installed" else "secondary", enabled=ai_ok)
        act("remove", "Remove", "secondary")
    elif state == "available":
        if reason:
            lines.append((reason, "info"))
        if not row.get("disk_ok", True):
            lines.append(("There is not enough free disk space for this download.", "warn"))
        if not dl_ok:
            off = license_off(ent)
            lines.append((f"Model downloads are switched off: {off}." if off else
                          "Model downloads are switched off for this license.", "warn"))
        act("download", f"Download ({size})" if size else "Download", enabled=dl_ok and row.get("disk_ok", True))
    elif state == "too_large":
        if reason:
            lines.append((reason, "warn"))
        if row.get("cloud") and cloud_allowed(ent):
            lines.append(("It can run in Spectranox Cloud instead: choose Online above.", "info"))
        else:
            lines.append(("This device cannot run it.", "info"))
    elif state == "locked":
        lines.append((sentence(shown(row.get("lock_reason"))) or
                      f"Your edition does not include the {label} model.", "info"))
        url = endpoints.get("upgrade_url") or ""
        act("upgrade", "Upgrade edition", "primary", write=False, enabled=bool(url))
        if not url:
            lines.append(("Contact Spectranox to upgrade your edition.", "info"))
    elif state == "unreleased":
        lines.append((f"Spectranox has not released a {label} model yet.", "info"))

    job = active_job(mid, jobs)
    if job:
        actions = []
        stage = job.get("stage")
        if stage == "downloading":
            total = job.get("total_bytes") or 0
            if total:
                text = fmt_progress(job.get("done_bytes"), total)
                speed = fmt_speed(job.get("speed_bps"))
                if speed:
                    text += f", {speed}"
            else:
                text = "Starting the download"
        elif stage == "verifying":
            text = "Verifying the download"
        elif stage == "installing":
            text = "Installing"
        else:
            text = "Waiting to start"
        progress = {"fraction": job_fraction(job) if stage == "downloading" else (1.0 if stage == "installing" else
                                                                                  0.0 if stage == "queued" else 1.0),
                    "pulse": stage in ("verifying", "installing"), "text": text, "stage": STAGE_TEXT.get(stage, ""),
                    "job": job.get("id")}
        act("cancel", "Cancel", "secondary", enabled=stage in ("queued", "downloading", "verifying"))
    else:
        last = job_for(mid, jobs)
        if last and last.get("stage") == "failed" and state in ("available", "update"):
            lines.append((job_failure_text(last), "error"))
    title = f"{label} model"
    if row.get("params_b"):
        title += f" ({_one_decimal(float(row['params_b']))} billion parameters)"
    return {"id": row.get("id"), "title": title, "lines": lines, "actions": actions, "progress": progress,
            "model_id": mid}


def hardware_view(hw, rec=None, tiers=TIERS):
    """The three cells, the storage line, the recommendation and the graphics note."""
    hw = hw if isinstance(hw, dict) else {}
    rec = rec if isinstance(rec, dict) else {}
    gpus = [g for g in hw.get("gpus") or [] if isinstance(g, dict)]
    if gpus:
        g = next((x for x in gpus if x.get("accelerated")), gpus[0])
        value = g.get("name") or "Graphics adapter"
        if g.get("vram_mb"):
            value += f", {fmt_mb(g['vram_mb'])}"
        note = "Runs AI" if g.get("accelerated") else "Not used for AI"
        if len(gpus) > 1:
            note += f" ({len(gpus)} graphics adapters)"
    else:
        value, note = "No graphics card", "AI runs on the processor"
    cells = [{"title": "Graphics", "value": value, "note": note,
              "kind": "good" if gpus and any(x.get("accelerated") for x in gpus) else "info"}]
    ram = hw.get("ram_mb") or 0
    cells.append({"title": "Memory", "value": fmt_mb(ram) if ram else "Unknown",
                  "note": f"{fmt_mb(hw.get('ram_available_mb'))} free" if hw.get("ram_available_mb") else "",
                  "kind": "info"})
    cpu = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
    threads = int(cpu.get("threads") or 0)
    cnote = plural(threads, "thread") if threads else ""
    if cpu.get("avx2"):
        cnote += ", AVX2" if cnote else "AVX2"
    vm = hw.get("vm") if isinstance(hw.get("vm"), dict) else {}
    if vm.get("virtual"):
        cnote += ", virtual machine" if cnote else "Virtual machine"
    cells.append({"title": "Processor", "value": short_cpu(cpu.get("model")) or "Unknown processor",
                  "note": cnote, "kind": "info"})
    st = hw.get("storage") if isinstance(hw.get("storage"), dict) else {}
    if st.get("kind") == "ram" or (st.get("live") and not st.get("persistent")):
        storage = "This is a live session: models are kept in memory and are lost at shutdown"
    elif st.get("free_mb"):
        storage = f"Models are kept on disk, {fmt_mb(st['free_mb'])} free"
    else:
        storage = "Models are kept on disk"
    given = str(rec.get("why") or "").strip()
    why = "" if rec.get("code") == "not_checked" else shown(given)
    if rec.get("tier"):
        recommendation = f"Recommended: {sentence(why)}" if why else \
            f"Recommended for this device: {tier_label(rec['tier'], tiers)}."
    elif why:
        recommendation = sentence(why)
    elif given or rec.get("code") == "not_checked":
        # The code says so, or the remark is not plain words: the check of this computer did not work.
        recommendation = "This computer could not be checked, so no model size is recommended. Choose one yourself."
    else:
        recommendation = ""
    gpu_note = ""
    for g in gpus:
        if not g.get("accelerated") and g.get("vendor") in ("nvidia", "amd", "vm") and shown(g.get("why")):
            gpu_note = sentence(shown(g["why"]))
            break
    return {"cells": cells, "storage": storage, "recommendation": recommendation, "gpu_note": gpu_note}


LICENSE_LONG_ROWS = ("Reason",)     # rows of the License page that may need a whole line
LICENSE_CELL_MOST = 40              # a longer value of such a row gets the whole line
# The gaps of the License page, in design px: above the page, above the details of the license,
# above the heading of the plans, above the cards. Smaller than on the other pages (26, 14, 16,
# 10 before), so that the three plans stay whole on the first screen of a 1366 x 768 display
# also under the bar that says the settings service cannot be reached.
LICENSE_GAPS = {"top": 10, "details": 6, "plans": 8, "cards": 6}

STATUS_PILLS = {"active": ("Active", "good"), "suspended": ("Suspended", "warn"), "revoked": ("Revoked", "error"),
                "expired": ("Expired", "error"), "stale": ("Check overdue", "warn"),
                "unlicensed": ("Not activated", "neutral")}


def license_view(snap, now=None):
    ent = _ent(snap)
    state = snap.get("state") if isinstance(snap.get("state"), dict) else {}
    lic = state.get("license") if isinstance(state.get("license"), dict) else {}
    status = str(ent.get("status") or lic.get("status") or "unlicensed")
    if ent.get("device_blocked") or lic.get("device_blocked"):
        pill = ("Device blocked", "error")
    elif place_code(ent):
        pill = PLACE_PILLS[place_code(ent)]
    else:
        pill = STATUS_PILLS.get(status, ("Unknown", "neutral"))
    present = bool(lic.get("present")) or status != "unlicensed"
    key_hash = str(lic.get("key_hash") or "")
    device = about_view(snap)["device"]
    expires = ent.get("expires") or lic.get("expires")
    devices = ent.get("max_devices")
    # The service leaves the key's fingerprint out for everyone but root: "present" says it as well.
    rows = [("License", "Not active on this device" if place_code(ent) else
             "Activated on this device" if key_hash or lic.get("present") else "No license activated"),
            ("Device ID", device),
            ("Expires", fmt_date(expires) if expires else ("No end date" if present else "Not activated")),
            ("Devices allowed", str(int(devices)) if not isinstance(devices, bool)
             and re.fullmatch(r"[1-9]\d{0,5}", str(devices or "")) else "Not set"),
            ("Plan", plan_name(ent.get("plan")) or "Not set")]
    # The reason is the vendor's own words (why a license was suspended). Anything in it that is
    # not plain words is left out.
    reason = shown(ent.get("status_reason") or lic.get("reason"))
    if status in BAD_STATUSES and reason:
        rows.append(("Reason", sentence(reason[:1].upper() + reason[1:])))
    known = lic.get("credits") is not None
    cr = ent.get("credits") if isinstance(ent.get("credits"), dict) else {}
    if known:
        balance = cr.get("balance") or 0
        credits = {"known": True, "text": fmt_count(balance), "unit": "credit" if balance == 1 else "credits",
                   "sub": ("Updated " + relative_time(cr.get("updated"), now)) if cr.get("updated")
                   else "Not updated yet",
                   "low": balance <= 10}
    else:
        credits = {"known": False, "text": "No credits", "unit": "",
                   "sub": "This license has no Spectranox Cloud credits.", "low": False}
    linked = bool(lic.get("cloud_linked"))
    secrets = snap.get("secrets") if isinstance(snap.get("secrets"), dict) else {}
    if isinstance(secrets.get("spectranox"), dict) and "linked" in secrets["spectranox"]:
        linked = bool(secrets["spectranox"]["linked"])
    allowed = cloud_allowed(ent)
    if linked:
        cloud = {"linked": True, "text": "Connected", "sub": "This device is connected to Spectranox Cloud.",
                 "allowed": allowed}
    elif not allowed:
        cloud = {"linked": False, "text": "Not available",
                 "sub": "Spectranox Cloud is not included in this license.", "allowed": False}
    else:
        cloud = {"linked": False, "text": "Not connected",
                 "sub": "Connect with your license key to use Spectranox Cloud models.", "allowed": True}
    cloud["present"] = present
    return {"edition": plain_label(ent.get("edition_label"), "Spectranox"),
            "pill": {"text": pill[0], "kind": pill[1]},
            "rows": rows, "credits": credits, "cloud": cloud, "status": status}


def notices_view(notices, now=None):
    out = []
    for n in notices or []:
        if not isinstance(n, dict):
            continue
        link = None
        if n.get("url_ok") and n.get("url"):
            link = {"label": str(n.get("url_label") or "Read more"), "url": str(n["url"])}
        sev = n.get("severity") if n.get("severity") in ("info", "warning", "critical") else "info"
        out.append({"id": str(n.get("id") or ""), "title": str(n.get("title") or ""),
                    "body": str(n.get("body") or ""), "severity": sev,
                    "date": relative_time(n.get("created"), now) if n.get("created") else "",
                    "unread": not n.get("read"), "link": link})
    return out


def unread_of(notices):
    return sum(1 for n in notices or [] if isinstance(n, dict) and not n.get("read"))


def policy_view(policy):
    p = policy if isinstance(policy, dict) else {}
    mode = p.get("mode") if p.get("mode") in ("open", "blocklist", "allowlist") else "open"
    private = p.get("allow_private", True) is not False
    if mode == "open":
        text = "Spectranox tools may reach any target."
    elif mode == "blocklist":
        text = "Spectranox tools may reach any target except the blocked ones below."
    else:
        text = ("Spectranox tools may reach only the targets listed below (plus your own lab network)."
                if private else "Spectranox tools may reach only the targets listed below.")
    enforcement = p.get("enforcement") or ("ai" if mode == "open" else "tools")
    how = {"ai": "The AI assistant checks every target before it runs a tool.",
           "tools": "Every scanning tool started on this device checks its targets before it runs.",
           "network": "Every scanning tool checks its targets before it runs, and the firewall of this "
                      "device blocks traffic to anything else."}.get(enforcement, "")
    allow = [str(r) for r in p.get("allow") or []]
    block = [str(r) for r in p.get("block") or []]
    invalid = [str(r) for r in p.get("invalid") or []]
    return {"mode": mode, "sentence": text, "allow": allow, "block": block,
            "private_line": ("Your own lab network (private addresses such as 192.168.x.x) is allowed as well."
                             if mode == "allowlist" and private else ""),
            "note": str(p.get("note") or ""), "how": how if mode != "open" else
            "No limits are set for this license, so nothing is checked.",
            "report": bool(p.get("report_violations")),
            "invalid": (f"{plural(len(invalid), 'rule')} from Spectranox could not be read and "
                        f"{'is' if len(invalid) == 1 else 'are'} ignored.") if invalid else ""}


def check_result_view(results, policy=None):
    """The result line of "Check a target": the target the user typed, whether it is allowed,
    and for a blocked one the rule of the license (the rules are listed on the same page)."""
    if isinstance(results, dict) and results.get("ok") is False:
        return ("The target could not be checked. Try again.", "error")
    items = results if isinstance(results, list) else [results] if isinstance(results, dict) else []
    items = [r for r in items if isinstance(r, dict)]
    if not items:
        return ("Nothing to check.", "info")
    denied = next((r for r in items if not r.get("allowed")), None)
    r = denied or items[0]
    target = str(r.get("target") or "").strip()[:200] or "This target"
    if not denied:
        return (f"{target} is allowed.", "good")
    rule = str(r.get("rule") or "").strip()[:200]
    mode = policy.get("mode") if isinstance(policy, dict) else None
    if rule:
        return (f"{target} is blocked by a rule of your license ({rule}).", "error")
    if mode == "allowlist":
        return (f"{target} is blocked: it is not one of the targets your license permits.", "error")
    return (f"{target} is blocked by your license.", "error")


# The answer of a check for updates: its code -> (the sentence, how it is shown). The sentences
# are the ones of the updater (llm/spectranox_update.py, REASONS); a test keeps them equal.
# "Updates are not set up" is plain information, not a fault.
UPDATE_SENTENCES = {
    "up_to_date": ("Spectranox Security OS is up to date.", "good"),
    "available": ("A new version of Spectranox Security OS is ready to install.", "info"),
    "offline": ("Could not check for updates. Check the internet connection and try again.", "error"),
    "server_problem": ("The update service is not ready right now. Nothing is wrong with your computer. "
                       "Try again later.", "error"),
    "not_set_up": ("Updates are not set up on this computer.", "info"),
    "setup_problem": ("Updates are not set up correctly on this computer. Contact support.", "error"),
    "license_revoked": ("Updates are paused because the license on this computer is no longer valid. "
                        "Open Settings > License to see why.", "warn"),
    "license_place": ("Updates are paused because this computer has no place in your license. "
                      "Open Settings > License to see what to do.", "warn"),
    "license_expired": ("Updates are paused because the license on this computer has run out. "
                        "Open Settings > License to see what to do.", "warn"),
    "license_stale": ("Updates are paused because this computer has been offline for too long. "
                      "Connect to the internet and try again.", "warn"),
}
MSG_UPDATE_CHECK = "Could not check for updates right now. Try again later."
_VERSION_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+~-]{0,31}")


def update_view(snap, check=None, now=None):
    ent = _ent(snap)
    st = snap.get("state") if isinstance(snap.get("state"), dict) else {}
    channel = str(ent.get("update_channel") or "stable")
    current = plain_version(snap.get("os_version"))
    sync = st.get("sync") if isinstance(st.get("sync"), dict) else {}
    # "Last checked" is the time of a check that really learned which version is offered: a
    # failed check leaves the older time (the last time this device heard from Spectranox).
    checked_at = (check or {}).get("checked_at") or sync.get("last_ok")
    latest, notes, mandatory, available = None, "", False, False
    result = None                      # (sentence, kind) of a check that did not offer an update
    if isinstance(check, dict):
        meta = check.get("meta") if isinstance(check.get("meta"), dict) else {}
        code = str(check.get("code") or "")
        latest = plain_version(check.get("latest")) or None
        available = bool(check.get("available")) and bool(latest) and code in ("available", "")
        if available:
            notes = plain_notes(meta.get("notes"))
            mandatory = meta.get("mandatory") is True
        elif code in UPDATE_SENTENCES and code != "available":
            result = UPDATE_SENTENCES[code]
        else:
            result = (MSG_UPDATE_CHECK, "error")
    else:
        rels = st.get("releases") if isinstance(st.get("releases"), dict) else {}
        rel = rels.get(channel) if isinstance(rels.get(channel), dict) else {}
        offered = plain_version(rel.get("version"))
        if offered and version_newer(offered, current):
            latest, available = offered, True
            notes = plain_notes(rel.get("notes"))
            mandatory = rel.get("mandatory") is True
    required = ent.get("min_version_ok", True) is False
    if available:
        text = f"Spectranox Security OS {latest} is ready to install."
        kind = "warn" if (mandatory or required) else "info"
    elif result is not None and result[1] == "error":
        text, kind = result
    elif required:
        text, kind = ("This version is no longer supported, and no update is offered yet. "
                      "Check again later."), "warn"
    elif result is not None:
        text, kind = result
    else:
        text, kind = "No newer version is known. Press Check now to ask the update server.", "info"
    models = []
    for r in snap.get("tiers") or []:
        if isinstance(r, dict) and r.get("update_available"):
            name = plain_label(r.get("label")) or tier_label(r.get("id"))
            newer, have = plain_version(r.get("version")), plain_version(r.get("installed_version"))
            models.append({"tier": r.get("id"), "model_id": r.get("model_id"),
                           "text": (f"{name} model: version {newer} is available" if newer
                                    else f"{name} model: a newer version is available"),
                           "sub": f"Installed: version {have}" if have else ""})
    # The name of the update channel is a short word of the vendor's ("stable", "early_access").
    channel = plain_label(channel.replace("_", " "), "Unknown", 32)
    return {"current": current or "Unknown", "channel": channel[:1].upper() + channel[1:],
            "checked": relative_time(checked_at, now) if checked_at else "Not checked yet",
            "line": text, "kind": kind, "notes": notes, "available": available,
            "install_label": "Required update" if (mandatory or required) else "Install now",
            "required": bool(mandatory or required), "models": models}


def footer_view(describe, snap=None):
    """What the assistant uses, or why it cannot run and what to do. The problem is told in
    this window's own words: by the code of the answer, or (the settings service gives none
    for this) by this window's own reading of the snapshot."""
    d = describe if isinstance(describe, dict) else {}
    if d.get("ok"):
        label = str(d.get("label") or "").strip() or "On this device"
        if d.get("default_route"):
            label = "On this device (chosen automatically)"
        return (f"Spectranox AI now uses: {label}", "info")
    code = str(d.get("code") or "") or ai_problem_code(snap)
    error, fix = ai_problem(code, snap)
    return (error + " " + fix, "error")


def provider_rows(snap):
    """One radio row per online provider: label, subtitle and whether it can be chosen."""
    ent = _ent(snap)
    settings = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    presets = snap.get("presets") if isinstance(snap.get("presets"), dict) else PROVIDER_PRESETS
    secrets = snap.get("secrets") if isinstance(snap.get("secrets"), dict) else {}
    lic = ((snap.get("state") or {}).get("license") or {}) if isinstance(snap.get("state"), dict) else {}
    chosen = ((settings.get("online") or {}).get("provider")) or "spectranox"
    provs = settings.get("providers") if isinstance(settings.get("providers"), dict) else {}
    unknown = bool(secrets.get("unknown"))
    out = []
    for pid in PROVIDER_ORDER:
        label = provider_name(pid, {"presets": presets})
        row = {"id": pid, "label": label, "selected": pid == chosen, "enabled": True, "sub": "", "kind": "info",
               "key": None, "linked": False}
        off = license_off(ent)
        if pid != "spectranox":
            info = secrets.get(pid) if isinstance(secrets.get(pid), dict) else {}
            row["key"] = {"set": bool(info.get("set")), "hint": str(info.get("hint") or ""), "unknown": unknown}
        if off:
            row.update(enabled=False, sub=sentence(f"Switched off: {off}")[:-1], kind="warn")
            if pid == "spectranox":
                row["linked"] = bool((secrets.get("spectranox") or {}).get("linked")) if "spectranox" in secrets \
                    else bool(lic.get("cloud_linked"))
        elif pid == "spectranox":
            linked = bool((secrets.get("spectranox") or {}).get("linked")) if "spectranox" in secrets \
                else bool(lic.get("cloud_linked"))
            row["linked"] = linked
            if kill(ent).get("cloud"):
                row.update(enabled=False, sub="Switched off by Spectranox for now", kind="warn")
            elif not features(ent).get("ai.cloud"):
                row.update(enabled=False, sub="Not included in this license", kind="warn")
            elif not linked:
                row.update(sub="Not connected to this device", kind="warn")
            elif lic.get("credits") is not None:
                bal = ((ent.get("credits") or {}).get("balance")) or 0
                row.update(sub=f"{fmt_count(bal)} {'credit' if bal == 1 else 'credits'} left",
                           kind="warn" if bal <= 10 else "info")
            else:
                row.update(sub="Connected")
        else:
            if kill(ent).get("byo"):
                row.update(enabled=False, sub="Switched off by Spectranox for now", kind="warn")
            elif not features(ent).get("ai.byo"):
                row.update(enabled=False, sub="Not included in this license", kind="warn")
            elif pid == "custom":
                url = str((provs.get("custom") or {}).get("base_url") or "")
                row["sub"] = url or "No address set"
            elif unknown:
                row["sub"] = "Your own API key"
            elif info.get("set"):
                row["sub"] = "API key saved" + (f", ends in {info['hint'].lstrip(chr(0x2026))}"
                                                if info.get("hint") else "")
            else:
                row["sub"] = "No API key saved"
        out.append(row)
    return out


def key_hint_text(info):
    """'Saved, ends in abcd' for a stored key; never shows the key itself."""
    if not isinstance(info, dict) or not info.get("set"):
        return ""
    hint = str(info.get("hint") or "").lstrip("\u2026").strip()
    return f"Saved, ends in {hint[-4:]}" if hint else "Saved"


_MODEL_NOT_THERE_RE = re.compile(r"\bselected model\b.*\bis not on that server\b")


def test_result_view(result, snap=None, provider=None):
    """The result line of "Test connection" / "Test". *provider* is what was tested: a
    provider id, "local_server" or "builtin"."""
    if not isinstance(result, dict):
        return ("The test gave no answer.", "error")
    if result.get("ok") is True and "latency_ms" in result:
        try:
            text = f"Connected in {max(0, int(result.get('latency_ms') or 0))} ms"
        except (TypeError, ValueError):
            text = "Connected"
        models = result.get("models")
        if isinstance(models, int) and not isinstance(models, bool):
            text += f"; {plural(models, 'model')} available"
        missing = result.get("model_found") is False
        if "model_found" not in result:
            # The providers library does not say this with a field yet, only inside its remark.
            # Until it does, the remark is looked at for this one thing. It is never shown.
            missing = bool(_MODEL_NOT_THERE_RE.search(str(result.get("detail") or "")))
        if missing:
            return (text + ". The chosen model is not on that server.", "warn")
        return (text + ".", "good")
    code = str(result.get("code") or "")
    if result.get("ok") is False and code in AI_SETTING_CODES and "latency_ms" not in result:
        error, fix = ai_problem(code, snap, provider)
        return (error + " " + fix, "error")
    return (provider_problem(code, provider) or AI_OPS["ai.test"], "error")


def models_list(result):
    """[(id, label)] from an ai.models answer."""
    items = result if isinstance(result, list) else (result or {}).get("models") if isinstance(result, dict) else []
    out = []
    for m in items or []:
        if isinstance(m, str) and m:
            out.append((m, m))
        elif isinstance(m, dict) and (m.get("id") or m.get("name")):
            mid = str(m.get("id") or m.get("name"))
            out.append((mid, str(m.get("label") or mid)))
    return out


def diagnostics_view(snap):
    ent = _ent(snap)
    settings = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    locked = bool(ent.get("diagnostics_locked"))
    vendor = ent.get("diagnostics") if ent.get("diagnostics") in ("off", "errors", "full") else "errors"
    chosen = settings.get("diagnostics")
    level = vendor if (locked or chosen not in ("off", "errors", "full")) else chosen
    policy = snap.get("policy") if isinstance(snap.get("policy"), dict) else {}
    if policy.get("report_violations"):
        violations = ("One exception, set by your license: an attempt to scan a target outside the permitted "
                      "targets is reported to Spectranox with the tool name, that target and the rule.")
    else:
        violations = "An attempt to scan a target outside the permitted targets is refused, and is not reported."
    return {"level": level, "locked": locked, "lock_text": "Your license issuer requires this setting." if locked
            else "", "levels": [{"id": i, "label": l, "sub": d} for i, l, d in DIAG_LEVELS],
            "never": NEVER_SENT, "violations": violations}


def engine_view(snap):
    ent = _ent(snap)
    s = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    off = s.get("offline") if isinstance(s.get("offline"), dict) else {}
    server = off.get("server") if isinstance(off.get("server"), dict) else {}
    return {"source": off.get("source") if off.get("source") in ("auto", "builtin", "local_server") else "auto",
            "server_allowed": bool(features(ent).get("ai.local_server")),
            "base_url": str(server.get("base_url") or ""), "kind": server.get("kind") or "ollama",
            "model": str(server.get("model") or "")}


def mode_view(snap):
    ent = _ent(snap)
    s = snap.get("settings") if isinstance(snap.get("settings"), dict) else DEFAULT_SETTINGS
    f = features(ent)
    return {"mode": "online" if s.get("mode") == "online" else "offline",
            "offline_ok": bool(f.get("ai.offline")),
            "online_ok": cloud_allowed(ent) or byo_allowed(ent)}


_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
           "October", "November", "December")


def fmt_release(value):
    """A release date "2026-12-25" shown in plain form "25 December 2026", or "" when it is not a
    plain calendar date (a faulty value must not put other text on the About page)."""
    if not isinstance(value, str):
        return ""
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", value.strip())
    if not m:
        return ""
    year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (1 <= month <= 12 and 1 <= day <= 31):
        return ""
    return f"{day} {_MONTHS[month - 1]} {year}"


def os_release_date():
    """The RELEASE_DATE of spectranox_defaults, or None when the constant is absent (then the
    About page shows no Released row). Only a plain string is used.

    SPECTRANOX_RELEASE_DATE forces the value for a demo screenshot or a test, the way the other
    demo states are forced; on a real device the baked spectranox_defaults supplies it."""
    forced = os.environ.get("SPECTRANOX_RELEASE_DATE", "").strip()
    if forced:
        return forced
    mod = load_module("spectranox_defaults")
    value = getattr(mod, "RELEASE_DATE", None) if mod is not None else None
    return value if isinstance(value, str) and value.strip() else None


def about_view(snap, release=None):
    """What the About page shows of this copy: the OS version, the device ID (each only when it
    looks like one, so a faulty record cannot put other text there) and, when it is known, the
    release date. *release* is the RELEASE_DATE of spectranox_defaults, or None when it is absent
    (then no Released row is shown)."""
    snap = snap if isinstance(snap, dict) else {}
    device = str(snap.get("device_id") or "").strip()
    if not re.fullmatch(r"[0-9A-Fa-f]{16,64}", device):
        device = ""
    return {"version": "Version " + (plain_version(snap.get("os_version")) or "unknown"),
            "device": group_id(device) if device else "Not available",
            "released": fmt_release(release)}


def integrity_view(result):
    """(kind, sentence) for guard.verify_integrity().

    Owner change 5: the row shows a PERCENTAGE, never a file count (a number of files helps an
    attacker). When every file matches it says so with (100%); otherwise it gives the rounded
    share of files that match, held below 100% so "all match" is said only when it is true."""
    if not isinstance(result, dict):
        return ("error", "The check could not run.")
    if result.get("ok"):
        return ("good", "Verified: all files match the vendor signature (100%)")
    bad = len(result.get("mismatches") or []) + len(result.get("missing") or [])
    total = result.get("checked")
    if bad and isinstance(total, int) and not isinstance(total, bool) and total > 0:
        matched = max(0, total - bad)
        pct = min(99, round(matched * 100 / total))
        return ("error", f"Verified: {pct}% of files match the vendor signature")
    if bad:
        # The share cannot be worked out (no count of files checked): say it plainly, no number.
        return ("error", "Not verified: some files do not match the vendor signature")
    # No file is known to differ, and still nothing is verified. Which sentence is true is
    # read from the code of the answer (or from its fields), never from the words of its reason.
    code = str(result.get("code") or "")
    if code in INTEGRITY_SENTENCES:
        return INTEGRITY_SENTENCES[code]
    if result.get("signature_present") and not code:
        # An answer without a code: the signature is there but was not accepted. That is also so
        # when it could not be read or the tool that checks it is missing, so "does not match"
        # would claim too much.
        return ("error", "Not verified: the vendor signature on the list of system files could not be "
                         "confirmed.")
    return ("warn", MSG_INTEGRITY_NOT_DONE)


MSG_INTEGRITY_NOT_DONE = "Not verified: the check could not be done on this computer."
# The system files could not be verified: the code of the check's answer -> (how it is shown, the
# sentence). "Does not match" is said only when the signature was really checked and is wrong; a
# signature or a checking tool that is missing means the check could not be done.
INTEGRITY_SENTENCES = {
    "list_missing": ("warn", "Not verified: the vendor's list of system files is missing on this computer."),
    "list_unreadable": ("warn", "Not verified: the vendor's list of system files cannot be read on this "
                                "computer."),
    "signature_bad": ("error", "Not verified: the vendor signature on the list of system files does not "
                               "match."),
    "signature_missing": ("warn", MSG_INTEGRITY_NOT_DONE),
    "signature_unreadable": ("warn", MSG_INTEGRITY_NOT_DONE),
    "check_failed": ("warn", MSG_INTEGRITY_NOT_DONE),
    "not_available": ("warn", MSG_INTEGRITY_NOT_DONE),
}


def error_message(exc, op="", snap=None, provider=None, field=""):
    """One plain sentence for a failed backend call: this window's own sentence for the code
    of the failure. The text that came with the failure is never shown.

    *op* is the request that failed; *provider* what an AI request asked (a provider id,
    "local_server" or "builtin"); *field* is "address" when an address was being saved."""
    code = exc.code if isinstance(exc, BackendError) else ""
    if op in AI_OPS and code not in SERVICE_ONLY_CODES:
        if code in AI_SETTING_CODES:
            error, fix = ai_problem(code, snap, provider)
            return error + " " + fix
        return provider_problem(code, provider) or AI_OPS[op]
    if op == "ai.test" and code == "bad_args":
        # What was typed for the test was refused: say which value, by what the test sends.
        return MSG_TEST_ADDRESS if provider in ("local_server", "custom") else MSG_TEST_MODEL
    if field == "address" and code == "bad_args":
        return MSG_ADDRESS
    return OP_ERROR_SENTENCES.get((op, code)) or ERROR_SENTENCES.get(code) or MSG_TRY_AGAIN


# =============================================================================
# Backends
# =============================================================================

# ---------------------------------------------------------------------------- date and time
# The time zone of the clock. The list comes from the system's own table of time zones, so it
# grows with every update of that table. The change itself is made by the system's own clock
# service (timedatectl); a rule installed with this window lets the person at the screen do
# that without a password. Nothing is asked from the internet: the place is chosen by hand.
ZONE_DIR = "/usr/share/zoneinfo"
ZONE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+){0,2}$")
ZONE_WORLD = "Etc/UTC"
ZONE_WORLD_LABEL = "World time (UTC)"
TIME_PAGE_DESC = "The time zone the clock of this computer follows."
TIME_SEARCH_HINT = "Type a country or a city"
TIME_BUTTON = "Use this time zone"
TIME_BUSY = "Changing the time zone"
TIME_FAILED = "The time zone could not be changed. The clock is as it was."
TIME_NO_LIST = "The list of time zones could not be read on this computer."
TIME_LIVE_NOTE = ("This system was started without being installed, so the choice lasts until the "
                  "computer is switched off.")
TIME_CHANGE_SECONDS = 20


def zone_place(zone):
    """The place a zone is named after: 'America/Argentina/Buenos_Aires' -> 'Buenos Aires'."""
    return str(zone or "").rsplit("/", 1)[-1].replace("_", " ")


def zone_offset_text(zone, now=None):
    """'UTC+5:30', 'UTC-3' or 'UTC' for *zone* at *now*; '' when the zone is not known here."""
    try:
        from zoneinfo import ZoneInfo
        moment = now if now is not None else datetime.now(timezone.utc)
        off = moment.astimezone(ZoneInfo(str(zone))).utcoffset()
    except Exception:
        return ""
    if off is None:
        return ""
    minutes = int(off.total_seconds() // 60)
    if minutes == 0:
        return "UTC"
    sign = "+" if minutes > 0 else "-"
    hours, rest = divmod(abs(minutes), 60)
    return f"UTC{sign}{hours}" + (f":{rest:02d}" if rest else "")


def read_zone_tables(folder=ZONE_DIR):
    """(the table of zones, the table of country names) as text; '' for one that is not there."""
    out = []
    for names in (("zone1970.tab", "zone.tab"), ("iso3166.tab",)):
        text = ""
        for name in names:
            try:
                with open(os.path.join(folder, name), "r", encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, ValueError):
                continue
            if text:
                break
        out.append(text)
    return out[0], out[1]


def zone_rows(zone_text, country_text, now=None, offset=zone_offset_text):
    """The choices of the list, one per country and zone, sorted by country and place:
    [{"zone", "label", "find", "main"}]. A zone the system cannot use is left out. The first
    row is world time. A zone's own country (the first the table names) is its main row,
    'Japan: Tokyo (UTC+9)'; another country that keeps the same clock gets
    'Angola: Lagos time (UTC+1)'."""
    countries = {}
    for line in str(country_text or "").splitlines():
        if line.startswith("#") or "\t" not in line:
            continue
        code, name = line.split("\t", 1)
        countries[code.strip()] = name.strip()
    rows, seen = [], set()
    for line in str(zone_text or "").splitlines():
        if line.startswith("#"):
            continue
        cols = line.split("\t")
        if len(cols) < 3:
            continue
        zone = cols[2].strip()
        if not ZONE_NAME_RE.match(zone):
            continue
        off = offset(zone, now)
        if not off:
            continue
        main = True
        for code in cols[0].split(","):
            country = countries.get(code.strip(), "")
            if not country or (country, zone) in seen:
                continue
            seen.add((country, zone))
            place = zone_place(zone)
            rows.append({"zone": zone, "main": main,
                         "label": f"{country}: {place} ({off})" if main else f"{country}: {place} time ({off})",
                         "find": f"{country} {place} {zone}".replace("_", " ").casefold()})
            main = False
    rows.sort(key=lambda r: r["label"].casefold())
    world = {"zone": ZONE_WORLD, "main": True, "label": ZONE_WORLD_LABEL,
             "find": "world time utc gmt universal"}
    return [world] + rows


def zone_matches(row, text):
    """Does a row of the list fit what was typed? Every typed word has to be in it."""
    words = str(text or "").casefold().split()
    return all(w in row.get("find", "") for w in words)


def zone_rank(row, text):
    """How well a row fits what was typed: 0 when its name starts with it ('india' -> India
    before British Indian Ocean Territory), 1 when one of its words does, 2 for the rest."""
    typed = " ".join(str(text or "").casefold().split())
    if not typed:
        return 0
    find = row.get("find", "")
    if row.get("label", "").casefold().startswith(typed) or find.startswith(typed):
        return 0
    first = typed.split()[0]
    return 1 if any(w.startswith(first) for w in find.split()) else 2


def zone_known(zone, rows):
    return any(r["zone"] == zone for r in rows)


def zone_label(zone, rows, now=None):
    """The words for *zone*: its row of the list, or its place and its distance from UTC."""
    if str(zone) in ("", "UTC", "Etc/UTC", "Etc/UCT", "Universal", "Etc/Universal", "Zulu", "Etc/Zulu"):
        return ZONE_WORLD_LABEL
    same = [r for r in rows if r["zone"] == zone]
    if same:
        return next((r for r in same if r.get("main")), same[0])["label"]
    off = zone_offset_text(zone, now)
    return f"{zone_place(zone)} ({off})" if off else zone_place(zone)


def current_zone(root="/", folder=ZONE_DIR):
    """The zone the clock follows now: where /etc/localtime points, else /etc/timezone, else UTC."""
    try:
        real = os.path.realpath(os.path.join(root, "etc/localtime"))
        base = os.path.realpath(folder)
        if real.startswith(base + os.sep):
            name = real[len(base) + 1:].replace(os.sep, "/")
            for lead in ("posix/", "right/"):
                if name.startswith(lead):
                    name = name[len(lead):]
            if ZONE_NAME_RE.match(name):
                return name
    except OSError:
        pass
    try:
        with open(os.path.join(root, "etc/timezone"), "r", encoding="utf-8") as fh:
            name = fh.read().strip()
        if ZONE_NAME_RE.match(name):
            return name
    except (OSError, ValueError):
        pass
    return "UTC"


def clock_text(zone, now=None):
    """'09:22, Thursday 31 December 2026' in *zone*; in the computer's own time if it is not known."""
    moment = now if now is not None else datetime.now(timezone.utc)
    try:
        from zoneinfo import ZoneInfo
        dt = moment.astimezone(ZoneInfo(str(zone)))
    except Exception:
        dt = moment.astimezone()
    return f"{dt:%H:%M}, {dt:%A} {dt.day} {dt:%B} {dt.year}"


def time_view(zone, rows, now=None):
    return {"now": clock_text(zone, now), "zone": zone_label(zone, rows, now)}


def started_without_install(cmdline=None):
    """True on a system started from the image itself with nowhere to keep its changes."""
    if cmdline is None:
        try:
            with open("/proc/cmdline", "r", encoding="utf-8") as fh:
                cmdline = fh.read()
        except OSError:
            return False
    words = str(cmdline).split()
    return "boot=live" in words and "persistence" not in words


def zone_command(zone):
    """The command that changes the time zone. Never asks for a password on the terminal."""
    return ["timedatectl", "--no-ask-password", "set-timezone", str(zone)]


def change_zone(zone, rows, run=None, read=current_zone):
    """Change the time zone to *zone*, one of the list. (True, '') when the clock follows it
    afterwards; else (False, the detail for root's log). Never raises."""
    if not ZONE_NAME_RE.match(str(zone or "")) or not zone_known(zone, rows):
        return False, "not a zone of the list"
    runner = run or subprocess.run
    try:
        done = runner(zone_command(zone), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      stdin=subprocess.DEVNULL, timeout=TIME_CHANGE_SECONDS)
    except Exception as exc:  # noqa: BLE001 - the detail goes to root's log, the window says its own sentence
        return False, "timedatectl did not run: " + _exc_text(exc)
    if getattr(done, "returncode", 1) != 0:
        err = getattr(done, "stderr", b"") or b""
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        return False, f"timedatectl ended with {done.returncode}: {str(err).strip()[:300]}"
    now = read()
    if now != zone:
        return False, f"asked for {zone}, the clock follows {now}"
    return True, ""


class BackendError(Exception):
    """A failed request. Only the code decides what the window says (error_message); the
    message is a note for the reader of the code and is never shown."""

    def __init__(self, code="error", message=""):
        super().__init__(message or code)
        self.code = str(code)
        self.message = str(message or code)


def tell_terminal(text):
    """One plain line for the person who started the window from a terminal."""
    try:
        sys.stderr.write(f"{PRGNAME}: {text}\n")
        sys.stderr.flush()
    except Exception:
        pass


def keep_detail(guard, code, detail):
    """Hand the detail of a fault to the root-only detail log. This window runs without root
    rights, so the guard passes the line to the root service, or drops it. Never raises,
    never prints, and never keeps the line anywhere a user can read."""
    try:
        if guard is not None:
            guard.detail_log("settings", str(code or "fault"), str(detail or ""))
    except Exception:
        pass


WRITE_OPS = frozenset(("settings.set", "settings.reset", "secrets.set", "cloud.link", "cloud.unlink",
                       "models.download", "models.cancel", "models.remove", "models.use", "notices.ack",
                       "license.activate", "update.apply", "feedback.send"))


def empty_snapshot():
    return {"daemon": False, "writable": False, "scenario": None, "reason": "",
            "state": {"license": {}, "sync": {}, "policy": {"effective": {}}, "releases": {}},
            "ent": {}, "settings": copy.deepcopy(DEFAULT_SETTINGS), "secrets": {}, "describe": {},
            "hardware": {}, "recommend": {}, "tiers": [], "jobs": [], "notices": [], "unread": 0,
            "banners": {"plans": [], "licence": []},
            "policy": {}, "endpoints": {}, "os_version": "", "device_id": "",
            "editions": copy.deepcopy(EDITIONS), "presets": copy.deepcopy(PROVIDER_PRESETS), "problems": []}


def read_job_files(folder):
    """Job files of the model manager, newest first."""
    jobs = []
    try:
        names = os.listdir(folder)
    except OSError:
        return jobs
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(folder, name), "r", encoding="utf-8") as fh:
                job = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(job, dict) and job.get("id"):
            jobs.append(job)
    jobs.sort(key=lambda j: (str(j.get("started") or ""), str(j.get("id"))), reverse=True)
    return jobs


class Backend:
    daemon = True
    writable = True
    scenario = None
    demo = False

    def snapshot(self):
        raise NotImplementedError

    def jobs(self):
        return []

    def call(self, op, args=None, timeout=30.0):
        raise NotImplementedError

    def integrity(self):
        return {"ok": False, "checked": 0, "code": "not_available"}

    def plans(self, snap=None):
        """The plans of the website: {"ok", "code", "plans", "fetched"}. Slow (the internet)."""
        return {"ok": False, "code": "not_available", "plans": [], "fetched": 0}

    def plan_cards(self, plans, snap=None):
        """The cards for *plans*, compared with the plan of this computer. Quick."""
        return []

    def ask_messages(self):
        """Let the settings service ask the website for new notices and banners. True when it
        did. Slow (the internet)."""
        return False

    def plans_refresh_seconds(self):
        return PLANS_REFRESH_SECONDS

    def plans_deadline_seconds(self):
        """After this many seconds a load of the plans that has not come back is given up: the
        library's own last moment (2 x the timeout of its fetch) and a little more."""
        return 2 * PLANS_FETCH_TIMEOUT + PLANS_DEADLINE_SPARE

    def tick(self):
        return False

    def watch_paths(self):
        return {}

    def _detail(self, code, detail):
        """Keep the detail of a fault for root. The stand-in backend keeps nothing."""


class LiveBackend(Backend):
    """The control daemon, with a read-only fallback to the files it writes."""

    HW_TTL = 120.0

    DETAIL_REPEAT = 60.0        # the same detail is handed in once a minute at most

    def __init__(self, mods=None):
        self.mods = dict(mods or {})
        self._hw = (0.0, None)
        self._ident = None
        self.reason = ""        # the code of the last failure to read the settings ('' = none)
        self._details = {}
        self._detail_lock = threading.Lock()

    def mod(self, name):
        if name not in self.mods:
            self.mods[name] = load_module(name)
        return self.mods[name]

    def _detail(self, code, detail):
        """Keep the detail of a fault for root (see keep_detail). The same line is not handed
        in again within a minute: the window asks again every few seconds while something is
        wrong, and the log must not fill up with one fault."""
        key, now = (str(code), str(detail)), time.monotonic()
        with self._detail_lock:
            last = self._details.get(key)
            if last is not None and now - last < self.DETAIL_REPEAT:
                return
            if len(self._details) > 200:
                self._details.clear()
            self._details[key] = now
        keep_detail(self.mod("spectranox_guard"), code, detail)

    def _call(self, op, args=None, timeout=20.0):
        """One request to the settings service. A failure becomes a BackendError that carries
        the code only: what the service or the system said goes to the detail log."""
        hub = self.mod("spectranox_control")
        if hub is None:
            self.daemon = self.writable = False
            raise BackendError("part_missing")
        try:
            return hub.call(op, args if args is not None else {}, timeout)
        except hub.ControlUnavailable as exc:
            self.daemon = self.writable = False
            self._detail("unavailable", f"{op}: {_exc_text(exc)}")
            raise BackendError("unavailable") from None
        except hub.ControlError as exc:
            code = _code_of(exc)
            self._detail(code, f"{op}: {_exc_text(exc)}")
            # The service says "unavailable" when a part of the OS is missing. In this window
            # that word means "the service could not be reached", which would be untrue here.
            raise BackendError("part_missing" if code == "unavailable" else code) from None

    def call(self, op, args=None, timeout=30.0):
        if op == "policy.check" and not self.daemon:
            return self._local_check(args or {})
        try:
            return self._call(op, args, timeout)
        except BackendError as exc:
            if op == "policy.check" and exc.code == "unavailable":
                return self._local_check(args or {})
            raise

    def _local_check(self, args):
        hub, policy = self.mod("spectranox_control"), self.mod("spectranox_policy")
        if hub is None or policy is None:
            raise BackendError("part_missing")
        try:
            eff = hub.scope_policy(hub.load_state())
            out = []
            for t in args.get("targets") or []:
                d = policy.check_target(t, eff)
                out.append({"target": t, "allowed": d.allowed, "reason": d.reason, "rule": d.rule})
        except Exception as exc:
            self._detail("local_check", "policy.check without the service: " + _exc_text(exc))
            raise BackendError("local_check") from None
        return out

    def _identity(self):
        if self._ident is None:
            guard = self.mod("spectranox_guard")
            osv, dev = "", ""
            if guard is not None:
                try:
                    osv = str(guard.os_version())
                except Exception:
                    osv = ""
                try:
                    dev = str(guard.machine_id())
                except Exception:
                    dev = ""
            self._ident = (osv, dev)
        return self._ident

    def _finish(self, hub, snap):
        st = snap.get("state") if isinstance(snap.get("state"), dict) else {}
        ent = st.get("entitlements") if isinstance(st.get("entitlements"), dict) else {}
        snap["ent"] = ent
        snap["policy"] = ((st.get("policy") or {}).get("effective")) or {}
        try:
            snap["endpoints"] = hub.endpoints(st)
        except Exception:
            snap["endpoints"] = {}
        try:
            vcfg = hub.vendor_config(st)
            if isinstance(vcfg.get("editions"), dict) and vcfg["editions"]:
                snap["editions"] = vcfg["editions"]
            if isinstance(vcfg.get("providers"), dict) and vcfg["providers"]:
                snap["presets"] = vcfg["providers"]
        except Exception:
            pass
        try:
            snap["banners"] = {place: hub.banners(st, place) for place in ("plans", "licence")}
        except Exception:
            pass
        snap["os_version"], snap["device_id"] = self._identity()
        snap["unread"] = unread_of(snap.get("notices"))
        return snap

    def _hardware_cached(self, fetch, signature=None):
        """The hardware answer, asked again after HW_TTL or when `signature` changes.

        The answer carries the recommendation, and that depends on which models are installed
        and which the catalog offers. So the tiers' states are the signature: a finished download
        or a new catalog must not leave an old sentence on the screen."""
        stamp, value = self._hw
        if (value is None or time.monotonic() - stamp > self.HW_TTL
                or signature != getattr(self, "_hw_signature", None)):
            value = fetch()
            self._hw = (time.monotonic(), value)
            self._hw_signature = signature
        return value

    @staticmethod
    def _tiers_signature(tiers):
        try:
            return tuple(sorted((str(t.get("id")), str(t.get("state")), bool(t.get("recommended")))
                                for t in tiers if isinstance(t, dict)))
        except Exception:
            return None

    def snapshot(self):
        snap = empty_snapshot()
        hub = self.mod("spectranox_control")
        if hub is None:
            self.daemon = self.writable = False
            snap["problems"].append("control")
            snap["reason"] = self.reason = "part_missing"
            return snap
        try:
            sg = self._call("settings.get")
        except BackendError as exc:
            # "reason" and "problems" hold codes and the names of the parts that gave nothing,
            # never a text: the texts are in the detail log.
            self.daemon = self.writable = False
            self.reason = exc.code
            return self._read_only(hub, snap, exc.code)
        self.daemon = self.writable = True
        self.reason = ""
        snap.update(daemon=True, writable=True)
        if isinstance(sg, dict):
            snap["settings"] = sg.get("settings") or snap["settings"]
            snap["secrets"] = sg.get("secrets") or {}
            snap["describe"] = sg.get("describe") or {}
        for key, op, args in (("state", "state", None), ("tiers", "tiers", None), ("jobs", "models.jobs", None),
                              ("notices", "notices.list", {"unread": False})):
            try:
                value = self._call(op, args)
                if value is not None:
                    snap[key] = value
            except BackendError:
                snap["problems"].append(key)
        try:
            hwr = self._hardware_cached(lambda: self._call("hardware", None, 60.0),
                                        self._tiers_signature(snap.get("tiers") or []))
            if isinstance(hwr, dict):
                snap["hardware"] = hwr.get("hardware") or {}
                snap["recommend"] = hwr.get("recommend") or {}
        except BackendError:
            snap["problems"].append("hardware")
        return self._finish(hub, snap)

    def _read_only(self, hub, snap, reason):
        snap.update(daemon=False, writable=False, reason=reason)
        def gave_nothing(part, exc):
            snap["problems"].append(part)
            self._detail("read_only", f"reading {part} without the service: " + _exc_text(exc))
        try:
            snap["state"] = hub.load_state()
        except Exception as exc:
            gave_nothing("state", exc)
        st = snap["state"]
        settings = self.mod("spectranox_ai_settings")
        hardware = self.mod("spectranox_hardware")
        if settings is not None:
            try:
                snap["settings"] = settings.load_settings()
                snap["describe"] = settings.describe(snap["settings"])
            except Exception as exc:
                gave_nothing("settings", exc)
        snap["secrets"] = {"unknown": True}
        hw = None
        if hardware is not None:
            try:
                hw = self._hardware_cached(lambda: {"hardware": hardware.detect(), "recommend": None})["hardware"]
                snap["hardware"] = hw
            except Exception as exc:
                gave_nothing("hardware", exc)
        if settings is not None:
            try:
                snap["recommend"] = settings.recommendation(hw=hw, state=st)
                snap["tiers"] = settings.tiers_view(hw=hw, state=st)
            except Exception as exc:
                gave_nothing("tiers", exc)
        snap["jobs"] = self.jobs()
        try:
            snap["notices"] = hub.notices(st)
        except Exception as exc:
            gave_nothing("notices", exc)
        return self._finish(hub, snap)

    def jobs(self):
        hub = self.mod("spectranox_control")
        if hub is None:
            return []
        folder = os.path.join(str(hub.MODELS_STATE_DIR), "jobs")
        if self.daemon and not os.path.isdir(folder):
            try:
                value = self._call("models.jobs")
                return value if isinstance(value, list) else []
            except BackendError:
                return []
        return read_job_files(folder)

    def integrity(self):
        guard = self.mod("spectranox_guard")
        if guard is None:
            return {"ok": False, "checked": 0, "mismatches": [], "missing": [], "code": "not_available"}
        try:
            return guard.verify_integrity()
        except Exception as exc:
            self._detail("integrity", _exc_text(exc))
            return {"ok": False, "checked": 0, "mismatches": [], "missing": [], "code": "not_available"}

    @staticmethod
    def _plans_endpoints(snap):
        """The addresses of the snapshot when they name the plans, else None (the library
        then reads them itself)."""
        eps = snap.get("endpoints") if isinstance(snap, dict) else None
        return eps if isinstance(eps, dict) and eps.get("plans_api") else None

    def _plans_of_service(self):
        """The answer of the website as the settings service got it: the notices and banners that
        came with it are then in its state too. None when there is no service that can ask."""
        hub = self.mod("spectranox_control")
        if hub is None:
            return None
        try:
            got = hub.call("plans.get", {}, PLANS_SERVICE_SECONDS)
            return got if isinstance(got, dict) else None
        except hub.ControlUnavailable:
            return None
        except hub.ControlError as exc:
            code = _code_of(exc)
            self._detail("plans", "plans.get: " + _exc_text(exc))
            return {"ok": False, "code": "offline" if code == "timeout" else "server_problem"} \
                if code in ("timeout", "rate") else None

    def ask_messages(self):
        try:
            return self._plans_of_service() is not None
        except Exception as exc:  # noqa: BLE001 - the page keeps what it shows
            self._detail("plans", "asking for new messages: " + _exc_text(exc))
            return False

    def plans(self, snap=None):
        lib = self.mod("spectranox_plans")
        if lib is None:
            return {"ok": False, "code": "not_available", "plans": [], "fetched": 0}
        try:
            got = self._plans_of_service()
            if got is None:                     # no service, or an older one: asked from here
                got = lib.fetch(self._plans_endpoints(snap))
            ok = bool(got.get("ok"))
            code = got.get("code")
            plans = got.get("plans") if ok and isinstance(got.get("plans"), list) else []
            return {"ok": ok and bool(plans),
                    "code": "ok" if ok and plans else (code if code in PLANS_SENTENCES else "server_problem"),
                    "plans": plans, "fetched": got.get("fetched") or time.time()}
        except Exception as exc:  # noqa: BLE001 - the page says a plain sentence, root's log the rest
            self._detail("plans", "loading the plans: " + _exc_text(exc))
            return {"ok": False, "code": "server_problem", "plans": [], "fetched": 0}

    def plan_cards(self, plans, snap=None):
        lib = self.mod("spectranox_plans")
        if lib is None:
            return []
        current, has, usable = current_plan(snap)
        try:
            # The day it is (in India, as the website counts): an offer whose last day has passed
            # since the plans were loaded goes. The rank tells what is an upgrade also when the
            # website hides the plan of this computer.
            cards = lib.cards(plans, current, self._plans_endpoints(snap), has, usable, today=lib.india_today(),
                              current_rank=_ent(snap).get("edition_rank"))
            return cards if isinstance(cards, list) else []
        except Exception as exc:  # noqa: BLE001
            self._detail("plans", "making the plan cards: " + _exc_text(exc))
            return []

    def plans_refresh_seconds(self):
        lib = self.mod("spectranox_plans")
        seconds = getattr(lib, "REFRESH_SECONDS", None)
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            return PLANS_REFRESH_SECONDS
        return int(max(15, min(3600, seconds)))

    def plans_deadline_seconds(self):
        timeout = PLANS_FETCH_TIMEOUT
        try:
            given = inspect.signature(self.mod("spectranox_plans").fetch).parameters["timeout"].default
            if not isinstance(given, bool) and isinstance(given, (int, float)) and 0 < given <= 60:
                timeout = float(given)
        except Exception:  # noqa: BLE001 - no library, or one whose fetch names no timeout
            pass
        return 2 * timeout + PLANS_DEADLINE_SPARE

    def watch_paths(self):
        hub = self.mod("spectranox_control")
        if hub is None:
            return {}
        return {"state": str(hub.STATE_PATH), "settings": str(hub.AI_SETTINGS_PATH),
                "status": str(hub.STATUS_PATH), "socket": str(hub.SOCKET_PATH),
                "jobs": os.path.join(str(hub.MODELS_STATE_DIR), "jobs")}


# ----------------------------------------------------------------------------- demo

def _demo_hardware(kind):
    hwmod = load_module("spectranox_hardware")
    why_nv = getattr(hwmod, "WHY_NVIDIA_NO_DRIVER", "NVIDIA card found, but the NVIDIA driver is not installed, "
                                                     "so AI runs on the processor")
    why_vm = getattr(hwmod, "WHY_VM", "No graphics card is passed through to this virtual machine, so AI runs "
                                      "on the processor")
    disk = {"models_dir": "/var/lib/ollama/.ollama/models", "free_mb": 217088, "kind": "disk", "live": False,
            "persistent": True}

    def gpu(vendor, name, pci, driver, vram, accel, why):
        return {"vendor": vendor, "name": name, "pci": pci, "driver": driver, "vram_mb": vram,
                "vram_free_mb": vram, "accelerated": accel, "why": why}

    if kind == "student":
        return {"cpu": {"model": "Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz", "cores": 4, "threads": 8,
                        "avx2": True, "arch": "x86_64"},
                "ram_mb": 8192, "ram_available_mb": 5340, "swap_mb": 2048,
                "gpus": [gpu("nvidia", "NVIDIA GeForce MX150", "10de:1d10", "nouveau", None, False, why_nv)],
                "accelerated_vram_mb": 0, "vm": {"virtual": False, "kind": ""}, "storage": disk,
                "ollama_memory_cap_mb": None, "notes": []}
    if kind == "security":
        return {"cpu": {"model": "AMD Ryzen 9 7950X 16-Core Processor", "cores": 16, "threads": 32,
                        "avx2": True, "arch": "x86_64"},
                "ram_mb": 65536, "ram_available_mb": 51200, "swap_mb": 8192,
                "gpus": [gpu("nvidia", "NVIDIA GeForce RTX 4090", "10de:2684", "nvidia", 24564, True,
                             "NVIDIA card with 24 GB of graphics memory and the NVIDIA driver, so AI can run on it")],
                "accelerated_vram_mb": 24564, "vm": {"virtual": False, "kind": ""},
                "storage": dict(disk, free_mb=1468006), "ollama_memory_cap_mb": None, "notes": []}
    if kind == "enterprise":
        return {"cpu": {"model": "Intel(R) Xeon(R) w7-2495X", "cores": 24, "threads": 48, "avx2": True,
                        "arch": "x86_64"},
                "ram_mb": 262144, "ram_available_mb": 230000, "swap_mb": 0,
                "gpus": [gpu("nvidia", "NVIDIA RTX 6000 Ada Generation", "10de:26b1", "nvidia", 49140, True,
                             "NVIDIA card with 48 GB of graphics memory and the NVIDIA driver, so AI can run on it")],
                "accelerated_vram_mb": 49140, "vm": {"virtual": False, "kind": ""},
                "storage": dict(disk, free_mb=3145728), "ollama_memory_cap_mb": None, "notes": []}
    return {"cpu": {"model": "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", "cores": 4, "threads": 4, "avx2": True,
                    "arch": "x86_64"},
            "ram_mb": 6144, "ram_available_mb": 3900, "swap_mb": 0,
            "gpus": [gpu("vm", "VirtualBox Graphics Adapter", "80ee:beef", "vboxvideo", None, False, why_vm)],
            "accelerated_vram_mb": 0, "vm": {"virtual": True, "kind": "virtualbox"},
            "storage": {"models_dir": "/var/lib/ollama/.ollama/models", "free_mb": 2900, "kind": "ram",
                        "live": True, "persistent": False},
            "ollama_memory_cap_mb": None, "notes": []}


def demo_model_id(tid):
    return "spectranox-" + tid.replace(".", "-")


class DemoBackend(Backend):
    """A deterministic stand-in for the daemon: no socket, no files, no network."""

    demo = True

    def __init__(self, scenario, now=None):
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown demo scenario: {scenario}")
        self.scenario = scenario
        self.now = time.time() if now is None else float(now)
        self.daemon = self.writable = scenario != "nodaemon"
        self._seq = 0
        self.checked = None
        self.website = os.environ.get(WEBSITE_STATE_ENV, "").strip().lower()
        self._setup()

    # data ------------------------------------------------------------------
    def _setup(self):
        sc = self.scenario
        base = "student" if sc in ("student", "downloading", "nodaemon") else sc
        self.base = base
        ended = base == "expired"       # a Security license that has run out: the rest as "suspended"
        if ended:
            base = "suspended"
        self.edition = {"student": "student", "security": "security", "enterprise": "enterprise",
                        "unlicensed": "student", "suspended": "security"}[base]
        self.status = "expired" if ended else {"unlicensed": "unlicensed",
                                               "suspended": "suspended"}.get(base, "active")
        self.status_reason = "" if ended else {"suspended": "payment for this license is overdue",
                                               "unlicensed": "no license activated"}.get(base, "")
        self.hw = _demo_hardware({"suspended": "security", "unlicensed": "vm"}.get(base, base))
        self.catalog = {t["id"]: {"model_id": demo_model_id(t["id"]), "version": "1.2.0", "size_mb": t["file_mb"],
                                  "cloud": True} for t in TIERS if t["id"] != "92b"}
        self.installed = {"student": {"1.5b": "1.2.0"}, "security": {"8b": "1.1.0"},
                          "enterprise": {"8b": "1.2.0", "24b": "1.2.0"}, "unlicensed": {},
                          "suspended": {"8b": "1.2.0"}}[base]
        s = copy.deepcopy(DEFAULT_SETTINGS)
        s["configured"] = True
        s["updated"] = iso_time(self.now - 3 * 86400)
        if base in ("student", "enterprise"):
            s["offline"].update(source="builtin", tier="1.5b" if base == "student" else "24b")
        elif base in ("security", "suspended"):
            s["mode"] = "online"
            s["offline"]["tier"] = "8b"
        self.settings = s
        hint = "\u2026k9Qe"
        self.keys = {"openai": hint if base == "security" else "", "anthropic": "", "custom": ""}
        self.linked = base in ("security", "enterprise", "suspended")
        self.credits = {"security": 1250, "enterprise": 18400, "suspended": 40}.get(base)
        self.credits_updated = iso_time(self.now - 300)
        self.key_hash = "" if base == "unlicensed" else "7c41d2a9e0b35f86c1d4a7e29b30f5c8"
        self.expires = "2026-11-30" if ended else {"student": "2027-06-30", "security": "2027-03-31",
                                                   "enterprise": "2028-01-31", "suspended": "2027-03-31"}.get(base)
        self.plan = {"student": "Free", "security": "Security, yearly",
                     "enterprise": "Ultimate Security, 25 seats", "suspended": "Security, yearly"}.get(base)
        self.device_id = "3f9a6c21d07e4b58a1c2e9f4"
        self.os_version = "1.3.2"
        self.release = {"version": "1.4.0", "mandatory": False,
                        "notes": "Faster model downloads that resume after a lost connection, a clearer AI "
                                 "settings screen and updated scanning tools."} \
            if base == "student" else {"version": "1.3.2", "notes": "", "mandatory": False}
        self.read = set()
        self.notices = [] if ended else self._make_notices(base)
        self.policy = self._make_policy(base)
        self.jobs_list = []
        if sc == "downloading":
            total = self.catalog["4b"]["size_mb"] * 1024 * 1024
            self.jobs_list.append({"id": "demo0000job4b", "model_id": demo_model_id("4b"), "stage": "downloading",
                                   "done_bytes": int(total * 0.37), "total_bytes": total,
                                   "speed_bps": int(8.4 * 1024 * 1024), "started": iso_time(self.now - 41),
                                   "updated": iso_time(self.now), "error": "", "pid": 0, "boot": "",
                                   "frozen": True})

    def _make_notices(self, base):
        n = self.now

        def notice(nid, title, body, sev, age, url="", url_label="", read=False):
            if read:
                self.read.add(nid)
            return {"id": nid, "title": title, "body": body, "severity": sev, "created": iso_time(n - age),
                    "expires": None, "url": url, "url_ok": bool(url), "url_label": url_label or "Read more",
                    "popup": False, "source": "vendor"}
        if base == "student":
            return [notice("lab-week", "Lab week: new practice targets",
                           "Three new practice machines open in the Spectranox lab on Monday. Scan only the "
                           "targets your instructor lists for you.", "info", 2 * 3600,
                           "https://spectranox.in/securityos/lab", "Open the lab page"),
                    notice("sys-update-1.4.0", "Update available: Spectranox Security OS 1.4.0",
                           "Version 1.4.0 is ready to install. You are running 1.3.2.", "info", 26 * 3600),
                    notice("maint-1218", "Planned maintenance on 18 December",
                           "Spectranox Cloud and model downloads were unavailable for 30 minutes during planned "
                           "maintenance.", "warning", 5 * 86400, read=True)]
        if base == "security":
            return [notice("cloud-24b", "Spectranox Cloud: the 24B model was updated",
                           "Answers from the 24B cloud model are now faster. Nothing changes on this device.",
                           "info", 3 * 3600, "https://spectranox.in/securityos/news", "Read the details")]
        if base == "enterprise":
            return [notice("fleet-1", "New fleet controls",
                           "Your administrator can now set permitted targets for every device of this license.",
                           "info", 9 * 86400, read=True)]
        if base == "suspended":
            return [notice("sys-license-suspended", "License suspended",
                           "This license is suspended by the vendor. The AI assistant and model downloads are "
                           "switched off. Reason: payment for this license is overdue.", "critical", 1800,
                           "https://spectranox.in/securityos/license", "Get a license")]
        return []

    def _make_policy(self, base):
        open_p = {"mode": "open", "allow": [], "block": [], "allow_private": True, "enforcement": "ai",
                  "report_violations": False, "note": "", "invalid": []}
        if base == "student":
            return dict(open_p, mode="allowlist", enforcement="tools", report_violations=True,
                        allow=["client-site.example.com", "*.lab.spectranox.in", "203.0.113.0/24"],
                        note="Scan only the client website your instructor has written permission for. "
                             "Attempts outside this list are reported to your instructor.")
        if base in ("security", "suspended"):
            return dict(open_p, mode="blocklist", enforcement="tools", block=["*.gov.in", "198.51.100.0/24"])
        return open_p

    # derived ---------------------------------------------------------------
    def _ent(self):
        ed = EDITIONS[self.edition]
        feats = dict(EDITION_FEATURES)
        if self.status in BAD_STATUSES:
            for k in feats:
                if k.startswith("ai.") or k == "models.download":
                    feats[k] = False
        return {"licensed": self.status == "active", "status": self.status, "status_reason": self.status_reason,
                "edition": self.edition, "edition_label": ed["label"], "edition_rank": ed["rank"],
                "max_tier": ed["max_tier"], "max_params_b": float(next(t["params_b"] for t in TIERS
                                                                       if t["id"] == ed["max_tier"])),
                "features": feats,
                "credits": {"balance": self.credits or 0,
                            "updated": self.credits_updated if self.credits is not None else None},
                "expires": self.expires, "plan": self.plan, "max_devices": ed["max_devices"] if self.key_hash else
                None, "device_blocked": False, "kill": {"cloud": False, "downloads": False, "byo": False},
                "min_version_ok": True, "update_channel": "stable", "diagnostics": "errors",
                "diagnostics_locked": self.base == "student"}

    def _recommend(self, ent, installed_only=False):
        hwmod = load_module("spectranox_hardware")
        if hwmod is None:
            return {"tier": None, "where": "none", "why": "", "per_tier": {}}
        return hwmod.recommend(self.hw, [dict(t) for t in TIERS], max_tier=ent["max_tier"],
                               installed=set(self.installed),
                               available=set() if installed_only else set(self.catalog))

    def _active_tier(self, ent):
        s = self.settings
        if self.status in BAD_STATUSES or s.get("mode") != "offline":
            return None
        off = s["offline"]
        if off.get("source") == "local_server":
            return None
        ids = [t["id"] for t in TIERS]
        cap = ids.index(ent["max_tier"])
        tier = off.get("tier") or "auto"
        if off.get("model"):
            for tid in self.installed:
                if off["model"] == demo_model_id(tid):
                    tier = tid
        if tier == "auto":
            tier = self._recommend(ent, installed_only=True).get("tier")
        if tier in self.installed and ids.index(tier) <= cap:
            return tier
        return None

    def _tiers(self, ent):
        rec = self._recommend(ent)
        per = rec.get("per_tier") or {}
        active = self._active_tier(ent)
        ids = [t["id"] for t in TIERS]
        cap = ids.index(ent["max_tier"])
        out = []
        for rank, t in enumerate(TIERS):
            tid = t["id"]
            pt = per.get(tid) or {}
            cat = self.catalog.get(tid)
            inst = self.installed.get(tid)
            allowed = rank <= cap
            update = bool(inst and cat and version_newer(cat["version"], inst))
            fit = pt.get("fit") or "unknown"
            if tid == active:
                state = "active"
            elif not allowed:
                state = "locked"
            elif inst:
                state = "update" if update else "installed"
            elif not cat:
                state = "unreleased"
            elif fit == "no":
                state = "too_large"
            else:
                state = "available"
            out.append({"id": tid, "label": t["label"], "params_b": t["params_b"], "state": state,
                        "allowed": allowed,
                        "lock_reason": "" if allowed else
                        f"Your {ent['edition_label']} includes models up to {tier_label(ent['max_tier'])}.",
                        "fit": fit, "speed": pt.get("speed") or "unknown", "fit_reason": pt.get("reason") or "",
                        "disk_ok": bool(pt.get("disk_ok", True)), "installed": bool(inst),
                        "installed_version": inst, "model_id": cat["model_id"] if cat else
                        (demo_model_id(tid) if inst else None),
                        "available": bool(cat), "version": cat["version"] if cat else None,
                        "update_available": update, "size_mb": cat["size_mb"] if cat else t["file_mb"],
                        "active": tid == active, "recommended": bool(allowed and rec.get("tier") == tid),
                        "cloud": bool(cat and cat.get("cloud"))})
        return out, rec

    def _secret_status(self):
        out = {p: {"set": bool(self.keys[p]), "hint": self.keys[p]} for p in KEY_PROVIDERS}
        out["spectranox"] = {"linked": self.linked}
        return out

    def _describe(self, ent, tiers):
        s = self.settings
        mode = s.get("mode")

        def fail(code, error, fix, provider):
            return {"mode": mode, "provider": provider,
                    "provider_label": PROVIDER_PRESETS.get(provider, {}).get("label", provider),
                    "model": "", "tier": None, "label": PROVIDER_PRESETS.get(provider, {}).get("label", provider),
                    "ok": False, "error": error, "fix": fix, "default_route": False, "code": code}

        def ok(provider, plabel, label, model="", tier=None):
            return {"mode": mode, "provider": provider, "provider_label": plabel, "model": model, "tier": tier,
                    "label": label, "ok": True, "error": "", "fix": "", "default_route": False}
        if self.status in BAD_STATUSES:
            return fail("license", f"The AI assistant is switched off because this license is {self.status}.",
                        "Contact Spectranox support to restore it, or enter a different key under License.",
                        "builtin")
        if mode == "offline":
            off = s["offline"]
            if off.get("source") == "local_server":
                srv = off.get("server") or {}
                if not srv.get("base_url"):
                    return fail("address", "No address is set for the other AI server.",
                                "Enter its address under Engine.", "local_server")
                return ok("local_server", "Local AI server",
                          f"{srv.get('model') or 'the first model'} on {srv['base_url']}", srv.get("model") or "")
            active = [r for r in tiers if r["active"]]
            if active:
                r = active[0]
                return ok("builtin", "On this device", f"Spectranox {r['label']} on this device",
                          demo_model_id(r["id"]), r["id"])
            if off.get("tier") not in ("auto", None, "") and off["tier"] not in self.installed:
                lab = tier_label(off["tier"])
                return fail("not_installed", f"The {lab} model is not installed.",
                            "Download it under Model size, or choose another size.", "builtin")
            return ok("builtin", "On this device", "On this device (the assistant picks a model itself)")
        p = (s.get("online") or {}).get("provider") or "spectranox"
        plabel = PROVIDER_PRESETS[p]["label"]
        if p == "spectranox":
            if not cloud_allowed(ent):
                return fail("feature", "Spectranox Cloud is not included in this license.",
                            "Choose another provider, or use the model on this device.", p)
            if not self.linked:
                return fail("cloud_link", "This device is not connected to Spectranox Cloud.",
                            "Enter your license key under Settings > License to connect this device.", p)
            if self.credits is not None and self.credits <= 0:
                return fail("credits", "There are no Spectranox Cloud credits left.",
                            "Add credits on the Spectranox website.", p)
            want = (s["providers"].get("spectranox") or {}).get("model") or "auto"
            tier = ent["max_tier"] if want == "auto" else want
            return ok(p, plabel, f"Spectranox Cloud, {tier_label(tier)} model", f"spectranox-{tier}", tier)
        if not byo_allowed(ent):
            return fail("feature", f"{plabel} is not included in this license.",
                        "Choose Spectranox Cloud, or use the model on this device.", p)
        prov = s["providers"].get(p) or {}
        if p == "custom":
            if not prov.get("base_url"):
                return fail("address", "No address is set for the custom server.",
                            "Enter its address under Online provider.", p)
        elif not self.keys.get(p):
            return fail("key", f"No API key is saved for {plabel}.", "Enter your API key under Online provider.", p)
        model = prov.get("model") or PROVIDER_PRESETS[p].get("default_model") or ""
        if not model:
            return fail("model", f"No model is chosen for {plabel}.", "Enter a model name, or use Load models.", p)
        return ok(p, plabel, f"{plabel}, {model}", model)

    def _notice_list(self):
        out = []
        for n in self.notices:
            item = dict(n)
            item["read"] = n["id"] in self.read
            out.append(item)
        out.sort(key=lambda x: (0 if (not x["read"] and x["severity"] == "critical") else 1,
                                -(parse_time(x["created"]) or 0)))
        return out

    def snapshot(self):
        ent = self._ent()
        tiers, rec = self._tiers(ent)
        notices = self._notice_list()
        lic = {"present": bool(self.key_hash), "key_hash": self.key_hash, "status": self.status,
               "reason": self.status_reason, "edition": self.edition, "expires": self.expires,
               "credits": self.credits, "plan": self.plan, "max_devices": ent["max_devices"],
               "device_blocked": False, "features": {}, "max_tier": None, "config": {},
               "cloud_linked": self.linked, "checked": iso_time(self.now - 600), "reachable": True}
        state = {"schema": 1, "built": iso_time(self.now - 600),
                 "sync": {"last_attempt": iso_time(self.now - 600), "last_ok": iso_time(self.now - 600),
                          "online": self.daemon, "source": "stream"},
                 "license": lic, "policy": {"global": {}, "license": {}, "effective": copy.deepcopy(self.policy)},
                 "releases": {"stable": copy.deepcopy(self.release)}, "notices": [], "actions": [],
                 "entitlements": ent}
        snap = empty_snapshot()
        snap.update({"daemon": self.daemon, "writable": self.writable, "scenario": self.scenario,
                     "reason": "" if self.daemon else "unavailable",
                     "state": state, "ent": ent, "settings": copy.deepcopy(self.settings),
                     "secrets": self._secret_status() if self.daemon else {"unknown": True},
                     "describe": self._describe(ent, tiers), "hardware": copy.deepcopy(self.hw),
                     "recommend": {k: v for k, v in rec.items() if k != "per_tier"}, "tiers": tiers,
                     "jobs": self.jobs(), "notices": notices, "unread": unread_of(notices),
                     "banners": {place: demo_banners(os.environ.get(BANNERS_ENV, ""))
                                 for place in ("plans", "licence")},
                     "policy": copy.deepcopy(self.policy),
                     "endpoints": {"plans_url": DEMO_PLANS_URL, "buy_page": DEMO_BUY_PAGE,
                                   "buy_url": "https://spectranox.in/securityos/license",
                                   "upgrade_url": "https://spectranox.in/securityos/license",
                                   "credits_url": "https://spectranox.in/securityos/license",
                                   "docs_url": "https://spectranox.in/securityos/documentation",
                                   "support_url": "https://spectranox.in/securityos/support",
                                   "privacy_url": "https://spectranox.in/securityos/privacy",
                                   "account_url": "https://spectranox.in/securityos",
                                   "remote_page": REMOTE_PHONE_PAGE},
                     "os_version": self.os_version, "device_id": self.device_id})
        return snap

    def jobs(self):
        return [{k: v for k, v in j.items() if k != "frozen"} for j in
                sorted(self.jobs_list, key=lambda j: (j["started"], j["id"]), reverse=True)]

    def integrity(self):
        return {"ok": True, "signature_ok": True, "signature_present": True, "mismatches": [], "missing": [],
                "checked": 1874, "reason": ""}

    def plans(self, snap=None):
        """The three plans as the website words them. SPECTRANOX_PLANS_STATE makes the
        stand-in answer like a website that cannot be reached or does not list plans yet;
        "loading" is an answer that never comes."""
        forced = os.environ.get(PLANS_FORCE_ENV, "").strip().lower()
        if forced in PLANS_SENTENCES:
            return {"ok": False, "code": forced, "plans": [], "fetched": 0}
        if forced == "loading":
            threading.Event().wait()
        plans = copy.deepcopy(list(DEMO_PLANS))
        scope = os.environ.get(PLANS_OFFER_ENV, "").strip().lower()
        if scope in PLAN_OFFER_SCOPES:                 # asked for: an offer on the Security Edition
            for plan in plans:
                if plan["id"] == DEMO_OFFER["plan"]:
                    plan["offer"] = demo_offer(plan, scope, self.today())
        return {"ok": True, "code": "ok", "plans": plans, "fetched": self.now}

    def today(self):
        """The day of the stand-in (from its own clock, which a test or a picture sets)."""
        return datetime.fromtimestamp(self.now).date()

    def plan_cards(self, plans, snap=None):
        current, has, usable = current_plan(snap)
        return stand_in_cards(plans, current, (snap or {}).get("endpoints"), has, usable, self.today(),
                              _ent(snap).get("edition_rank"))

    def plans_deadline_seconds(self):
        try:
            given = float(os.environ.get(PLANS_DEADLINE_ENV, ""))
        except ValueError:
            return super().plans_deadline_seconds()
        return given if 0.2 <= given <= 600 else super().plans_deadline_seconds()

    def tick(self):
        """Move demo downloads one step forward (the preset 37% download stays where it is)."""
        changed = False
        for job in self.jobs_list:
            if job.get("frozen") or job["stage"] not in ACTIVE_STAGES:
                continue
            changed = True
            job["updated"] = iso_time(self.now)
            if job["stage"] == "queued":
                job.update(stage="downloading", done_bytes=0, speed_bps=int(9.1 * 1024 * 1024))
            elif job["stage"] == "downloading":
                job["done_bytes"] = min(job["total_bytes"], job["done_bytes"] + job["total_bytes"] // 4)
                if job["done_bytes"] >= job["total_bytes"]:
                    job.update(stage="verifying", speed_bps=0)
            elif job["stage"] == "verifying":
                job["stage"] = "installing"
            else:
                tid = self._tier_of(job["model_id"])
                job["stage"] = "done"
                if tid:
                    self.installed[tid] = self.catalog[tid]["version"]
        return changed

    def _tier_of(self, model_id):
        for tid, cat in self.catalog.items():
            if cat["model_id"] == model_id:
                return tid
        for tid in self.installed:
            if demo_model_id(tid) == model_id:
                return tid
        return None

    # operations ------------------------------------------------------------
    def _settings_reply(self):
        ent = self._ent()
        tiers, _rec = self._tiers(ent)
        return {"settings": copy.deepcopy(self.settings), "secrets": self._secret_status(),
                "describe": self._describe(ent, tiers)}

    @staticmethod
    def _merge(base, over):
        for k, v in over.items():
            if k not in base:
                raise BackendError("bad_args", f"unknown setting {k}")
            if isinstance(base[k], dict):
                if not isinstance(v, dict):
                    raise BackendError("bad_args", f"{k} must be a group of settings")
                DemoBackend._merge(base[k], v)
            else:
                base[k] = v

    def call(self, op, args=None, timeout=30.0):
        args = args if isinstance(args, dict) else {}
        if not self.daemon and op != "policy.check":
            raise BackendError("unavailable", "the settings service is not running (demo)")
        handler = getattr(self, "_op_" + op.replace(".", "_"), None)
        if handler is None:
            raise BackendError("unknown_op", f"unknown operation {op}")
        return handler(args)

    def _op_settings_get(self, args):
        return self._settings_reply()

    def _op_settings_set(self, args):
        partial = args.get("settings")
        if not isinstance(partial, dict):
            raise BackendError("bad_args", "settings must be an object")
        new = copy.deepcopy(self.settings)
        self._merge(new, partial)
        if new["mode"] not in ("offline", "online") or new["online"]["provider"] not in PROVIDER_ORDER:
            raise BackendError("bad_args", "that value is not allowed")
        new["configured"] = True
        new["updated"] = iso_time(self.now)
        self.settings = new
        return self._settings_reply()

    def _op_settings_reset(self, args):
        self.settings = copy.deepcopy(DEFAULT_SETTINGS)
        return self._settings_reply()

    def _op_secrets_set(self, args):
        p, key = args.get("provider"), args.get("api_key")
        if p not in KEY_PROVIDERS or not isinstance(key, str):
            raise BackendError("bad_args", "provider and api_key are needed")
        key = key.strip()
        self.keys[p] = ("\u2026" + key[-4:]) if len(key) >= 12 else ("\u2026" if key else "")
        return self._secret_status()

    def _op_cloud_link(self, args):
        key = str(args.get("license_key") or "").strip().upper()
        if not LICENSE_KEY_RE.fullmatch(key):
            return {"ok": False, "code": "format", "reason": CLOUD_LINK_SENTENCES["format"]}
        if not self.key_hash:
            return {"ok": False, "code": "no_license", "reason": CLOUD_LINK_SENTENCES["no_license"]}
        self.linked = True
        return {"ok": True, "code": "linked", "reason": "This device is now connected to Spectranox Cloud."}

    def _op_cloud_unlink(self, args):
        self.linked = False
        return self._secret_status()

    # The stand-in is never signed in by the website: its buttons open the ordinary pages.
    def _op_website_open(self, args):
        raise BackendError("website_offline")

    def _op_website_status(self, args):
        if self.status == "unlicensed":
            raise BackendError("website_no_license")
        if self.website == "offline":
            raise BackendError("website_offline")
        linked = self.website == "connected"
        return {"linked": linked, "waiting": self.website == "waiting", "name": "Asha Rao" if linked else "",
                "email": "a***@example.com" if linked else ""}

    def _op_website_unlink(self, args):
        self.website = ""
        return {"ok": True}

    def _op_license_activate(self, args):
        return {"ok": False, "code": "demo", "reason": ACTIVATION_SENTENCES["demo"]}

    def _op_models_download(self, args):
        tid = self._tier_of(args.get("id"))
        if not tid or tid not in self.catalog:
            raise BackendError("bad_args", "not a model in the catalog")
        if not downloads_allowed(self._ent()):
            raise BackendError("denied", "model downloads are switched off for this license")
        for job in self.jobs_list:
            if job["model_id"] == args["id"] and job["stage"] in ACTIVE_STAGES:
                return {"job": job["id"]}
        self._seq += 1
        total = self.catalog[tid]["size_mb"] * 1024 * 1024
        jid = f"demo{self._seq:04d}job{tid.replace('.', '')}"
        self.jobs_list.append({"id": jid, "model_id": args["id"], "stage": "queued", "done_bytes": 0,
                               "total_bytes": total, "speed_bps": 0, "started": iso_time(self.now + self._seq),
                               "updated": iso_time(self.now), "error": "", "pid": 0, "boot": ""})
        return {"job": jid}

    def _op_models_cancel(self, args):
        for job in self.jobs_list:
            if job["id"] == args.get("job"):
                if job["stage"] in ("queued", "downloading", "verifying"):
                    job.update(stage="cancelled", error="cancelled", speed_bps=0, frozen=False)
                    return {"cancelled": True}
                return {"cancelled": False}
        raise BackendError("bad_args", "no such job")

    def _op_models_remove(self, args):
        tid = self._tier_of(args.get("id"))
        if not tid or tid not in self.installed:
            raise BackendError("bad_args", "that model is not installed")
        del self.installed[tid]
        if self.settings["offline"].get("tier") == tid:
            self.settings["offline"]["tier"] = "auto"
        return {"ok": True, "removed": True}

    def _op_models_use(self, args):
        tid = self._tier_of(args.get("id"))
        if not tid or tid not in self.installed:
            raise BackendError("bad_args", "that model is not installed")
        self.settings["mode"] = "offline"
        self.settings["offline"].update(source="builtin", tier=tid, model=demo_model_id(tid))
        return self._settings_reply()

    def _op_models_jobs(self, args):
        return self.jobs()

    def _op_notices_ack(self, args):
        nid = args.get("id")
        if not isinstance(nid, str) or not nid:
            raise BackendError("bad_args", "id is needed")
        self.read.add(nid)
        return {"unread": unread_of(self._notice_list())}

    def _op_update_check(self, args):
        self.checked = iso_time(self.now)
        avail = version_newer(self.release["version"], self.os_version)
        code = "available" if avail else "up_to_date"
        return {"available": avail, "current": self.os_version, "latest": self.release["version"],
                "meta": {"notes": self.release.get("notes", ""), "mandatory": False, "urls": [], "sig_b64": ""},
                "checked": True, "code": code, "reason": UPDATE_SENTENCES[code][0], "source": "control",
                "checked_at": self.checked}

    def _op_update_apply(self, args):
        return {"started": True}

    def _op_ai_test(self, args):
        s = copy.deepcopy(self.settings)
        if isinstance(args.get("settings"), dict):
            try:
                self._merge(s, args["settings"])
            except BackendError:
                pass
        if s["mode"] == "offline":
            srv = s["offline"]["server"] if s["offline"]["source"] == "local_server" else None
            if srv is None:
                return {"ok": True, "latency_ms": 38, "detail": "Connected to the built-in engine in 38 ms; "
                                                                "1 models available.", "models": 1, "code": None}
            url = srv.get("base_url") or ""
            if not url:
                return {"ok": False, "code": "address", "error": "No address is set for the other AI server.",
                        "fix": "Enter its address first."}
            if "127.0.0.1" in url or "localhost" in url:
                return {"ok": True, "latency_ms": 41, "detail": f"Connected to {url} in 41 ms; 3 models available.",
                        "models": 3, "code": None}
            return {"ok": False, "latency_ms": 2003, "models": None, "code": "network",
                    "detail": provider_problem("network", "local_server")}
        p = s["online"]["provider"]
        if p == "spectranox":
            if not self.linked:
                return {"ok": False, "code": "cloud_link", "error": "This device is not connected to Spectranox "
                        "Cloud.", "fix": "Connect it with your license key first."}
            return {"ok": True, "latency_ms": 412, "detail": "Connected to Spectranox Cloud in 412 ms; "
                                                             "4 models available.", "models": 4, "code": None}
        if p in ("openai", "anthropic") and not self.keys.get(p):
            return {"ok": False, "code": "key", "error": f"No API key is saved for {PROVIDER_PRESETS[p]['label']}.",
                    "fix": "Save your API key first."}
        if p == "custom" and not s["providers"]["custom"].get("base_url"):
            return {"ok": False, "code": "address", "error": "No address is set for the custom server.",
                    "fix": "Enter its address first."}
        return {"ok": True, "latency_ms": 412, "detail": f"Connected to {PROVIDER_PRESETS[p]['label']} in 412 ms; "
                                                         "12 models available.", "models": 12, "code": None}

    def _op_ai_models(self, args):
        p = self.settings["online"]["provider"] if self.settings["mode"] == "online" else "builtin"
        names = {"spectranox": ["spectranox-4b", "spectranox-8b", "spectranox-16b", "spectranox-24b"],
                 "openai": ["gpt-5", "gpt-5-mini", "gpt-4.1"],
                 "anthropic": ["claude-opus-5-5", "claude-sonnet-5", "claude-haiku-5"],
                 "custom": ["llama3.1:8b", "qwen2.5:14b"], "builtin": ["spectranox-1-5b"]}.get(p, [])
        return [{"id": n, "label": n, "params_b": None, "size_mb": None} for n in names]

    def _op_feedback_send(self, args):
        text = args.get("text")
        if not isinstance(text, str) or not text.strip():
            raise BackendError("bad_args", "Write a few words of feedback first")
        if args.get("category") not in [c for c, _l in FEEDBACK_CATEGORIES]:
            raise BackendError("bad_args", "Choose a category")
        return {"queued": True}

    def _op_policy_check(self, args):
        policy = load_module("spectranox_policy")
        out = []
        for t in args.get("targets") or []:
            if policy is not None:
                d = policy.check_target(t, self.policy)
                out.append({"target": t, "allowed": d.allowed, "reason": d.reason, "rule": d.rule})
            else:
                out.append({"target": t, "allowed": True, "reason": "", "rule": None})
        return out


def make_backend(demo=None):
    if demo:
        return DemoBackend(demo)
    return LiveBackend()


# =============================================================================
# Arguments
# =============================================================================

def parse_size(text):
    m = re.fullmatch(r"\s*(\d{3,5})\s*[xX]\s*(\d{3,5})\s*", str(text or ""))
    if not m:
        raise argparse.ArgumentTypeError("use WIDTHxHEIGHT, for example 1180x740")
    return int(m.group(1)), int(m.group(2))


def parse_plan_id(text):
    if not _PLAN_ID_RE.fullmatch(str(text or "")):
        raise argparse.ArgumentTypeError("use the id of a plan, for example security")
    return str(text)


def parse_args(argv):
    ap = argparse.ArgumentParser(prog=PRGNAME, description="Spectranox Settings")
    ap.add_argument("--page", choices=PAGE_IDS + tuple(PAGE_ALIASES), help="the page to show")
    ap.add_argument("--demo", choices=SCENARIOS, help="use a built-in stand-in for the settings service")
    ap.add_argument("--phone", action="store_true",
                    help="with --page remote: show the code to scan with a phone")
    ap.add_argument("--size", type=parse_size, help="window size WIDTHxHEIGHT")
    ap.add_argument("--quit-after", type=float, dest="quit_after", help="close after this many seconds")
    ap.add_argument("--get-plan", type=parse_plan_id, dest="get_plan",
                    help="show the plans and open this one on the website, for example security")
    ap.add_argument("--select-tier", dest="select_tier", help="the model size tile to select, for example 4b")
    return ap.parse_args(argv)


# =============================================================================
# GTK layer (gi is imported only by main())
# =============================================================================

Gtk = Gdk = GLib = Gio = GdkPixbuf = Pango = cairo = None


def _import_gtk():
    global Gtk, Gdk, GLib, Gio, GdkPixbuf, Pango, cairo
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    gi.require_version("GdkPixbuf", "2.0")
    gi.require_version("Pango", "1.0")
    import cairo as _cairo
    from gi.repository import Gdk as _Gdk, GdkPixbuf as _GdkPixbuf, Gio as _Gio, GLib as _GLib, \
        Gtk as _Gtk, Pango as _Pango
    Gtk, Gdk, GLib, Gio, GdkPixbuf, Pango, cairo = _Gtk, _Gdk, _GLib, _Gio, _GdkPixbuf, _Pango, _cairo
    _define_widgets()


Clamp = None


def _define_widgets():
    """Widget subclasses, defined once GTK is loaded."""
    global Clamp

    class _Clamp(Gtk.Box):
        """The content column: exactly maxw wide (or less when the pane is narrower), like a GNOME clamp."""

        def __init__(self, maxw):
            super().__init__(orientation=Gtk.Orientation.VERTICAL)
            self.maxw = int(maxw)

        def do_get_preferred_width(self):
            minimum, _natural = Gtk.Box.do_get_preferred_width(self)
            return min(minimum, self.maxw), self.maxw
    Clamp = _Clamp


def settings_css(s):
    """The window's style, every rule scoped under .spx-settings; sizes are design px times s."""
    def px(v):
        return f"{max(1, round(v * s))}px"
    return f"""
.spx-settings {{ background-color: {PAGE_BG}; color: {TEXT}; font-family: Inter, "Noto Sans", sans-serif;
    font-size: {px(15)}; }}
.spx-settings * {{ text-shadow: none; -gtk-icon-shadow: none; box-shadow: none; }}
.spx-settings decoration {{ box-shadow: 0 0 7px rgba(0,0,0,0.65), 0 0 0 1px {SIDEBAR_LINE};
    border-radius: {px(12)}; border: none; }}
.spx-settings.solid-csd {{ box-shadow: none; padding: 0; margin: 0; border: none; border-radius: 0; }}
.spx-settings.solid-csd decoration {{ box-shadow: none; padding: 0; margin: 0; border: 1px solid {SIDEBAR_LINE};
    border-radius: 0; background-color: {PAGE_BG}; }}
.spx-settings.csd {{ border-radius: {px(12)}; }}
.spx-settings.solid-csd, .spx-settings.solid-csd headerbar, .spx-settings.solid-csd .sidebar,
.spx-settings.solid-csd .titlebar:not(headerbar) {{ border-radius: 0; }}
.spx-settings *:focus {{ outline-color: {CYAN}; outline-style: solid; outline-width: 2px; outline-offset: 2px;
    -gtk-outline-radius: {px(9)}; }}
.spx-settings headerbar {{ background-color: {PAGE_BG}; background-image: none; border: none;
    border-bottom: 1px solid {SIDEBAR_LINE}; border-radius: 0; min-height: {px(46)}; padding: 0 {px(10)}; }}
.spx-settings .titlebar:not(headerbar) {{ background-color: {PAGE_BG}; background-image: none; padding: 0;
    margin: 0; border: none; border-radius: {px(12)} {px(12)} 0 0; }}
.spx-settings .titlebar headerbar {{ margin: 0; }}
.spx-settings headerbar.side {{ background-color: {SIDEBAR_BG}; border-right: 1px solid {SIDEBAR_LINE};
    border-radius: {px(12)} 0 0 0; }}
.spx-settings headerbar.main {{ border-radius: 0 {px(12)} 0 0; }}
.spx-settings headerbar .title {{ color: {TEXT}; font-weight: 700; font-size: {px(15)}; }}
.spx-settings headerbar button.titlebutton {{ background-color: rgba(255,255,255,0.08); background-image: none;
    border: none; border-radius: 999px; color: {TEXT}; min-width: {px(26)}; min-height: {px(26)}; padding: 0; }}
.spx-settings headerbar button.titlebutton:hover {{ background-color: rgba(255,255,255,0.18); }}
.spx-settings .banner {{ background-color: rgba(255,200,87,0.12); color: {WARN}; font-size: {px(13.5)};
    border-bottom: 1px solid rgba(255,200,87,0.35); padding: {px(7)} {px(18)}; }}
.spx-settings .alert {{ background-color: rgba(255,115,133,0.10); border: 1px solid rgba(255,115,133,0.55);
    border-radius: {px(11)}; color: {ERROR}; padding: {px(12)} {px(16)}; font-size: {px(15)}; }}
.spx-settings .sidebar {{ background-color: {SIDEBAR_BG}; border-right: 1px solid {SIDEBAR_LINE};
    border-radius: 0 0 0 {px(12)}; }}
.spx-settings .sidebar list {{ background: none; border: none; }}
.spx-settings .sidebar list row {{ background: none; background-image: none; color: {TEXT}; outline-width: 0;
    border-radius: {px(8)}; min-height: {px(44)}; padding: 0 {px(12)}; margin: {px(1)} {px(8)}; }}
.spx-settings .sidebar list row:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings .sidebar list row:selected, .spx-settings .sidebar list row:selected:hover {{
    background-color: {ROW_SELECTED}; color: {TEXT}; }}
.spx-settings .sidebar list row:focus {{ outline-width: 2px; outline-offset: -2px; }}
.spx-settings .zone-list {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(10)}; }}
.spx-settings .zone-list list {{ background: none; border: none; }}
.spx-settings .zone-list list row {{ background: none; background-image: none; color: {TEXT}; outline-width: 0;
    border-radius: {px(6)}; min-height: {px(34)}; padding: 0 {px(12)}; margin: {px(1)} {px(4)};
    font-size: {px(15)}; }}
.spx-settings .zone-list list row:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings .zone-list list row:selected, .spx-settings .zone-list list row:selected:hover {{
    background-color: {ROW_SELECTED}; color: {TEXT}; }}
.spx-settings .sidebar .item {{ font-size: {px(15.5)}; font-weight: 500; color: {TEXT}; }}
.spx-settings .sidebar .brandsub {{ color: {SOFT}; font-size: {px(11.5)}; letter-spacing: {px(3)}; }}
.spx-settings .sidebar .brandtext {{ font-size: {px(17)}; font-weight: 700; letter-spacing: {px(2)}; }}
.spx-settings separator.group {{ background-color: {HAIR}; min-height: 1px; margin: {px(7)} {px(18)}; }}
.spx-settings .count {{ background-color: {PRIMARY}; color: {TEXT}; border-radius: 999px; font-size: {px(12.5)};
    font-weight: 700; padding: 0 {px(7)}; min-height: {px(20)}; min-width: {px(8)}; }}
.spx-settings scrolledwindow, .spx-settings viewport {{ background: none; border: none; }}
.spx-settings scrollbar {{ background: none; border: none; }}
.spx-settings scrollbar slider {{ background-color: rgba(159,179,200,0.45); border-radius: {px(4)};
    min-width: {px(5)}; min-height: {px(30)}; border: none; }}
.spx-settings .page-title {{ font-size: {px(26)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .page-desc {{ color: {SOFT}; font-size: {px(15)}; }}
.spx-settings .section {{ font-size: {px(17)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .card {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(11)}; }}
.spx-settings button.phone-button {{ padding: {px(4)} {px(11)}; min-height: 0; }}
.spx-settings button.phone-button label {{ font-size: {px(13.5)}; font-weight: 600; }}
.spx-settings popover.phone-pop {{ border-radius: {px(12)}; padding: 0; }}
.spx-settings .phone-title {{ font-size: {px(16)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .phone-step-n {{ color: {TEXT}; font-size: {px(12)}; font-weight: 700; border: 1px solid {LINE};
    border-radius: {px(10)}; min-width: {px(20)}; min-height: {px(20)}; }}
.spx-settings .phone-step {{ color: {TEXT}; font-size: {px(13.5)}; }}
.spx-settings .phone-link {{ background-color: rgba(255,255,255,0.04); border: 1px solid {LINE};
    border-radius: {px(8)}; padding: {px(6)} {px(10)}; }}
.spx-settings .phone-link label {{ font-size: {px(11.5)}; color: {TEXT}; }}
.spx-settings popover.phone-pop button.secondary {{ border: 1px solid {LINE}; font-weight: 600;
    padding: {px(6)} {px(12)}; min-height: 0; font-size: {px(13)}; }}
.spx-settings .phone-small {{ color: {SOFT}; font-size: {px(12)}; }}
.spx-settings .chat {{ background-color: {CHAT_BG}; border: 1px solid {CHAT_LINE}; border-radius: {px(11)};
    color: {TEXT}; }}
.spx-settings .chat-side {{ background-color: {CHAT_PANEL}; border-right: 1px solid {CHAT_LINE};
    border-radius: {px(10)} 0 0 {px(10)}; padding: {px(12)} {px(10)}; }}
.spx-settings button.chat-new {{ background-color: {CHAT_BLUE}; color: {TEXT}; border: none;
    border-radius: {px(10)}; font-size: {px(14)}; font-weight: 600; padding: {px(9)} {px(12)}; min-height: 0; }}
.spx-settings button.chat-new:hover, .spx-settings button.chat-send:hover {{ background-color: {CHAT_BLUE_HOVER}; }}
.spx-settings .chat-small {{ color: {SOFT}; font-size: {px(12.5)}; font-weight: 600; }}
.spx-settings button.chat-conv {{ background-color: transparent; border: none; border-radius: {px(9)};
    color: {SOFT}; font-size: {px(13.5)}; font-weight: 400; padding: {px(9)} {px(10)}; min-height: 0; }}
.spx-settings button.chat-conv:hover {{ background-color: rgba(255,255,255,0.05); }}
.spx-settings button.chat-conv.on {{ background-color: rgba(47,107,246,0.16); color: {CHAT_BLUE_INK};
    font-weight: 600; }}
.spx-settings .chat-head {{ background-color: {CHAT_PANEL}; border-bottom: 1px solid {CHAT_LINE};
    border-radius: {px(10)} {px(10)} 0 0; padding: {px(11)} {px(18)}; }}
.spx-settings .chat-head.beside {{ border-radius: 0 {px(10)} 0 0; }}
.spx-settings .chat-target {{ background-color: rgba(239,68,68,0.14); color: {CHAT_RED};
    border-radius: {px(10)}; }}
.spx-settings .chat-title {{ font-size: {px(17)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .chat-badge {{ background-color: rgba(47,107,246,0.16); color: {CHAT_BLUE_INK}; border-radius: 999px;
    font-size: {px(12.5)}; font-weight: 600; padding: {px(3)} {px(10)}; }}
.spx-settings .chat-badge.done {{ background-color: rgba(34,197,94,0.15); color: {GOOD}; }}
.spx-settings .chat-badge.wait {{ background-color: rgba(255,200,87,0.15); color: {WARN}; }}
.spx-settings .chat-link {{ color: {SOFT}; font-size: {px(13)}; font-weight: 600; }}
.spx-settings .chat-link.good {{ color: {GOOD}; }}
.spx-settings .chat-avatar {{ background-color: rgba(47,107,246,0.16); border: 1px solid rgba(47,107,246,0.32);
    border-radius: {px(9)}; color: {CHAT_BLUE_INK}; }}
.spx-settings .chat-name {{ font-size: {px(14)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .chat-text {{ font-size: {px(14)}; color: {CHAT_TEXT_INK}; }}
.spx-settings .chat-bubble {{ background-color: {CHAT_BLUE}; color: {TEXT}; font-size: {px(14.5)};
    border-radius: {px(16)} {px(16)} {px(4)} {px(16)}; padding: {px(10)} {px(15)}; }}
.spx-settings .chat-tool {{ background-color: rgba(255,255,255,0.03); border: 1px solid {CHAT_LINE};
    border-radius: {px(10)}; padding: {px(9)} {px(13)}; }}
.spx-settings .chat-tool label {{ font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: {px(13)}; color: {CHAT_TEXT_INK}; }}
.spx-settings .chat-tool label.chat-tool-name {{ color: {CHAT_BLUE_INK}; font-weight: 700; }}
.spx-settings .chat-note {{ color: {SOFT}; font-size: {px(13.5)}; font-style: italic; }}
.spx-settings .chat-scan {{ background-color: {CHAT_CARD}; border: 1px solid {CHAT_LINE};
    border-radius: {px(13)}; padding: {px(12)} {px(16)} {px(4)} {px(16)}; }}
.spx-settings .chat-wave, .spx-settings .chat-percent {{ color: {CHAT_BLUE}; }}
.spx-settings .chat-percent {{ font-size: {px(15.5)}; font-weight: 700; }}
.spx-settings .chat-scan progressbar trough {{ background-color: {CHAT_LINE}; min-height: {px(7)}; }}
.spx-settings .chat-scan progressbar progress {{ background-color: {CHAT_BLUE}; min-height: {px(7)};
    margin: 0; }}
.spx-settings .chat-find {{ border-top: 1px solid {CHAT_LINE}; padding: {px(7)} 0; }}
.spx-settings .chat-mark {{ border-radius: {px(7)}; font-size: {px(12.5)}; font-weight: 700; padding: {px(2)} {px(10)};
    min-width: {px(52)}; }}
.spx-settings .chat-mark.hi {{ background-color: rgba(255,115,133,0.18); color: {ERROR}; }}
.spx-settings .chat-mark.med {{ background-color: rgba(255,200,87,0.18); color: {WARN}; }}
.spx-settings .chat-mark.lo {{ background-color: rgba(47,107,246,0.20); color: {CHAT_BLUE_INK}; }}
.spx-settings .chat-ask {{ background-color: rgba(47,107,246,0.10); border: 1px solid rgba(47,107,246,0.34);
    border-radius: {px(12)}; padding: {px(12)} {px(15)}; }}
.spx-settings button.chat-allow, .spx-settings button.chat-deny {{ border: none; border-radius: {px(9)};
    font-size: {px(13.5)}; font-weight: 700; padding: {px(7)} {px(18)}; min-height: 0; }}
.spx-settings button.chat-allow {{ background-color: {CHAT_GREEN}; color: {PAGE_BG}; }}
.spx-settings button.chat-deny {{ background-color: rgba(255,255,255,0.10); color: {TEXT}; }}
.spx-settings button.chat-allow:hover {{ background-color: {GOOD}; }}
.spx-settings button.chat-deny:hover {{ background-color: rgba(255,255,255,0.18); }}
.spx-settings button.chat-allow:disabled, .spx-settings button.chat-deny:disabled {{ opacity: 0.55; }}
.spx-settings .chat-answer {{ font-size: {px(13.5)}; font-weight: 700; color: {SOFT}; }}
.spx-settings .chat-answer.good {{ color: {GOOD}; }}
.spx-settings .chat-up {{ background-color: {CHAT_CARD}; border: 1px solid rgba(47,107,246,0.34);
    border-radius: {px(13)}; padding: {px(11)} {px(15)}; }}
.spx-settings .chat-up-title {{ font-size: {px(15)}; font-weight: 700; color: {TEXT}; }}
.spx-settings button.chat-upgrade {{ background-color: {CHAT_RED}; color: {TEXT}; border: none;
    border-radius: {px(10)}; font-size: {px(14)}; font-weight: 700; padding: {px(9)} {px(20)}; min-height: 0; }}
.spx-settings button.chat-upgrade:hover {{ background-color: rgba(239,68,68,0.86); }}
.spx-settings .chat-bar {{ border-top: 1px solid {CHAT_LINE}; padding: {px(11)} {px(18)} {px(13)} {px(18)}; }}
.spx-settings .chat-dock {{ background-color: {CHAT_PANEL}; border: 1px solid {CHAT_LINE};
    border-radius: {px(14)}; padding: {px(6)} {px(8)} {px(6)} {px(8)}; }}
.spx-settings .chat-dock.typing {{ border-color: {CHAT_BLUE}; }}
.spx-settings .chat-dock.off {{ opacity: 0.6; }}
.spx-settings entry.chat-entry, .spx-settings entry.chat-entry:focus, .spx-settings entry.chat-entry:disabled {{
    background-color: transparent; border: none; min-height: {px(34)}; padding: 0 {px(8)}; opacity: 1; }}
.spx-settings button.chat-send {{ background-color: {CHAT_BLUE}; color: {TEXT}; border: none;
    border-radius: {px(10)}; min-width: {px(38)}; min-height: {px(36)}; padding: 0; }}
.spx-settings button.chat-send:disabled {{ opacity: 0.5; background-color: {CHAT_BLUE}; }}
.spx-settings button.chat-stop {{ background-color: rgba(255,255,255,0.10); color: {TEXT}; border: none;
    border-radius: {px(10)}; min-height: {px(36)}; padding: 0 {px(14)}; font-size: {px(13.5)}; font-weight: 700; }}
.spx-settings button.chat-stop:hover {{ background-color: rgba(255,255,255,0.18); }}
.spx-settings button.chat-stop:disabled {{ opacity: 0.55; }}
.spx-settings .row {{ min-height: {px(34)}; padding: {px(9)} {px(16)}; }}
.spx-settings .pad {{ padding: {px(14)} {px(16)}; }}
.spx-settings separator.hair {{ background-color: {HAIR}; min-height: 1px; min-width: 1px; margin: 0; }}
.spx-settings .title {{ font-size: {px(15)}; color: {TEXT}; }}
.spx-settings .bold {{ font-weight: 700; }}
.spx-settings .soft {{ color: {SOFT}; font-size: {px(13.5)}; }}
.spx-settings .value {{ color: {SOFT}; font-size: {px(15)}; }}
.spx-settings .mono {{ font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace; font-size: {px(14)}; }}
.spx-settings .big {{ font-size: {px(24)}; font-weight: 700; }}
.spx-settings .good {{ color: {GOOD}; }}
.spx-settings .error {{ color: {ERROR}; }}
.spx-settings .warn {{ color: {WARN}; }}
.spx-settings .cyan {{ color: {CYAN}; }}
.spx-settings .cell {{ padding: {px(12)} {px(16)}; }}
.spx-settings .cell.next {{ border-left: 1px solid {HAIR}; }}
.spx-settings .cell-title {{ color: {SOFT}; font-size: {px(13.5)}; }}
.spx-settings .cell-value {{ font-size: {px(15)}; font-weight: 600; }}
.spx-settings .footer {{ font-size: {px(15)}; padding: {px(4)} {px(2)}; }}
.spx-settings button {{ background-image: none; text-shadow: none; }}
.spx-settings button.primary {{ background-color: {PRIMARY}; color: {TEXT}; border: none; border-radius: {px(12)};
    font-weight: 700; padding: {px(8)} {px(18)}; min-height: {px(22)}; }}
.spx-settings button.primary:hover {{ background-color: {PRIMARY_HOVER}; }}
.spx-settings button.primary:active {{ background-color: {PRIMARY_PRESSED}; }}
.spx-settings button.primary:disabled {{ opacity: 0.55; background-color: {PRIMARY}; }}
.spx-settings button.primary:disabled label {{ color: {TEXT}; }}
.spx-settings button.secondary {{ background-color: transparent; color: {TEXT}; border: 1px solid {LINE};
    border-radius: {px(12)}; font-weight: 600; padding: {px(8)} {px(16)}; min-height: {px(22)}; }}
.spx-settings button.secondary:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.secondary:active {{ background-color: {ROW_SELECTED}; }}
.spx-settings button.secondary:disabled {{ opacity: 0.55; }}
.spx-settings button.secondary:disabled label {{ color: {TEXT}; }}
.spx-settings button.link {{ background: none; border: none; color: {CYAN}; padding: {px(2)} {px(4)};
    min-height: 0; font-weight: 500; border-radius: {px(6)}; }}
.spx-settings button.link label {{ color: {CYAN}; }}
.spx-settings button.link:hover label {{ text-decoration-line: underline; }}
.spx-settings button.link:disabled {{ opacity: 0.55; }}
.spx-settings .segmented button {{ background-color: {CARD_BG}; color: {TEXT}; border: 1px solid {LINE};
    border-radius: 0; padding: {px(8)} {px(22)}; min-height: {px(22)}; font-weight: 600; }}
.spx-settings .segmented button:first-child {{ border-radius: {px(12)} 0 0 {px(12)}; border-right: none; }}
.spx-settings .segmented button:last-child {{ border-radius: 0 {px(12)} {px(12)} 0; }}
.spx-settings .segmented button:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings .segmented button:checked {{ background-color: {PRIMARY}; border-color: {PRIMARY}; color: {TEXT}; }}
.spx-settings .segmented button:disabled {{ opacity: 0.55; }}
.spx-settings .segmented button:disabled label {{ color: {TEXT}; }}
.spx-settings button.tile {{ background-color: transparent; border: 1px solid {LINE}; border-radius: {px(10)};
    padding: {px(11)} {px(13)}; color: {TEXT}; }}
.spx-settings button.tile:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.tile.selected {{ border: 2px solid {CYAN}; padding: {px(11) if s < 1 else px(10)}
    {px(12)}; }}
.spx-settings button.tile:focus {{ outline-offset: 3px; -gtk-outline-radius: {px(12)}; }}
.spx-settings .tile-label {{ font-size: {px(22)}; font-weight: 700; }}
.spx-settings .tile-status {{ font-size: {px(13.5)}; color: {SOFT}; }}
.spx-settings .dim {{ opacity: 0.45; }}
.spx-settings .chip {{ border: 1px solid {LINE}; border-radius: {px(6)}; padding: {px(1)} {px(7)};
    font-size: {px(12.5)}; color: {SOFT}; }}
.spx-settings .chip label {{ font-size: {px(12.5)}; }}
.spx-settings .chip.blue {{ background-color: {CHIP_BLUE}; border-color: {PRIMARY}; color: {TEXT}; }}
.spx-settings .chip.cyan {{ border-color: {CYAN}; color: {CYAN}; }}
.spx-settings .chip.warn {{ border-color: rgba(255,200,87,0.55); color: {WARN}; }}
.spx-settings .chip.cloud {{ background-color: {CHIP_BLUE}; color: {TEXT}; }}
.spx-settings .pill {{ border: 1px solid {LINE}; border-radius: 999px; padding: {px(3)} {px(12)};
    font-size: {px(13.5)}; font-weight: 600; color: {SOFT}; }}
.spx-settings .pill.good {{ border-color: {GOOD}; color: {GOOD}; }}
.spx-settings .pill.warn {{ border-color: {WARN}; color: {WARN}; }}
.spx-settings .pill.error {{ border-color: {ERROR}; color: {ERROR}; }}
.spx-settings flowbox, .spx-settings flowboxchild {{ padding: 0; background: none; border: none; }}
.spx-settings entry {{ background-color: {CARD_BG}; background-image: none; border: 1px solid {LINE};
    border-radius: {px(10)}; color: {TEXT}; caret-color: {TEXT}; min-height: {px(38)}; padding: 0 {px(12)};
    font-size: {px(15)}; }}
.spx-settings entry:focus {{ border-color: {CYAN}; outline-width: 0; }}
.spx-settings entry:disabled {{ opacity: 0.55; color: {TEXT}; }}
.spx-settings entry selection {{ background-color: #1d5eff; color: {TEXT}; }}
.spx-settings entry image {{ color: {SOFT}; }}
.spx-settings .textbox {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(10)};
    padding: {px(8)} {px(10)}; }}
.spx-settings .textbox textview, .spx-settings .textbox textview text {{ background-color: {CARD_BG};
    color: {TEXT}; font-size: {px(15)}; }}
.spx-settings button.dropdown {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: {px(10)};
    color: {TEXT}; min-height: {px(22)}; padding: {px(7)} {px(12)}; font-weight: 400; }}
.spx-settings button.dropdown:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.dropdown:disabled {{ opacity: 0.55; }}
.spx-settings button.dropdown:disabled label {{ color: {TEXT}; }}
.spx-settings popover, .spx-settings popover.background {{ background-color: #06102a; border: 1px solid {LINE};
    border-radius: {px(10)}; padding: {px(6)}; }}
.spx-settings popover button {{ background-color: transparent; border: none; color: {TEXT}; font-weight: 400;
    padding: {px(8)} {px(14)}; border-radius: {px(7)}; }}
.spx-settings popover button:hover, .spx-settings popover button:focus {{ background-color: rgba(60,110,255,0.28); }}
.spx-settings popover button label {{ color: {TEXT}; }}
.spx-settings switch {{ background-color: {LINE}; background-image: none; border: none; border-radius: 999px;
    min-width: {px(46)}; min-height: {px(26)}; color: transparent; font-size: 1px; }}
.spx-settings switch:checked {{ background-color: {PRIMARY}; }}
.spx-settings switch:disabled {{ opacity: 0.55; }}
.spx-settings switch image {{ color: transparent; -gtk-icon-source: none; }}
.spx-settings switch slider {{ background-color: {TEXT}; background-image: none; border: none; border-radius: 999px;
    min-width: {px(20)}; min-height: {px(20)}; margin: {px(3)}; }}
.spx-settings radiobutton.rowbtn {{ padding: {px(12)} {px(16)}; border-radius: 0; }}
.spx-settings radiobutton.rowbtn:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings radiobutton.rowbtn:focus {{ outline-offset: -3px; }}
.spx-settings radiobutton.rowbtn:disabled, .spx-settings checkbutton:disabled,
.spx-settings textview:disabled, .spx-settings .rating button:disabled {{ opacity: 0.55; }}
.spx-settings radio, .spx-settings check {{ background-color: transparent; background-image: none;
    border: 2px solid {SOFT}; color: transparent; min-width: {px(16)}; min-height: {px(16)}; margin-right: {px(12)}; }}
.spx-settings radio {{ border-radius: 999px; }}
.spx-settings check {{ border-radius: {px(5)}; }}
.spx-settings radio:checked, .spx-settings check:checked {{ background-color: {PRIMARY}; border-color: {PRIMARY};
    color: {TEXT}; }}
.spx-settings checkbutton label {{ color: {TEXT}; }}
.spx-settings progressbar trough {{ background-color: {LINE}; border: none; border-radius: 999px;
    min-height: {px(8)}; }}
.spx-settings progressbar progress {{ background-color: {PRIMARY}; background-image: none; border: none;
    border-radius: 999px; min-height: {px(8)}; }}
.spx-settings spinner {{ color: {SOFT}; }}
.spx-settings .sev {{ min-width: {px(3)}; border-radius: {px(2)}; }}
.spx-settings .sev.info {{ background-color: {PRIMARY}; }}
.spx-settings .sev.warning {{ background-color: {WARN}; }}
.spx-settings .sev.critical {{ background-color: {ERROR}; }}
.spx-settings .notice-title {{ font-weight: 700; font-size: {px(15)}; }}
.spx-settings .rating button {{ background-color: {CARD_BG}; border: 1px solid {LINE}; border-radius: 0;
    color: {TEXT}; min-width: {px(22)}; padding: {px(6)} {px(12)}; font-weight: 600; }}
.spx-settings .rating button:first-child {{ border-radius: {px(10)} 0 0 {px(10)}; }}
.spx-settings .rating button:last-child {{ border-radius: 0 {px(10)} {px(10)} 0; }}
.spx-settings .rating button:checked {{ background-color: {PRIMARY}; border-color: {PRIMARY}; }}
.spx-settings .rating button:disabled {{ opacity: 0.55; }}
.spx-settings tooltip {{ background-color: #06102a; border: 1px solid {LINE}; color: {TEXT}; }}
.spx-settings .card.plan {{ padding: {px(16)} {px(18)} {px(16)} {px(18)}; }}
.spx-settings .card.plan.current {{ border-color: rgba(1,60,253,0.85); }}
.spx-settings .card.plan.best {{ border: 2px solid {ACCENT}; padding: {px(15)} {px(17)} {px(15)} {px(17)};
  background-color: rgba(29,143,255,0.13); }}
.spx-settings .plan-name {{ font-size: {px(17)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .plan-price {{ font-size: {px(30)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .plan-per {{ font-size: {px(14)}; color: {SOFT}; }}
.spx-settings .plan-price.offer {{ color: {GOOD}; }}
.spx-settings .plan-was {{ font-size: {px(15)}; color: {SOFT}; }}
.spx-settings .plan-save {{ font-size: {px(14)}; font-weight: 700; color: {GOOD}; }}
.spx-settings .plan-ends {{ font-size: {px(14)}; color: {SOFT}; }}
.spx-settings .chip.offer {{ border-color: rgba(77,235,158,0.65); color: {GOOD};
  background-color: rgba(77,235,158,0.12); }}
.spx-settings .chip.offer label {{ font-weight: 700; }}
.spx-settings .offer-strip {{ border: 1px solid rgba(77,235,158,0.55); border-radius: {px(11)};
  background-color: rgba(77,235,158,0.10); padding: {px(10)} {px(14)}; color: {GOOD}; }}
.spx-settings .offer-strip label {{ font-size: {px(15)}; font-weight: 600; color: {TEXT}; }}
.spx-settings .site-banner {{ border: 1px solid rgba(29,143,255,0.55); border-radius: {px(11)};
  background-color: rgba(29,143,255,0.10); padding: {px(10)} {px(14)}; color: {ACCENT}; }}
.spx-settings .site-banner.good {{ border-color: rgba(77,235,158,0.55); background-color: rgba(77,235,158,0.10);
  color: {GOOD}; }}
.spx-settings .site-banner.warn {{ border-color: rgba(255,200,87,0.55); background-color: rgba(255,200,87,0.10);
  color: {WARN}; }}
.spx-settings .site-banner .banner-title {{ font-size: {px(15)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .site-banner .banner-text {{ font-size: {px(14)}; color: {TEXT}; }}
.spx-settings .plan-line {{ font-size: {px(14)}; color: {TEXT}; }}
.spx-settings .plan-line.limit {{ color: {SOFT}; }}
.spx-settings .plan-check {{ color: {GOOD}; }}
.spx-settings .plan-dot {{ color: {SOFT}; }}
.spx-settings .plan-now {{ font-size: {px(15)}; font-weight: 600; color: {TEXT}; }}
.spx-settings label.plan-ended {{ color: {WARN}; }}
.spx-settings .chip.ended {{ border-color: rgba(255,200,87,0.55); color: {WARN}; }}
.spx-settings .chip.ended label {{ font-weight: 700; }}
.spx-settings .chip.best {{ border-color: {ACCENT}; color: {TEXT}; background-color: rgba(29,143,255,0.22); }}
.spx-settings .chip.best label, .spx-settings .chip.blue label {{ font-weight: 700; }}
.spx-settings .proto-banner {{ border: 1px solid {LINE}; border-radius: {px(11)}; padding: {px(14)} {px(16)}; }}
.spx-settings .proto-banner.good {{ background-color: rgba(77,235,158,0.10); border-color: rgba(77,235,158,0.55); }}
.spx-settings .proto-banner.warn {{ background-color: rgba(255,200,87,0.10); border-color: rgba(255,200,87,0.55); }}
.spx-settings .proto-banner.info {{ background-color: rgba(29,143,255,0.10); border-color: rgba(29,143,255,0.55); }}
.spx-settings .proto-banner.danger {{ background-color: rgba(255,115,133,0.10);
    border-color: rgba(255,115,133,0.55); }}
.spx-settings .proto-title {{ font-size: {px(16)}; font-weight: 700; color: {TEXT}; }}
.spx-settings .proto-title.good {{ color: {GOOD}; }}
.spx-settings .proto-title.warn {{ color: {WARN}; }}
.spx-settings .proto-title.info {{ color: {ACCENT}; }}
.spx-settings .proto-title.danger {{ color: {ERROR}; }}
.spx-settings .accent {{ color: {ACCENT}; }}
.spx-settings .proto-text {{ font-size: {px(14)}; color: {TEXT}; }}
.spx-settings .proto-row-title {{ font-size: {px(14)}; font-weight: 600; color: {TEXT}; }}
.spx-settings .proto-tile {{ border-radius: {px(10)}; }}
.spx-settings .proto-tile.small {{ border-radius: {px(9)}; }}
.spx-settings .proto-tile.good {{ background-color: rgba(77,235,158,0.16); color: {GOOD}; }}
.spx-settings .proto-tile.warn {{ background-color: rgba(255,200,87,0.16); color: {WARN}; }}
.spx-settings .proto-tile.info {{ background-color: rgba(29,143,255,0.16); color: {ACCENT}; }}
.spx-settings .proto-tile.danger {{ background-color: rgba(255,115,133,0.16); color: {ERROR}; }}
.spx-settings .card.proto.danger {{ border-color: rgba(255,115,133,0.55); }}
.spx-settings .proto-block {{ font-size: {px(12.5)}; font-weight: 700; letter-spacing: {px(1)}; color: {SOFT}; }}
.spx-settings .chip.danger {{ border-color: rgba(255,115,133,0.55); color: {ERROR};
    background-color: rgba(255,115,133,0.12); }}
.spx-settings .chip.danger label {{ font-weight: 700; }}
.spx-settings .cmd {{ background-color: rgba(255,255,255,0.05); border: 1px solid {LINE}; border-radius: {px(8)};
    padding: {px(5)} {px(6)} {px(5)} {px(10)}; }}
.spx-settings .cmd.plain {{ padding: {px(5)} {px(10)}; }}
.spx-settings button.copy {{ background-color: transparent; border: 1px solid {LINE}; border-radius: {px(7)};
    padding: {px(3)} {px(9)}; min-height: 0; min-width: 0; font-size: {px(13)}; font-weight: 600; color: {TEXT}; }}
.spx-settings button.copy label {{ font-size: {px(13)}; color: {TEXT}; }}
.spx-settings button.copy:hover {{ background-color: {ROW_HOVER}; }}
.spx-settings button.copy:active {{ background-color: {ROW_SELECTED}; }}
.spx-settings button.link.proto-link {{ padding-left: 0; }}
.spx-settings .step-num {{ border: 1px solid {LINE}; border-radius: 999px; min-width: {px(20)};
    min-height: {px(20)}; font-size: {px(12.5)}; font-weight: 700; color: {SOFT}; }}
"""


# Every icon draw_icon() can draw. The second line holds the icons of the Emergency protocols page.
DRAWN_ICONS = frozenset((
    "ai", "key", "plans", "updates", "bell", "target", "shield", "info", "download", "cloud", "lock",
    "chevron", "dot", "check", "warning",
    "wifi", "netoff", "bluetooth", "mobile", "wired", "wall", "driver", "files", "screen", "terminal",
    "paper", "person", "usb", "copy", "restart", "coin", "globe", "chat",
    "send", "stop", "wave", "pencil", "clock"))


def icon_or(name, fallback):
    """The icon to draw: `name` when draw_icon() knows it, else `fallback`."""
    return name if name in DRAWN_ICONS else fallback


def draw_icon(cr, name, size, rgba):
    """Line icons drawn on a 20 x 20 grid (the license screen's stroke style)."""
    k = size / 20.0
    cr.save()
    cr.scale(k, k)
    cr.set_source_rgba(*rgba)
    cr.set_line_width(1.6)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)

    def rrect(x, y, w, h, r):
        cr.new_sub_path()
        cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        cr.arc(x + r, y + r, r, math.pi, 1.5 * math.pi)
        cr.close_path()

    def lines(*segs):
        for (x1, y1, x2, y2) in segs:
            cr.move_to(x1, y1)
            cr.line_to(x2, y2)
        cr.stroke()

    def poly(*pts, close=False):
        cr.move_to(*pts[0])
        for p in pts[1:]:
            cr.line_to(*p)
        if close:
            cr.close_path()
        cr.stroke()

    if name == "ai":
        rrect(5, 5, 10, 10, 2)
        cr.stroke()
        lines(*[(p, 2.5, p, 5) for p in (8, 12)], *[(p, 15, p, 17.5) for p in (8, 12)],
              *[(2.5, p, 5, p) for p in (8, 12)], *[(15, p, 17.5, p) for p in (8, 12)])
        rrect(8, 8, 4, 4, 1)
        cr.fill()
    elif name == "key":
        cr.arc(6.5, 13.5, 3.6, 0, 2 * math.pi)
        cr.stroke()
        lines((9.1, 10.9, 16.8, 3.2), (14.2, 5.8, 16.4, 8.0), (11.9, 8.1, 13.6, 9.8))
    elif name == "plans":
        # Three plans side by side, the one in the middle a step taller.
        rrect(1.8, 6.2, 4.6, 10.2, 1.1)
        cr.stroke()
        rrect(7.7, 3.6, 4.6, 12.8, 1.1)
        cr.stroke()
        rrect(13.6, 6.2, 4.6, 10.2, 1.1)
        cr.stroke()
    elif name in ("updates", "restart"):       # "restart" on the Emergency protocols page
        cr.arc(10, 10, 6.6, math.radians(-50), math.radians(245))
        cr.stroke()
        ax, ay = 10 + 6.6 * math.cos(math.radians(-50)), 10 + 6.6 * math.sin(math.radians(-50))
        lines((ax, ay, ax - 3.6, ay - 0.4), (ax, ay, ax + 0.6, ay + 3.5))
    elif name == "bell":
        cr.move_to(6, 14.3)
        cr.line_to(6, 9.4)
        cr.curve_to(6, 6.6, 7.8, 4.6, 10, 4.6)
        cr.curve_to(12.2, 4.6, 14, 6.6, 14, 9.4)
        cr.line_to(14, 14.3)
        cr.stroke()
        lines((4.3, 14.3, 15.7, 14.3), (10, 2.8, 10, 4.6))
        cr.arc(10, 16.2, 1.7, 0, math.pi)
        cr.stroke()
    elif name == "target":
        cr.arc(10, 10, 6.3, 0, 2 * math.pi)
        cr.stroke()
        cr.arc(10, 10, 1.6, 0, 2 * math.pi)
        cr.fill()
        lines((10, 1.6, 10, 5.4), (10, 14.6, 10, 18.4), (1.6, 10, 5.4, 10), (14.6, 10, 18.4, 10))
    elif name == "shield":
        cr.move_to(10, 2.4)
        cr.line_to(16.2, 4.7)
        cr.line_to(16.2, 9.6)
        cr.curve_to(16.2, 13.6, 13.6, 16.4, 10, 17.9)
        cr.curve_to(6.4, 16.4, 3.8, 13.6, 3.8, 9.6)
        cr.line_to(3.8, 4.7)
        cr.close_path()
        cr.stroke()
        lines((7.3, 10.1, 9.2, 12.0), (9.2, 12.0, 12.9, 8.2))
    elif name == "info":
        cr.arc(10, 10, 7.6, 0, 2 * math.pi)
        cr.stroke()
        lines((10, 9.2, 10, 14.2))
        cr.arc(10, 6.2, 1.05, 0, 2 * math.pi)
        cr.fill()
    elif name == "clock":                       # Date and time: a clock face with two hands
        cr.arc(10, 10, 7.6, 0, 2 * math.pi)
        cr.stroke()
        poly((10, 5.4), (10, 10), (13.4, 12.0))
    elif name == "download":
        lines((10, 3, 10, 12.2), (6.4, 8.8, 10, 12.4), (13.6, 8.8, 10, 12.4))
        cr.move_to(3.8, 13.4)
        cr.line_to(3.8, 16.6)
        cr.line_to(16.2, 16.6)
        cr.line_to(16.2, 13.4)
        cr.stroke()
    elif name == "cloud":
        cr.move_to(6.4, 15.6)
        cr.line_to(14.6, 15.6)
        cr.curve_to(17.0, 15.6, 18.3, 13.8, 18.1, 12.0)
        cr.curve_to(17.9, 10.3, 16.5, 9.1, 14.9, 9.2)
        cr.curve_to(14.3, 6.5, 12.2, 4.8, 9.7, 4.9)
        cr.curve_to(7.1, 5.0, 5.2, 7.0, 5.1, 9.6)
        cr.curve_to(3.2, 10.0, 2.0, 11.6, 2.2, 13.3)
        cr.curve_to(2.4, 14.7, 3.6, 15.6, 5.1, 15.6)
        cr.close_path()
        cr.stroke()
    elif name == "lock":
        rrect(4.4, 8.8, 11.2, 8.6, 2)
        cr.stroke()
        cr.move_to(7, 8.8)
        cr.line_to(7, 6.4)
        cr.arc(10, 6.4, 3, math.pi, 2 * math.pi)
        cr.line_to(13, 8.8)
        cr.stroke()
    elif name == "chevron":
        cr.move_to(5.5, 8)
        cr.line_to(10, 12.5)
        cr.line_to(14.5, 8)
        cr.stroke()
    elif name == "dot":
        cr.arc(10, 10, 4.2, 0, 2 * math.pi)
        cr.fill()
    elif name == "check":
        cr.move_to(4.4, 10.4)
        cr.line_to(8.3, 14.3)
        cr.line_to(15.6, 6.4)
        cr.stroke()
    elif name == "warning":
        cr.move_to(10, 2.8)
        cr.line_to(18, 16.6)
        cr.line_to(2, 16.6)
        cr.close_path()
        cr.stroke()
        lines((10, 7.6, 10, 11.8))
        cr.arc(10, 14.2, 0.95, 0, 2 * math.pi)
        cr.fill()
    # The icons of the Emergency protocols page.
    elif name in ("wifi", "netoff"):
        for r in (3.4, 6.6, 9.8):
            cr.new_sub_path()
            cr.arc(10, 15.2, r, math.radians(-135), math.radians(-45))
            cr.stroke()
        cr.arc(10, 15.2, 1.1, 0, 2 * math.pi)
        cr.fill()
        if name == "netoff":
            lines((3.6, 3.2, 16.4, 17.2))
    elif name == "bluetooth":
        poly((6, 6.6), (14, 13.4), (10, 17.4), (10, 2.6), (14, 6.6), (6, 13.4))
    elif name == "mobile":
        lines((4.4, 16.6, 4.4, 13.6), (8.1, 16.6, 8.1, 10.6), (11.9, 16.6, 11.9, 7.4), (15.6, 16.6, 15.6, 3.8))
    elif name == "wired":
        for x, y in ((7.4, 2.6), (2.4, 13.2), (12.4, 13.2)):
            rrect(x, y, 5.2, 4.2, 1)
            cr.stroke()
        lines((10, 6.8, 10, 10), (5, 10, 15, 10), (5, 10, 5, 13.2), (15, 10, 15, 13.2))
    elif name == "wall":
        rrect(2.6, 4, 14.8, 12, 1.4)
        cr.stroke()
        lines((2.6, 8, 17.4, 8), (2.6, 12, 17.4, 12), (10, 4, 10, 8), (6.3, 8, 6.3, 12), (13.7, 8, 13.7, 12),
              (10, 12, 10, 16))
    elif name == "driver":
        rrect(2.8, 4.6, 14.4, 8.4, 1.4)
        cr.stroke()
        lines((6, 13, 6, 15.8), (8.7, 13, 8.7, 15.8), (11.3, 13, 11.3, 15.8), (14, 13, 14, 15.8))
        rrect(5.6, 7, 3.8, 3.4, 0.7)
        cr.fill()
        lines((12, 8.7, 14.4, 8.7))
    elif name == "files":
        poly((2.8, 5.2), (2.8, 15.4), (17.2, 15.4), (17.2, 7.4), (9.8, 7.4), (8.2, 5.2), close=True)
    elif name == "screen":
        rrect(2.8, 3.8, 14.4, 9.8, 1.4)
        cr.stroke()
        lines((10, 13.6, 10, 16.4), (6.6, 16.4, 13.4, 16.4))
    elif name == "terminal":
        rrect(2.6, 4, 14.8, 12, 1.6)
        cr.stroke()
        poly((5.6, 7.8), (8.2, 10), (5.6, 12.2))
        lines((10.2, 12.4, 13.8, 12.4))
    elif name == "paper":
        rrect(4.6, 2.8, 10.8, 14.4, 1.4)
        cr.stroke()
        lines((7.2, 7, 12.8, 7), (7.2, 10, 12.8, 10), (7.2, 13, 10.6, 13))
    elif name == "person":
        cr.arc(10, 6.8, 3, 0, 2 * math.pi)
        cr.stroke()
        cr.move_to(4.2, 16.8)
        cr.curve_to(4.2, 11.8, 15.8, 11.8, 15.8, 16.8)
        cr.stroke()
    elif name == "usb":
        rrect(6.4, 7.6, 7.2, 9.8, 1.3)
        cr.stroke()
        poly((7.8, 7.6), (7.8, 3.2), (12.2, 3.2), (12.2, 7.6))
        lines((8.9, 10.4, 11.1, 10.4))
    elif name == "copy":
        rrect(7.2, 7.2, 9.4, 9.8, 1.6)
        cr.stroke()
        cr.move_to(4.6, 12.6)
        cr.arc(4.6, 11.4, 1.2, math.pi / 2, math.pi)
        cr.line_to(3.4, 4.6)
        cr.arc(4.6, 4.6, 1.2, math.pi, 1.5 * math.pi)
        cr.line_to(11.6, 3.4)
        cr.arc(11.6, 4.6, 1.2, -math.pi / 2, 0)
        cr.stroke()
    elif name == "coin":                        # the Credits nav item: a coin with a value mark
        cr.arc(10, 10, 7.2, 0, 2 * math.pi)
        cr.stroke()
        lines((10, 5.6, 10, 14.4), (7.6, 8.2, 12.4, 8.2), (7.6, 11.8, 12.4, 11.8))
    elif name == "phone":                       # Remote control: connect a phone
        rrect(5.6, 2.2, 8.8, 15.6, 2.0)
        cr.stroke()
        lines((8.8, 14.8, 11.2, 14.8))
    elif name == "globe":                       # Remote control: reached from the website
        cr.arc(10, 10, 7.4, 0, 2 * math.pi)
        cr.stroke()
        lines((2.6, 10, 17.4, 10), (4.3, 6.4, 15.7, 6.4), (4.3, 13.6, 15.7, 13.6))
        cr.save()
        cr.translate(10, 10)
        cr.scale(0.46, 1.0)
        cr.arc(0, 0, 7.4, 0, 2 * math.pi)
        cr.restore()
        cr.stroke()
        lines((10, 2.6, 10, 17.4))
    elif name == "chat":                        # Feedback: a message
        rrect(2.8, 3.8, 14.4, 9.6, 2.2)
        cr.stroke()
        poly((6.6, 13.4), (6.6, 16.8), (10.0, 13.4))
        lines((6.0, 7.2, 14.0, 7.2), (6.0, 10.0, 11.6, 10.0))
    elif name == "send":                        # the chat: send the message
        lines((10, 16.2, 10, 4.0))
        poly((4.6, 9.4), (10, 4.0), (15.4, 9.4))
    elif name == "stop":                        # the chat: stop the running step
        rrect(5, 5, 10, 10, 1.8)
        cr.fill()
    elif name == "wave":                        # the chat: a scan
        poly((1.6, 10), (4.4, 10), (6.4, 4.2), (9.8, 17.0), (12.4, 9.0), (14.0, 12.4), (18.4, 12.4))
    elif name == "pencil":                      # the chat: a new conversation
        lines((10.4, 16.8, 17.4, 16.8))
        poly((13.6, 2.8), (16.4, 5.6), (6.0, 16.0), (2.6, 16.8), (3.4, 13.4), close=True)
    cr.restore()


def _cls(widget, *names):
    ctx = widget.get_style_context()
    for n in names:
        if n:
            ctx.add_class(n)
    return widget


def _set_cls(widget, name, on):
    ctx = widget.get_style_context()
    if on:
        ctx.add_class(name)
    else:
        ctx.remove_class(name)


def mk_label(text="", *classes, wrap=False, xalign=0.0, selectable=False, chars=None):
    lab = Gtk.Label(label=text)
    lab.set_xalign(xalign)
    lab.set_yalign(0.5)
    if wrap:
        lab.set_line_wrap(True)
        lab.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
        lab.set_max_width_chars(chars or 34)
    if selectable:
        lab.set_selectable(True)
        lab.set_can_focus(False)
    _cls(lab, *classes)
    return lab


def make_icon(name, size, color_from_css=True, rgba=(1, 1, 1, 0.92)):
    da = Gtk.DrawingArea()
    da.set_size_request(size, size)
    da.set_valign(Gtk.Align.CENTER)
    da.set_halign(Gtk.Align.CENTER)

    def on_draw(widget, cr):
        if color_from_css:
            c = widget.get_style_context().get_color(widget.get_state_flags())
            color = (c.red, c.green, c.blue, c.alpha)
        else:
            color = rgba
        draw_icon(cr, name, size, color)
        return False
    da.connect("draw", on_draw)
    return da


class StatusLine:
    """A spinner and one plain sentence (busy, good, error, warn, info)."""

    def __init__(self, s):
        self.box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=max(4, round(8 * s)))
        self.spin = Gtk.Spinner()
        self.label = mk_label("", "soft", wrap=True, chars=60)
        self.label.set_hexpand(True)
        self.box.pack_start(self.spin, False, False, 0)
        self.box.pack_start(self.label, True, True, 0)
        self.box.set_no_show_all(True)
        self.label.show()

    def set(self, kind, text):
        for k in ("good", "error", "warn", "cyan"):
            _set_cls(self.label, k, False)
        if kind in ("good", "error", "warn"):
            _set_cls(self.label, kind, True)
        busy = kind == "busy"
        self.spin.set_visible(busy)
        if busy:
            self.spin.start()
        else:
            self.spin.stop()
        self.label.set_text(text or "")
        self.box.set_visible(bool(text))


class Slot:
    """A container rebuilt only when its view model changes (no flicker, scroll kept)."""

    def __init__(self, box):
        self.box = box
        self.sig = None

    def update(self, sig, build):
        if sig == self.sig:
            return False
        self.sig = sig
        for child in self.box.get_children():
            self.box.remove(child)
            child.destroy()
        build(self.box)
        self.box.show_all()
        return True


class Dropdown:
    """A button that opens a popover list (styled inside the window, unlike a combo box menu)."""

    def __init__(self, s, items, on_change, placeholder="Choose"):
        self.s = s
        self.on_change = on_change
        self.value = None
        self.items = []
        self.placeholder = placeholder
        self.button = _cls(Gtk.MenuButton(), "dropdown")
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=round(8 * s))
        self.lab = mk_label(placeholder)
        self.lab.set_ellipsize(Pango.EllipsizeMode.END)
        box.pack_start(self.lab, True, True, 0)
        box.pack_start(make_icon("chevron", max(10, round(14 * s))), False, False, 0)
        self.button.add(box)
        self.pop = Gtk.Popover()
        self.list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.pop.add(self.list)
        self.button.set_popover(self.pop)
        self.set_items(items)

    def set_items(self, items):
        self.items = list(items)
        for c in self.list.get_children():
            self.list.remove(c)
            c.destroy()
        for iid, text in self.items:
            b = Gtk.Button(label=text)
            b.get_child().set_xalign(0)
            b.connect("clicked", self._pick, iid)
            self.list.pack_start(b, False, False, 0)
        self.list.show_all()
        self.set_value(self.value)

    def _pick(self, _b, iid):
        self.pop.popdown()
        if iid != self.value:
            self.set_value(iid)
            self.on_change(iid)

    def set_value(self, iid):
        self.value = iid
        text = next((t for i, t in self.items if i == iid), None)
        self.lab.set_text(text if text is not None else self.placeholder)


class ChatPanel:
    """The chat screen, drawn with this window's own widgets: the list of conversations, the head,
    the messages and the message bar. It decides nothing; ChatFlow tells it what to show. Every
    text of the conversation is set as plain text, never as markup.

    What it shows is one of: a line in the middle (show_note), the example of a license without
    remote control (show_example), or the working chat (show_chat)."""

    def __init__(self, window, box):
        self.w, self.box = window, box
        self.px = window.px
        self.on_send = self.on_stop = self.on_new = self.on_upgrade = self.on_again = lambda: None
        self.on_open = self.on_answer = lambda *_a: None
        self.link = ""
        self._forget()

    def _forget(self):
        self.live = False                   # the working chat is on screen
        self.sig = None
        self.asks = {}
        self.rows = {}
        self.current = None
        self.follow = True                  # keep the newest message in view
        self.empty = None
        self.link_box = None

    def _clear(self):
        self._forget()
        for child in self.box.get_children():
            self.box.remove(child)
            child.destroy()

    def _vbox(self, *classes, spacing=0):
        return _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(spacing) if spacing else 0),
                    *classes)

    def _hbox(self, *classes, spacing=0):
        return _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(spacing) if spacing else 0),
                    *classes)

    def _button(self, style, callback, text="", icon=None):
        """A button of the chat. Not one of the controls that need the settings service."""
        b = _cls(Gtk.Button(), style)
        line = self._hbox(spacing=8)
        if icon:
            line.pack_start(make_icon(icon, self.px(17)), not text, False, 0)
        if text:
            line.pack_start(mk_label(text), False, False, 0)
        line.set_halign(Gtk.Align.CENTER)
        b.add(line)
        b.set_valign(Gtk.Align.CENTER)
        b.connect("clicked", lambda _b: callback())
        return b

    def _tile(self, icon, size, style):
        box = _cls(Gtk.Box(), style)
        box.set_size_request(self.px(size), self.px(size))
        box.set_valign(Gtk.Align.START)
        box.pack_start(make_icon(icon, self.px(size * 0.56)), True, False, 0)
        return box

    # ---- what the screen shows
    def show_note(self, text, busy=False, again=False):
        """One plain line in the middle: the chat is opening, or could not be shown."""
        sig = ("note", text, busy, again)
        if self.sig == sig:
            return
        self._clear()
        self.sig = sig
        mid = self._vbox(spacing=14)
        mid.set_halign(Gtk.Align.CENTER)
        mid.set_valign(Gtk.Align.CENTER)
        if busy:
            spin = Gtk.Spinner()
            spin.start()
            mid.pack_start(spin, False, False, 0)
        mid.pack_start(mk_label(text, "soft", wrap=True, xalign=0.5, chars=48), False, False, 0)
        if again:
            b = self.w.button(CHAT_TEXT["again"], "secondary", lambda: self.on_again(), write=False)
            b.set_halign(Gtk.Align.CENTER)
            mid.pack_start(b, False, False, 0)
        self.box.pack_start(mid, True, True, 0)
        self.box.show_all()

    def show_example(self, rv):
        """A license without remote control: the example, then how to get the chat, or why this
        license does not have it. Nothing here asks or starts anything."""
        x = CHAT_EXAMPLE
        sig = ("example", rv["text"], rv["tag"], rv["upgrade"])
        if self.sig == sig:
            return
        self._clear()
        self.sig = sig
        main = self._frame(False)
        self.title.set_text(x["title"])
        self._badge("done", x["badge"])
        self._draw_link("")
        self.log.set_spacing(self.px(12))
        user = self._user_row(x["user"])
        mark = mk_label(x["mark"], "chat-small")
        mark.set_valign(Gtk.Align.START)
        user.pack_start(mark, False, False, 0)
        self.log.pack_start(user, False, False, 0)
        said = self._ai_row(x["ai"])
        said.words.pack_start(self._scan_card(x), False, False, self.px(8))
        self.log.pack_start(said, False, False, 0)
        up = self._hbox("chat-up", spacing=16)
        up.set_margin_start(self.px(18))
        up.set_margin_end(self.px(18))
        up.set_margin_bottom(self.px(11))
        words = self._vbox(spacing=2)
        words.set_valign(Gtk.Align.CENTER)
        if rv["tag"]:
            words.pack_start(mk_label(x["up_title"], "chat-up-title", wrap=True, chars=50), False, False, 0)
            words.pack_start(mk_label(x["up_text"], "soft", wrap=True, chars=60), False, False, 0)
        else:
            words.pack_start(mk_label(rv["text"], "chat-text", wrap=True, chars=60), False, False, 0)
        up.pack_start(words, True, True, 0)
        if rv["upgrade"]:
            up.pack_end(self._button("chat-upgrade", lambda: self.on_upgrade(), x["up_button"]), False, False, 0)
        main.pack_start(up, False, False, 0)
        self._bar(main, False)
        self.box.show_all()
        self.follow = False                 # an example is read from its start

    def show_chat(self):
        """The working chat, with nothing in it yet."""
        self._clear()
        self.sig = ("chat",)
        main = self._frame(True)
        self._draw_link(self.link)
        self._bar(main, True)
        self.box.show_all()
        self.live = True
        self.open_conversation(None, CHAT_TEXT["new"], empty=True)

    def _frame(self, with_list):
        """The list (for the working chat), the head and the place of the messages."""
        across = self._hbox()
        if with_list:
            across.pack_start(self._side(), False, False, 0)
        main = self._vbox()
        across.pack_start(main, True, True, 0)
        self.box.pack_start(across, True, True, 0)
        head = self._hbox("chat-head", "beside" if with_list else "", spacing=12)
        tile = self._tile("target", 34, "chat-target")
        tile.set_valign(Gtk.Align.CENTER)
        head.pack_start(tile, False, False, 0)
        self.title = mk_label("", "chat-title")
        self.title.set_ellipsize(Pango.EllipsizeMode.END)
        head.pack_start(self.title, False, True, 0)
        self.badge = mk_label("", "chat-badge")
        self.badge.set_valign(Gtk.Align.CENTER)
        head.pack_start(self.badge, False, False, 0)
        self.link_box = self._hbox("chat-link", spacing=5)
        self.link_box.set_valign(Gtk.Align.CENTER)
        self.link_box.pack_start(make_icon("dot", self.px(17)), False, False, 0)
        self.link_words = mk_label("")
        self.link_box.pack_start(self.link_words, False, False, 0)
        head.pack_end(self.link_box, False, False, 0)
        main.pack_start(head, False, False, 0)
        self.scroll = Gtk.ScrolledWindow()
        self.scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.log = self._vbox(spacing=16)
        for side in ("start", "end"):
            getattr(self.log, "set_margin_" + side)(self.px(20))
        self.log.set_margin_top(self.px(14))
        self.log.set_margin_bottom(self.px(14))
        self.scroll.add(self.log)
        main.pack_start(self.scroll, True, True, 0)
        adj = self.scroll.get_vadjustment()
        adj.connect("changed", self._on_grown)
        adj.connect("value-changed", self._on_scrolled)
        return main

    def _side(self):
        t = CHAT_TEXT
        side = self._vbox("chat-side", spacing=10)
        side.set_size_request(self.px(CHAT_LIST_WIDTH), -1)
        side.pack_start(self._button("chat-new", lambda: self.on_new(), t["new"], "pencil"), False, False, 0)
        name = mk_label(t["recent"], "chat-small")
        name.set_margin_start(self.px(6))
        side.pack_start(name, False, False, 0)
        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.list = Slot(self._vbox(spacing=2))
        sw.add(self.list.box)
        side.pack_start(sw, True, True, 0)
        return side

    def _bar(self, main, on):
        """The message bar. For the example it is there and switched off."""
        t = CHAT_TEXT
        bar = self._vbox("chat-bar", spacing=8)
        self.line = StatusLine(self.w.s)
        bar.pack_start(self.line.box, False, False, 0)
        dock = self._hbox("chat-dock", "" if on else "off", spacing=8)
        self.entry = _cls(Gtk.Entry(), "chat-entry")
        self.entry.set_placeholder_text(t["ask_here"])
        self.entry.set_max_length(CHAT_SAY_MAX)
        self.entry.set_sensitive(on)
        self.entry.connect("activate", lambda _e: self._pressed_send())
        self.entry.connect("focus-in-event", lambda *_a: _set_cls(dock, "typing", True))
        self.entry.connect("focus-out-event", lambda *_a: _set_cls(dock, "typing", False))
        dock.pack_start(self.entry, True, True, 0)
        self.stop = self._button("chat-stop", lambda: self.on_stop(), t["stop"], "stop")
        self.stop.show_all()
        self.stop.hide()
        self.stop.set_no_show_all(True)
        dock.pack_start(self.stop, False, False, 0)
        self.send = self._button("chat-send", self._pressed_send, icon="send")
        self.send.set_sensitive(on)
        self.send.set_tooltip_text(t["send"])
        self.send.get_accessible().set_name(t["send"])
        dock.pack_start(self.send, False, False, 0)
        bar.pack_start(dock, False, False, 0)
        main.pack_start(bar, False, False, 0)

    def _pressed_send(self):
        if self.live and self.send.get_visible() and self.send.get_sensitive():
            self.on_send(self.entry.get_text())

    # ---- the newest message stays in view, unless the person scrolled up
    def _on_grown(self, adj):
        if self.follow:
            adj.set_value(adj.get_upper() - adj.get_page_size())

    def _on_scrolled(self, adj):
        self.follow = self.live and adj.get_value() >= adj.get_upper() - adj.get_page_size() - self.px(30)

    # ---- the head and the list
    def set_title(self, text):
        if self.live:
            self.title.set_text(chat_title(text))

    def _badge(self, kind, text):
        for k in ("done", "wait"):
            _set_cls(self.badge, k, k == kind)
        self.badge.set_text(text)

    def set_link(self, link):
        """The state of remote control: "" (not connected), "on" or "connected"."""
        self.link = link
        if self.live:
            self._draw_link(link)

    def _draw_link(self, link):
        _set_cls(self.link_box, "good", link == "connected")
        self.link_words.set_text(CHAT_TEXT[link if link in ("on", "connected") else "off"])

    def set_conversations(self, rows, current):
        if not self.live:
            return
        rows = [(r["sid"], chat_title(r["title"])) for r in rows]

        def build(box):
            self.rows = {}
            for sid, title in rows:
                b = _cls(Gtk.Button(), "chat-conv")
                line = self._hbox(spacing=9)
                line.pack_start(make_icon("chat", self.px(16)), False, False, 0)
                lab = mk_label(title)
                lab.set_ellipsize(Pango.EllipsizeMode.END)
                line.pack_start(lab, True, True, 0)
                b.add(line)
                b.connect("clicked", lambda _b, s=sid, t=title: self.on_open(s, t))
                box.pack_start(b, False, False, 0)
                self.rows[sid] = b
            if not rows:
                none = mk_label(CHAT_TEXT["none"], "soft", wrap=True, chars=22)
                none.set_margin_start(self.px(6))
                box.pack_start(none, False, False, 0)
        self.list.update(rows, build)
        self._mark(current)

    def _mark(self, current):
        self.current = current
        for sid, b in self.rows.items():
            _set_cls(b, "on", sid == current)

    # ---- the messages
    def open_conversation(self, sid, title, empty):
        if not self.live:
            return
        for child in self.log.get_children():
            self.log.remove(child)
            child.destroy()
        self.asks = {}
        self.empty = None
        self.follow = True
        self.set_title(title)
        self._mark(sid)
        if empty:
            self._show_empty()

    def _show_empty(self):
        if self.empty is None:
            self.empty = mk_label(CHAT_TEXT["empty"], "chat-note", wrap=True, xalign=0.5, chars=50)
            self.log.pack_start(self.empty, True, True, 0)
            self.empty.show()

    def add_items(self, items, first=False):
        """Draw messages of the open conversation. *first*: the first reading of it."""
        if not self.live:
            return
        if not items:
            if first:
                self._show_empty()
            return
        if self.empty is not None:
            self.log.remove(self.empty)
            self.empty.destroy()
            self.empty = None
        if first and len(items) > CHAT_SHOWN_MAX:
            items = items[-CHAT_SHOWN_MAX:]
            self._put(mk_label(CHAT_TEXT["earlier"], "chat-note", wrap=True, chars=50))
        for it in items:
            self._add(it)

    def _put(self, widget):
        self.log.pack_start(widget, False, False, 0)
        widget.show_all()

    def _add(self, it):
        kind = it.get("t")
        if kind == "user":
            self.follow = True              # one's own message is always brought into view
            self._put(self._user_row(it.get("text")))
        elif kind == "ai":
            self._put(self._ai_row(it.get("text")))
        elif kind == "tool":
            self._put(self._tool_row(it))
        elif kind == "note":
            lab = mk_label(chat_words(it.get("text")), "chat-note", wrap=True, chars=70)
            lab.set_margin_start(self.px(46))
            self._put(lab)
        elif kind == "ask":
            self._put(self._ask_row(it))
        elif kind == "answer":
            self._answered(it)

    def _user_row(self, text):
        row = self._hbox(spacing=12)
        lab = mk_label(chat_words(text), "chat-bubble", wrap=True, chars=56)
        lab.set_margin_start(self.px(40))
        row.pack_end(lab, False, True, 0)
        return row

    def _ai_row(self, text):
        row = self._hbox(spacing=12)
        row.pack_start(self._tile("shield", 34, "chat-avatar"), False, False, 0)
        words = self._vbox(spacing=3)
        words.pack_start(mk_label(CHAT_TEXT["ai"], "chat-name"), False, False, 0)
        words.pack_start(mk_label(chat_words(text), "chat-text", wrap=True, selectable=True, chars=90), False, False, 0)
        row.pack_start(words, True, True, 0)
        row.words = words
        return row

    def _tool_row(self, it):
        box = self._vbox("chat-tool", spacing=4)
        box.set_margin_start(self.px(46))
        box.pack_start(mk_label(chat_words(it.get("name"), mark=True), "chat-tool-name", wrap=True, chars=70),
                       False, False, 0)
        for key in ("args", "text"):
            text = chat_words(it.get(key), mark=True).strip("\n")
            if text:
                box.pack_start(mk_label(text, wrap=True, selectable=True, chars=80), False, False, 0)
        return box

    def _ask_row(self, it):
        """A step that waits for the person: what it is, why, and Allow or Deny. Both buttons only
        hand on what was pressed; nothing here answers by itself."""
        t = CHAT_TEXT
        ask = str(it.get("ask") or "")
        box = self._vbox("chat-ask", spacing=8)
        box.set_margin_start(self.px(46))
        box.pack_start(mk_label(t["allow_this"], "chat-name"), False, False, 0)
        what = self._vbox("chat-tool", spacing=4)
        what.pack_start(mk_label(chat_words(it.get("name"), mark=True), "chat-tool-name", wrap=True, chars=70),
                        False, False, 0)
        args = chat_words(it.get("args"), mark=True)
        if args:
            what.pack_start(mk_label(args, wrap=True, selectable=True, chars=80), False, False, 0)
        box.pack_start(what, False, False, 0)
        why = chat_words(it.get("why"))
        if why:
            box.pack_start(mk_label(why, "soft", wrap=True, chars=70), False, False, 0)
        line = self._hbox(spacing=9)
        for style, key, allow in (("chat-allow", "allow", True), ("chat-deny", "deny", False)):
            line.pack_start(self._button(style, lambda a=allow: self.on_answer(ask, a), t[key]), False, False, 0)
        box.pack_start(line, False, False, 0)
        said = mk_label(t["not_run"], "chat-answer", wrap=True, chars=50)
        said.set_no_show_all(True)
        box.pack_start(said, False, False, 0)
        self.asks[ask] = {"line": line, "said": said, "done": False}
        return box

    def _answered(self, it):
        a = self.asks.get(str(it.get("ask") or ""))
        if a is None:
            return
        allow = it.get("allow") is True
        a["done"] = True
        a["line"].hide()
        a["said"].set_text(CHAT_TEXT["allowed" if allow else "denied"])
        _set_cls(a["said"], "good", allow)
        a["said"].show()

    def set_ask_busy(self, ask, busy):
        if ask in self.asks:
            self.asks[ask]["line"].set_sensitive(not busy)

    def set_asks_open(self, is_open):
        """A question without an answer can be answered only while its step still waits."""
        for a in self.asks.values():
            if not a["done"]:
                a["line"].set_visible(is_open)
                a["said"].set_visible(not is_open)

    def _scan_card(self, x):
        card = self._vbox("chat-scan", spacing=9)
        top = self._hbox(spacing=10)
        wave = _cls(Gtk.Box(), "chat-wave")
        wave.pack_start(make_icon("wave", self.px(18)), False, False, 0)
        top.pack_start(wave, False, False, 0)
        top.pack_start(mk_label(x["scan"], "chat-up-title"), True, True, 0)
        top.pack_start(mk_label(x["percent"], "chat-percent"), False, False, 0)
        card.pack_start(top, False, False, 0)
        bar = Gtk.ProgressBar()
        bar.set_fraction(1.0)
        card.pack_start(bar, False, False, 0)
        line = self._hbox(spacing=10)
        line.pack_start(mk_label(x["checks"], "soft"), True, True, 0)
        line.pack_start(mk_label(x["count"], "chat-name"), False, False, 0)
        card.pack_start(line, False, False, 0)
        finds = self._vbox()
        for kind, word, text in x["findings"]:
            row = self._hbox("chat-find", spacing=13)
            mark = mk_label(word, "chat-mark", kind, xalign=0.5)
            mark.set_valign(Gtk.Align.CENTER)
            row.pack_start(mark, False, False, 0)
            row.pack_start(mk_label(text, "chat-text", wrap=True, chars=60), True, True, 0)
            finds.pack_start(row, False, False, 0)
        card.pack_start(finds, False, False, 0)
        return card

    # ---- the message bar
    def set_state(self, state, busy):
        if not self.live:
            return
        self._badge({"working": "", "waiting": "wait"}.get(state, "done"),
                    CHAT_TEXT[state if state in ("working", "waiting") else "ready"])
        self.stop.set_visible(busy)
        self.send.set_visible(not busy)

    def set_line(self, kind, text):
        if self.live:
            self.line.set(kind, text)

    def set_sending(self, on):
        if self.live:
            self.send.set_sensitive(not on)

    def sent(self):
        """The message is on its way: the bar is empty for the next one."""
        if self.live:
            self.entry.set_text("")


class SettingsWindow:
    """The window: sidebar, one centred content column per page, header and banner."""

    def __init__(self, app, opts, demo=None):
        self.app = app
        self.opts = opts
        self._phone_wanted = bool(getattr(opts, "phone", False)) and opts.page == "remote"
        self.demo = demo
        self.backend = make_backend(demo)
        self.snap = None
        self.dialog_open = False
        self.writes = []
        self.selected_tier = opts.select_tier.lower() if opts.select_tier else None
        self._tier_pinned = bool(self.selected_tier)
        self._syncing = False
        self._refreshing = False
        self._pending = None
        self._mtimes = None
        self._monitors = []
        self.update_check = None
        self.plans_loaded = None        # the last answer about the plans (None until the first one)
        self.plans_good = None          # the last answer that held plans
        self._plans_loading = False
        self._plans_manual = False
        self._plans_timer = None
        self._plans_run = 0             # the number of the load that is on its way
        self._plans_started = 0.0
        self._plans_waiting = set()     # loads that were given up and have still not come back
        self._plan_to_open = opts.get_plan or ""       # opened on the website once the plans are here
        self._messages_asking = False
        self._site_busy = False         # a page of the website is about to open
        self._website = None            # the last answer about the website account
        self._website_busy = ""
        self._website_note = ""
        self._website_asking = False
        self._website_timer = None
        self._cover_timer = None
        self._cover_forced = os.environ.get(COVER_STATE_ENV, "").strip().lower() if demo else ""
        self.remote = (DemoRemote(os.environ.get(REMOTE_STATE_ENV, "").strip().lower(),
                                  demo_remote_plan(demo, os.environ.get(REMOTE_PLAN_ENV, "").strip().lower()))
                       if demo else RemoteControl(detail=lambda code, text: self.backend._detail(code, text)))
        self._remote_locked = False
        self._remote_timer = None
        self._remote_busy = False
        self._remote_asking = False
        self._remote_sync = False
        # The chat of the Remote control page: one service process for as long as Settings is open
        # (started when the page is first shown with a license that has it, ended with the window
        # or when the license no longer has it).
        self._chat_mode = ""            # "", "starting", "chat", "example", "failed" or "closed"
        self._chat_proc = None
        self._chat_run = 0              # goes up whenever the service is ended
        self._chat_lock = threading.Lock()
        self.integrity_started = False
        self.tile_widgets = {}
        self.tile_sig = None

        display = Gdk.Display.get_default()
        mon = display.get_primary_monitor() or display.get_monitor(0)
        geo = mon.get_geometry()
        work = mon.get_workarea()
        self.s = max(0.6, min(geo.height / 941.0, geo.width / 1672.0))
        s = self.s

        provider = Gtk.CssProvider()
        provider.load_from_data(settings_css(s).encode("utf-8"))
        Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), provider,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_USER)

        self.win = Gtk.ApplicationWindow(application=app)
        self.win.set_title("Spectranox Settings")
        self.win.set_icon_name("spectranox-settings")
        _cls(self.win, "spx-settings")
        if opts.size:
            w, h = opts.size
        else:
            # The window sits between the top bar and the dock and never reaches the dock: the dock
            # hides itself as soon as a window's frame touches it, and a window that draws its own
            # header bar has an invisible border (shadow and resize edge) around what is seen. That
            # border is measured once the window is on screen (_place_once); 16 px is the first
            # guess. The dock's top edge is 100 design px above the screen's bottom edge; the
            # header bar is 48 px tall at every scale.
            self._dock_top = geo.y + geo.height - round(100 * s)
            self._free_bottom = self._dock_top - 16
            room = self._free_bottom - work.y - 48 - round(8 * s)
            w = min(round(1180 * s), work.width)
            h = min(round(740 * s), max(300, room))
        self.win.set_size_request(min(900, work.width), min(520, work.height))
        self.win.set_default_size(max(w, min(900, work.width)), max(h, min(520, work.height)))
        if not opts.size:
            self._work = work
            self.win.connect("map-event", self._place_once)
        self.win.connect("key-press-event", self._on_key)
        self.win.connect("destroy", lambda _w: self._close_chat())         # the chat service ends with the window
        self._build_header()

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.banner = _cls(mk_label(DAEMON_DOWN_TEXT, wrap=True, chars=120), "banner")
        self.banner.set_no_show_all(True)
        root.pack_start(self.banner, False, False, 0)
        body = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        root.pack_start(body, True, True, 0)
        body.pack_start(self._build_sidebar(), False, False, 0)
        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.NONE)
        self.stack.set_hexpand(True)
        body.pack_start(self.stack, True, True, 0)
        loading = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=round(10 * s))
        loading.set_halign(Gtk.Align.CENTER)
        loading.set_valign(Gtk.Align.CENTER)
        sp = Gtk.Spinner()
        sp.start()
        loading.pack_start(sp, False, False, 0)
        loading.pack_start(mk_label("Loading the settings", "soft"), False, False, 0)
        self.stack.add_named(loading, "loading")
        self.columns = {}
        for pid, title, _icon in PAGES:
            self.stack.add_named(self._page_scroller(pid), pid)
        self._build_ai(self.columns["ai"])
        self._build_license(self.columns["license"])       # the licence details and Spectranox Cloud
        self._build_plans(self.columns["plans"])           # a page of its own (owner change 8)
        self._build_credits(self.columns["credits"])       # a page of its own (owner change 8)
        self._build_updates(self.columns["updates"])
        self._build_notices(self.columns["notices"])
        self._build_targets(self.columns["targets"])
        self._build_privacy(self.columns["privacy"])
        self._build_remote(self.columns["remote"])         # a page of its own (owner changes 2+3)
        self._build_feedback(self.columns["feedback"])     # a page of its own (owner changes 2+3)
        self._build_cover(self.columns["cover"])
        self._build_protocols(self.columns["protocols"])
        self._build_time(self.columns["time"])
        self._build_about(self.columns["about"])
        self.win.add(root)
        self.win.show_all()
        self.stack.set_visible_child_name("loading")
        self.page = PAGE_ALIASES.get(opts.page, opts.page) or "ai"
        if opts.get_plan:
            self.page = "plans"
        self.select_sidebar(self.page)
        self.refresh()
        if isinstance(self.backend, LiveBackend):
            GLib.timeout_add(2000, self._poll_files)
            self._start_monitors()
        else:
            GLib.timeout_add(1000, self._demo_tick)

    # ------------------------------------------------------------------ helpers
    def px(self, v):
        return max(1, round(v * self.s))

    def write(self, widget, check=None):
        """Register a control that changes something: disabled (visible) without the daemon."""
        self.writes.append((widget, check))
        return widget

    def _apply_writes(self):
        snap = self.snap or {}
        ok = bool(snap.get("writable"))
        alive = []
        for w, check in self.writes:
            try:
                w.set_sensitive(ok and (check is None or bool(check(snap))))
                alive.append((w, check))
            except Exception:
                continue
        self.writes = alive

    def button(self, text, style, callback, write=True, check=None):
        b = _cls(Gtk.Button(label=text), style)
        b.set_valign(Gtk.Align.CENTER)
        if callback:
            b.connect("clicked", lambda _b: callback())
        if write:
            self.write(b, check)
        return b

    def run_bg(self, fn, done=None):
        def work():
            try:
                res = (True, fn())
            except Exception as exc:  # noqa: BLE001 - shown to the user as a sentence
                res = (False, exc)
            GLib.idle_add(self._finish_bg, done, res)
        threading.Thread(target=work, daemon=True).start()

    def _finish_bg(self, done, res):
        if done is not None:
            try:
                done(*res)
            except Exception as exc:  # noqa: BLE001 - the terminal gets plain words, root's log the rest
                self.backend._detail("window", "after a background step: " + _exc_text(exc))
                tell_terminal(MSG_TERMINAL_PART)
        return False

    def op(self, op, args=None, status=None, busy="", done=None, refresh=True, timeout=30.0, provider=None,
           field=""):
        """Run a backend operation in a worker; show progress and the result on *status*.

        A failure is shown as this window's own sentence for its code (error_message), with
        *provider* and *field* to choose it; the text of the failure is never shown."""
        if status is not None and busy:
            status.set("busy", busy)

        def finished(ok, value):
            if not ok:
                if not isinstance(value, BackendError):
                    # A fault inside this window (the backend already kept its own details).
                    self.backend._detail("window", f"{op}: " + _exc_text(value))
                if status is not None:
                    status.set("error", error_message(value, op, self.snap, provider, field))
                if getattr(value, "code", "") == "unavailable":
                    self.refresh()
                return
            if done is not None:
                done(value)
            elif status is not None:
                status.set("", "")
            if refresh:
                self.refresh()
        self.run_bg(lambda: self.backend.call(op, args or {}, timeout), finished)

    def open_url(self, url):
        if not url:
            return False
        if self.demo:
            print(f"OPEN {url}", flush=True)
            return True
        for cmd in ("xdg-open", "exo-open"):
            if shutil.which(cmd):
                try:
                    subprocess.Popen([cmd, url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True)
                    return True
                except OSError:
                    continue
        return False

    def _open_site(self, to, url, done, button=None):
        """Open one page of the website, signed in when that works (docs/WEBSITE-SIGN-IN.md).

        *to* is the website's name of the page ("" for a page that opens as it is) and *url* the
        ordinary page. The first of these decides, once: the answer of the settings service, its
        refusal, or SITE_WAIT_MS without one. *done* gets (did a browser start, the failure or
        None). *button* shows meanwhile that it is working."""
        if self._site_busy:
            return
        if not to:
            done(self.open_url(url), None)
            return
        self._site_busy = True
        held = {"open": True}
        if button is not None:
            label, size = button.get_label(), button.get_size_request()
            button.set_size_request(max(size[0], button.get_allocated_width()), size[1])
            button.set_label(SITE_OPENING)
            button.set_sensitive(False)

        def go(address, why):
            if not held["open"]:
                return False                         # opened already: whatever comes later is not used
            held["open"] = self._site_busy = False
            if button is not None:
                button.set_label(label)
                button.set_size_request(*size)
                button.set_sensitive(True)
            done(bool(self.open_url(address)), why)
            return False

        def answered(ok, value):
            address = site_ticket(value) if ok else ""
            if address:
                go(address, None)
            else:
                go(url, value if isinstance(value, BackendError) else BackendError("website_service_problem"))
        GLib.timeout_add(SITE_WAIT_MS, go, url, BackendError("website_offline"))
        self.run_bg(lambda: self.backend.call("website.open", {"to": to}, SITE_WAIT_MS / 1000.0), answered)

    def card(self, parent):
        c = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "card")
        parent.pack_start(c, False, False, 0)
        return c

    def section(self, parent, title):
        lab = mk_label(title, "section")
        lab.set_margin_top(self.px(28))
        lab.set_margin_bottom(self.px(10))
        parent.pack_start(lab, False, False, 0)
        return lab

    def hair(self, parent, vertical=False):
        sep = _cls(Gtk.Separator(orientation=Gtk.Orientation.VERTICAL if vertical
                                 else Gtk.Orientation.HORIZONTAL), "hair")
        parent.pack_start(sep, False, False, 0)
        return sep

    def row(self, parent, title, sub=None, control=None, sub_kind=None, first=False, mono=False):
        if not first:
            self.hair(parent)
        r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16)), "row")
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
        left.set_valign(Gtk.Align.CENTER)
        left.set_hexpand(True)
        if mono:
            # A command the user must type exactly: monospace and selectable to copy.
            t = mk_label(title, "title", "mono", selectable=True, chars=40)
        else:
            t = mk_label(title, "title", wrap=True, chars=30)
        left.pack_start(t, False, False, 0)
        if sub:
            left.pack_start(mk_label(sub, "soft", sub_kind, wrap=True, chars=40), False, False, 0)
        r.pack_start(left, True, True, 0)
        if control is not None:
            control.set_valign(Gtk.Align.CENTER)
            r.pack_end(control, False, False, 0)
        parent.pack_start(r, False, False, 0)
        return r

    def kv(self, parent, title, value, first=False, mono=False):
        lab = mk_label(value, "value", "mono" if mono else None, xalign=1.0, wrap=True, chars=36,
                       selectable=True)
        lab.set_halign(Gtk.Align.END)
        return self.row(parent, title, control=lab, first=first)

    def kv_cell(self, title, value, mono=False):
        """A name and its value on one line, for one half of a card (no line above it)."""
        r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "row")
        t = mk_label(title, "title")
        t.set_valign(Gtk.Align.CENTER)
        r.pack_start(t, False, False, 0)
        lab = mk_label(value, "value", "mono" if mono else None, xalign=1.0, wrap=True, chars=40,
                       selectable=True)
        lab.set_halign(Gtk.Align.END)
        lab.set_valign(Gtk.Align.CENTER)
        r.pack_end(lab, True, True, 0)
        return r

    def chip(self, text, kind="", icon=None):
        box = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(5)), "chip", kind)
        if icon:
            box.pack_start(make_icon(icon, self.px(13)), False, False, 0)
        box.pack_start(mk_label(text), False, False, 0)
        box.set_valign(Gtk.Align.CENTER)
        box.set_halign(Gtk.Align.START)
        return box

    def _page_scroller(self, pid):
        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        outer = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        most = PAGE_WIDTH.get(pid, PAGE_WIDTH_DEFAULT)
        col = Clamp(self.px(most))
        col.set_halign(Gtk.Align.CENTER)
        col.set_hexpand(True)
        col.set_margin_top(self.px(LICENSE_GAPS["top"] if pid == "license" else 26))
        col.set_margin_bottom(self.px(40))
        outer.pack_start(col, True, True, 0)
        sw.add(outer)
        self.columns[pid] = col
        if not hasattr(self, "scrollers"):
            self.scrollers = {}
        self.scrollers[pid] = (sw, outer)

        def on_alloc(_w, alloc):
            width = max(self.px(300), min(self.px(most), alloc.width - 2 * self.px(28)))
            if col.maxw != width:
                col.maxw = width
                GLib.idle_add(lambda: (col.queue_resize(), False)[1])
        sw.connect("size-allocate", on_alloc)
        return sw

    def reveal(self, widget, pid):
        """Scroll the page so that `widget` is on screen (after the layout has settled)."""
        def go():
            try:
                sw, outer = self.scrollers[pid]
                adj = sw.get_vadjustment()
                pos = widget.translate_coordinates(outer, 0, 0)
                if pos is None:
                    return False
                top = pos[1]
                bottom = top + widget.get_allocated_height() + self.px(18)
                view, page = adj.get_value(), adj.get_page_size()
                if bottom > view + page:
                    adj.set_value(max(0, min(bottom - page, adj.get_upper() - page)))
                elif top < view:
                    adj.set_value(max(0, top - self.px(18)))
            except Exception:
                pass
            return False
        GLib.timeout_add(60, go)

    def page_head(self, col, title, desc):
        col.pack_start(mk_label(title, "page-title"), False, False, 0)
        d = mk_label(desc, "page-desc", wrap=True, chars=60)
        d.set_margin_top(self.px(4))
        col.pack_start(d, False, False, 0)

    # ------------------------------------------------------------------ window chrome
    def _build_header(self):
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        side = _cls(Gtk.HeaderBar(), "side")
        side.set_show_close_button(False)
        side.set_title("Spectranox Settings")
        side.set_size_request(self.px(270), -1)
        main = _cls(Gtk.HeaderBar(), "main")
        main.set_show_close_button(True)
        main.set_decoration_layout(":close")
        main.set_hexpand(True)
        bar.pack_start(side, False, False, 0)
        bar.pack_start(main, True, True, 0)
        self.win.set_titlebar(bar)

    def _build_sidebar(self):
        s = self.s
        side = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "sidebar")
        side.set_size_request(self.px(270), -1)
        brand = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        brand.set_margin_top(self.px(18))
        brand.set_margin_bottom(self.px(14))
        brand.set_margin_start(self.px(20))
        brand.set_margin_end(self.px(14))
        shield, word = asset("shield.png"), asset("wordmark.png")
        try:
            if shield:
                brand.pack_start(Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    shield, -1, self.px(34), True)), False, False, 0)
            texts = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(5))
            texts.set_valign(Gtk.Align.CENTER)
            if word:
                img = Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(
                    word, self.px(168), -1, True))
                img.set_halign(Gtk.Align.START)
                texts.pack_start(img, False, False, 0)
            else:
                texts.pack_start(mk_label("SPECTRANOX", "brandtext"), False, False, 0)
            texts.pack_start(mk_label("SETTINGS", "brandsub"), False, False, 0)
            brand.pack_start(texts, False, False, 0)
        except Exception:
            brand.pack_start(mk_label("SPECTRANOX", "brandtext"), False, False, 0)
        side.pack_start(brand, False, False, 0)
        lb = Gtk.ListBox()
        lb.set_selection_mode(Gtk.SelectionMode.SINGLE)
        lb.set_activate_on_single_click(True)
        self.side_rows = {}
        for pid, title, icon in PAGES:
            row = Gtk.ListBoxRow()
            row.pid = pid
            box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(13))
            box.pack_start(make_icon(icon, self.px(20)), False, False, 0)
            box.pack_start(mk_label(title, "item"), True, True, 0)
            if pid == "notices":
                self.count_pill = _cls(mk_label("", xalign=0.5), "count")
                self.count_pill.set_valign(Gtk.Align.CENTER)
                self.count_pill.set_no_show_all(True)
                box.pack_end(self.count_pill, False, False, 0)
            row.add(box)
            lb.add(row)
            self.side_rows[pid] = row

        def header(row, before):
            if before is not None and PAGE_GROUP[row.pid] != PAGE_GROUP[before.pid]:
                if row.get_header() is None:
                    row.set_header(_cls(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), "group"))
            else:
                row.set_header(None)
        lb.set_header_func(header)
        lb.connect("row-selected", self._on_side_row)
        lb.connect("key-press-event", self._on_side_key)
        self.sidebar_list = lb
        side.pack_start(lb, False, False, 0)
        del s
        return side

    def _on_side_key(self, _lb, event):
        """Tab leaves the page list for the page (arrow keys move between pages, as in GNOME Settings)."""
        if event.keyval in (Gdk.KEY_Tab, Gdk.KEY_KP_Tab) and not event.state & Gdk.ModifierType.SHIFT_MASK:
            page = self.stack.get_visible_child()
            if page is not None and page.child_focus(Gtk.DirectionType.TAB_FORWARD):
                return True
        return False

    def _on_side_row(self, _lb, row):
        if row is not None:
            self.show_page(row.pid, from_sidebar=True)

    def select_sidebar(self, pid):
        row = self.side_rows.get(pid)
        if row is not None and self.sidebar_list.get_selected_row() is not row:
            self.sidebar_list.select_row(row)

    def show_page(self, pid, from_sidebar=False):
        """Show a page, at the start and in a window that is already open. Every page has its own
        side-nav item now (owner changes 2+3 and 8), so a page name stands for itself."""
        pid = PAGE_ALIASES.get(pid, pid)
        if pid not in PAGE_IDS:
            return
        self.page = pid
        if not from_sidebar:
            self.select_sidebar(pid)
        if self.snap is not None:
            self.stack.set_visible_child_name(pid)
        self._page_shown(pid)

    def _page_shown(self, pid):
        """What a page starts when it comes on screen."""
        if pid == "about":
            self._start_integrity()
        if pid == "license":
            self._ask_website()
        if pid == "plans":
            self._open_plans()
        if pid == "notices":
            self._ask_messages()
        if pid == "cover":
            self._open_cover()
        if pid == "remote":
            self._open_remote()
        if pid == "time":
            self._open_time()

    def _place_once(self, *_args):
        """Centre the window in the free space, once, after the window manager has mapped it.

        The window manager alone puts a new window in a corner. get_size() and move() both speak of
        the window as it is seen on screen, without the invisible shadow border around a window
        that draws its own header bar; get_size() also leaves that header bar out."""
        if getattr(self, "_placed", False):
            return False
        self._placed = True

        def place():
            try:
                width, content = self.win.get_size()
                bar = self.win.get_titlebar()
                head = bar.get_allocated_height() if bar is not None else 0   # get_size() leaves it out
                height = content + head
                work = self._work
                # The invisible border, measured: the window as the window manager sees it, minus
                # the window as it is seen.
                gdk_window = self.win.get_window()
                edge = 0
                if gdk_window is not None:
                    edge = max(0, -(-(gdk_window.get_height() - height) // 2))
                limit = self._dock_top - 2 - edge           # the lowest the visible window may reach
                gap = self.px(8)                            # kept clear under the top bar
                room = limit - work.y - gap
                if height > room:
                    content = max(360, room - head)
                    self.win.resize(width, content)
                    height = content + head
                x = work.x + max(0, (work.width - width) // 2)
                y = work.y + gap + max(0, (room - height) // 2)
                self.win.move(x, y)
            except Exception:
                pass
            return False

        GLib.idle_add(place)
        return False

    def present(self):
        self.win.present()

    def _on_key(self, _w, event):
        ctrl = bool(event.state & Gdk.ModifierType.CONTROL_MASK)
        if (event.keyval in (Gdk.KEY_q, Gdk.KEY_Q) and ctrl) or \
                (event.keyval == Gdk.KEY_Escape and not self.dialog_open):
            self.win.close()
            return True
        return False

    # ------------------------------------------------------------------ refresh
    def refresh(self, light=False):
        if self._refreshing:
            self._pending = "light" if (light and self._pending in (None, "light")) else "full"
            return
        self._refreshing = True
        backend = self.backend
        if light and self.snap is not None:
            self.run_bg(backend.jobs, self._on_jobs)
        else:
            self.run_bg(backend.snapshot, self._on_snapshot)

    def _after_refresh(self):
        self._refreshing = False
        if self._pending:
            kind, self._pending = self._pending, None
            self.refresh(light=kind == "light")

    def _on_snapshot(self, ok, value):
        if ok and isinstance(value, dict):
            self.snap = value
            self.render()
            if self.stack.get_visible_child_name() == "loading":
                self.stack.set_visible_child_name(self.page)
                self._page_shown(self.page)
        elif not ok:
            self.backend._detail("snapshot", _exc_text(value))
            tell_terminal(MSG_TERMINAL_READ)
        self._after_refresh()

    def _on_jobs(self, ok, value):
        if ok and isinstance(value, list) and self.snap is not None:
            before = {j.get("id"): j.get("stage") for j in self.snap.get("jobs") or []}
            self.snap["jobs"] = value
            finished = any(before.get(j.get("id")) in ACTIVE_STAGES and j.get("stage") not in ACTIVE_STAGES
                           for j in value)
            self._render_tiles()
            self._render_detail()
            if finished:
                self._pending = "full"
        self._after_refresh()

    def _demo_tick(self):
        if self.backend.tick():
            self.refresh(light=True)
        return True

    def _file_signature(self):
        paths = self.backend.watch_paths()
        sig = {}
        for key in ("state", "settings", "status", "socket"):
            p = paths.get(key)
            try:
                sig[key] = os.stat(p).st_mtime_ns if p else None
            except OSError:
                sig[key] = None
        # The protocol state flags, so the Emergency protocols page refreshes when a
        # lockdown is started or lifted while the window is open.
        for key, p in (("proto_armed", PROTO_ARMED), ("proto_locked", PROTO_LOCKED),
                       ("proto_carried", PROTO_CARRIED)):
            try:
                sig[key] = os.stat(p).st_mtime_ns
            except OSError:
                sig[key] = None
        jobs = {}
        folder = paths.get("jobs")
        try:
            for name in os.listdir(folder):
                if name.endswith(".json"):
                    try:
                        jobs[name] = os.stat(os.path.join(folder, name)).st_mtime_ns
                    except OSError:
                        pass
        except (OSError, TypeError):
            pass
        sig["jobs"] = jobs
        return sig

    def _poll_files(self):
        self._check_files()
        return True

    def _check_files(self):
        sig = self._file_signature()
        old, self._mtimes = self._mtimes, sig
        if old is None:
            return False
        if any(old.get(k) != sig.get(k) for k in ("state", "settings", "status", "socket",
                                                   "proto_armed", "proto_locked", "proto_carried")):
            self.refresh()
        elif old.get("jobs") != sig.get("jobs"):
            self.refresh(light=True)
        return False

    def _start_monitors(self):
        paths = self.backend.watch_paths()
        folders = {os.path.dirname(paths.get(k) or "") for k in ("state", "settings")} | {paths.get("jobs") or ""}
        for folder in folders:
            if not folder or not os.path.isdir(folder):
                continue
            try:
                mon = Gio.File.new_for_path(folder).monitor_directory(Gio.FileMonitorFlags.NONE, None)
                mon.connect("changed", lambda *_a: GLib.timeout_add(250, self._check_files))
                self._monitors.append(mon)
            except Exception:
                continue

    def render(self):
        if hasattr(self, "proto_slot"):
            self._render_protocols()   # live, and does not depend on the daemon snapshot
        if hasattr(self, "cover_slot"):
            self._render_cover()       # the same: read from the switch's own file
        snap = self.snap
        if snap is None:
            return
        self.banner.set_text(banner_view(snap) or DAEMON_DOWN_TEXT)
        self.banner.set_visible(not snap.get("daemon"))
        n = int(snap.get("unread") or 0)
        self.count_pill.set_text(str(n))
        self.count_pill.set_visible(n > 0)
        self._syncing = True
        try:
            self._render_ai()
            self._render_license()
            self._render_credits()
            self._render_plans()
            self._render_updates()
            self._render_notices()
            self._render_targets()
            self._render_privacy()
            self._render_about()
        finally:
            self._syncing = False
        self._apply_writes()

    @staticmethod
    def sig(*parts):
        return json.dumps(parts, sort_keys=True, default=str)

    def set_entry(self, entry, text):
        if entry.has_focus() or getattr(entry, "dirty", False):
            return
        if entry.get_text() != text:
            entry.syncing = True
            entry.set_text(text)
            entry.syncing = False

    def track(self, entry, on_commit):
        """An entry saved on Enter or when it loses the focus; refreshes never overwrite typing."""
        entry.dirty = False
        entry.syncing = False

        def changed(_e):
            if not entry.syncing:
                entry.dirty = True

        def commit(*_a):
            if entry.dirty:
                entry.dirty = False
                on_commit(entry.get_text().strip())
            return False
        entry.connect("changed", changed)
        entry.connect("activate", commit)
        entry.connect("focus-out-event", commit)
        return entry

    # ------------------------------------------------------------------ AI page
    def _build_ai(self, col):
        s = self.s
        self.page_head(col, "AI", "Choose where Spectranox AI runs, which model size it uses and which online "
                                  "provider it may call.")
        self.ai_col = col
        # What stops the AI (a suspended license, a missing key) is said at the top of the page,
        # where it is seen without scrolling; the line at the bottom of the page repeats it.
        self.ai_alert = _cls(mk_label("", wrap=True, chars=84), "alert")
        self.ai_alert.set_margin_top(self.px(18))
        self.ai_alert.set_no_show_all(True)
        col.pack_start(self.ai_alert, False, False, 0)
        seg = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "segmented")
        seg.set_halign(Gtk.Align.START)
        seg.set_margin_top(self.px(22))
        self.mode_off = Gtk.RadioButton.new_with_label_from_widget(None, "On this device")
        self.mode_on = Gtk.RadioButton.new_with_label_from_widget(self.mode_off, "Online")
        for b, mode in ((self.mode_off, "offline"), (self.mode_on, "online")):
            b.set_mode(False)
            b.connect("toggled", self._on_mode, mode)
            seg.pack_start(b, False, False, 0)
        self.write(self.mode_off, lambda sn: mode_view(sn)["offline_ok"])
        self.write(self.mode_on, lambda sn: mode_view(sn)["online_ok"])
        col.pack_start(seg, False, False, 0)
        self.mode_status = StatusLine(s)
        self.mode_status.box.set_margin_top(self.px(8))
        col.pack_start(self.mode_status.box, False, False, 0)

        self.section(col, "This device")
        card = self.card(col)
        grid = Gtk.Grid()
        grid.set_column_homogeneous(True)
        self.hw_cells = []
        for i, title in enumerate(("Graphics", "Memory", "Processor")):
            cell = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(3)), "cell",
                        "next" if i else None)
            t = mk_label(title, "cell-title")
            v = mk_label("", "cell-value", wrap=True, chars=18)
            n = mk_label("", "soft", wrap=True, chars=18)
            for w in (t, v, n):
                cell.pack_start(w, False, False, 0)
            grid.attach(cell, i, 0, 1, 1)
            self.hw_cells.append((v, n))
        card.pack_start(grid, False, False, 0)
        self.hair(card)
        lines = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(8)), "pad")
        self.hw_storage = mk_label("", "title", wrap=True, chars=60)
        self.hw_rec = mk_label("", "soft", wrap=True, chars=60)
        self.hw_gpu = mk_label("", "soft", "warn", wrap=True, chars=60)
        for w in (self.hw_storage, self.hw_rec, self.hw_gpu):
            lines.pack_start(w, False, False, 0)
        card.pack_start(lines, False, False, 0)

        self.section(col, "Model size")
        card = self.card(col)
        self.tiles_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.tiles_box.set_margin_start(self.px(14))
        self.tiles_box.set_margin_end(self.px(14))
        self.tiles_box.set_margin_top(self.px(14))
        self.tiles_box.set_margin_bottom(self.px(14))
        card.pack_start(self.tiles_box, False, False, 0)
        self.hair(card)
        strip = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        self.detail_strip = strip
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16))
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(4))
        left.set_hexpand(True)
        self.detail_title = mk_label("", "title", "bold", wrap=True, chars=40)
        self.detail_lines = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(3))
        left.pack_start(self.detail_title, False, False, 0)
        left.pack_start(self.detail_lines, False, False, 0)
        self.detail_actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
        self.detail_actions.set_valign(Gtk.Align.CENTER)
        top.pack_start(left, True, True, 0)
        top.pack_end(self.detail_actions, False, False, 0)
        strip.pack_start(top, False, False, 0)
        self.prog_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6))
        self.prog_box.set_no_show_all(True)
        self.prog_bar = Gtk.ProgressBar()
        self.prog_text = mk_label("", "soft")
        self.prog_bar.show()
        self.prog_text.show()
        self.prog_box.pack_start(self.prog_bar, False, False, 0)
        self.prog_box.pack_start(self.prog_text, False, False, 0)
        strip.pack_start(self.prog_box, False, False, 0)
        self.detail_status = StatusLine(s)
        strip.pack_start(self.detail_status.box, False, False, 0)
        card.pack_start(strip, False, False, 0)
        self.detail_lines_slot = Slot(self.detail_lines)
        self.detail_actions_slot = Slot(self.detail_actions)

        # Engine (mode: on this device)
        self.engine_section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.engine_section, False, False, 0)
        self.section(self.engine_section, "Engine")
        card = self.card(self.engine_section)
        self.engine_radios = {}
        prev = None
        for i, (sid, title, sub) in enumerate((
                ("auto", "Automatic", "The built-in engine, or the host's engine when this is a virtual machine."),
                ("builtin", "Built-in engine only", "The AI engine built into this computer."),
                ("local_server", "Another server on this machine or network",
                 "An Ollama or OpenAI-compatible server on this computer or your local network."))):
            if i:
                self.hair(card)
            rb = self._radio_row(card, prev, title, sub)
            rb.connect("toggled", self._on_engine, sid)
            self.write(rb, (lambda sn: engine_view(sn)["server_allowed"]) if sid == "local_server" else None)
            self.engine_radios[sid] = rb
            prev = rb
        self.server_form = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        self.server_form.set_margin_start(self.px(30))
        self.server_form.set_no_show_all(True)
        g = Gtk.Grid()
        g.set_column_spacing(self.px(12))
        g.set_row_spacing(self.px(10))
        self.srv_url = self.track(Gtk.Entry(), lambda v: self._save({"offline": {"server": {"base_url": v}}},
                                                                    self.srv_status))
        self.srv_url.set_placeholder_text("http://192.168.1.20:11434")
        self.srv_url.set_hexpand(True)
        self.srv_kind = Dropdown(s, (("ollama", "Ollama"), ("openai", "OpenAI-compatible")),
                                 lambda v: self._save({"offline": {"server": {"kind": v}}}, self.srv_status))
        self.srv_model = self.track(Gtk.Entry(), lambda v: self._save({"offline": {"server": {"model": v}}},
                                                                      self.srv_status))
        self.srv_model.set_placeholder_text("Empty: the server's first chat model")
        for r, (label, widget) in enumerate((("Address", self.srv_url), ("Kind", self.srv_kind.button),
                                             ("Model", self.srv_model))):
            g.attach(mk_label(label, "title"), 0, r, 1, 1)
            g.attach(widget, 1, r, 1, 1)
            self.write(widget)
        self.server_form.pack_start(g, False, False, 0)
        trow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        self.srv_status = StatusLine(s)
        trow.pack_start(self.button("Test", "secondary", self._test_server, write=True), False, False, 0)
        trow.pack_start(self.srv_status.box, True, True, 0)
        self.server_form.pack_start(trow, False, False, 0)
        for w in g.get_children() + [trow, g]:
            w.show_all()
        card.pack_start(self.server_form, False, False, 0)

        # Online provider (mode: online)
        self.online_section = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.online_section, False, False, 0)
        self.section(self.online_section, "Online provider")
        card = self.card(self.online_section)
        self.prov_radios, self.prov_subs, self.prov_forms = {}, {}, {}
        prev = None
        for i, pid in enumerate(PROVIDER_ORDER):
            if i:
                self.hair(card)
            rb = self._radio_row(card, prev, PROVIDER_PRESETS[pid]["label"], " ")
            self.prov_subs[pid] = rb.sub_label
            rb.connect("toggled", self._on_provider, pid)
            self.write(rb, lambda sn, p=pid: next((r["enabled"] for r in provider_rows(sn) if r["id"] == p), False))
            self.prov_radios[pid] = rb
            prev = rb
            form = self._provider_form(pid)
            card.pack_start(form, False, False, 0)
            self.prov_forms[pid] = form
        self.hair(card)
        self.fallback = Gtk.Switch()
        self.fallback.connect("state-set", self._on_fallback)
        self.write(self.fallback)
        self.row(card, "If the online model cannot be reached, use the model on this device",
                 control=self.fallback, first=True)

        self.footer = mk_label("", "footer", wrap=True, chars=70)
        self.footer.set_margin_top(self.px(26))
        col.pack_start(self.footer, False, False, 0)

    def _radio_row(self, card, prev, title, sub):
        rb = _cls(Gtk.RadioButton.new_from_widget(prev), "rowbtn")
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
        box.pack_start(mk_label(title, "title", wrap=True, chars=40), False, False, 0)
        sub_label = mk_label(sub, "soft", wrap=True, chars=50)
        box.pack_start(sub_label, False, False, 0)
        rb.add(box)
        rb.sub_label = sub_label
        card.pack_start(rb, False, False, 0)
        return rb

    def _provider_form(self, pid):
        s = self.s
        form = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        form.set_margin_start(self.px(30))
        form.set_no_show_all(True)
        f = {"box": form}
        if pid == "spectranox":
            f["connect"] = self.button("Connect with your license key", "primary", self._connect_cloud,
                                       check=lambda sn: cloud_allowed(_ent(sn)))
            f["connect"].set_halign(Gtk.Align.START)
            form.pack_start(f["connect"], False, False, 0)
            row = Gtk.Grid()
            row.set_column_spacing(self.px(12))
            row.attach(mk_label("Model size", "title"), 0, 0, 1, 1)
            f["tier"] = Dropdown(s, (), lambda v: self._save({"providers": {"spectranox": {"model": v}}},
                                                              f["status"]))
            f["tier"].button.set_size_request(self.px(300), -1)
            f["tier"].button.set_halign(Gtk.Align.START)
            self.write(f["tier"].button)
            row.attach(f["tier"].button, 1, 0, 1, 1)
            f["tier_row"] = row
            form.pack_start(row, False, False, 0)
        else:
            g = Gtk.Grid()
            g.set_column_spacing(self.px(12))
            g.set_row_spacing(self.px(10))
            r = 0
            if pid == "custom":
                f["url"] = self.track(Gtk.Entry(), lambda v: self._save(
                    {"providers": {"custom": {"base_url": v}}}, f["status"]))
                f["url"].set_placeholder_text("https://ai.example.com/v1")
                f["url"].set_hexpand(True)
                self.write(f["url"])
                g.attach(mk_label("Address", "title"), 0, r, 1, 1)
                g.attach(f["url"], 1, r, 2, 1)
                r += 1
            key_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
            f["saved"] = mk_label("", "value")
            f["replace"] = self.button("Replace", "link", lambda p=pid: self._replace_key(p))
            f["key"] = Gtk.Entry()
            f["key"].set_visibility(False)
            f["key"].set_input_purpose(Gtk.InputPurpose.PASSWORD)
            f["key"].set_placeholder_text("Paste your API key" if pid != "custom" else "API key, if the server needs one")
            f["key"].set_hexpand(True)
            f["key"].connect("activate", lambda _e, p=pid: self._save_key(p))
            self.write(f["key"])
            f["save_key"] = self.button("Save key", "secondary", lambda p=pid: self._save_key(p))
            for w in (f["saved"], f["replace"], f["key"], f["save_key"]):
                key_box.pack_start(w, w is f["key"], w is f["key"], 0)
            g.attach(mk_label("API key", "title"), 0, r, 1, 1)
            g.attach(key_box, 1, r, 2, 1)
            r += 1
            f["model"] = self.track(Gtk.Entry(), lambda v, p=pid: self._save({"providers": {p: {"model": v}}},
                                                                             f["status"]))
            f["model"].set_hexpand(True)
            preset = PROVIDER_PRESETS[pid].get("default_model") or ""
            f["model"].set_placeholder_text(f"Default: {preset}" if preset else "Model name")
            self.write(f["model"])
            f["load"] = self.button("Load models", "secondary", lambda p=pid: self._load_models(p))
            g.attach(mk_label("Model", "title"), 0, r, 1, 1)
            g.attach(f["model"], 1, r, 1, 1)
            g.attach(f["load"], 2, r, 1, 1)
            r += 1
            f["list"] = Dropdown(s, (), lambda v, p=pid: self._pick_model(p, v), placeholder="Choose a model")
            f["list"].button.set_no_show_all(True)
            f["list"].button.get_child().show_all()
            g.attach(f["list"].button, 1, r, 2, 1)
            f["mstatus"] = StatusLine(s)
            g.attach(f["mstatus"].box, 1, r + 1, 2, 1)
            form.pack_start(g, False, False, 0)
            g.show_all()
            f["key_box"] = key_box
        trow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        f["status"] = StatusLine(s)
        trow.pack_start(self.button("Test connection", "secondary", lambda p=pid: self._test_provider(p)),
                        False, False, 0)
        trow.pack_start(f["status"].box, True, True, 0)
        form.pack_start(trow, False, False, 0)
        for child in form.get_children():
            child.show_all()
        f["status"].box.hide()
        if "list" in f:
            f["list"].button.hide()
        setattr(self, f"form_{pid}", f)
        return form

    # AI page actions --------------------------------------------------------
    def _save(self, partial, status=None):
        field = "address" if '"base_url"' in json.dumps(partial) else ""
        self.op("settings.set", {"settings": partial}, status=status or self.mode_status, busy="Saving",
                done=lambda _v: (status or self.mode_status).set("", ""), field=field)

    def _on_mode(self, button, mode):
        if self._syncing or not button.get_active():
            return
        self._save({"mode": mode}, self.mode_status)

    def _on_engine(self, button, source):
        if self._syncing or not button.get_active():
            return
        self.server_form.set_visible(source == "local_server")
        self._save({"offline": {"source": source}}, self.srv_status)

    def _on_provider(self, button, pid):
        if self._syncing or not button.get_active():
            return
        for p, form in self.prov_forms.items():
            form.set_visible(p == pid)
        f = getattr(self, f"form_{pid}")
        self._save({"online": {"provider": pid}}, f["status"])

    def _on_fallback(self, _sw, state):
        if not self._syncing:
            self._save({"online": {"fallback_offline": bool(state)}}, self.mode_status)
        return False

    def _replace_key(self, pid):
        f = getattr(self, f"form_{pid}")
        f["replacing"] = True
        self._render_provider_key(pid)
        f["key"].grab_focus()

    def _save_key(self, pid):
        f = getattr(self, f"form_{pid}")
        key = f["key"].get_text().strip()
        f["key"].set_text("")              # the key is not kept in the window
        if not key:
            f["status"].set("error", "Paste an API key first.")
            return

        def done(_v):
            f["replacing"] = False
            f["status"].set("good", "The API key was saved.")
        self.op("secrets.set", {"provider": pid, "api_key": key}, status=f["status"], busy="Saving the key",
                done=done)

    def _load_models(self, pid):
        f = getattr(self, f"form_{pid}")

        def done(value):
            items = models_list(value)
            if not items:
                f["mstatus"].set("warn", "The provider did not list any models.")
                return
            f["list"].set_items(items)
            f["list"].set_value(None)
            f["list"].button.show()
            f["mstatus"].set("good", f"{plural(len(items), 'model')} found: choose one from the list.")
        self.op("ai.models", {}, status=f["mstatus"], busy="Loading the models", done=done, refresh=False,
                timeout=40.0, provider=pid)

    def _pick_model(self, pid, value):
        f = getattr(self, f"form_{pid}")
        f["model"].syncing = True
        f["model"].set_text(value)
        f["model"].syncing = False
        f["model"].dirty = False
        self._save({"providers": {pid: {"model": value}}}, f["status"])

    def _test_provider(self, pid):
        f = getattr(self, f"form_{pid}")
        partial = {"mode": "online", "online": {"provider": pid}}
        if pid in KEY_PROVIDERS:
            prov = {"model": f["model"].get_text().strip()}
            if pid == "custom":
                prov["base_url"] = f["url"].get_text().strip()
            partial["providers"] = {pid: prov}
        self.op("ai.test", {"settings": partial}, status=f["status"], busy="Testing the connection",
                done=lambda v: f["status"].set(*reversed(test_result_view(v, with_settings(self.snap, partial),
                                                                          pid))),
                refresh=False, timeout=45.0, provider=pid)

    def _test_server(self):
        partial = {"mode": "offline", "offline": {"source": "local_server", "server": {
            "base_url": self.srv_url.get_text().strip(), "kind": self.srv_kind.value or "ollama",
            "model": self.srv_model.get_text().strip()}}}
        self.op("ai.test", {"settings": partial}, status=self.srv_status, busy="Testing the server",
                done=lambda v: self.srv_status.set(*reversed(test_result_view(
                    v, with_settings(self.snap, partial), "local_server"))),
                refresh=False, timeout=45.0, provider="local_server")

    def _connect_cloud(self, status=None):
        status = status or getattr(self, "form_spectranox")["status"]

        def on_key(key):
            def done(value):
                status.set(*cloud_link_view(value))
            self.op("cloud.link", {"license_key": key}, status=status, busy="Connecting", done=done)
        self.ask_key("Connect to Spectranox Cloud",
                     "Enter the license key of this device. It is checked against the activated license and is "
                     "not stored in this window.", "Connect", on_key)

    def _tile_action(self, action, model_id):
        st = self.detail_status
        if action == "use":
            self.op("models.use", {"id": model_id}, status=st, busy="Switching the model",
                    done=lambda _v: st.set("good", "Spectranox AI now uses this model."))
        elif action == "download":
            self.op("models.download", {"id": model_id}, status=st, busy="Starting the download",
                    done=lambda _v: st.set("", ""))
        elif action == "remove":
            self.op("models.remove", {"id": model_id}, status=st, busy="Removing the model",
                    done=lambda v: st.set(*remove_view(v)))
        elif action == "upgrade":
            url = (self.snap or {}).get("endpoints", {}).get("upgrade_url")
            st.set("busy", "Opening the website")
            self._open_site("plans" if url else "", url, lambda ok, _why: st.set(
                "" if ok else "error", "" if ok else "No web browser could be opened."))
        elif action == "cancel":
            job = active_job(model_id, (self.snap or {}).get("jobs"))
            if job:
                self.op("models.cancel", {"job": job.get("id")}, status=st, busy="Cancelling",
                        done=lambda _v: st.set("", ""))

    def _on_tile(self, _btn, tid):
        self.selected_tier = tid
        self._tier_pinned = True
        for t, w in self.tile_widgets.items():
            _set_cls(w["button"], "selected", t == tid)
        self.detail_status.set("", "")
        self._render_detail()
        # The chosen size's details and its button are under the grid: bring them on screen.
        strip = getattr(self, "detail_strip", None)
        if strip is not None:
            self.reveal(strip, "ai")

    # AI page rendering ------------------------------------------------------
    def _render_ai(self):
        snap = self.snap
        mv = mode_view(snap)
        (self.mode_on if mv["mode"] == "online" else self.mode_off).set_active(True)
        hv = hardware_view(snap.get("hardware"), snap.get("recommend"), snap.get("tiers") or TIERS)
        for (v, n), cell in zip(self.hw_cells, hv["cells"]):
            v.set_text(cell["value"])
            n.set_text(cell["note"])
            n.set_visible(bool(cell["note"]))
            _set_cls(n, "good", cell["note"] == "Runs AI")
        self.hw_storage.set_text(hv["storage"])
        self.hw_rec.set_text(hv["recommendation"])
        self.hw_rec.set_visible(bool(hv["recommendation"]))
        self.hw_gpu.set_text(hv["gpu_note"])
        self.hw_gpu.set_visible(bool(hv["gpu_note"]))
        tiers = snap.get("tiers") or []
        ids = tier_ids(tiers)
        if not self._tier_pinned or self.selected_tier not in ids:
            self.selected_tier = default_tier(tiers, snap.get("jobs"), self.selected_tier if self._tier_pinned
                                              else None)
        self._render_tiles()
        self._render_detail()
        ev = engine_view(snap)
        self.engine_section.set_visible(mv["mode"] == "offline")
        self.engine_radios[ev["source"]].set_active(True)
        self.server_form.set_visible(ev["source"] == "local_server")
        self.server_form.set_sensitive(ev["server_allowed"])
        self.set_entry(self.srv_url, ev["base_url"])
        self.set_entry(self.srv_model, ev["model"])
        self.srv_kind.set_value(ev["kind"])
        self.online_section.set_visible(mv["mode"] == "online")
        rows = provider_rows(snap)
        for r in rows:
            self.prov_subs[r["id"]].set_text(r["sub"])
            for k in ("warn",):
                _set_cls(self.prov_subs[r["id"]], k, r["kind"] == k)
            if r["selected"]:
                self.prov_radios[r["id"]].set_active(True)
        for r in rows:
            self.prov_forms[r["id"]].set_visible(r["selected"] and mv["mode"] == "online")
            self.prov_forms[r["id"]].set_sensitive(r["enabled"])
            self._render_provider(r)
        s = snap.get("settings") or {}
        self.fallback.set_active(bool((s.get("online") or {}).get("fallback_offline", True)))
        text, kind = footer_view(snap.get("describe"), snap)
        self.footer.set_text(text)
        _set_cls(self.footer, "error", kind == "error")
        self.ai_alert.set_text(text if kind == "error" else "")
        self.ai_alert.set_visible(kind == "error")
        # With "Online" chosen, the provider is what the user came for: it goes right under the
        # switch. With "On this device" it stays after the engine card.
        try:
            kids = self.ai_col.get_children()
            anchor = self.mode_status.box if mv["mode"] == "online" else self.engine_section
            at, have = kids.index(anchor), kids.index(self.online_section)
            if have != at + 1:
                # reorder_child counts positions after the child has been taken out
                self.ai_col.reorder_child(self.online_section, at if have < at else at + 1)
        except (ValueError, AttributeError):
            pass

    def _render_provider(self, r):
        pid = r["id"]
        f = getattr(self, f"form_{pid}")
        snap = self.snap
        if pid == "spectranox":
            f["connect"].set_visible(not r["linked"])
            ent = _ent(snap)
            ids = tier_ids(snap.get("tiers") or TIERS)
            cap = ent.get("max_tier") if ent.get("max_tier") in ids else (ids[-1] if ids else None)
            items = [("auto", f"Automatic (largest in your edition, {tier_label(cap)})")]
            if cap in ids:
                items += [(t, tier_label(t, snap.get("tiers") or TIERS)) for t in ids[:ids.index(cap) + 1]]
            if items != f["tier"].items:
                f["tier"].set_items(items)
            f["tier"].set_value(((snap.get("settings") or {}).get("providers", {}).get("spectranox") or {})
                                .get("model") or "auto")
            f["tier_row"].set_visible(r["linked"])
            return
        prov = ((snap.get("settings") or {}).get("providers") or {}).get(pid) or {}
        self.set_entry(f["model"], str(prov.get("model") or ""))
        if pid == "custom":
            self.set_entry(f["url"], str(prov.get("base_url") or ""))
        self._render_provider_key(pid, r.get("key"))

    def _render_provider_key(self, pid, info=None):
        f = getattr(self, f"form_{pid}")
        if info is None:
            info = next((r.get("key") for r in provider_rows(self.snap) if r["id"] == pid), None) or {}
        hint = key_hint_text(info)
        if info.get("unknown"):
            hint = "Saved keys cannot be shown while the settings service cannot be reached"
        show_saved = bool(hint) and not f.get("replacing")
        f["saved"].set_text(hint)
        f["saved"].set_visible(show_saved)
        f["replace"].set_visible(show_saved and not info.get("unknown"))
        f["key"].set_visible(not show_saved)
        f["save_key"].set_visible(not show_saved)

    def _render_tiles(self):
        snap = self.snap
        ent = _ent(snap)
        tiers = snap.get("tiers") or []
        views = [tile_view(r, ent, snap.get("editions"), tiers, snap.get("jobs"), self.selected_tier)
                 for r in tiers]
        struct = self.sig([{k: v for k, v in tv.items() if k not in ("status", "selected")} for tv in views],
                          snap.get("writable"))
        if struct == self.tile_sig and set(self.tile_widgets) == {v["id"] for v in views}:
            for v in views:
                w = self.tile_widgets[v["id"]]
                if w["status"].get_text() != v["status"]:
                    w["status"].set_text(v["status"])
                _set_cls(w["button"], "selected", v["selected"])
            return
        focused = next((t for t, w in self.tile_widgets.items() if w["button"].has_focus()), None)
        self.tile_sig = struct
        for child in self.tiles_box.get_children():
            self.tiles_box.remove(child)
            child.destroy()
        self.tile_widgets = {}
        if not views:
            self.tiles_box.pack_start(mk_label("The model sizes could not be read.", "soft"), False, False, 0)
            self.tiles_box.show_all()
            return
        grid = Gtk.Grid()
        grid.set_column_homogeneous(True)
        grid.set_row_homogeneous(True)
        grid.set_column_spacing(self.px(12))
        grid.set_row_spacing(self.px(12))
        for i, v in enumerate(views):
            grid.attach(self._tile(v), i % 3, i // 3, 1, 1)
        self.tiles_box.pack_start(grid, False, False, 0)
        self.tiles_box.show_all()
        if focused in self.tile_widgets:
            self.tile_widgets[focused]["button"].grab_focus()

    def _tile(self, v):
        btn = _cls(Gtk.Button(), "tile", "selected" if v["selected"] else None)
        btn.set_relief(Gtk.ReliefStyle.NONE)
        if v.get("tooltip"):
            btn.set_tooltip_text(v["tooltip"])
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6))
        if v["dim"]:
            _cls(box, "dim")
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
        top.pack_start(mk_label(v["label"], "tile-label"), False, False, 0)
        if v["lock"]:
            top.pack_start(make_icon("lock", self.px(16)), False, False, 0)
        if v["where"]:
            top.pack_end(self.chip(v["where"]["text"], "cloud" if v["where"]["icon"] == "cloud" else "",
                                   v["where"]["icon"]), False, False, 0)
        box.pack_start(top, False, False, 0)
        status = mk_label(v["status"], "tile-status", wrap=True, chars=22)
        box.pack_start(status, False, False, 0)
        if v["note"]:
            box.pack_start(mk_label(v["note"], "tile-status", wrap=True, chars=22), False, False, 0)
        chips = []
        if v["badge"]:
            chips.append(self.chip(v["badge"]["text"], v["badge"]["kind"]))
        if v["recommended"]:
            chips.append(self.chip("Recommended", "cyan"))
        if chips:
            fb = Gtk.FlowBox()
            fb.set_selection_mode(Gtk.SelectionMode.NONE)
            fb.set_column_spacing(self.px(6))
            fb.set_row_spacing(self.px(6))
            fb.set_max_children_per_line(3)
            fb.set_homogeneous(False)
            fb.set_can_focus(False)
            for c in chips:
                fb.add(c)
            for child in fb.get_children():
                child.set_can_focus(False)
            fb.set_valign(Gtk.Align.END)
            box.pack_end(fb, False, False, 0)
        btn.add(box)
        btn.connect("clicked", self._on_tile, v["id"])
        self.tile_widgets[v["id"]] = {"button": btn, "status": status}
        return btn

    def _render_detail(self):
        snap = self.snap
        row = next((r for r in snap.get("tiers") or [] if r.get("id") == self.selected_tier), None)
        if row is None:
            self.detail_title.set_text("")
            self.prog_box.hide()
            self.detail_lines_slot.update(self.sig(None), lambda b: None)
            self.detail_actions_slot.update(self.sig(None), lambda b: None)
            return
        dv = detail_view(row, _ent(snap), snap.get("endpoints"), snap.get("jobs"), bool(snap.get("writable")))
        self.detail_title.set_text(dv["title"])

        def build_lines(box):
            for text, kind in dv["lines"]:
                box.pack_start(mk_label(text, "soft" if kind == "info" else "soft", kind if kind != "info" else None,
                                        wrap=True, chars=56), False, False, 0)
        self.detail_lines_slot.update(self.sig(dv["lines"]), build_lines)

        def build_actions(box):
            for a in dv["actions"]:
                b = self.button(a["label"], a["style"], (lambda act=a["id"], mid=dv["model_id"]:
                                                         self._tile_action(act, mid)), write=False)
                b.set_sensitive(a["enabled"])
                box.pack_start(b, False, False, 0)
        self.detail_actions_slot.update(self.sig(dv["actions"], dv["model_id"]), build_actions)
        prog = dv["progress"]
        if prog:
            self.prog_bar.set_fraction(prog["fraction"])
            self.prog_text.set_text(prog["text"])
            self.prog_box.show()
        else:
            self.prog_box.hide()

    # ------------------------------------------------------------------ dialogs
    def ask_key(self, title, text, button, on_key):
        dlg = Gtk.Dialog(transient_for=self.win, modal=True)
        dlg.set_title(title)
        _cls(dlg, "spx-settings")
        dlg.set_default_size(self.px(560), -1)
        area = dlg.get_content_area()
        area.set_spacing(self.px(12))
        for side in ("start", "end", "top", "bottom"):
            getattr(area, f"set_margin_{side}")(self.px(22))
        area.pack_start(mk_label(title, "section"), False, False, 0)
        area.pack_start(mk_label(text, "soft", wrap=True, chars=50), False, False, 0)
        entry = Gtk.Entry()
        entry.set_placeholder_text("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")
        entry.set_activates_default(True)
        area.pack_start(entry, False, False, 0)
        cancel = dlg.add_button("Cancel", Gtk.ResponseType.CANCEL)
        ok = dlg.add_button(button, Gtk.ResponseType.OK)
        _cls(cancel, "secondary")
        _cls(ok, "primary")
        dlg.set_default_response(Gtk.ResponseType.OK)
        self.dialog_open = True

        def response(d, resp):
            key = entry.get_text().strip()
            entry.set_text("")
            self.dialog_open = False
            d.destroy()
            if resp == Gtk.ResponseType.OK and key:
                on_key(key)
        dlg.connect("response", response)
        dlg.show_all()
        entry.grab_focus()

    # ------------------------------------------------------------------ Banners of the website
    def _banner_strips(self, slot, banners):
        """The banners above the content of a page, each one a strip like the one of an offer."""
        def build(box):
            box.set_margin_top(self.px(12) if banners else 0)
            for b in banners:
                kind, icon = BANNER_LOOKS[b["style"]]
                strip = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "site-banner", kind)
                strip.set_margin_bottom(self.px(10))
                strip.set_size_request(-1, self.px(64))         # equally tall with and without a button
                strip.pack_start(make_icon(icon, self.px(20)), False, False, 0)
                words = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(1))
                words.set_hexpand(True)
                words.set_valign(Gtk.Align.CENTER)
                words.pack_start(mk_label(b["title"], "banner-title", wrap=True, chars=60), False, False, 0)
                words.pack_start(mk_label(b["text"], "banner-text", wrap=True, chars=60), False, False, 0)
                strip.pack_start(words, True, True, 0)
                if b["button"]:
                    go = self.button(b["button"]["label"], "secondary",
                                     lambda b=b["button"]: self._banner_pressed(b["target"], b["edition"]), write=False)
                    strip.pack_end(go, False, False, 0)
                box.pack_start(strip, False, False, 0)
        slot.update(self.sig(banners), build)

    def _banner_pressed(self, target, edition=""):
        """The button of a banner. It does these three things and nothing else."""
        if target in ("plans", "notices"):
            self.show_page(target)
        elif target == "edition":
            self.open_edition(edition)

    def open_edition(self, edition):
        """Open one plan on the website, as the button of its card does. From another page the
        Plans page is shown first, and the plan opens when the plans have been loaded."""
        self._plan_to_open = edition
        if self.page == "plans" and self.plans_good is not None and self.snap is not None:
            self._open_waiting_plan()
        else:
            self._banner_pressed("plans")

    def _open_waiting_plan(self):
        """Open the plan that waits for the plans. One that is hidden or in use opens nothing: the
        page shows what there is."""
        edition, self._plan_to_open = self._plan_to_open, ""
        card = next((c for c in self._plans_model()["cards"] if c["id"] == edition), None) if edition else None
        if card is not None and card["enabled"]:
            self._open_plan(card["url"])

    def _ask_messages(self):
        """The Notices page is on screen: ask the website for new ones. What it shows meanwhile are
        the notices that are known."""
        if self._messages_asking:
            return
        self._messages_asking = True

        def done(ok, value):
            self._messages_asking = False
            if ok and value:
                self.refresh()
        self.run_bg(self.backend.ask_messages, done)

    # ------------------------------------------------------------------ License page
    # The page shows, from the top: the licence of this computer and the connection to Spectranox
    # Cloud. The plans and the credits each have their own side-nav page (owner change 8).
    def _build_license(self, col):
        # Owner change 8: the plans and the credits each have their own page now. The License page
        # holds the licence details and the connection to Spectranox Cloud.
        self.page_head(col, "License", "Your edition, your website account and Spectranox Cloud.")
        self.lic_banners = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.lic_banners, False, False, 0)
        self.lic_banners_slot = Slot(self.lic_banners)
        self.lic_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.lic_box, False, False, 0)
        self.lic_slot = Slot(self.lic_box)
        self.lic_status = StatusLine(self.s)
        self.lic_status.box.set_margin_top(self.px(10))
        col.pack_start(self.lic_status.box, False, False, 0)
        # The ways on for a computer without a place in the license: under what is said about it.
        self.lic_refused = ""                         # the code of the last key that was refused for that
        self.lic_place_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.lic_place_box, False, False, 0)
        self.lic_place_slot = Slot(self.lic_place_box)
        self.lic_site_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.lic_site_box, False, False, 0)
        self.lic_site_slot = Slot(self.lic_site_box)
        self.lic_more_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.lic_more_box, False, False, 0)
        self.lic_more_slot = Slot(self.lic_more_box)
        # What Connect and Disconnect say stands under their card, at the end of the page.
        self.cloud_status = StatusLine(self.s)
        self.cloud_status.box.set_margin_top(self.px(10))
        col.pack_start(self.cloud_status.box, False, False, 0)

    def _render_license(self):
        snap = self.snap
        lv = license_view(snap)
        eps = snap.get("endpoints") or {}
        writable = bool(snap.get("writable"))

        def build(box):
            box.set_margin_top(self.px(LICENSE_GAPS["details"]))
            card = self.card(box)
            head = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "pad")
            head.pack_start(mk_label(lv["edition"], "big", wrap=True, chars=24), True, True, 0)
            pill = _cls(mk_label(lv["pill"]["text"], xalign=0.5), "pill", lv["pill"]["kind"])
            pill.set_valign(Gtk.Align.CENTER)
            head.pack_end(pill, False, False, 0)
            # Beside the name of the edition, where it is seen without scrolling.
            other = self.button("Enter a license key", "secondary", self._activate_key, write=False)
            other.set_sensitive(writable)
            head.pack_end(other, False, False, 0)
            card.pack_start(head, False, False, 0)
            # The facts of the license stand one below another, each on its own line (a single
            # column). A long one (the reason of a license that is held back) gets its own line
            # too, below the rest.
            short = [r for r in lv["rows"] if r[0] not in LICENSE_LONG_ROWS]
            long_rows = [r for r in lv["rows"] if r[0] in LICENSE_LONG_ROWS]
            grid = Gtk.Grid()
            # the one column takes the whole card, so each line and value reaches its right edge
            grid.set_column_homogeneous(True)
            grid.set_hexpand(True)
            for n, (title, value) in enumerate(short):
                sep = _cls(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL), "hair")
                grid.attach(sep, 0, n * 2, 1, 1)
                grid.attach(self.kv_cell(title, value, mono=title in ("License", "Device ID")),
                            0, n * 2 + 1, 1, 1)
            card.pack_start(grid, False, False, 0)
            for title, value in long_rows:
                self.kv(card, title, value)

        def build_more(box):
            lab = self.section(box, "Spectranox Cloud")
            lab.set_margin_top(self.px(20))
            lab.set_margin_bottom(self.px(8))
            card = self.card(box)
            c = lv["cloud"]
            if c["linked"]:
                ctl = self.button("Disconnect", "secondary", self._disconnect_cloud, write=False)
                ctl.set_sensitive(writable)
            else:
                ctl = self.button("Connect", "secondary", lambda: self._connect_cloud(self.cloud_status),
                                  write=False)
                ctl.set_sensitive(writable and c["allowed"] and c["present"])
            self.row(card, c["text"], c["sub"], control=ctl, first=True,
                     sub_kind=None)
        self._banner_strips(self.lic_banners_slot, banners_view(snap, "licence"))
        self.lic_slot.update(self.sig("details", lv["edition"], lv["pill"], lv["rows"], writable), build)
        self.lic_more_slot.update(self.sig("more", lv["cloud"], writable), build_more)
        self._render_place()
        self._render_website()

    def _render_place(self):
        eps = (self.snap or {}).get("endpoints") or {}
        pages = ("", "") if not (self.lic_refused or place_code(_ent(self.snap))) else \
            (plans_site(eps), computers_page(eps))

        def build(box):
            if not any(pages):
                return
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            row.set_margin_top(self.px(10))
            for text, url in (("Upgrade", pages[0]), ("Manage my computers", pages[1])):
                b = self.button(text, "secondary", None, write=False)
                b.connect("clicked", lambda b, url=url: self._open_place(url, b))
                b.set_sensitive(bool(url))
                row.pack_start(b, False, False, 0)
            box.pack_start(row, False, False, 0)
        self.lic_place_slot.update(self.sig("place", pages), build)

    def _open_place(self, url, button):
        def done(ok, _why):
            if not ok:
                self.lic_status.set("error", MSG_PLANS_NO_BROWSER)
        # The website shows the plans and the person's computers on one page, "plans"; without a
        # proof of the license (this computer has none yet) the ordinary page opens.
        self._open_site("plans", url, done, button)

    # --- the website account (docs/WEBSITE-SIGN-IN.md) --- #
    def _render_website(self):
        wv = website_view(self._website, self._website_busy, self._website_note)
        actions = {"connect": self._connect_website, "account": self._open_account,
                   "disconnect": self._disconnect_website, "check": self._recheck_website}

        def build(box):
            lab = self.section(box, "Website account")
            lab.set_margin_top(self.px(20))
            lab.set_margin_bottom(self.px(8))
            card = self.card(box)
            ctl = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            for key, text, on in wv["buttons"]:
                b = self.button(text, "secondary", actions[key], write=False)
                b.set_sensitive(on)
                ctl.pack_start(b, False, False, 0)
            self.row(card, wv["text"], wv["sub"], control=ctl, first=True, sub_kind="warn" if wv["warn"] else None)
        self.lic_site_slot.update(self.sig("website", wv), build)

    def _ask_website(self):
        """Ask who is connected: when the License page comes on screen, after a press, and every
        few seconds while the person is connecting this laptop in the browser."""
        if self._website_asking:
            return
        self._website_asking = True

        def done(ok, value):
            self._website_asking = False
            was = self._website if isinstance(self._website, dict) else {}
            if ok and isinstance(value, dict):
                self._website = value
                if was.get("waiting") is True and not value.get("waiting") and not value.get("linked"):
                    self._website_note = "The connection was not made. Press Connect to try again."
            else:
                self._website = {"code": getattr(value, "code", "") or "error"}
            if value_waits(self._website) and self._website_timer is None:
                self._website_timer = GLib.timeout_add_seconds(WEBSITE_POLL_SECONDS, self._website_tick)
            self._render_website()
        self.run_bg(lambda: self.backend.call("website.status", {}, 15.0), done)

    def _website_tick(self):
        if self.page != "license" or not value_waits(self._website):
            self._website_timer = None
            return False
        self._ask_website()
        return True

    def _recheck_website(self):
        self._website, self._website_note = None, ""
        self._render_website()
        self._ask_website()

    def _website_press(self, busy, url):
        self._website_busy, self._website_note = busy, ""
        self._render_website()

        def done(ok, why):
            self._website_busy = ""
            if url and not ok:
                self._website_note = MSG_PLANS_NO_BROWSER
            elif not url and (why is not None or not ok):       # Connect has no ordinary page to open
                self._website_note = error_message(why, "website.open") if why is not None else MSG_PLANS_NO_BROWSER
            self._render_website()
            self._ask_website()
        self._open_site("account", url, done)

    def _connect_website(self):
        if not self._site_busy:
            self._website_press("connect", "")

    def _open_account(self):
        if not self._site_busy:
            self._website_press("account", web_address(((self.snap or {}).get("endpoints") or {}).get("account_url")))

    def _disconnect_website(self):
        self._website_busy, self._website_note = "disconnect", ""
        self._render_website()

        def done(ok, value):
            self._website_busy = ""
            if ok:
                self._website = {"linked": False, "waiting": False}
            else:
                self._website_note = error_message(value, "website.unlink")
            self._render_website()
        self.run_bg(lambda: self.backend.call("website.unlink", {}, 15.0), done)

    def _disconnect_cloud(self):
        st = self.cloud_status
        self.op("cloud.unlink", {}, status=st, busy="Disconnecting",
                done=lambda _v: st.set("good", "This device is no longer connected to Spectranox Cloud."))

    def _activate_key(self):
        st = self.lic_status

        def on_key(key):
            def done(value):
                st.set(*activation_view(value))
                code = value.get("code") if isinstance(value, dict) else ""
                self.lic_refused = code if code in PLACE_CODES else ""
                self._render_place()
                self._ask_website()
            self.op("license.activate", {"license_key": key}, status=st, busy="Checking the key with Spectranox",
                    done=done, timeout=60.0)
        self.ask_key("Enter a license key", "The new key replaces the license of this device once Spectranox "
                     "confirms it. This needs the internet.", "Activate", on_key)

    # ------------------------------------------------------------------ Credits page (owner change 8)
    # Its own page now, with the credit balance and when it was last read. The balance comes from
    # license_view (the data the License page used to show for credits).
    def _build_credits(self, col):
        self.page_head(col, "Credits", "Your Spectranox Cloud credits for the online AI, and when the balance "
                       "was last read.")
        self.credits_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.credits_box.set_margin_top(self.px(22))
        col.pack_start(self.credits_box, False, False, 0)
        self.credits_slot = Slot(self.credits_box)

    def _render_credits(self):
        snap = self.snap
        lv = license_view(snap)
        eps = snap.get("endpoints") or {}
        cr = lv["credits"]
        url = eps.get("credits_url")

        def build(box):
            card = self.card(box)
            row = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16)), "pad")
            left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
            line.pack_start(mk_label(cr["text"], "big", "warn" if cr["low"] else None), False, False, 0)
            if cr["unit"]:
                u = mk_label(cr["unit"], "soft")
                u.set_valign(Gtk.Align.END)
                u.set_margin_bottom(self.px(4))
                line.pack_start(u, False, False, 0)
            left.pack_start(line, False, False, 0)
            left.pack_start(mk_label(cr["sub"], "soft", wrap=True, chars=52), False, False, 0)
            row.pack_start(left, True, True, 0)
            buy = self.button("Buy credits", "secondary",
                              lambda: self._open_site("credits", url, lambda _ok, _why: None, buy), write=False)
            buy.set_sensitive(bool(url))
            row.pack_end(buy, False, False, 0)
            card.pack_start(row, False, False, 0)
        self.credits_slot.update(self.sig(cr, url), build)

    # ------------------------------------------------------------------ Plans page (owner change 8)
    def _build_plans(self, col):
        self.page_head(col, "Plans", "The plans and their prices for Spectranox Security OS.")
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        top.set_margin_top(self.px(18))
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(1))
        left.set_hexpand(True)
        # The page title already says "Plans"; this label is kept detached only for the (now
        # unused) scroll-to-plans helper, so nothing in the layout repeats the heading.
        self.plans_head = mk_label(PLANS_HEADING, "section")
        # Which plan this computer has now (or what happened to its license).
        self.plans_now = mk_label("", "plan-now", wrap=True, chars=60)
        left.pack_start(self.plans_now, False, False, 0)
        top.pack_start(left, True, True, 0)
        self.plans_refresh = self.button("Refresh", "secondary", lambda: self._load_plans(manual=True),
                                         write=False)
        top.pack_end(self.plans_refresh, False, False, 0)
        self.plans_checked = mk_label("", "soft", xalign=1.0)
        self.plans_checked.set_valign(Gtk.Align.CENTER)
        top.pack_end(self.plans_checked, False, False, 0)
        col.pack_start(top, False, False, 0)
        # One line above the cards, so that the cards are the last thing of the plans: where a
        # plan is changed, or what to do when the license has ended; at its end the way to the
        # plans page of the website. Shown with the cards only.
        self.plans_line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        self.plans_line.set_margin_top(self.px(2))
        self.plans_line.set_no_show_all(True)
        self.plans_where = mk_label("", "soft", wrap=True, chars=70)
        self.plans_where.set_hexpand(True)
        self.plans_where.show()
        self.plans_line.pack_start(self.plans_where, True, True, 0)
        self._plans_site = ""
        self.plans_site_link = self.button(PLANS_SITE_BUTTON, "link", lambda: self._open_plan(
            self._plans_site, self.plans_site_link), write=False)
        self.plans_site_link.show()
        self.plans_line.pack_end(self.plans_site_link, False, False, 0)
        col.pack_start(self.plans_line, False, False, 0)
        self.plans_banners = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.plans_banners, False, False, 0)
        self.plans_banners_slot = Slot(self.plans_banners)
        self.plans_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.plans_box, False, False, 0)
        self.plans_slot = Slot(self.plans_box)
        self.plans_status = StatusLine(self.s)
        self.plans_status.box.set_margin_top(self.px(8))
        col.pack_start(self.plans_status.box, False, False, 0)

    def _open_plans(self):
        """The License page is on screen: load the plans now, and again every minute for as long
        as it stays on screen, so a price changed on the website shows here by itself."""
        self._load_plans()
        if self._plans_timer is None:
            self._plans_timer = GLib.timeout_add_seconds(self.backend.plans_refresh_seconds(), self._plans_tick)

    def _plans_tick(self):
        if self.page != "plans":
            self._plans_timer = None
            return False
        self._load_plans()
        return True

    def _load_plans(self, manual=False):
        """Ask for the plans in the background. One load at a time; a load that has not come
        back by the backend's last moment (plans_deadline_seconds) is given up, so the view
        never stays on "loading" and a later Refresh or minute tick asks again."""
        if self.snap is None:
            return
        if manual:
            self._plans_manual = True
            self.plans_status.set("busy", MSG_PLANS_CHECKING)
        deadline = self.backend.plans_deadline_seconds()
        if self._plans_loading:
            if time.monotonic() - self._plans_started < deadline:
                return
            self._plans_overdue(self._plans_run)
            if manual:
                self._plans_manual = True
                self.plans_status.set("busy", MSG_PLANS_CHECKING)
        self._plans_run += 1
        run = self._plans_run
        if len(self._plans_waiting) >= PLANS_WAITING_MOST:
            # Earlier loads never came back. Nothing answers there, so no further one is started.
            self._plans_loading = True
            self._on_plans(True, {"ok": False, "code": "offline", "plans": [], "fetched": 0}, run)
            return
        self._plans_loading = True
        self._plans_started = time.monotonic()
        backend, snap = self.backend, self.snap
        self.run_bg(lambda: backend.plans(snap), lambda ok, value: self._on_plans(ok, value, run))
        GLib.timeout_add(int(deadline * 1000) + 50, self._plans_overdue, run)

    def _plans_overdue(self, run):
        """The last moment of load number *run* has come. When it is still on its way it is
        given up and counts as "no answer"; whatever it brings later is not used."""
        if run == self._plans_run and self._plans_loading:
            self._plans_waiting.add(run)
            self.backend._detail("plans", "loading the plans: no answer in time, given up")
            self._on_plans(True, {"ok": False, "code": "offline", "plans": [], "fetched": 0}, run)
        return False

    def _on_plans(self, ok, value, run=None):
        if run is not None and (run != self._plans_run or not self._plans_loading):
            self._plans_waiting.discard(run)     # a load that was given up has come back after all
            return
        self._plans_loading = False
        if ok and isinstance(value, dict):
            self.plans_loaded = value
        else:
            if not ok:
                self.backend._detail("plans", "loading the plans: " + _exc_text(value))
            self.plans_loaded = {"ok": False, "code": "server_problem", "plans": [], "fetched": 0}
        if self.plans_loaded.get("ok"):
            self.plans_good = self.plans_loaded
        if self._plans_manual:
            self._plans_manual = False
            self.plans_status.set("", "")
        self._render_plans()
        if self._plan_to_open:
            self._open_waiting_plan()

    def _plans_model(self):
        """The view of the plans from what was loaded: the newest answer, or the last one
        that held plans when the newest check did not work."""
        loaded = self.plans_loaded
        use = loaded if isinstance(loaded, dict) and loaded.get("ok") else self.plans_good
        cards = []
        if use is not None:
            try:
                cards = self.backend.plan_cards(use.get("plans") or [], self.snap)
            except Exception as exc:  # noqa: BLE001 - the page says a plain sentence, root's log the rest
                self.backend._detail("plans", "making the plan cards: " + _exc_text(exc))
        pv = plans_view(self.snap, loaded, cards, stale=use is not None and use is not loaded)
        # Owner change (2026-12-26): no "Prices checked just now" line — minimal, professional text.
        pv["checked"] = ""
        return pv

    def _open_plan(self, url, button=None):
        """A button of a plan: the website, in the browser."""
        url = web_address(url)

        def done(ok, _why):
            if ok:
                self.plans_status.set("good", MSG_PLANS_OPENED)
            else:
                self.plans_status.set("error", MSG_PLANS_NO_BROWSER)
        if not url:
            done(False, None)
            return
        self._open_site(site_target(url, (self.snap or {}).get("endpoints")), url, done, button)

    def _render_plans(self):
        if self.snap is None:
            return
        pv = self._plans_model()
        self.plans_now.set_text(pv["now"])
        self.plans_checked.set_text(pv["checked"])
        # The line above the cards: what to do about a license that has ended, else where a
        # plan is changed.
        self.plans_where.set_text(pv["ended"] or pv["where"])
        _set_cls(self.plans_where, "plan-ended", bool(pv["ended"]))
        self._plans_site = pv["site"]
        self.plans_site_link.set_sensitive(bool(pv["site"]))
        self.plans_line.set_visible(pv["state"] == "ready")
        banners = banners_view(self.snap, "plans", pv["cards"])
        self._banner_strips(self.plans_banners_slot, banners)
        if any(b["style"] == "offer" for b in banners):
            pv["offer_banner"] = ""             # one strip about an offer; its card says the rest

        def build(box):
            box.set_margin_top(self.px(LICENSE_GAPS["cards"]))
            if pv["state"] != "ready":
                # One line: the sentence, and beside it the way to the website.
                card = self.card(box)
                line = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "pad")
                if pv["state"] == "loading":
                    sp = Gtk.Spinner()
                    sp.start()
                    line.pack_start(sp, False, False, 0)
                said = mk_label(pv["note"], "title", wrap=True, chars=60)
                said.set_valign(Gtk.Align.CENTER)
                line.pack_start(said, True, True, 0)
                if pv["state"] == "problem":
                    b = self.button(pv["site_button"], "primary", lambda: self._open_plan(pv["site"], b),
                                    write=False)
                    b.set_sensitive(bool(pv["site"]))
                    line.pack_end(b, False, False, 0)
                card.pack_start(line, False, False, 0)
                return
            if pv["note"]:
                note = mk_label(pv["note"], "soft", "warn", wrap=True, chars=80)
                note.set_margin_bottom(self.px(12))
                box.pack_start(note, False, False, 0)
            if pv["offer_banner"]:
                # One strip above the cards: the best offer in one sentence.
                strip = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10)), "offer-strip")
                strip.set_margin_bottom(self.px(12))
                strip.pack_start(make_icon("coin", self.px(18)), False, False, 0)
                strip.pack_start(mk_label(pv["offer_banner"], "offer-text", wrap=True, chars=90), True, True, 0)
                box.pack_start(strip, False, False, 0)
            # The cards of a row are equally wide and equally tall; their names, their prices
            # and their buttons stand on the same lines.
            groups = [Gtk.SizeGroup(mode=Gtk.SizeGroupMode.VERTICAL) for _ in range(4)]
            cards = pv["cards"]
            marks = any(c["chip"] or c["offer"] for c in cards)             # no empty line without one
            for start in range(0, len(cards), PLANS_PER_ROW):
                rowbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(14))
                rowbox.set_homogeneous(True)
                if start:
                    rowbox.set_margin_top(self.px(14))
                chunk = cards[start:start + PLANS_PER_ROW]
                for c in chunk:
                    rowbox.pack_start(self._plan_card(c, groups, marks), True, True, 0)
                for _ in range(PLANS_PER_ROW - len(chunk) if start else 0):
                    rowbox.pack_start(Gtk.Box(), True, True, 0)
                box.pack_start(rowbox, False, False, 0)
        self.plans_slot.update(self.sig(pv["state"], pv["note"], pv["cards"], pv["site"], pv["offer_banner"]),
                               build)

    def _plan_card(self, c, groups, marks=True):
        """One plan. From the top: its mark, its name, its price, its button, then what it
        includes. The button stands under the price, so that the name, the price and the
        button of every plan are seen together without scrolling."""
        card = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "card", "plan",
                    "current" if c["current"] else None, "best" if c["recommended"] else None)
        offer = c["offer"]
        mark = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(6))
        mark.set_size_request(-1, self.px(24))
        if c["chip"]:
            kind = {"current": "blue", "renew": "ended"}.get(c["action"], "best")
            mark.pack_start(self.chip(c["chip"], kind), False, False, 0)
        if offer:
            # The name of the offer. A long name is shortened here; the strip above says it whole.
            tag = self.chip(offer["label"], "offer")
            said = tag.get_children()[-1]
            said.set_ellipsize(Pango.EllipsizeMode.END)
            tag.set_tooltip_text(offer["label"])
            mark.pack_start(tag, False, True, 0)
        if marks:
            groups[0].add_widget(mark)
            card.pack_start(mark, False, False, 0)
        name = mk_label(c["label"], "plan-name", wrap=True, chars=16)
        name.set_yalign(0.0)
        name.set_margin_top(self.px(8) if marks else 0)
        groups[1].add_widget(name)
        card.pack_start(name, False, False, 0)
        price = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(7))
        price.set_margin_top(self.px(6))
        if offer:
            # The price of the offer large; beside it the normal price struck through, above
            # the words that say for how long the price is.
            price.pack_start(mk_label(offer["price"], "plan-price", "offer"), False, False, 0)
            side = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            side.set_valign(Gtk.Align.END)
            side.set_margin_bottom(self.px(5))
            was = mk_label("", "plan-was")
            was.set_markup("<s>" + GLib.markup_escape_text(offer["was"]) + "</s>")
            side.pack_start(was, False, False, 0)
            if c["per"]:
                side.pack_start(mk_label(c["per"], "plan-per"), False, False, 0)
            price.pack_start(side, False, False, 0)
        else:
            price.pack_start(mk_label(c["price"], "plan-price" if len(c["price"]) <= 9 else "plan-name",
                                      wrap=True, chars=14), False, False, 0)
            if c["per"]:
                per = mk_label(c["per"], "plan-per")
                per.set_valign(Gtk.Align.END)
                per.set_margin_bottom(self.px(6))
                price.pack_start(per, False, False, 0)
        # The row of the price keeps its own height at the top of its place: where another card
        # has an offer under its price, this one stays on the same line as that price.
        block = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        block.pack_start(price, False, False, 0)
        if offer:
            # Under the price: what is saved, and until when.
            block.pack_start(mk_label(offer["save"], "plan-save"), False, False, 0)
            if offer["ends"]:
                block.pack_start(mk_label(offer["ends"], "plan-ends"), False, False, 0)
        groups[2].add_widget(block)
        card.pack_start(block, False, False, 0)
        url = c["url"]
        b = self.button(c["button"], c["style"], (lambda: self._open_plan(url, b)) if c["enabled"] else None,
                        write=False)
        b.set_sensitive(bool(c["enabled"]))
        b.set_margin_top(self.px(12))
        groups[3].add_widget(b)                 # a filled button has no border: still equally tall
        card.pack_start(b, False, False, 0)
        sep = self.hair(card)
        sep.set_margin_top(self.px(12))
        sep.set_margin_bottom(self.px(10))
        for n, line in enumerate(c["lines"]):
            rowb = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(9))
            rowb.set_margin_top(self.px(6) if n else 0)
            # A check mark stands beside what a plan gives; a limit gets a neutral dot.
            sign = _cls(make_icon("dot" if line["limit"] else "check", self.px(16)),
                        "plan-dot" if line["limit"] else "plan-check")
            sign.set_valign(Gtk.Align.START)
            sign.set_margin_top(self.px(2))
            rowb.pack_start(sign, False, False, 0)
            rowb.pack_start(mk_label(line["text"], "plan-line", "limit" if line["limit"] else None,
                                     wrap=True, chars=20), True, True, 0)
            card.pack_start(rowb, False, False, 0)
        return card

    # ------------------------------------------------------------------ Updates page
    def _build_updates(self, col):
        self.page_head(col, "Updates",
                       "Signed updates for Spectranox Security OS and for the AI models on this device.")
        self.upd_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.upd_box, False, False, 0)
        self.upd_slot = Slot(self.upd_box)
        self.upd_status = StatusLine(self.s)
        self.upd_status.box.set_margin_top(self.px(12))
        col.pack_start(self.upd_status.box, False, False, 0)

    def _render_updates(self):
        snap = self.snap
        uv = update_view(snap, self.update_check)
        writable = bool(snap.get("writable"))

        def build(box):
            box.set_margin_top(self.px(22))
            card = self.card(box)
            self.kv(card, "Spectranox Security OS", f"Version {uv['current']}", first=True)
            self.kv(card, "Update channel", uv["channel"])
            self.kv(card, "Last checked", uv["checked"].capitalize() if uv["checked"][:1].islower()
                    else uv["checked"])
            self.hair(card)
            pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            icon = make_icon("warning" if uv["kind"] in ("warn", "error") else
                             "check" if uv["kind"] == "good" else "updates", self.px(20))
            _cls(icon, uv["kind"] if uv["kind"] != "info" else None)
            line.pack_start(icon, False, False, 0)
            line.pack_start(mk_label(uv["line"], "title", uv["kind"] if uv["kind"] != "info" else None,
                                     wrap=True, chars=50), True, True, 0)
            pad.pack_start(line, False, False, 0)
            if uv["notes"]:
                pad.pack_start(mk_label(uv["notes"], "soft", wrap=True, chars=60), False, False, 0)
            btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            chk = self.button("Check now", "secondary", self._check_updates, write=False)
            chk.set_sensitive(writable)
            btns.pack_start(chk, False, False, 0)
            if uv["available"]:
                inst = self.button(uv["install_label"], "primary", self._install_update, write=False)
                inst.set_sensitive(writable)
                btns.pack_start(inst, False, False, 0)
            pad.pack_start(btns, False, False, 0)
            card.pack_start(pad, False, False, 0)
            self.section(box, "Model updates")
            card = self.card(box)
            if not uv["models"]:
                self.row(card, "All installed models are up to date.", first=True)
            for i, m in enumerate(uv["models"]):
                b = self.button("Update", "secondary", (lambda mid=m["model_id"]: self.op(
                    "models.download", {"id": mid}, status=self.upd_status, busy="Starting the download",
                    done=lambda _v: self.upd_status.set("good", "The download started: follow it on the AI page."))),
                    write=False)
                b.set_sensitive(writable and downloads_allowed(_ent(snap)))
                self.row(card, m["text"], m["sub"], control=b, first=i == 0)
        self.upd_slot.update(self.sig(uv, writable), build)

    def _check_updates(self):
        def done(value):
            if isinstance(value, dict):
                value = dict(value)
                # "Last checked" moves only when the check really learned which version is
                # offered; a failed check must not read "just now".
                value.pop("checked_at", None)
                if value.get("checked") is True:
                    value["checked_at"] = iso_time(time.time())
                self.update_check = value
            self.upd_status.set("", "")
            self._render_updates()
        self.op("update.check", {}, status=self.upd_status, busy="Asking the update server", done=done,
                refresh=False, timeout=60.0)

    def _install_update(self):
        self.op("update.apply", {}, status=self.upd_status, busy="Starting the update",
                done=lambda v: self.upd_status.set(*update_started_view(v)))

    # ------------------------------------------------------------------ Notices page
    def _build_notices(self, col):
        self.page_head(col, "Notices", "Messages from Spectranox about this device, your license and updates.")
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        head.set_margin_top(self.px(20))
        self.notice_summary = mk_label("", "soft")
        head.pack_start(self.notice_summary, True, True, 0)
        self.mark_all = self.button("Mark all as read", "secondary", self._mark_all,
                                    check=lambda sn: unread_of(sn.get("notices")) > 0)
        head.pack_end(self.mark_all, False, False, 0)
        col.pack_start(head, False, False, 0)
        self.not_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(12))
        self.not_box.set_margin_top(self.px(14))
        col.pack_start(self.not_box, False, False, 0)
        self.not_slot = Slot(self.not_box)
        self.not_status = StatusLine(self.s)
        col.pack_start(self.not_status.box, False, False, 0)

    def _render_notices(self):
        snap = self.snap
        nv = notices_view(snap.get("notices"))
        unread = sum(1 for n in nv if n["unread"])
        self.notice_summary.set_text(f"{plural(unread, 'unread notice')}" if unread else
                                     ("All notices are read." if nv else ""))

        def build(box):
            if not nv:
                card = self.card(box)
                self.row(card, "No notices.", first=True)
                return
            for n in nv:
                card = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "card")
                bar = _cls(Gtk.Box(), "sev", n["severity"])
                bar.set_size_request(self.px(3), -1)
                bar.set_margin_top(self.px(10))
                bar.set_margin_bottom(self.px(10))
                bar.set_margin_start(self.px(8))
                card.pack_start(bar, False, False, 0)
                body = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6)), "pad")
                top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
                if n["unread"]:
                    dot = _cls(make_icon("dot", self.px(14)), "cyan")
                    dot.set_tooltip_text("Unread")
                    top.pack_start(dot, False, False, 0)
                top.pack_start(mk_label(n["title"], "notice-title", wrap=True, chars=40), True, True, 0)
                top.pack_end(mk_label(n["date"], "soft"), False, False, 0)
                body.pack_start(top, False, False, 0)
                if n["body"]:
                    body.pack_start(mk_label(n["body"], "soft", wrap=True, chars=60), False, False, 0)
                if n["link"]:
                    b = self.button(n["link"]["label"], "secondary",
                                    (lambda url=n["link"]["url"], nid=n["id"]: self._open_notice(nid, url)),
                                    write=False)
                    b.set_halign(Gtk.Align.START)
                    b.set_margin_top(self.px(4))
                    body.pack_start(b, False, False, 0)
                card.pack_start(body, True, True, 0)
                box.pack_start(card, False, False, 0)
        self.not_slot.update(self.sig(nv), build)

    def _open_notice(self, nid, url):
        self._open_site(site_target(url, (self.snap or {}).get("endpoints")), url, lambda _ok, _why: None)
        if (self.snap or {}).get("writable"):
            self.op("notices.ack", {"id": nid})

    def _mark_all(self):
        ids = [n["id"] for n in notices_view((self.snap or {}).get("notices")) if n["unread"]]

        def work():
            for nid in ids:
                self.backend.call("notices.ack", {"id": nid})
            return True

        def done(ok, value):
            if not ok:
                if not isinstance(value, BackendError):
                    self.backend._detail("window", "notices.ack: " + _exc_text(value))
                self.not_status.set("error", error_message(value, "notices.ack"))
            else:
                self.not_status.set("", "")
            self.refresh()
        self.not_status.set("busy", "Marking the notices as read")
        self.run_bg(work, done)

    # ------------------------------------------------------------------ Targets page
    def _build_targets(self, col):
        self.page_head(col, "Permitted targets", "Which hosts and networks the Spectranox tools may scan from "
                                                 "this device. Spectranox sets these for your license.")
        self.tg_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        col.pack_start(self.tg_box, False, False, 0)
        self.tg_slot = Slot(self.tg_box)
        self.section(col, "Check a target")
        card = self.card(col)
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        self.tg_entry = Gtk.Entry()
        self.tg_entry.set_placeholder_text("Host name, address or web address")
        self.tg_entry.set_hexpand(True)
        self.tg_entry.connect("activate", lambda _e: self._check_target())
        line.pack_start(self.tg_entry, True, True, 0)
        line.pack_start(self.button("Check", "primary", self._check_target, write=False), False, False, 0)
        pad.pack_start(line, False, False, 0)
        self.tg_status = StatusLine(self.s)
        pad.pack_start(self.tg_status.box, False, False, 0)
        card.pack_start(pad, False, False, 0)

    def _render_targets(self):
        pv = policy_view(self.snap.get("policy"))

        def build(box):
            box.set_margin_top(self.px(22))
            card = self.card(box)
            r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12)), "pad")
            r.pack_start(make_icon("target", self.px(20)), False, False, 0)
            r.pack_start(mk_label(pv["sentence"], "title", wrap=True, chars=56), True, True, 0)
            card.pack_start(r, False, False, 0)
            if pv["mode"] != "open" or pv["allow"]:
                self.section(box, "Allowed")
                card = self.card(box)
                if not pv["allow"]:
                    self.row(card, "No targets are listed.", first=True)
                for i, rule in enumerate(pv["allow"]):
                    self.row(card, rule, first=i == 0).get_children()[0].get_children()[0].get_style_context() \
                        .add_class("mono")
                if pv["private_line"]:
                    self.row(card, pv["private_line"], first=not pv["allow"]).get_children()[0] \
                        .get_children()[0].get_style_context().add_class("soft")
            if pv["mode"] != "open" or pv["block"]:
                self.section(box, "Blocked")
                card = self.card(box)
                if not pv["block"]:
                    self.row(card, "No targets are blocked.", first=True)
                for i, rule in enumerate(pv["block"]):
                    self.row(card, rule, first=i == 0).get_children()[0].get_children()[0].get_style_context() \
                        .add_class("mono")
            if pv["note"]:
                self.section(box, "Note from Spectranox")
                card = self.card(box)
                pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "pad")
                pad.pack_start(mk_label(pv["note"], "title", wrap=True, chars=60), False, False, 0)
                card.pack_start(pad, False, False, 0)
            how = mk_label(pv["how"], "soft", wrap=True, chars=70)
            how.set_margin_top(self.px(14))
            box.pack_start(how, False, False, 0)
            if pv["invalid"]:
                box.pack_start(mk_label(pv["invalid"], "soft", "warn", wrap=True, chars=70), False, False, 0)
        self.tg_slot.update(self.sig(pv), build)

    def _check_target(self):
        target = self.tg_entry.get_text().strip()
        if not target:
            self.tg_status.set("error", "Type a host name, address or web address first.")
            return
        self.op("policy.check", {"targets": [target]}, status=self.tg_status, busy="Checking",
                done=lambda v: self.tg_status.set(*reversed(check_result_view(
                    v, (self.snap or {}).get("policy")))), refresh=False)

    # ------------------------------------------------------------------ Privacy page
    # Owner change 2: the Diagnostics section was called "too clumsy". It is redrawn here with a
    # relevant icon beside each choice and the window's own card/section helpers, and the training
    # opt-in is added below it. Remote control and feedback are their own pages now.
    def _diag_row(self, card, prev, icon, title, sub):
        """A diagnostics choice: the radio, then a relevant icon, the title and a sentence."""
        rb = _cls(Gtk.RadioButton.new_from_widget(prev), "rowbtn")
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(11))
        ic = _cls(make_icon(icon_or(icon, "dot"), self.px(18)), "soft")
        ic.set_valign(Gtk.Align.START)
        ic.set_margin_top(self.px(2))
        row.pack_start(ic, False, False, 0)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(2))
        box.pack_start(mk_label(title, "title", wrap=True, chars=40), False, False, 0)
        sub_label = mk_label(sub, "soft", wrap=True, chars=50)
        box.pack_start(sub_label, False, False, 0)
        row.pack_start(box, True, True, 0)
        rb.add(row)
        rb.sub_label = sub_label
        card.pack_start(rb, False, False, 0)
        return rb

    def _build_privacy(self, col):
        s = self.s
        self.page_head(col, "Privacy", "What this device sends to Spectranox.")
        self.section(col, "Diagnostics")
        card = self.card(col)
        self.diag_radios = {}
        prev = None
        for i, (lid, label, sub) in enumerate(DIAG_LEVELS):
            if i:
                self.hair(card)
            rb = self._diag_row(card, prev, DIAG_ICONS.get(lid, "dot"), label, sub)
            rb.connect("toggled", self._on_diag, lid)
            self.write(rb, lambda sn: not diagnostics_view(sn)["locked"])
            self.diag_radios[lid] = rb
            prev = rb
        self.hair(card)
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6)), "pad")
        pad.pack_start(mk_label(NEVER_SENT, "title", wrap=True, chars=60), False, False, 0)
        self.diag_lock = mk_label("", "soft", "warn", wrap=True, chars=60)
        self.diag_viol = mk_label("", "soft", wrap=True, chars=60)
        pad.pack_start(self.diag_lock, False, False, 0)
        pad.pack_start(self.diag_viol, False, False, 0)
        card.pack_start(pad, False, False, 0)
        self.diag_status = StatusLine(s)
        self.diag_status.box.set_margin_top(self.px(8))
        col.pack_start(self.diag_status.box, False, False, 0)

        # Training opt-in (owner change 2). Off until ticked; ticking it only records consent and
        # sends nothing from here.
        self.section(col, TRAINING_SECTION)
        card = self.card(col)
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10)), "pad")
        self.train_check = Gtk.CheckButton(label=TRAINING_LABEL)
        self.train_check.connect("toggled", self._on_training)
        self.write(self.train_check)
        pad.pack_start(self.train_check, False, False, 0)
        pad.pack_start(mk_label(TRAINING_ABOUT, "soft", wrap=True, chars=60), False, False, 0)
        card.pack_start(pad, False, False, 0)
        self.train_status = StatusLine(s)
        self.train_status.box.set_margin_top(self.px(8))
        col.pack_start(self.train_status.box, False, False, 0)

    def _on_training(self, button):
        if self._syncing:
            return
        self._save({"training_opt_in": bool(button.get_active())}, self.train_status)

    # ------------------------------------------------------------------ Feedback page (owner changes 2+3)
    def _build_feedback(self, col):
        s = self.s
        self.page_head(col, "Feedback", "Tell us what happened, or what would make Spectranox better.")
        card = self.card(col)
        card.set_margin_top(self.px(22))
        pad = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(12)), "pad")
        g = Gtk.Grid()
        g.set_column_spacing(self.px(14))
        g.set_row_spacing(self.px(12))
        self.fb_cat = Dropdown(s, FEEDBACK_CATEGORIES, lambda v: None)
        self.fb_cat.set_value("general")
        self.fb_cat.button.set_size_request(self.px(260), -1)
        self.fb_cat.button.set_halign(Gtk.Align.START)
        self.write(self.fb_cat.button)
        g.attach(mk_label("Topic", "title"), 0, 0, 1, 1)
        g.attach(self.fb_cat.button, 1, 0, 1, 1)
        rating = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "rating")
        rating.set_halign(Gtk.Align.START)
        self.fb_stars = []
        for n in range(1, 6):
            b = Gtk.ToggleButton(label=str(n))
            b.set_tooltip_text(f"{n} of 5")
            b.connect("toggled", self._on_rating, n)
            self.write(b)
            rating.pack_start(b, False, False, 0)
            self.fb_stars.append(b)
        g.attach(mk_label("Rating", "title"), 0, 1, 1, 1)
        rbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        rbox.pack_start(rating, False, False, 0)
        rbox.pack_start(mk_label("Optional: 1 is poor, 5 is very good", "soft"), False, False, 0)
        g.attach(rbox, 1, 1, 1, 1)
        pad.pack_start(g, False, False, 0)
        tb = _cls(Gtk.ScrolledWindow(), "textbox")
        tb.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        tb.set_size_request(-1, self.px(120))
        self.fb_text = Gtk.TextView()
        self.fb_text.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.fb_text.set_accepts_tab(False)
        tb.add(self.fb_text)
        self.write(self.fb_text)
        pad.pack_start(mk_label("What happened, or what would make Spectranox better?", "title", wrap=True, chars=60),
                       False, False, 0)
        pad.pack_start(tb, False, False, 0)
        self.fb_attach = Gtk.CheckButton(label="Attach system details (versions and a hardware summary)")
        self.write(self.fb_attach)
        pad.pack_start(self.fb_attach, False, False, 0)
        self.fb_contact = Gtk.Entry()
        self.fb_contact.set_placeholder_text("Email address for a reply (optional)")
        self.write(self.fb_contact)
        pad.pack_start(self.fb_contact, False, False, 0)
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        line.pack_start(self.button("Send feedback", "primary", self._send_feedback), False, False, 0)
        self.fb_status = StatusLine(s)
        line.pack_start(self.fb_status.box, True, True, 0)
        pad.pack_start(line, False, False, 0)
        card.pack_start(pad, False, False, 0)
        self.fb_rating = None

    # ---- Remote control: its own page now (owner changes 2+3). The switch asks the remote-link
    # library; above it is the chat, a screen of this window. The chat service is the only program
    # this page ever starts, and only for a license that has it. For a free/unlicensed plan the
    # switch stays on the page, switched off, with a lock tag and the way to the plans, and the
    # chat shows an example (the same paid-only rule as before).
    def _build_remote(self, col):
        t = REMOTE_TEXT
        # The title row (owner change, 2027-01-01: no description under the title, the switch at
        # the right edge of the title). Left: the name of the page and, for a license that does
        # not include it, the tag "Paid feature". Right: the way to a phone, and the switch.
        head = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        head.pack_start(mk_label(t["section"], "page-title"), False, False, 0)
        self.remote_tag = self.chip(REMOTE_PAID["tag"], "warn", icon="lock")
        self.remote_tag.show_all()                              # its parts; the tag itself only when it applies
        self.remote_tag.hide()
        self.remote_tag.set_no_show_all(True)
        head.pack_start(self.remote_tag, False, False, 0)
        self.remote_switch = Gtk.Switch()
        self.remote_switch.set_valign(Gtk.Align.CENTER)
        self.remote_switch.set_tooltip_text(t["switch"] + "\n\n" + t["about"])
        self.remote_switch.get_accessible().set_name(t["switch"])
        self.remote_switch.set_sensitive(False)                 # until the library has answered
        self.remote_switch.connect("state-set", self._on_remote_switch)
        head.pack_end(self.remote_switch, False, False, 0)
        self.remote_phone = self._phone_button()
        head.pack_end(self.remote_phone, False, False, 0)
        col.pack_start(head, False, False, 0)
        # One line under the title: the state in a sentence and, only for a license without
        # remote control, the way to the plans (License page).
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(12))
        line.set_margin_top(self.px(4))
        self.remote_status = StatusLine(self.s)
        line.pack_start(self.remote_status.box, True, True, 0)
        self.remote_upgrade = self.button(REMOTE_PAID["button"], "secondary", self._see_plans, write=False)
        self.remote_upgrade.show_all()
        self.remote_upgrade.hide()
        self.remote_upgrade.set_no_show_all(True)
        line.pack_end(self.remote_upgrade, False, False, 0)
        col.pack_start(line, False, False, 0)
        # The chat screen, drawn right here in the page (see _chat_follow for what it shows). It
        # takes the rest of the page.
        self.chat_embed = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "chat")
        self.chat_embed.set_size_request(-1, self.px(CHAT_MIN_HEIGHT))
        self.chat_embed.set_vexpand(True)
        self.chat_panel = p = ChatPanel(self, self.chat_embed)
        self.chat_flow = f = ChatFlow(p, self.run_bg, self._chat_on_screen,
                                      lambda: self._chat_failed("the chat service does not answer any more"),
                                      self._load_remote, lambda code, text: self.backend._detail(code, text))
        p.on_send, p.on_stop, p.on_new, p.on_open, p.on_answer = f.send, f.stop, f.new, f.open, f.answer
        p.on_upgrade, p.on_again = self._see_plans, self._chat_again
        self.chat_embed.set_margin_top(self.px(14))
        col.pack_start(self.chat_embed, True, True, 0)

    # ---- the phone: a button in the title row that shows the code to scan and the address
    def _phone_button(self):
        t = REMOTE_TEXT
        button = _cls(Gtk.MenuButton(), "secondary", "phone-button")
        face = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(7))
        face.pack_start(make_icon("phone", self.px(15)), False, False, 0)
        face.pack_start(mk_label(t["phone"]), False, False, 0)
        button.add(face)
        button.set_valign(Gtk.Align.CENTER)
        button.set_no_show_all(True)                            # shown once the license is known to have it
        face.show_all()
        pop = _cls(Gtk.Popover(), "phone-pop")
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(12))
        for side in ("top", "bottom", "start", "end"):
            getattr(body, "set_margin_" + side)(self.px(18))
        body.pack_start(mk_label(t["phone_title"], "phone-title"), False, False, 0)
        self.phone_note = mk_label(t["phone_off"], "soft", "warn", wrap=True, chars=52)
        self.phone_note.set_no_show_all(True)
        body.pack_start(self.phone_note, False, False, 0)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(18))
        self.phone_code = Gtk.DrawingArea()
        self.phone_code.set_size_request(self.px(QR_SIZE), self.px(QR_SIZE))
        self.phone_code.set_valign(Gtk.Align.START)
        self.phone_code.connect("draw", self._draw_phone_code)
        row.pack_start(self.phone_code, False, False, 0)
        steps = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(12))
        steps.set_valign(Gtk.Align.CENTER)
        for n, text in enumerate((t["phone_step_1"], t["phone_step_2"], t["phone_step_3"]), 1):
            step = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            number = mk_label(str(n), "phone-step-n", xalign=0.5)
            number.set_valign(Gtk.Align.START)
            step.pack_start(number, False, False, 0)
            step.pack_start(mk_label(text, "phone-step", wrap=True, chars=26), False, False, 0)
            steps.pack_start(step, False, False, 0)
        row.pack_start(steps, True, True, 0)
        body.pack_start(row, False, False, 0)
        body.pack_start(mk_label(t["phone_link"], "phone-small"), False, False, 0)
        link = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        shown = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL), "phone-link")
        self.phone_address = mk_label("", "mono", selectable=True)
        self.phone_address.set_line_wrap(True)                  # a long address breaks; it is never cut
        self.phone_address.set_line_wrap_mode(Pango.WrapMode.CHAR)
        self.phone_address.set_max_width_chars(48)
        shown.pack_start(self.phone_address, True, True, 0)
        link.pack_start(shown, True, True, 0)
        self.phone_copy = self.button(t["phone_copy"], "secondary", self._copy_phone_link, write=False)
        link.pack_start(self.phone_copy, False, False, 0)
        body.pack_start(link, False, False, 0)
        body.pack_start(mk_label(t["about"], "phone-small", wrap=True, chars=52), False, False, 0)
        pop.add(body)
        body.show_all()
        pop.connect("show", lambda _p: self._fill_phone())
        button.set_popover(pop)
        self._phone_url, self._phone_grid, self._phone_copied = "", None, None
        return button

    def _fill_phone(self):
        """The pop-up opens: the address of the website's page, as words and as a code."""
        url = remote_page(((self.snap or {}).get("endpoints")))
        if url != self._phone_url:
            self._phone_url, self._phone_grid = url, qr_matrix(url)
        self.phone_address.set_text(url)
        self.phone_address.set_tooltip_text(url)
        self.phone_code.set_visible(self._phone_grid is not None)
        self.phone_code.queue_draw()

    def _draw_phone_code(self, widget, cr):
        grid = self._phone_grid
        if not grid:
            return False
        side = min(widget.get_allocated_width(), widget.get_allocated_height())
        cells = len(grid) + 2 * QR_EDGE
        unit = max(1, side // cells)                    # whole pixels: sharp edges for the camera
        used = unit * cells
        off = (side - used) // 2
        cr.set_source_rgb(1, 1, 1)
        r = unit * 1.5
        cr.new_sub_path()
        cr.arc(off + used - r, off + r, r, -math.pi / 2, 0)
        cr.arc(off + used - r, off + used - r, r, 0, math.pi / 2)
        cr.arc(off + r, off + used - r, r, math.pi / 2, math.pi)
        cr.arc(off + r, off + r, r, math.pi, 1.5 * math.pi)
        cr.close_path()
        cr.fill()
        cr.set_source_rgb(0, 0, 0)
        for y, line in enumerate(grid):
            for x, on in enumerate(line):
                if on:
                    cr.rectangle(off + (x + QR_EDGE) * unit, off + (y + QR_EDGE) * unit, unit, unit)
        cr.fill()
        return False

    def _copy_phone_link(self):
        """Put the address of the website's page on the clipboard. Nothing is started."""
        if not self._phone_url:
            return
        try:
            clip = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            clip.set_text(self._phone_url, -1)
            clip.store()
        except Exception as exc:  # noqa: BLE001 - the address stays on screen to be typed
            self.backend._detail("remote", "copying the address: " + _exc_text(exc))
            return
        self.phone_copy.set_label(REMOTE_TEXT["phone_copied"])
        if self._phone_copied is not None:
            GLib.source_remove(self._phone_copied)

        def back():
            self._phone_copied = None
            self.phone_copy.set_label(REMOTE_TEXT["phone_copy"])
            return False
        self._phone_copied = GLib.timeout_add(2000, back)

    def _open_remote(self):
        """The Remote control page is on screen: read the state of remote control now, and again
        every few seconds for as long as the page stays on screen ("connecting" becomes
        "connected")."""
        self._chat_shown()
        self._load_remote()
        if self._remote_timer is None:
            self._remote_timer = GLib.timeout_add_seconds(REMOTE_REFRESH_SECONDS, self._remote_tick)

    def _remote_tick(self):
        if self.page != "remote":
            self._remote_timer = None
            return False
        self._load_remote()
        return True

    def _load_remote(self):
        if self._remote_busy or self._remote_asking:
            return
        self._remote_asking = True
        remote = self.remote
        self.run_bg(remote.status, self._on_remote_status)

    def _on_remote_status(self, ok, value):
        self._remote_asking = False
        if self._remote_busy:
            return                                  # a change is on its way: its answer is shown
        self._show_remote(value if ok else None)

    def _show_remote(self, status, said=None):
        rv = remote_view(status)
        locked = rv["locked"]
        self._remote_locked = locked
        self._remote_sync = True
        try:
            self.remote_switch.set_sensitive(rv["available"])
            self.remote_switch.set_active(rv["on"])
            self.remote_switch.set_state(rv["on"])
        finally:
            self._remote_sync = False
        # A license without remote control: the switch stays switched off, and the tag, the one line
        # and the button to the plans say what it needs.
        self.remote_tag.set_visible(rv["tag"])
        self.remote_upgrade.set_visible(rv["upgrade"])
        # the phone: for a license that has remote control; with it switched off the pop-up says so
        self.remote_phone.set_visible(not locked and rv["available"])
        self.phone_note.set_visible(not rv["on"])
        if getattr(self, "_phone_wanted", False):       # asked for from the desktop widget
            self._phone_wanted = False
            if not locked and rv["available"]:
                GLib.idle_add(lambda: (self.remote_phone.set_active(True), False)[1])
        if locked:
            said = None                         # a locked license keeps the paid-info line, not a transient message
        kind, text = said or (rv["kind"], rv["text"])
        self.remote_status.set(kind, text)
        self._chat_follow(rv)

    def _see_plans(self):
        """The button of a license without remote control: the License page, at the plans."""
        self.show_page(REMOTE_PLANS_PAGE)

    def _on_remote_switch(self, _switch, wanted):
        """The person moved the switch: ask the library, and show what it answered."""
        if self._remote_sync:
            return False
        if self._remote_busy:
            return True
        self._remote_busy = True
        wanted = bool(wanted)
        self.remote_switch.set_sensitive(False)
        self.remote_status.set("busy", REMOTE_TEXT["busy_on" if wanted else "busy_off"])
        remote = self.remote

        def work():
            answer = remote.set_on(wanted)
            return answer, remote.status()

        def done(ok, value):
            self._remote_busy = False
            answer, status = value if ok else (None, None)
            self._show_remote(status, remote_set_view(answer, wanted) if status is not None else None)
        self.run_bg(work, done)
        return True                                 # the switch moves when the answer is there

    # ---- the chat of the Remote control page (ChatPanel draws it, ChatFlow runs it)
    def _chat_shown(self):
        """The page came on screen: go on with the chat that is open. A chat that could not be
        shown is tried again."""
        if self._chat_mode in ("", "failed"):
            self._chat_mode = ""
            self.chat_panel.show_note(CHAT_TEXT["opening"], busy=True)
        self.chat_flow.resume()

    def _chat_on_screen(self):
        return self.page == "remote" and self._chat_mode == "chat"

    def _chat_follow(self, rv):
        """The state of remote control was read: show the chat this license has. Without remote
        control that is the example, and no service runs."""
        if self._chat_mode == "closed":
            return
        if rv["locked"]:
            self._chat_mode = "example"
            self.chat_flow.end()
            self._stop_chat_server()
            self.chat_panel.show_example(rv)
            return
        if not rv["available"]:
            if self._chat_mode == "":               # nothing is known yet; a chat that is open stays
                self.chat_panel.show_note(REMOTE_TEXT["embed_fail"])
            return
        self.chat_panel.set_link("" if not rv["on"] else ("connected" if rv["kind"] == "good" else "on"))
        if self._chat_mode == "chat":
            self.chat_flow.refresh()
        elif self._chat_mode in ("", "example") and self.page == "remote":
            self._start_chat()

    def _start_chat(self):
        if self.demo:
            self._chat_mode = "chat"
            self.chat_flow.begin(DemoChat())        # the stand-in: no process
            return
        self._chat_mode = "starting"
        self.chat_panel.show_note(CHAT_TEXT["opening"], busy=True)
        run = self._chat_run
        self.run_bg(lambda: self._spawn_chat_server(run), lambda ok, value: self._on_chat_server(ok, value, run))

    def _chat_again(self):
        """The button "Try again": the license is asked first, as always."""
        self._chat_mode = ""
        self.chat_panel.show_note(CHAT_TEXT["opening"], busy=True)
        self._load_remote()

    def _chat_failed(self, detail):
        """The chat cannot be shown: one plain line and a way to try again. The detail goes to
        the root-only log."""
        self._chat_mode = "failed"
        self.chat_flow.end()
        self._stop_chat_server()
        self.chat_panel.show_note(REMOTE_TEXT["embed_fail"], again=True)
        self.backend._detail("chat", detail)

    def _spawn_chat_server(self, run):
        """Start the chat service with no browser-launch flag (so no browser window opens) and return
        the local address it prints. Runs off the GTK thread (it waits on the service's first line).
        *run* is the number of this start: when the chat was ended meanwhile, so is this process."""
        cmd = chat_server_command()
        if cmd is None:
            raise OSError("the chat program is not on this computer")
        # The service is a Python program: into a pipe it would keep its first line in a buffer and
        # the address would never arrive (seen on a real boot: an empty frame). Unbuffered output
        # sends the line at once.
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True,
                                text=True, env=env)
        with self._chat_lock:
            late = run != self._chat_run
            if not late:
                self._chat_proc = proc
        if late:
            self._end_process(proc)
            raise OSError("the chat was closed while it was starting")
        url = None
        deadline = time.monotonic() + CHAT_URL_WAIT
        while time.monotonic() < deadline:
            # wait for a line no longer than the time that is left: a service that prints nothing
            # must end in the plain line, not in a wait without end
            try:
                import select
                ready, _w, _x = select.select([proc.stdout], [], [], max(0.0, deadline - time.monotonic()))
            except (OSError, ValueError, TypeError):
                ready = [proc.stdout]
            if not ready:
                break
            line = proc.stdout.readline() if proc.stdout is not None else ""
            if not line:
                break
            url = parse_chat_url(line)
            if url:
                break
        if not url:
            raise OSError("the chat service did not print its address")
        return url

    def _on_chat_server(self, ok, value, run):
        """Back on the GTK thread: open the chat, or show the plain line."""
        if run != self._chat_run:
            return                                  # ended meanwhile, and its process with it
        try:
            client = ChatClient(value) if ok else None
        except (ChatError, ValueError):
            client = None
        if client is None:
            self._chat_failed("the chat service did not start: "
                              + (_exc_text(value) if not ok else "no usable address"))
            return
        self._chat_mode = "chat"
        self.chat_flow.begin(client)

    def _stop_chat_server(self):
        """End the chat service (the window is closing, the license no longer has it, or the start
        failed). Guarded: the window closing must never raise."""
        with self._chat_lock:
            self._chat_run += 1
            proc, self._chat_proc = self._chat_proc, None
        if proc is not None:
            self._end_process(proc)

    def _close_chat(self):
        """The window is gone: nothing is read any more and the service ends."""
        self._chat_mode = "closed"
        self.chat_flow.end()
        self._stop_chat_server()

    @staticmethod
    def _end_process(proc):
        """Ask first (SIGINT): the service then finishes its own way and gives the connection to
        the website back to the program that keeps it without a window. Only a service that does
        not listen is ended hard."""
        try:
            for ask in (lambda: proc.send_signal(signal.SIGINT), proc.terminate):
                ask()
                try:
                    proc.wait(timeout=2)
                    return
                except subprocess.TimeoutExpired:
                    pass
            proc.kill()
        except Exception:  # noqa: BLE001
            pass

    def _on_rating(self, button, n):
        if getattr(self, "_rating_sync", False):
            return
        self._rating_sync = True
        if button.get_active():
            self.fb_rating = n
            for i, b in enumerate(self.fb_stars, 1):
                b.set_active(i == n)
        elif self.fb_rating == n:
            self.fb_rating = None
        self._rating_sync = False

    def _on_diag(self, button, level):
        if self._syncing or not button.get_active():
            return
        self._save({"diagnostics": level}, self.diag_status)

    def _render_privacy(self):
        dv = diagnostics_view(self.snap)
        self.diag_radios[dv["level"]].set_active(True)
        self.diag_lock.set_text(dv["lock_text"])
        self.diag_lock.set_visible(bool(dv["lock_text"]))
        self.diag_viol.set_text(dv["violations"])
        self.train_check.set_active(training_view(self.snap)["on"])

    def _send_feedback(self):
        buf = self.fb_text.get_buffer()
        text = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False).strip()
        if not text:
            self.fb_status.set("error", "Write a few words first.")
            return
        args = {"text": text[:4000], "category": self.fb_cat.value or "general", "rating": self.fb_rating,
                "include_diagnostics": bool(self.fb_attach.get_active()),
                "contact": self.fb_contact.get_text().strip()[:200]}

        def done(value):
            kind, said = feedback_view(value)
            if kind != "good":
                self.fb_status.set(kind, said)          # the text stays in the box, to send again
                return
            buf.set_text("")
            self.fb_contact.set_text("")
            self.fb_attach.set_active(False)
            for b in self.fb_stars:
                b.set_active(False)
            self.fb_rating = None
            self.fb_status.set(kind, said)
        self.op("feedback.send", args, status=self.fb_status, busy="Sending", done=done, refresh=False)

    # ------------------------------------------------------------------ Cover page
    # The page shows the state of the cover and explains it. It never starts anything: a
    # command is shown and can be copied to the clipboard, nothing more. What it shows comes
    # from cover_view(); the functions below only draw that, with the drawing parts of the
    # Emergency protocols page.
    def _build_cover(self, col):
        view = cover_view(self._cover_read())
        self.page_head(col, view["head"]["title"], view["head"]["desc"])
        self.cover_state_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.cover_state_box.set_margin_top(self.px(18))
        col.pack_start(self.cover_state_box, False, False, 0)
        self.cover_slot = Slot(self.cover_state_box)
        for key in ("does", "means", "commands"):
            part = view[key]
            self.section(col, part["section"])
            card = self.card(col)
            for n, item in enumerate(part["rows"]):
                self._proto_wide_row(card, item, first=not n)
        self._render_cover()

    def _cover_read(self):
        return read_cover_indicator(forced=self._cover_forced)

    def _render_cover(self):
        banner = cover_view(self._cover_read())["banner"]
        self.cover_slot.update(self.sig("cover", banner), lambda box: self._proto_banner(box, banner))

    def _open_cover(self):
        """The Cover page is on screen: read the switch's file now, and again every five
        seconds for as long as the page stays on screen."""
        self._render_cover()
        if self._cover_timer is None:
            self._cover_timer = GLib.timeout_add_seconds(COVER_REFRESH_SECONDS, self._cover_tick)

    def _cover_tick(self):
        if self.page != "cover":
            self._cover_timer = None
            return False
        self._render_cover()
        return True

    # ------------------------------------------------------------------ Emergency protocols page
    # The page explains the two protocols and shows the state. It never starts one: a command
    # is shown and can be copied to the clipboard, nothing more. What it shows comes from
    # protocols_view(); the functions below only draw that.
    def _build_protocols(self, col):
        view = protocols_view(_protocol_state())
        self.page_head(col, view["head"]["title"], view["head"]["desc"])

        # The state banner is live: _render_protocols() (called from render()) builds it again
        # whenever a lockdown is started or lifted while this window is open.
        self.proto_state_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.proto_state_box.set_margin_top(self.px(18))
        col.pack_start(self.proto_state_box, False, False, 0)
        self.proto_slot = Slot(self.proto_state_box)

        # The two cards stand side by side, or one above the other in a narrow window.
        self.section(col, view["section"])
        # The box asks for no more width than one card needs (set in _proto_on_width), so the
        # two cards side by side never make the window wider than it was asked to be.
        self.proto_cards_box = Clamp(self.px(300))
        self.proto_card_widgets = []
        col.pack_start(self.proto_cards_box, False, False, 0)
        self.proto_cards_slot = Slot(self.proto_cards_box)
        self._proto_side = protocol_cards_side_by_side(col.maxw, self.s)
        col.connect("size-allocate", self._proto_on_width)

        rec = view["recovery"]
        self.proto_recovery_section = self.section(col, rec["section"])
        c = self.card(col)
        for n, item in enumerate(rec["rows"]):
            self._proto_wide_row(c, item, first=not n)

        good = view["good"]
        self.section(col, good["section"])
        c = self.card(col)
        for n, item in enumerate(good["rows"]):
            self._proto_wide_row(c, item, first=not n)
        limits = mk_label(good["limits_heading"], "value", "bold", wrap=True, chars=70)
        limits.set_margin_top(self.px(18))
        limits.set_margin_bottom(self.px(8))
        col.pack_start(limits, False, False, 0)
        c = self.card(col)
        for n, item in enumerate(good["limits"]):
            self._proto_wide_row(c, item, first=not n)
        self._render_protocols()

    def _render_protocols(self):
        state = _protocol_state()
        side = self._proto_side
        self.proto_slot.update(self.sig("protocols", state),
                               lambda box: self._proto_banner(box, protocols_view(state)["banner"]))
        self.proto_cards_slot.update(self.sig("proto-cards", side),
                                     lambda box: self._proto_cards(box, protocols_view(state)["cards"], side))

    def _proto_on_width(self, _widget, alloc):
        one = max([c.get_preferred_width()[0] for c in self.proto_card_widgets] or [0])
        if one and self.proto_cards_box.maxw != one:
            self.proto_cards_box.maxw = one
            GLib.idle_add(lambda: (self.proto_cards_box.queue_resize(), False)[1])
        side = protocol_cards_side_by_side(alloc.width, self.s, 2 * one + self.px(14))
        if side != self._proto_side:
            self._proto_side = side
            GLib.idle_add(lambda: (self._render_protocols(), False)[1])     # never inside the allocation

    def _proto_show_recovery(self):
        """Scroll the page so that the recovery section starts at the top of what is seen."""
        def go():
            try:
                sw, outer = self.scrollers["protocols"]
                adj = sw.get_vadjustment()
                pos = self.proto_recovery_section.translate_coordinates(outer, 0, 0)
                if pos is not None:
                    most = max(0, adj.get_upper() - adj.get_page_size())
                    adj.set_value(max(0, min(pos[1] - self.px(14), most)))
            except Exception:
                pass
            return False
        GLib.timeout_add(60, go)

    def _proto_tile(self, icon, fallback, kind, size, icon_size, small=False):
        """An icon on a square in the colour of its state."""
        tile = _cls(Gtk.Box(), "proto-tile", kind, "small" if small else None)
        tile.set_size_request(self.px(size), self.px(size))
        tile.set_valign(Gtk.Align.START)
        tile.set_halign(Gtk.Align.START)
        tile.set_center_widget(make_icon(icon_or(icon, fallback), self.px(icon_size)))
        return tile

    def _proto_banner(self, box, b):
        kind = b["kind"]
        ban = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(14)), "proto-banner", kind)
        ban.pack_start(self._proto_tile(b["icon"], b["fallback"], kind, 44, 22), False, False, 0)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(3))
        body.set_hexpand(True)
        body.set_valign(Gtk.Align.CENTER)
        body.pack_start(mk_label(b["title"], "proto-title", kind, wrap=True, chars=40), False, False, 0)
        body.pack_start(mk_label(b["text"], "proto-text", wrap=True, chars=70), False, False, 0)
        if b["command"]:
            cap = mk_label(b["caption"], "soft", wrap=True, chars=70)
            cap.set_margin_top(self.px(8))
            body.pack_start(cap, False, False, 0)
            chip = self.command_chip(b["command"])
            chip.set_margin_top(self.px(3))
            body.pack_start(chip, False, False, 0)
        if b["note"]:
            # When the sentence above does not hold: said in the banner itself.
            note = mk_label(b["note"], "soft", wrap=True, chars=70)
            note.set_margin_top(self.px(6))
            body.pack_start(note, False, False, 0)
        if b["link"]:
            link = _cls(self.button(b["link"], "link", self._proto_show_recovery, write=False), "proto-link")
            link.set_halign(Gtk.Align.START)
            link.set_margin_top(self.px(4))
            body.pack_start(link, False, False, 0)
        ban.pack_start(body, True, True, 0)
        box.pack_start(ban, False, False, 0)

    def _proto_cards(self, box, cards, side):
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL if side else Gtk.Orientation.VERTICAL,
                      spacing=self.px(14))
        groups = None
        if side:
            # Equally wide, and each block starts on the same line in both cards.
            row.set_homogeneous(True)
            groups = {name: Gtk.SizeGroup(mode=Gtk.SizeGroupMode.VERTICAL)
                      for name in ("head", "off", "stays", "start")}
        self.proto_card_widgets = [self._proto_card(c, groups, side) for c in cards]
        for card in self.proto_card_widgets:
            row.pack_start(card, True, True, 0)
        box.pack_start(row, False, False, 0)

    def _proto_card(self, c, groups, side):
        chars = 30 if side else 70
        card = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "card", "proto",
                    "danger" if c["danger"] else None)

        def block(name, spacing):
            if name != "head":
                self.hair(card)
            b = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(spacing)), "pad")
            if groups and name in groups:
                groups[name].add_widget(b)
            if name != "head":
                title = mk_label(c["blocks"][name].upper(), "proto-block")
                title.set_margin_bottom(self.px(max(0, 8 - spacing)))
                b.pack_start(title, False, False, 0)
            card.pack_start(b, False, False, 0)
            return b

        head = block("head", 8)
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(11))
        line.pack_start(self._proto_tile(c["icon"], c["fallback"], c["kind"], 36, 18, small=True), False, False, 0)
        name = mk_label(c["title"], "plan-name")
        name.set_hexpand(True)
        line.pack_start(name, True, True, 0)
        line.pack_end(self.chip(c["tag"], c["tag_kind"]), False, False, 0)
        head.pack_start(line, False, False, 0)
        head.pack_start(mk_label(c["promise"], "soft", wrap=True, chars=34 if side else 70), False, False, 0)

        for key in ("off", "stays"):
            rows = block(key, 10)
            for item in c[key]:
                if item.get("strip"):
                    self._proto_strip_row(rows, item, chars)
                else:
                    self._proto_icon_row(rows, item["icon"], item["title"], item["text"], item["fallback"],
                                         item.get("kind"), chars)

        start = block("start", 0)
        self.steps(start, [(st["text"], self.command_chip(st["command"])) if st["command"] else st["text"]
                           for st in c["steps"]], chars=chars)
        cap = mk_label(c["plan_caption"], "soft", wrap=True, chars=chars)
        cap.set_margin_top(self.px(12))
        cap.set_margin_bottom(self.px(6))
        start.pack_start(cap, False, False, 0)
        start.pack_start(self.command_chip(c["plan_command"]), False, False, 0)

        undo = block("undo", 0)
        u = c["undo"]
        cap = mk_label(u["caption"], "soft", wrap=True, chars=chars)
        cap.set_margin_bottom(self.px(6))
        undo.pack_start(cap, False, False, 0)
        undo.pack_start(self.command_chip(u["command"]), False, False, 0)
        for n, text in enumerate(u["lines"]):
            lab = mk_label(text, "soft", wrap=True, chars=chars)
            lab.set_margin_top(self.px(8 if not n else 4))
            undo.pack_start(lab, False, False, 0)
        if u["link"]:
            link = _cls(self.button(u["link"], "link", self._proto_show_recovery, write=False), "proto-link")
            link.set_halign(Gtk.Align.START)
            link.set_margin_top(self.px(6))
            undo.pack_start(link, False, False, 0)
        return card

    def _proto_icon_row(self, parent, icon, title, text, fallback="dot", kind=None, chars=30):
        r = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
        ic = _cls(make_icon(icon_or(icon, fallback), self.px(16)), "warn" if kind == "warn" else "soft")
        ic.set_valign(Gtk.Align.START)
        ic.set_margin_top(self.px(2))
        r.pack_start(ic, False, False, 0)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(1))
        body.set_hexpand(True)
        body.pack_start(mk_label(title, "proto-row-title", wrap=True, chars=chars), False, False, 0)
        if text:
            lab = mk_label(text, "soft", wrap=True, chars=chars)
            lab.set_hexpand(True)
            body.pack_start(lab, False, False, 0)
        r.pack_start(body, True, True, 0)
        parent.pack_start(r, False, False, 0)
        return r, body

    def icon_row(self, parent, icon, title, text, fallback="dot", kind=None, chars=30):
        """A small icon, a title and a sentence under it."""
        return self._proto_icon_row(parent, icon, title, text, fallback, kind, chars)[0]

    def _proto_strip_row(self, parent, item, chars):
        """Several icons in a line, then a title and a sentence: everything lockdown switches off."""
        r = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(4))
        strip = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(8))
        strip.set_halign(Gtk.Align.START)
        for one in item["strip"]:
            strip.pack_start(_cls(make_icon(icon_or(one["icon"], one["fallback"]), self.px(16)), "soft"),
                             False, False, 0)
        r.pack_start(strip, False, False, 0)
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(1))
        body.set_margin_start(self.px(16) + self.px(10))            # in line with the other rows' texts
        body.pack_start(mk_label(item["title"], "proto-row-title", wrap=True, chars=chars), False, False, 0)
        body.pack_start(mk_label(item["text"], "soft", wrap=True, chars=chars), False, False, 0)
        r.pack_start(body, False, False, 0)
        parent.pack_start(r, False, False, 0)
        return r

    def _proto_wide_row(self, card, item, first=False):
        """A row of a card as wide as the page: icon, title, sentence, and what belongs under it."""
        if not first:
            self.hair(card)
        wrap = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL), "row")
        _r, body = self._proto_icon_row(wrap, item["icon"], item["title"], item["text"], item["fallback"],
                                        item.get("kind"), chars=70)
        if item.get("command"):
            chip = self.command_chip(item["command"])
            chip.set_margin_top(self.px(6))
            chip.set_margin_bottom(self.px(3))
            body.pack_start(chip, False, False, 0)
        if item.get("steps"):
            box = self.steps(body, [(st["text"], self.command_chip(st["command"])) if st["command"] else
                                    (st["text"], self.command_chip(st["word"], copy=False)) if st["word"] else
                                    st["text"] for st in item["steps"]], chars=66)
            box.set_margin_top(self.px(9))
        if item.get("note"):
            note = mk_label(item["note"], "soft", wrap=True, chars=70)
            note.set_margin_top(self.px(10))
            note.set_margin_bottom(self.px(3))
            body.pack_start(note, False, False, 0)
        card.pack_start(wrap, False, False, 0)
        return wrap

    def steps(self, parent, items, chars=30):
        """Numbered steps; an item is a sentence, or a sentence and what stands under it."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(10))
        for n, item in enumerate(items, 1):
            text, under = item if isinstance(item, (tuple, list)) else (item, None)
            line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10))
            num = mk_label(str(n), "step-num", xalign=0.5)
            num.set_size_request(self.px(20), self.px(20))
            num.set_valign(Gtk.Align.START)
            num.set_halign(Gtk.Align.START)
            line.pack_start(num, False, False, 0)
            body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(6))
            body.set_hexpand(True)
            body.pack_start(mk_label(text, "proto-text", wrap=True, chars=chars), False, False, 0)
            if under is not None:
                under.set_halign(Gtk.Align.START)
                body.pack_start(under, False, False, 0)
            line.pack_start(body, True, True, 0)
            box.pack_start(line, False, False, 0)
        parent.pack_start(box, False, False, 0)
        return box

    def command_chip(self, command, copy=True):
        """A command in its own box, as it is typed, with a button that copies it. The button
        works without the settings service (which is not running while doomsday is armed)."""
        chip = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(10)), "cmd",
                    None if copy else "plain")
        chip.set_halign(Gtk.Align.START)
        chip.pack_start(mk_label(command, "mono", "title", selectable=True), False, False, 0)
        if copy:
            chip.pack_start(self._proto_copy_button(command), False, False, 0)
        return chip

    def _proto_copy_button(self, command):
        said = PROTOCOL_TEXT
        size = self.px(14)
        state = {"done": False, "alive": True, "timer": 0}
        b = _cls(Gtk.Button(), "copy")
        b.set_valign(Gtk.Align.CENTER)
        b.set_tooltip_text(COVER_TEXT["copy_tooltip"] if command in COVER_COMMANDS.values()
                           else said["copy_tooltip"])
        inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(5))
        ic = Gtk.DrawingArea()
        ic.set_size_request(size, size)
        ic.set_valign(Gtk.Align.CENTER)

        def on_draw(widget, cr):
            c = widget.get_style_context().get_color(widget.get_state_flags())
            name = icon_or("check", "dot") if state["done"] else icon_or("copy", "dot")
            draw_icon(cr, name, size, (c.red, c.green, c.blue, c.alpha))
            return False
        ic.connect("draw", on_draw)
        lab = mk_label(said["copy_button"])
        inner.pack_start(ic, False, False, 0)
        inner.pack_start(lab, False, False, 0)
        b.add(inner)

        def back():
            state["timer"] = 0
            if state["alive"]:              # the button may be gone: the page was built again
                state["done"] = False
                lab.set_text(said["copy_button"])
                ic.queue_draw()
            return False

        def clicked(_b):
            if not self._copy_command(command):
                return
            state["done"] = True
            lab.set_text(said["copy_button_done"])
            ic.queue_draw()
            if state["timer"]:
                GLib.source_remove(state["timer"])
            state["timer"] = GLib.timeout_add(2000, back)
        b.connect("clicked", clicked)
        b.connect("destroy", lambda _b: state.update(alive=False))
        return b

    def _proto_clipboard(self):
        return Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)

    def _copy_command(self, command):
        """Put one of the page's commands on the clipboard. Nothing else is accepted, and
        nothing is ever started."""
        if not isinstance(command, str) or command not in COPY_COMMANDS:
            return False
        try:
            clip = self._proto_clipboard()
            clip.set_text(command, -1)
            clip.store()
        except Exception:
            return False
        if self.demo:
            print(f"COPY {command}", flush=True)
        return True

    # ------------------------------------------------------------------ Date and time page
    def _build_time(self, col):
        """The clock's time zone. It does not depend on the settings service, so it also works
        when that service cannot be reached."""
        s = self.s
        self.page_head(col, "Date and time", TIME_PAGE_DESC)
        card = self.card(col)
        card.set_margin_top(self.px(22))
        self.time_rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        card.pack_start(self.time_rows, False, False, 0)
        self.time_slot = Slot(self.time_rows)
        self.section(col, "Change the time zone")
        self.zone_entry = Gtk.Entry()
        self.zone_entry.set_placeholder_text(TIME_SEARCH_HINT)
        self.zone_entry.connect("changed", self._zone_typed)
        col.pack_start(self.zone_entry, False, False, 0)
        sw = _cls(Gtk.ScrolledWindow(), "zone-list")
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sw.set_size_request(-1, self.px(250))
        sw.set_margin_top(self.px(10))
        self.zone_list = Gtk.ListBox()
        self.zone_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.zone_list.set_activate_on_single_click(False)
        self.zone_list.set_filter_func(
            lambda row: zone_matches(row.zone_row, self.zone_entry.get_text()))
        self.zone_list.set_sort_func(self._zone_order)
        self.zone_list.connect("row-selected", lambda *_a: self._zone_button_state())
        self.zone_list.connect("row-activated", lambda *_a: self._use_zone())
        sw.add(self.zone_list)
        col.pack_start(sw, False, False, 0)
        line = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(14))
        line.set_margin_top(self.px(14))
        self.zone_button = self.button(TIME_BUTTON, "primary", self._use_zone, write=False)
        self.zone_button.set_sensitive(False)
        line.pack_start(self.zone_button, False, False, 0)
        self.zone_status = StatusLine(s)
        line.pack_start(self.zone_status.box, True, True, 0)
        col.pack_start(line, False, False, 0)
        self.zone_note = mk_label(TIME_LIVE_NOTE, "soft", wrap=True, chars=60)
        self.zone_note.set_margin_top(self.px(14))
        self.zone_note.set_no_show_all(True)
        col.pack_start(self.zone_note, False, False, 0)
        self._zone_rows = None          # the list, read when the page is first shown
        self._zone_busy = False
        self._zone_chosen = ("", "")    # (zone, the words of the row that was chosen in this window)
        self._zone_demo = "Etc/UTC"     # the stand-in window changes nothing on the computer
        self._time_timer = None

    def _zone_typed(self, _entry):
        self.zone_list.invalidate_sort()
        self.zone_list.invalidate_filter()

    def _zone_order(self, a, b):
        """The best fit for what was typed comes first; rows that fit equally keep their order."""
        text = self.zone_entry.get_text()
        ka, kb = (zone_rank(a.zone_row, text), a.zone_index), (zone_rank(b.zone_row, text), b.zone_index)
        return (ka > kb) - (ka < kb)

    def _zone_now(self):
        return self._zone_demo if self.demo else current_zone()

    def _open_time(self):
        if self._zone_rows is None:
            self._zone_rows = zone_rows(*read_zone_tables())
            for i, r in enumerate(self._zone_rows):
                row = Gtk.ListBoxRow()
                row.zone_row = r
                row.zone_index = i
                row.add(mk_label(r["label"]))
                self.zone_list.add(row)
            self.zone_list.show_all()
            if len(self._zone_rows) < 2:
                self.zone_status.set("warn", TIME_NO_LIST)
            self.zone_note.set_visible(bool(self.demo) or started_without_install())
        if self._time_timer is None:
            self._time_timer = GLib.timeout_add_seconds(10, self._time_tick)
        self._render_time()

    def _time_tick(self):
        if self.page == "time":
            self._render_time()
        return True

    def _render_time(self):
        zone = self._zone_now()
        tv = time_view(zone, self._zone_rows or [])
        if self._zone_chosen[0] == zone:
            tv["zone"] = self._zone_chosen[1]       # the country that was picked here, not another with the same clock

        def build(box):
            self.kv(box, "Time now", tv["now"], first=True)
            self.kv(box, "Time zone", tv["zone"])
        self.time_slot.update(self.sig(tv), build)

    def _zone_button_state(self):
        row = self.zone_list.get_selected_row()
        self.zone_button.set_sensitive(row is not None and not self._zone_busy)

    def _use_zone(self):
        row = self.zone_list.get_selected_row()
        if row is None or self._zone_busy:
            return
        zone, label, rows = row.zone_row["zone"], row.zone_row["label"], self._zone_rows or []
        self._zone_busy = True
        self._zone_button_state()
        self.zone_status.set("busy", TIME_BUSY)

        def work():
            if self.demo:
                self._zone_demo = zone
                return True, ""
            return change_zone(zone, rows)

        def done(ok, value):
            self._zone_busy = False
            self._zone_button_state()
            good, detail = value if ok else (False, _exc_text(value))
            if good:
                try:
                    time.tzset()            # this window's own clock follows the change at once
                except Exception:
                    pass
                self._zone_chosen = (zone, label)
                self.zone_status.set("good", f"The clock now follows {label}.")
            else:
                self.backend._detail("time_zone", detail)
                self.zone_status.set("error", TIME_FAILED)
            self._render_time()
        self.run_bg(work, done)

    def _build_about(self, col):
        self.page_head(col, "About", "This copy of Spectranox Security OS and where to get help.")
        card = self.card(col)
        card.set_margin_top(self.px(22))
        top = _cls(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=self.px(8)), "pad")
        top.set_margin_top(self.px(10))
        top.set_margin_bottom(self.px(8))
        word = asset("wordmark.png")
        if word:
            try:
                img = Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(word, self.px(330), -1, True))
                top.pack_start(img, False, False, 0)
            except Exception:
                top.pack_start(mk_label("SPECTRANOX", "big", xalign=0.5), False, False, 0)
        else:
            top.pack_start(mk_label("SPECTRANOX", "big", xalign=0.5), False, False, 0)
        top.pack_start(mk_label("Spectranox Security OS", "section", xalign=0.5), False, False, 0)
        self.about_version = mk_label("", "soft", xalign=0.5)
        top.pack_start(self.about_version, False, False, 0)
        card.pack_start(top, False, False, 0)
        self.hair(card)
        r = _cls(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(16)), "row")
        r.pack_start(mk_label("Integrity", "title"), False, False, 0)
        self.integrity = StatusLine(self.s)
        self.integrity.label.set_xalign(1.0)
        self.integrity.box.set_halign(Gtk.Align.END)
        r.pack_end(self.integrity.box, True, True, 0)
        card.pack_start(r, False, False, 0)
        self.about_rows = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        card.pack_start(self.about_rows, False, False, 0)
        self.about_slot = Slot(self.about_rows)
        links = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=self.px(18))
        links.set_margin_top(self.px(18))
        links.set_halign(Gtk.Align.CENTER)
        for title, key in (("Documentation", "docs_url"), ("Support", "support_url"), ("Privacy", "privacy_url")):
            links.pack_start(self.button(title, "link", lambda k=key: self.open_url(
                ((self.snap or {}).get("endpoints") or {}).get(k)), write=False), False, False, 0)
        col.pack_start(links, False, False, 0)

    def _render_about(self):
        av = about_view(self.snap, os_release_date())
        self.about_version.set_text(av["version"])

        def build(box):
            if av["released"]:
                self.kv(box, "Released", av["released"])
            self.kv(box, "Device ID", av["device"], mono=True)
            self.kv(box, "Settings app", f"Version {APP_VERSION}")
        self.about_slot.update(self.sig(av["device"], av["released"]), build)

    def _start_integrity(self):
        if self.integrity_started or self.snap is None:
            return
        self.integrity_started = True
        self.integrity.set("busy", "Checking the system files")

        def done(ok, value):
            self.integrity.set(*integrity_view(value if ok else None))
        self.run_bg(self.backend.integrity, done)


def main(argv=None):
    argv = list(sys.argv if argv is None else argv)
    try:
        opts = parse_args(argv[1:])
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        _import_gtk()
    except Exception as exc:  # noqa: BLE001 - the terminal gets plain words, root's log the rest
        if not (opts.demo or os.environ.get("SPECTRANOX_SETTINGS_DEMO")):     # the demo touches nothing
            keep_detail(load_module("spectranox_guard"), "no_window", _exc_text(exc))
        tell_terminal(MSG_TERMINAL_NO_WINDOW)
        return 3
    GLib.set_prgname(PRGNAME)
    GLib.set_application_name("Spectranox Settings")
    gsettings = Gtk.Settings.get_default()
    if gsettings is not None:
        # The built-in theme, whatever the system is set to, so the window always looks the same.
        gsettings.set_property("gtk-theme-name", "Adwaita")
        gsettings.set_property("gtk-application-prefer-dark-theme", True)
    env_demo = os.environ.get("SPECTRANOX_SETTINGS_DEMO") or None
    demo = opts.demo or (env_demo if env_demo in SCENARIOS else None)
    flags = Gio.ApplicationFlags.HANDLES_COMMAND_LINE
    if demo:
        flags |= Gio.ApplicationFlags.NON_UNIQUE
    app = Gtk.Application(application_id=APP_ID, flags=flags)
    state = {"win": None}

    def on_command_line(application, cmdline):
        try:
            o = parse_args(list(cmdline.get_arguments())[1:])
        except SystemExit:
            return 2
        if state["win"] is None:
            d = o.demo or demo
            state["win"] = SettingsWindow(application, o, demo=d)
            if o.quit_after:
                GLib.timeout_add(int(max(0.1, o.quit_after) * 1000), lambda: (application.quit(), False)[1])
        else:
            w = state["win"]
            if o.phone and o.page == "remote" and not o.get_plan:   # from the desktop widget
                w._phone_wanted = True
            if o.get_plan:
                w.open_edition(o.get_plan)
            elif o.page:
                w.show_page(o.page)
            if o.select_tier:
                w.selected_tier = o.select_tier.lower()
                w._tier_pinned = True
                if w.snap is not None:
                    w._render_tiles()
                    w._render_detail()
            w.present()
        return 0
    app.connect("command-line", on_command_line)
    return app.run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
