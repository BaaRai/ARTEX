#!/usr/bin/env python3
"""The screens of the `protocol` command: how they look, on every kind of output.

The command prints the same words in five ways, and every screen is checked in each:

    colour    a terminal that shows colour and Unicode
    no_color  the same terminal with NO_COLOR set: no colour codes
    plain     a file or a pipe (UTF-8): no colour codes
    ascii     an output that is not UTF-8: no colour codes, ASCII frame and symbol characters
    console   the text console (TERM=linux): colour, with ASCII frame and symbol characters

What is checked: the words are the same in all five; nothing is wider than 80 columns, and on a
narrower terminal nothing is wider than that terminal; no screen shows an inner part of the OS
(plain_text_checks); every screen keeps its facts, the words to type and its exit code; and every
screen keeps its layout (LAYOUT: its panels, headings, lists, marks and colours at 80 columns), so
that a screen put back to plain lines fails a check of its own.

The lockdown and doomsday of these tests are the stand-ins of test_spectranox_doomsday (a
pretend machine in a temporary folder): nothing on the computer that runs the tests is changed.

`Screens().capture(mode, columns)` is also what the picture script of the report uses.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import test_spectranox_doomsday as lockdown_tests  # noqa: E402
from plain_text_checks import DetailLog, problems_in  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")
CODE = "4X7K-9QW2-M3TD-8ZPA"
WHEN = re.compile(r"\d{4}-\d\d-\d\d[T ][0-9:.+Z-]+")

# mode: (the output is a terminal, its encoding, the environment)
MODES = {
    "colour": (True, "utf-8", {"TERM": "xterm-256color", "COLORTERM": "truecolor"}),
    "no_color": (True, "utf-8", {"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1"}),
    "plain": (False, "utf-8", {"TERM": "xterm-256color"}),
    "ascii": (False, "ascii", {"TERM": "xterm-256color"}),
    "console": (True, "utf-8", {"TERM": "linux"}),
}

# The screens that show the steps as they are (command lines and files of the OS). They are for
# root who asked for them with --dry-run or -v, are not wrapped (a command line stays in one
# piece) and are not plain words on purpose.
FOR_ROOT = ("lockdown_dry_run_root", "doomsday_dry_run_root", "lockdown_incomplete_steps")


class Output(io.StringIO):
    """An output of one kind: a terminal or not, with an encoding."""

    def __init__(self, tty: bool, encoding: str):
        super().__init__()
        self._tty, self._encoding = tty, encoding

    def isatty(self) -> bool:
        return self._tty

    @property
    def encoding(self):
        return self._encoding


class Keyboard(io.StringIO):
    """What is typed on. *tty*: whether it is a terminal; a list answers one question after the
    other (a terminal that is closed while the command runs)."""

    def __init__(self, tty=True):
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        if isinstance(self._tty, list):
            return self._tty.pop(0) if len(self._tty) > 1 else self._tty[0]
        return self._tty


def flat(text: str) -> str:
    """A screen as one line, without colour codes and frame characters: for looking up a sentence
    that the layout may have wrapped."""
    lines = []
    for line in ANSI.sub("", text).splitlines():
        line = re.sub(r"[─│┌┐└┘━┃┏┓┗┛═║╔╗╚╝]", " ", line)
        if re.match(r"\s{0,2}[|+]", line) and line.rstrip().endswith(("|", "+")):      # the same frames in ASCII
            line = re.sub(r"^\s*[|+][-=]*|[-=]*[|+]\s*$", " ", line)
        lines.append(line)
    return " ".join(" ".join(lines).split())


# The colours of the screens, by the code a terminal with all colours gets.
TONES = {"38;2;255;85;102": "red", "38;2;255;200;87": "amber", "38;2;77;235;158": "green",
         "38;2;29;143;255": "blue", "38;2;158;179;199": "dim", "1": "bold"}
SYMBOLS = "✓✗▲■◆○•→"


def pieces(line: str) -> list:
    """[(text, tone)] of one line of the colour terminal; the tone of plain text is ""."""
    found, tone, at = [], "", 0
    for m in re.finditer(r"\x1b\[([0-9;]*)m", line):
        if m.start() > at:
            found.append((line[at:m.start()], tone))
        at, code = m.end(), m.group(1)
        if code in ("", "0"):
            tone = ""
        else:
            tone = TONES[code[2:] if code.startswith("1;") else code]      # KeyError: a colour nobody chose
    if at < len(line):
        found.append((line[at:], tone))
    return found


def layout(text: str) -> list:
    """What a screen of the colour terminal is built of, without its sentences: one entry for
    each panel (frame, colour, symbol, title, tag, the commands in it), for the frame of the
    recovery code, and for each line that has a symbol or a colour (how far it is indented, and
    each coloured piece of it). A coloured piece longer than 32 characters is a sentence and is
    written as "~"; headings, names, symbols and commands are written as they are."""
    found, lines, i = [], text.splitlines(), 0

    def plain(line):
        return ANSI.sub("", line)

    while i < len(lines):
        parts = pieces(lines[i])
        whole = plain(lines[i])
        if whole[:1] in ("┌", "┏"):
            end = next(j for j in range(i + 1, len(lines)) if plain(lines[j])[:1] in ("└", "┗"))
            tone = parts[0][1]
            title = [(t.strip(), c) for t, c in pieces(lines[i + 1])[1:-1] if t.strip()]
            entry = "panel %s %s | %s" % ("heavy" if whole[0] == "┏" else "light", tone,
                                          " | ".join(t for t, _c in title))
            if any(c != tone for _t, c in title):
                entry += " | (the title is not in the colour of the frame)"
            for row in lines[i + 2:end]:
                entry += "".join(" | blue:" + t for t, c in pieces(row) if c == "blue" and t not in ("│", "┃"))
            found.append(entry)
            i = end + 1
            continue
        if whole.startswith("  ╔"):
            end = next(j for j in range(i + 1, len(lines)) if plain(lines[j]).startswith("  ╚"))
            inside = [c for row in lines[i + 1:end] for t, c in pieces(row) if t.strip() and t.strip() != "║"]
            found.append("code frame %s | %s | the code in %s" % (parts[1][1], parts[2][0].strip(),
                                                                  ",".join(inside) or "no colour"))
            i = end + 1
            continue
        i += 1
        marks = [(c, t.strip()) for t, c in parts if c and t.strip()]
        shown = ["%s:%s" % (c, t if c in ("bold", "blue") or len(t) <= 32 else "~") for c, t in marks]
        first = re.match(r" *([%s]) " % SYMBOLS, whole)
        if first and not any(t.startswith(first.group(1)) for _c, t in marks):
            shown.insert(0, "plain:" + first.group(1))
        if not shown:
            continue
        if len(marks) == 1 and marks[0][0] not in ("bold", "blue") and whole.strip() == marks[0][1] \
                and found and found[-1].endswith(" %s:~" % marks[0][0]):
            continue                   # the next line of a wrapped sentence
        found.append("%d %s" % (len(whole) - len(whole.lstrip(" ")), " ".join(shown)))
    return found


class Screens(lockdown_tests.Base):
    """Every screen of the command, produced on a pretend machine."""

    echo = False                       # the pictures show what the person typed; the tests do not

    def runTest(self):                 # so that the picture script can make one without a test
        pass

    def fresh(self) -> None:
        """A new pretend machine and a newly loaded command."""
        lockdown_tests.Base.setUp(self)
        self.m = self.machine()
        self.D._default_runner = self.m
        old = sys.modules.get("spectranox_doomsday")
        sys.modules["spectranox_doomsday"] = self.D
        self.addCleanup(lambda: sys.modules.pop("spectranox_doomsday", None) if old is None
                        else sys.modules.__setitem__("spectranox_doomsday", old))
        spec = importlib.util.spec_from_file_location("protocol_screens_" + uuid.uuid4().hex[:8],
                                                      LLM_DIR / "spectranox-protocol.py")
        self.cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.cli)
        self.cli._is_root = lambda: True
        self.D.looks_like_target_os = lambda: True
        self.D.in_container = lambda: False
        self.D.generate_recovery_code = lambda: CODE
        real, probe = self.D.Doomsday, self.probe

        class Wired(real):
            def __init__(self, **kw):
                kw.setdefault("probe", probe)
                kw.setdefault("sleep", lambda _s: None)
                super().__init__(**kw)
        self.D.Doomsday = Wired
        self.log = DetailLog(self, self.cli._guard())

    def setUp(self) -> None:
        self.mode, self.columns = "plain", 80
        self.fresh()

    def run_cli(self, *argv, answers=(), keyboard=True):
        """(exit code, what was printed). *answers*: what is typed at each question, in order; a
        function gets the screen so far (to read the recovery code off it); EOFError = Ctrl+D."""
        tty, encoding, env = MODES[self.mode]
        out = Output(tty, encoding)
        left = list(answers)

        def ask(prompt="", hidden=False):
            out.write(prompt)
            answer = left.pop(0)
            if answer is EOFError:
                raise EOFError
            answer = answer(out.getvalue()) if callable(answer) else answer
            # the Enter key of the person (and, for the pictures, what was typed)
            out.write((answer if self.echo and not hidden else "") + "\n")
            return answer

        self.cli.input = ask
        with mock.patch.dict(os.environ, dict(env, COLUMNS=str(self.columns)), clear=False), \
                mock.patch.object(self.cli.getpass, "getpass", lambda prompt="": ask(prompt, hidden=True)), \
                mock.patch.object(sys, "stdin", Keyboard(keyboard)), contextlib.redirect_stdout(out):
            if "NO_COLOR" not in env:
                os.environ.pop("NO_COLOR", None)
            if "COLORTERM" not in env:
                os.environ.pop("COLORTERM", None)
            try:
                rc = self.cli.main(list(argv))
            except SystemExit as exc:
                rc = exc.code
        self.assertEqual(left, [], "every answer was asked for")
        return rc, out.getvalue()

    # ---- what breaks on the pretend machine --------------------------------------------------
    def fail_the_firewall(self):
        self.m.missing = {"iptables", "ip6tables"}
        self.m.fail = lambda argv: 1 if argv[:2] == ["nft", "-f"] else None

    def arm(self, *more):
        rc, _ = self.run_cli("doomsday", "-y", *more)
        self.assertEqual(rc, 0)

    @staticmethod
    def last_four(screen: str) -> str:
        return CODE[-4:]

    # ---- the screens: name -> (exit code, text) -----------------------------------------------
    def s_help(self):
        return self.run_cli("--help")

    def s_status_normal(self):
        return self.run_cli("status")

    def s_lockdown_ask_and_done(self):
        return self.run_cli("lockdown", answers=["y"])

    def s_lockdown_cancelled(self):
        return self.run_cli("lockdown", answers=["n"])

    def s_lockdown_again(self):
        self.run_cli("lockdown", "-y")
        return self.run_cli("lockdown", answers=["yes"])

    def s_status_lockdown(self):
        self.run_cli("lockdown", "-y")
        return self.run_cli("status")

    def s_lockdown_stop_done(self):
        self.run_cli("lockdown", "-y")
        return self.run_cli("lockdown", "stop")

    def s_lockdown_stop_nothing(self):
        return self.run_cli("lockdown", "stop")

    def s_lockdown_incomplete(self):
        self.fail_the_firewall()
        return self.run_cli("lockdown", "-y")

    def s_lockdown_incomplete_steps(self):
        self.fail_the_firewall()
        return self.run_cli("lockdown", "-y", "-v")

    def s_lockdown_dry_run_root(self):
        return self.run_cli("lockdown", "--dry-run")

    def s_lockdown_dry_run_user(self):
        self.cli._is_root = lambda: False
        return self.run_cli("lockdown", "--dry-run")

    def s_status_carried_over(self):
        self.run_cli("lockdown", "-y")
        self.restart(self.m)
        return self.run_cli("status")

    def s_doomsday_ask_code_and_armed(self):
        return self.run_cli("doomsday", answers=["DOOMSDAY", self.last_four])

    def s_doomsday_cancelled(self):
        return self.run_cli("doomsday", answers=["doomsday"])

    def s_doomsday_code_not_typed_back(self):
        return self.run_cli("doomsday", answers=["DOOMSDAY", "0000"])

    def s_doomsday_live_system(self):
        self.D.PROC_CMDLINE.write_text("boot=live components\n", encoding="utf-8")
        self.D.PROC_MOUNTS.write_text("overlay / overlay rw 0 0\n", encoding="utf-8")
        return self.run_cli("doomsday", answers=["DOOMSDAY", self.last_four])

    def s_doomsday_live_system_one_way(self):
        self.D.PROC_CMDLINE.write_text("boot=live components\n", encoding="utf-8")
        self.D.PROC_MOUNTS.write_text("overlay / overlay rw 0 0\n", encoding="utf-8")
        config = dict(self.D.load_config(), recovery=False)
        self.D.load_config = lambda: dict(config)
        return self.run_cli("doomsday", answers=["DOOMSDAY"])

    def s_doomsday_one_way(self):
        config = dict(self.D.load_config(), recovery=False)
        self.D.load_config = lambda: dict(config)
        return self.run_cli("doomsday", answers=["DOOMSDAY"])

    def s_doomsday_not_every_step(self):
        self.fail_the_firewall()
        return self.run_cli("doomsday", "-y")

    def s_doomsday_dry_run_root(self):
        return self.run_cli("doomsday", "--dry-run")

    def s_doomsday_dry_run_user(self):
        self.cli._is_root = lambda: False
        return self.run_cli("doomsday", "--dry-run")

    def s_status_doomsday(self):
        self.arm()
        return self.run_cli("status")

    def s_status_doomsday_live_system(self):
        self.D.PROC_CMDLINE.write_text("boot=live components\n", encoding="utf-8")
        self.D.PROC_MOUNTS.write_text("overlay / overlay rw 0 0\n", encoding="utf-8")
        self.arm()
        return self.run_cli("status")

    def s_status_doomsday_without_details(self):
        self.arm()
        self.D.ARMED_PATH.write_text("", encoding="utf-8")
        return self.run_cli("status")

    def stage(self, name: str):
        self.arm()
        record = json.loads(self.D.ARMED_PATH.read_text(encoding="utf-8"))
        record["stage"] = name
        self.D.ARMED_PATH.write_text(json.dumps(record), encoding="utf-8")
        return self.run_cli("status")

    def s_status_doomsday_arming(self):
        return self.stage("arming")

    def s_status_doomsday_recovery_not_finished(self):
        return self.stage("disarming")

    def s_doomsday_stop_asks_and_done(self):
        self.arm()
        return self.run_cli("doomsday", "stop", answers=[CODE.lower()])

    def s_doomsday_stop_wrong_code(self):
        self.arm()
        return self.run_cli("doomsday", "stop", answers=["WRON-GWRO-NGWR-ONGW"])

    def s_doomsday_stop_not_typed(self):
        self.arm()
        return self.run_cli("doomsday", "stop", answers=[EOFError])

    def s_doomsday_stop_not_armed(self):
        return self.run_cli("doomsday", "stop", "--recovery-pass", CODE)

    def s_doomsday_stop_one_way(self):
        config = dict(self.D.load_config(), recovery=False)
        self.D.load_config = lambda: dict(config)
        self.arm()
        return self.run_cli("doomsday", "stop", "--recovery-pass", CODE)

    def s_refused_not_root(self):
        self.cli._is_root = lambda: False
        return self.run_cli("lockdown", "-y")

    def s_refused_container(self):
        self.D.in_container = lambda: True
        return self.run_cli("doomsday", "-y")

    def s_refused_other_system(self):
        self.D.looks_like_target_os = lambda: False
        return self.run_cli("doomsday", "-y")

    def s_refused_no_terminal(self):
        return self.run_cli("lockdown", keyboard=False)

    def s_refused_doomsday_no_terminal(self):
        return self.run_cli("doomsday", keyboard=False)

    def s_refused_already_armed(self):
        self.arm()
        return self.run_cli("doomsday", "-y")

    def s_refused_lockdown_while_armed(self):
        self.arm()
        return self.run_cli("lockdown", "-y")

    def s_refused_lockdown_stop_while_armed(self):
        self.arm()
        return self.run_cli("lockdown", "stop")

    def s_refused_short_code(self):
        return self.run_cli("doomsday", "-y", "--recovery-pass", "abc")

    def s_refused_unknown_action(self):
        return self.run_cli("lockdown", "pause")

    def s_stopped_by_an_error(self):
        boom = PermissionError(13, "Permission denied", str(self.D.LOCKDOWN_RECORD))
        with mock.patch.object(self.cli, "cmd_status", side_effect=boom):
            return self.run_cli("status")

    # ---- what seldom happens ------------------------------------------------------------------
    @staticmethod
    def forget_the_services(path) -> None:
        """The record no longer says which services ran before."""
        record = json.loads(path.read_text(encoding="utf-8"))
        record["snapshot"].pop("services_active", None)
        path.write_text(json.dumps(record), encoding="utf-8")

    def fail_the_way_back(self):
        self.m.fail = lambda argv: 1 if argv[:3] == ["nft", "delete", "table"] else None

    def s_lockdown_stop_services_not_recorded(self):
        self.run_cli("lockdown", "-y")
        self.forget_the_services(self.D.LOCKDOWN_RECORD)
        return self.run_cli("lockdown", "stop")

    def s_lockdown_stop_not_lifted(self):
        self.run_cli("lockdown", "-y")
        self.fail_the_way_back()
        return self.run_cli("lockdown", "stop")

    def s_doomsday_not_armed(self):
        self.D.Doomsday._save_armed = lambda engine, armed, **kw: False
        return self.run_cli("doomsday", "-y")

    def s_doomsday_driver_files_kept(self):
        real = self.D.shutil.copytree

        def broken(src, dst, **kw):
            if str(src).replace("\\", "/").endswith("kernel/drivers/net"):
                raise OSError(28, "No space left on device")
            return real(src, dst, **kw)
        self.D.shutil.copytree = broken
        try:
            return self.run_cli("doomsday", "-y")
        finally:
            self.D.shutil.copytree = real

    def s_doomsday_built_in_driver(self):
        self.probe["builtin"] = {"builtnic"}
        return self.run_cli("doomsday", "-y")

    def s_doomsday_code_question_closed(self):
        return self.run_cli("doomsday", answers=["DOOMSDAY", EOFError])

    def s_doomsday_stop_services_not_recorded(self):
        self.arm()
        self.forget_the_services(self.D.ARMED_PATH)
        return self.run_cli("doomsday", "stop", "--recovery-pass", CODE)

    def s_doomsday_stop_not_complete(self):
        self.arm()
        self.fail_the_way_back()
        return self.run_cli("doomsday", "stop", "--recovery-pass", CODE)

    def s_refused_terminal_closed_after_the_code(self):
        return self.run_cli("doomsday", answers=["DOOMSDAY"], keyboard=[True, False])

    def s_refused_doomsday_unknown_action(self):
        return self.run_cli("doomsday", "pause")

    def names(self) -> list[str]:
        return [n[2:] for n in Screens.__dict__ if n.startswith("s_")]

    def capture(self, mode: str = "plain", columns: int = 80) -> dict:
        """Every screen in one mode: {name: (exit code, text)}."""
        self.mode, self.columns = mode, columns
        found = {}
        for name in self.names():
            self.fresh()
            found[name] = getattr(self, "s_" + name)()
        return found


# What each screen must still say (looked up in the screen as one line), and its exit code.
# These are the facts, the questions, the words to type and the refusals of the command.
FACTS = {
    "help": (0, ["sudo protocol lockdown stop", "sudo protocol doomsday stop", "--dry-run", "--recovery-pass CODE",
                 "allow a real run on a computer that is not running Spectranox OS, or inside a container"]),
    "status_normal": (0, ["state: normal", "No lockdown, networking is under the usual control."]),
    "lockdown_ask_and_done": (0, ["cut EVERY network and port on this machine (wired and wireless) right now",
                                  "What is switched off",
                                  "All traffic everything in and out is blocked",
                                  "Connections every wired and wireless connection is taken down",
                                  "Radios Wi-Fi, Bluetooth and mobile are blocked",
                                  "Network services the ones that are running are stopped",
                                  "What stays", "your files, and the programs that do not need a network",
                                  "whatever was off before: it is not switched on when the lockdown ends",
                                  "reversible with sudo protocol lockdown stop", "ends with a restart",
                                  "Proceed? [y/N]:", "Lockdown active", "All networks and ports are down.",
                                  "Restore with: sudo protocol lockdown stop"]),
    "lockdown_cancelled": (1, ["Proceed? [y/N]:", "cancelled."]),
    "lockdown_again": (0, ["A lockdown is already in force; it will be applied again.", "Lockdown active"]),
    "status_lockdown": (0, ["state: LOCKDOWN active", "reversible with: sudo protocol lockdown stop"]),
    "lockdown_stop_done": (0, ["Lockdown lifted", "What was on before is on again; what was off stays off.",
                               "Networks of containers, virtual machines and VPNs may need a restart of their own "
                               "service."]),
    "lockdown_stop_nothing": (0, ["No lockdown is in force", "Nothing was changed."]),
    "lockdown_incomplete": (1, ["LOCKDOWN INCOMPLETE", "Do not rely on it:",
                                "failed: No firewall block could be set up: network traffic is NOT blocked at the "
                                "firewall.", "Run it again with -v to see each step."]),
    "lockdown_incomplete_steps": (1, ["LOCKDOWN INCOMPLETE", "failed: ", "nft -f"]),
    "lockdown_dry_run_root": (0, ["dry run: nothing was changed and nothing was run", "(would) nft -f"]),
    "lockdown_dry_run_user": (0, ["dry run: nothing was changed and nothing was run", "A real run would change:",
                                  "- the firewall block for all traffic (", "Run it with sudo to see each step."]),
    "status_carried_over": (0, ["state: a lockdown was in force when this computer was last shut down.",
                                "The start-up clears it by itself; if the network is still off, run: "
                                "sudo protocol lockdown stop"]),
    "doomsday_ask_code_and_armed": (0, [
        "PROTOCOL DOOMSDAY", "This PERMANENTLY cuts this machine off from every network and device:",
        "Network all traffic in and out blocked, every connection down, all radios blocked",
        "network and local-AI services stopped and held off",
        "their files DELETED from disk", "the Spectranox license on this machine is deactivated",
        "keeps it cut off across restarts and will bring down any network card installed later",
        "It is OWNER-RECOVERABLE with a recovery code, shown next. Without the code (or the vendor master code) "
        "there is no supported way back.",
        "Type DOOMSDAY to proceed (anything else cancels):",
        "RECOVERY CODE", CODE, "WRITE THIS DOWN NOW, ON PAPER",
        "It is shown only this once and is not stored anywhere in readable form.",
        "Type the last 4 characters of the code to confirm you have it:",
        "Doomsday armed", "This machine is cut off from all networks and devices.",
        "Recovery code (again): " + CODE, "sudo protocol doomsday stop",
        "Before you restart, read this:",
        "After a restart this computer stops at the activation screen, with no network to pass it and no login.",
        "1. At the boot menu press e, add spectranox-noactivate to the end of the line that starts with 'linux', "
        "and start with Ctrl+X.", "2. Open the Spectranox Root Terminal.",
        "3. Run: sudo protocol doomsday stop (it asks for the recovery code)", "4. Restart once more.",
        "Recovering now, before a restart, needs only step 3."]),
    "doomsday_cancelled": (1, ["Type DOOMSDAY to proceed (anything else cancels):",
                               "cancelled — nothing was changed."]),
    "doomsday_code_not_typed_back": (1, [CODE, "That does not match. cancelled — nothing was changed."]),
    "doomsday_live_system": (0, [
        "This system runs from a live medium WITHOUT persistence: nothing written to it survives a restart. "
        "Doomsday will hold only until this computer restarts.",
        "it cuts this machine off from every network and device:", "Doomsday armed",
        "It is OWNER-RECOVERABLE with a recovery code, shown next. A restart of this live system ends it too.",
        "Recovery code (again): " + CODE,
        "This system runs from a live medium without persistence. A restart starts it fresh, so the lock ends "
        "there and nothing has to be recovered."]),
    "doomsday_live_system_one_way": (0, [
        "Doomsday will hold only until this computer restarts.",
        "Recovery is DISABLED in config: there will be no recovery code. Only a restart of this live system ends "
        "it.", "Type DOOMSDAY to proceed", "Doomsday armed",
        "Armed without a recovery code: networking comes back only with a restart of this live system.",
        "A restart starts it fresh, so the lock ends there and nothing has to be recovered."]),
    "doomsday_one_way": (0, ["Recovery is DISABLED in config: this will be ONE-WAY (reinstall only).",
                             "Type DOOMSDAY to proceed", "Doomsday armed",
                             "Armed ONE-WAY: networking can only be restored by reinstalling the OS.",
                             "Before you restart, read this:",
                             "After a restart this computer stops at the activation screen, with no network to "
                             "pass it and no login. There is no recovery code for a one-way lock: the way back is "
                             "to reinstall the OS."]),
    "doomsday_not_every_step": (1, ["failed: No firewall block could be set up"]),
    "doomsday_dry_run_root": (0, ["PROTOCOL DOOMSDAY", "dry run: nothing was changed and nothing was run",
                                  "(would) nft -f"]),
    "doomsday_dry_run_user": (0, ["dry run: nothing was changed and nothing was run", "A real run would change:",
                                  "- the network driver files on the disk (", "Run it with sudo to see each step."]),
    "status_doomsday": (0, ["state: DOOMSDAY ARMED", "drivers deleted on kernels", "driver backup kept",
                            "recoverable yes — needs the recovery code"]),
    "status_doomsday_live_system": (0, ["state: DOOMSDAY ARMED",
                                        "live system without persistence: this ends with the next restart"]),
    "status_doomsday_without_details": (0, ["state: DOOMSDAY ARMED",
                                            "The details can be read by root only: sudo protocol status"]),
    "status_doomsday_arming": (0, ["state: DOOMSDAY ARMING", "(not finished; the next start completes it)"]),
    "status_doomsday_recovery_not_finished": (0, ["state: DOOMSDAY RECOVERY NOT FINISHED",
                                                  "(run: sudo protocol doomsday stop)"]),
    "doomsday_stop_asks_and_done": (0, [
        "Recovery code:", "Doomsday disarmed",
        "The drivers are restored from the backup, the services are no longer held off, and what was on before is "
        "on again.", "Restart now so every driver loads cleanly: sudo reboot"]),
    "doomsday_stop_wrong_code": (1, ["protocol doomsday stop: Recovery code is wrong; nothing changed."]),
    "doomsday_stop_not_typed": (1, ["Recovery code:", "cancelled — nothing was changed."]),
    "doomsday_stop_not_armed": (1, ["protocol doomsday stop: This machine is not under doomsday lockdown."]),
    "doomsday_stop_one_way": (1, ["protocol doomsday stop: This doomsday lock was armed one-way (no recovery). "
                                  "Networking can only be restored by reinstalling the OS."]),
    "refused_not_root": (2, ["protocol: must be run as root (try: sudo protocol ...)"]),
    "refused_container": (3, ["protocol: this is a container, not a computer.",
                              "A real run here would cut the container's own network. Use --dry-run to see the "
                              "plan, or --force if that is what you want."]),
    "refused_other_system": (3, ["protocol: this computer does not seem to be running Spectranox OS.",
                                 "Refusing to cut this machine's networking for real. Use --dry-run to see the "
                                 "plan, or --force if you are certain you want to run it here."]),
    "refused_no_terminal": (1, ["protocol: refusing to proceed without a terminal; pass -y to confirm.",
                                "cancelled."]),
    "refused_doomsday_no_terminal": (1, ["protocol: refusing to proceed without a terminal; pass -y to confirm.",
                                         "cancelled — nothing was changed."]),
    "refused_already_armed": (0, ["This machine is already under doomsday lockdown. See: protocol status"]),
    "refused_lockdown_while_armed": (0, ["This machine is under doomsday lockdown; `protocol lockdown` adds "
                                         "nothing."]),
    "refused_lockdown_stop_while_armed": (1, ["protocol lockdown stop: This machine is under doomsday lockdown. "
                                              "`lockdown stop` does not lift it; use: sudo protocol doomsday stop"]),
    "refused_short_code": (2, ["protocol doomsday: a recovery code of your own must have at least 12 letters and "
                               "digits. Nothing was changed."]),
    "refused_unknown_action": (2, ["protocol lockdown: unknown action 'pause' (use: stop | status)"]),
    "stopped_by_an_error": (1, ["protocol: something went wrong and the command stopped. Run it again with -v to "
                                "see the steps."]),
    "lockdown_stop_services_not_recorded": (0, [
        "Lockdown lifted", "It was not recorded which services ran before the lockdown, so none was started. Start "
                           "your network service yourself."]),
    "lockdown_stop_not_lifted": (1, ["The lockdown could NOT be lifted completely:",
                                     "failed: The firewall block could not be switched.",
                                     "Run it again with -v to see each step."]),
    "doomsday_not_armed": (1, ["Doomsday was NOT armed:",
                               "The arming record could not be written, so nothing was changed."]),
    "doomsday_driver_files_kept": (0, ["Doomsday armed", "Some driver files were kept because their backup failed; "
                                                         "they are blocked from loading instead."]),
    "doomsday_built_in_driver": (0, ["Doomsday armed", "Built into the kernel, so they cannot be removed: builtnic. "
                                                       "Their interfaces are down and detached and the firewall "
                                                       "blocks their traffic."]),
    "doomsday_code_question_closed": (1, [CODE, "Type the last 4 characters of the code to confirm you have it:",
                                          "cancelled — nothing was changed."]),
    "doomsday_stop_services_not_recorded": (0, ["Doomsday disarmed", "It was not recorded which services ran before, "
                                                                     "so none was started.", "sudo reboot"]),
    "doomsday_stop_not_complete": (1, ["Recovery is NOT complete:",
                                       "Not everything could be put back (see the list). The machine is no longer "
                                       "being locked down; run the same command again to finish.",
                                       "failed: The firewall block could not be switched."]),
    "refused_terminal_closed_after_the_code": (1, [CODE, "protocol: refusing to proceed without a terminal; pass -y "
                                                         "to confirm."]),
    "refused_doomsday_unknown_action": (2, ["protocol doomsday: unknown action 'pause' (use: stop)"]),
}


# What each screen is built of at 80 columns on the colour terminal (see layout()).
# A coloured sentence is "~". The lockdown and the doomsday screens start the same way each time.
LOCKDOWN_ASKS = ["panel light amber | ▲  PROTOCOL LOCKDOWN | REVERSIBLE",
                 "2 bold:What is switched off",
                 "4 red:✗ bold:All traffic", "4 red:✗ bold:Connections", "4 red:✗ bold:Radios",
                 "4 red:✗ bold:Network services",
                 "2 bold:What stays", "4 green:✓", "4 green:✓",
                 "2 bold:How it ends", "4 blue:→ blue:sudo protocol lockdown stop", "4 blue:→"]
DOOMSDAY_DOES = ["2 bold:What it does",
                 "4 red:✗ bold:Network", "4 red:✗ bold:Services", "4 red:✗ bold:Drivers", "4 red:✗ bold:License"]
DOOMSDAY_ASKS = (["panel heavy red | ■  PROTOCOL DOOMSDAY | PERMANENT"] + DOOMSDAY_DOES
                 + ["4 amber:▲ bold:Restarts", "2 bold:The way back", "4 amber:▲ amber:~"])
THE_CODE = ["code frame amber | RECOVERY CODE | the code in green", "2 amber:▲ amber:WRITE THIS DOWN NOW, ON PAPER"]
THE_WAY_BACK = ["2 bold:The way back",
                "4 dim:Recovery code (again): green:" + CODE, "4 dim:Recover with: blue:sudo protocol doomsday stop",
                "2 amber:▲ amber:Before you restart, read this:"]
THE_STEPS = ["4 blue:1. blue:spectranox-noactivate", "4 blue:2.", "4 blue:3. blue:sudo protocol doomsday stop",
             "4 blue:4."]
ASKS_THE_WORD = ["2 red:DOOMSDAY"]
DRY_RUN = ["panel light blue | ◆  WHAT A REAL RUN WOULD DO | DRY RUN"]
DRY_RUN_IN_WORDS = DRY_RUN + ["2 bold:A real run would change:", "4 dim:~"]
REFUSED = ["2 red:✗ red:~"]
STATUS_ROWS = ["4 dim:armed", "4 dim:drivers deleted on kernels", "4 dim:driver backup", "4 dim:recoverable"]
RECOVERY = ["panel light blue | ◆  PROTOCOL DOOMSDAY | RECOVERY"]
FAILED = ["2 red:✗ failed:", "2 dim:○ skipped: dim:~"]
LAYOUT = {
    "help": ["panel light blue | ◆  PROTOCOL | HELP",
             "2 bold:How to run it", "4 blue:sudo protocol <command> [options]",
             "2 amber:▲ Lockdown: reversible",
             "4 bold:sudo protocol lockdown", "4 bold:sudo protocol lockdown stop", "4 bold:sudo protocol lockdown status",
             "2 red:■ Doomsday: permanent",
             "4 bold:sudo protocol doomsday", "4 bold:sudo protocol doomsday stop",
             "2 blue:◆ State",
             "4 bold:sudo protocol status",
             "2 bold:Options",
             "4 bold:-h, --help", "4 bold:--dry-run", "4 bold:-y, --yes", "4 bold:--force",
             "4 bold:--recovery-pass CODE", "4 bold:-v, --verbose",
             "2 bold:Good to know",
             "4 blue:•", "4 blue:•", "4 blue:• blue:protocol lockdown --help", "6 blue:protocol doomsday --help"],
    "status_normal": ["panel light green | ✓  state: normal"],
    "lockdown_ask_and_done": LOCKDOWN_ASKS + ["panel light green | ✓  Lockdown active",
                                              "2 bold:Next", "4 blue:→ blue:sudo protocol lockdown stop"],
    "lockdown_cancelled": LOCKDOWN_ASKS + ["2 dim:○ dim:cancelled."],
    "lockdown_again": LOCKDOWN_ASKS + ["2 plain:• dim:~", "panel light green | ✓  Lockdown active",
                                       "2 bold:Next", "4 blue:→ blue:sudo protocol lockdown stop", "2 dim:~"],
    "status_lockdown": ["panel light amber | ▲  state: LOCKDOWN active",
                        "4 dim:since", "4 dim:ends blue:sudo protocol lockdown stop"],
    "lockdown_stop_done": ["panel light green | ✓  Lockdown lifted", "2 plain:• dim:~"],
    "lockdown_stop_nothing": ["panel light blue | ◆  No lockdown is in force"],
    "lockdown_incomplete": LOCKDOWN_ASKS + ["panel light red | ✗  LOCKDOWN INCOMPLETE"] + FAILED,
    "lockdown_incomplete_steps": LOCKDOWN_ASKS + ["panel light red | ✗  LOCKDOWN INCOMPLETE",
                                                  "2 red:✗ failed:", "2 dim:~"],
    "lockdown_dry_run_root": LOCKDOWN_ASKS + DRY_RUN,
    "lockdown_dry_run_user": LOCKDOWN_ASKS + DRY_RUN_IN_WORDS,
    "status_carried_over": ["panel light amber | ▲  state: a lockdown was in force when this computer was last shut "
                            "down. | blue:sudo protocol lockdown stop"],
    "doomsday_ask_code_and_armed": (DOOMSDAY_ASKS + ASKS_THE_WORD + THE_CODE + ["panel heavy red | ■  Doomsday armed"]
                                    + THE_WAY_BACK + THE_STEPS),
    "doomsday_cancelled": DOOMSDAY_ASKS + ASKS_THE_WORD + ["2 dim:○ dim:cancelled — nothing was changed."],
    "doomsday_code_not_typed_back": DOOMSDAY_ASKS + ASKS_THE_WORD + THE_CODE + ["2 dim:○ dim:~"],
    "doomsday_live_system": (["panel heavy red | ■  PROTOCOL DOOMSDAY | UNTIL A RESTART", "2 amber:▲ amber:~"]
                             + DOOMSDAY_DOES + ["2 bold:The way back", "4 amber:▲ amber:~"] + ASKS_THE_WORD + THE_CODE
                             + ["panel heavy red | ■  Doomsday armed"] + THE_WAY_BACK),
    "doomsday_live_system_one_way": (["panel heavy red | ■  PROTOCOL DOOMSDAY | UNTIL A RESTART", "2 amber:▲ amber:~"]
                                     + DOOMSDAY_DOES + ["2 bold:The way back", "4 red:✗ red:~"] + ASKS_THE_WORD
                                     + ["panel heavy red | ■  Doomsday armed", "2 red:✗ red:~",
                                        "2 amber:▲ amber:Before you restart, read this:"]),
    "doomsday_one_way": (["panel heavy red | ■  PROTOCOL DOOMSDAY | PERMANENT"] + DOOMSDAY_DOES
                         + ["4 amber:▲ bold:Restarts", "2 bold:The way back", "4 red:✗ red:~"] + ASKS_THE_WORD
                         + ["panel heavy red | ■  Doomsday armed", "2 red:✗ red:~",
                            "2 amber:▲ amber:Before you restart, read this:"]),
    "doomsday_not_every_step": (DOOMSDAY_ASKS + THE_CODE
                                + ["panel heavy red | ■  Doomsday is armed, but NOT every step succeeded"] + FAILED
                                + THE_WAY_BACK + THE_STEPS),
    "doomsday_dry_run_root": DOOMSDAY_ASKS + DRY_RUN,
    "doomsday_dry_run_user": DOOMSDAY_ASKS + DRY_RUN_IN_WORDS,
    "status_doomsday": ["panel heavy red | ■  state: DOOMSDAY ARMED"] + STATUS_ROWS,
    "status_doomsday_live_system": ["panel heavy red | ■  state: DOOMSDAY ARMED"] + STATUS_ROWS + ["4 amber:▲ amber:~"],
    "status_doomsday_without_details": ["panel heavy red | ■  state: DOOMSDAY ARMED | blue:sudo protocol status"],
    "status_doomsday_arming": ["panel heavy red | ■  state: DOOMSDAY ARMING"] + STATUS_ROWS,
    "status_doomsday_recovery_not_finished": ["panel heavy red | ■  state: DOOMSDAY RECOVERY NOT FINISHED | "
                                              "blue:sudo protocol doomsday stop"] + STATUS_ROWS,
    "doomsday_stop_asks_and_done": RECOVERY + ["panel light green | ✓  Doomsday disarmed",
                                               "2 bold:Next", "4 blue:→ blue:sudo reboot"],
    "doomsday_stop_wrong_code": RECOVERY + REFUSED,
    "doomsday_stop_not_typed": RECOVERY + ["2 dim:○ dim:cancelled — nothing was changed."],
    "doomsday_stop_not_armed": REFUSED,
    "doomsday_stop_one_way": REFUSED,
    "refused_not_root": REFUSED,
    "refused_container": REFUSED,
    "refused_other_system": REFUSED,
    "refused_no_terminal": LOCKDOWN_ASKS + REFUSED + ["2 dim:○ dim:cancelled."],
    "refused_doomsday_no_terminal": DOOMSDAY_ASKS + REFUSED + ["2 dim:○ dim:cancelled — nothing was changed."],
    "refused_already_armed": ["2 amber:▲ amber:~"],
    "refused_lockdown_while_armed": ["2 amber:▲ amber:~"],
    "refused_lockdown_stop_while_armed": REFUSED,
    "refused_short_code": DOOMSDAY_ASKS + REFUSED,
    "refused_unknown_action": REFUSED,
    "stopped_by_an_error": REFUSED,
    "lockdown_stop_services_not_recorded": ["panel light green | ✓  Lockdown lifted", "2 amber:▲ amber:~",
                                            "2 plain:• dim:~"],
    "lockdown_stop_not_lifted": ["panel light red | ✗  The lockdown could NOT be lifted completely:",
                                 "2 red:✗ failed:", "2 dim:~"],
    "doomsday_not_armed": DOOMSDAY_ASKS + THE_CODE + ["panel light red | ✗  Doomsday was NOT armed:"],
    "doomsday_driver_files_kept": (DOOMSDAY_ASKS + THE_CODE + ["panel heavy red | ■  Doomsday armed", "2 dim:~",
                                                               "2 amber:▲ amber:~"] + THE_WAY_BACK + THE_STEPS),
    "doomsday_built_in_driver": (DOOMSDAY_ASKS + THE_CODE + ["panel heavy red | ■  Doomsday armed", "2 amber:▲ amber:~"]
                                 + THE_WAY_BACK + THE_STEPS),
    "doomsday_code_question_closed": (DOOMSDAY_ASKS + ASKS_THE_WORD + THE_CODE
                                      + ["2 dim:○ dim:cancelled — nothing was changed."]),
    "doomsday_stop_services_not_recorded": ["panel light green | ✓  Doomsday disarmed", "2 amber:▲ amber:~",
                                            "2 bold:Next", "4 blue:→ blue:sudo reboot", "2 dim:~"],
    "doomsday_stop_not_complete": ["panel light red | ✗  Recovery is NOT complete:", "2 red:✗ failed:", "2 dim:~"],
    "refused_terminal_closed_after_the_code": DOOMSDAY_ASKS + ASKS_THE_WORD + THE_CODE + REFUSED,
    "refused_doomsday_unknown_action": REFUSED,
}


@unittest.skipUnless(sys.platform.startswith("linux"), "the command is for the OS")
class TestScreens(Screens):
    @classmethod
    def setUpClass(cls) -> None:
        cls.shots: dict = {}

    def shots_of(self, mode: str, columns: int = 80) -> dict:
        key = (mode, columns)
        if key not in self.shots:
            type(self).shots[key] = self.capture(mode, columns)
        return self.shots[key]

    def same_time(self, text: str) -> str:
        """Two runs are a moment apart: the times on a screen are not compared."""
        return re.sub(r"/tmp/tmp\w+", "<folder>", WHEN.sub("<when>", text))

    def test_every_screen_has_its_facts_and_its_exit_code(self):
        self.assertEqual(sorted(FACTS), sorted(self.names()), "every screen is listed with its facts")
        for mode in MODES:
            for name, (rc, text) in self.shots_of(mode).items():
                want_rc, pieces = FACTS[name]
                self.assertEqual(rc, want_rc, f"{mode} {name}:\n{text}")
                line = flat(text)
                if mode in ("ascii", "console"):
                    pieces = [p.translate(self.cli._ASCII) for p in pieces]
                for piece in pieces:
                    self.assertIn(piece, line, f"{mode} {name}")

    def test_colour_only_on_a_terminal_that_shows_it(self):
        for mode in MODES:
            for name, (_rc, text) in self.shots_of(mode).items():
                if mode in ("colour", "console"):
                    self.assertIn("\x1b[", text, f"{mode} {name}")
                else:
                    self.assertNotIn("\x1b", text, f"{mode} {name}")

    def test_the_words_are_the_same_on_every_output(self):
        plain = {n: self.same_time(t) for n, (_rc, t) in self.shots_of("plain").items()}
        for mode in ("colour", "no_color"):
            for name, (_rc, text) in self.shots_of(mode).items():
                self.assertEqual(self.same_time(ANSI.sub("", text)), plain[name], f"{mode} {name}")
        # In ASCII a mark is a short word in brackets, so a line may be wrapped at another word:
        # the screens are compared as one line each.
        for mode in ("ascii", "console"):
            for name, (_rc, text) in self.shots_of(mode).items():
                self.assertEqual(flat(self.same_time(ANSI.sub("", text))), flat(self.in_ascii(plain[name])),
                                 f"{mode} {name}")

    def in_ascii(self, text: str) -> str:
        """A screen of the Unicode outputs with the ASCII stand-ins in place of its characters."""
        for mark, word in self.cli._MARKS.items():
            text = text.replace(mark, word)
        return text.translate(self.cli._ASCII)

    def test_ascii_outputs_get_only_ascii(self):
        for mode in ("ascii", "console"):
            for name, (_rc, text) in self.shots_of(mode).items():
                self.assertTrue(text.isascii(), f"{mode} {name}: {[c for c in text if ord(c) > 127][:5]}")

    def test_the_colour_terminal_gets_the_frames_and_symbols(self):
        shots = self.shots_of("colour")
        for name, frame in (("status_normal", "┌"), ("lockdown_ask_and_done", "✗"), ("lockdown_ask_and_done", "✓"),
                            ("doomsday_ask_code_and_armed", "┏"), ("doomsday_ask_code_and_armed", "╔"),
                            ("doomsday_ask_code_and_armed", "■"), ("status_lockdown", "▲")):
            self.assertIn(frame, shots[name][1], name)

    def test_every_screen_keeps_its_layout(self):
        """Each screen, at 80 columns on the colour terminal, is built of the parts in LAYOUT. A
        screen that is put back to plain lines (no panel, no list, no marks) fails here by its
        own name."""
        shots = self.shots_of("colour")
        self.assertEqual(sorted(LAYOUT), sorted(self.names()), "every screen is listed with its layout")
        for name, (_rc, text) in shots.items():
            with self.subTest(screen=name):
                self.assertTrue(LAYOUT[name], "a screen has at least one designed part")
                self.assertEqual(layout(text), LAYOUT[name], f"{name}:\n{text}")

    def test_the_layout_of_a_plain_screen_is_empty(self):
        """What the check above stands on: lines without frame, symbol and colour have no layout."""
        self.assertEqual(layout("Doomsday armed. This machine is cut off.\n\n  1. Restart once more.\n"), [])
        self.assertEqual(layout("  \x1b[1mWhat stays\x1b[0m\n    \x1b[1;38;2;77;235;158m✓\x1b[0m your files\n"),
                         ["2 bold:What stays", "4 green:✓"])

    def test_a_cross_stands_only_beside_what_is_cut(self):
        """The name beside a cross is something that is switched off or taken away: the firewall
        is not (it is what blocks), and a restart is not."""
        def crossed(name):
            return [entry.split("bold:")[1] for entry in layout(self.shots_of("colour")[name][1])
                    if entry.startswith("4 red:✗ bold:")]
        for name in ("lockdown_ask_and_done", "lockdown_cancelled", "lockdown_again", "lockdown_incomplete"):
            self.assertEqual(crossed(name), ["All traffic", "Connections", "Radios", "Network services"], name)
            self.assertNotIn("Firewall", self.shots_of("plain")[name][1], name)
        for name in ("doomsday_ask_code_and_armed", "doomsday_one_way", "doomsday_not_every_step"):
            self.assertEqual(crossed(name), ["Network", "Services", "Drivers", "License"], name)
            self.assertIn("4 amber:▲ bold:Restarts", layout(self.shots_of("colour")[name][1]), name)
        self.assertEqual(crossed("doomsday_live_system"), ["Network", "Services", "Drivers", "License"])

    def test_a_live_system_is_not_told_there_is_no_way_back(self):
        """Without persistence a restart ends the lock: "no supported way back" and "reinstall"
        are said only where they are true."""
        for name in ("doomsday_live_system", "doomsday_live_system_one_way"):
            line = flat(self.shots_of("plain")[name][1])
            for untrue in ("no supported way back", "reinstall", "ONE-WAY"):
                self.assertNotIn(untrue, line, name)
        for name in ("doomsday_ask_code_and_armed", "doomsday_one_way"):
            self.assertRegex(flat(self.shots_of("plain")[name][1]), "no supported way back|reinstall", name)

    def test_the_ascii_marks_read_as_what_they_mean(self):
        """A plus sign does not say "done": in ASCII each mark is a short word in brackets, all of
        one width, and a plus is only the corner of a frame."""
        self.assertEqual({len(word) for word in self.cli._MARKS.values()}, {4})
        self.assertEqual(self.cli._MARKS["✓"], "[ok]")
        self.assertEqual(sorted(self.cli._MARKS), sorted({symbol for _c, symbol, _h in self.cli._KIND.values()}))
        for mode in ("ascii", "console"):
            shots = self.shots_of(mode)
            for name, piece in (("status_normal", "| [ok]  state: normal "),
                                ("lockdown_ask_and_done", "| [ok]  Lockdown active "),
                                ("lockdown_ask_and_done", "    [ok] your files, and the programs"),
                                ("lockdown_ask_and_done", "    [xx] All traffic       everything in and out"),
                                ("lockdown_ask_and_done", "| [!!]  PROTOCOL LOCKDOWN "),
                                ("lockdown_stop_done", "| [ok]  Lockdown lifted "),
                                ("status_lockdown", "| [!!]  state: LOCKDOWN active "),
                                ("status_doomsday", "| [XX]  state: DOOMSDAY ARMED "),
                                ("doomsday_ask_code_and_armed", "| [XX]  PROTOCOL DOOMSDAY "),
                                ("doomsday_ask_code_and_armed", "    [!!] Restarts  a lock set again"),
                                ("doomsday_stop_asks_and_done", "| [**]  PROTOCOL DOOMSDAY "),
                                ("doomsday_stop_asks_and_done", "| [ok]  Doomsday disarmed "),
                                ("lockdown_incomplete", "  [xx] failed: No firewall block"),
                                ("refused_not_root", "  [xx] protocol: must be run as root"),
                                ("help", "  [XX] Doomsday: permanent")):
                self.assertIn(piece, ANSI.sub("", shots[name][1]), f"{mode} {name}")
            for name, (_rc, text) in shots.items():
                if name in FOR_ROOT:
                    continue
                for line in ANSI.sub("", text).splitlines():
                    if not (line.strip().startswith("+") and line.strip().endswith("+")):
                        self.assertNotRegex(line, r"(^|\s)\+(\s|$)", f"{mode} {name}")

    def test_the_ascii_screens_fit_and_their_frames_close(self):
        for columns in (80, 60, 44):
            for name, (rc, text) in self.shots_of("ascii", columns).items():
                self.assertEqual(rc, FACTS[name][0], name)
                inside = None
                for line in text.splitlines():
                    if name not in FOR_ROOT:
                        self.assertLessEqual(len(line), columns, f"{columns} columns, {name}: {line!r}")
                    if inside is None and re.match(r"(  )?\+[-=]", line) and line.endswith("+"):
                        inside = len(line)
                    elif inside is not None:
                        self.assertEqual(len(line), inside, f"{columns} columns, {name}: {line!r}")
                        self.assertEqual(line.strip()[0] + line[-1], "++" if line.strip()[1:2] in "-=" else "||",
                                         f"{columns} columns, {name}: {line!r}")
                        if line.strip().startswith("+"):
                            inside = None

    def test_colour_by_meaning(self):
        """Blue for information, amber for caution, red for danger, green for done."""
        shots = self.shots_of("colour")
        blue, amber, red, green = "38;2;29;143;255", "38;2;255;200;87", "38;2;255;85;102", "38;2;77;235;158"

        def first_colour(name):
            return re.search(r"\x1b\[([0-9;]*)m", shots[name][1]).group(1)
        for name, colour in (("help", blue), ("status_normal", green), ("status_lockdown", amber),
                             ("status_doomsday", red), ("lockdown_ask_and_done", amber),
                             ("doomsday_ask_code_and_armed", red), ("lockdown_stop_done", green),
                             ("refused_not_root", red), ("lockdown_stop_nothing", blue)):
            self.assertIn(colour, first_colour(name), name)
        # 256 colours and 16 colours where the terminal has no more
        self.mode, self.columns = "colour", 80
        for env, want in (({"COLORTERM": "", "TERM": "xterm-256color"}, "38;5;79"),
                          ({"COLORTERM": "", "TERM": "xterm"}, "\x1b[32m")):
            self.fresh()
            with mock.patch.dict(MODES, {"colour": (True, "utf-8", env)}):
                _rc, text = self.run_cli("status")
            self.assertIn(want, text, env)
            self.assertNotIn("38;2;", text, env)

    def test_no_colour_on_a_dumb_terminal(self):
        with mock.patch.dict(MODES, {"plain": (True, "utf-8", {"TERM": "dumb"})}):
            _rc, text = self.run_cli("status")
        self.assertNotIn("\x1b", text)
        self.assertIn("┌", text)

    def test_nothing_is_wider_than_80_columns(self):
        for mode in MODES:
            for name, (_rc, text) in self.shots_of(mode).items():
                if name in FOR_ROOT:
                    continue
                for line in ANSI.sub("", text).splitlines():
                    self.assertLessEqual(len(line), 80, f"{mode} {name}: {line!r}")

    def test_a_wide_terminal_does_not_stretch_the_screens(self):
        for name, (_rc, text) in self.shots_of("plain", 200).items():
            if name in FOR_ROOT:
                continue
            for line in text.splitlines():
                self.assertLessEqual(len(line), 80, f"{name}: {line!r}")

    def test_a_narrow_terminal_gets_narrow_screens(self):
        for columns in (60, 44):
            for name, (rc, text) in self.shots_of("plain", columns).items():
                if name in FOR_ROOT:
                    continue
                self.assertEqual(rc, FACTS[name][0], name)
                for line in text.splitlines():
                    self.assertLessEqual(len(line), columns, f"{columns} columns, {name}: {line!r}")
                line = flat(text)
                for piece in FACTS[name][1]:
                    self.assertIn(piece, line, f"{columns} columns, {name}")

    def test_the_frames_close(self):
        """Every line of a frame is as long as its top line."""
        for columns in (80, 60, 44):
            for name, (_rc, text) in self.shots_of("plain", columns).items():
                inside = None
                for line in text.splitlines():
                    if line.startswith(("┌", "┏", "  ╔")):
                        inside = len(line)
                    elif inside is not None:
                        self.assertEqual(len(line), inside, f"{columns} columns, {name}: {line!r}")
                        if line.startswith(("└", "┗", "  ╚")):
                            inside = None

    def test_no_screen_shows_an_inner_part(self):
        """docs/ERROR-MESSAGES.md: plain everyday words, nothing of the insides of the OS. The
        commands a person is told to type are their own."""
        own = ("sudo protocol lockdown stop", "sudo protocol doomsday stop", "sudo protocol status",
               "sudo protocol <command> [options]", "sudo protocol lockdown status", "sudo protocol lockdown",
               "sudo protocol doomsday", "protocol lockdown --help", "protocol doomsday --help", "sudo reboot",
               "protocol status", "sudo protocol ...", "`protocol lockdown`", "`lockdown stop`", "`doomsday stop`",
               "spectranox-noactivate", CODE, "WRON-GWRO-NGWR-ONGW", "'pause'")
        for name, (_rc, text) in self.shots_of("plain").items():
            if name in FOR_ROOT:
                continue
            self.assertEqual(problems_in(flat(text), allow=own), [], f"{name}:\n{text}")

    def test_the_recovery_code_stands_alone_in_its_frame(self):
        text = self.shots_of("plain")["doomsday_ask_code_and_armed"][1]
        lines = text.splitlines()
        at = next(i for i, line in enumerate(lines) if CODE in line)
        self.assertRegex(lines[at], r"^  ║ +" + re.escape(CODE) + r" +║$")
        self.assertRegex(lines[at - 1], r"^  ║ +║$")
        self.assertRegex(lines[at + 1], r"^  ║ +║$")
        self.assertIn("RECOVERY CODE", lines[at - 2])
        self.assertTrue(lines[at + 2].startswith("  ╚"))
        self.assertIn("WRITE THIS DOWN NOW, ON PAPER", lines[at + 3])
        # the code is on the screen before the question that asks for its last characters
        self.assertLess(text.index(CODE), text.index("Type the last 4 characters"))

    def test_a_command_in_a_sentence_is_never_cut_in_two(self):
        for columns in (80, 60, 44):
            for name, (_rc, text) in self.shots_of("plain", columns).items():
                if name in FOR_ROOT or name == "help":
                    continue
                for command in ("sudo protocol lockdown stop", "sudo protocol doomsday stop", "sudo reboot"):
                    self.assertEqual(text.count(command), flat(text).count(command),
                                     f"{columns} columns, {name}: {command}")

    def test_an_output_that_cannot_show_a_character_does_not_stop_the_command(self):
        with mock.patch.dict(MODES, {"plain": (False, "latin-1", {"TERM": "xterm"})}):
            rc, text = self.run_cli("doomsday", "-y")
        self.assertEqual(rc, 0, text)
        text.encode("latin-1")
        self.assertIn("+", text)


if __name__ == "__main__":
    unittest.main()
