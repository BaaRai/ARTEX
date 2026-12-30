#!/usr/bin/env python3
"""
protocol — Spectranox Security OS superuser network-control command
===================================================================
The command an operator types in a root terminal:

    sudo protocol lockdown          Cut every network and port (wired + wireless),
                                    reversibly: an nftables drop-all (loopback
                                    kept), NetworkManager switched off, the
                                    network services that are running stopped,
                                    radios blocked, links down.
    sudo protocol lockdown stop     Put back exactly what was on before. Nothing
                                    that was off is switched on.
    sudo protocol lockdown status   Show whether a lockdown is in force.

    sudo protocol doomsday          PERMANENT, boot-enforced lockdown. Shows a
                                    recovery code FIRST, then does everything
                                    lockdown does and: holds the network and
                                    local-AI services off, unloads + blacklists
                                    and DELETES the network driver files (a
                                    checked backup is kept for recovery),
                                    deactivates the license on this machine, and
                                    arms a boot-time re-enforcer + a udev rule so
                                    it stays cut off across restarts and brings
                                    down any newly-installed network device.
                                    On a live system without persistence it holds
                                    only until the next restart, and says so.
    sudo protocol doomsday stop     Owner recovery (asks for the recovery code;
                                    --recovery-pass CODE for scripts). Restores
                                    the drivers and what was on before. Can be
                                    run again if it was interrupted.

    sudo protocol status            Overall state.

Options: --dry-run (print exactly what would happen, change nothing and run
         nothing), -y/--yes (skip the confirmations), --force (allow a real run
         on a computer that is not running Spectranox OS, or in a container),
         --recovery-pass CODE, -v (show each step).

The result is reported as it is: the command says "active" only when the cut is
in place, lists what failed when it is not, and exits 0 only on success.

Internal (used by systemd and udev, not for humans): `protocol enforce`,
`protocol netdown <iface>`, `protocol lockdown-clear`.
"""

from __future__ import annotations

import argparse
import getpass
import importlib.util
import os
import re
import shutil
import signal
import sys
import textwrap


def _load_engine():
    """Load spectranox_doomsday from the installed lib dir or a sibling llm/ dir."""
    if "spectranox_doomsday" in sys.modules:
        return sys.modules["spectranox_doomsday"]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox",
                 os.path.join(here, "..", "lib", "spectranox"),
                 os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
        path = os.path.join(base, "spectranox_doomsday.py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location("spectranox_doomsday", path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
                sys.modules["spectranox_doomsday"] = mod
            except Exception as exc:
                # Never a traceback at an operator: the reason goes to the root-only detail log.
                sys.modules.pop("spectranox_doomsday", None)
                _detail("part_not_loaded", f"{path} did not load: {type(exc).__name__}: {exc}")
                raise SystemExit(MSG_PART_MISSING)
            return mod
    _detail("part_not_loaded", "the engine file was not found beside the command or in the library folder")
    raise SystemExit(MSG_PART_MISSING)


# What an operator is told when the command itself does not work (docs/ERROR-MESSAGES.md): fixed
# plain sentences. The exception, the failed step's command line and its file go to the root-only
# detail log; root sees the steps with -v.
MSG_PART_MISSING = ("protocol: a part of this command is missing or damaged on this computer. "
                    "Update or reinstall Spectranox.")
MSG_STOPPED = "protocol: something went wrong and the command stopped. Run it again with -v to see the steps."
MSG_SEE_STEPS = "  Run it again with -v to see each step."
_GUARD: list = []


def _guard():
    """The guard library (for the detail log), loaded by its path when first needed, or None."""
    if not _GUARD:
        found = None
        here = os.path.dirname(os.path.abspath(__file__))
        for base in ("/usr/local/lib/spectranox", here, os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
            path = os.path.join(base, "spectranox_guard.py")
            if not os.path.isfile(path):
                continue
            try:
                spec = importlib.util.spec_from_file_location("spectranox_guard", path)
                found = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(found)
                break
            except Exception:
                found = None
        _GUARD.append(found)
    return _GUARD[0]


def _detail(code: str, detail: str = "") -> None:
    """Keep the detail of a fault for root. Never raises, never prints."""
    try:
        guard = _guard()
        if guard is not None:
            guard.detail_log("protocol", code, detail)
    except Exception:
        pass


D = _load_engine()

# --------------------------------------------------------------------------- #
# How the screens look
# --------------------------------------------------------------------------- #
# One set of parts for every screen: a framed title panel with a symbol, short
# aligned lists with a symbol per line, numbered steps, notes, and the recovery
# code in a frame of its own.
#
# Colour says what a thing means (blue: information, amber: caution, red: danger,
# green: done) and is written only to a terminal that shows it. A file, a pipe,
# NO_COLOR or TERM=dumb get the same words without colour codes. Where the output
# cannot show the frame and symbol characters (an encoding other than UTF-8, or
# the text console), plain ASCII characters are written in their place.
#
# Nothing here decides anything: these parts only print.
RED, YEL, GRN, CYN, DIM, BOLD = "red", "amber", "green", "blue", "dim", "bold"
OFF = "\033[0m"
# colour: (16 million colours, 256 colours, the 16 colours every terminal has)
_SGR = {
    RED: ("1;38;2;255;85;102", "1;38;5;203", "1;31"),
    YEL: ("1;38;2;255;200;87", "1;38;5;221", "1;33"),
    GRN: ("1;38;2;77;235;158", "1;38;5;79", "1;32"),
    CYN: ("1;38;2;29;143;255", "1;38;5;33", "1;34"),     # the blue of the SPECTRANOX wordmark
    DIM: ("38;2;158;179;199", "38;5;247", "2"),
    BOLD: ("1", "1", "1"),
}
# kind of panel: (colour, symbol, heavy frame)
_KIND = {
    "info": (CYN, "◆", False),
    "caution": (YEL, "▲", False),
    "danger": (RED, "■", True),
    "done": (GRN, "✓", False),
    "failed": (RED, "✗", False),
}
# The marks that say what a line means, and what stands in for each in ASCII: a short word in
# brackets, all of one width. (One character cannot say "done": a plus sign does not.) A screen
# is laid out with the mark as this output shows it (_sym), so the columns stay where they are.
_MARKS = {"✓": "[ok]", "✗": "[xx]", "▲": "[!!]", "■": "[XX]", "◆": "[**]"}
# Every other frame and symbol character the screens use, and what stands in for it in ASCII:
# one character for one character.
_ASCII = str.maketrans("─│┌┐└┘━┃┏┓┗┛═║╔╗╚╝✓✗▲■⊘◆●○•→—",
                       "-|++++=|++++=|+++++x!XX**o->-")
_NBSP = "\u00a0"                       # keeps a command on one line; printed as a space
_MARK = re.compile("\x01(.*?)\x02")    # a command inside a sentence (see _cmd)
_SINK: list = []                       # when a list is put in here, _out collects instead of printing

RECOVERY_BOOT_WORD = "spectranox-noactivate"


def _stream() -> tuple[bool, bool]:
    """(colour, Unicode) for what the output is right now."""
    out = sys.stdout
    try:
        tty = bool(out.isatty())
    except Exception:
        tty = False
    term = os.environ.get("TERM", "")
    colour = tty and not os.environ.get("NO_COLOR") and term != "dumb"
    enc = str(getattr(out, "encoding", None) or "utf-8").lower().replace("-", "").replace("_", "")
    return colour, enc.startswith("utf8") and not (tty and term == "linux")


def _sgr(code: str) -> str:
    line = code.endswith("-line")      # the same colour, not bold: for frames
    if (os.environ.get("COLORTERM") or "").lower() in ("truecolor", "24bit"):
        depth = 0
    elif "256color" in os.environ.get("TERM", ""):
        depth = 1
    else:
        depth = 2
    seq = _SGR.get(code[:-5] if line else code, _SGR[BOLD])[depth]
    if line and seq.startswith("1;"):
        seq = seq[2:]
    return seq


def _c(code: str, text: str) -> str:
    return f"\033[{_sgr(code)}m{text}{OFF}" if _stream()[0] else text


def _t(text: str) -> str:
    """The text as this output can show it."""
    text = text.replace(_NBSP, " ").replace("\x01", "").replace("\x02", "")
    if not _stream()[1]:
        text = text.translate(_ASCII)
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        try:
            text = text.encode(enc, "replace").decode(enc)
        except (LookupError, ValueError):
            text = text.encode("ascii", "replace").decode("ascii")
    return text


def _sym(mark: str) -> str:
    """A mark as this output shows it: the symbol, or its ASCII stand-in."""
    return mark if _stream()[1] else _MARKS.get(mark, mark)


def _under(mark: str = "▲", indent: str = "  ") -> str:
    """The spaces that put a line under the text of a note that starts with *mark*."""
    return " " * (len(indent) + len(_sym(mark)) + 1)


def _out(line: str = "") -> None:
    if _SINK:
        _SINK[-1].append(_t(line))
        return
    print(_t(line), flush=True)


def _width() -> int:
    """How wide a screen is drawn: 78 columns, less on a narrower terminal."""
    try:
        cols = shutil.get_terminal_size((80, 24)).columns
    except Exception:
        cols = 80
    return max(28, min(78, cols - 1))


def _cmd(text: str) -> str:
    """A command inside a sentence: kept on one line, and shown in blue."""
    return "\x01" + text.replace(" ", _NBSP) + "\x02"


# The commands a person is told to type. Wherever one stands in a sentence (also in a sentence
# that comes from the engine) it stays on one line.
_KNOWN = re.compile(r"sudo protocol (?:lockdown stop|lockdown status|doomsday stop|lockdown|doomsday|status)\b"
                    r"|sudo reboot\b")


def _lines(text: str, room: int) -> list[str]:
    text = str(text)
    if "\x01" not in text:
        text = _KNOWN.sub(lambda m: _cmd(m.group(0)), text)
    return textwrap.wrap(text, width=max(room, 16), break_long_words=False,
                         break_on_hyphens=False) or [""]


def _shown(line: str, colour: str | None = None) -> tuple[int, str]:
    """(how many columns the line takes, the line as it is printed)."""
    plain = _MARK.sub(r"\1", line)
    if colour:
        return len(plain), _c(colour, plain)
    return len(plain), _MARK.sub(lambda m: _c(CYN, m.group(1)), line)


def _put(text: str, lead: str = "  ", shown: str | None = None, colour: str | None = None) -> None:
    """A paragraph, wrapped. *lead* stands before its first line (*shown* is the same lead with
    its colours); the lines after it start under the text."""
    for i, line in enumerate(_lines(text, _width() - len(lead))):
        first = lead if shown is None else shown
        _out((first if i == 0 else " " * len(lead)) + _shown(line, colour)[1])


def _panel(kind: str, title: str, body=(), tag: str = "") -> None:
    """The framed title of a screen: a symbol, the title, a short tag at the right, and the
    sentences that belong to it."""
    colour, symbol, heavy = _KIND[kind]
    symbol = _sym(symbol)
    tl, tr, bl, br, h, v = "┏┓┗┛━┃" if heavy else "┌┐└┘─│"
    edge = colour + "-line"
    inner = _width() - 4
    gap = len(symbol) + 2              # the title and its sentences start in this column
    room = inner - gap

    def row(length: int, text: str) -> None:
        _out(_c(edge, v) + " " + text + " " * max(inner - length, 0) + " " + _c(edge, v))

    _out(_c(edge, tl + h * (inner + 2) + tr))
    titles = _lines(title, room)
    if tag and len(titles) == 1 and len(title) + len(tag) + 2 <= room:
        row(inner, _c(colour, symbol + "  " + title) + " " * (room - len(title) - len(tag)) + _c(colour, tag))
    else:
        for i, part in enumerate(titles):
            row(gap + len(part), _c(colour, (symbol if i == 0 else " " * len(symbol)) + "  " + part))
        if tag:
            row(gap + len(tag), " " * gap + _c(colour, tag))
    for para in body:
        for part in _lines(para, room):
            length, text = _shown(part)
            row(gap + length, " " * gap + text)
    _out(_c(edge, bl + h * (inner + 2) + br))


def _heading(text: str) -> None:
    _out()
    _out("  " + _c(BOLD, text))


def _items(rows, symbol: str = "✗", colour: str = RED) -> None:
    """A short list: a symbol, a name in a column of its own, and what is said about it.
    A row may name a symbol and a colour of its own as a third and fourth piece."""
    rows = [(tuple(row) + (symbol, colour))[:4] for row in rows]
    marks = [_sym(row[2]) for row in rows]
    wide = max((len(mark) for mark in marks), default=1)
    names = max((len(row[0]) for row in rows), default=0)
    stacked = bool(names) and _width() - (7 + wide + names) < 30
    for (name, text, _own, tint), mark in zip(rows, marks):
        mark = mark.ljust(wide)
        shown = _c(tint, mark)
        if not names:
            _put(text, lead=f"    {mark} ", shown=f"    {shown} ")
        elif stacked:
            _out(f"    {shown} " + _c(BOLD, name))
            _put(text, lead=" " * (5 + wide))
        else:
            _put(text, lead=f"    {mark} {name.ljust(names)}  ",
                 shown=f"    {shown} " + _c(BOLD, name.ljust(names)) + "  ")


def _pairs(rows) -> None:
    """Facts in two columns: what it is, and its value. A row may name the colour of its value
    as a third piece."""
    rows = [(tuple(row) + (None,))[:3] for row in rows]
    names = max((len(row[0]) for row in rows), default=0)
    room = _width() - (6 + names)
    longest = max((len(word) for row in rows for word in _lines(str(row[1]), 10 ** 6)[0].split(" ")), default=0)
    stacked = room < max(24, longest + 2)
    for name, value, colour in rows:
        if stacked:
            _out("    " + _c(DIM, name))
            _put(str(value), lead="      ", colour=colour)
        else:
            _put(str(value), lead="    " + name.ljust(names) + "  ", shown="    " + _c(DIM, name.ljust(names)) + "  ",
                 colour=colour)


def _steps(texts, indent: str = "    ") -> None:
    for number, text in enumerate(texts, 1):
        _put(text, lead=f"{indent}{number}. ", shown=indent + _c(CYN, f"{number}.") + " ")


def _note(colour: str, text: str, symbol: str = "▲", indent: str = "  ") -> None:
    """One sentence that must be noticed, in the colour of what it means."""
    symbol = _sym(symbol)
    _put(text, lead=f"{indent}{symbol} ", shown=indent + _c(colour, symbol) + " ", colour=colour)


def _refuse(headline: str, *more: str) -> None:
    """The command does not go on: why, in red, and what can be done."""
    _note(RED, headline, symbol="✗")
    for text in more:
        _put(text, lead=_under("✗"))


def _cancelled(text: str) -> None:
    _put(text, lead="  ○ ", shown="  " + _c(DIM, "○") + " ", colour=DIM)


def _ask(question: str, word: str = "", reader=None) -> str:
    """Put a question and read the answer. The question stands on the line of the answer; where
    the terminal is too narrow for that, it is wrapped and the answer is typed on the next line.
    *word*: the one word of the question that is shown in red (the word to type)."""
    reader = reader or input
    if len(question) + 12 <= _width():
        shown = question.replace(word, _c(RED, word), 1) if word else question
        return reader(_t("  " + shown + " "))
    _put(question, lead="  ")
    return reader(_t("  > "))


def _code_box(code: str, title: str = "RECOVERY CODE") -> None:
    """The recovery code, alone in a frame, so that it cannot be overlooked or misread."""
    inner = max(len(code) + 8, len(title) + 8, min(46, _width() - 4))
    if inner + 4 > _width():           # too narrow for a frame: the code on a line of its own
        _out("  " + _c(YEL, title))
        _out()
        _out("  " + _c(GRN, code))
        _out()
        return
    edge = YEL + "-line"
    side = inner - len(title) - 2
    _out("  " + _c(edge, "╔" + "═" * (side // 2)) + _c(YEL, " " + title + " ")
         + _c(edge, "═" * (side - side // 2) + "╗"))
    blank = "  " + _c(edge, "║") + " " * inner + _c(edge, "║")
    pad = inner - len(code)
    _out(blank)
    _out("  " + _c(edge, "║") + " " * (pad // 2) + _c(GRN, code) + " " * (pad - pad // 2) + _c(edge, "║"))
    _out(blank)
    _out("  " + _c(edge, "╚" + "═" * inner + "╝"))


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        return True  # non-POSIX dev host: let the dry-run through


def _require_root_or_dry(dry: bool) -> None:
    if dry or _is_root():
        return
    _refuse("protocol: must be run as root (try: sudo protocol ...)")
    raise SystemExit(2)


def _require_target_os(force: bool, dry: bool) -> None:
    if dry or force:
        return
    if D.in_container():
        _refuse("protocol: this is a container, not a computer.",
                "A real run here would cut the container's own network. Use --dry-run to see "
                "the plan, or --force if that is what you want.")
        raise SystemExit(3)
    if D.looks_like_target_os():
        return
    _refuse("protocol: this computer does not seem to be running Spectranox OS.",
            "Refusing to cut this machine's networking for real. Use --dry-run to see the "
            "plan, or --force if you are certain you want to run it here.")
    raise SystemExit(3)


def _confirm(prompt: str, *, required_word: str | None, assume_yes: bool) -> bool:
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        _refuse("protocol: refusing to proceed without a terminal; pass -y to confirm.")
        return False
    try:
        _out()
        if required_word:
            if prompt:
                _out(prompt)
            ans = _ask(f"Type {required_word} to proceed (anything else cancels):", word=required_word).strip()
            return ans == required_word
        ans = _ask(f"{prompt} [y/N]:").strip().lower()
        return ans in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        _out()                         # end the line of the question; the caller says "cancelled"
        return False


class _NoInterrupt:
    """Ctrl+C, a closed terminal window or a polite kill must not stop a run half
    way through. (If the machine itself goes down, the arming record written first
    lets the next start finish the job.)"""

    def __enter__(self):
        self._old = {}
        for name in ("SIGINT", "SIGHUP", "SIGTERM", "SIGQUIT"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                self._old[sig] = signal.signal(sig, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
        return self

    def __exit__(self, *_exc):
        for sig, old in self._old.items():
            try:
                signal.signal(sig, old)
            except (OSError, ValueError):
                pass
        return False


def _steps_shown(verbose: bool) -> bool:
    """The steps as they are (command lines, files of the OS, the system's error text) are for
    root who asked for them with -v. Everybody else reads plain sentences."""
    return bool(verbose and _is_root())


def _log_for(args):
    """The step log of -v, for root only."""
    return _out if _steps_shown(args.verbose) else None


def _print_plan(dry: bool, eng) -> None:
    if dry:
        _out()
        _panel("info", "WHAT A REAL RUN WOULD DO", ["This is a dry run: nothing was changed and nothing was run."],
               tag="DRY RUN")
        if _is_root():
            _out(eng.render_plan())
        else:
            # Without root rights: which parts of the computer a run would change, in words.
            # The commands and files of each step are shown to root (sudo protocol ... --dry-run).
            _heading("A real run would change:")
            for line in eng.plain_plan().splitlines():
                lead = line[:len(line) - len(line.lstrip(" -"))]
                _put(line[len(lead):], lead="  " + lead)
            _out()
            _out("    " + _c(DIM, "Run it with sudo to see each step."))


def _print_failures(res: dict, eng, verbose: bool) -> None:
    problems = res.get("problems") or []
    warnings = res.get("warnings") or []
    for line in problems:
        _detail("step_failed", line)
    for line in warnings:
        _detail("step_skipped", line)
    if _steps_shown(verbose):
        # The steps as they are, for root who asked for them: not wrapped, so that a command
        # line stays in one piece.
        for line in problems:
            _out("  " + _c(RED, _sym("✗") + " failed: ") + line)
        for line in warnings:
            _out("  " + _c(DIM, "○ skipped: " + line))
        return
    for line in eng.plain_problems():
        _put(line, lead="  " + _sym("✗") + " failed: ", shown="  " + _c(RED, _sym("✗") + " failed: "))
    if problems:
        for line in eng.plain_warnings():
            _put(line, lead="  ○ skipped: ", shown="  " + _c(DIM, "○ skipped: "), colour=DIM)
        _out(_c(DIM, MSG_SEE_STEPS))
    elif warnings:
        _put(f"({len(warnings)} step(s) did not apply on this machine; -v lists them)", lead="  ", colour=DIM)


# --------------------------------------------------------------------------- #
# command handlers
# --------------------------------------------------------------------------- #

def cmd_lockdown(args) -> int:
    action = (args.action or "").lower()
    if action == "status":
        return cmd_status(args)
    if action in ("stop", "off", "restart"):
        _require_root_or_dry(args.dry_run)
        eng = D.Doomsday(dry_run=args.dry_run, log_fn=_log_for(args))
        res = eng.lockdown_stop()
        if res.get("refused"):
            _refuse("protocol lockdown stop: " + str(res.get("error")))
            return 1
        _print_plan(args.dry_run, eng)
        if args.dry_run:
            return 0
        if res.get("was_locked") is False:
            _panel("info", "No lockdown is in force", ["Nothing was changed."])
            return 0 if res.get("ok") else 1
        if res.get("ok"):
            _panel("done", "Lockdown lifted", ["What was on before is on again; what was off stays off."])
            if not res.get("restored_known", True):
                _note(YEL, "It was not recorded which services ran before the lockdown, so none was "
                           "started. Start your network service yourself.")
            _put("Networks of containers, virtual machines and VPNs may need a restart of "
                 "their own service.", lead="  • ", colour=DIM)
        else:
            _panel("failed", "The lockdown could NOT be lifted completely:")
        _print_failures(res, eng, args.verbose)
        return 0 if res.get("ok") else 1
    if action and action not in ("start", ""):
        _refuse(f"protocol lockdown: unknown action '{action}' (use: stop | status)")
        return 2
    # start
    _require_root_or_dry(args.dry_run)
    _require_target_os(args.force, args.dry_run)
    if not args.dry_run and D.Doomsday().is_armed():
        _note(YEL, "This machine is under doomsday lockdown; `protocol lockdown` adds nothing.")
        return 0
    again = (not args.dry_run) and D.Doomsday().is_locked()
    _panel("caution", "PROTOCOL LOCKDOWN",
           ["This will cut EVERY network and port on this machine (wired and wireless) right now."],
           tag="REVERSIBLE")
    _heading("What is switched off")
    # Each row names what is cut, so that the name under this heading is true by itself.
    _items([("All traffic", "everything in and out is blocked"),
            ("Connections", "every wired and wireless connection is taken down"),
            ("Radios", "Wi-Fi, Bluetooth and mobile are blocked"),
            ("Network services", "the ones that are running are stopped")])
    _heading("What stays")
    _items([("", "your files, and the programs that do not need a network"),
            ("", "whatever was off before: it is not switched on when the lockdown ends")],
           symbol="✓", colour=GRN)
    _heading("How it ends")
    _items([("", "It is reversible with " + _cmd("sudo protocol lockdown stop") + "."),
            ("", "It also ends with a restart.")], symbol="→", colour=CYN)
    if again:
        _out()
        _put("A lockdown is already in force; it will be applied again.", lead="  • ", colour=DIM)
    # A dry run changes nothing, so there is nothing to confirm.
    if not _confirm("Proceed?", required_word=None, assume_yes=args.yes or args.dry_run):
        _cancelled("cancelled.")
        return 1
    eng = D.Doomsday(dry_run=args.dry_run, log_fn=_log_for(args))
    res = eng.lockdown()
    _print_plan(args.dry_run, eng)
    if args.dry_run:
        return 0
    _out()
    if res.get("ok"):
        _panel("done", "Lockdown active", ["All networks and ports are down."])
        _heading("Next")
        _put("Restore with: " + _cmd("sudo protocol lockdown stop"), lead="    → ", shown="    " + _c(CYN, "→") + " ")
    else:
        _panel("failed", "LOCKDOWN INCOMPLETE", ["Do not rely on it:"])
    _print_failures(res, eng, args.verbose)
    return 0 if res.get("ok") else 1


def _recovery_note(persistent: bool, recoverable: bool = True) -> None:
    _out()
    _note(YEL, "Before you restart, read this:")
    under = _under()
    if not persistent:
        _put("This system runs from a live medium without persistence. A restart starts it "
             "fresh, so the lock ends there and nothing has to be recovered.", lead=under)
        return
    if not recoverable:
        # Armed one-way: there is no recovery code, so the steps below could not be followed.
        _put("After a restart this computer stops at the activation screen, with no network "
             "to pass it and no login. There is no recovery code for a one-way lock: the way "
             "back is to reinstall the OS.", lead=under)
        return
    _put("After a restart this computer stops at the activation screen, with no network "
         "to pass it and no login. To get back in:", lead=under)
    _steps([f"At the boot menu press e, add {_cmd(RECOVERY_BOOT_WORD)} to the end of the line "
            "that starts with 'linux', and start with Ctrl+X.",
            "Open the Spectranox Root Terminal.",
            "Run: " + _cmd("sudo protocol doomsday stop") + " (it asks for the recovery code)",
            "Restart once more."], indent=under)
    _put("Recovering now, before a restart, needs only step 3.", lead=under)


def cmd_doomsday(args) -> int:
    action = (args.action or "").lower()
    if action in ("stop", "off", "disarm", "restore"):
        _require_root_or_dry(args.dry_run)
        code = args.recovery_pass
        asked = False                  # (only for the empty line after the question)
        if code is None and not args.dry_run and sys.stdin.isatty() and D.Doomsday().is_armed():
            asked = True
            _panel("info", "PROTOCOL DOOMSDAY", ["Owner recovery. Type the recovery code that was shown when "
                                                 "doomsday was armed. It is not shown while you type."],
                   tag="RECOVERY")
            _out()
            try:
                code = _ask("Recovery code:", reader=getpass.getpass)
            except (EOFError, KeyboardInterrupt):
                _out()
                _cancelled("cancelled — nothing was changed.")
                return 1
        eng = D.Doomsday(dry_run=args.dry_run, log_fn=_log_for(args))
        with _NoInterrupt():
            res = eng.doomsday_stop(recovery_code=code)
        if res.get("bad_code") or res.get("one_way") or res.get("unreadable") or \
                (not res.get("ok") and "steps" not in res):
            if asked:
                _out()
            _refuse("protocol doomsday stop: " + str(res.get("error", "failed")))
            return 1
        _print_plan(args.dry_run, eng)
        if args.dry_run:
            return 0
        _out()
        if res.get("ok"):
            _panel("done", "Doomsday disarmed",
                   ["The drivers are restored from the backup, the services are no longer held off, "
                    "and what was on before is on again."])
            if not res.get("restored_known", True):
                _note(YEL, "It was not recorded which services ran before, so none was started.")
            _heading("Next")
            _put("Restart now so every driver loads cleanly: " + _cmd("sudo reboot"),
                 lead="    → ", shown="    " + _c(CYN, "→") + " ")
        else:
            _panel("failed", "Recovery is NOT complete:", [str(res.get("error") or "")])
        _print_failures(res, eng, args.verbose)
        return 0 if res.get("ok") else 1
    if action and action not in ("arm", ""):
        _refuse(f"protocol doomsday: unknown action '{action}' (use: stop)")
        return 2
    # arm
    _require_root_or_dry(args.dry_run)
    _require_target_os(args.force, args.dry_run)
    if not args.dry_run and D.Doomsday().is_armed():
        _note(YEL, "This machine is already under doomsday lockdown. See: protocol status")
        return 0
    persistent = D.changes_persist()
    cfg = D.load_config()
    recoverable = bool(cfg.get("recovery", True))
    if persistent:
        _panel("danger", "PROTOCOL DOOMSDAY",
               ["This PERMANENTLY cuts this machine off from every network and device:"], tag="PERMANENT")
    else:
        _panel("danger", "PROTOCOL DOOMSDAY",
               ["Until this computer restarts it cuts this machine off from every network and device:"],
               tag="UNTIL A RESTART")
        _out()
        _note(YEL, "This system runs from a live medium WITHOUT persistence: nothing written to it "
                   "survives a restart. Doomsday will hold only until this computer restarts.")
    _heading("What it does")
    # A cross stands only beside what is cut or taken away.
    rows = [("Network", "all traffic in and out blocked, every connection down, all radios blocked"),
            ("Services", "network and local-AI services stopped and held off"),
            ("Drivers", "network drivers unloaded, blocked from loading, and their files DELETED from disk"),
            ("License", "the Spectranox license on this machine is deactivated")]
    if persistent:
        rows.append(("Restarts", "a lock set again at every start keeps it cut off across restarts and will "
                                 "bring down any network card installed later", "▲", YEL))
    _items(rows)
    _heading("The way back")
    # On a live system without persistence a restart ends the lock, with or without a code: the
    # sentences about "no way back" and "reinstall only" would not be true there.
    if recoverable and persistent:
        _note(YEL, "It is OWNER-RECOVERABLE with a recovery code, shown next. Without the code "
                   "(or the vendor master code) there is no supported way back.", indent="    ")
    elif recoverable:
        _note(YEL, "It is OWNER-RECOVERABLE with a recovery code, shown next. A restart of this "
                   "live system ends it too.", indent="    ")
    elif persistent:
        _note(RED, "Recovery is DISABLED in config: this will be ONE-WAY (reinstall only).", symbol="✗",
              indent="    ")
    else:
        _note(RED, "Recovery is DISABLED in config: there will be no recovery code. Only a restart "
                   "of this live system ends it.", symbol="✗", indent="    ")
    if not _confirm("", required_word="DOOMSDAY", assume_yes=args.yes or args.dry_run):
        _cancelled("cancelled — nothing was changed.")
        return 1
    # The code is shown, and typed back, BEFORE anything is changed: a code the
    # operator never saw would be worth nothing.
    code = None
    if recoverable:
        code = D.normalize_code(args.recovery_pass) if args.recovery_pass else D.generate_recovery_code()
        if args.recovery_pass and len(code) < D.MIN_SUPPLIED_CODE:
            _refuse(f"protocol doomsday: a recovery code of your own must have at least "
                    f"{D.MIN_SUPPLIED_CODE} letters and digits. Nothing was changed.")
            return 2
        if not args.dry_run:
            _out()
            _code_box(code)
            _note(YEL, "WRITE THIS DOWN NOW, ON PAPER")
            _put("It is shown only this once and is not stored anywhere in readable form.", lead=_under())
            if not args.yes:
                if not sys.stdin.isatty():
                    _refuse("protocol: refusing to proceed without a terminal; pass -y to confirm.")
                    return 1
                try:
                    _out()
                    tail = _ask("Type the last 4 characters of the code to confirm you have it:")
                except (EOFError, KeyboardInterrupt):
                    _out()
                    _cancelled("cancelled — nothing was changed.")
                    return 1
                if D.normalize_code(tail) != code[-4:]:
                    _cancelled("That does not match. cancelled — nothing was changed.")
                    return 1
    eng = D.Doomsday(dry_run=args.dry_run, log_fn=_log_for(args))
    with _NoInterrupt():
        res = eng.doomsday(recovery_code=code)
    _print_plan(args.dry_run, eng)
    if args.dry_run:
        return 0 if res.get("ok") else 1
    _out()
    if not res.get("armed"):
        _panel("failed", "Doomsday was NOT armed:", [str(res.get("error") or "see the list below")])
        _print_failures(res, eng, args.verbose)
        return 1
    if res.get("ok"):
        _panel("danger", "Doomsday armed", ["This machine is cut off from all networks and devices."])
    else:
        _panel("danger", "Doomsday is armed, but NOT every step succeeded", ["Do not rely on it fully:"])
    _print_failures(res, eng, args.verbose)
    if res.get("drivers_kept"):
        _note(YEL, "Some driver files were kept because their backup failed; they are blocked "
                   "from loading instead.")
    if res.get("builtin_drivers"):
        _note(YEL, "Built into the kernel, so they cannot be removed: "
                   + ", ".join(res["builtin_drivers"]) + ". Their interfaces are down and "
                   "detached and the firewall blocks their traffic.")
    if res.get("recovery_code"):
        _heading("The way back")
        _pairs([("Recovery code (again):", str(res["recovery_code"]), GRN),
                ("Recover with:", "sudo protocol doomsday stop", CYN)])
    elif res.get("recoverable") is False:
        _out()
        if res.get("persistent"):
            _note(RED, "Armed ONE-WAY: networking can only be restored by reinstalling the OS.", symbol="✗")
        else:
            _note(RED, "Armed without a recovery code: networking comes back only with a restart of "
                       "this live system.", symbol="✗")
    _recovery_note(bool(res.get("persistent")), recoverable=res.get("recoverable") is not False)
    return 0 if res.get("ok") else 1


def cmd_status(args) -> int:
    eng = D.Doomsday(dry_run=True)
    st = eng.status()
    if st["armed"]:
        dd = st.get("doomsday") or {}
        if not st.get("details"):
            _panel("danger", "state: DOOMSDAY ARMED",
                   ["The details can be read by root only: " + _cmd("sudo protocol status")])
            return 0
        stage = dd.get("stage") or "armed"
        label, more = {"arming": ("DOOMSDAY ARMING", ["(not finished; the next start completes it)"]),
                       "disarming": ("DOOMSDAY RECOVERY NOT FINISHED",
                                     ["(run: " + _cmd("sudo protocol doomsday stop") + ")"]),
                       }.get(stage, ("DOOMSDAY ARMED", []))
        _panel("danger", "state: " + label, more)
        # Where the backup is kept is shown to root with -v; otherwise only that there is one.
        backup = dd.get("driver_backup")
        rows = [("armed", str(dd.get("at", "?"))),
                ("drivers deleted on kernels", ", ".join(dd.get("deleted_driver_kernels") or []) or "none")]
        if dd.get("drivers_kept"):
            rows.append(("drivers kept", f"{len(dd['drivers_kept'])} (backup failed, blocked instead)"))
        rows.append(("driver backup", str(backup) if backup and _steps_shown(getattr(args, "verbose", False))
                     else "kept" if backup else "(none)"))
        rows.append(("recoverable", "yes — needs the recovery code" if dd.get("recovery") else "NO (one-way)"))
        _pairs(rows)
        if not st.get("persistent"):
            _note(YEL, "live system without persistence: this ends with the next restart", indent="    ")
    elif st["locked"]:
        ld = st.get("lockdown") or {}
        _panel("caution", "state: LOCKDOWN active", ["A lockdown is in force."])
        rows = [("since", str(ld.get("at")))] if ld.get("at") else []
        _pairs(rows + [("ends", "reversible with: " + _cmd("sudo protocol lockdown stop"))])
    elif st.get("carried_over"):
        _panel("caution", "state: a lockdown was in force when this computer was last shut down.",
               ["The start-up clears it by itself; if the network is still off, run: "
                + _cmd("sudo protocol lockdown stop")])
    else:
        _panel("done", "state: normal", ["No lockdown, networking is under the usual control."])
    return 0


def cmd_enforce(args) -> int:  # systemd boot unit
    if not _is_root():
        return 0
    eng = D.Doomsday()
    res = eng.enforce()
    # This output goes to the system journal, which the desktop user can read: plain sentences
    # there, the steps as they are in the root-only detail log.
    for line in res.get("problems") or []:
        _detail("step_failed", "enforce: " + line)
    for line in eng.plain_problems():
        _out("protocol enforce: failed: " + line)
    return 0 if res.get("ok") else 1


def cmd_netdown(args) -> int:  # udev on a new network interface
    if not _is_root():
        return 0
    res = D.Doomsday().netdown(args.iface)
    return 0 if res.get("ok") else 1


def cmd_lockdown_clear(args) -> int:  # systemd, once per start
    if not _is_root():
        return 0
    res = D.Doomsday().lockdown_clear()
    return 0 if res.get("ok") else 1


def _common(for_subcommand: bool) -> argparse.ArgumentParser:
    """The options every command takes. They may be written before the command
    (`protocol --dry-run lockdown`) or after it (`protocol lockdown --dry-run`).

    Each call builds its OWN option objects. One shared set would be changed by
    `set_defaults` for every parser at once: the copy on the subcommand would then
    carry a real default, and that default would overwrite an option given before
    the subcommand. `protocol --dry-run doomsday` would run for real. So the top
    parser gets real defaults, and a subcommand sets a value only when the option
    is written after it (SUPPRESS)."""
    sup = argparse.SUPPRESS
    c = argparse.ArgumentParser(add_help=False)
    c.add_argument("--dry-run", action="store_true", default=sup if for_subcommand else False,
                   help="show exactly what would happen; change nothing, run nothing")
    c.add_argument("-y", "--yes", action="store_true", default=sup if for_subcommand else False,
                   help="skip the confirmation prompts")
    c.add_argument("--force", action="store_true", default=sup if for_subcommand else False,
                   help="allow a real run on a computer that is not running Spectranox OS, or inside a container")
    c.add_argument("--recovery-pass", default=sup if for_subcommand else None,
                   help="recovery code (for scripts; `doomsday stop` asks for it otherwise)")
    c.add_argument("-v", "--verbose", action="store_true", default=sup if for_subcommand else False,
                   help="log each step as it runs, and list the steps that did not apply")
    return c


class _Parser(argparse.ArgumentParser):
    """`protocol --help` as a screen like the others. The texts of the options are the parser's own."""

    def format_help(self) -> str:
        _SINK.append([])
        try:
            _panel("info", "PROTOCOL", [self.description or ""], tag="HELP")
            _heading("How to run it")
            _out("    " + _c(CYN, "sudo protocol <command> [options]"))
            groups = (
                (YEL, "▲", "Lockdown: reversible", (
                    ("lockdown", "Cut every network and port, wired and wireless. It ends with "
                                 "\"lockdown stop\" or a restart."),
                    ("lockdown stop", "Put back exactly what was on before. Nothing that was off is switched on."),
                    ("lockdown status", "Show whether a lockdown is in force."))),
                (RED, "■", "Doomsday: permanent", (
                    ("doomsday", "Cut this machine off for good, across restarts. A recovery code is shown "
                                 "first: write it down."),
                    ("doomsday stop", "Owner recovery. It asks for the recovery code and puts back the "
                                      "drivers and what was on before."))),
                (CYN, "◆", "State", (
                    ("status", "Show the current state."),)),
            )
            names = max(len(name) for _c1, _s, _t1, rows in groups for name, _text in rows) + len("sudo protocol ")
            stacked = _width() - (6 + names) < 30
            for colour, symbol, title, rows in groups:
                _out()
                _out("  " + _c(colour, _sym(symbol) + " " + title))
                for name, text in rows:
                    line = "sudo protocol " + name
                    if stacked:
                        _out("    " + _c(BOLD, line))
                        _put(text, lead="      ")
                    else:
                        _put(text, lead="    " + line.ljust(names) + "  ",
                             shown="    " + _c(BOLD, line.ljust(names)) + "  ")
            _heading("Options")
            options = []
            for action in self._actions:
                if not action.option_strings or action.help in (None, argparse.SUPPRESS):
                    continue
                name = ", ".join(action.option_strings)
                if action.nargs != 0:
                    name += " " + (action.metavar or "CODE")
                options.append((name, action.help))
            names = max(len(name) for name, _text in options)
            stacked = _width() - (6 + names) < 30
            for name, text in options:
                if stacked:
                    _out("    " + _c(BOLD, name))
                    _put(text, lead="      ")
                else:
                    _put(text, lead="    " + name.ljust(names) + "  ", shown="    " + _c(BOLD, name.ljust(names)) + "  ")
            _heading("Good to know")
            _items([("", "Try it first: with --dry-run nothing is changed and nothing is run."),
                    ("", "The command says \"active\" only when the cut is in place, and lists what "
                         "failed when it is not."),
                    ("", "More about one command: " + _cmd("protocol lockdown --help") + ", "
                         + _cmd("protocol doomsday --help"))],
                   symbol="•", colour=CYN)
        finally:
            lines = _SINK.pop()
        return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="protocol", parents=[_common(False)],
                description="Spectranox OS network lockdown / doomsday control.")
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=argparse.ArgumentParser)

    sp = sub.add_parser("lockdown", parents=[_common(True)],
                        help="reversible kill of all networks and ports")
    sp.add_argument("action", nargs="?", default="", help="(empty) | stop | status")
    sp.set_defaults(func=cmd_lockdown)

    sp = sub.add_parser("doomsday", parents=[_common(True)], help="permanent, boot-enforced lockdown")
    sp.add_argument("action", nargs="?", default="", help="(empty) | stop")
    sp.set_defaults(func=cmd_doomsday)

    sp = sub.add_parser("status", parents=[_common(True)], help="show the current state")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("enforce", parents=[_common(True)], help="(internal: boot-time re-enforcer)")
    sp.set_defaults(func=cmd_enforce)

    sp = sub.add_parser("netdown", parents=[_common(True)], help="(internal: udev new-interface hook)")
    sp.add_argument("iface")
    sp.set_defaults(func=cmd_netdown)

    sp = sub.add_parser("lockdown-clear", parents=[_common(True)],
                        help="(internal: at start-up, end a lockdown that a restart interrupted)")
    sp.set_defaults(func=cmd_lockdown_clear)
    return p


def _show_details() -> None:
    """Root with the debug switch on a terminal sees the details this run logged; nobody else."""
    try:
        guard = _GUARD[0] if _GUARD else None
        if guard is not None:
            guard.show_details()
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return _run(args)
    finally:
        _show_details()


def _run(args) -> int:
    try:
        return int(args.func(args) or 0)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        _out("\ncancelled.")
        return 130
    except Exception as exc:  # never dump a traceback at an operator, nor the system's own error text
        _detail("stopped", f"protocol {getattr(args, 'cmd', '')}: {type(exc).__name__}: {exc}")
        _refuse(MSG_STOPPED)
        if _steps_shown(getattr(args, "verbose", False)):
            _out(_c(DIM, f"  detail: {type(exc).__name__}: {exc}"))
        return 1


if __name__ == "__main__":
    sys.exit(main())
