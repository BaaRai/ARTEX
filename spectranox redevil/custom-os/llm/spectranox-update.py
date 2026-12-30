#!/usr/bin/env python3
"""spectranox-update - check for and install updates of Spectranox OS.

  spectranox-update check            See whether a newer version is ready.
  spectranox-update apply [--force]  Download, check and install it (needs sudo).
  spectranox-update status           Show the installed version and the update settings.

Exit codes: check -> 0 if up to date (or updates are not set up), 10 if an update is
                     ready, 75 if there is no connection, 76 if the update service did not
                     answer with an update list, 1 on any other fault.
            apply -> 0 if done or nothing to do, 75 if there is no connection (try again
                     later), 76 if the update service did not answer with an update list
                     (try again later), 1 on any other fault.

Everything printed is a plain sentence. What really went wrong is kept in a log only
root can read; root also sees it on the terminal with SPECTRANOX_DEBUG=1.
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import traceback
from pathlib import Path

MISSING_TEXT = ("A part of Spectranox is missing or damaged on this computer. "
                "Update or reinstall Spectranox Security OS.")

for _cand in ("/usr/local/lib/spectranox/spectranox_update.py",
              str(Path(__file__).resolve().parent / "spectranox_update.py"),
              "/workspace/llm/spectranox_update.py"):
    if os.path.isfile(_cand):
        try:
            _spec = importlib.util.spec_from_file_location("spectranox_update", _cand)
            u = importlib.util.module_from_spec(_spec)
            _spec.loader.exec_module(u)  # type: ignore[union-attr]
        except (Exception, SystemExit):         # a broken file: the plain sentence below, never a traceback
            continue
        break
else:
    sys.stderr.write(MISSING_TEXT + "\n")
    sys.exit(3)


# "Temporary failure, try again later" (EX_TEMPFAIL). spectranox-update.service lists it
# under SuccessExitStatus: a machine without a network has not failed, the timer asks again.
# Only "nothing answered" ends with it.
EXIT_CHANNEL_UNREACHABLE = 75
# "The other side answered something unexpected" (EX_PROTOCOL): the update address answered,
# but not with an update list (a web page, an error). That is a fault on the vendor's side,
# not of this computer, so it has its own code and the service lists it under
# SuccessExitStatus as well: a machine must not sit in the failed state every 12 hours for a
# fault that is not its own. The vendor is told by the report apply() sends.
EXIT_SERVICE_NOT_READY = 76
EXIT_UPDATE_READY = 10
# The exit codes of "apply" that spectranox-update.service must count as "finished, nothing
# failed on this computer". A test holds the unit's SuccessExitStatus line to this list.
UNIT_SUCCESS_EXIT_CODES = (EXIT_CHANNEL_UNREACHABLE, EXIT_SERVICE_NOT_READY)

CRASH_TEXT = "Something went wrong and the command stopped. Nothing was changed."
CRASH_TEXT_APPLY = ("Something went wrong and the update stopped. "
                    "Restart the computer, then check for updates again.")
OUTPUT_LOST_TEXT = "The answer could not be written out. Run the command again without sending its output elsewhere."


def _debug(line: str) -> None:
    """One technical line: only for root with SPECTRANOX_DEBUG=1, only on a terminal."""
    switch = getattr(u.guard, "debug_details", None)
    try:
        if switch is not None and switch():
            print("detail: " + line, file=sys.stderr)
    except Exception:
        pass


# Where the answer is printed can fail by itself: the reader of a pipe has gone
# ("spectranox-update status | head -1"), the disk behind a redirection is full, or the
# terminal cannot show a character. None of that may end in Python's own words, and none of
# it changes what the command found: the work is done, and the exit code still says how it went.
_OUT_LOST: list[BaseException] = []


def _say(text: str) -> None:
    """Print one line of the answer. Never raises."""
    if _OUT_LOST:
        return
    try:
        try:
            print(text)
        except UnicodeError:                    # a terminal that cannot show a character of it
            enc = getattr(sys.stdout, "encoding", None) or "ascii"
            print(str(text).encode(enc, "replace").decode(enc, "replace"))
    except (OSError, ValueError) as exc:        # a closed pipe, a full disk, a closed stream
        _OUT_LOST.append(exc)


def _flush_out() -> None:
    """Hand the printed lines over now, while a failure can still be dealt with here."""
    if _OUT_LOST:
        return
    try:
        sys.stdout.flush()
    except (OSError, ValueError) as exc:
        _OUT_LOST.append(exc)


def _warn(text: str) -> None:
    """One plain line on stderr. Never raises."""
    try:
        print(text, file=sys.stderr)
        sys.stderr.flush()
    except Exception:
        pass


def _after_lost_output(code: int) -> int:
    """The answer could not be written out. Python must not say so in its own words when the
    program ends, so standard output is pointed at nothing. A reader that went away needs no
    message; any other failure gets one plain line and is not reported as success."""
    if not _OUT_LOST:
        return code
    exc = _OUT_LOST[0]
    del _OUT_LOST[:]
    try:
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, sys.stdout.fileno())
        os.close(null)
    except Exception:                           # not a real file (a test, a closed stream)
        pass
    if isinstance(exc, BrokenPipeError):
        return code
    _warn(OUTPUT_LOST_TEXT)
    return code or 1


def check_exit_code(info) -> int:
    """How "spectranox-update check" ends for an answer of the library."""
    if info.get("available"):
        return EXIT_UPDATE_READY
    if info.get("code") in ("up_to_date", "not_set_up"):
        return 0
    if info.get("unreachable"):
        return EXIT_CHANNEL_UNREACHABLE
    return EXIT_SERVICE_NOT_READY if info.get("code") == "server_problem" else 1


def apply_exit_code(res) -> int:
    """How "spectranox-update apply" ends for an answer of the library. The timer's service
    counts UNIT_SUCCESS_EXIT_CODES as "nothing failed on this computer"."""
    if res.get("ok"):
        return 0
    if res.get("offline"):
        return EXIT_CHANNEL_UNREACHABLE
    return EXIT_SERVICE_NOT_READY if res.get("code") == "server_problem" else 1


def cmd_check(_args):
    info = u.check()
    _say(f"Installed version: {info['current']}")
    if info.get("latest"):
        _say(f"Newest version: {info['latest']}")
    _say(info["reason"])
    _debug(f"code {info.get('code')}; offered by: {info.get('source') or 'nothing'}"
           + (f"; the update address gave: {info['channel_code']}" if info.get("channel_code") else ""))
    return check_exit_code(info)


def cmd_apply(args):
    res = u.apply(force=args.force)
    _say(res["reason"])
    if res.get("applied"):
        _say(f"Installed version: {res['to']} (before: {res['from']})")
    return apply_exit_code(res)


def cmd_status(_args):
    cfg = u.guard.load_config()
    current = u.installed_version()
    _say(f"Installed version: {current}")
    _say("Automatic updates: " + ("on" if cfg.get("auto_update", True) else "off"))
    rel = u.control_release(cfg)
    if rel and u.is_newer(rel["version"], current):
        _say(f"Ready to install: version {rel['version']}" + (" (required update)" if rel["mandatory"] else ""))
    elif not rel and not str(cfg.get("update_url") or "").strip():
        _say(u.REASONS["not_set_up"])
    _debug(f"update address: {cfg.get('update_url') or 'none'}")
    _debug(f"update channel: {cfg.get('update_channel', 'stable')}")
    _debug("release in the vendor's signed list: "
           + (f"{rel['version']} for channel {rel['channel']}" if rel else "none for this computer"))
    return 0


def _note_crash(command: str, exc: BaseException) -> None:
    """Something unexpected: the whole story goes to the detail log, not to the screen."""
    try:
        frames = traceback.extract_tb(exc.__traceback__)[-8:]
        where = " < ".join(f"{os.path.basename(f.filename)}:{f.lineno} {f.name}" for f in reversed(frames))
        u.guard.detail_log("update", "crash", f"{command}: {type(exc).__name__}: {exc} | {where}")
    except Exception:
        pass


class _Parser(argparse.ArgumentParser):
    """A mistyped command is answered without the word "error": what was wrong, and where to
    read how the command is used."""

    def error(self, message):
        try:
            self.print_usage(sys.stderr)
        except Exception:
            pass
        self.exit(2, f"{self.prog}: {message}\nRun 'spectranox-update -h' to see how the command is used.\n")


def main(argv=None):
    p = _Parser(prog="spectranox-update", description=__doc__.strip().splitlines()[0])
    # "command" is the word a mistake is named with, and "commands" the heading in the help.
    sub = p.add_subparsers(dest="cmd", required=True, metavar="command", title="commands")
    sub.add_parser("check", help="see whether a newer version is ready").set_defaults(func=cmd_check)
    a = sub.add_parser("apply", help="download, check and install the update (needs sudo)")
    a.add_argument("--force", action="store_true", help="install now, also when automatic updates are off")
    a.set_defaults(func=cmd_apply)
    sub.add_parser("status", help="show the installed version and the update settings").set_defaults(func=cmd_status)
    del _OUT_LOST[:]
    try:
        args = p.parse_args(argv)
    except SystemExit as stop:                  # the help, or a mistyped command: argparse has printed
        _flush_out()
        code = stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 2)
        raise SystemExit(_after_lost_output(code))
    except Exception as exc:                    # the help could not be printed: never a traceback
        _note_crash("arguments", exc)
        _warn(CRASH_TEXT)
        return 1
    try:
        code = args.func(args)
        _flush_out()
    except KeyboardInterrupt:
        _warn("Stopped.")
        code = 130
    except Exception as exc:                    # never a traceback on the screen
        _note_crash(args.cmd, exc)
        _warn(CRASH_TEXT_APPLY if args.cmd == "apply" else CRASH_TEXT)
        code = 1
    code = _after_lost_output(code)
    show = getattr(u.guard, "show_details", None)
    if show is not None:
        try:
            show()                              # prints only for root with SPECTRANOX_DEBUG=1, on a terminal
        except Exception:
            pass
    return code


if __name__ == "__main__":
    raise SystemExit(main())
