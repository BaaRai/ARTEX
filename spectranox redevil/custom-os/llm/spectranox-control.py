#!/usr/bin/env python3
"""
spectranox-control: the root service of the Spectranox OS control layer
=======================================================================

Installed as /usr/local/bin/spectranox-control. It is glue over the hub
(spectranox_control) and the modules beside it:

- ``watch`` is the service. It keeps the device in sync with the vendor's
  Realtime Database (Server-Sent Events, with polling as the fallback), rebuilds
  the state after every change and reacts to it (license recheck, update start,
  scope firewall table, vendor actions), sends the heartbeat and flushes the
  outbox, and answers the Settings app and the command-line tools on a unix
  socket (one JSON object per line each way, peer credentials checked).
- ``sync``, ``status``, ``entitlements``, ``notices``, ``ack``, ``feedback``,
  ``policy``, ``doctor`` and ``call`` are thin commands that work with or without
  the service running.

Nothing slow runs on a socket connection thread: every operation runs in a worker
that is joined with a time limit, and long work (model downloads) returns a job id.
Nothing a client sends is ever used as a path or a command.
"""

from __future__ import annotations

import argparse
import collections
import copy
import importlib.util
import json
import os
import random
import re
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import types
import urllib.error
import urllib.request
from pathlib import Path


def _load_sibling(name: str):
    """Load a Spectranox runtime module by file path, once per process."""
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", os.path.join(here, "..", "..", "llm"), "/workspace/llm"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(mod)
                sys.modules[name] = mod
            except BaseException:
                sys.modules.pop(name, None)
                raise
            return mod
    raise ImportError(f"Spectranox module not found: {name}")


MSG_PART_DAMAGED = ("A part of Spectranox is missing or damaged on this computer. Update or reinstall "
                    "Spectranox Security OS.")
EXIT_PART_DAMAGED = 3                # as spectranox-update: a part is missing or damaged

try:
    hub = _load_sibling("spectranox_control")
    guard = _load_sibling("spectranox_guard")
except Exception:
    if __name__ != "__main__":
        raise
    # Typed as a command: one plain sentence instead of a traceback with the install paths.
    # (There is nowhere to keep the detail: the part that holds the detail log did not load.)
    print(MSG_PART_DAMAGED, file=sys.stderr)
    raise SystemExit(EXIT_PART_DAMAGED) from None

VERSION = str(getattr(hub, "VERSION", "1.0.0"))

MAX_REQUEST_BYTES = 256 * 1024       # one request line
READ_TIMEOUT = 30.0                  # seconds a client may take to send its request
OP_TIMEOUT = 20.0                    # seconds an operation may run before the answer is "timeout"
ACTIVATE_INTERVAL = 3.0              # one license.activate attempt per this many seconds
TELEMETRY_LIMIT = 20                 # telemetry.error + telemetry.violation per window
TELEMETRY_WINDOW = 60.0
SPEND_LIMIT = 60                     # uses that cost credits per window
SPEND_WINDOW = 60.0
STREAM_FAILURES = 3                  # failed streams in a row before polling
DEGRADE_SEC = 1800.0                 # polling time after a stream was given up
FULL_SYNC_SEC = 86400.0              # one full sync a day whatever the realtime mode
RESOLVE_SEC = 600.0                  # names in the firewall table are re-resolved this often
REBUILD_SEC = 600.0             # the state is rebuilt this often for date-dependent notices
TICK_SEC = 1.0
IDLE_CHECK_SEC = 5.0                 # a stream thread that has nothing to do looks again after this
ROLE_CHECK_SEC = 5.0                 # the administrator's launchers follow the stored license this often
ROLE_ASK_AGAIN_SEC = 60.0            # a role the license does not have yet is asked for again after this
SITE_ASK_SEC = 3600.0                # the website is asked for plans, notices and banners this often
SITE_AGAIN_SEC = 60.0                # ... after an answer that never came: from this ...
SITE_AGAIN_MOST_SEC = 900.0          # ... up to this
SITE_FETCH_TIMEOUT = 8.0             # one question lasts at most twice this: below OP_TIMEOUT
SITE_KEEP_SEC = 10.0                 # an answer serves everyone who asks within this time
SITE_KEEP_FAILED_SEC = 3.0           # ... and one that never came within this
KEY_CHECK_SEC = 5.0                  # the license stream checks the activated key this often
SHUTDOWN_SEC = 5.0
STATUS_EVERY_SEC = 60.0
RECHECK_TIMEOUT = 120.0
COMMAND_TIMEOUT = 30.0

# Launchers only an administrator of the OS gets. The image ships each one with NoDisplay=true, so
# no menu and no application search offers it. While the user is an administrator a copy without
# that line lies in the folder the desktop reads first; the desktop notices it without a restart.
ADMIN_LAUNCHERS = ("spectranox-studio.desktop",)
LAUNCHERS_SHIPPED = Path("/usr/share/applications")
LAUNCHERS_SHOWN = Path("/usr/local/share/applications")

RECHECK_CMD = ("spectranox-guard", "recheck")
UPDATE_CMD = ("systemctl", "--no-block", "start", "spectranox-update.service")
NFT_APPLY_CMD = ("nft", "-f", "-")
NFT_DELETE_CMD = ("nft", "delete", "table", "inet", "spectranox_scope")

REALTIME_MODES = ("stream", "license", "poll", "off")
SECRET_PROVIDERS = ("openai", "anthropic", "custom")
FEEDBACK_CATEGORIES = ("general", "bug", "idea", "model", "license")

_MODEL_ID_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,62}")
_JOB_ID_RE = re.compile(r"[0-9a-f]{16}")
_NOTICE_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,100}")
_KEY_HASH_RE = re.compile(r"[0-9a-f]{32}")
_DB_PATH_RE = re.compile(r"[A-Za-z0-9_/\-]+")
_OP_RE = re.compile(r"[a-z][a-z0-9_.]{0,63}")
_OP_CODE_RE = re.compile(r"[a-z][a-z0-9_]{1,40}")
_PRICE_ITEM_RE = re.compile(r"[a-z][a-z0-9_.]{1,63}")
# Of a release record, what the answer to "update.check" passes on to any local user.
UPDATE_META_SHOWN = ("version", "notes", "mandatory", "title", "released", "size")

_UNSET = object()

# --------------------------------------------------------------------------- #
# What a caller is told when something fails (docs/ERROR-MESSAGES.md)
# --------------------------------------------------------------------------- #
# Every answer on the socket goes to any local user, and Settings shows it as it is. So an
# answer carries a short code and one fixed plain sentence, never the name of a request, of a
# part or of an exception. What really happened goes to the root-only detail log.
MSG_FAILED = hub.MSG_FAILED
MSG_VALUE = "That value was not accepted. Check it and try again."
MSG_REQUEST = "The request could not be read."
REASONS = {
    "internal": MSG_FAILED,
    "unknown_op": "This version of Spectranox does not know that request. Update Spectranox Security OS "
                  "and try again.",
    # The request is not stopped when its time is up: it may still finish. So the sentence
    # must not say "stopped", and it must not tell the person to do it again at once.
    "timeout": "That is taking longer than expected. It may still finish: wait a moment and look again "
               "before you try again.",
    "denied": "This user account may not change the Spectranox settings.",
    "bad_args": MSG_VALUE,
    "part_missing": "A part of Spectranox is missing on this computer. Update or reinstall "
                    "Spectranox Security OS.",
    "failed": MSG_FAILED,
    "not_found": "There is no such download.",
    "rate": "Too many requests were sent in a short time. Wait a minute and try again.",
    "config": "The AI is not set up yet. Open Settings > AI and choose where the AI should run.",
}
MSG_UPDATE_NOT_STARTED = "The update could not be started. Restart the computer and try again."
# What ONE user may put into the root-only detail log, by handing lines in (detail.log) and
# by sending requests that make the service write a line. Counted in bytes, as the file is.
DETAIL_LIMIT = 30                    # lines per window
DETAIL_WINDOW = 60.0
DETAIL_BYTES = 16 * 1024             # bytes of detail per window
DETAIL_HOUR = 3600.0
DETAIL_HOUR_LIMIT = 240              # lines per hour
DETAIL_HOUR_BYTES = 128 * 1024       # bytes of detail per hour
DETAIL_LINE_BYTES = 600              # one detail: cut to this many bytes (not characters), as the log does
DETAIL_TEXT_CHARS = 2000             # one handed-in detail: refused when it has more characters
JOURNAL_LIMIT = 20                   # journal lines the requests of one user may cause per window
DOWNLOAD_LIMIT = 10                  # model downloads one user may start per window
DOWNLOAD_WINDOW = 60.0
MSG_DOWNLOAD_RATE = "Too many downloads were started in one minute. Wait a minute and try again."
MSG_DETAIL_RATE = "Too many notes were sent in a short time, so this one was not kept."
# Remote control and the conversation page of an ordinary user (docs/REMOTE-CONTROL.md). Each
# user has an own budget per minute for each kind of request.
USER_RATE_WINDOW = 60.0
USER_RATES = {"plans.get": 30, "remote.status": 120, "remote.set": 10, "chat.read": 600, "chat.write": 300,
              "website.open": 20, "website.status": 60, "website.unlink": 10}
MSG_USER_RATE = "Too many requests were sent in one minute. Wait a minute and try again."
MSG_NO_CONVERSATION = "That conversation is not there any more."
# What chat.create and chat.append answer for a license that does not include the AI Chat page
# (equal to the sentences of the remote-link library; the first one when nothing else is known).
MSG_CHAT_NOT_INCLUDED = (
    "Remote control and the AI Chat page come with Security Edition and Ultimate Security Edition.",
    "Remote control is switched off for this license. Contact support.",
    "Your license is not active right now, so remote control and the AI Chat page cannot be used.")
REMOTE_UNIT = "spectranox-remote-link.service"
REMOTE_START_CMD = ("systemctl", "--no-block", "start", REMOTE_UNIT)
REMOTE_STOP_CMD = ("systemctl", "--no-block", "stop", REMOTE_UNIT)
_CHAT_SID_RE = re.compile(r"[0-9a-f]{16}")
_CHAT_ASK_RE = re.compile(r"[0-9a-f]{8}")
CHAT_AFTER_MAX = 1 << 62
# What the service was doing, in plain words, for the lines it writes to the journal.
_TASK_WORDS = {"heartbeat": "sending the sign of life", "full_sync": "the daily sync",
               "poll_public": "asking for news from Spectranox", "poll_license": "asking about the license",
               "resolve": "refreshing the firewall rules for targets", "rebuild": "working out the state again",
               "role": "checking the administrator rights"}


def _detail(code, detail="") -> None:
    """Keep the detail of a fault for root (the root-only detail log). Never raises."""
    try:
        guard.detail_log("control", code, detail)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Lines that a user's request causes
# --------------------------------------------------------------------------- #
# The socket is open to every local user. Whatever a request makes the service write (a line
# in the root-only detail log, a line in the journal) is therefore written "for" that user:
# it is marked with the user, it comes out of that user's budget, and the same line many
# times over is written once with a count. Without this a normal user could push root's own
# fault record out of the log and fill the journal in seconds. The lines the service writes
# by itself (its loops, its timers) and the lines of root's own requests are not limited.
# The other half lives in the log itself (spectranox_guard): a line that carries an origin is
# cut to DETAIL_USER_MAX_BYTES and counted against a share of the file of its own, so it can
# never push out a line that root's own programs wrote. This side keeps each user inside a
# budget, so that one user cannot fill that share (and push other users' lines out) either.


_REQUEST = threading.local()         # .who = (UserLines, uid) while a user's request is served

def user_detail(text) -> str:
    """A detail that a user handed in, or that a user's request caused, as it is kept: one
    line, with keys, tokens and passwords taken out (guard.scrub_detail, the one net for the
    whole OS), and cut to DETAIL_LINE_BYTES bytes. The file counts bytes, so the cut and the
    user's budget count bytes too: 2,000 characters can be 8,000 bytes."""
    try:
        out = guard.scrub_detail(text)
    except Exception:
        out = "[unreadable]"
    limit = DETAIL_LINE_BYTES
    theirs = getattr(guard, "DETAIL_USER_MAX_BYTES", None)       # what the log keeps of such a line
    if isinstance(theirs, int) and not isinstance(theirs, bool) and 0 < theirs < limit:
        limit = theirs
    raw = out.encode("utf-8", "replace")
    if len(raw) > limit:
        out = raw[:limit].decode("utf-8", "ignore")
    return out


class UserLines:
    """The budget of each user for lines in the root-only detail log and in the journal."""

    NOTE_BYTES = 160                 # what a count line costs

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self._lock = threading.Lock()
        self._users: dict = {}

    def _user(self, uid, now: float) -> dict:
        idle = [u for u, e in self._users.items() if u != uid and not e["again"] and not e["dropped"]
                and (not e["kept"] or now - e["kept"][-1][0] >= DETAIL_HOUR)
                and (not e["journal"] or now - e["journal"][-1] >= DETAIL_WINDOW)]
        for other in idle:
            del self._users[other]
        e = self._users.get(uid)
        if e is None:
            e = self._users[uid] = {"kept": collections.deque(), "journal": collections.deque(), "last": None,
                                    "last_at": 0.0, "again": 0, "dropped": 0}
        while e["kept"] and now - e["kept"][0][0] >= DETAIL_HOUR:
            e["kept"].popleft()
        while e["journal"] and now - e["journal"][0] >= DETAIL_WINDOW:
            e["journal"].popleft()
        return e

    @staticmethod
    def _room(e: dict, now: float, size: int) -> bool:
        recent = [b for t, b in e["kept"] if now - t < DETAIL_WINDOW]
        return (len(recent) < DETAIL_LIMIT and sum(recent) + size <= DETAIL_BYTES
                and len(e["kept"]) < DETAIL_HOUR_LIMIT
                and sum(b for _t, b in e["kept"]) + size <= DETAIL_HOUR_BYTES)

    @staticmethod
    def _notes(e: dict) -> list:
        notes = []
        if e["again"]:
            notes.append(("repeated", f"the line before this one came {e['again']} more times"))
        if e["dropped"]:
            notes.append(("left_out", f"{e['dropped']} lines were left out: over this user's limit"))
        return notes

    def keep(self, write, uid, part, code, detail, handed_in: bool = False):
        """Store one line for *uid* through *write* (the guard's detail_log).

        True: stored, or counted on the same line just before it. False: the log did not take
        it. None: over the user's budget, so it was dropped (and counted)."""
        text = user_detail(detail)
        origin = f"uid:{uid}" if handed_in else f"request-of-uid:{uid}"
        key = (str(part), str(code), text, handed_in)
        size = len(text.encode("utf-8", "replace"))
        with self._lock:
            now = self.clock()
            e = self._user(uid, now)
            if key == e["last"] and now - e["last_at"] < DETAIL_WINDOW:
                e["again"] += 1
                return True
            notes = self._notes(e)
            size += self.NOTE_BYTES * len(notes)
            if not self._room(e, now, size):
                e["dropped"] += 1
                return None
            e["kept"].append((now, size))
            e["last"], e["last_at"], e["again"], e["dropped"] = key, now, 0, 0
        try:
            for note_code, note in notes:
                write("control", note_code, note, origin=origin)
            return bool(write(part, code, text, origin=origin))
        except Exception:
            return False

    def flush(self, write) -> int:
        """Write the counts that wait for a next line which did not come. Returns how many."""
        todo = []
        with self._lock:
            now = self.clock()
            for uid, e in list(self._users.items()):
                if (e["again"] or e["dropped"]) and now - e["last_at"] >= DETAIL_WINDOW:
                    notes = self._notes(e)
                    if not self._room(e, now, self.NOTE_BYTES * len(notes)):
                        continue
                    e["kept"].append((now, self.NOTE_BYTES * len(notes)))
                    handed_in = bool(e["last"][3]) if e["last"] else False
                    e["last"], e["again"], e["dropped"] = None, 0, 0
                    todo.extend((uid, handed_in, c, n) for c, n in notes)
        for uid, handed_in, note_code, note in todo:
            try:
                write("control", note_code, note, origin=f"uid:{uid}" if handed_in else f"request-of-uid:{uid}")
            except Exception:
                pass
        return len(todo)

    def journal(self, uid) -> str:
        """May a request of *uid* put one more line into the journal? "yes", "last" (this one
        is replaced by a note that more are left out) or "no"."""
        with self._lock:
            e = self._user(uid, self.clock())
            if len(e["journal"]) > JOURNAL_LIMIT:
                return "no"
            e["journal"].append(self.clock())
            return "yes" if len(e["journal"]) <= JOURNAL_LIMIT else "last"


def _caused_by(lines, uid):
    """What _REQUEST.who is while a request of *uid* is served: None for root's own requests
    (root may write the log anyway), else the budget and the user."""
    if lines is None or uid == 0:
        return None
    return lines, (uid if isinstance(uid, int) and not isinstance(uid, bool) else -1)


def _carry(fn):
    """*fn* for another thread, which then counts as the request of the same user."""
    who = getattr(_REQUEST, "who", None)

    def run(*args, **kwargs):
        _REQUEST.who = who
        return fn(*args, **kwargs)
    return run


def _plain_detail_log(fn):
    """The guard's own detail_log behind *fn* (which may be the gate below)."""
    return getattr(fn, "_spx_plain", fn)


def _gated(plain):
    def detail_log(part, code, detail="", origin=""):
        who = getattr(_REQUEST, "who", None)
        if who is None or origin:
            return plain(part, code, detail, origin)
        lines, uid = who
        return bool(lines.keep(plain, uid, part, code, detail))

    detail_log._spx_plain = plain
    detail_log.__doc__ = plain.__doc__
    return detail_log


_COVERED = {"modules": -1}


def cover_detail_logs() -> None:
    """Put the gate in front of detail_log() of every copy of the guard in this process (the
    libraries load their own): a line written while a user's request is served then goes
    through that user's budget, whichever part of the OS writes it."""
    if len(sys.modules) == _COVERED["modules"]:
        return
    seen = [guard, getattr(hub, "guard", None)]
    for name, mod in list(sys.modules.items()):
        if isinstance(name, str) and name.startswith("spectranox"):
            seen.extend((mod, getattr(mod, "guard", None)))
    for g in seen:
        fn = getattr(g, "detail_log", None)
        if (isinstance(g, types.ModuleType) and callable(fn) and hasattr(g, "DETAIL_LOG_DIR")
                and not hasattr(fn, "_spx_plain")):
            try:
                g.detail_log = _gated(fn)
            except Exception:
                pass
    _COVERED["modules"] = len(sys.modules)


def _exc_text(exc) -> str:
    """Kind and text of an exception, for the detail log only."""
    return f"{type(exc).__name__}: {exc}"


def _provider_detail(what: str, backend, exc) -> None:
    """Keep what an AI provider really answered (its status, its own words, the kind of the
    system's error) for root. The caller's answer holds only the provider's code and a fixed
    sentence. The provider layer has taken keys and tokens out of these texts already."""
    code = str(getattr(exc, "code", "") or "failed")
    who = str(backend.get("provider") or backend.get("route") or "") if isinstance(backend, dict) else ""
    said = str(getattr(exc, "message", "") or "") or _exc_text(exc)
    more = str(getattr(exc, "detail", "") or "")
    status = getattr(exc, "status", None)
    _detail("ai_" + code, f"{what} ({who or 'no provider'}): {said}"
            + (f"; {more}" if more else "") + (f"; HTTP {status}" if status else ""))


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #

_LOG_LOCK = threading.Lock()
_SCRUBS = (
    (re.compile(r"\b[A-Za-z0-9]{5}(?:-[A-Za-z0-9]{5}){4}\b"), "[license key]"),
    (re.compile(r"\b(?:sk|pk|rk|spx1)[-_.][A-Za-z0-9_.\-]{6,}"), "[secret]"),
    (re.compile(r"(?i)\bbearer\s+\S+"), "Bearer [hidden]"),
    (re.compile(r"(?i)(api[_-]?key|token|auth)=([^&\s]+)"), r"\1=[hidden]"),
    (re.compile(r"\b[0-9a-f]{64}\b"), "[token]"),
)


def scrub(text) -> str:
    """One log-safe line: no license key, API key, bearer or token."""
    out = " ".join(str(text).split())
    for rx, repl in _SCRUBS:
        out = rx.sub(repl, out)
    return out[:600]


def log(level: str, message) -> None:
    """A plain line on stderr with a level word. While a user's request is served the line
    comes out of that user's budget: a flood of requests cannot fill the journal."""
    who = getattr(_REQUEST, "who", None)
    if who is not None:
        verdict = who[0].journal(who[1])
        if verdict == "no":
            return
        if verdict == "last":
            level, message = "warning", ("more lines caused by the requests of one user are left out "
                                         "for a minute (rate)")
    line = f"spectranox-control: {level.upper()} {scrub(message)}"
    with _LOG_LOCK:
        try:
            print(line, file=sys.stderr, flush=True)
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _optional(name: str):
    """A sibling module, or None when it is missing or broken."""
    try:
        return _load_sibling(name)
    except Exception:
        return None


def _num(cfg: dict, key: str, default: float, lo: float, hi: float) -> float:
    v = cfg.get(key) if isinstance(cfg, dict) else None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return float(default)
    return float(min(hi, max(lo, v)))


def _clean_db_path(path, default: str) -> str:
    p = str(path or "").strip("/")
    return p if p and _DB_PATH_RE.fullmatch(p) else default


def realtime_mode(state: dict, cfg: dict) -> str:
    """The realtime mode: the license's config.realtime overrides the vendor config."""
    lic = state.get("license") if isinstance(state, dict) else None
    lconf = lic.get("config") if isinstance(lic, dict) and isinstance(lic.get("config"), dict) else {}
    if lconf.get("realtime") in REALTIME_MODES:
        return lconf["realtime"]
    value = cfg.get("realtime") if isinstance(cfg, dict) else None
    return value if value in REALTIME_MODES else "stream"


def wants_stream(tree: str, mode: str) -> bool:
    return mode == "stream" or (mode == "license" and tree == "license")


def jitter(seconds: float, rand=random.random) -> float:
    """seconds +-20%."""
    return float(seconds) * (0.8 + 0.4 * float(rand()))


def default_runner(argv, timeout: float = COMMAND_TIMEOUT, input_text=None) -> tuple:
    """Run one external command: (return code, stdout, stderr). Never raises."""
    argv = [str(a) for a in argv]
    try:
        proc = subprocess.run(argv, input=input_text, capture_output=True, text=True, timeout=timeout,
                              check=False)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{argv[0]}: command not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{argv[0]}: no answer after {timeout:g} seconds"
    except (OSError, ValueError) as exc:
        return 126, "", str(argv[0]) + ": " + _exc_text(exc)       # kept in the detail log only


def peer_credentials(conn) -> tuple:
    """(pid, uid, gid) of the process at the other end of a unix socket."""
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


class BadArgs(Exception):
    """A refused request. The text is one plain sentence for the person (it never names a field
    of the request); *arg* is the name of the refused field, for the program that sent it."""

    def __init__(self, message: str = "", arg: str = ""):
        super().__init__(message or MSG_VALUE)
        self.message = str(message or MSG_VALUE)
        self.arg = str(arg or "")


class OpError(Exception):
    """A request that did not work. *message* is one fixed plain sentence, safe to show."""

    def __init__(self, code: str, message: str = ""):
        self.code = str(code)
        self.message = str(message or REASONS.get(self.code) or MSG_FAILED)
        super().__init__(self.message)


class Backoff:
    """backoff_min_sec doubling to backoff_max_sec, each wait +-20%."""

    def __init__(self, lo: float = 5.0, hi: float = 600.0, rand=random.random):
        self.rand = rand
        self.lo, self.hi = float(lo), float(hi)
        self.current = self.lo

    def configure(self, lo: float, hi: float) -> None:
        lo, hi = float(lo), float(max(lo, hi))
        if (lo, hi) != (self.lo, self.hi):
            self.lo, self.hi = lo, hi
            self.current = lo

    def next(self) -> float:
        delay = self.current
        self.current = min(self.hi, self.current * 2)
        return jitter(delay, self.rand)

    def reset(self) -> None:
        self.current = self.lo


class StreamHealth:
    """What a stream thread does after its stream ended."""

    def __init__(self, rand=random.random):
        self.failures = 0
        self.degraded_until = 0.0
        self.backoff = Backoff(rand=rand)
        self.last_result = ""

    def degraded(self, now: float) -> bool:
        return now < self.degraded_until

    def _degrade(self, now: float) -> tuple:
        self.degraded_until = now + DEGRADE_SEC
        self.failures = 0
        self.backoff.reset()
        return "degrade", DEGRADE_SEC

    def after_stream(self, result: str, got_events: bool, now: float, lo: float = 5.0, hi: float = 600.0) -> tuple:
        """("stopped", 0) | ("retry", seconds) | ("degrade", seconds)."""
        self.backoff.configure(lo, hi)
        result = str(result or "")
        self.last_result = result[:200]
        if result == "stopped":
            return "stopped", 0.0
        if result in ("denied", "cancel", "refused") or result.startswith("http:4"):
            return self._degrade(now)
        if got_events:                       # it worked for a while: start counting again
            self.failures = 0
            self.backoff.reset()
        self.failures += 1
        if self.failures >= STREAM_FAILURES:
            return self._degrade(now)
        return "retry", self.backoff.next()


class _Stopper:
    """The stop object a stream gets: the service stops, or the activated key changed."""

    def __init__(self, stop, changed=None, clock=time.monotonic, every: float = KEY_CHECK_SEC):
        self.stop = stop
        self.changed = changed
        self.clock = clock
        self.every = every
        self.last = clock()
        self.fired = False

    def is_set(self) -> bool:
        if self.stop.is_set() or self.fired:
            return True
        if self.changed is not None:
            now = self.clock()
            if now - self.last >= self.every:
                self.last = now
                try:
                    self.fired = bool(self.changed())
                except Exception:
                    self.fired = False
        return self.fired


# --------------------------------------------------------------------------- #
# Argument checks
# --------------------------------------------------------------------------- #

def _str_arg(args: dict, key: str, *, limit: int, required: bool = True, pattern=None, choices=None,
             empty_ok: bool = False, label: str = ""):
    """One text field of a request. A refusal names *label* (what the person sees on the
    screen, "The API key"), never *key* (the field's name inside the request)."""
    what = label or "That value"
    v = args.get(key)
    if v is None:
        if required:
            raise BadArgs("Something this request needs is missing.", key)
        return None
    if not isinstance(v, str):
        raise BadArgs(f"{what} must be text.", key)
    if len(v) > limit:
        raise BadArgs(f"{what} is too long ({limit} characters at most).", key)
    if not v and not empty_ok:
        raise BadArgs(f"{what} is empty.", key)
    if choices is not None and v not in choices:
        raise BadArgs(f"{what} must be one of: " + ", ".join(choices) + ".", key)
    if pattern is not None and v and not pattern.fullmatch(v):
        raise BadArgs(f"{what} is not valid.", key)
    return v


def _bool_arg(args: dict, key: str, default: bool = False) -> bool:
    v = args.get(key)
    if v is None:
        return default
    if not isinstance(v, bool):
        raise BadArgs("That choice must be yes or no.", key)
    return v


def _only(args: dict, *allowed: str) -> None:
    """Refuse a request that carries a field the operation does not have. So a caller can never
    hand in, say, a user id and believe it counted: who the caller is comes from the socket."""
    for key in args:
        if key not in allowed:
            raise BadArgs(MSG_REQUEST, str(key)[:40])


def _model_id(args: dict) -> str:
    return _str_arg(args, "id", limit=63, pattern=_MODEL_ID_RE, label="The model name")


def _license_key(args: dict) -> str:
    key = _str_arg(args, "license_key", limit=64, label="The license key")
    if not guard.valid_license_format(key):
        raise BadArgs("That is not a complete license key. A key has 25 letters and numbers.", "license_key")
    return key


def _fail(code: str, message: str = "", **more) -> dict:
    """The answer for a request that did not work: a code for programs and one fixed plain
    sentence ("error") that is safe to show as it is."""
    out = {"ok": False, "code": code, "error": message or REASONS.get(code) or MSG_FAILED}
    out.update(more)
    return out


def _json_line(obj) -> bytes:
    """One answer as a line of bytes. It is written in ASCII (everything else as \\u escapes),
    so no text inside an answer, a half character pair included, can make the line fail."""
    try:
        return (json.dumps(obj, default=str, ensure_ascii=True) + "\n").encode("ascii")
    except (TypeError, ValueError, RecursionError) as exc:
        _detail("internal", f"an answer could not be written as JSON: {_exc_text(exc)}")
        return (json.dumps(_fail("internal"), ensure_ascii=True) + "\n").encode("ascii")


# Of a file of a model, what an answer passes on to a user who is not root.
MODEL_FILE_SHOWN = ("name", "role", "size")
MODEL_HIDDEN = ("system", "template")


def state_for_users(state: dict) -> dict:
    """The state as the service hands it to a caller who is not root: without the download
    links, the addresses, checksums and signatures of files, the model's inner texts, the
    license's fingerprint and the addresses of the Spectranox servers."""
    out = copy.deepcopy(state) if isinstance(state, dict) else {}
    out["links"] = {}
    catalog = out.get("catalog") if isinstance(out.get("catalog"), dict) else {}
    models = catalog.get("models") if isinstance(catalog.get("models"), dict) else {}
    for model in models.values():
        if not isinstance(model, dict):
            continue
        for key in MODEL_HIDDEN:
            model.pop(key, None)
        if isinstance(model.get("files"), list):
            model["files"] = [{k: v for k, v in f.items() if k in MODEL_FILE_SHOWN}
                              for f in model["files"] if isinstance(f, dict)]
    if isinstance(out.get("releases"), dict):
        out["releases"] = {name: {k: v for k, v in rel.items() if k in UPDATE_META_SHOWN}
                           for name, rel in out["releases"].items() if isinstance(rel, dict)}
    if isinstance(out.get("license"), dict):
        out["license"]["key_hash"] = ""
    if isinstance(out.get("config"), dict):
        out["config"].pop("endpoints", None)
    return out


def _sendable(obj) -> bool:

    """False when *obj* (a request that was read) holds text that cannot be written as UTF-8:
    half of a character pair, sent as an escape. Such text would break every file and every
    answer it reaches."""
    try:
        json.dumps(obj, ensure_ascii=False).encode("utf-8")
        return True
    except (UnicodeError, TypeError, ValueError, RecursionError):
        return False


# --------------------------------------------------------------------------- #
# Socket server
# --------------------------------------------------------------------------- #

class ControlServer:
    """AF_UNIX stream server: one thread per connection, one JSON line each way."""

    def __init__(self, handle, path, lines=None):
        self.handle = handle               # (line bytes, uid or None, pid or None) -> reply dict
        self.path = str(path)
        self.lines = lines                 # the users' budget for lines (UserLines), or None
        self.sock = None
        self.thread = None
        self.closing = threading.Event()

    def start(self) -> None:
        parent = os.path.dirname(self.path) or "."
        os.makedirs(parent, mode=0o755, exist_ok=True)
        try:
            st = os.lstat(self.path)
            if stat.S_ISDIR(st.st_mode):
                raise OSError(f"{self.path} is a folder")
            os.unlink(self.path)               # a stale socket from an earlier run
            log("info", "removed the socket an earlier run left behind")
        except FileNotFoundError:
            pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(self.path)
            os.chmod(self.path, 0o666)
            sock.listen(32)
            sock.settimeout(0.5)
        except OSError:
            sock.close()
            raise
        self.sock = sock
        self.thread = threading.Thread(target=self._accept_loop, name="spx-control-accept", daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.closing.is_set():
            try:
                conn, _addr = self.sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                if self.closing.is_set():
                    break
                time.sleep(0.1)
                continue
            threading.Thread(target=self._serve, args=(conn,), name="spx-control-conn", daemon=True).start()

    def _serve(self, conn) -> None:
        try:
            conn.settimeout(READ_TIMEOUT)
            buf = b""
            too_big = False
            while b"\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > MAX_REQUEST_BYTES and b"\n" not in buf[:MAX_REQUEST_BYTES + 1]:
                    too_big = True
                    break
            line = buf.split(b"\n", 1)[0]
            if too_big or len(line) > MAX_REQUEST_BYTES:
                conn.sendall(_json_line(_fail("bad_args", "The request is too large.")))
                self._drain(conn)
                return
            if not line.strip():
                return
            try:
                pid, uid, _gid = peer_credentials(conn)
            except Exception:
                pid, uid = None, None
            # From here on, what this connection makes the service write counts for its user.
            _REQUEST.who = _caused_by(self.lines, uid)
            reply = self.handle(line, uid, pid)
            conn.sendall(_json_line(reply))
        except (socket.timeout, TimeoutError):
            pass
        except OSError:
            pass
        except Exception as exc:                 # never a traceback to the client
            log("error", "a request failed (internal)")
            _detail("internal", f"serving a connection failed: {_exc_text(exc)}")
            try:
                conn.sendall(_json_line(_fail("internal")))
            except Exception:                    # sending the error reply must never crash the connection thread
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _drain(conn) -> None:
        """Read what the client still sends (up to 4 MiB, 1 s) so it can read the answer."""
        try:
            conn.shutdown(socket.SHUT_WR)
            conn.settimeout(1.0)
            total = 0
            while total < 4 * 1024 * 1024:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                total += len(chunk)
        except OSError:
            pass

    def stop(self) -> None:
        self.closing.set()
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        if self.thread is not None:
            self.thread.join(2.0)
        try:
            if stat.S_ISSOCK(os.lstat(self.path).st_mode):
                os.unlink(self.path)
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# The service
# --------------------------------------------------------------------------- #

class Daemon:
    """The watch service: realtime loop, reactions and the socket operations."""

    def __init__(self, *, runner=None, clock=time.monotonic, sleep=None, rand=random.random,
                 resolver=None, jobs=None, wall=time.time):
        self.runner = runner or default_runner
        self.clock = clock
        self.wall = wall
        self.rand = rand
        self.stop = threading.Event()
        self.sleep = sleep or (lambda seconds: self.stop.wait(max(0.0, float(seconds))))
        self._resolver = resolver
        self._jobs = jobs
        self._jobs_lock = threading.Lock()
        self._react_lock = threading.RLock()
        self._rate_lock = threading.Lock()
        self._last_activate = None
        self._role_ask_at = 0.0              # when a differing role may be asked for again
        self._telemetry = collections.deque()
        self._spends = collections.deque()
        self.user_lines = UserLines(clock)   # what each user may put into the detail log and the journal
        self._downloads: dict = {}           # uid -> times of the downloads it started
        self.health = {"public": StreamHealth(rand), "license": StreamHealth(rand)}
        self.streaming = {"public": False, "license": False}
        self._timers: dict = {}
        self._backoffs: dict = {}
        self._bounds = (5.0, 600.0)
        self._last_rev = _UNSET
        self._missing_logged: set = set()
        self._sync_requested = threading.Event()
        self._boot_done = False
        self._last_status = None
        self._status_due = 0.0
        self.nft_state = {"enforcement": None, "applied": False}
        self.mode_now = None
        self.started = hub.utc_now()
        self.threads: list = []
        self.server = None
        self.ops = {
            "ping": self.op_ping, "status": self.op_status, "sync": self.op_sync, "state": self.op_state,
            "entitlements": self.op_entitlements, "notices.list": self.op_notices_list,
            "notices.ack": self.op_notices_ack, "settings.get": self.op_settings_get,
            "settings.set": self.op_settings_set, "settings.reset": self.op_settings_reset,
            "secrets.set": self.op_secrets_set, "cloud.link": self.op_cloud_link,
            "cloud.unlink": self.op_cloud_unlink, "ai.backend": self.op_ai_backend, "ai.test": self.op_ai_test,
            "ai.models": self.op_ai_models, "hardware": self.op_hardware, "tiers": self.op_tiers,
            "models.installed": self.op_models_installed, "models.plan": self.op_models_plan,
            "models.download": self.op_models_download, "models.cancel": self.op_models_cancel,
            "models.jobs": self.op_models_jobs, "models.remove": self.op_models_remove,
            "models.use": self.op_models_use, "update.check": self.op_update_check,
            "update.apply": self.op_update_apply, "license.activate": self.op_license_activate,
            "policy.get": self.op_policy_get, "policy.check": self.op_policy_check,
            "tools.status": self.op_tools_status,
            "telemetry.error": self.op_telemetry_error, "telemetry.violation": self.op_telemetry_violation,
            "feedback.send": self.op_feedback_send,
            "credits.prices": self.op_credits_prices, "credits.spend": self.op_credits_spend,
            "detail.log": self.op_detail_log,
            "remote.status": self.op_remote_status, "remote.set": self.op_remote_set,
            "chat.list": self.op_chat_list, "chat.create": self.op_chat_create,
            "chat.read": self.op_chat_read, "chat.append": self.op_chat_append,
            "chat.state": self.op_chat_state, "chat.answer": self.op_chat_answer,
            "website.open": self.op_website_open, "website.status": self.op_website_status,
            "website.unlink": self.op_website_unlink, "plans.get": self.op_plans_get,
        }
        self._website = None                 # the website connection (spectranox_website), once it is used
        self._site_lock = threading.Lock()   # one question to the website at a time
        self._site_answer = None             # (when, the license it was asked for, the answer)
        self._user_rates: dict = {}          # (kind, uid) -> times of that user's requests of that kind

    # ------------------------------------------------------------------ #
    # Dependencies
    # ------------------------------------------------------------------ #

    @staticmethod
    def _module(name: str, what: str):
        mod = _optional(name)
        if mod is None:
            # Not "unavailable": that code means "the service is not running" to Settings and to
            # the commands, and here the service runs and a part of the system is missing.
            _detail("part_missing", f"{what} ({name}) is missing or cannot be loaded")
            raise OpError("part_missing")
        return mod

    @property
    def settings(self):
        return self._module("spectranox_ai_settings", "The AI settings module")

    @property
    def models(self):
        return self._module("spectranox_models", "The model manager")

    @property
    def jobs(self):
        with self._jobs_lock:
            if self._jobs is None:
                self._jobs = self.models.Jobs()
            return self._jobs

    @property
    def resolver(self):
        if self._resolver is None:
            pol = _optional("spectranox_policy")
            if pol is None:
                return lambda host: []
            self._resolver = pol.cached_resolver(ttl=RESOLVE_SEC - 60, timeout=2.0)
        return self._resolver

    def run(self, argv, timeout: float = COMMAND_TIMEOUT, input_text=None, ignore=None,
            what: str = "a system command") -> tuple:
        """One external command through the injected runner; a failure is logged, never raised.

        *what* says in plain words what the command is for: the journal gets that and a code,
        the command line and what it printed go to the root-only detail log."""
        try:
            rc, out, err = self.runner(list(argv), timeout, input_text)
        except Exception as exc:
            rc, out, err = 126, "", _exc_text(exc)
        if rc == 127:
            if argv[0] not in self._missing_logged:
                self._missing_logged.add(argv[0])
                log("warning", f"{what} was skipped: a program it needs is missing (missing_program)")
                _detail("missing_program", f"'{' '.join(argv[:4])}': {str(err).strip()[:400]}")
        elif rc != 0 and not (ignore is not None and ignore(str(err))):
            log("warning", f"{what} did not work (command_failed)")
            _detail("command_failed", f"'{' '.join(argv[:4])}' ended with {rc}: {str(err).strip()[:1000]}")
        return rc, out, err

    def _report(self, message: str, exc=None, detail: str = "", code: str = "internal") -> None:
        """One short plain line in the journal (the desktop user can read it): *message* and the
        code. The exception's kind and text, and *detail*, go to the root-only detail log."""
        log("error", f"{message} ({code})")
        if exc is not None or detail:
            _detail(code, "; ".join(t for t in (message, detail, _exc_text(exc) if exc is not None else "") if t))
        try:
            hub.report_error("control-daemon", exc, message=message)
        except Exception:
            pass

    def _safe(self, fn, *args):
        try:
            return fn(*args)
        except Exception as exc:
            self._report("a step of the service did not work", exc, detail=str(getattr(fn, "__name__", "")))
            return None

    # ------------------------------------------------------------------ #
    # State and reactions
    # ------------------------------------------------------------------ #

    def _rebuild(self, sync=None) -> tuple:
        fn = getattr(hub, "_rebuild", None)
        if sync and callable(fn):
            return fn(sync)
        return hub.rebuild_state()

    def changed(self, source: str) -> list:
        """New data arrived from the database: rebuild the state and react to what changed."""
        now = hub.utc_now()
        sync = {"last_attempt": now, "last_ok": now, "online": True, "source": source}
        with self._react_lock:
            state, kinds = self._rebuild(sync)
            self.react(kinds, state)
            self._safe(self.follow_role)
        return kinds

    def react(self, kinds, state=None) -> list:
        """Run the reaction for each changed kind; returns the kinds that were handled."""
        kinds = [k for k in (kinds or []) if isinstance(k, str)]
        done = []
        if not kinds:
            return done
        with self._react_lock:
            st = state if isinstance(state, dict) and "license" in state else hub.load_state()
            for kind, fn in (("license", self.react_license), ("release", self.react_release),
                             ("policy", self.apply_nft), ("actions", self.run_actions)):
                if kind in kinds:
                    try:
                        fn(st)
                        done.append(kind)
                    except Exception as exc:
                        self._report("acting on a change from Spectranox did not work", exc,
                                     detail=f"the reaction to a {kind} change")
        return done

    def _react_async(self, kinds) -> None:
        if kinds:
            threading.Thread(target=_carry(self._safe), args=(self.react, list(kinds)),
                             name="spx-control-react", daemon=True).start()

    def license_needs_recheck(self, state: dict) -> bool:
        """True when the server record of the activated license is revoked, expired or missing."""
        lic = state.get("license") if isinstance(state.get("license"), dict) else {}
        kh = lic.get("key_hash") if isinstance(lic.get("key_hash"), str) else ""
        if not _KEY_HASH_RE.fullmatch(kh):
            return False
        if lic.get("status") in ("revoked", "expired"):
            return True
        cache = hub.read_json(hub.LICENSE_CACHE, {})
        if not isinstance(cache, dict) or cache.get("key_hash") != kh or cache.get("reachable") is not True:
            return False
        rec = cache.get("record")
        if rec is None:
            return True
        if not isinstance(rec, dict):
            return False
        if rec.get("revoked") is True:
            return True
        exp = hub.parse_time(rec.get("expires"))
        return exp is not None and exp + 86400 <= self.wall()

    # --- the administrator of the OS -------------------------------------- #

    @staticmethod
    def role_differs() -> bool:
        """True when the license record that arrived last gives another role than the stored
        license has. The record itself never makes anyone an administrator: the recheck asks
        the server once more and stores what it answers."""
        stored = guard.load_license_state()
        if not stored or stored.get("revoked"):
            return False
        cache = hub.read_json(hub.LICENSE_CACHE, {})
        if not isinstance(cache, dict) or cache.get("key_hash") != stored.get("key_hash") \
                or cache.get("reachable") is not True:
            return False
        have = stored.get("role")
        return guard.license_role(cache.get("record")) != (have if have in guard.OS_ADMIN_ROLES else "")

    def follow_role(self) -> None:
        """Bring the stored role and the administrator's launchers in line with the license."""
        now = self.clock()
        with self._react_lock:
            if self.role_differs() and now >= self._role_ask_at:
                self._role_ask_at = now + ROLE_ASK_AGAIN_SEC
                log("info", "the rights of the license changed: running the license recheck")
                self.run(RECHECK_CMD, RECHECK_TIMEOUT, what="checking the license again")
                if not self.role_differs():
                    self._role_ask_at = 0.0          # stored: the next change is acted on at once
            self.show_admin_launchers(guard.is_os_admin())

    @staticmethod
    def show_admin_launchers(admin: bool) -> None:
        """Offer the administrator's launchers in the menus and the search, or take them away."""
        for name in ADMIN_LAUNCHERS:
            shown = LAUNCHERS_SHOWN / name
            if not admin:
                try:
                    shown.unlink()
                except FileNotFoundError:
                    pass
                continue
            text = (LAUNCHERS_SHIPPED / name).read_text(encoding="utf-8")
            text = "".join(ln for ln in text.splitlines(True)
                           if not re.match(r"\s*(?:NoDisplay|Hidden)\s*=", ln))
            try:
                if shown.read_text(encoding="utf-8") == text:
                    continue
            except (OSError, ValueError):
                pass
            shown.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            tmp = shown.with_name("." + name + ".tmp")
            tmp.write_text(text, encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, shown)

    def react_license(self, state: dict) -> None:
        if self.license_needs_recheck(state):
            log("info", "the vendor's license record is revoked, expired or missing: running the license recheck")
            self.run(RECHECK_CMD, RECHECK_TIMEOUT, what="checking the license again")
            try:
                hub.rebuild_state()
            except Exception as exc:
                self._report("the state could not be rebuilt after the license recheck", exc)

    def react_release(self, _state=None) -> None:
        upd = _optional("spectranox_update")
        if upd is None:
            return
        rel = upd.control_release()
        if isinstance(rel, dict) and upd.is_newer(str(rel.get("version")), upd.installed_version()):
            log("info", f"release {rel.get('version')} is available: starting the updater")
            self.run(UPDATE_CMD, COMMAND_TIMEOUT, what="starting the updater")

    def _vendor_ips(self) -> list:
        hosts = []
        for url in [hub.db_url(), str(guard.load_config().get("update_url") or "")] + \
                list(hub.endpoints().get("cloud") or []):
            h = hub.host_of(url)
            if h and h not in hosts:
                hosts.append(h)
        ips = []
        for h in hosts:
            for ip in self.resolver(h):
                if ip not in ips:
                    ips.append(ip)
        return ips

    def nft_text(self, policy: dict):
        """The ruleset text for the effective policy, names resolved; None without the policy module."""
        pmod = _optional("spectranox_policy")
        if pmod is None:
            log("warning", "a part of Spectranox is missing, so the firewall rules for targets were not set "
                           "(part_missing)")
            return None
        resolved = {}
        for text in list(policy.get("allow") or []) + list(policy.get("block") or []):
            rule = pmod.parse_rule(text) if isinstance(text, str) else None
            if rule is not None and rule.is_name and rule.text not in resolved:
                resolved[rule.text] = self.resolver(rule.host)
        return pmod.nft_ruleset(policy, resolved, self._vendor_ips())

    def apply_nft(self, state=None) -> None:
        """Apply the scope table when enforcement is "network", delete it otherwise."""
        policy = hub.scope_policy(state if isinstance(state, dict) and "license" in state else None)
        enforcement = policy.get("enforcement")
        self.nft_state["enforcement"] = enforcement
        if enforcement == "network":
            text = self.nft_text(policy)
            if text is None:
                return
            rc, _out, _err = self.run(NFT_APPLY_CMD, COMMAND_TIMEOUT, text,
                                      what="setting the firewall rules for targets")
            self.nft_state["applied"] = rc == 0
            if rc == 0:
                log("info", f"the scope firewall table is applied ({policy.get('mode')} mode)")
            self._timers["resolve"] = self.clock() + RESOLVE_SEC
        else:
            def no_table(err: str) -> bool:
                low = err.lower()
                return "no such file" in low or "does not exist" in low or "no such table" in low
            self.run(NFT_DELETE_CMD, COMMAND_TIMEOUT, ignore=no_table,
                     what="removing the firewall rules for targets")
            self.nft_state["applied"] = False

    def run_actions(self, state=None) -> list:
        """Run each pending vendor action once and mark it done."""
        ran = []
        for action in hub.pending_actions(state):
            aid, kind = action.get("id"), action.get("type")
            if not isinstance(aid, str) or not aid:
                continue
            hub.mark_action_done(aid)
            ran.append(aid)
            known = kind in ("sync", "update_check", "diagnostics")
            log("info", "running a vendor action" + (f" ({kind})" if known else ""))
            try:
                if kind == "sync":
                    self.sync_and_react()
                elif kind == "update_check":
                    upd = _optional("spectranox_update")
                    res = upd.check() if upd is not None else {}
                    if isinstance(res, dict) and res.get("available"):
                        self.run(UPDATE_CMD, COMMAND_TIMEOUT, what="starting the updater")
                elif kind == "diagnostics":
                    if hub.diagnostics_level() != "off":
                        guard.report_event("diagnostics", hub.diagnostics_snapshot(), defer=True)
                else:
                    log("warning", "a vendor action of a kind this version does not know was skipped")
                    _detail("unknown_action", f"the vendor action {aid} has the unknown type {str(kind)[:60]!r}")
            except Exception as exc:
                self._report("a vendor action did not work", exc, detail=f"action {aid} ({str(kind)[:60]})")
        return ran

    def sync_and_react(self) -> dict:
        with self._react_lock:
            res = hub.sync_once()
            if not res.get("ok"):
                # Codes only: the sentences are for people, the details are in the detail log.
                log("warning", "the sync did not work (" + ", ".join(res.get("codes") or ["failed"]) + ")")
            self.react(res.get("changed"))
        return res

    def request_sync(self) -> None:
        self._sync_requested.set()

    # ------------------------------------------------------------------ #
    # Polling
    # ------------------------------------------------------------------ #

    @staticmethod
    def public_path() -> str:
        return _clean_db_path(hub.load_config().get("public_path"), "spectranox/public")

    @staticmethod
    def license_key_hash() -> str:
        try:
            g = guard.load_license_state() or {}
        except Exception:
            g = {}
        kh = g.get("key_hash") if isinstance(g, dict) else None
        return kh if isinstance(kh, str) and _KEY_HASH_RE.fullmatch(kh) else ""

    @staticmethod
    def license_path(key_hash: str) -> str:
        if not key_hash:
            return ""
        base = _clean_db_path(guard.load_config().get("licenses_path"), "spectranox/licenses")
        return f"{base}/{key_hash}"

    def poll_public(self) -> bool:
        """GET the rev map; GET the whole public tree only when it changed. True when fetched."""
        if not hub.db_url():
            return False
        path = self.public_path()
        rev, _etag, _changed = hub.db_get(path + "/rev")
        if self._last_rev is not _UNSET and rev == self._last_rev:
            return False
        tree, _etag, _changed = hub.db_get(path)
        hub.apply_public(tree)
        self._last_rev = rev
        self.changed("poll")
        return True

    def poll_license(self) -> bool:
        kh = self.license_key_hash()
        if not kh or not hub.db_url():
            return False
        try:
            record, _etag, _changed = hub.db_get(self.license_path(kh))
        except hub.DbError:
            hub.apply_license(None, reachable=False)
            raise
        hub.apply_license(record, reachable=True)
        self.changed("poll")
        return True

    # ------------------------------------------------------------------ #
    # Streams
    # ------------------------------------------------------------------ #

    def stream_active(self, tree: str, mode: str, now: float) -> bool:
        return wants_stream(tree, mode) and not self.health[tree].degraded(now)

    def stream_step(self, tree: str) -> str:
        """One stream connection for *tree* ("public" or "license") and what followed it."""
        st = hub.load_state()
        cfg = hub.vendor_config(st)
        mode = realtime_mode(st, cfg)
        health = self.health[tree]
        now = self.clock()
        if not wants_stream(tree, mode):
            self.sleep(IDLE_CHECK_SEC)
            return "idle"
        if health.degraded(now):
            self.sleep(min(IDLE_CHECK_SEC, health.degraded_until - now))
            return "degraded"
        if not hub.db_url():
            self.sleep(IDLE_CHECK_SEC)
            return "no-database"
        if tree == "public":
            kh, path, check = "", self.public_path(), None
        else:
            kh = self.license_key_hash()
            if not kh:
                self.sleep(IDLE_CHECK_SEC)
                return "no-license"
            path = self.license_path(kh)

            def check():
                return self.license_key_hash() != kh
        holder = {"tree": None, "events": 0}

        def on_event(name, data):
            holder["tree"] = hub.apply_stream_event(holder["tree"], name, data)
            holder["events"] += 1
            self.streaming[tree] = True
            if tree == "public":
                hub.apply_public(holder["tree"])
            else:
                hub.apply_license(holder["tree"], reachable=True)
            try:
                self.changed("stream")
            except Exception as exc:
                self._report("the state could not be rebuilt after a stream event", exc)

        stopper = _Stopper(self.stop, check, self.clock, KEY_CHECK_SEC)
        idle = _num(cfg, "stream_idle_timeout_sec", 90, 10, 3600)
        lo = _num(cfg, "backoff_min_sec", 5, 1, 3600)
        hi = _num(cfg, "backoff_max_sec", 600, lo, 86400)
        try:
            result = hub.db_stream(path, on_event, stopper, idle_timeout=idle)
        finally:
            self.streaming[tree] = False
        if stopper.fired and not self.stop.is_set():
            log("info", "the activated license changed: restarting the license stream")
            health.failures = 0
            health.backoff.reset()
            return "restart"
        action, delay = health.after_stream(result, holder["events"] > 0, self.clock(), lo, hi)
        # *result* is one word (hub.STREAM_RESULTS): what the system or the server said is in
        # the root-only detail log, not in the journal and not in the status file.
        what = "the live connection for news" if tree == "public" else "the live connection for the license"
        if action == "degrade":
            log("warning", f"{what} ended ({result}): asking every few minutes for {DEGRADE_SEC / 60:g} minutes")
        elif action == "retry":
            log("info", f"{what} ended ({result}): connecting again in {delay:.0f} s")
            self.sleep(delay)
        return action

    def stream_loop(self, tree: str) -> None:
        while not self.stop.is_set():
            try:
                self.stream_step(tree)
            except Exception as exc:
                self._report("a live connection to Spectranox did not work", exc, detail=f"the {tree} stream")
                self.sleep(self.health[tree].backoff.next())

    # ------------------------------------------------------------------ #
    # The control loop
    # ------------------------------------------------------------------ #

    def _due(self, name: str, now: float, interval: float, fn, first_delay: float = 0.0) -> bool:
        due = self._timers.get(name)
        if due is None:
            due = self._timers[name] = now + first_delay
        if now < due:
            return False
        bo = self._backoffs.setdefault(name, Backoff(*self._bounds, rand=self.rand))
        bo.configure(*self._bounds)
        try:
            fn()
        except Exception as exc:
            delay = bo.next()
            self._timers[name] = now + delay
            what = _TASK_WORDS.get(name, "a regular task")
            if isinstance(exc, hub.DbError):
                # The detail (address, status, the system's text) was logged where it happened.
                code = getattr(exc, "code", "server_problem")
                log("warning", f"{what} did not work ({code}); trying again in {delay:.0f} s")
            else:
                self._report(f"{what} did not work; trying again in {delay:.0f} s", exc, detail=name)
            return False
        bo.reset()
        self._timers[name] = now + interval
        return True

    def do_heartbeat(self) -> None:
        hub.heartbeat()
        guard.flush_outbox()

    # --- the website: plans, notices and banners ---------------------- #

    @staticmethod
    def _site_told(answer) -> bool:
        """Did the website say which notices and banners there are? A damaged list is no answer."""
        return isinstance(answer, dict) and answer.get("notices") is not None and answer.get("banners") is not None

    def ask_website(self) -> dict:
        """The answer of the website for this computer (spectranox_plans.fetch). Its notices and
        banners become part of the state. Those who ask at the same time share one question."""
        lib = self._module("spectranox_plans", "The plans library")
        licence = hub._active_key_hash()
        with self._site_lock:
            now = self.clock()
            if self._site_answer is not None:
                when, asked_for, answer = self._site_answer
                keep = SITE_KEEP_SEC if self._site_told(answer) else SITE_KEEP_FAILED_SEC
                if asked_for == licence and 0 <= now - when < keep:
                    return answer
            answer = lib.fetch(timeout=SITE_FETCH_TIMEOUT, licence=licence)
            self._site_answer = (self.clock(), licence, answer)
            changed = hub.keep_website(answer, licence)
        if changed:
            self._after_local_change()
        return answer

    def site_loop(self) -> None:
        """Ask the website at start, about once an hour, and at once when another license was
        activated. Runs beside the ticker: a slow website holds up nothing else."""
        due, asked_for, again = self.clock(), None, SITE_AGAIN_SEC
        while not self.stop.is_set():
            licence = self._safe(hub._active_key_hash) or ""
            if self.clock() >= due or licence != asked_for:
                asked_for = licence
                answer = self._safe(self.ask_website)
                if self._site_told(answer):
                    due, again = self.clock() + SITE_ASK_SEC * (0.9 + 0.2 * self.rand()), SITE_AGAIN_SEC
                else:
                    due, again = self.clock() + again, min(again * 2, SITE_AGAIN_MOST_SEC)
            self.sleep(IDLE_CHECK_SEC)

    def op_plans_get(self, _args, ctx):
        """The plans of the website, asked now. The notices and banners that came with them are in
        the state when this answers."""
        self._rate_user("plans.get", ctx.get("uid"))
        answer = self.ask_website()
        return {key: answer.get(key) for key in ("ok", "code", "reason", "plans", "fetched")}

    def tick(self) -> None:
        now = self.clock()
        st = hub.load_state()
        cfg = hub.vendor_config(st)
        mode = realtime_mode(st, cfg)
        self.mode_now = mode
        lo = _num(cfg, "backoff_min_sec", 5, 1, 3600)
        self._bounds = (lo, _num(cfg, "backoff_max_sec", 600, lo, 86400))
        if not self._boot_done:
            self._boot_done = True
            if mode == "off":
                self._sync_requested.set()
            self._safe(self.apply_nft, st)
            self._safe(self.run_actions, st)
        if self._sync_requested.is_set():
            self._sync_requested.clear()
            self._safe(self.sync_and_react)
        self._due("heartbeat", now, _num(cfg, "heartbeat_interval_sec", 21600, 60, 30 * 86400), self.do_heartbeat)
        if mode != "off":
            self._due("full_sync", now, FULL_SYNC_SEC, self.sync_and_react, first_delay=FULL_SYNC_SEC)
            poll = _num(cfg, "poll_interval_sec", 900, 10, 86400)
            for tree, fn in (("public", self.poll_public), ("license", self.poll_license)):
                if not self.stream_active(tree, mode, now):
                    self._due("poll_" + tree, now, poll, fn)
        if self.nft_state.get("enforcement") == "network":
            self._due("resolve", now, RESOLVE_SEC, self.apply_nft, first_delay=RESOLVE_SEC)
        # Some notices depend on the date alone (a license about to expire, a check that is
        # overdue): the state is worked out again now and then even when nothing arrived.
        self._due("rebuild", now, REBUILD_SEC, self._after_local_change, first_delay=REBUILD_SEC)
        # The regular recheck runs outside this service: what it stored is picked up here.
        self._due("role", now, ROLE_CHECK_SEC, self.follow_role)
        self.user_lines.flush(_plain_detail_log(guard.detail_log))
        self.write_status(mode, now)

    def status_fields(self, mode: str, now: float) -> dict:
        trees = {}
        for tree in ("public", "license"):
            health = self.health[tree]
            if mode == "off":
                how = "off"
            elif not wants_stream(tree, mode):
                how = "polling"
            elif health.degraded(now):
                how = "polling (stream degraded)"
            else:
                how = "streaming" if self.streaming[tree] else "connecting"
            trees[tree] = {"mode": how, "last_stream_result": health.last_result}
        return {"running": True, "pid": os.getpid(), "version": VERSION, "started": self.started,
                "realtime": mode, "trees": trees, "nft": dict(self.nft_state)}

    def write_status(self, mode: str, now: float) -> None:
        fields = self.status_fields(mode, now)
        if fields != self._last_status or now >= self._status_due:
            self._last_status = fields
            self._status_due = now + STATUS_EVERY_SEC
            hub.write_status(**fields)

    def ticker_loop(self) -> None:
        while not self.stop.is_set():
            try:
                self.tick()
            except Exception as exc:
                self._report("the control loop failed", exc)
                self.sleep(5.0)
                continue
            self.sleep(TICK_SEC)

    # ------------------------------------------------------------------ #
    # Start and stop
    # ------------------------------------------------------------------ #

    def min_uid(self) -> int:
        try:
            v = hub.vendor_config().get("socket_min_uid")
        except Exception:
            v = None
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 1 else 1000

    def start_server(self) -> None:
        self.server = ControlServer(self.handle_request, hub.SOCKET_PATH, self.user_lines)
        self.server.start()

    def start(self) -> None:
        log("info", f"starting (version {VERSION})")
        try:
            hub.rebuild_state()
        except Exception as exc:
            self._report("the state could not be rebuilt at start", exc)
        try:
            hub.write_status(running=True, pid=os.getpid(), version=VERSION, started=self.started)
        except Exception:
            pass
        self.start_server()
        for name, target, args in (("spx-control-tick", self.ticker_loop, ()),
                                   ("spx-control-public", self.stream_loop, ("public",)),
                                   ("spx-control-license", self.stream_loop, ("license",)),
                                   ("spx-control-website", self.site_loop, ())):
            t = threading.Thread(target=target, args=args, name=name, daemon=True)
            t.start()
            self.threads.append(t)

    def shutdown(self) -> None:
        self.stop.set()
        if self.server is not None:
            self.server.stop()
        if self._website is not None:
            self._website[1].close()
        deadline = time.monotonic() + SHUTDOWN_SEC - 1.5
        for t in self.threads:
            t.join(max(0.0, deadline - time.monotonic()))
        try:
            hub.write_status(running=False, pid=os.getpid(), stopped=hub.utc_now())
        except Exception:
            pass
        log("info", "stopped")

    # ------------------------------------------------------------------ #
    # Requests
    # ------------------------------------------------------------------ #

    def handle_request(self, line: bytes, uid, pid=None) -> dict:
        """The answer to one request line. Whatever it makes the service write is counted for
        the user who sent it (see UserLines)."""
        before = getattr(_REQUEST, "who", None)
        _REQUEST.who = _caused_by(self.user_lines, uid)
        try:
            cover_detail_logs()
            return self._answer(line, uid, pid)
        finally:
            _REQUEST.who = before

    def _answer(self, line: bytes, uid, pid=None) -> dict:
        if not isinstance(uid, int) or not (uid == 0 or uid >= self.min_uid()):
            return _fail("denied")
        try:
            req = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return _fail("bad_args", MSG_REQUEST)
        if not isinstance(req, dict) or not isinstance(req.get("op"), str):
            return _fail("bad_args", MSG_REQUEST)
        if not _sendable(req):
            return _fail("bad_args", MSG_REQUEST)
        op = req["op"]
        handler = self.ops.get(op) if _OP_RE.fullmatch(op) else None
        if handler is None:
            # The name is what the caller sent; it is not sent back (it would be echoed into a
            # window), and it is not logged (any user could fill the log this way).
            return _fail("unknown_op")
        args = req.get("args")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _fail("bad_args", MSG_REQUEST)
        return self._run_bounded(op, handler, args, {"uid": uid, "pid": pid})

    def _run_bounded(self, op: str, handler, args: dict, ctx: dict) -> dict:
        holder: dict = {}

        def work():
            try:
                holder["result"] = handler(args, ctx)
            except BaseException as exc:             # noqa: BLE001 - every failure becomes an answer
                holder["error"] = exc

        t = threading.Thread(target=_carry(work), name=f"spx-op-{op}", daemon=True)
        t.start()
        t.join(OP_TIMEOUT)
        if t.is_alive():
            # The thread is not stopped: the request may still finish. The words say so.
            log("warning", "a request is taking too long (timeout)")
            _detail("timeout", f"the {op} request did not finish in {OP_TIMEOUT:g} seconds; it goes on")
            return _fail("timeout")
        exc = holder.get("error")
        if exc is None:
            return {"ok": True, "result": holder.get("result")}
        if isinstance(exc, BadArgs):
            return _fail("bad_args", exc.message, **({"arg": exc.arg} if exc.arg else {}))
        if isinstance(exc, OpError):
            return _fail(exc.code, exc.message)
        # Anything else: the caller gets one fixed sentence. The name of the request and the
        # exception's kind and text are for root only.
        self._report("a request did not work", exc, detail=f"the {op} request")
        return _fail("internal")

    # --- rate limits -------------------------------------------------- #

    def _rate_activate(self) -> None:
        with self._rate_lock:
            now = self.clock()
            if self._last_activate is not None and now - self._last_activate < ACTIVATE_INTERVAL:
                raise OpError("rate", "Wait a few seconds before trying another license key.")
            self._last_activate = now

    def _rate_telemetry(self) -> None:
        with self._rate_lock:
            now = self.clock()
            while self._telemetry and now - self._telemetry[0] >= TELEMETRY_WINDOW:
                self._telemetry.popleft()
            if len(self._telemetry) >= TELEMETRY_LIMIT:
                raise OpError("rate", "Too many reports were sent in one minute, so this one was not kept.")
            self._telemetry.append(now)

    def _rate_download(self, uid) -> None:
        """Each user may start DOWNLOAD_LIMIT downloads per window: every start makes a job
        record that all users can read and that the service keeps in memory."""
        with self._rate_lock:
            now = self.clock()
            for other in [u for u, times in self._downloads.items()
                          if not times or now - times[-1] >= DOWNLOAD_WINDOW]:
                self._downloads.pop(other, None)
            times = self._downloads.setdefault(uid, collections.deque())
            while times and now - times[0] >= DOWNLOAD_WINDOW:
                times.popleft()
            if len(times) >= DOWNLOAD_LIMIT:
                raise OpError("rate", MSG_DOWNLOAD_RATE)
            times.append(now)

    def _rate_user(self, kind: str, uid) -> None:
        """Each user may send USER_RATES[kind] requests of one kind per minute."""
        limit = USER_RATES[kind]
        with self._rate_lock:
            now = self.clock()
            for key in [k for k, times in self._user_rates.items()
                        if not times or now - times[-1] >= USER_RATE_WINDOW]:
                self._user_rates.pop(key, None)
            times = self._user_rates.setdefault((kind, uid), collections.deque())
            while times and now - times[0] >= USER_RATE_WINDOW:
                times.popleft()
            if len(times) >= limit:
                raise OpError("rate", MSG_USER_RATE)
            times.append(now)

    # --- helpers ------------------------------------------------------ #

    def _after_local_change(self) -> None:
        try:
            _state, kinds = hub.rebuild_state()
        except Exception as exc:
            self._report("the state could not be worked out again", exc)
            return
        self._react_async(kinds)

    def _settings_view(self) -> dict:
        s = self.settings
        current = s.load_settings()
        return {"settings": current, "secrets": s.secret_status(), "describe": s.describe(current)}

    def _merged_settings(self, partial: dict, refused: str = "") -> dict:
        """The saved settings with *partial* laid over them. A value that is not accepted
        refuses the whole change: the sentence names the field as the screen does, and
        *refused* says what that means here ("Nothing was saved.")."""
        s = self.settings
        merged = hub.deep_merge(s.load_settings(), partial)
        clean, problems = s.validate_settings(merged)
        if problems:
            first = problems[0]
            text = str(getattr(first, "plain", "") or MSG_VALUE)
            raise BadArgs((text + " " + refused).strip(), str(getattr(first, "key", "") or "settings"))
        return clean

    def _save_settings(self, clean: dict) -> dict:
        saved = self.settings.save_settings(clean)
        try:
            if hub.diagnostics_level() != "off":
                mode = saved.get("mode")
                online = saved.get("online") if isinstance(saved.get("online"), dict) else {}
                offline = saved.get("offline") if isinstance(saved.get("offline"), dict) else {}
                provider = online.get("provider") if mode == "online" else offline.get("source")
                guard.report_event("settings_changed", {"mode": mode, "provider": provider,
                                                        "tier": offline.get("tier")}, defer=True)
        except Exception:
            pass
        self._after_local_change()
        return saved

    # --- operations --------------------------------------------------- #

    def op_ping(self, _args, ctx):
        return {"version": VERSION, "uid": ctx.get("uid")}

    def op_status(self, _args, _ctx):
        st = hub.read_json(hub.STATUS_PATH, {})
        st = st if isinstance(st, dict) else {}
        st["unread"] = hub.unread_count()
        return st

    def op_sync(self, _args, _ctx):
        res = hub.sync_once()
        self._react_async(res.get("changed"))
        return res

    def op_state(self, _args, ctx):
        # The whole record for root. Every other caller gets it without the download links,
        # the checksums and signatures of files, the license's fingerprint and the addresses
        # of the Spectranox servers: no program of a user asks the service for those.
        st = hub.load_state()
        st["entitlements"] = self._with_admin(st.get("entitlements"))
        return st if ctx.get("uid") == 0 else state_for_users(st)

    @staticmethod
    def _with_admin(ent) -> dict:
        """*ent* with "admin": worked out now from the stored license, never taken from a file
        of the state or from the caller."""
        ent = dict(ent) if isinstance(ent, dict) else {}
        ent["admin"] = guard.is_os_admin()
        # A computer without a place in its license (docs/COMPUTER-LIMIT.md) is not a revoked
        # license: the code lets Settings say so.
        code = guard.license_status().get("code")
        ent.pop("license_code", None)
        if code in guard.PLACE_CODES:
            ent["license_code"] = code
        return ent

    def op_entitlements(self, _args, _ctx):
        return self._with_admin(hub.entitlements())

    def op_notices_list(self, args, _ctx):
        unread = _bool_arg(args, "unread", False)
        return hub.notices(include_read=not unread)

    def op_notices_ack(self, args, _ctx):
        nid = _str_arg(args, "id", limit=100, pattern=_NOTICE_ID_RE, label="The notice")
        hub.ack_notice(nid)
        return {"unread": hub.unread_count()}

    def op_settings_get(self, _args, _ctx):
        return self._settings_view()

    def op_settings_set(self, args, _ctx):
        partial = args.get("settings")
        if not isinstance(partial, dict):
            raise BadArgs("The settings could not be read. Nothing was saved.", "settings")
        self._save_settings(self._merged_settings(partial, "Nothing was saved."))
        return self._settings_view()

    def op_settings_reset(self, _args, _ctx):
        self.settings.reset_settings()
        self._after_local_change()
        return self._settings_view()

    def op_secrets_set(self, args, _ctx):
        provider = _str_arg(args, "provider", limit=16, choices=SECRET_PROVIDERS, label="The provider")
        key = _str_arg(args, "api_key", limit=4096, empty_ok=True, label="The API key")
        try:
            self.settings.set_secret(provider, key)
        except ValueError as exc:
            # The settings library says why in one fixed sentence (.plain); nothing else of the
            # error is passed on.
            plain = getattr(exc, "plain", "")
            raise BadArgs(plain if isinstance(plain, str) and plain else MSG_VALUE, "api_key") from None
        return self.settings.secret_status()

    def op_cloud_link(self, args, _ctx):
        key = _license_key(args)
        res = self.settings.link_cloud(key)
        self._after_local_change()
        return res

    def op_cloud_unlink(self, _args, _ctx):
        self.settings.unlink_cloud()
        self._after_local_change()
        return self.settings.secret_status()

    def op_ai_backend(self, args, _ctx):
        partial = args.get("settings") if isinstance(args, dict) else None
        if partial is not None and not isinstance(partial, dict):
            raise BadArgs("The settings could not be read.", "settings")
        chosen = None
        if partial:
            chosen = self._merged_settings(partial)
            chosen["configured"] = True
        return self.settings.resolve_backend(chosen, with_secrets=True)

    def op_ai_test(self, args, _ctx):
        partial = args.get("settings")
        if partial is not None and not isinstance(partial, dict):
            raise BadArgs("The settings could not be read.", "settings")
        chosen = None
        if partial:
            chosen = self._merged_settings(partial)
            chosen["configured"] = True
        backend = self.settings.resolve_backend(chosen, with_secrets=True)
        if not isinstance(backend, dict) or backend.get("ok") is False:
            return backend
        providers = self._module("spectranox_ai_providers", "The AI providers module")
        return providers.test(backend, timeout=min(15.0, OP_TIMEOUT),
                              on_error=lambda exc: _provider_detail("the connection test", backend, exc))

    def op_ai_models(self, _args, _ctx):
        backend = self.settings.resolve_backend(with_secrets=True)
        if not isinstance(backend, dict) or backend.get("ok") is False:
            b = backend if isinstance(backend, dict) else {}
            code = str(b.get("code") or "")
            text = " ".join(str(b.get(k) or "").strip() for k in ("error", "fix")).strip()
            raise OpError(code if _OP_CODE_RE.fullmatch(code) else "config", text or REASONS["config"])
        providers = self._module("spectranox_ai_providers", "The AI providers module")
        try:
            return providers.list_models(backend, timeout=min(10.0, OP_TIMEOUT))
        except providers.ProviderError as exc:
            # The code is the AI provider's (auth, credits, rate, network, timeout ...) and the
            # sentence says what the provider did. A caller that keeps sentences of its own must
            # choose them by the request as well: for this request "timeout" means that the AI
            # provider was slow, not this service (Settings does so: its AI_OPS).
            _provider_detail("listing the models", backend, exc)
            raise OpError(exc.code, providers.error_text(exc, backend)) from None

    def op_hardware(self, _args, _ctx):
        self._module("spectranox_hardware", "The hardware check")
        s = self.settings
        hw = s.detect_hardware()        # measures the AI engine's disk; knows a moved downloads folder
        return {"hardware": hw, "recommend": s.recommendation(hw=hw)}

    def op_tiers(self, _args, _ctx):
        return self.settings.tiers_view()

    def op_models_installed(self, _args, _ctx):
        return self.models.installed()

    def op_models_plan(self, args, _ctx):
        # Of the plan only what a person reads: the download addresses, the checksum, the
        # signature and the model's inner texts stay in the service (the answer goes to every
        # local user, also when it says "no").
        models = self.models
        return models.plan_view(models.plan(_model_id(args)))

    def op_models_download(self, args, ctx):
        mid = _model_id(args)
        # A name that is not in the list of models never becomes a job: a job is a record on
        # the disk and in the service's memory, and any name of the right shape would make one.
        problem = self.models.not_offered(mid)
        if problem is not None:
            raise OpError(str(getattr(problem, "code", "") or "unknown_model"), str(problem))
        self._rate_download(ctx.get("uid"))
        try:
            job = self.jobs.start(mid)
        except ValueError:
            raise BadArgs("The model name is not valid.", "id") from None
        # A download that costs credits is charged once it could be started; when the charge is
        # refused the download is stopped again, so nothing is taken for a model that never came.
        if hub.price_of("features", "models.download") > 0:
            try:
                paid = self._spend("features", "models.download")
            except OpError:
                jid = job.get("id") if isinstance(job, dict) else job
                try:
                    self.jobs.cancel(jid)
                except Exception as exc:                                # noqa: BLE001
                    self._report("a download could not be stopped after a refused charge", exc)
                raise
            return {"job": job, "charged": paid.get("charged"), "balance": paid.get("balance")}
        return {"job": job}

    # --- credits ------------------------------------------------------ #

    def _rate_spend(self) -> None:
        with self._rate_lock:
            now = self.clock()
            while self._spends and now - self._spends[0] >= SPEND_WINDOW:
                self._spends.popleft()
            if len(self._spends) >= SPEND_LIMIT:
                raise OpError("rate", "Too many paid uses in one minute. Wait a moment and try again.")
            self._spends.append(now)

    def _spend(self, kind: str, item: str) -> dict:
        """Charge the licence for one use of a tool or a feature that costs credits."""
        price = hub.price_of(kind, item)
        if price <= 0:
            return {"charged": 0, "balance": int((hub.entitlements().get("credits") or {}).get("balance") or 0),
                    "price": 0}
        self._rate_spend()
        acct = self._module("spectranox_account", "The account module")
        try:
            res = acct.spend(kind, item)
        except acct.AccountError as exc:
            # The account library's own code and its sentence "to show" (fixed and plain).
            code, sentence = getattr(exc, "code", ""), getattr(exc, "message", "")
            raise OpError(code if isinstance(code, str) and _OP_CODE_RE.fullmatch(code) else "refused",
                          sentence if isinstance(sentence, str) else "") from None
        if hub.note_credits(res["balance"]):
            self._after_local_change()
        log("info", f"credits: {res['charged']} for {kind[:-1]} {item}, {res['balance']} left")
        return {"charged": res["charged"], "balance": res["balance"], "price": price}

    def op_credits_prices(self, _args, _ctx):
        ent = hub.entitlements()
        return {"prices": hub.prices(), "balance": int((ent.get("credits") or {}).get("balance") or 0),
                "edition": ent.get("edition"), "edition_label": ent.get("edition_label")}

    def op_credits_spend(self, args, _ctx):
        kind = _str_arg(args, "kind", limit=16)
        if kind not in hub.PRICE_KINDS:
            raise BadArgs(MSG_VALUE, "kind")
        item = _str_arg(args, "item", limit=64, pattern=_PRICE_ITEM_RE)
        return self._spend(kind, item)

    def op_models_cancel(self, args, _ctx):
        jid = _str_arg(args, "job", limit=16, pattern=_JOB_ID_RE, label="The download")
        cancelled = bool(self.jobs.cancel(jid))
        job = self.jobs.get(jid)
        if not job and not cancelled:
            raise OpError("not_found")
        return {"cancelled": cancelled, "job": job}

    def op_models_jobs(self, _args, _ctx):
        return self.jobs.list()

    def op_models_remove(self, args, _ctx):
        # The model manager's own answer: {"ok": true} only when the model really is gone, else
        # {"ok": false, "code", "reason"} with one fixed plain sentence. A caller must look at
        # "ok" before it says "removed" (Settings: remove_view; the command: models remove).
        res = self.models.remove(_model_id(args))
        self._after_local_change()
        if not isinstance(res, dict):
            res = {"ok": False, "code": "not_removed", "reason": ""}
        if res.get("ok") is not True and not res.get("reason"):
            res = dict(res, ok=False, code=str(res.get("code") or "not_removed"),
                       reason="The model could not be removed. Restart the computer and try again.")
        return res

    def op_models_use(self, args, _ctx):
        mid = _model_id(args)
        data = hub.read_json(os.path.join(str(hub.MODELS_STATE_DIR), "installed.json"), {})
        entry = data.get(mid) if isinstance(data, dict) else None
        name = entry.get("ollama_name") if isinstance(entry, dict) else None
        tier = entry.get("tier") if isinstance(entry, dict) else None
        if not (isinstance(name, str) and name and isinstance(tier, str) and tier):
            raise OpError("not_installed", "This model is not installed on this device. Download it first.")
        partial = {"mode": "offline", "offline": {"source": "builtin", "model": name, "tier": tier}}
        self._save_settings(self._merged_settings(partial))
        return self._settings_view()

    def op_update_check(self, _args, _ctx):
        upd = self._module("spectranox_update", "The updater")
        res = upd.check()
        # The answer goes to every local user. Of the release record only what a person reads
        # is passed on: the download links, the checksum and the signature stay in the service.
        if isinstance(res, dict) and isinstance(res.get("meta"), dict):
            res = dict(res)
            res["meta"] = {k: v for k, v in res["meta"].items() if k in UPDATE_META_SHOWN}
        return res

    def op_update_apply(self, _args, _ctx):
        # The unit runs the updater without "--force". With automatic updates switched off it
        # would install nothing, and the answer "started" would be untrue: say so instead.
        try:
            automatic = bool(guard.load_config().get("auto_update", True))     # as the updater reads it
        except Exception:
            automatic = True
        if not automatic:
            upd = _optional("spectranox_update")
            reasons = getattr(upd, "REASONS", {}) if upd is not None else {}
            raise OpError("auto_off", str(reasons.get("auto_off") or "")
                          or "Automatic updates are switched off, so nothing was installed.")
        rc, _out, _err = self.run(UPDATE_CMD, COMMAND_TIMEOUT, what="starting the updater")
        if rc != 0:
            # What the command printed is in the detail log.
            raise OpError("failed", MSG_UPDATE_NOT_STARTED)
        return {"started": True}

    def op_license_activate(self, args, _ctx):
        key = _license_key(args)
        self._rate_activate()
        res = guard.activate_license(key, guard.load_config())
        out = {k: v for k, v in (res or {}).items() if k != "state"}
        if isinstance(out.get("license"), dict):
            out["license"] = {k: v for k, v in out["license"].items() if k != "record"}
        log("info", f"license activation: {out.get('code')}")
        if out.get("ok"):
            # The proof of the licence (never the key): the account service asks for it when
            # credits are used or an account is made.
            acct = _optional("spectranox_account")
            if acct is not None:
                try:
                    acct.remember_key(key)
                except Exception as exc:                                # noqa: BLE001 - activation still stands
                    self._report("the proof of the license could not be kept", exc)
            self._after_local_change()
            self._safe(self.follow_role)
            self.request_sync()
        return out

    def op_policy_get(self, _args, _ctx):
        return hub.scope_policy()

    def op_policy_check(self, args, _ctx):
        targets = args.get("targets")
        if not isinstance(targets, list) or not 1 <= len(targets) <= 64:
            raise BadArgs("Give 1 to 64 targets.", "targets")
        for t in targets:
            if not isinstance(t, str) or not t or len(t) > 512:
                raise BadArgs("Every target must be 1 to 512 characters long.", "targets")
        pmod = self._module("spectranox_policy", "The scope policy module")
        policy = hub.scope_policy()
        out = []
        for t in targets:
            d = pmod.check_target(t, policy, resolver=self.resolver)
            out.append({"target": t, "allowed": bool(d.allowed), "reason": d.reason, "rule": d.rule})
        return out

    def op_tools_status(self, args, ctx):
        """Whether a tool may run for the account that asked (owner change 14). Default is yes;
        when a tool is off the answer carries the one fixed sentence to show."""
        tool = _str_arg(args, "tool", limit=64, label="The tool")
        pmod = self._module("spectranox_policy", "The scope policy module")
        # The account is the one that asked (the authenticated socket uid); a caller cannot ask
        # about another account by passing a uid in the arguments.
        uid = ctx.get("uid")
        return pmod.tool_status(tool, uid, tools=hub.tools_gating())

    def op_telemetry_error(self, args, _ctx):
        record = args.get("record")
        for key, limit in (("component", 64), ("type", 64), ("message", 2000)):
            _str_arg(args, key, limit=limit, required=False, empty_ok=True)
        if args.get("where") is not None and (not isinstance(args["where"], list) or len(args["where"]) > 50):
            raise BadArgs(hub.MSG_REPORT_UNREADABLE, "where")
        if args.get("context") is not None and not isinstance(args["context"], dict):
            raise BadArgs(hub.MSG_REPORT_UNREADABLE, "context")
        if record is None:
            record = {k: args[k] for k in ("component", "type", "message", "where", "context")
                      if args.get(k) is not None}
        elif not isinstance(record, dict):
            raise BadArgs(hub.MSG_REPORT_UNREADABLE, "record")
        self._rate_telemetry()
        return hub.queue_error_record(record)

    def op_telemetry_violation(self, args, _ctx):
        tool = _str_arg(args, "tool", limit=64, required=False, empty_ok=True) or ""
        target = _str_arg(args, "target", limit=512)
        rule = _str_arg(args, "rule", limit=512, required=False, empty_ok=True) or ""
        mode = _str_arg(args, "mode", limit=32, required=False, empty_ok=True) or ""
        self._rate_telemetry()
        if hub.scope_policy().get("report_violations") is not True:
            return {"queued": False}

        def clean(text):
            return "".join(ch for ch in text if ch.isprintable())

        guard.report_event("scope_violation", {"tool": clean(tool), "target": clean(target),
                                               "rule": clean(rule), "mode": clean(mode)}, defer=True)
        return {"queued": True}

    def op_feedback_send(self, args, _ctx):
        text = _str_arg(args, "text", limit=8000, label="The feedback")
        if not text.strip():
            raise BadArgs(hub.MSG_FEEDBACK_EMPTY, "text")
        category = _str_arg(args, "category", limit=16, required=False, choices=FEEDBACK_CATEGORIES,
                            label="The kind of feedback") or "general"
        rating = args.get("rating")
        if rating is not None and (isinstance(rating, bool) or not isinstance(rating, int) or not 1 <= rating <= 5):
            raise BadArgs("The rating must be a whole number from 1 to 5.", "rating")
        include = _bool_arg(args, "include_diagnostics", False)
        contact = _str_arg(args, "contact", limit=200, required=False, empty_ok=True,
                           label="The contact address") or ""
        return hub.send_feedback(text, category=category, rating=rating, include_diagnostics=include,
                                 contact=contact)

    def op_detail_log(self, args, ctx):
        """Keep one detail line of a program that has no root rights (docs/ERROR-MESSAGES.md).

        Only root may write the root-only detail log, so such a program hands the line in here.
        The line is marked with the user it came from: it is that user's word, not a proof.
        It is never copied into the journal or into any answer."""
        part = _str_arg(args, "part", limit=40)
        code = _str_arg(args, "code", limit=40)
        detail = _str_arg(args, "detail", limit=DETAIL_TEXT_CHARS, required=False, empty_ok=True) or ""
        # One budget for each user, in lines and in bytes, shared with the lines that the
        # user's other requests make the service write. The detail is cut to
        # DETAIL_LINE_BYTES bytes, and the same line again is counted, not written again.
        stored = self.user_lines.keep(_plain_detail_log(guard.detail_log), ctx.get("uid"), part, code, detail,
                                      handed_in=True)
        if stored is None:
            raise OpError("rate", MSG_DETAIL_RATE)
        return {"stored": bool(stored)}


    # --- remote control and the conversation page ---------------------- #
    # An ordinary user's programs cannot read the conversation store or the proof of the
    # license (both root only, and they stay so). They ask here. Whose conversations are meant
    # is decided by ctx["uid"], the user id the system reports for the other end of the socket;
    # no field of a request can name a user.

    @property
    def remote(self):
        return self._module("spectranox_remote", "The remote control part")

    def _chat_store(self, ctx):
        chat = self._module("spectranox_chat", "The conversation store")
        try:
            return chat, chat.ChatStore(chat.user_root(ctx.get("uid")))
        except ValueError:
            raise OpError("denied") from None

    def _chat_included(self):
        """The AI Chat page is for a license that includes remote control. The one function of
        the library decides (remote_included); a license without it gets its fixed sentence and
        nothing is created or stored. This service is the gate, whatever a screen shows."""
        refusal = self._chat_refusal()
        if refusal is not None:
            raise refusal

    def _chat_refusal(self):
        """None when the license includes the AI Chat page; otherwise the refusal to raise. A
        remote control that was still on for such a license is saved as off on the way."""
        inc = self.remote.remote_included()
        if isinstance(inc, dict) and inc.get("included") is True:
            return None
        settle = getattr(self.remote, "settle_setting", None)
        if callable(settle):
            settle()                                # never raises; the setting does not stay on
        said = inc.get("reason") if isinstance(inc, dict) else ""
        return OpError("license", said if said in MSG_CHAT_NOT_INCLUDED else MSG_CHAT_NOT_INCLUDED[0])

    @staticmethod
    def _chat_waiting(store, sid: str, ask: str) -> bool:
        """The question `ask` of conversation `sid` was asked and has no answer yet."""
        asked = answered = False
        for it in store.items(sid):
            if isinstance(it, dict) and it.get("ask") == ask:
                asked = asked or it.get("t") == "ask"
                answered = answered or it.get("t") == "answer"
        return asked and not answered

    def op_remote_status(self, args, ctx):
        _only(args)
        self._rate_user("remote.status", ctx.get("uid"))
        return self.remote.local_status()

    def op_remote_set(self, args, ctx):
        _only(args, "on")
        if not isinstance(args.get("on"), bool):
            raise BadArgs("That choice must be yes or no.", "on")
        self._rate_user("remote.set", ctx.get("uid"))
        return self.remote.service_set_on(
            args["on"], ctx.get("uid"),
            start=lambda: self.run(REMOTE_START_CMD, what="starting remote control")[0] == 0,
            stop=lambda: self.run(REMOTE_STOP_CMD, what="stopping remote control")[0] == 0)

    def op_chat_list(self, args, ctx):
        _only(args)
        self._rate_user("chat.read", ctx.get("uid"))
        _chat, store = self._chat_store(ctx)
        return {"sessions": store.list_sessions()}

    def op_chat_create(self, args, ctx):
        _only(args, "title")
        title = _str_arg(args, "title", limit=80, required=False, empty_ok=True, label="The title") or ""
        self._rate_user("chat.write", ctx.get("uid"))
        self._chat_included()
        _chat, store = self._chat_store(ctx)
        return {"sid": store.create(title)}

    @staticmethod
    def _chat_sid(args: dict) -> str:
        return _str_arg(args, "sid", limit=16, pattern=_CHAT_SID_RE, label="The conversation")

    def op_chat_read(self, args, ctx):
        _only(args, "sid", "after")
        sid = self._chat_sid(args)
        after = args.get("after", 0)
        if isinstance(after, bool) or not isinstance(after, int) or not 0 <= after <= CHAT_AFTER_MAX:
            raise BadArgs(MSG_VALUE, "after")
        self._rate_user("chat.read", ctx.get("uid"))
        _chat, store = self._chat_store(ctx)
        return store.read(sid, after)

    def op_chat_append(self, args, ctx):
        _only(args, "sid", "item")
        sid = self._chat_sid(args)
        self._rate_user("chat.write", ctx.get("uid"))
        self._chat_included()
        _chat, store = self._chat_store(ctx)
        if not store.exists(sid):
            raise OpError("no_conversation", MSG_NO_CONVERSATION)
        try:
            return {"item": store.append_item(sid, args.get("item"))}
        except ValueError:
            raise BadArgs(MSG_VALUE, "item") from None

    def op_chat_state(self, args, ctx):
        _only(args, "sid", "state")
        sid = self._chat_sid(args)
        chat, store = self._chat_store(ctx)
        state = _str_arg(args, "state", limit=16, choices=tuple(chat.STATES), label="The state")
        self._rate_user("chat.write", ctx.get("uid"))
        self._chat_included()                       # not part of this license: nothing is written
        if not store.exists(sid):
            raise OpError("no_conversation", MSG_NO_CONVERSATION)
        store.set_state(sid, state)
        return {"state": state}

    def op_chat_answer(self, args, ctx):
        """Allow or Deny for a waiting question in one of the caller's own conversations. The
        step that asked may run in another program (the remote link): it reads the answer from
        the conversation. The first answer wins.

        For a license that does not include the AI Chat page only a step that is already
        waiting may still be answered (so a running step can be denied); anything else is
        refused with the fixed sentence and nothing is written."""
        _only(args, "sid", "ask", "allow")
        sid = self._chat_sid(args)
        ask = _str_arg(args, "ask", limit=8, pattern=_CHAT_ASK_RE, label="The question")
        if not isinstance(args.get("allow"), bool):
            raise BadArgs("That choice must be yes or no.", "allow")
        self._rate_user("chat.write", ctx.get("uid"))
        _chat, store = self._chat_store(ctx)
        refusal = self._chat_refusal()
        if refusal is not None and not (store.exists(sid) and self._chat_waiting(store, sid, ask)):
            raise refusal
        return {"ok": store.post_answer(sid, ask, args["allow"], origin="device")}

    # --- the website, already signed in (docs/WEBSITE-SIGN-IN.md) ------- #
    # Each user of this computer has an own connection to the website. Whose it is comes from
    # ctx["uid"] alone. The answers hold the address to open, or a plain status: never the proof
    # of the license, the secret of this user or a code.

    def _website_call(self, name: str, *args):
        mod = self._module("spectranox_website", "The website part")
        with self._rate_lock:
            if self._website is None:
                self._website = (mod, mod.Website())
        mod, site = self._website
        try:
            return getattr(site, name)(*args)
        except mod.WebsiteError as exc:
            raise OpError("website_" + exc.code, exc.message) from None

    def op_website_open(self, args, ctx):
        """The address to open for one page of the website: signed in when this user's connection
        is made, else the page where it can be made (a door on 127.0.0.1 then waits for it)."""
        _only(args, "to")
        to = _str_arg(args, "to", limit=80, label="The page",
                      pattern=self._module("spectranox_website", "The website part").TARGET_RE)
        self._rate_user("website.open", ctx.get("uid"))
        return {"url": self._website_call("open", ctx.get("uid"), to)["url"]}

    def op_website_status(self, args, ctx):
        _only(args)
        self._rate_user("website.status", ctx.get("uid"))
        got = self._website_call("status", ctx.get("uid"))
        return {key: got[key] for key in ("linked", "waiting", "name", "email")}

    def op_website_unlink(self, args, ctx):
        _only(args)
        self._rate_user("website.unlink", ctx.get("uid"))
        self._website_call("unlink", ctx.get("uid"))
        return {"ok": True}


# --------------------------------------------------------------------------- #
# Command line
# --------------------------------------------------------------------------- #

def _print_json(obj) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False, default=str))


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


MSG_ROOT_ONLY = "This is for the administrator of this computer. Run the command again with sudo in front."
MSG_RAW_ROOT = "The full record is shown to the administrator only. Run the command again with sudo in front."
MSG_COMMAND_FAILED = "Something went wrong and the command stopped. Try again."
# What changed in a sync, in plain words (the names inside the state are not shown).
_KIND_WORDS = {"config": "the settings from Spectranox", "catalog": "the list of models", "release": "the updates",
               "links": "the download links", "notices": "the notices", "policy": "the rules for targets",
               "guardrails": "the rules for the AI", "license": "the license",
               "entitlements": "what the license allows", "actions": "the tasks from Spectranox",
               "prices": "the prices"}
_LICENSE_WORDS = {"active": "active", "unlicensed": "not activated", "revoked": "withdrawn", "expired": "run out",
                  "suspended": "paused by Spectranox", "stale": "not checked for too long"}
# A computer without a place in its license: the license itself is fine (docs/COMPUTER-LIMIT.md).
_PLACE_WORDS = {"device_limit": "used on as many computers as your plan allows, so not active here",
                "device_removed": "this computer was removed from it"}


def _raw_refused(ns) -> bool:
    """True (after saying so) when --raw was asked for by someone who is not root. The raw
    records name internal fields, so they are not printed for everybody. This keeps the
    command's output plain; it is not what keeps the data from a user (the service answers
    other users without the links and the fingerprint, and docs/ERROR-MESSAGES.md says which
    files of the control layer local users can read)."""
    if getattr(ns, "raw", False) and not _is_root():
        print(MSG_RAW_ROOT, file=sys.stderr)
        return True
    return False


def _license_line(ent: dict) -> str:
    status = str(ent.get("status") or "unlicensed")
    line = "License: " + (_PLACE_WORDS.get(str(ent.get("license_code"))) or _LICENSE_WORDS.get(status, "not active"))
    if ent.get("licensed") or status == "active":
        label = str(ent.get("edition_label") or "").strip()
        if label:
            line += f", {label}"
        expires = str(ent.get("expires") or "")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}.*", expires):
            line += f", valid until {expires[:10]}"
    return line


def _set_process_name(name: str) -> None:
    """Set /proc/<pid>/comm so earlyoom protects the control service under memory pressure."""
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        libc.prctl(15, name.encode("ascii", "ignore")[:15], 0, 0, 0)
    except Exception:
        pass


def cmd_watch(_ns) -> int:
    _set_process_name("spectranox-cont")
    if not _is_root():
        log("warning", "not running as the administrator: the service may not be able to save anything")
    daemon = Daemon()

    def on_signal(_signum, _frame):
        daemon.stop.set()

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    try:
        daemon.start()
    except OSError as exc:
        log("error", "the service could not open its connection point (no_socket)")
        _detail("no_socket", f"the control socket could not be opened: {_exc_text(exc)}")
        daemon.shutdown()
        return 1
    while not daemon.stop.wait(0.5):
        pass
    daemon.shutdown()
    return 0


def cmd_sync(_ns) -> int:
    try:
        res = hub.call("sync", {}, timeout=40.0)
    except hub.ControlUnavailable:
        if not _is_root():
            # Without the service only root can store what Spectranox answers. Asking anyway
            # would end in "could not be saved", which is not what is wrong.
            print("Sync: did not work. " + hub.MSG_SERVICE_DOWN)
            return 1
        res = hub.sync_once()
    except hub.ControlError as exc:
        sentence = getattr(exc, "message", "")       # the service's own fixed plain sentence
        print("Sync: did not work. " + sentence)
        return 1
    res = res if isinstance(res, dict) else {}
    print("Sync: done." if res.get("ok") else "Sync: did not work.")
    changed = [_KIND_WORDS.get(str(k), "") for k in res.get("changed") or []]
    changed = [w for w in changed if w]
    print("Changed: " + (", ".join(changed) if changed else "nothing"))
    for err in res.get("errors") or []:
        print(f"Problem: {err}")
    return 0 if res.get("ok") else 1


def cmd_status(ns) -> int:
    if _raw_refused(ns):
        return 1
    try:
        st = hub.call("status", {}, timeout=10.0)
        running = True
    except (hub.ControlUnavailable, hub.ControlError):
        st = hub.read_json(hub.STATUS_PATH, {})
        st = st if isinstance(st, dict) else {}
        st["unread"] = hub.unread_count()
        running = False
    st = st if isinstance(st, dict) else {}
    ent = hub.entitlements()
    if getattr(ns, "raw", False):
        st["service"] = "running" if running else "not running"
        st["license"] = {"status": ent.get("status"), "edition": ent.get("edition"), "expires": ent.get("expires")}
        _print_json(st)
        return 0
    sync = hub.load_state().get("sync")
    online = isinstance(sync, dict) and sync.get("online") is True
    print("Settings service: " + ("running" if running else "not running. Restart the computer."))
    print("Connected to Spectranox: " + ("yes" if online else "no"))
    print(_license_line(ent))
    unread = st.get("unread")
    print(f"Unread notices: {unread if isinstance(unread, int) else hub.unread_count()}")
    return 0


def cmd_entitlements(ns) -> int:
    if _raw_refused(ns):
        return 1
    ent = hub.entitlements()
    if getattr(ns, "raw", False):
        _print_json(ent)
        return 0
    print(_license_line(ent))
    tier = ent.get("max_tier")
    print("Largest model size: " + (str(tier).upper() if tier else "none"))
    credits = ent.get("credits") if isinstance(ent.get("credits"), dict) else {}
    print(f"Credits: {int(credits.get('balance') or 0)}")
    devices = ent.get("max_devices")
    if isinstance(devices, int) and not isinstance(devices, bool) and devices > 0:
        print(f"Computers this license may be used on: {devices}")
    if ent.get("device_blocked") is True:
        print("This computer has been blocked by the owner of the license.")
    return 0


def cmd_notices(ns) -> int:
    items = hub.notices(include_read=not ns.unread)
    if not items:
        print("No notices." if not ns.unread else "No unread notices.")
        return 0
    for n in items:
        mark = " " if n.get("read") else "*"
        print(f"{mark} [{n.get('severity')}] {n.get('title')}  (id {n.get('id')})")
        if n.get("body"):
            print("    " + str(n["body"]).replace("\n", "\n    "))
        if n.get("url") and n.get("url_ok"):
            print(f"    {n['url']}")
    return 0


def cmd_ack(ns) -> int:
    nid = str(ns.id)
    if nid != "all" and not _NOTICE_ID_RE.fullmatch(nid):
        print("That is not a notice id.")
        return 2
    hub.ack_notice(nid)
    print(f"Unread notices: {hub.unread_count()}")
    return 0


def cmd_feedback(ns) -> int:
    text = ns.text
    if not text:
        print("Type your feedback. Finish with an empty line or Ctrl-D.")
        lines = []
        try:
            for line in sys.stdin:
                if not line.strip() and lines:
                    break
                lines.append(line.rstrip("\n"))
        except KeyboardInterrupt:
            print()
            return 1
        text = "\n".join(lines).strip()
    if not text:
        print(hub.MSG_FEEDBACK_EMPTY)
        return 1
    res = hub.send_feedback(text, category=ns.category, rating=ns.rating,
                            include_diagnostics=ns.diagnostics, contact=ns.contact or "")
    res = res if isinstance(res, dict) else {}
    if res.get("queued"):
        print("Thank you. Your feedback is saved and is sent when this computer is online.")
        return 0
    # The reason is one fixed plain sentence (the library and the service make no other kind).
    print(str(res.get("reason") or hub.MSG_FEEDBACK_NOT_SAVED))
    return 1


def cmd_guardrails(ns) -> int:
    """What the vendor imposes on the AI of this machine, and which layer each part comes from."""
    if _raw_refused(ns):
        return 1
    fn = getattr(hub, "vendor_guardrails", None)
    state = hub.load_state()
    block = state.get("guardrails") if isinstance(state.get("guardrails"), dict) else {}
    effective = fn(state) if callable(fn) else {}
    if getattr(ns, "raw", False):
        _print_json({"effective": effective,
                     "layers": {name: block.get(name) or {}
                                for name in ("global", "edition", "group", "license", "device")}})
        return 0
    effective = effective if isinstance(effective, dict) else {}
    if effective.get("active") is True:
        print("Spectranox or the owner of your license has set extra rules for the AI on this computer.")
        note = " ".join(str(effective.get("note") or "").split())
        if note:
            print("Note: " + note[:300])
    else:
        print("No extra rules for the AI are set on this computer.")
    return 0


def cmd_policy(ns) -> int:
    if _raw_refused(ns):
        return 1
    policy = hub.scope_policy()
    if getattr(ns, "raw", False):
        _print_json(policy)
        return 0
    policy = policy if isinstance(policy, dict) else {}
    allow = [str(t) for t in policy.get("allow") or [] if isinstance(t, str)]
    block = [str(t) for t in policy.get("block") or [] if isinstance(t, str)]
    if policy.get("mode") in (None, "open") and not block:
        print("Targets: your license sets no limit on the targets you may test.")
    elif policy.get("mode") in (None, "open"):
        print("Targets: every target is allowed, except the blocked ones.")
    else:
        print("Targets: only the targets your license lists may be tested.")
    if allow:
        print("Allowed: " + ", ".join(allow))
    if block:
        print("Blocked: " + ", ".join(block))
    note = " ".join(str(policy.get("note") or "").split())
    if note:
        print("Note: " + note[:300])
    return 0


def _shallow_status(path: str) -> int | None:
    """HTTP status of a shallow GET of a database path; None when the database does not answer."""
    base = hub.db_url()
    url = f"{base}/{path}.json?shallow=true"
    req = urllib.request.Request(url, headers={"User-Agent": hub.USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:  # noqa: S310 - the vendor database
            resp.read(1024)
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except (urllib.error.URLError, OSError, ValueError) as exc:
        _detail("offline", f"doctor: GET {base}/{path}: {_exc_text(exc)}")
        return None


def cmd_doctor(_ns) -> int:
    """Three plain lines for everybody. The checks of the vendor's side (the database's rules,
    the signed documents) are for the administrator: they say how the license server is set up."""
    results = []
    root = _is_root()

    def add(level, text):
        results.append(level)
        print(f"{level:<5} {text}")

    base = hub.db_url()
    if not base:
        add("FAIL", "Connection to Spectranox: not set up on this computer.")
    else:
        try:
            hub.db_get(Daemon.public_path() + "/rev", timeout=6)
            add("OK", "Connection to Spectranox: working.")
        except hub.DbError as exc:
            if exc.code == "offline":
                add("FAIL", "Connection to Spectranox: not working. Check the internet connection.")
            else:
                add("WARN" if exc.denied else "FAIL",
                    "Connection to Spectranox: it answered, but not in a way this computer can use. "
                    "Try again later.")
        if root:
            lpath = _clean_db_path(guard.load_config().get("licenses_path"), "spectranox/licenses")
            code = _shallow_status(lpath)
            if code in (401, 403):
                add("OK", "The list of licenses is closed to others.")
            elif code == 200:
                add("FAIL", "The list of licenses can be read by anyone. Tell Spectranox support.")
            else:
                add("WARN", "It could not be checked whether the list of licenses is closed to others.")
                _detail("doctor", f"the rules check of {lpath} was answered with {code if code else 'nothing'}")
    if root:
        st = hub.load_state()
        docs = st.get("docs") if isinstance(st.get("docs"), dict) else {}
        for kind, words in (("config", "The settings from Spectranox"), ("catalog", "The list of models")):
            meta = docs.get(kind) if isinstance(docs.get(kind), dict) else {}
            if meta.get("rev"):
                add("OK", f"{words}: received and confirmed as real (number {meta.get('rev')}).")
            else:
                add("WARN", f"{words}: not received yet. The ones that came with the system are used.")
    try:
        hub.call("ping", {}, timeout=5.0)
        add("OK", "Settings service: running.")
    except hub.ControlUnavailable:
        add("FAIL", "Settings service: not running. Restart the computer.")
    except hub.ControlError as exc:
        sentence = getattr(exc, "message", "")       # the service's own fixed plain sentence
        add("WARN", "Settings service: running, but it answered: " + sentence)
    ent = hub.entitlements()
    add("OK" if ent.get("licensed") else "WARN", _license_line(ent) + ".")
    if not root:
        print("      More checks are shown to the administrator: run this command with sudo in front.")
    return 1 if "FAIL" in results else 0


_SECRET_FIELDS = ("authorization", "x-api-key", "api_key", "api-key", "cloud_token", "token")


def mask_secrets(obj):
    """A copy for printing: API keys and sign-in tokens are cut down to their last four characters."""
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if isinstance(key, str) and key.lower() in _SECRET_FIELDS and isinstance(value, str) and value:
                out[key] = "(hidden) \u2026" + value[-4:] if len(value) >= 12 else "(hidden)"
            else:
                out[key] = mask_secrets(value)
        return out
    if isinstance(obj, list):
        return [mask_secrets(v) for v in obj]
    return obj


def cmd_call(ns) -> int:
    """One raw request to the service, for the administrator: the raw answers name internal
    fields, and root's answers are the full records."""

    if not _is_root():
        print(MSG_ROOT_ONLY, file=sys.stderr)
        return 1
    try:
        args = json.loads(ns.json) if ns.json else {}
    except ValueError:
        print("The second part must be written as JSON, for example '{\"unread\": true}'.")
        return 2
    try:
        _print_json(mask_secrets(hub.call(ns.op, args, timeout=60.0)))
        return 0
    except hub.ControlUnavailable:
        print(hub.MSG_SERVICE_DOWN)
        return 1
    except hub.ControlError as exc:
        code, sentence = getattr(exc, "code", ""), getattr(exc, "message", "")
        print(code + ": " + sentence)       # the service's code and its fixed plain sentence
        return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="spectranox-control",
                                     description="Spectranox OS control service and tools.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    raw_help = "the full record, for the administrator (sudo)"
    sub.add_parser("watch", help="run the service")
    sub.add_parser("sync", help="ask Spectranox for news once and say what changed")
    p = sub.add_parser("status", help="show whether the service runs and the license is active")
    p.add_argument("--raw", action="store_true", help=raw_help)
    p = sub.add_parser("entitlements", help="show what this license allows")
    p.add_argument("--raw", action="store_true", help=raw_help)
    p = sub.add_parser("notices", help="list the notices")
    p.add_argument("--unread", action="store_true", help="only the unread ones")
    p = sub.add_parser("ack", help="mark a notice (or all) as read")
    p.add_argument("id")
    p = sub.add_parser("feedback", help="send feedback to the Spectranox team")
    p.add_argument("--text", default="")
    p.add_argument("--category", choices=FEEDBACK_CATEGORIES, default="general")
    p.add_argument("--rating", type=int, choices=(1, 2, 3, 4, 5), default=None)
    p.add_argument("--contact", default="")
    p.add_argument("--diagnostics", action="store_true", help="attach a diagnostics snapshot")
    p = sub.add_parser("policy", help="show which targets your license lets you test")
    p.add_argument("--raw", action="store_true", help=raw_help)
    p = sub.add_parser("guardrails", help="show whether extra rules are set for the AI on this computer")
    p.add_argument("--raw", action="store_true", help=raw_help)
    sub.add_parser("doctor", help="check the connection to Spectranox, the service and the license")
    p = sub.add_parser("call", help="send one request to the service (for the administrator)")
    p.add_argument("op")
    p.add_argument("json", nargs="?", default="")
    ns = parser.parse_args(argv)
    handlers = {"watch": cmd_watch, "sync": cmd_sync, "status": cmd_status, "entitlements": cmd_entitlements,
                "notices": cmd_notices, "ack": cmd_ack, "feedback": cmd_feedback, "policy": cmd_policy, "guardrails": cmd_guardrails,
                "doctor": cmd_doctor, "call": cmd_call}
    try:
        return handlers[ns.cmd](ns)
    except KeyboardInterrupt:
        print()
        return 130
    except Exception as exc:                 # noqa: BLE001 - never a traceback on the terminal
        # One plain sentence for the person; what happened is kept for root (and shown to root
        # on the terminal with SPECTRANOX_DEBUG=1).
        _detail("internal", f"spectranox-control {ns.cmd} stopped: {_exc_text(exc)}")
        print(MSG_COMMAND_FAILED, file=sys.stderr)
        return 1
    finally:
        guard.show_details()


if __name__ == "__main__":
    sys.exit(main())
