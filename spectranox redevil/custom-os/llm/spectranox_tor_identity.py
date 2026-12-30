#!/usr/bin/env python3
"""Spectranox Security OS — Tor identity engine (standalone, standard library only).

Gives the Spectranox AI two capabilities:
  * one-shot "new identity"      -> new_identity()
  * timed identity rotation      -> rotation_start(n) / rotation_stop() / rotation_status()

"New identity" asks Tor for a fresh circuit by sending a cookie-authenticated SIGNAL NEWNYM to the
Tor control port (falling back to Parrot AnonSurf or a tor reload). Rotation runs a small detached
worker that does this every N seconds; because Tor itself rate-limits new identities to roughly once
every ten seconds, any shorter interval is raised to that floor and the user is told plainly.

User-facing text is plain and never contains a path, an address or an exception; the detail of any
failure goes only to the root-only detail log of the OS, through the guard's detail_log
(docs/ERROR-MESSAGES.md), and to no file in anybody's home folder. Author: Manoj Koravangi.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time


def _load_guard():
    """The guard library, which keeps the root-only detail log. None when it cannot be loaded:
    everything works as before and the details of a fault are dropped, without a word."""
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in ("/usr/local/lib/spectranox/spectranox_guard.py",
                 os.path.join(here, "spectranox_guard.py"),
                 "/workspace/llm/spectranox_guard.py"):
        if os.path.isfile(cand):
            try:
                spec = importlib.util.spec_from_file_location("spectranox_guard", cand)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                return mod
            except Exception:
                return None
    return None


guard = _load_guard()

# Tor's own ports and its new-identity rate limit (MAX_SIGNEWNYM_RATE, ~10s): a genuinely fresh
# exit is not possible faster than this, so rotation is never scheduled below it.
CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = 9051
SOCKS_PORT = 9050
TOR_NEWNYM_FLOOR = 10

_COOKIE_CANDIDATES = ("/run/tor/control.authcookie", "/var/run/tor/control.authcookie",
                      "/var/lib/tor/control_auth_cookie")


# --------------------------------------------------------------------------- state (private)

# Root's second choice when the folder in root's home cannot be used. /run can be written by root
# alone. The folder above it is shared with other parts of the OS and stays as it is, so the
# private notes get a folder of their own inside it (the OPSEC switch uses the same one).
_ROOT_FALLBACK_DIR = "/run/spectranox/state"

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
# How many links may be followed on the way to the folder of notes before it is refused.
_MAX_LINKS_ABOVE = 40

# What the worker's own output file may hold at most. Only its last part is kept.
ROTATE_LOG_MAX_BYTES = 256 * 1024

# The rotation worker tries again every few seconds for as long as it runs. A fault that stays
# (Tor is not running) would otherwise fill the detail log, which every part of the OS shares,
# with the same lines. Inside the worker the same detail is therefore written once, then again
# only after this long, together with how often it came back in between. Another cause is another
# detail and is written at once.
REPEAT_EVERY_SECONDS = 3600
_REPEAT_MAX_KINDS = 64            # more different details than this: the memory starts again
_repeats: dict | None = None      # None outside the worker: one command, every detail is written

# Said when no folder passes the check. Nothing is then written anywhere: never into a folder
# that another user could have prepared.
MSG_NO_SAFE_FOLDER_START = ("Identity rotation was not started, because this computer has no safe place to keep "
                            "its notes about it. Restart the computer and try again. "
                            "If it stays like this, contact support.")
MSG_NO_SAFE_FOLDER = ("Could not tell whether identity rotation is on, because its notes cannot be read safely "
                      "on this computer. Restart the computer and try again. If it stays like this, contact support.")
MSG_NOT_STARTED = ("Could not start identity rotation. Try again in a moment. "
                   "If it still does not start, restart the computer.")


def _euid() -> int | None:
    try:
        return os.geteuid()
    except AttributeError:        # not a POSIX system (a developer's computer)
        return None


def _folder_above_ok(st: os.stat_result, uid: int) -> bool:
    """A folder on the way to the notes: it belongs to root or the caller, and nobody else can
    change what is in it (a folder open to all in which nobody can move another user's things,
    such as /tmp, passes)."""
    if st.st_uid not in (0, uid):
        return False
    return not (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX)


def _above_is_safe(path: str, uid: int) -> bool:
    """For root: no folder above *path* belongs to another user or can be changed by one. In a
    folder somebody else can change, the name can be swapped for a link at any moment.

    The way to *path* is walked name by name and each name is looked at itself (lstat), never
    what it points to. A link on the way is refused unless it belongs to root or the caller:
    somebody else's link (possible in a folder such as /tmp) could be pointed elsewhere at any
    moment. A link that passes is followed by hand and the names it leads through are checked in
    the same way. A name that does not exist yet ends the walk: the caller makes the rest inside
    folders that passed, and _safe_dir walks once more after making it."""
    todo = [name for name in os.path.dirname(os.path.abspath(path)).split(os.sep) if name]
    todo.reverse()                                  # the next name to look at is the last one
    cur = os.sep
    if not _folder_above_ok(os.lstat(cur), uid):
        return False
    links = 0
    while todo:
        name = todo.pop()
        if name == ".":
            continue
        if name == "..":
            cur = os.path.dirname(cur)              # cur holds no link, so this is the real folder above
            continue
        nxt = os.path.join(cur, name)
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            return True
        if stat.S_ISLNK(st.st_mode):
            links += 1
            if st.st_uid not in (0, uid) or links > _MAX_LINKS_ABOVE:
                return False
            target = os.readlink(nxt)
            if os.path.isabs(target):
                cur = os.sep
            todo.extend(reversed([part for part in target.split(os.sep) if part]))
            continue
        if not stat.S_ISDIR(st.st_mode) or not _folder_above_ok(st, uid):
            return False
        cur = nxt
    return True


def _safe_dir(path: str) -> bool:
    """Make the folder (rights 0700) when it is missing. True only when it is then a real folder,
    not a link, that belongs to the caller and has rights 0700. A folder of the caller with wider
    rights is narrowed (through the opened folder, never through its name); anything else is left
    untouched and refused."""
    if not path or not os.path.isabs(path):
        return False
    uid = _euid()
    try:
        if uid is None:
            os.makedirs(path, exist_ok=True)
            return os.path.isdir(path) and not os.path.islink(path)
        if uid == 0 and not _above_is_safe(path, uid):
            return False
        os.makedirs(path, mode=0o700, exist_ok=True)
        # Once more now that every name exists: a name that was missing at the first look may
        # have been made by somebody else in the meantime (in a folder such as /tmp).
        if uid == 0 and not _above_is_safe(path, uid):
            return False
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            return False
        if stat.S_IMODE(st.st_mode) != 0o700:
            fd = os.open(path, os.O_RDONLY | _DIRECTORY | _NOFOLLOW | _CLOEXEC)
            try:
                opened = os.fstat(fd)
                if not stat.S_ISDIR(opened.st_mode) or opened.st_uid != uid:
                    return False
                os.fchmod(fd, 0o700)
            finally:
                os.close(fd)
            st = os.lstat(path)
        return stat.S_ISDIR(st.st_mode) and st.st_uid == uid and stat.S_IMODE(st.st_mode) == 0o700
    except OSError:
        return False


def _state_dir_candidates() -> list[str]:
    named = os.environ.get("SPECTRANOX_STATE_DIR")
    if named:
        return [named]            # a folder that was named is used, or none: never another one quietly
    root = _euid() == 0
    xdg = os.environ.get("XDG_STATE_HOME") or ""
    if not root and os.path.isabs(xdg):
        first = os.path.join(xdg, "spectranox")
    else:
        first = os.path.join(os.path.expanduser("~"), ".local", "state", "spectranox")
    return [first, _ROOT_FALLBACK_DIR] if root else [first]


def _state_dir() -> str:
    """The private folder for the notes about rotation, or "" when no folder passes the check
    (_safe_dir). There is no fall-back to a fixed folder under /tmp any more."""
    for cand in _state_dir_candidates():
        if _safe_dir(cand):
            return cand
    return ""


def _state_path(name: str) -> str:
    """The path of one note, or "" when there is no safe folder (opening "" fails, nothing is written)."""
    base = _state_dir()
    return os.path.join(base, name) if base else ""


def _pid_file() -> str:
    return _state_path("tor-rotate.pid")


def _status_file() -> str:
    return _state_path("tor-rotate.json")


def _log(code: str, detail: str = "") -> None:
    """The detail of a fault: to the root-only detail log, through the guard, and nowhere else.
    Nothing is written into the folder of notes, which is in the home folder of whoever runs
    this. Without the guard, or when the guard cannot keep the line, it is dropped silently.
    Inside the rotation worker a detail that repeats is held back (_held_back)."""
    if _repeats is not None:
        detail = _held_back(code, detail)
        if detail is None:
            return
    _keep_detail(code, detail)


def _keep_detail(code: str, detail: str) -> None:
    try:
        guard.detail_log("tor", code, detail)
    except Exception:
        pass


def _monotonic() -> float:
    return time.monotonic()


def _held_back(code: str, detail: str) -> str | None:
    """Inside the worker: None when this same detail was written less than REPEAT_EVERY_SECONDS
    ago (it is counted), else the detail to write, with the count of the times it was held back."""
    key = (code, detail)
    now = _monotonic()
    seen = _repeats.get(key)
    if seen is not None and now - seen[0] < REPEAT_EVERY_SECONDS:
        seen[1] += 1
        return None
    if seen is None and len(_repeats) >= _REPEAT_MAX_KINDS:
        _tell_repeats("before the list of faults was started again")
        _repeats.clear()
    _repeats[key] = [now, 0]
    if seen is not None and seen[1]:
        return f"{detail} (the same fault came {seen[1]} more times since it was last written here)"
    return detail


def _tell_repeats(when: str) -> None:
    """Write the counts that are still held back, one line for each detail that repeated."""
    for (code, detail), seen in list((_repeats or {}).items()):
        if seen[1]:
            _keep_detail(code, f"{detail} (the same fault came {seen[1]} more times {when})")
            seen[1] = 0


def _write_json_private(path: str, obj: dict) -> None:
    """Write one of our notes (rights 0600) without following a link under its name."""
    if not path:
        raise OSError("no safe folder for the notes")
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)            # whatever has that name goes (a link itself, never what it points to)
    except OSError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        try:
            os.fchmod(fh.fileno(), 0o600)
        except (OSError, AttributeError):
            pass
        json.dump(obj, fh)
    os.replace(tmp, path)


def _keep_log_end(fd: int, limit: int | None = None) -> None:
    """Cut the opened file down to its last *limit* bytes (from the start of a line), in place:
    a worker that is still running keeps writing to the same file."""
    limit = ROTATE_LOG_MAX_BYTES if limit is None else limit
    size = os.fstat(fd).st_size
    if size <= limit:
        return
    os.lseek(fd, size - limit, os.SEEK_SET)
    tail = b""
    while len(tail) < limit:
        piece = os.read(fd, limit - len(tail))
        if not piece:
            break
        tail += piece
    cut = tail.find(b"\n")
    if 0 <= cut < len(tail) - 1:
        tail = tail[cut + 1:]
    os.ftruncate(fd, 0)
    os.lseek(fd, 0, os.SEEK_SET)
    os.write(fd, tail)


def _open_rotate_log() -> int:
    """The worker's own output file, opened for adding at its end, never through a link and only
    when it is an ordinary file of the caller; rights 0600; cut to its last ROTATE_LOG_MAX_BYTES
    first. Raises OSError."""
    path = _state_path("tor-rotate.log")
    if not path:
        raise OSError("no safe folder for the notes")
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | _NOFOLLOW | _CLOEXEC, 0o600)
    try:
        st = os.fstat(fd)
        uid = _euid()
        if not stat.S_ISREG(st.st_mode) or (uid is not None and st.st_uid != uid):
            raise OSError("the output file of the worker is not an ordinary file of this user")
        if stat.S_IMODE(st.st_mode) != 0o600 and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        _keep_log_end(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _trim_rotate_log() -> None:
    """Keep the worker's output file within its limit while the worker runs. Never raises."""
    try:
        os.close(_open_rotate_log())
    except OSError:
        pass


def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# --------------------------------------------------------------------------- tor control port

def _cookie_path_from_protocolinfo(text: str) -> str:
    m = re.search(r'COOKIEFILE="((?:[^"\\]|\\.)*)"', text)
    if not m:
        return ""
    raw = m.group(1)
    # Tor C-escapes the path; real paths rarely contain escapes, handle the common ones.
    return raw.replace('\\"', '"').replace("\\\\", "\\")


def _control_new_identity(timeout: float = 10.0) -> tuple[bool, str]:
    """Send a cookie-authenticated SIGNAL NEWNYM to the Tor control port.

    Returns (ok, detail). `detail` is for the private log only, never for the user.
    """
    try:
        sock = socket.create_connection((CONTROL_HOST, CONTROL_PORT), timeout=timeout)
    except OSError as exc:
        _log("tor_not_reached", f"control port unreachable: {exc!r}")
        return False, "control port unreachable"
    sock.settimeout(timeout)
    try:
        fh = sock.makefile("rwb")

        def send(line: str) -> None:
            fh.write((line + "\r\n").encode("ascii"))
            fh.flush()

        def recv() -> str:
            return fh.readline().decode("ascii", "replace").rstrip("\r\n")

        send("PROTOCOLINFO 1")
        methods, cookiefile = "", ""
        for _ in range(12):
            line = recv()
            if not line:
                break
            if "AUTH METHODS=" in line:
                mm = re.search(r"METHODS=([A-Z,]+)", line)
                methods = mm.group(1) if mm else ""
                cookiefile = _cookie_path_from_protocolinfo(line)
            if line.startswith("250 OK"):
                break
            if line[:1] in ("4", "5"):
                return False, f"protocolinfo refused: {line}"

        if "COOKIE" in methods:
            cookie = b""
            for cand in ([cookiefile] if cookiefile else []) + list(_COOKIE_CANDIDATES):
                if cand and os.path.isfile(cand):
                    try:
                        with open(cand, "rb") as cf:
                            cookie = cf.read()
                        break
                    except OSError as exc:
                        _log("cookie_not_read", f"cookie read {cand}: {exc!r}")
            if not cookie:
                return False, "cookie file not readable"
            send("AUTHENTICATE " + cookie.hex())
        elif "NULL" in methods:
            send("AUTHENTICATE")
        else:
            return False, f"no supported auth method (got {methods or 'none'})"

        reply = recv()
        if not reply.startswith("250"):
            return False, f"authenticate rejected: {reply}"

        send("SIGNAL NEWNYM")
        reply = recv()
        if not reply.startswith("250"):
            return False, f"newnym rejected: {reply}"

        try:
            send("QUIT")
        except OSError:
            pass
        return True, ""
    except OSError as exc:
        _log("tor_not_reached", f"control exchange failed: {exc!r}")
        return False, "control exchange failed"
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- fallbacks & helpers

def _run(cmd: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _tor_pid() -> int | None:
    for name in ("tor",):
        try:
            out = _run(["pidof", name], timeout=4)
            pids = (out.stdout or "").split()
            if pids:
                return int(pids[0])
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    return None


def exit_ip(timeout: float = 12.0) -> str:
    """The current Tor exit IP, via the SOCKS port. "" if it cannot be read (best effort)."""
    if not shutil.which("curl"):
        return ""
    try:
        out = _run(["curl", "-s", "-m", str(int(timeout)), "--socks5-hostname",
                    f"{CONTROL_HOST}:{SOCKS_PORT}", "https://api.ipify.org"], timeout=timeout + 3)
        ip = (out.stdout or "").strip()
        return ip if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip) else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def new_identity(check_ip: bool = True) -> dict:
    """Give Tor a fresh identity once. Returns a dict with a plain user `message`."""
    old = exit_ip() if check_ip else ""
    ok, detail = _control_new_identity()
    backend = "control-port"
    if not ok:
        _log("new_identity_failed", f"control new-identity failed: {detail}")
        if shutil.which("anonsurf"):
            try:
                r = _run(["anonsurf", "change"], timeout=20)
                ok, backend = (r.returncode == 0), "anonsurf"
                if not ok:
                    _log("new_identity_failed", f"anonsurf change rc={r.returncode}")
            except (OSError, subprocess.SubprocessError) as exc:
                _log("new_identity_failed", f"anonsurf change error: {exc!r}")
    if not ok:
        pid = _tor_pid()
        if pid:
            try:
                os.kill(pid, signal.SIGHUP)
                ok, backend = True, "reload"
            except OSError as exc:
                _log("new_identity_failed", f"tor reload error: {exc!r}")
    if not ok:
        return {"ok": False, "message": "Could not reach Tor to change your identity. "
                "Check that Tor is running, then try again."}

    new = ""
    if check_ip:
        for _ in range(8):
            time.sleep(1)
            new = exit_ip()
            if new and new != old:
                break
    if old and new and old != new:
        msg = f"Done. Your Tor identity changed. The exit address went from {old} to {new}."
    elif old and new and old == new:
        msg = ("Identity change sent. Tor may still be building the new route. It gives a fresh "
               "identity about every 10 seconds.")
    else:
        msg = "Done. Your Tor identity was changed."
    return {"ok": True, "backend": backend, "old_ip": old, "new_ip": new, "message": msg}


# --------------------------------------------------------------------------- rotation

def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    # A process that was killed but not yet reaped (zombie) is not actually running.
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            state = fh.read().rsplit(") ", 1)[1].split(" ", 1)[0]
        if state == "Z":
            return False
    except (OSError, IndexError):
        pass
    return True


def rotation_status() -> dict:
    if not _state_dir():
        # No safe folder, so no notes: say that it is not known, never "off".
        return {"ok": False, "code": "no_safe_folder", "running": False, "message": MSG_NO_SAFE_FOLDER}
    st = _read_json(_status_file())
    pid = st.get("pid")
    if isinstance(pid, int) and _alive(pid):
        return {"ok": True, "running": True, "interval": st.get("interval"),
                "message": f"Tor identity rotation is on. You get a new identity every {st.get('interval')} seconds."}
    return {"ok": True, "running": False, "message": "Tor identity rotation is off."}


def rotation_start(every_seconds) -> dict:
    try:
        interval = int(float(every_seconds))
    except (TypeError, ValueError):
        interval = TOR_NEWNYM_FLOOR
    note = ""
    if interval < TOR_NEWNYM_FLOOR:
        note = (f" Tor only gives a genuinely new identity about every {TOR_NEWNYM_FLOOR} seconds, "
                f"so I set it to {TOR_NEWNYM_FLOOR}.")
        interval = TOR_NEWNYM_FLOOR

    if not _state_dir():
        # Without notes the worker could not be found again to stop it, so it is not started.
        _log("no_safe_folder", "rotation start: no folder for the notes passes the check; tried "
             + ", ".join(_state_dir_candidates()))
        return {"ok": False, "code": "no_safe_folder", "message": MSG_NO_SAFE_FOLDER_START}

    st = rotation_status()
    if st.get("running"):
        return {"ok": False, "running": True, "interval": st.get("interval"),
                "message": f"Identity rotation is already on (every {st.get('interval')} seconds). "
                "Stop it first if you want a different speed."}

    log_fd = -1
    try:
        # The worker's own output: opened without following a link, and cut to its last part.
        log_fd = _open_rotate_log()
        proc = subprocess.Popen(
            [sys.executable, os.path.abspath(__file__), "_worker", "--interval", str(interval)],
            stdout=log_fd, stderr=log_fd, stdin=subprocess.DEVNULL,
            start_new_session=True, close_fds=True)
    except (OSError, ValueError) as exc:
        _log("rotation_not_started", f"rotation spawn failed: {exc!r}")
        return {"ok": False, "code": "rotation_not_started", "message": MSG_NOT_STARTED}
    finally:
        if log_fd >= 0:
            try:
                os.close(log_fd)  # the worker keeps its own copy of the fd
            except OSError:
                pass

    # Wait briefly for the worker to claim the pidfile.
    for _ in range(20):
        time.sleep(0.1)
        if _read_json(_pid_file()).get("pid"):
            break
    _write_json_private(_status_file(),
                        {"running": True, "interval": interval, "pid": proc.pid,
                         "started": time.strftime("%Y-%m-%dT%H:%M:%S")})
    return {"ok": True, "interval": interval,
            "message": f"On it. Your Tor identity now changes every {interval} seconds. "
            "Say \"stop changing my identity\" to turn it off." + note}


def rotation_stop() -> dict:
    if not _state_dir():
        # No safe folder, so no notes to find the worker by: "stopped" is not claimed.
        _log("no_safe_folder", "rotation stop: no folder for the notes passes the check; tried "
             + ", ".join(_state_dir_candidates()))
        return {"ok": False, "code": "no_safe_folder", "message": MSG_NO_SAFE_FOLDER}
    st = _read_json(_status_file())
    pid = st.get("pid") or _read_json(_pid_file()).get("pid")
    stopped = False

    def _signal(target_pid: int, sig: int) -> None:
        try:
            os.killpg(os.getpgid(target_pid), sig)
        except OSError:
            try:
                os.kill(target_pid, sig)
            except OSError as exc:
                _log("rotation_not_stopped", f"rotation stop ({sig}) error: {exc!r}")

    if isinstance(pid, int) and _alive(pid):
        # A worker can be mid-request when asked to stop, so wait, then force it if it has not gone.
        _signal(pid, signal.SIGTERM)
        for _ in range(50):          # up to ~5s for a graceful stop
            time.sleep(0.1)
            if not _alive(pid):
                stopped = True
                break
        if not stopped:
            _signal(pid, signal.SIGKILL)
            for _ in range(20):      # up to ~2s for the forced stop
                time.sleep(0.1)
                if not _alive(pid):
                    stopped = True
                    break
    for p in (_pid_file(), _status_file()):
        try:
            os.remove(p)
        except OSError:
            pass
    if isinstance(pid, int) and not stopped and _alive(pid):
        return {"ok": False, "message": "Tried to stop identity rotation but it is still winding down. Try again in a moment."}
    return {"ok": True, "message": "Stopped. Your Tor identity is no longer changing on a timer."}


def _worker(interval: int) -> int:
    """Detached loop: claim the pidfile, change identity every `interval` seconds until told to stop."""
    global _repeats
    interval = max(TOR_NEWNYM_FLOOR, int(interval))
    try:
        _write_json_private(_pid_file(), {"pid": os.getpid(), "interval": interval})
    except OSError as exc:
        # The worker ends, as it did before; what went wrong goes to the root-only log, not into
        # the worker's output file in the home folder.
        _log("rotation_stopped", f"worker could not claim the pidfile: {exc!r}")
        return 1
    _repeats = {}                    # from here on a detail that repeats is written once an hour

    running = {"on": True}

    def _handle(_signum, _frame):
        running["on"] = False

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)

    try:
        while running["on"]:
            res = new_identity(check_ip=False)
            if not res.get("ok"):
                _log("rotation_cycle_failed", "rotation: identity change did not succeed this cycle")
            _trim_rotate_log()       # the worker's output file never grows past its limit
            # Sleep in short slices so a stop signal is acted on quickly.
            waited = 0.0
            while running["on"] and waited < interval:
                time.sleep(0.5)
                waited += 0.5
    except Exception as exc:
        # An error nobody expected ends the worker, as before. Its text goes to the root-only log,
        # not as a printed error into the worker's output file in the home folder.
        _log("rotation_stopped", f"worker ended by an error: {type(exc).__name__}: {exc}")
        return 1
    finally:
        _tell_repeats("before the worker ended")
        _repeats = None
        try:
            os.remove(_pid_file())
        except OSError:
            pass
    return 0


# --------------------------------------------------------------------------- CLI / tool entry

def run_action(action: str, every_seconds=None) -> dict:
    """Single entry the AI tool layer calls: 'new' | 'start' | 'stop' | 'status'."""
    act = (action or "new").strip().lower()
    if act in ("new", "new_identity", "once", "change"):
        return new_identity()
    if act in ("start", "rotate", "on"):
        return rotation_start(every_seconds if every_seconds is not None else TOR_NEWNYM_FLOOR)
    if act in ("stop", "off"):
        return rotation_stop()
    if act in ("status", "state"):
        return rotation_status()
    return {"ok": False, "message": "Unknown identity command."}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # The worker's own start line is taken before the help is built, so that neither the help
    # nor a "choose from" line names it.
    if argv[:1] == ["_worker"]:
        wk = argparse.ArgumentParser(prog="spectranox-tor-identity", add_help=False)
        wk.add_argument("--interval", type=int, default=TOR_NEWNYM_FLOOR)
        return _worker(wk.parse_args(argv[1:]).interval)
    ap = argparse.ArgumentParser(prog="spectranox-tor-identity", description="Tor identity engine.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("once", help="change the Tor identity now")
    sp = sub.add_parser("start", help="rotate the Tor identity on a timer")
    sp.add_argument("--interval", type=int, default=TOR_NEWNYM_FLOOR, metavar="SECONDS",
                    help="how many seconds between two changes (10 at least)")
    sub.add_parser("stop", help="stop rotating")
    sub.add_parser("status", help="is rotation on?")
    args = ap.parse_args(argv)

    if args.cmd == "once":
        res = new_identity()
    elif args.cmd == "start":
        res = rotation_start(args.interval)
    elif args.cmd == "stop":
        res = rotation_stop()
    else:
        res = rotation_status()
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
