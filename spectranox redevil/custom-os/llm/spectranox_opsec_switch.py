#!/usr/bin/env python3
"""Spectranox Security OS — OPSEC one-switch (standalone, standard library only).

One toggle that puts the whole machine behind an anonymising tunnel and keeps it there safely:

    spectranox opsec on            # cover me (Tor by default)
    spectranox opsec on --via vpn  # lock to the VPN that is already connected
    spectranox opsec off           # expose me again (restore normal networking)
    spectranox opsec status        # am I covered or exposed?

What "covered" means here, and why it is safe:

  * Kill-switch FIRST.   Before any tunnel is touched, the machine is sealed: every packet out is
                         dropped except loopback and already-open connections, and IPv6 is blocked
                         outright. So if anything below fails — the tunnel never comes up, a check
                         does not pass, the tunnel later drops — nothing leaks. We fail CLOSED, never
                         open. The only way back to normal networking is an explicit `off`.
  * New hardware name.   The network card's MAC address is randomised (and the real one saved), so the
                         local network does not see the same card twice.
  * One way out.         All traffic is forced through the tunnel. For Tor that is a transparent proxy
                         (TCP through Tor, DNS through Tor's own resolver); for a VPN it is the VPN
                         interface only; nothing else may leave.
  * No DNS leak.         Name look-ups are pinned to the tunnel's resolver, and it is proven that a
                         look-up cannot get out any other way.
  * Verified, then told. Only after the tunnel is up AND every leak check passes do we say "covered".
                         If a check fails the machine stays sealed and we say so plainly. "Locked" is
                         said only while the firewall is seen to be closed.
  * A restart turns it   The firewall rules do not outlive a restart, so the "on" marker is kept in /run,
    off, and says so.    which is empty after every start. After a restart the computer is "exposed", and
                         the next `status` or `off` by root puts back what the restart left behind (the
                         name look-up settings, the Tor settings, the card address).
  * One file for other   /run/spectranox/opsec-indicator.json, readable by every user:
    programs.            {"state": "covered" | "locked" | "exposed", "mode": text, "checked": seconds}.
                         Missing or unreadable means "exposed"; older than ten minutes while covered or
                         locked means "not checked lately". `status` without root rights reads this file.
  * Kept fresh.          While the switch is on, the system itself runs the same check as `status`
                         every four minutes, as root, and so renews that file. `off` stops that; a
                         restart ends it by itself. When it cannot be started, `on` says so.

User-facing text is plain and never contains a path, an address of ours, or an error dump; the detail
of any failure goes only to the root-only detail log of the OS, through the guard's detail_log
(docs/ERROR-MESSAGES.md), and to no file in anybody's home folder. Author: Manoj Koravangi.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import random
import re
import shutil
import socket
import stat
import subprocess
import sys
import time


def _load_guard():
    """The guard library, which keeps the root-only detail log. None when it cannot be loaded:
    the switch then works as before and the details of a fault are dropped, without a word."""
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

# Transparent-Tor ports. These are the long-standing transparent-proxy defaults (kalitorify / Tails
# use the same), so a Tor built with these ports needs no extra coordination with the rest of the OS.
TOR_TRANS_PORT = 9040
TOR_DNS_PORT = 5353
TOR_SOCKS_PORT = 9050
TOR_VIRTUAL_NET = "10.192.0.0/10"
# Tor runs under this account on Debian/Kali; its traffic must be allowed out or Tor itself cannot work.
TOR_USER_CANDIDATES = ("debian-tor", "tor")
# A public DNS server we deliberately try to reach directly: the attempt MUST be blocked when covered.
LEAK_PROBE_DNS = "8.8.8.8"
# A public address we deliberately try to reach directly (not through the tunnel): MUST be blocked.
LEAK_PROBE_IP = "1.1.1.1"
# The same, for the newer kind of internet address (IPv6), which the switch blocks completely.
LEAK_PROBE_IP6 = "2606:4700:4700::1111"
# Something that is neither a name look-up nor a web connection: it MUST be refused by the firewall.
LEAK_PROBE_PORT = 33434
# An address that is kept for examples in documents (TEST-NET-1): no computer on the internet has
# it, so nothing can answer from there directly. Under Tor a connection or a name look-up sent to
# it is still answered, by Tor on this computer, and that proves that Tor catches such traffic.
PROBE_NOWHERE_IP = "192.0.2.1"
# Tor's own page that says whether a request reached it through Tor.
TOR_CHECK_URL = "https://check.torproject.org/api/ip"
# How often Tor is asked for its way out after it was started, before "not covered" is said.
TOR_READY_TRIES = 3

_TORRC_DROPIN = "/etc/tor/torrc.d/spectranox-opsec.conf"
_TORRC_DROPIN_LINE = "%include /etc/tor/torrc.d\n"
_TORRC_MAIN = "/etc/tor/torrc"
_RESOLV_CONF = "/etc/resolv.conf"
# The first words of the name look-up settings the switch writes: how they are known again.
_RESOLV_MARK = "# Spectranox OPSEC"
_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id"
# The file for other programs is "not checked lately" when it says covered or locked and is older.
INDICATOR_MAX_AGE = 600
# While the switch is on, the system runs the check of `status` again and again, as root, so that
# the file stays newer than that. The name of that regular check, and how often it runs (seconds).
CHECK_UNIT = "spectranox-opsec-check"
CHECK_EVERY = 240
# One run of the check is ended when it takes longer than this (seconds), so that the next can start.
CHECK_MAX_RUN = 180


# --------------------------------------------------------------------------- state (private)

# Root's second choice when the folder in root's home cannot be used. /run can be written by root
# alone. The folder above it is shared with other parts of the OS and stays as it is (it holds the
# indicator file every user may read), so the private notes get a folder of their own inside it.
_ROOT_FALLBACK_DIR = "/run/spectranox/state"

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
# How many links may be followed on the way to the folder of notes before it is refused.
_MAX_LINKS_ABOVE = 40

# Said when no folder passes the check. The switch then keeps no notes at all: it never writes
# into a folder that another user could have prepared.
MSG_NO_SAFE_FOLDER_ON = ("OPSEC was not turned on, because this computer has no safe place to keep "
                         "its notes about it. Nothing was changed. Restart the computer and try again. "
                         "If it stays like this, contact support.")
MSG_NO_SAFE_FOLDER = ("Could not tell whether OPSEC is on, because its notes cannot be read safely "
                      "on this computer. Restart the computer and try again. If it stays like this, "
                      "contact support.")

# ---- every sentence the switch shows (docs/ERROR-MESSAGES.md: plain everyday words) ----------------
# The words COVERED, EXPOSED and LOCKED and the name OPSEC stay as they are.
CMD_ON = "sudo spectranox opsec on"
CMD_OFF = "sudo spectranox opsec off"
CMD_STATUS = "sudo spectranox opsec status"
MSG_EXPOSED = "You are EXPOSED. OPSEC is off, so the internet sees your real address."
MSG_EXPOSED_AFTER_RESTART = ("You are EXPOSED. OPSEC was on before this computer was restarted, and a restart "
                             "turns it off. What it had changed was put back just now.")
MSG_EXPOSED_RESTART_LEFT = ("You are EXPOSED. OPSEC was on before this computer was restarted, and a restart "
                            "turns it off. Websites may not open until what it left behind is put back. "
                            f'To do that, type "{CMD_OFF}".')
MSG_NOT_CLOSED = ("You are EXPOSED. OPSEC was turned on, but the firewall is not closed, so nothing keeps your "
                  "traffic inside. Another program may have changed the firewall. Turn OPSEC off and then on "
                  f'again: type "{CMD_OFF}" first.')
MSG_NOTES_ELSEWHERE = ("OPSEC is on, but the notes about it are not where this command looks for them. "
                       "Type the command in the same way as when OPSEC was turned on. Usually that is "
                       f'"{CMD_OFF}".')
MSG_ALREADY_ON = "OPSEC is already on. Turn it off first if you want to be covered in another way."
MSG_ALREADY_OFF = "OPSEC is already off. The internet is used directly."
MSG_OFF_AFTER_RESTART = ("OPSEC was already off, because this computer was restarted since it was turned on. "
                         "What it had left behind was put back.")
MSG_OFF_DONE = ("Done. OPSEC is off. Your network card address, the name look-ups and the firewall are back as "
                "they were, and the internet is used directly again.")
MSG_OFF_FIREWALL_CLOSED = ("OPSEC is off, but the firewall could not be opened again, so this computer cannot reach "
                           "the internet yet. Restart the computer: after a restart the firewall is open again.")
MSG_NEEDS_ADMIN_ON = f'Turning OPSEC on needs administrator rights. Type "{CMD_ON}".'
MSG_NEEDS_ADMIN_OFF = f'Turning OPSEC off needs administrator rights. Type "{CMD_OFF}".'
MSG_NO_FIREWALL_TOOL = ("OPSEC was not turned on, because the firewall program is missing on this computer. "
                        "Nothing was changed.")
MSG_BAD_MODE = "Choose what to go through: tor, vpn or proxychains."
MSG_BAD_COMMAND = "That is not something OPSEC can do. Use on, off or status."
MSG_NOT_KEPT_FRESH = ('The regular check could not be started on this computer, so the light in the top bar '
                      f'may show "not checked lately" until you type "{CMD_STATUS}".')
_LOCKED_TAIL = (f' For a new check, type "{CMD_STATUS}". To use the internet directly again, '
                f'type "{CMD_OFF}".')
_NOT_UP_TAIL = (" You are LOCKED, not covered: the firewall is closed, so nothing goes out to the internet. "
                f'To use the internet directly again, type "{CMD_OFF}".')

# Why Tor, the VPN or the proxy could not be used. The transports answer with one of these short
# notes (they go to the detail log as they are); the person reads the sentence beside it.
WHY_TOR_MISSING = "tor binary not installed"
WHY_TOR_ACCOUNT = "tor service account not found"
WHY_TOR_SETTINGS = "torrc drop-in write failed"
WHY_TOR_SLOW = "tor did not bootstrap in time"
WHY_VPN_NONE = "no vpn interface is up"
WHY_VPN_BAD_SERVER = "bad --vpn-server (want ip:port)"
WHY_VPN_SERVER_UNKNOWN = "vpn server endpoint unknown (pass --vpn-server ip:port)"
WHY_PROXY_SETTINGS = "proxychains conf write failed"
_WHY_WORDS = {
    WHY_TOR_MISSING: 'Tor is not installed on this computer. Install it with "sudo apt install tor".',
    WHY_TOR_ACCOUNT: "Tor is not installed completely on this computer. Install it again with "
                     '"sudo apt install --reinstall tor".',
    WHY_TOR_SETTINGS: "The settings for Tor could not be saved on this computer.",
    WHY_TOR_SLOW: "Tor did not connect in time. The network here may be slow, or it may not let Tor through.",
    WHY_VPN_NONE: "No VPN is connected. Connect your VPN first, then turn OPSEC off and on again.",
    WHY_VPN_BAD_SERVER: "The VPN server was not written in the right form. After --vpn-server write the "
                        "server's address, a colon and its port number.",
    WHY_VPN_SERVER_UNKNOWN: "The address of your VPN server could not be found. Add --vpn-server, then "
                            "the server's address, a colon and its port number.",
    WHY_PROXY_SETTINGS: "The settings for the proxy could not be saved on this computer.",
}

# What each check means, for the list under the answer. {name} is Tor, your VPN or the proxy.
CHECK_LABELS = {
    "killswitch": "the firewall is closed to everything else",
    "tunnel_up": "{name} is connected",
    "tunnel_reachable": "the internet can be reached through {name}",
    "through_tunnel": "ordinary programs go out through {name}",
    "ip_changed": "the internet sees another address than your real one",
    "names_resolve": "names of websites are looked up through {name}",
    "dns_direct_blocked": "no name look-up goes out directly",
    "direct_blocked": "nothing else goes out directly",
}
# Why "covered" is not said, by the first check that did not pass (in this order).
_REASONS = (
    ("tunnel_up", "{name} is not connected"),
    ("tunnel_reachable", "the internet cannot be reached through {name} right now"),
    ("names_resolve", "names of websites cannot be looked up through {name} right now"),
    ("direct_blocked", "a check could not confirm that nothing goes out directly"),
    ("dns_direct_blocked", "a check could not confirm that no name look-up goes out directly"),
    ("through_tunnel", "a check could not confirm that ordinary programs go out through {name}"),
)


def check_label(key: str, mode: str | None) -> str:
    """The words for one check in the list under the answer."""
    return CHECK_LABELS.get(key, key).format(name=_mode_name(mode or "tor"))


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
    """The private folder for the switch's notes, or "" when no folder passes the check
    (_safe_dir). There is no fall-back to a fixed folder under /tmp any more."""
    for cand in _state_dir_candidates():
        if _safe_dir(cand):
            return cand
    return ""


def _state_path(name: str) -> str:
    """The path of one note, or "" when there is no safe folder (opening "" fails, nothing is written)."""
    base = _state_dir()
    return os.path.join(base, name) if base else ""


def _log(code: str, detail: str = "") -> None:
    """The detail of a fault: to the root-only detail log, through the guard, and nowhere else.
    Nothing is written into the folder of notes, which is in the home folder of whoever runs the
    switch. Without the guard, or when the guard cannot keep the line, it is dropped silently."""
    try:
        guard.detail_log("opsec", code, detail)
    except Exception:
        pass


def _write_private(path: str, text: str, mode: int = 0o600) -> None:
    """Write one of our own files with the given rights, without following a link under its name:
    whatever has that name is taken away first (a link itself, never what it points to) and the
    file is made new. Raises OSError (also when there is no safe folder and *path* is "")."""
    if not path:
        raise OSError("no safe folder for the notes")
    try:
        os.unlink(path)
    except OSError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _CLOEXEC, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        try:
            os.fchmod(fh.fileno(), mode)
        except (OSError, AttributeError):
            pass
        fh.write(text)


def _state_file() -> str:
    return _state_path("opsec.json")


# The switch runs as root, but the desktop panel runs as the user; /run is root-writable and
# world-readable, so the panel can poll this one small file cheaply for the exposed/covered light.
_INDICATOR_PATH = "/run/spectranox/opsec-indicator.json"


# The three words other programs read in that file, for the three words a person reads.
_STATE_WORDS = {"COVERED": "covered", "LOCKED (NOT COVERED)": "locked", "EXPOSED": "exposed"}


def _write_indicator(indicator: str, mode: str | None) -> None:
    """The file other programs read (agreed form): {"state": "covered" | "locked" | "exposed",
    "mode": text, "checked": seconds since 1970}. Anything that is not known is written as
    "exposed": the file never says more than was found."""
    try:
        os.makedirs(os.path.dirname(_INDICATOR_PATH), exist_ok=True)
        tmp = _INDICATOR_PATH + ".tmp"
        _write_private(tmp, json.dumps({"state": _STATE_WORDS.get(indicator, "exposed"),
                                        "mode": str(mode or ""), "checked": int(time.time())}), 0o644)
        os.replace(tmp, _INDICATOR_PATH)
    except OSError as exc:
        _log("indicator_not_written", f"indicator write: {exc!r}")


def read_indicator(now: float | None = None) -> dict:
    """What the file for other programs says, for a caller that may not read root's notes.
    A missing or unreadable file, or one that says anything else, means "exposed". "fresh" is
    False when the file says covered or locked and was written more than ten minutes ago."""
    data = _read_json(_INDICATOR_PATH)
    state = data.get("state")
    if state not in ("covered", "locked"):
        return {"state": "exposed", "mode": "", "checked": 0, "age": 0, "fresh": True}
    checked = data.get("checked")
    if isinstance(checked, bool) or not isinstance(checked, (int, float)):
        checked = 0
    age = (time.time() if now is None else now) - checked
    mode = data.get("mode") if isinstance(data.get("mode"), str) else ""
    return {"state": state, "mode": mode, "checked": int(checked), "age": age,
            "fresh": -60 <= age <= INDICATOR_MAX_AGE}


# ---- the "on" marker. It is in /run, which is empty after every start of the computer: a restart
# takes the firewall rules away, so after a restart the switch is off, whatever the notes say.

def _on_marker() -> str:
    return os.path.join(_ROOT_FALLBACK_DIR, "opsec-on")


def _boot_id() -> str:
    """A text that is new at every start of the computer, or "" when it cannot be read."""
    try:
        with open(_BOOT_ID_PATH, encoding="ascii") as fh:
            return fh.read().strip()
    except (OSError, ValueError):
        return ""


def _mark_on() -> None:
    try:
        if not _safe_dir(_ROOT_FALLBACK_DIR):
            raise OSError("the folder for the marker did not pass the check")
        _write_private(_on_marker(), time.strftime("%Y-%m-%dT%H:%M:%S") + "\n", 0o600)
    except OSError as exc:
        _log("on_marker_not_written", f"on marker: {exc!r}")


def _unmark_on() -> None:
    try:
        os.unlink(_on_marker())
    except OSError:
        pass


def _on_since_this_start(st: dict) -> bool:
    """True when the switch was turned on since the computer was last started: the marker is
    there, or (when the marker could not be written, or its folder was emptied) the notes were
    written during this very start."""
    if os.path.lexists(_on_marker()):
        return True
    boot = _boot_id()
    return bool(boot) and boot == st.get("boot_id")


def _write_json_private(path: str, obj: dict) -> None:
    if not path:
        raise OSError("no safe folder for the notes")
    tmp = path + ".tmp"
    _write_private(tmp, json.dumps(obj), 0o600)
    os.replace(tmp, path)


def _read_json(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# --------------------------------------------------------------------------- progress (never looks stuck)

def _progress(pct: int, note: str) -> None:
    """A one-line percentage so a waiting terminal never looks frozen (owner rule, 2026-12-24)."""
    pct = max(0, min(100, int(pct)))
    try:
        sys.stderr.write(f"\r  OPSEC  [{pct:3d}%] {note:<46.46}")
        if pct >= 100:
            sys.stderr.write("\n")
        sys.stderr.flush()
    except OSError:
        pass


# --------------------------------------------------------------------------- command plumbing

class _Plan:
    """Collects the exact shell commands a run would make. In dry-run we print the plan and run nothing;
    live, we run each command and record it so a real boot can be compared against the printed plan."""

    def __init__(self, dry_run: bool):
        self.dry_run = dry_run
        self.steps: list[list[str]] = []
        # What a step found out and `off` or a later check needs again (kept in the notes).
        self.facts: dict = {}

    def run(self, cmd: list[str], timeout: float = 20.0, check: bool = False,
            input_text: str | None = None) -> subprocess.CompletedProcess:
        self.steps.append(list(cmd))
        if self.dry_run:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        try:
            cp = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                check=False, input=input_text)
        except (OSError, subprocess.SubprocessError) as exc:
            _log("command_not_run", f"cmd error {cmd!r}: {exc!r}")
            return subprocess.CompletedProcess(cmd, 126, "", "")
        if check and cp.returncode != 0:
            _log("command_failed", f"cmd rc={cp.returncode} {cmd!r}: {(cp.stderr or '').strip()[:200]}")
        return cp


def _run(cmd: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        _log("probe_not_run", f"probe error {cmd!r}: {exc!r}")
        return subprocess.CompletedProcess(cmd, 126, "", "")


def _have(binary: str) -> bool:
    return shutil.which(binary) is not None


def _is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:        # non-POSIX (e.g. a Windows dev box): treated as not root
        return False


# --------------------------------------------------------------------------- network facts

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _default_iface() -> str:
    """The interface carrying the default route (the one that would leak), or "" if none."""
    out = _run(["ip", "-o", "route", "get", "1.1.1.1"], timeout=5)
    m = re.search(r"\bdev\s+(\S+)", out.stdout or "")
    if m:
        return m.group(1)
    out = _run(["ip", "-o", "route", "show", "default"], timeout=5)
    m = re.search(r"\bdev\s+(\S+)", out.stdout or "")
    return m.group(1) if m else ""


def _iface_mac(iface: str) -> str:
    out = _run(["ip", "-o", "link", "show", "dev", iface], timeout=5)
    m = re.search(r"link/\w+\s+([0-9a-fA-F:]{17})", out.stdout or "")
    return (m.group(1).lower() if m else "")


def _tor_uid() -> int | None:
    for name in TOR_USER_CANDIDATES:
        try:
            import pwd
            return pwd.getpwnam(name).pw_uid
        except (KeyError, ImportError):
            continue
    return None


def _tor_bootstrapped(socks_port: int = TOR_SOCKS_PORT, timeout: float = 2.0) -> bool:
    """True when something is accepting connections on Tor's SOCKS port (Tor is up)."""
    try:
        with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout):
            return True
    except OSError:
        return False


def _public_ip_direct(timeout: float = 6.0) -> str:
    """Our public IP as the open internet sees it right now (before we seal). Best effort."""
    if not _have("curl"):
        return ""
    out = _run(["curl", "-s", "-m", str(int(timeout)), "https://api.ipify.org"], timeout=timeout + 2)
    ip = (out.stdout or "").strip()
    return ip if _IPV4_RE.match(ip) else ""


def _tor_exit_ip(timeout: float = 15.0) -> str:
    """The Tor exit IP via the SOCKS port. Reuses the Tor-identity engine when present."""
    try:
        import spectranox_tor_identity as _tor
        ip = _tor.exit_ip(timeout=timeout)
        if ip:
            return ip
    except Exception:             # the sibling module is optional; fall back to our own curl
        pass
    if not _have("curl"):
        return ""
    out = _run(["curl", "-s", "-m", str(int(timeout)), "--socks5-hostname",
                f"127.0.0.1:{TOR_SOCKS_PORT}", "https://api.ipify.org"], timeout=timeout + 3)
    ip = (out.stdout or "").strip()
    return ip if _IPV4_RE.match(ip) else ""


def _random_mac() -> str:
    """A random, locally-administered, unicast MAC (second nibble in {2,6,a,e})."""
    first = random.randint(0, 255) & 0b11111110 | 0b00000010
    rest = [random.randint(0, 255) for _ in range(5)]
    return ":".join(f"{b:02x}" for b in [first] + rest)


# --------------------------------------------------------------------------- firewall: snapshot & kill-switch

def _snapshot_firewall(plan: _Plan) -> dict:
    """Save the current rules so `off` restores them exactly. Returns what was saved (for state)."""
    saved = {}
    for tool, key in (("iptables-save", "v4"), ("ip6tables-save", "v6")):
        if plan.dry_run:
            plan.steps.append([tool, ">", f"saved-rules.{key}"])
            continue
        if not _have(tool):
            continue
        out = _run([tool], timeout=10)
        if out.returncode == 0:
            path = _state_path(f"opsec-rules.{key}")
            try:
                _write_private(path, out.stdout, 0o600)
                saved[key] = path
            except OSError as exc:
                _log("rules_not_saved", f"snapshot write {key}: {exc!r}")
    return saved


def _arm_killswitch(plan: _Plan) -> None:
    """Seal the machine BEFORE any tunnel work: drop everything out but loopback and open flows; block
    all IPv6. After this returns, no new packet can leave by any un-tunnelled path."""
    ipt = "iptables"
    # IPv4: default-deny, then the few safe exceptions.
    plan.run([ipt, "-P", "OUTPUT", "DROP"], check=True)
    plan.run([ipt, "-P", "INPUT", "DROP"], check=True)
    plan.run([ipt, "-P", "FORWARD", "DROP"], check=True)
    plan.run([ipt, "-F"], check=True)
    plan.run([ipt, "-t", "nat", "-F"], check=True)
    plan.run([ipt, "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])
    plan.run([ipt, "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])
    plan.run([ipt, "-A", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    plan.run([ipt, "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    # DHCP is link-local to the LAN router (not an internet path), so allow it or the lease cannot be
    # renewed once we are sealed — which would drop the connection for no gain. This leaks nothing out.
    plan.run([ipt, "-A", "OUTPUT", "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"])
    plan.run([ipt, "-A", "INPUT", "-p", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT"])
    # IPv6: Tor transparent proxying does not cover IPv6, so the only safe thing is to block it entirely.
    if _have("ip6tables") or plan.dry_run:
        for chain in ("OUTPUT", "INPUT", "FORWARD"):
            plan.run(["ip6tables", "-P", chain, "DROP"], check=True)
        plan.run(["ip6tables", "-F"], check=True)
        plan.run(["ip6tables", "-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"])
        plan.run(["ip6tables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"])


def _killswitch_armed() -> bool:
    """Read the live policy: OUTPUT must be DROP for the kill-switch to be real."""
    out = _run(["iptables", "-S", "OUTPUT"], timeout=6)
    first = (out.stdout or "").splitlines()[:1]
    return bool(first) and first[0].strip() == "-P OUTPUT DROP"


# --------------------------------------------------------------------------- the regular check
#
# The file for other programs counts as "not checked lately" after ten minutes, and only root can
# check. So while the switch is on, the system is asked to run the very same check as
# `sudo spectranox opsec status` every four minutes. It is a timer that exists only in memory: a
# restart ends it by itself, and nothing has to be tidied up for it afterwards. The check it runs
# is status() itself, so whatever a check by hand would say (covered, locked, exposed) is what the
# file says; a check that does not run at all leaves the file to grow old ("not checked lately").

def _switch_file() -> str:
    return os.path.abspath(__file__)


def _switch_file_is_roots() -> bool:
    """True when this very file, and every folder above it, can be changed by root alone. The
    regular check runs this file as root again and again; a file somebody else could change is
    never handed to it."""
    try:
        path = _switch_file()
        st = os.lstat(path)
        return (stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
                and _above_is_safe(path, 0))
    except OSError:
        return False


def _check_timer_command(state_dir: str) -> list[str]:
    """The one command that starts the regular check. A fixed list of arguments, no shell: the
    check of `status`, as root, every CHECK_EVERY seconds, looking at the same notes as `on`."""
    return ["systemd-run", "--quiet", f"--unit={CHECK_UNIT}",
            f"--on-active={CHECK_EVERY}s", f"--on-unit-active={CHECK_EVERY}s",
            "--timer-property=AccuracySec=15s",
            f"--property=RuntimeMaxSec={CHECK_MAX_RUN}s",
            f"--setenv=SPECTRANOX_STATE_DIR={state_dir}",
            sys.executable or "/usr/bin/python3", _switch_file(), "status"]


def _stop_check_timer(plan: _Plan) -> None:
    """End the regular check (and a run of it that is going on right now). Nothing happens when
    there is none."""
    if not _have("systemctl") and not plan.dry_run:
        return
    units = [CHECK_UNIT + ".timer", CHECK_UNIT + ".service"]
    plan.run(["systemctl", "stop"] + units, timeout=30)
    plan.run(["systemctl", "reset-failed"] + units, timeout=10)


def _start_check_timer(plan: _Plan) -> bool:
    """Start the regular check. True when the system took it. False (with the reason in the
    detail log) when it cannot be started here; the switch works without it all the same."""
    if plan.dry_run:
        _stop_check_timer(plan)
        plan.steps.append(_check_timer_command("<folder of the notes>"))
        return True
    if not _have("systemd-run"):
        _log("check_timer_not_started", "systemd-run is not on this computer")
        return False
    if not _switch_file_is_roots():
        _log("check_timer_not_started", "the switch's own file could be changed by somebody other than root")
        return False
    _stop_check_timer(plan)           # one left over under the same name would stop the new one
    done = plan.run(_check_timer_command(_state_dir()), timeout=30, check=True)
    if done.returncode != 0:
        _log("check_timer_not_started", f"systemd-run ended with {done.returncode}")
        return False
    return True


# --------------------------------------------------------------------------- transports

def _tor_transport_up(plan: _Plan) -> tuple[bool, str]:
    """Bring up transparent Tor and route all traffic through it. Returns (ok, detail)."""
    if not _have("tor") and not plan.dry_run:
        return False, WHY_TOR_MISSING
    uid = _tor_uid()
    if uid is None:
        if not plan.dry_run:
            return False, WHY_TOR_ACCOUNT
        uid = 0                    # placeholder for the printed plan only (real run reads the real uid)

    # Write a torrc drop-in with the transparent-proxy ports, then (re)start Tor and wait for it.
    conf = (
        "# Spectranox OPSEC one-switch — transparent proxy. Removed again by `opsec off`.\n"
        f"VirtualAddrNetworkIPv4 {TOR_VIRTUAL_NET}\n"
        "AutomapHostsOnResolve 1\n"
        f"TransPort 127.0.0.1:{TOR_TRANS_PORT}\n"
        f"DNSPort 127.0.0.1:{TOR_DNS_PORT}\n"
        f"SocksPort 127.0.0.1:{TOR_SOCKS_PORT}\n"
    )
    if plan.dry_run:
        plan.steps.append(["write", _TORRC_DROPIN])
    else:
        try:
            os.makedirs(os.path.dirname(_TORRC_DROPIN), exist_ok=True)
            with open(_TORRC_DROPIN, "w", encoding="utf-8") as fh:
                fh.write(conf)
            # Make sure the main torrc actually includes the drop-in directory. When the line had
            # to be added, that is noted, so that `off` takes exactly that line out again.
            if _ensure_torrc_include():
                plan.facts["torrc_include_added"] = True
        except OSError as exc:
            _log("tor_settings_not_written", f"torrc drop-in write failed: {exc!r}")
            return False, WHY_TOR_SETTINGS

    if _have("systemctl"):
        plan.run(["systemctl", "restart", "tor@default.service"], timeout=30)
    else:
        plan.run(["service", "tor", "restart"], timeout=30)

    # Allow Tor's own account out (so Tor can reach the network), then force everyone else into Tor.
    ipt = "iptables"
    plan.run([ipt, "-A", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", "ACCEPT"])
    # nat OUTPUT: Tor's own traffic passes untouched; every name look-up -> DNSPort; other traffic
    # that stays on this computer passes untouched; all other TCP -> TransPort.
    # The look-up rule MUST stand before the rule for traffic that stays on this computer: the
    # system's own settings send every look-up to 127.0.0.1 port 53 (_pin_dns_tor), where nothing
    # listens. With the rules the other way round that look-up was let through untouched and no
    # name could be looked up at all. In this order it is handed to Tor like every other look-up.
    plan.run([ipt, "-t", "nat", "-A", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", "RETURN"])
    plan.run([ipt, "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53",
              "-j", "REDIRECT", "--to-ports", str(TOR_DNS_PORT)])
    plan.run([ipt, "-t", "nat", "-A", "OUTPUT", "-o", "lo", "-j", "RETURN"])
    plan.run([ipt, "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "--syn",
              "-j", "REDIRECT", "--to-ports", str(TOR_TRANS_PORT)])
    # Note: only DNS (udp 53) is redirected above. All other UDP (QUIC, NTP, ...) deliberately falls
    # through the nat table and is then dropped by the filter OUTPUT policy — it must NOT go to Tor.
    # filter OUTPUT: let the redirected traffic reach the local Tor ports; everything else is already DROP.
    plan.run([ipt, "-A", "OUTPUT", "-d", "127.0.0.1", "-p", "tcp", "--dport", str(TOR_TRANS_PORT), "-j", "ACCEPT"])
    plan.run([ipt, "-A", "OUTPUT", "-d", "127.0.0.1", "-p", "udp", "--dport", str(TOR_DNS_PORT), "-j", "ACCEPT"])

    if plan.dry_run:
        return True, "dry-run"

    # Wait for Tor to accept SOCKS connections (bootstrapped), showing progress.
    for i in range(40):           # up to ~20s
        if _tor_bootstrapped():
            return True, ""
        _progress(45 + i, "waiting for Tor to connect")
        time.sleep(0.5)
    return False, WHY_TOR_SLOW


def _torrc_includes_dropins(body: str) -> bool:
    """True when a line that is in force (not one behind a #) makes Tor read the folder the
    switch writes its settings into."""
    for line in body.splitlines():
        line = line.strip()
        if line.lower().startswith("%include") and "/etc/tor/torrc.d" in line:
            return True
    return False


def _ensure_torrc_include() -> bool:
    """Make Tor read the folder with the switch's settings. True when a line had to be added
    to Tor's main settings file for that (`off` takes it out again)."""
    try:
        with open(_TORRC_MAIN, encoding="utf-8") as fh:
            body = fh.read()
    except OSError:
        return False
    if _torrc_includes_dropins(body):
        return False
    try:
        with open(_TORRC_MAIN, "a", encoding="utf-8") as fh:
            fh.write("\n" + _TORRC_DROPIN_LINE)
        return True
    except OSError as exc:
        _log("tor_settings_not_written", f"torrc include add failed: {exc!r}")
        return False


def _remove_torrc_include() -> bool:
    """Take the line the switch added out of Tor's main settings file again. Only that line:
    everything else in the file stays as it is. True when it was taken out."""
    try:
        with open(_TORRC_MAIN, encoding="utf-8") as fh:
            body = fh.read()
    except OSError:
        return False
    added = "\n" + _TORRC_DROPIN_LINE
    if body.endswith(added):
        new = body[:-len(added)]
    else:
        lines = body.splitlines(keepends=True)
        want = _TORRC_DROPIN_LINE.strip()
        hits = [i for i, line in enumerate(lines) if line.strip() == want]
        if not hits:
            return False
        del lines[hits[-1]]
        new = "".join(lines)
    try:
        with open(_TORRC_MAIN, "w", encoding="utf-8") as fh:
            fh.write(new)
        return True
    except OSError as exc:
        _log("tor_settings_not_removed", f"torrc include remove failed: {exc!r}")
        return False


def _remove_tor_settings(st: dict) -> bool:
    """Take the switch's own Tor settings away. True when something of it was still there."""
    removed = False
    try:
        if os.path.lexists(_TORRC_DROPIN):
            os.remove(_TORRC_DROPIN)
            removed = True
    except OSError as exc:
        _log("tor_settings_not_removed", f"torrc drop-in remove: {exc!r}")
    if st.get("torrc_include_added"):
        removed = _remove_torrc_include() or removed
    return removed


_VPN_NAME_RE = re.compile(r"^(tun|wg|tap|.*vpn)")


def _vpn_iface() -> str:
    """A currently-up VPN interface (tun*/wg*/*vpn*), or "" if none."""
    out = _run(["ip", "-o", "link", "show", "up"], timeout=5)
    for line in (out.stdout or "").splitlines():
        m = re.search(r"^\d+:\s+([^:@]+)", line)
        if m:
            name = m.group(1).strip()
            if _VPN_NAME_RE.match(name):
                return name
    return ""


def _physical_iface(server_ip: str = "") -> str:
    """The real network card: the one the VPN's own connection to its server leaves through, and
    so the only way past the VPN. "" when it cannot be told. (With a VPN connected, the way to the
    internet as a whole is the VPN itself, so _default_iface names the wrong one here.)"""
    if server_ip:
        out = _run(["ip", "-o", "route", "get", server_ip], timeout=5)
        m = re.search(r"\bdev\s+(\S+)", out.stdout or "")
        if m and not _VPN_NAME_RE.match(m.group(1)):
            return m.group(1)
    out = _run(["ip", "-o", "route", "show", "default"], timeout=5)
    for line in (out.stdout or "").splitlines():
        m = re.search(r"\bdev\s+(\S+)", line)
        if m and not _VPN_NAME_RE.match(m.group(1)):
            return m.group(1)
    return ""


def _vpn_server_endpoints() -> list[tuple[str, str, str]]:
    """Best-effort (proto, ip, port) of connected VPN servers, read from running wg/openvpn."""
    eps: list[tuple[str, str, str]] = []
    if _have("wg"):
        out = _run(["wg", "show", "all", "endpoints"], timeout=6)
        for line in (out.stdout or "").splitlines():
            m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3}):(\d+)\s*$", line)
            if m:
                eps.append(("udp", m.group(1), m.group(2)))
    return eps


def _vpn_transport_up(plan: _Plan, server_ep: str | None) -> tuple[bool, str]:
    """Lock the kill-switch to an already-connected VPN. We never touch VPN credentials."""
    iface = _vpn_iface()
    if not iface and not plan.dry_run:
        return False, WHY_VPN_NONE
    iface = iface or "tun0"
    ipt = "iptables"

    # Allow the handshake with the VPN server on the physical interface, then everything via the tunnel.
    endpoints = []
    if server_ep:
        m = re.match(r"^(?:(tcp|udp)://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d+)$", server_ep.strip())
        if not m:
            return False, WHY_VPN_BAD_SERVER
        endpoints.append((m.group(1) or "udp", m.group(2), m.group(3)))
    else:
        endpoints = _vpn_server_endpoints()
    if not endpoints and not plan.dry_run:
        return False, WHY_VPN_SERVER_UNKNOWN
    # The card the VPN's own connection leaves through. Not _default_iface: with the VPN
    # connected that names the VPN itself, and the rule below would then let the VPN's connection
    # to its server out through the VPN only, which cuts the VPN off.
    phys = ("eth0" if plan.dry_run else _physical_iface(endpoints[0][1] if endpoints else "")) or "eth0"
    plan.facts["phys"] = phys
    for proto, ip, port in (endpoints or [("udp", "0.0.0.0", "1194")]):
        plan.run([ipt, "-A", "OUTPUT", "-o", phys, "-p", proto, "-d", ip, "--dport", port, "-j", "ACCEPT"])
    plan.run([ipt, "-A", "OUTPUT", "-o", iface, "-j", "ACCEPT"])
    plan.run([ipt, "-A", "INPUT", "-i", iface, "-j", "ACCEPT"])
    return True, ""


def _proxychains_transport_up(plan: _Plan, proxy: str) -> tuple[bool, str]:
    """Point proxychains at a SOCKS/HTTP proxy and seal everything else. Only apps launched through
    `proxychains <app>` get out; anything else is blocked (fail-closed), which is the intent."""
    m = re.match(r"^(socks5|socks4|http)://(\d{1,3}(?:\.\d{1,3}){3}|[\w.-]+):(\d+)$", (proxy or "").strip())
    if not m:
        # Default to the local Tor SOCKS port.
        kind, host, port = "socks5", "127.0.0.1", str(TOR_SOCKS_PORT)
    else:
        kind, host, port = m.group(1), m.group(2), m.group(3)

    conf_path = _state_path("opsec-proxychains.conf")
    conf = ("strict_chain\nproxy_dns\nremote_dns_subnet 224\ntcp_read_time_out 15000\n"
            "tcp_connect_time_out 8000\n[ProxyList]\n" + f"{kind} {host} {port}\n")
    if plan.dry_run:
        plan.steps.append(["write", conf_path or "opsec-proxychains.conf"])
    else:
        try:
            _write_private(conf_path, conf, 0o644)
        except OSError as exc:
            _log("proxy_settings_not_written", f"proxychains conf write failed: {exc!r}")
            return False, WHY_PROXY_SETTINGS
    plan.facts["proxy"] = [kind, host, port]

    ipt = "iptables"
    if host in ("127.0.0.1", "localhost"):
        uid = _tor_uid()
        if uid is not None:
            plan.run([ipt, "-A", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", "ACCEPT"])
    else:
        phys = _default_iface() or "eth0"
        plan.run([ipt, "-A", "OUTPUT", "-o", phys, "-p", "tcp", "-d", host, "--dport", port, "-j", "ACCEPT"])
    return True, ""


# --------------------------------------------------------------------------- MAC randomisation

def _randomize_mac(plan: _Plan, iface: str) -> tuple[bool, str, str]:
    """Save the real MAC and set a random one. Returns (ok, old_mac, new_mac)."""
    old = _iface_mac(iface) if not plan.dry_run else "<real>"
    new = _random_mac()
    if _have("macchanger"):
        plan.run(["ip", "link", "set", "dev", iface, "down"])
        r = plan.run(["macchanger", "-r", iface], timeout=10)
        plan.run(["ip", "link", "set", "dev", iface, "up"])
        if plan.dry_run:
            return True, old, new
        got = _iface_mac(iface)
        if got and got != old:
            return True, old, got
        _log("card_address_not_changed", f"macchanger did not change {iface} (rc={r.returncode})")
        # fall through to the manual method
    plan.run(["ip", "link", "set", "dev", iface, "down"])
    plan.run(["ip", "link", "set", "dev", iface, "address", new])
    plan.run(["ip", "link", "set", "dev", iface, "up"])
    if plan.dry_run:
        return True, old, new
    got = _iface_mac(iface)
    if got and got != old:
        return True, old, got
    return False, old, old


def _restore_mac(plan: _Plan, iface: str, old_mac: str) -> None:
    if not iface or not old_mac:
        return
    plan.run(["ip", "link", "set", "dev", iface, "down"])
    if _have("macchanger"):
        plan.run(["macchanger", "-p", iface], timeout=10)
    else:
        plan.run(["ip", "link", "set", "dev", iface, "address", old_mac])
    plan.run(["ip", "link", "set", "dev", iface, "up"])


# --------------------------------------------------------------------------- DNS pinning

def _pin_dns_tor(plan: _Plan) -> None:
    """Point the system resolver at Tor's DNSPort on loopback and stop anything rewriting it."""
    if plan.dry_run:
        plan.steps.append(["write", _RESOLV_CONF])
        return
    try:
        if os.path.islink(_RESOLV_CONF) or os.path.exists(_RESOLV_CONF):
            shutil.copyfile(_RESOLV_CONF, _state_path("opsec-resolv.conf.bak"))
    except OSError as exc:
        _log("names_not_saved", f"resolv.conf backup: {exc!r}")
    try:
        if os.path.islink(_RESOLV_CONF):
            os.remove(_RESOLV_CONF)
        with open(_RESOLV_CONF, "w", encoding="utf-8") as fh:
            fh.write(_RESOLV_MARK + " — DNS via Tor only. Restored by `opsec off`.\nnameserver 127.0.0.1\n")
    except OSError as exc:
        _log("names_not_pinned", f"resolv.conf pin failed: {exc!r}")


def _names_still_pinned() -> bool:
    """True when the name look-up settings are still the ones the switch wrote (readable by all)."""
    try:
        with open(_RESOLV_CONF, encoding="utf-8", errors="replace") as fh:
            return fh.read(200).startswith(_RESOLV_MARK)
    except OSError:
        return False


def _restore_dns(plan: _Plan) -> None:
    if plan.dry_run:
        plan.steps.append(["restore", _RESOLV_CONF])
        return
    bak = _state_path("opsec-resolv.conf.bak")
    if bak and os.path.exists(bak):
        try:
            if os.path.islink(_RESOLV_CONF):
                os.remove(_RESOLV_CONF)
            shutil.copyfile(bak, _RESOLV_CONF)
            os.remove(bak)
        except OSError as exc:
            _log("names_not_restored", f"resolv.conf restore failed: {exc!r}")


# --------------------------------------------------------------------------- verification (leak checks)
#
# What was wrong before (found by reading, 2026-12-24): the two checks opened a connection to a
# public address and sent a name look-up to a public server, and called it a leak when either got
# through. But under Tor the switch itself hands every new connection and every name look-up to
# Tor, so both always "got through" (through Tor), and with a VPN both left through the VPN. The
# switch could therefore never say COVERED. The checks below ask the right question for each way
# of being covered, and they still fail closed: a check that cannot prove its point says no.
#
#   Tor    a connection and a name look-up sent to an address nobody has are answered all the
#          same (only Tor on this computer can have done that); traffic Tor cannot carry is
#          refused by the firewall; a name is looked up; Tor's own page confirms the way out.
#   VPN    a connection, a packet and a name look-up forced onto the real network card (past
#          the VPN) do not get out.
#   proxy  a connection, a packet and a name look-up that do not go through the proxy do not
#          get out; the proxy answers and the internet can be reached through it.

_SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


def _bind_device(sock: socket.socket, device: str) -> bool:
    """Force what this socket sends onto one network card. False when that cannot be done (the
    check that asked for it then proves nothing, and says no)."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, _SO_BINDTODEVICE, device.encode() + b"\0")
        return True
    except (OSError, ValueError) as exc:
        _log("probe_not_run", f"bind to {device!r}: {exc!r}")
        return False


def _udp_refused(ip: str, port: int, device: str = "", payload: bytes = b"\0") -> bool:
    """True when this computer itself refuses to send the packet: the firewall drops it (the
    sender is told so at once) or there is no way out at all. False when it was sent."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
    except OSError:
        return True               # this kind of address is not in use on this computer at all
    try:
        if device and not _bind_device(sock, device):
            return False
        try:
            sock.sendto(payload, (ip, port))
        except OSError:
            return True
        return False
    finally:
        sock.close()


def _tcp_connects(ip: str, port: int, timeout: float = 5.0, device: str = "") -> bool | None:
    """True when a connection is made, False when it is not, None when the probe could not be
    set up as asked (so nothing is known)."""
    try:
        infos = socket.getaddrinfo(ip, port, type=socket.SOCK_STREAM)
    except OSError:
        return False
    family, kind, proto, _name, addr = infos[0]
    try:
        sock = socket.socket(family, kind, proto)
    except OSError:
        return False
    try:
        if device and not _bind_device(sock, device):
            return None
        sock.settimeout(timeout)
        try:
            sock.connect(addr)
        except OSError:
            return False
        return True
    finally:
        sock.close()


def _dns_query(ident: int) -> bytes:
    """The smallest question for the address of example.com."""
    return (ident.to_bytes(2, "big") + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00\x00\x01\x00\x01")


def _dns_answered(ip: str, timeout: float = 5.0, need_address: bool = False) -> bool:
    """True when a name look-up sent to *ip* is answered (and, when asked, the answer holds an address)."""
    ident = random.randint(1, 0xFFFF)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return False
    try:
        sock.settimeout(timeout)
        sock.sendto(_dns_query(ident), (ip, 53))
        data, _peer = sock.recvfrom(512)
    except OSError:
        return False
    finally:
        sock.close()
    if len(data) < 12 or data[:2] != ident.to_bytes(2, "big") or not data[2] & 0x80:
        return False
    if need_address:
        return data[3] & 0x0F == 0 and int.from_bytes(data[6:8], "big") > 0
    return True


def _check_direct_blocked(mode: str = "tor", st: dict | None = None) -> bool:
    """Nothing gets out past the cover. True = proven."""
    st = st or {}
    if mode == "tor":
        # What Tor cannot carry is refused by the firewall, in both kinds of address, and a
        # connection to an address nobody has is made all the same: Tor on this computer took it.
        return (_udp_refused(LEAK_PROBE_IP, LEAK_PROBE_PORT)
                and _udp_refused(LEAK_PROBE_IP6, LEAK_PROBE_PORT)
                and _tcp_connects(PROBE_NOWHERE_IP, 80, 6.0) is True)
    device = ""
    if mode == "vpn":
        device = st.get("phys") or _physical_iface()
        if not device:
            _log("probe_not_run", "the real network card is not known, so nothing is proven")
            return False
    return (_udp_refused(LEAK_PROBE_IP, LEAK_PROBE_PORT, device)
            and _udp_refused(LEAK_PROBE_IP6, LEAK_PROBE_PORT)
            and _tcp_connects(LEAK_PROBE_IP, 80, 4.0, device) is False)


def _check_dns_direct_blocked(mode: str = "tor", st: dict | None = None) -> bool:
    """No name look-up gets out past the cover. True = proven."""
    st = st or {}
    if mode == "tor":
        # A look-up sent to an address nobody has is answered: Tor on this computer took it,
        # as it takes every look-up, wherever it was sent.
        return _dns_answered(PROBE_NOWHERE_IP)
    device = ""
    if mode == "vpn":
        device = st.get("phys") or _physical_iface()
        if not device:
            _log("probe_not_run", "the real network card is not known, so nothing is proven")
            return False
    return _udp_refused(LEAK_PROBE_DNS, 53, device, _dns_query(0x1234))


def _check_names_resolve() -> bool:
    """Under Tor: the place the system sends its name look-ups to gives an address."""
    return _dns_answered("127.0.0.1", need_address=True)


def _check_through_tunnel(baseline_ip: str = "") -> bool:
    """Under Tor: an ordinary program, which knows nothing about Tor, reaches the internet
    through Tor. Tor's own page says so; when that page gives no answer, the address the
    internet sees must be known and must not be the one from before the switch was turned on."""
    if _have("curl"):
        out = _run(["curl", "-s", "-m", "15", TOR_CHECK_URL], timeout=18)
        try:
            said = json.loads(out.stdout or "")
        except ValueError:
            said = None
        if isinstance(said, dict) and isinstance(said.get("IsTor"), bool):
            return said["IsTor"]
    now_ip = _public_ip_direct()
    return bool(now_ip) and bool(baseline_ip) and now_ip != baseline_ip


def _proxy_of(st: dict) -> list[str]:
    proxy = st.get("proxy")
    if isinstance(proxy, list) and len(proxy) == 3 and all(isinstance(p, str) for p in proxy):
        return proxy
    return ["socks5", "127.0.0.1", str(TOR_SOCKS_PORT)]


def _proxy_answers(proxy: list[str]) -> bool:
    try:
        return _tcp_connects(proxy[1], int(proxy[2]), 5.0) is True
    except ValueError:
        return False


def _public_ip_via_proxy(proxy: list[str], timeout: float = 15.0) -> str:
    """The address the internet sees for a program that goes through the proxy, or ""."""
    if not _have("curl"):
        return ""
    scheme = {"socks5": "socks5h", "socks4": "socks4a"}.get(proxy[0], proxy[0])
    out = _run(["curl", "-s", "-m", str(int(timeout)), "-x", f"{scheme}://{proxy[1]}:{proxy[2]}",
                "https://api.ipify.org"], timeout=timeout + 3)
    ip = (out.stdout or "").strip()
    return ip if _IPV4_RE.match(ip) else ""


def _verify(mode: str, baseline_ip: str, st: dict | None = None, exit_ip: str | None = None) -> dict:
    """Run every check. Returns a dict of named booleans plus an overall `covered`, which is
    True only when every check this way of being covered needs has passed. *exit_ip*: the
    address Tor gave just now, when the caller has already asked for it ("" = it gave none)."""
    st = st or {}
    checks: dict[str, bool] = {}
    need = ["killswitch", "tunnel_up", "tunnel_reachable", "dns_direct_blocked", "direct_blocked"]
    checks["killswitch"] = _killswitch_armed()
    if mode == "tor":
        need += ["names_resolve", "through_tunnel"]
        checks["tunnel_up"] = _tor_bootstrapped()
        # Without Tor none of the three can pass: they are not waited for.
        if not checks["tunnel_up"]:
            exit_ip = ""
        elif exit_ip is None:
            exit_ip = _tor_exit_ip()
        checks["tunnel_reachable"] = bool(exit_ip)
        checks["ip_changed"] = bool(exit_ip) and (not baseline_ip or exit_ip != baseline_ip)
        checks["names_resolve"] = checks["tunnel_up"] and _check_names_resolve()
        checks["through_tunnel"] = checks["tunnel_reachable"] and _check_through_tunnel(baseline_ip)
    elif mode == "vpn":
        checks["tunnel_up"] = bool(_vpn_iface())
        now_ip = _public_ip_direct() if checks["tunnel_up"] else ""   # this leaves through the VPN
        checks["tunnel_reachable"] = bool(now_ip)
        # No "another address" line here: the VPN was connected before the switch was turned on,
        # so the address from before is the VPN's too and there is nothing to compare.
    else:  # proxychains
        proxy = _proxy_of(st)
        checks["tunnel_up"] = _proxy_answers(proxy)
        now_ip = _public_ip_via_proxy(proxy) if checks["tunnel_up"] else ""
        checks["tunnel_reachable"] = bool(now_ip)
        checks["ip_changed"] = bool(now_ip) and (not baseline_ip or now_ip != baseline_ip)
    checks["dns_direct_blocked"] = _check_dns_direct_blocked(mode, st)
    checks["direct_blocked"] = _check_direct_blocked(mode, st)
    checks["covered"] = all(checks.get(k, False) for k in need)
    return checks


# --------------------------------------------------------------------------- the switch

def _state() -> dict:
    return _read_json(_state_file())


def is_active() -> bool:
    """On, and turned on since the computer was last started. Notes that say "on" from before a
    restart do not count: the restart took the firewall rules away."""
    st = _state()
    return bool(st.get("active")) and _on_since_this_start(st)


def _indicator(covered: bool, active: bool) -> str:
    if active and covered:
        return "COVERED"
    if active and not covered:
        return "LOCKED (NOT COVERED)"
    return "EXPOSED"


def _mode_name(mode: str) -> str:
    return {"tor": "Tor", "vpn": "your VPN", "proxychains": "the proxy"}.get(mode, mode)


def _ago(seconds: float) -> str:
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


def _judge(mode: str, checks: dict) -> tuple[str, str]:
    """(the word of the light, the sentence) for a switch that is on, from what the checks found.
    COVERED only when every needed check passed. LOCKED only when the firewall is seen to be
    closed. Otherwise EXPOSED: nothing is claimed that was not found."""
    name = _mode_name(mode)
    if checks.get("covered"):
        return "COVERED", (f"You are COVERED. Everything goes out through {name}, and anything that tries "
                           "another way is blocked.")
    if not checks.get("killswitch"):
        return "EXPOSED", MSG_NOT_CLOSED
    reason = next((words for key, words in _REASONS if key in checks and not checks[key]),
                  "not every check passed")
    return "LOCKED (NOT COVERED)", ("You are LOCKED, not covered. The firewall is closed, but "
                                    + reason.format(name=name) + "." + _LOCKED_TAIL)


def _why_not_up(mode: str, detail: str) -> str:
    """The sentence for why Tor, the VPN or the proxy could not be used."""
    return _WHY_WORDS.get(detail) or f"{_mode_name(mode)[:1].upper()}{_mode_name(mode)[1:]} could not be used."


def _status_from_indicator() -> dict:
    """The answer for somebody who may not read root's notes: what the file for other programs
    says, and when that was checked. It never says EXPOSED only because the caller has no notes."""
    ind = read_indicator()
    if ind["state"] == "exposed":
        message = MSG_EXPOSED_RESTART_LEFT if _names_still_pinned() else MSG_EXPOSED
        return {"ok": True, "active": False, "indicator": "EXPOSED", "checks": {}, "mode": None,
                "message": message}
    mode = ind["mode"] or "tor"
    covered = ind["state"] == "covered"
    when = _ago(ind["age"])
    if not ind["fresh"]:
        word = "COVERED" if covered else "LOCKED"
        message = (f"OPSEC is on, and the last check said {word if covered else 'LOCKED, not covered'}. "
                   f"That check was {when}, so this was not checked lately and may have changed. "
                   f'For a check right now, type "{CMD_STATUS}".')
        return {"ok": True, "active": True, "mode": mode, "indicator": word + " (NOT CHECKED LATELY)",
                "covered": False, "fresh": False, "checked": ind["checked"], "checks": {}, "message": message}
    if covered:
        message = (f"You are COVERED. Everything goes out through {_mode_name(mode)}. This was checked {when}. "
                   f'For a check right now, type "{CMD_STATUS}".')
    else:
        message = (f"You are LOCKED, not covered. OPSEC is on, but the last check, {when}, could not confirm "
                   f'that you are covered. To see why, type "{CMD_STATUS}".')
    return {"ok": True, "active": True, "mode": mode, "indicator": _indicator(covered, True),
            "covered": covered, "fresh": True, "checked": ind["checked"], "checks": {}, "message": message}


def _tidy_after_restart(st: dict) -> None:
    """The notes say "on", but the computer was restarted since. The restart took the firewall
    rules away, so nothing is covered and nothing is claimed. What a restart does not undo by
    itself is put back here: the name look-up settings, the switch's Tor settings and (when it is
    still the changed one) the network card address. The firewall is left alone: it is the one
    the system set up at this start, and the saved rules are from before the restart."""
    plan = _Plan(False)
    _restore_dns(plan)
    if (st.get("mode") or "tor") == "tor" and _remove_tor_settings(st):
        if _have("systemctl"):
            plan.run(["systemctl", "try-restart", "tor@default.service"], timeout=30)
        else:
            plan.run(["service", "tor", "restart"], timeout=30)
    iface, old_mac = st.get("iface") or "", st.get("old_mac") or ""
    if iface and old_mac and _iface_mac(iface) not in ("", str(old_mac).lower()):
        _restore_mac(plan, iface, old_mac)
    for path in list((st.get("saved_rules") or {}).values()) + [_state_path("opsec-proxychains.conf"),
                                                                _state_file()]:
        try:
            if path:
                os.remove(path)
        except OSError:
            pass
    _unmark_on()
    _write_indicator("EXPOSED", None)
    _log("tidied_after_restart", f"notes from {st.get('started')!r} were from before this start")


def status() -> dict:
    """The exposed/covered indicator, with the live check breakdown. Safe to call any time."""
    if not _is_root():
        # The notes are root's and the live checks need root. Everybody else is told what the
        # file for other programs says (root writes it at every check), never a guess.
        return _status_from_indicator()
    if not _state_dir():
        # No safe folder, so no notes: say that it is not known, never "exposed" or "covered".
        return {"ok": False, "code": "no_safe_folder", "checks": {}, "mode": None,
                "message": MSG_NO_SAFE_FOLDER}
    st = _state()
    if not st.get("active"):
        if os.path.lexists(_on_marker()):
            # On, but the notes are in another folder than the one this call looks in (the
            # command was typed in another way): the file for other programs is the truth here.
            return _status_from_indicator()
        return {"ok": True, "active": False, "indicator": "EXPOSED", "checks": {},
                "message": MSG_EXPOSED, "mode": None}
    if not _on_since_this_start(st):
        _tidy_after_restart(st)
        return {"ok": True, "active": False, "indicator": "EXPOSED", "checks": {}, "mode": None,
                "message": MSG_EXPOSED_AFTER_RESTART}
    mode = st.get("mode") or "tor"
    _progress(10, "checking that nothing gets past")
    checks = _verify(mode, st.get("baseline_ip") or "", st)
    ind, msg = _judge(mode, checks)
    _write_indicator(ind, mode)          # the file for other programs gets the time of this check
    _progress(100, "checked")
    return {"ok": True, "active": True, "mode": mode, "indicator": ind, "covered": ind == "COVERED",
            "checks": checks, "message": msg}


def cover(mode: str = "tor", *, dry_run: bool = False, skip_mac: bool = False,
          vpn_server: str | None = None, proxy: str | None = None) -> dict:
    """Turn the one-switch ON. Seal first, then route, then verify. Fail CLOSED."""
    mode = (mode or "tor").strip().lower()
    if mode not in ("tor", "vpn", "proxychains"):
        return {"ok": False, "message": MSG_BAD_MODE}
    if not dry_run and not _is_root():
        return {"ok": False, "message": MSG_NEEDS_ADMIN_ON}
    if not dry_run and not _state_dir():
        # Without notes the switch could never be turned off again, so it is not turned on.
        # This is said before anything on the computer is touched.
        _log("no_safe_folder", "cover: no folder for the notes passes the check; tried "
             + ", ".join(_state_dir_candidates()))
        return {"ok": False, "code": "no_safe_folder", "message": MSG_NO_SAFE_FOLDER_ON}
    if not dry_run:
        before = _state()
        if before.get("active"):
            if _on_since_this_start(before):
                return {"ok": False, "message": MSG_ALREADY_ON}
            _tidy_after_restart(before)       # left from before a restart: put back, then start anew
        elif os.path.lexists(_on_marker()):
            return {"ok": False, "message": MSG_ALREADY_ON}
    if not dry_run and not _have("iptables"):
        return {"ok": False, "message": MSG_NO_FIREWALL_TOOL}

    plan = _Plan(dry_run)
    _progress(5, "looking at the network")
    iface = _default_iface() or ("eth0" if dry_run else "")
    baseline_ip = _public_ip_direct() if not dry_run else ""   # the one honest "before" reading
    saved_rules = _snapshot_firewall(plan)

    # New card address BEFORE we seal: changing a MAC forces a fresh DHCP lease, and the lease must be
    # obtained while the link can still talk to the router. The machine is already online and exposed at
    # this point (that is the state the user started in); no tunnel traffic goes out until it is verified.
    # Not with a VPN: that VPN is already connected through this card, and taking the card down for a
    # new address would cut it (and "the way to the internet" names the VPN itself here, not the card).
    mac_ok, old_mac, new_mac = (True, "", "")
    if not skip_mac and iface and mode != "vpn":
        _progress(15, "giving the network card a new address")
        mac_ok, old_mac, new_mac = _randomize_mac(plan, iface)

    _progress(25, "closing the firewall")
    _arm_killswitch(plan)         # from here on nothing can leak, whatever happens below

    # Record state NOW (sealed), before the tunnel is tried, so even a crash below leaves a true
    # "on" in the notes and `off` can clean up. A dry run changes nothing, so it writes no state
    # and no indicator.
    notes = {"active": True, "mode": mode, "iface": iface, "old_mac": old_mac, "new_mac": new_mac,
             "baseline_ip": baseline_ip, "saved_rules": saved_rules, "boot_id": _boot_id(),
             "started": time.strftime("%Y-%m-%dT%H:%M:%S")}
    if not dry_run:
        _write_json_private(_state_file(), notes)
        _mark_on()
        if not _killswitch_armed():
            # The firewall did not take the rules. Nothing below may then be called safe.
            _log("firewall_not_closed", "the OUTPUT policy is not DROP after arming")
            _write_indicator("EXPOSED", mode)
            _progress(100, "not covered")
            return {"ok": False, "active": True, "mode": mode, "indicator": "EXPOSED",
                    "message": MSG_NOT_CLOSED}

    # From here on the switch is on, whatever the checks below say. The system is asked to repeat
    # the check, so that the file for other programs does not grow old. Not being able to start
    # that is no reason to stay off: it is said in one sentence at the end.
    kept_fresh = _start_check_timer(plan)
    # A sentence of its own beside the answer ("note"), shown on a line of its own.
    fresh_note = {} if kept_fresh else {"note": MSG_NOT_KEPT_FRESH}

    _progress(45, f"connecting through {_mode_name(mode)}")
    if mode == "tor":
        up_ok, detail = _tor_transport_up(plan)
        if up_ok and not dry_run:
            _pin_dns_tor(plan)
    elif mode == "vpn":
        up_ok, detail = _vpn_transport_up(plan, vpn_server)
    else:
        up_ok, detail = _proxychains_transport_up(plan, proxy or "")

    if dry_run:
        _progress(100, "trial run done")
        return {"ok": True, "dry_run": True, "mode": mode, "plan": [" ".join(c) for c in plan.steps],
                "message": f"Trial run: this is what turning OPSEC on through {_mode_name(mode)} would do. "
                           "Nothing was changed."}

    if plan.facts:
        notes.update(plan.facts)
        _write_json_private(_state_file(), notes)

    if not up_ok:
        _log("tunnel_not_up", f"transport {mode} failed: {detail}")
        _write_indicator("LOCKED (NOT COVERED)", mode)
        _progress(100, "locked, not covered")
        return {"ok": False, "active": True, "mode": mode, "indicator": "LOCKED (NOT COVERED)",
                "kept_fresh": kept_fresh, "message": _why_not_up(mode, detail) + _NOT_UP_TAIL, **fresh_note}

    # Tor answers on this computer at once, but needs some time until it has a way out to the
    # internet. Asking only once, right away, said "not covered" on a start that was merely slow.
    exit_ip = None
    if mode == "tor":
        for attempt in range(TOR_READY_TRIES):
            exit_ip = _tor_exit_ip()
            if exit_ip:
                break
            _progress(70 + 5 * attempt, "waiting for Tor to reach the internet")

    _progress(85, "checking that nothing gets past")
    checks = _verify(mode, baseline_ip, notes, exit_ip)
    ind, msg = _judge(mode, checks)
    _write_indicator(ind, mode)
    _progress(100, "covered" if ind == "COVERED" else "not covered")

    if ind == "COVERED":
        bits = []
        if mode == "tor":
            if exit_ip:
                bits.append(f"The internet now sees the address {exit_ip}.")
        if new_mac and mac_ok:
            bits.append("Your network card has a new address.")
        return {"ok": True, "active": True, "mode": mode, "indicator": "COVERED", "checks": checks,
                "kept_fresh": kept_fresh, **fresh_note,
                "message": " ".join([msg] + bits + [f"If {_mode_name(mode)} stops working, nothing leaks: "
                                                    "the internet simply stops until you turn OPSEC off."])}
    failed = [k for k, ok in checks.items() if k != "covered" and not ok]
    _log("checks_not_passed", f"verify incomplete, failed={failed}")
    # The light never says "not checked lately" while the file says exposed, so nothing to add then.
    return {"ok": False, "active": True, "mode": mode, "indicator": ind, "checks": checks,
            "kept_fresh": kept_fresh, "message": msg, **({} if ind == "EXPOSED" else fresh_note)}


def expose(*, dry_run: bool = False) -> dict:
    """Turn the one-switch OFF: restore the real card address, DNS, firewall, and Tor config."""
    st = _state()
    if not dry_run and not _is_root():
        return {"ok": False, "message": MSG_NEEDS_ADMIN_OFF}
    if not _state_dir():
        # No safe folder, so no notes to go by: nothing is undone on a guess, and "already off"
        # is not claimed either.
        _log("no_safe_folder", "expose: no folder for the notes passes the check; tried "
             + ", ".join(_state_dir_candidates()))
        return {"ok": False, "code": "no_safe_folder", "message": MSG_NO_SAFE_FOLDER}
    if not st.get("active"):
        if not dry_run and os.path.lexists(_on_marker()):
            # On, with its notes in another folder than this call looks in: nothing is undone on
            # a guess and "already off" is not claimed.
            return {"ok": False, "code": "notes_elsewhere", "message": MSG_NOTES_ELSEWHERE}
        return {"ok": True, "active": False, "indicator": "EXPOSED", "message": MSG_ALREADY_OFF}
    if not dry_run and not _on_since_this_start(st):
        _tidy_after_restart(st)
        return {"ok": True, "active": False, "indicator": "EXPOSED", "message": MSG_OFF_AFTER_RESTART}
    plan = _Plan(dry_run)
    mode = st.get("mode") or "tor"

    # First of all: no check may run while things are put back (it would write its own answer
    # into the file for other programs after this one).
    _stop_check_timer(plan)

    _progress(15, "putting the name look-ups back")
    _restore_dns(plan)

    if mode == "tor":
        _progress(30, "putting Tor back")
        if not dry_run:
            _remove_tor_settings(st)
        if _have("systemctl"):
            plan.run(["systemctl", "restart", "tor@default.service"], timeout=30)
        else:
            plan.run(["service", "tor", "restart"], timeout=30)

    _progress(55, "putting the network card address back")
    if st.get("old_mac") and st.get("iface"):
        _restore_mac(plan, st["iface"], st["old_mac"])

    _progress(75, "putting the firewall back")
    saved = st.get("saved_rules") or {}
    firewall_open = _restore_firewall(plan, saved)

    if not dry_run:
        try:
            os.remove(_state_file())
        except OSError:
            pass
        _unmark_on()
        _write_indicator("EXPOSED", None)
    _progress(100, "OPSEC is off")
    if dry_run:
        return {"ok": True, "dry_run": True, "plan": [" ".join(c) for c in plan.steps],
                "message": "Trial run: this is what turning OPSEC off would do. Nothing was changed."}
    if not firewall_open:
        return {"ok": False, "active": False, "indicator": "EXPOSED", "code": "firewall_still_closed",
                "message": MSG_OFF_FIREWALL_CLOSED}
    return {"ok": True, "active": False, "indicator": "EXPOSED", "message": MSG_OFF_DONE}


def _tables_in(rules_text: str) -> set:
    """The tables a saved rule set holds ("filter", "nat", ...). A computer that had no firewall
    rules at all gives an EMPTY save: restoring that changes nothing, and the closed firewall of
    the cover would stay (seen on a real start, 24 December 2026)."""
    return {line[1:].strip() for line in (rules_text or "").splitlines() if line.startswith("*")}


def _open_table(plan: _Plan, tool: str, table: str) -> None:
    """Put one table back to what a computer without firewall rules has: everything allowed,
    no rules of the cover left."""
    if table == "filter":
        for chain in ("OUTPUT", "INPUT", "FORWARD"):
            plan.run([tool, "-P", chain, "ACCEPT"])
        plan.run([tool, "-F"])
        plan.run([tool, "-X"])
    else:
        plan.run([tool, "-t", table, "-F"])


def _restore_firewall(plan: _Plan, saved: dict) -> bool:
    """Put the firewall back as it was. A table the saved rules do not hold is opened cleanly
    (the cover wrote into "filter" and, for the address family of Tor, into "nat"), so the
    computer is never left closed. Returns True when the firewall is seen to be open for
    outgoing traffic afterwards, or as closed as the saved rules themselves say."""
    if plan.dry_run:
        plan.steps.append(["iptables-restore", "<", "saved-rules.v4"])
        plan.steps.append(["ip6tables-restore", "<", "saved-rules.v6"])
        return True
    good = True
    for tool, key, plain, ours in (("iptables-restore", "v4", "iptables", ("filter", "nat")),
                                   ("ip6tables-restore", "v6", "ip6tables", ("filter",))):
        if not _have(plain):
            continue
        text = ""
        path = saved.get(key)
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
            except OSError as exc:
                _log("firewall_not_restored", f"firewall restore {key}: saved rules not read: {exc!r}")
                text = ""
        held = _tables_in(text)
        restored = False
        if held and _have(tool):
            cp = plan.run([tool], input_text=text)
            restored = cp.returncode == 0
            if not restored:
                _log("firewall_not_restored", f"firewall restore {key}: {tool} ended with {cp.returncode}")
        for table in ours:
            if not restored or table not in held:
                _open_table(plan, plain, table)
        if path:
            try:
                os.remove(path)
            except OSError:
                pass
        # Seen, not assumed: after this, outgoing traffic must be allowed unless the rules from
        # before the cover themselves closed it.
        saved_closed = restored and ":OUTPUT DROP" in text
        cp = _run([plain, "-S", "OUTPUT"], timeout=10)
        if cp.returncode != 0 or ("-P OUTPUT DROP" in (cp.stdout or "") and not saved_closed):
            _log("firewall_still_closed", f"firewall restore {key}: OUTPUT policy is still DROP")
            _open_table(plan, plain, "filter")
            cp = _run([plain, "-S", "OUTPUT"], timeout=10)
            if cp.returncode != 0 or "-P OUTPUT DROP" in (cp.stdout or ""):
                good = False
    return good


# --------------------------------------------------------------------------- AI tool entry + CLI

def run_action(action: str, **kwargs) -> dict:
    """Single entry the AI tool layer calls: 'on'|'off'|'status' (aliases accepted)."""
    act = (action or "status").strip().lower()
    if act in ("on", "cover", "start", "enable", "protect"):
        return cover(kwargs.get("mode", "tor"), dry_run=bool(kwargs.get("dry_run")),
                     skip_mac=bool(kwargs.get("skip_mac")), vpn_server=kwargs.get("vpn_server"),
                     proxy=kwargs.get("proxy"))
    if act in ("off", "expose", "stop", "disable"):
        return expose(dry_run=bool(kwargs.get("dry_run")))
    if act in ("status", "state", "check"):
        return status()
    return {"ok": False, "message": MSG_BAD_COMMAND}


def _print_human(res: dict) -> None:
    ind = res.get("indicator")
    if ind:
        mark = {"COVERED": "[+]", "EXPOSED": "[!]"}.get(ind, "[*]")
        print(f"{mark} {ind}")
    print(res.get("message", ""))
    checks = res.get("checks") or {}
    for k in CHECK_LABELS:
        if k in checks:
            print(f"    {'ok ' if checks[k] else 'NO '} {check_label(k, res.get('mode'))}")
    if res.get("note"):
        print(res["note"])


def _print_plan(res: dict) -> None:
    """The result of a dry run. The steps are command lines, files of the OS and local ports:
    root sees them, so that a real run can be compared against them; anybody else gets the
    sentence and how to see the steps (the `spectranox opsec` command does the same)."""
    print(res.get("message", ""))
    if _is_root():
        print("\n# planned steps:")
        for line in res["plan"]:
            print("  " + line)
    else:
        print("Run it with sudo to see each step.")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # The form for programs (the indicator in the shell) is taken before the help is built, so
    # that neither the help nor a "choose from" line names it.
    if argv in (["_json"], ["_json", "status"]):
        print(json.dumps(status(), ensure_ascii=False))
        return 0
    ap = argparse.ArgumentParser(prog="spectranox-opsec",
                                 description="OPSEC: cover everything this computer sends to the internet, "
                                             "or stop covering it.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_on = sub.add_parser("on", help="cover me: send everything through Tor, a VPN or a proxy and block "
                                     "every other way out")
    p_on.add_argument("--via", dest="mode", choices=("tor", "vpn", "proxychains"), default="tor",
                      help="what to go through (default: tor)")
    p_on.add_argument("--no-mac", dest="skip_mac", action="store_true",
                      help="keep the address of the network card as it is")
    p_on.add_argument("--vpn-server", metavar="ADDRESS:PORT",
                      help="for --via vpn: the address of the VPN server, a colon and its port number")
    p_on.add_argument("--proxy", metavar="PROXY",
                      help="for --via proxychains: socks5://host:port (default: Tor on this computer)")
    p_on.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    p_off = sub.add_parser("off", help="stop covering: use the internet directly again")
    p_off.add_argument("--dry-run", action="store_true", help="show what would be done, change nothing")
    sub.add_parser("status", help="am I covered or exposed?")
    args = ap.parse_args(argv)

    if args.cmd == "on":
        res = cover(args.mode, dry_run=args.dry_run, skip_mac=args.skip_mac,
                    vpn_server=args.vpn_server, proxy=args.proxy)
        if args.dry_run and res.get("plan"):
            _print_plan(res)
        else:
            _print_human(res)
    elif args.cmd == "off":
        res = expose(dry_run=args.dry_run)
        if args.dry_run and res.get("plan"):
            _print_plan(res)
        else:
            _print_human(res)
    else:
        _print_human(status())
        return 0
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
