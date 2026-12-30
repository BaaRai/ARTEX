"""Spectranox OS: the account link for conversations and remote control.

When the user turns this on, their conversations are copied to their own private area in the
account database, and a message they send from the Spectranox website is carried to this
machine and run by the same AI, under the same rules, limits and approvals as a message typed
here. It is OFF until the user turns it on, and the machine only ever reaches out: nothing
listens for the internet.

The user's area is  spectranox/remote/<uid>/  (see live-build/security/REMOTE-CONTROL.md):
    devices/<machine>              this machine's name, last-seen, version, on/off
    sessions/<machine>/<sid>/meta  and items/<n>   the conversations (this machine writes them)
    inbox/<machine>/<cid>          a message from the website (the website writes it)
    done/<machine>/<cid>           this machine's note that the message was handled

A laptop signs in with a short-lived Firebase ID token from the account service (the web key
stays on the server); the database rules let a user read only their own area and let a laptop
write only its own device path. So the website cannot write a conversation, and one laptop
cannot write to another.

Standard library only. Every REST op is injectable, so tests run with no network and no model.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

LINK_STATE = Path(os.environ.get("SPECTRANOX_CHAT_VAR", "/var/lib/spectranox/chat")) / "link.json"
HEARTBEAT = 60            # seconds between device-presence writes
ONLINE_WINDOW = 150       # a device counts as online if seen within this many seconds
PUSH_POLL = 1.0           # how often the mirror looks for new local items
INBOX_MAX_AGE = 600       # ignore a message older than this (seconds)
TOKEN_EARLY = 600         # refresh the sign-in this many seconds before it ends
USER_AGENT = "spectranox-remote/1.0"
NET_TIMEOUT = 15.0
SIGNIN_BACKOFF_MIN = 30.0   # when the laptop cannot sign in, wait this long before asking the account service again
SIGNIN_BACKOFF_MAX = 300.0  # ... doubling to at most this, so a refused laptop never hammers the service
NET_BACKOFF_MIN = 30.0      # the same calm waiting when the database or the website does not answer
NET_BACKOFF_MAX = 300.0     # ... never longer than five minutes between two tries
LOCK_POLL = 2.0             # how often a second program looks whether it may carry the link now
TURN_WANTED_AGE = 15        # a request to hand the link over counts for this many seconds
PUBLIC_STATE_NAME = "remote-link.json"   # in $XDG_RUNTIME_DIR/spectranox/, for the top bar and Settings
# The same three facts for every user of the machine, written by the root program that carries
# the link: /run/spectranox/remote-link.json, mode 0644. No account, no ids.
SYSTEM_STATE = Path(os.environ.get("SPECTRANOX_CONTROL_RUN", "/run/spectranox")) / PUBLIC_STATE_NAME
UNIT_NAME = "spectranox-remote-link.service"   # the root service that runs "spectranox-chat --link"
UNIT_PATHS = ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
OP_STATUS = "remote.status"              # the operations of the root control service
OP_SET = "remote.set"
LINK_COMMAND = "spectranox-chat"         # "spectranox-chat --link" keeps the link going with no window
AUTOSTART_NAME = "spectranox-remote-link.desktop"

# The sentences a person sees about remote control. Fixed: nothing from a reply or a fault is put in.
MSG_OFF = "Remote control is off."
MSG_ON = "Remote control is on and connected."
MSG_CONNECTING = "Remote control is on. It is connecting."
MSG_NO_ACCOUNT = "You are not signed in to an account."
MSG_LICENSE = "Your license does not include remote control."
MSG_UNREACHABLE = "The website cannot be reached right now."
MSG_NO_ACCESS = "Remote control cannot be used from this user account."
MSG_NOT_READY = "Spectranox is not ready yet. Try again in a moment."
MSG_NOT_STARTED = "Remote control could not be started. Restart the computer and try again."
MSG_RATE = "Too many requests were sent in one minute. Wait a minute and try again."
# Remote control and the AI Chat page are for the paid plans. What a person on another plan reads:
MSG_PAID = "Remote control and the AI Chat page come with Security Edition and Ultimate Security Edition."
MSG_ENDED = "Your license is not active right now, so remote control and the AI Chat page cannot be used."
MSG_NOT_IN_PLAN = "Remote control is not part of this plan."
MSG_SEE_PLANS = "To see the plans, type: spectranox-settings --page plans"
# A Security or Ultimate license whose remote control the vendor switched off: the plan has it,
# so there is nothing to upgrade to and no plans are pointed at. The answers of remote_status()
# and remote_set_on() carry the code "license" for this and for a plan without it alike;
# remote_included()["code"] tells them apart ("license" here, "plan" there).
MSG_SWITCHED_OFF = "Remote control is switched off for this license. Contact support."
PLAN_CODES = ("plan", "license", "ended")   # why a license does not include it (remote_included()["code"])
PAID_MIN_RANK = 2                        # Security Edition is rank 2, Ultimate Security Edition rank 3
PAID_PLAN_LABELS = ("Security Edition", "Ultimate Security Edition")
PLANS_COMMAND = ("spectranox-settings", "--page", "plans")   # the License page of Settings, at the plans
PLANS_COMMAND_DIRS = ("/usr/local/bin", "/usr/bin")
_SENTENCES = {"off": MSG_OFF, "on": MSG_ON, "connecting": MSG_CONNECTING, "account": MSG_NO_ACCOUNT,
              "license": MSG_LICENSE, "unreachable": MSG_UNREACHABLE, "no_access": MSG_NO_ACCESS,
              "not_ready": MSG_NOT_READY, "not_started": MSG_NOT_STARTED, "rate": MSG_RATE,
              "ended": MSG_ENDED}
# Why a license does not include it (remote_included()["code"]) and the sentence for each.
_NOT_INCLUDED = {"plan": MSG_PAID, "license": MSG_SWITCHED_OFF, "ended": MSG_ENDED}
# What the sign-in service answers when the laptop has no account behind its license yet.
_ACCOUNT_REASONS = frozenset({"proof_failed", "not_activated", "no_account", "no_user", "not_registered",
                              "not_linked", "no_license", "unauthorized", "signed_out"})
_LICENSE_REASONS = frozenset({"off", "disabled", "not_included", "license"})

_CID_RE = __import__("re").compile(r"^[0-9]{13}-[0-9a-f]{8}$")


def _now() -> int:
    return int(time.time())


def reason_code(why: Any) -> str:
    """The short internal reason of the link, as one of: "" (nothing wrong), "account", "license",
    "no_access", "unreachable". Anything not known counts as "cannot be reached right now"."""
    w = str(why or "").strip().lower()
    if not w:
        return ""
    if w in ("account", "unreachable"):
        return w                           # already one of ours (kept in the saved state)
    if w in _ACCOUNT_REASONS:
        return "account"
    if w in _LICENSE_REASONS:
        return "license"
    if w == "no_access":
        return "no_access"
    return "unreachable"


def reason_sentence(code: str) -> str:
    return _SENTENCES.get(code, MSG_UNREACHABLE)


# --------------------------------------------------------------------------- #
# The small state file other programs read (top bar, Settings)
# --------------------------------------------------------------------------- #

def public_state_path() -> Path | None:
    """$XDG_RUNTIME_DIR/spectranox/remote-link.json, or None when this session has no such folder."""
    base = os.environ.get("XDG_RUNTIME_DIR") or ""
    if not base:
        try:
            guess = f"/run/user/{os.getuid()}"
        except AttributeError:
            return None
        if not os.path.isdir(guess):
            return None
        base = guess
    return Path(base) / "spectranox" / PUBLIC_STATE_NAME


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _write_state_file(path: Path, on: bool, online: bool, folder_mode: int, mode: int) -> bool:
    try:
        made = not path.parent.is_dir()
        path.parent.mkdir(parents=True, exist_ok=True)
        if made or folder_mode == 0o700:
            try:
                os.chmod(path.parent, folder_mode)   # a folder that was there keeps its mode (/run/spectranox)
            except OSError:
                pass
        # its own temporary name: two writers must never share one half-written file
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"on": bool(on), "online": bool(on) and bool(online),
                                 "updated": _now()}, sort_keys=True) + "\n")
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def write_public_state(on: bool, online: bool) -> bool:
    """{"on", "online", "updated"}, replaced in one step. Never raises. Two places:
      * SYSTEM_STATE (/run/spectranox/remote-link.json, 0644), only when root writes: the root
        service has no session folder, and every user's top bar and Settings may read it;
      * $XDG_RUNTIME_DIR/spectranox/remote-link.json (0600) in addition, when this program runs
        in a session (root's own session, as before)."""
    wrote = False
    if is_root():
        wrote = _write_state_file(SYSTEM_STATE, on, online, 0o755, 0o644)
    path = public_state_path()
    if path is not None:
        wrote = _write_state_file(path, on, online, 0o700, 0o600) or wrote
    return wrote


def clear_public_state() -> None:
    """Take the state file away (a missing file means: off)."""
    for path in ((SYSTEM_STATE if is_root() else None), public_state_path()):
        if path is None:
            continue
        try:
            path.unlink()
        except OSError:
            pass


def read_public_state() -> dict[str, Any]:
    """The state file as {"on", "online", "updated"}; a missing or broken file is off. The file
    of this session counts when it is there (a program of this session carries the link);
    otherwise the file for everyone, which the root service writes."""
    path = public_state_path()
    if path is not None and path.is_file():
        return _read_state_file(path)
    return _read_state_file(SYSTEM_STATE)


def _read_state_file(path: Path) -> dict[str, Any]:
    off = {"on": False, "online": False, "updated": 0}
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return off
    if not isinstance(d, dict):
        return off
    try:
        updated = int(d.get("updated") or 0)
    except (TypeError, ValueError):
        updated = 0
    on = d.get("on") is True
    return {"on": on, "online": on and d.get("online") is True, "updated": updated}


# --------------------------------------------------------------------------- #
# Authenticated REST client for the Realtime Database
# --------------------------------------------------------------------------- #

class DbClient:
    """GET / PUT / PATCH with the Firebase ID token carried as ?auth=. SSE for the inbox.
    `token_getter()` returns a fresh ID token (a string) or raises."""

    def __init__(self, db_url: str, token_getter: Callable[[], str]):
        self.db_url = db_url.rstrip("/")
        self._token_getter = token_getter

    def _url(self, path: str) -> str:
        rel = str(path or "").strip("/")
        tok = self._token_getter()
        q = urllib.parse.urlencode({"auth": tok})
        return f"{self.db_url}/{urllib.parse.quote(rel, safe='/')}.json?{q}"

    def put(self, path: str, value: Any) -> None:
        self._write(path, value, "PUT")

    def patch(self, path: str, value: Any) -> None:
        self._write(path, value, "PATCH")

    def _write(self, path: str, value: Any, method: str) -> None:
        raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self._url(path), data=raw, method=method,
                                     headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=NET_TIMEOUT):  # noqa: S310
            return

    def get(self, path: str) -> Any:
        req = urllib.request.Request(self._url(path), method="GET",
                                     headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=NET_TIMEOUT) as resp:  # noqa: S310
            return json.loads(resp.read().decode("utf-8") or "null")

    def stream(self, path: str, on_item: Callable[[str, Any], None], stop: threading.Event,
               idle_timeout: float = 90.0) -> None:
        """Server-Sent Events over the REST endpoint. Calls on_item(key, value) for each child
        put/patch under `path`. Returns when `stop` is set or the connection ends."""
        req = urllib.request.Request(self._url(path), method="GET",
                                     headers={"Accept": "text/event-stream", "User-Agent": USER_AGENT})
        try:
            resp = urllib.request.urlopen(req, timeout=idle_timeout)  # noqa: S310
        except (urllib.error.URLError, OSError):
            return
        try:
            event = None
            for raw in resp:
                if stop.is_set():
                    return
                line = raw.decode("utf-8", "replace").rstrip("\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data = line[5:].strip()
                    if event in ("put", "patch") and data:
                        try:
                            obj = json.loads(data)
                        except ValueError:
                            continue
                        p = str(obj.get("path") or "/")
                        d = obj.get("data")
                        if p == "/" and isinstance(d, dict):
                            for k, v in d.items():
                                on_item(k, v)
                        elif p.strip("/"):
                            on_item(p.strip("/").split("/")[0], d)
        except (urllib.error.URLError, OSError, ValueError):
            return
        finally:
            try:
                resp.close()
            except Exception:
                pass


# --------------------------------------------------------------------------- #
# The link
# --------------------------------------------------------------------------- #

class RemoteLink:
    """Mirrors conversations up and carries website messages down. Off until turned on.

    `token_getter()` must return {"ok": bool, "uid", "id_token" or "custom_token", "db",
    "expires", "reason"} from the account service. `client_factory(db_url, get_token)` builds a
    DbClient (injectable for tests). `ids()` returns (key_hash, machine, name)."""

    def __init__(self, store: Any, runner: Any, token_getter: Callable[[], dict[str, Any]],
                 ids: Callable[[], tuple[str, str, str]],
                 client_factory: Callable[[str, Callable[[], str]], Any] | None = None,
                 version: str = "1.0", enabled_check: Callable[[], bool] | None = None,
                 detail: Callable[[str, str], Any] | None = None):
        self._online_v = False
        self._why_v = ""
        self._lock_fh: Any = None          # held while THIS program carries the link (one per machine)
        self._active = False               # start() was called and stop() was not
        self._take_over = False            # ask the program that carries the link to hand it over
        self.wants_turn = False            # the conversation page: always ask (Allow/Deny must reach its steps)
        self._detail = detail              # (code, detail) -> the root-only detail log; never shown
        self._me = os.urandom(8).hex()     # names this program in a hand-over request
        self._net_fail = 0                 # tries in a row that got no answer (drives the calm waiting)
        self._net_backoff = 0.0
        self.store = store
        self.runner = runner
        self._token_getter = token_getter
        self._ids = ids
        self._client_factory = client_factory or (lambda db, gt: DbClient(db, gt))
        self.version = version
        self._enabled_check = enabled_check or (lambda: True)
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._client: Any = None
        self._uid = ""
        self._tok = ""
        self._tok_exp = 0
        self._pushed: dict[str, int] = {}     # sid -> highest item n sent
        self._meta_sig: dict[str, str] = {}   # sid -> last meta signature sent
        self._done: dict[str, int] = {}       # cid -> ts handled; persisted so a restart never repeats a message
        try:
            _saved = self._load_state().get("done")
            if isinstance(_saved, dict):
                self._done = {str(k): int(v) for k, v in _saved.items()}
        except Exception:
            pass
        self._signin_fail = 0          # consecutive sign-in failures (drives the back-off)
        self._signin_backoff = 0.0     # seconds to wait before asking for a sign-in again; 0 when signed in

    # -- what other programs may know --------------------------------------- #

    @property
    def _online(self) -> bool:
        return self._online_v

    @_online.setter
    def _online(self, value: bool) -> None:
        value = bool(value)
        changed = value != self._online_v
        self._online_v = value
        if changed:
            self._publish()

    @property
    def _why(self) -> str:
        return self._why_v

    @_why.setter
    def _why(self, value: str) -> None:
        value = str(value or "")
        if value == self._why_v:
            return
        self._why_v = value
        if self.carrying():
            # kept beside the on/off setting so Settings can say why, in a fixed sentence
            self._save_state(why=reason_code(value))
        if value and self._detail is not None:
            try:
                self._detail(reason_code(value) or "fault", "the link could not connect: " + value[:80])
            except Exception:
                pass

    def carrying(self) -> bool:
        """True while this program is the one that carries the link."""
        return self._lock_fh is not None

    def active(self) -> bool:
        return self._active

    def _publish(self) -> None:
        # Only the program that carries the link writes the state file, and only while it does:
        # under the same lock as stop(), so a loop that is just ending cannot put the file back
        # after stop() or close() dealt with it.
        with self._lock:
            if self.carrying():
                write_public_state(self.is_on(), self._online_v)

    # -- one program per machine carries the link ---------------------------- #

    def _take_lock(self) -> bool:
        """Two programs (the page and the one with no window) must never both run a message from
        the website. Whoever holds this lock carries the link; the other waits."""
        with self._lock:
            if self._lock_fh is not None:
                return True
            try:
                import fcntl
            except ImportError:
                self._lock_fh = True       # no such lock on this system: one program is assumed
                return True
            try:
                LINK_STATE.parent.mkdir(parents=True, exist_ok=True)
                fh = open(LINK_STATE.parent / "link.lock", "a+")
            except OSError:
                self._why = "no_access"
                return False
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                fh.close()
                return False
            self._lock_fh = fh
            try:
                (LINK_STATE.parent / "link.turn").unlink()
            except OSError:
                pass
            return True

    def _drop_lock(self) -> None:
        with self._lock:
            fh, self._lock_fh = self._lock_fh, None
            if fh is not None and fh is not True:
                try:
                    fh.close()             # closing the file gives the lock back
                except OSError:
                    pass

    def _ask_for_turn(self) -> None:
        try:
            tmp = LINK_STATE.parent / "link.turn.tmp"
            tmp.write_text(json.dumps({"by": self._me, "ts": _now()}) + "\n", encoding="utf-8")
            os.replace(tmp, LINK_STATE.parent / "link.turn")
        except OSError:
            pass

    def turn_wanted(self) -> bool:
        """Another program (the conversation page) asked to carry the link from now on."""
        try:
            d = json.loads((LINK_STATE.parent / "link.turn").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        if not isinstance(d, dict) or d.get("by") == self._me:
            return False
        try:
            return 0 <= _now() - int(d.get("ts") or 0) <= TURN_WANTED_AGE
        except (TypeError, ValueError):
            return False

    def allowed(self) -> bool:
        """The license (and the vendor's switch) includes remote control."""
        try:
            return bool(self._enabled_check())
        except Exception:
            return False

    def setting_off_if_plan_lost(self) -> bool:
        """The saved setting becomes off when the license is known not to include remote control
        any more (settle_setting). True when it was switched off here."""
        return bool(settle_setting())

    # -- state ------------------------------------------------------------- #

    def _load_state(self) -> dict[str, Any]:
        try:
            d = json.loads(LINK_STATE.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self, **fields: Any) -> None:
        # Load-change-replace under the lock (RLock, so nested calls are fine): otherwise the
        # mirror thread saving "pushed" can write back a stale "done" list over a newer one.
        # The same holds between programs (Settings turning it off while the link saves what it
        # sent): update_saved_state() does the load-change-replace under a lock on a file.
        with self._lock:
            update_saved_state(fields)

    def is_on(self) -> bool:
        return bool(self._load_state().get("on"))

    def status(self) -> dict[str, Any]:
        on = self.is_on()
        online, why = self._online, self._why
        if on and not self.carrying():
            # another program on this machine carries the link: say what it says
            peer = read_public_state()
            online = bool(peer["on"] and peer["online"] and _now() - peer["updated"] <= ONLINE_WINDOW)
            why = why or str(self._load_state().get("why") or "")
        return {"on": on, "account": bool(self._uid) or self._probe_account(),
                "online": bool(on and online), "why": why}

    def _probe_account(self) -> bool:
        # cheap: has the account service ever returned a uid for us (cached in state)
        return bool(self._load_state().get("account"))

    def set_on(self, on: bool) -> dict[str, Any]:
        if on:
            if not self._enabled_check():
                return {"on": False, "account": False, "online": False, "why": "off"}
            self._save_state(on=True)
            self.start()
        else:
            was_carrying = self.carrying()
            self._save_state(on=False)
            self.stop()
            if was_carrying or self._client is not None:
                self._mark_off()       # the program that carries the link tells the account; nobody else signs in for it
        return self.status()

    # -- sign-in ----------------------------------------------------------- #

    def _fresh_token(self) -> str:
        # One lock around the whole sign-in: the two loops cannot both ask (and both count a
        # failure) at once; the second waits and reuses the first's result.
        with self._lock:
            if self._tok and _now() < self._tok_exp - TOKEN_EARLY:
                return self._tok
            ans = self._token_getter()
            if not ans or not ans.get("ok"):
                self._why = str((ans or {}).get("reason") or "unavailable")
                self._note_signin_fail()
                raise RuntimeError("no sign-in")
            tok = ans.get("id_token") or ans.get("custom_token") or ""
            if not tok:
                self._why = "unavailable"
                self._note_signin_fail()
                raise RuntimeError("no token")
            self._tok = tok
            self._tok_exp = _now() + int(ans.get("expires") or 3600)
            self._uid = str(ans.get("uid") or self._uid)
            db = str(ans.get("db") or "")
            if db and self._client is None:
                self._client = self._client_factory(db, self._fresh_token)
            self._signin_fail = 0            # a good sign-in clears the back-off and any stale reason
            self._signin_backoff = 0.0
            self._why = ""
        self._save_state(account=True, uid=self._uid)
        return tok

    def _note_signin_fail(self) -> None:
        # Grow the wait so a refused laptop (bad proof, not activated, remote off) does not ask the
        # account service every second: 30s, doubling to at most 5 min; reset on a good sign-in.
        self._signin_backoff = min(SIGNIN_BACKOFF_MAX, SIGNIN_BACKOFF_MIN * (2 ** min(self._signin_fail, 4)))
        self._signin_fail += 1

    def _note_net_fail(self) -> None:
        # No answer from the database or the website: wait 30s, doubling to at most 5 min, so a
        # laptop with no way out (or a website that is not there yet) stays calm. A sign-in the
        # service refused has its own wait above; the longer of the two counts.
        self._net_backoff = min(NET_BACKOFF_MAX, NET_BACKOFF_MIN * (2 ** min(self._net_fail, 4)))
        self._net_fail += 1

    def _note_net_ok(self) -> None:
        self._net_fail = 0
        self._net_backoff = 0.0

    def _wait_time(self, least: float) -> float:
        return max(least, self._signin_backoff, self._net_backoff)

    def _ensure_client(self) -> Any:
        self._fresh_token()
        return self._client

    # -- lifecycle --------------------------------------------------------- #

    def start(self, take_over: bool | None = None) -> None:
        """Carry the link from this program. When another program on this machine carries it
        already, wait for it (and with take_over, ask it to hand the link over). Left out,
        take_over is `self.wants_turn` (the conversation page sets that)."""
        if take_over is None:
            take_over = self.wants_turn
        with self._lock:
            # Give each start its own stop event + threads. An old inbox stream can still be
            # blocking (up to ~90s); without this, start() would return early with _stop set,
            # so nothing new ran while the status said "on".
            self._stop.set()
            stop = threading.Event()
            self._stop = stop
            self._active = True
            self._take_over = bool(take_over)
            if self._take_lock():
                self._start_loops(stop)
            else:
                if self._take_over:
                    self._ask_for_turn()
                self._threads = [threading.Thread(target=self._wait_for_turn, args=(stop,), daemon=True)]
                self._threads[0].start()

    def _start_loops(self, stop: threading.Event) -> None:
        self._net_fail, self._net_backoff = 0, 0.0
        self._threads = [
            threading.Thread(target=self._mirror_loop, args=(stop,), daemon=True),
            threading.Thread(target=self._inbox_loop, args=(stop,), daemon=True),
        ]
        for t in self._threads:
            t.start()
        self._publish()

    def _wait_for_turn(self, stop: threading.Event) -> None:
        while not stop.wait(LOCK_POLL):
            with self._lock:
                if stop.is_set() or self._stop is not stop:
                    return
                if self._take_lock():
                    self._start_loops(stop)
                    return
                if self._take_over:
                    self._ask_for_turn()

    def stop(self, _leaving: bool = False) -> None:
        with self._lock:
            self._stop.set()
            self._active = False
            was = self.carrying()
            self._online_v = False
            # Written (or taken away) BEFORE the lock is given back, so it can never land on
            # top of what the next program to carry the link writes.
            if was and _leaving:
                clear_public_state()
            elif was:
                write_public_state(self.is_on(), False)
            self._drop_lock()

    def close(self) -> None:
        """The program ends: stop, and take the state file away if it was ours (missing = off)."""
        self.stop(_leaving=True)

    def _mark_off(self) -> None:
        try:
            _, machine, _ = self._ids()
            client = self._ensure_client()
            client.patch(f"spectranox/remote/{self._uid}/devices/{machine}", {"on": False, "seen": _now()})
        except Exception:
            pass

    # -- push conversations up -------------------------------------------- #

    def _mirror_loop(self, stop: threading.Event) -> None:
        last_beat = 0
        last_note = 0
        while not stop.is_set():
            signed_in = False
            try:
                if _now() - last_note >= HEARTBEAT:
                    last_note = _now()
                    if not stop.is_set():
                        self._publish()            # keeps "updated" fresh for the top bar
                _, machine, name = self._ids()
                client = self._ensure_client()
                signed_in = True
                now = _now()
                if now - last_beat >= HEARTBEAT:
                    client.put(f"spectranox/remote/{self._uid}/devices/{machine}",
                               {"name": name[:60], "seen": now, "version": self.version, "on": True})
                    last_beat = now
                    if not stop.is_set():
                        self._online = True
                base = f"spectranox/remote/{self._uid}/sessions/{machine}"
                for s in self.store.list_sessions():
                    sid = s["sid"]
                    meta_sig = json.dumps([s.get("title"), s.get("state"), s.get("updated")], sort_keys=True)
                    if self._meta_sig.get(sid) != meta_sig:
                        client.put(f"{base}/{sid}/meta", {"title": s.get("title", ""), "created": s.get("created", 0),
                                                          "updated": s.get("updated", 0), "state": s.get("state", "idle")})
                        self._meta_sig[sid] = meta_sig
                    after = self._pushed.get(sid, 0)
                    for it in self.store.items(sid, after):
                        n = int(it.get("n", 0))
                        payload = {k: v for k, v in it.items() if k != "n"}
                        client.put(f"{base}/{sid}/items/{n}", payload)
                        self._pushed[sid] = n
                        self._save_state(pushed=self._pushed)
                self._note_net_ok()
            except Exception as exc:
                if not stop.is_set():
                    self._online = False
                last_beat = 0                      # say "here again" as soon as it answers
                if signed_in:
                    self._note_net_fail()          # signed in, but the database did not answer
                if not self._why:
                    self._why = "unavailable"
            stop.wait(self._wait_time(PUSH_POLL))

    # -- receive messages from the website -------------------------------- #

    def _inbox_loop(self, stop: threading.Event) -> None:
        quick = 0
        while not stop.is_set():
            try:
                _, machine, _ = self._ids()
                client = self._ensure_client()
                base = f"spectranox/remote/{self._uid}"
                # learn which messages are already finished (also across a restart) so one is never re-run
                try:
                    done_db = client.get(f"{base}/done/{machine}") or {}
                    if isinstance(done_db, dict):
                        with self._lock:
                            for c in done_db:
                                self._done.setdefault(str(c), _now())
                except Exception:
                    pass
                path = f"{base}/inbox/{machine}"
                existing = client.get(path) or {}
                if isinstance(existing, dict):
                    for cid, msg in sorted(existing.items()):
                        if stop.is_set():
                            break
                        self._apply(cid, msg)
                began = time.monotonic()
                client.stream(path, lambda cid, msg: (not stop.is_set()) and self._apply(cid, msg), stop)
                if not stop.is_set() and time.monotonic() - began < 1.0:
                    quick += 1                     # the stream ended at once: it is not really there
                else:
                    quick = 0
            except Exception:
                quick += 1
                if not self._why:
                    self._why = "unavailable"
            # A stream that keeps ending at once must not be asked for again every two seconds.
            least = 2.0 if quick == 0 else min(NET_BACKOFF_MAX, NET_BACKOFF_MIN * (2 ** min(quick - 1, 4)))
            stop.wait(self._wait_time(least))

    def _apply(self, cid: str, msg: Any) -> None:
        if not _CID_RE.match(str(cid or "")) or not isinstance(msg, dict):
            return
        # Claim atomically: check AND mark in one lock block (before the age check) so an old and
        # a new inbox thread just after off/on cannot both get past the check and run it twice.
        with self._lock:
            if cid in self._done:
                return
            self._remember_done(cid)
        ts = int(msg.get("ts", 0))
        if ts and _now() - ts > INBOX_MAX_AGE:
            self._finish(cid, False, "too old")
            return
        kind = msg.get("k")
        sid = str(msg.get("sid") or "")
        ok, why = False, "unknown"
        try:
            if kind == "say":
                if sid == "new" or not self.store.exists(sid):
                    sid = self.store.create()
                res = self.runner.say(sid, str(msg.get("text") or ""), origin="remote")
                ok, why = bool(res.get("ok")), str(res.get("why") or "")
            elif kind == "answer":
                res = self.runner.answer(sid, str(msg.get("ask") or ""), bool(msg.get("allow")), origin="remote")
                ok, why = bool(res.get("ok")), str(res.get("why") or "")
            elif kind == "stop":
                res = self.runner.stop(sid)
                ok, why = bool(res.get("ok")), ""
        except Exception:
            ok, why = False, "error"
        self._finish(cid, ok, why)

    def _finish(self, cid: str, ok: bool, why: str) -> None:
        self._remember_done(cid)
        try:
            _, machine, _ = self._ids()
            client = self._ensure_client()
            client.put(f"spectranox/remote/{self._uid}/done/{machine}/{cid}",
                       {"ts": _now(), "ok": bool(ok), "why": why[:120]})
        except Exception:
            pass

    def _remember_done(self, cid: str) -> None:
        # Persist the handled cid (kept at least INBOX_MAX_AGE) so a restart's catch-up skips it.
        with self._lock:
            self._done[str(cid)] = _now()
            cutoff = _now() - INBOX_MAX_AGE
            self._done = {c: t for c, t in self._done.items() if t >= cutoff}
            self._save_state(done=dict(self._done))


# --------------------------------------------------------------------------- #
# Building the real link from the device's own modules (integration glue)
# --------------------------------------------------------------------------- #

def _sibling(name: str):
    import importlib.util
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", "/workspace/llm"):
        path = os.path.join(base, name + ".py")
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules[name] = mod
            return mod
    raise ImportError(name)


def _signed_remote_url() -> str:
    """The remote sign-in address from the signed config (endpoints.remote), or '' if not set yet.
    Kept separate from endpoints.account, which also serves register/recovery/credits."""
    try:
        control = _sibling("spectranox_control")
        eps = control.endpoints() if hasattr(control, "endpoints") else {}
        url = str((eps or {}).get("remote") or "").strip()
        return url if url.lower().startswith("https://") else ""
    except Exception:
        return ""


def _post_remote_token(url: str, body: dict) -> dict:
    """POST the licence proof and return the service's JSON, surfacing the real reason on a 4xx so
    the laptop can tell 'proof_failed' from 'not_activated' instead of a blanket 'unavailable'."""
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=NET_TIMEOUT) as resp:  # noqa: S310
            d = json.loads(resp.read().decode("utf-8") or "{}")
            return d if isinstance(d, dict) else {"ok": False, "reason": "unavailable"}
    except urllib.error.HTTPError as exc:
        try:
            d = json.loads((exc.read() or b"").decode("utf-8") or "{}")
            if isinstance(d, dict):
                err = d.get("error")
                if isinstance(err, dict) and err.get("code"):
                    return {"ok": False, "reason": str(err["code"])}
                if "ok" in d or "reason" in d:
                    return d
        except Exception:
            pass
        return {"ok": False, "reason": "unavailable"}
    except Exception:
        return {"ok": False, "reason": "unavailable"}


def build_link(store: Any, runner: Any) -> "RemoteLink":
    """Wire a RemoteLink to this machine's guard, account and control modules. The pieces are
    injected so the class itself stays testable; this glue is covered by the test-machine run."""
    import socket as _socket

    guard = _sibling("spectranox_guard")
    account = _sibling("spectranox_account")

    def ids() -> tuple[str, str, str]:
        key_hash = ""
        try:
            key_hash = guard.license_key_hash(guard.stored_license_key() or "")
        except Exception:
            try:
                key_hash = (guard.load_license() or {}).get("key_hash", "")
            except Exception:
                key_hash = ""
        machine = guard.machine_id()
        try:
            name = _socket.gethostname() or "Spectranox laptop"
        except Exception:
            name = "Spectranox laptop"
        return key_hash, machine, name

    def token_getter() -> dict[str, Any]:
        # Ask for a short-lived Firebase sign-in, sending the licence proof the device already
        # holds (never the licence key itself). Prefer the signed remote address
        # (endpoints.remote, e.g. the website's device-remote.php, which also accepts the
        # /device/v1/remote/token suffix); fall back to the account service until it is set.
        try:
            key_hash, machine = account._ids()
            body = {"key_hash": key_hash, "machine": machine, "token": account.stored_token()}
            url = _signed_remote_url()
            if url:
                ans = _post_remote_token(url.rstrip("/") + "/device/v1/remote/token", body)
                if isinstance(ans, dict):
                    return ans
            ans = account._post("remote/token", body)
            if isinstance(ans, dict):
                return ans
        except Exception:
            pass
        return {"ok": False, "reason": "unavailable"}

    version = "1.0"
    try:
        version = guard.os_version() or "1.0"
    except Exception:
        pass
    return RemoteLink(store, runner, token_getter=token_getter, ids=ids,
                      version=version, enabled_check=feature_allowed, detail=_detail)


def _not_included(code: str, label: str) -> dict[str, Any]:
    return {"included": False, "edition_label": label, "code": code, "reason": _NOT_INCLUDED[code]}


def remote_included(entitlements: Any = None) -> dict[str, Any]:
    """THE decision whether this computer's license includes remote control and the AI Chat page.
    Every screen, the terminal command and the root service ask this one function.

    {"included": bool, "edition_label": str, "code": str, "reason": str}. code and reason are
    "" when it is included; otherwise code is "plan" (the plan does not have it), "license"
    (the vendor switched it off for this license) or "ended" (the license is not usable right
    now), and reason is the fixed sentence for it.

    The rule: a license that is not usable includes nothing, and a computer with no license
    does not have it. For a usable license the vendor's signed switch (features.remote) decides
    when it is there: only a plain yes turns it on. When the signed config says nothing, it
    comes with the editions of rank PAID_MIN_RANK and higher (Security, Ultimate) and not with
    the Free edition. Anything that cannot be read counts as "not included".

    `entitlements` is what spectranox_control.entitlements() answers (read here when left out)."""
    ent = entitlements
    if ent is None:
        ent = _read_entitlements()
    if not isinstance(ent, dict):
        return _not_included("plan", "")
    label = str(ent.get("edition_label") or "")[:60]
    status = str(ent.get("status") or "")
    if ent.get("licensed") is not True:
        # no license at all is a matter of the plan; a license that ended or was stopped is said so
        return _not_included("plan" if status in ("", "unlicensed") else "ended", label)
    feats = ent.get("features") if isinstance(ent.get("features"), dict) else {}
    rank = ent.get("edition_rank")
    paid = isinstance(rank, int) and not isinstance(rank, bool) and rank >= PAID_MIN_RANK
    said = feats.get("remote")
    if said is True:
        return {"included": True, "edition_label": label, "code": "", "reason": ""}
    if said is not None:
        return _not_included("license" if paid else "plan", label)
    if paid:
        return {"included": True, "edition_label": label, "code": "", "reason": ""}
    return _not_included("plan", label)


def feature_allowed() -> bool:
    """remote_included() as a plain yes or no (for the link's own check)."""
    return remote_included()["included"] is True


def _read_entitlements() -> Any:
    """What the license of this computer gives, or None when it cannot be read right now."""
    try:
        return _sibling("spectranox_control").entitlements()
    except Exception:
        return None


def plan_lost() -> str:
    """Why the license of this computer is KNOWN not to include remote control: one of
    PLAN_CODES, or "" when it includes it. Also "" when the license cannot be read right now:
    a moment in which nothing can be read is not a lost plan, and nothing is switched off for it."""
    ent = _read_entitlements()
    if not isinstance(ent, dict):
        return ""
    inc = remote_included(ent)
    if inc.get("included") is True:
        return ""
    code = inc.get("code")
    return code if code in PLAN_CODES else "plan"


def settle_setting() -> str:
    """Remote control was on and the plan that included it is gone (or the license ended): save
    the setting as off, so that nothing starts again by itself after a later upgrade; the person
    turns it on again. For the root service and the link (only root can write the setting).
    Returns why it was switched off (one of PLAN_CODES), or "" when nothing was changed.
    Never raises."""
    try:
        if _saved_state().get("on") is not True:
            return ""
        code = plan_lost()
        if not code:
            return ""
        if not _save_setting(False):
            _detail("no_access", "the remote control setting could not be written")
            return ""
        _detail("plan_lost", "remote control was on; the license does not include it any more: saved as off")
        return code
    except Exception:
        return ""


def paid_plans(fetched: Any = None) -> list[dict[str, str]]:
    """The plans that include remote control, for an upgrade screen: [{"label", "price"}].
    `fetched` is an answer of spectranox_plans.fetch(); its plans of rank PAID_MIN_RANK and
    higher are named with their prices. Without it (or when it has none) the two names stand
    alone, with no price."""
    out: list[dict[str, str]] = []
    plans = fetched.get("plans") if isinstance(fetched, dict) and fetched.get("ok") is True else None
    for p in plans if isinstance(plans, list) else []:
        if not isinstance(p, dict) or p.get("free") is True:
            continue
        rank = p.get("rank")
        if not isinstance(rank, int) or isinstance(rank, bool) or rank < PAID_MIN_RANK:
            continue
        label = str(p.get("label") or "")[:60]
        price = " ".join(str(p.get(k) or "") for k in ("price_text", "per_text")).strip()[:60]
        if label:
            out.append({"label": label, "price": price})
    return out[:4] or [{"label": label, "price": ""} for label in PAID_PLAN_LABELS]


def plans_command() -> list[str] | None:
    """The fixed list of arguments that opens the License page of Settings at the plans, or
    None when Settings is not on this computer. Never a shell, nothing from outside in it."""
    import shutil
    name = PLANS_COMMAND[0]
    found = shutil.which(name)
    if not found:
        found = next((os.path.join(d, name) for d in PLANS_COMMAND_DIRS
                      if os.access(os.path.join(d, name), os.X_OK)), None)
    return [found] + list(PLANS_COMMAND[1:]) if found else None


def _detail(code: str, detail: str = "") -> None:
    """The detail of a fault, for root only (the detail log). Never raises, never prints."""
    try:
        _sibling("spectranox_guard").detail_log("remote", code, detail)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Keeping the link going with no window ("spectranox-chat --link")
# --------------------------------------------------------------------------- #

def run_headless(link: "RemoteLink", stop: threading.Event, poll: float = 2.0,
                 busy: Callable[[], bool] | None = None, check_every: float = 60.0) -> str:
    """Carry the link until remote control is turned off, the license stops including it, the
    conversation page asks to carry it instead, or `stop` is set. Returns why it ended:
    "off", "license", "turn" or "stopped". While remote control is off this returns at once:
    nothing is started and nothing is sent anywhere."""
    if not link.is_on():
        return "off"
    if not link.allowed():
        _setting_off_for(link)                 # the plan does not include it any more: saved as off
        return "license"
    link.start()
    ended = "stopped"
    last_check = time.monotonic()
    try:
        while not stop.wait(poll):
            if not link.is_on():
                ended = "off"
                break
            if time.monotonic() - last_check >= check_every:
                last_check = time.monotonic()
                if not link.allowed():
                    ended = "license"
                    break
            if link.turn_wanted() and not (busy and busy()):
                ended = "turn"                 # never in the middle of a step the AI is doing
                break
    finally:
        was_carrying = link.carrying()
        if ended == "stopped" and not link.is_on():
            ended = "off"                      # stopped by the service right after it was turned off
        if ended in ("off", "license") and was_carrying:
            link._mark_off()                   # tell the account that this laptop is off now
        if ended == "license":
            _setting_off_for(link)             # so nothing starts again by itself after an upgrade
        link.close()
    return ended


def _setting_off_for(link: Any) -> None:
    """The link found that the license does not include remote control any more: let it save
    the setting as off (RemoteLink.setting_off_if_plan_lost). Never raises."""
    try:
        save = getattr(link, "setting_off_if_plan_lost", None)
        if callable(save):
            save()
    except Exception:
        pass


def autostart_entry() -> str:
    """The text of the login entry (file name AUTOSTART_NAME, for /etc/xdg/autostart). It starts
    the link with no window at login; that program ends at once, without building or sending
    anything, unless the user has turned remote control on."""
    return ("[Desktop Entry]\n"
            "Type=Application\n"
            "Name=Spectranox Remote Control\n"
            "Comment=Keeps remote control connected while it is turned on\n"
            f"Exec=/usr/local/bin/{LINK_COMMAND} --link\n"
            "OnlyShowIn=XFCE;\n"
            "NoDisplay=true\n"
            "Terminal=false\n"
            "X-GNOME-Autostart-enabled=true\n")


# --------------------------------------------------------------------------- #
# The small interface for Settings, the top bar, the terminal command and the AI
# --------------------------------------------------------------------------- #

def _saved_state() -> dict[str, Any]:
    try:
        d = json.loads(LINK_STATE.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def update_saved_state(fields: dict[str, Any]) -> bool:
    """Load the saved state, change `fields`, replace the file: in one step for every program on
    this machine (a lock on a file beside it), so one program never writes an older "on" or
    "done" back over a newer one. Mode 0600. True when it was written. Never raises."""
    try:
        import fcntl
    except ImportError:
        fcntl = None                               # type: ignore[assignment]
    try:
        if not LINK_STATE.parent.is_dir():
            LINK_STATE.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(LINK_STATE.parent, 0o700)     # the folder of the conversations: root only
        guard_fh = open(LINK_STATE.parent / "link.save", "a+")
    except OSError:
        return False
    try:
        if fcntl is not None:
            fcntl.flock(guard_fh.fileno(), fcntl.LOCK_EX)
        d = _saved_state()
        d.update(fields)
        tmp = LINK_STATE.with_suffix(".json.tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(d, sort_keys=True) + "\n")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, LINK_STATE)
        return True
    except OSError:
        return False
    finally:
        try:
            guard_fh.close()
        except OSError:
            pass


def _save_setting(on: bool) -> bool:
    """Write only the on/off setting, keeping everything else in the file. True when it is kept."""
    fields: dict[str, Any] = {"on": bool(on)}
    if not on:
        fields["why"] = ""
    return update_saved_state(fields) and (_saved_state().get("on") is True) is bool(on)


def _link_is_carried() -> bool:
    """Some program on this machine carries the link right now."""
    try:
        import fcntl
    except ImportError:
        return False
    try:
        fh = open(LINK_STATE.parent / "link.lock", "a+")
    except OSError:
        return False
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return True
    finally:
        fh.close()
    return False


def _unit_installed() -> bool:
    """This system runs systemd and has the remote link's unit."""
    return os.path.isdir("/run/systemd/system") and any(
        os.path.isfile(os.path.join(base, UNIT_NAME)) for base in UNIT_PATHS)


def _start_unit() -> bool:
    import subprocess
    try:
        return subprocess.run(["systemctl", "--no-block", "start", UNIT_NAME],   # noqa: S603,S607
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=30, check=False).returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def _start_link_program() -> bool:
    """Start the program that carries the link with no window: the root service where the system
    has it, otherwise "spectranox-chat --link" on its own, so it lives on after the window that
    asked. Root only: an ordinary user asks the control service (remote_set_on)."""
    import shutil
    import subprocess
    if is_root() and _unit_installed():
        return _start_unit()
    here = os.path.dirname(os.path.abspath(__file__))
    found = shutil.which(LINK_COMMAND) or ""
    if found:
        cmd = [found, "--link"]
    else:
        script = os.path.join(here, LINK_COMMAND + ".py")
        if not os.path.isfile(script):
            return False
        cmd = [sys.executable or "python3", script, "--link"]
    try:
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,   # noqa: S603
                         stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        return True
    except (OSError, ValueError):
        return False


def link_owner() -> int:
    """The user id of the person who turned remote control on (0 = root). The link carries that
    person's conversations and nobody else's. Root only can read it; never shown, never sent."""
    v = _saved_state().get("owner")
    return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0


def account_linked() -> bool:
    """This laptop can sign in to an account: it holds the proof of its license, and it is
    registered to an account (or accounts are made on the website, or it signed in before).
    Reads local files only. When the account part is missing, the answer is no."""
    try:
        account = _sibling("spectranox_account")
        if not account.stored_token():
            return False
        state = account.local_state()
        state = state if isinstance(state, dict) else {}
    except Exception:
        return False
    return (state.get("registered") is True or state.get("ask") is False
            or _saved_state().get("account") is True)


def turn_on_refusal() -> str:
    """Why remote control may not be turned on: "license" (the plan or the license does not
    include it), "ended" (the license is not usable right now), "account", or "" when it may."""
    inc = remote_included()
    if inc.get("included") is not True:
        return "ended" if inc.get("code") == "ended" else "license"
    if not account_linked():
        return "account"
    return ""


def _service_call(op: str, args: dict[str, Any]) -> Any:
    return _sibling("spectranox_control").call(op, args)


def _from_service(op: str, args: dict[str, Any], call: Callable[[str, dict[str, Any]], Any] | None) -> dict[str, Any]:
    """Ask the root control service. Its answer, or {"ok": False, "code", "reason"} with a fixed
    sentence when it did not answer or said no. Never raises; nothing of the fault is shown."""
    try:
        got = (call or _service_call)(op, args)
    except Exception as exc:
        code = str(getattr(exc, "code", "") or "")
        if code == "rate":
            return _answer(False, "rate")
        if code == "denied":
            return _answer(False, "no_access")
        _detail("not_ready", f"the control service did not answer {op}: {type(exc).__name__}")
        return _answer(False, "not_ready")
    return got if isinstance(got, dict) else _answer(False, "not_ready")


def _clean_status(got: dict[str, Any]) -> dict[str, Any]:
    """An answer of remote.status in the agreed shape; the sentence is always one of ours."""
    on = got.get("on") is True
    code = str(got.get("code") or "")
    if code not in _SENTENCES:
        code = "connecting" if on else "off"
    return {"on": on, "online": on and got.get("online") is True, "account": got.get("account") is True,
            "code": code, "reason": reason_sentence(code)}


def remote_is_on(call: Callable[[str, dict[str, Any]], Any] | None = None) -> bool:
    """Has remote control been turned on? Root reads one small file and asks nobody. An ordinary
    user cannot read that file: the root control service is asked, and when it does not answer,
    the state file for everyone decides."""
    if is_root():
        return _saved_state().get("on") is True or (not _can_read_setting() and read_public_state()["on"])
    got = _from_service(OP_STATUS, {}, call)
    if "on" in got:
        return got.get("on") is True
    return read_public_state()["on"]


def _can_read_setting() -> bool:
    try:
        return os.access(LINK_STATE.parent, os.R_OK | os.X_OK)
    except OSError:
        return False


def _answer(ok: bool, code: str) -> dict[str, Any]:
    return {"ok": bool(ok), "code": code, "reason": reason_sentence(code)}


def remote_set_on(on: bool, start_program: Callable[[], bool] | None = None,
                  call: Callable[[str, dict[str, Any]], Any] | None = None) -> dict[str, Any]:
    """Turn remote control on or off. {"ok", "code", "reason"}: "reason" is a fixed sentence.
    Off: the program that carries the link sees it within seconds, tells the account and ends.
    On: refused when the license does not include it or no account is linked; otherwise the
    setting is kept and the link is started with no window (it signs in by itself and waits
    calmly if it cannot).

    Root does this directly. An ordinary user cannot (the setting, the conversations and the
    proof of the license are root only): the root control service is asked, and it does the
    same for the user the system reports as the caller."""
    if not is_root():
        got = _from_service(OP_SET, {"on": bool(on)}, call)
        code = str(got.get("code") or "")
        if code not in _SENTENCES:
            code = "not_ready"
            got = {"ok": False}
        return _answer(got.get("ok") is True and code in ("off", "connecting", "on"), code)
    if not on:
        if not remote_is_on() and not _saved_state():
            return _answer(True, "off")            # never turned on: nothing to change
        if not _save_setting(False):
            _detail("no_access", "the remote control setting could not be written")
            return _answer(False, "no_access")
        return _answer(True, "off")
    refusal = turn_on_refusal()
    if refusal:
        return _answer(False, refusal)
    if not _save_turned_on(0):
        _detail("no_access", "the remote control setting could not be written")
        return _answer(False, "no_access")
    if not _link_is_carried():
        if not (start_program or _start_link_program)():
            _detail("no_start", "the link program could not be started")
    return _answer(True, "connecting")


def _save_turned_on(uid: int) -> bool:
    """Keep "on". Turned on from off, it belongs to `uid` from now on; while it is on, the person
    it belongs to does not change."""
    fields: dict[str, Any] = {"on": True}
    if _saved_state().get("on") is not True:
        fields["owner"] = int(uid)
    return update_saved_state(fields) and _saved_state().get("on") is True


def service_set_on(on: bool, uid: int, start: Callable[[], bool], stop: Callable[[], bool]) -> dict[str, Any]:
    """What the root control service does for remote.set. `uid` is the caller as the system
    reports it. `start` / `stop` start and stop the root service that carries the link.
    {"ok", "code", "reason"}; nothing is changed when turning on is refused."""
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        return _answer(False, "no_access")
    if not on:
        if _saved_state() and not _save_setting(False):
            _detail("no_access", "the remote control setting could not be written")
            return _answer(False, "no_access")
        stop()                                     # it also ends by itself within seconds
        return _answer(True, "off")
    refusal = turn_on_refusal()
    if refusal:
        return _answer(False, refusal)
    saved = _saved_state()
    if saved.get("on") is True and uid != 0 and link_owner() != uid:
        return _answer(False, "no_access")         # another person's remote control is on
    was_on = saved.get("on") is True
    if not _save_turned_on(uid):
        _detail("no_access", "the remote control setting could not be written")
        return _answer(False, "no_access")
    if not start():
        _detail("no_start", "the remote link service could not be started")
        if not was_on:
            _save_setting(False)                   # nothing carries it: do not leave it "on"
        return _answer(False, "not_started")
    return _answer(True, "connecting")


def remote_status(call: Callable[[str, dict[str, Any]], Any] | None = None) -> dict[str, Any]:
    """{"on", "online", "account", "code", "reason"}: THE function for every program that wants
    to know about remote control (Settings, the top bar, the terminal, the AI). "account": this
    laptop has signed in to the user's account before. "reason" is one fixed sentence a person
    can read. Root reads the files on this machine and asks nobody; an ordinary user gets the
    same answer from the root control service, and when that does not answer, what the state
    file for everyone says."""
    if is_root():
        return local_status()
    got = _from_service(OP_STATUS, {}, call)
    if "on" in got:
        return _clean_status(got)
    peer = read_public_state()
    on = bool(peer["on"])
    online = bool(on and peer["online"] and 0 <= _now() - peer["updated"] <= ONLINE_WINDOW)
    code = "on" if online else ("connecting" if on else str(got.get("code") or "not_ready"))
    return {"on": on, "online": online, "account": False, "code": code, "reason": reason_sentence(code)}


def local_status() -> dict[str, Any]:
    """remote_status() as root works it out, from the files on this machine (the control service
    answers remote.status with this).

    When remote control was on and the license no longer includes it, the setting is saved as
    off first (settle_setting), and the answer is "off": it does not come back by itself."""
    settle_setting()
    saved = _saved_state()
    on = _saved_state().get("on") is True or (not _can_read_setting() and read_public_state()["on"])
    account = saved.get("account") is True
    inc = remote_included()
    refused = "" if inc.get("included") is True else ("ended" if inc.get("code") == "ended" else "license")
    if not on:
        code = refused or "off"
        return {"on": False, "online": False, "account": account, "code": code,
                "reason": reason_sentence(code)}
    peer = read_public_state()
    online = bool(peer["on"] and peer["online"] and 0 <= _now() - peer["updated"] <= ONLINE_WINDOW)
    if online:
        code = "on"
    elif refused:
        code = refused
    else:
        code = reason_code(saved.get("why")) or "connecting"
    return {"on": True, "online": online, "account": account, "code": code,
            "reason": reason_sentence(code)}
