"""Spectranox OS: opening the Spectranox website already signed in (docs/WEBSITE-SIGN-IN.md).

A person presses Upgrade, Buy credits or Account and lands on the right page of the website,
signed in. The first time on a laptop they sign in on the website and press "Connect this
laptop"; after that it is automatic.

Only the root control service uses this module. It sends the proof of the license and a random
secret of this laptop and this system user; the program that asked gets the address to open,
or a plain status, and never the proof, the secret or a code.

  * The secret is kept for each system user, root only (0600), and made on first use. Who the
    user is comes from the socket's peer credentials (the caller of this module hands it in).
  * The website's address comes from the configuration that is already there: the host of
    endpoints.remote (the website's device-remote.php), else of the address the plans are read
    from. https only; plain http only to this computer itself, which is what tests use.
  * The website answers the first connection by sending the browser to a door on 127.0.0.1 that
    this module opens: free port, ten minutes, one good "GET /done" and it is closed.

Nothing here puts an address, a code or a secret into the detail log.
Standard library only.
"""
from __future__ import annotations

import http.client
import importlib.util
import json
import os
import re
import secrets
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VAR_DIR = Path(os.environ.get("SPECTRANOX_WEBSITE_VAR", "/var/lib/spectranox/website"))
USER_AGENT = "spectranox-website/1.0"
TICKET_WAIT = 3.5            # seconds for the whole answer; Settings opens the ordinary page after 4
CALL_WAIT = 10.0             # seconds for finish, status and unlink
DOOR_LIFE = 600.0            # seconds the door on 127.0.0.1 stays open
DOOR_READ = 5.0              # seconds one visitor may take to send its request
DOOR_VISITORS = 8            # visitors at one time
DOORS_MOST = 32              # doors at one time (one for each system user)
REQUEST_BYTES = 64 * 1024    # a browser sends its cookies for 127.0.0.1 along
ANSWER_BYTES = 64 * 1024
NAME_CHARS = 60

TARGET_RE = re.compile(r"plans|account|credits|buy:[a-z]{1,40}(?::[a-z0-9-]{1,32})?")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_CODE_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_DONE_RE = re.compile(r"GET /done\?code=([0-9a-f]{64}) HTTP/1\.[01]")

# The sentences a person can see, by code. Fixed: nothing from an answer or a fault is put in.
REASONS = {
    "no_license": "Enter your license key first. Then you can connect your website account.",
    "not_set_up": "Connecting to the website is not set up for this system yet.",
    "offline": "The website could not be reached. Check the internet connection and try again.",
    "service_problem": "The website is not working right now. Try again in a few minutes.",
    "refused": "The website did not accept this. Try again later, or contact support.",
    "not_saved": "This could not be saved on this computer. Restart the computer and try again.",
}


class WebsiteError(Exception):
    """A request that did not work. *message* is one fixed plain sentence, safe to show; *note*
    is (code, text) for the root-only detail log."""

    def __init__(self, code: str, note: tuple = ()):
        self.note = note
        self.code = code if code in REASONS else "refused"
        self.message = REASONS[self.code]
        super().__init__(self.message)


def _load_sibling(name: str):
    if name in sys.modules:
        return sys.modules[name]
    here = os.path.dirname(os.path.abspath(__file__))
    for base in (here, "/usr/local/lib/spectranox", "/workspace/llm"):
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
    raise ImportError(name)


def _detail(code: str, detail: str) -> None:
    """The detail of a fault, for root only. Never raises. No caller hands in an address with a
    ticket, a code, the proof or the secret."""
    try:
        _load_sibling("spectranox_guard").detail_log("website", code, detail)
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Where the website is
# --------------------------------------------------------------------------- #

def _split(url):
    """(scheme, host, port, path) of an address the proof may be sent to, else None."""
    if not isinstance(url, str) or not 8 < len(url) <= 300 or not re.fullmatch(r"[!-~]+", url) or "\\" in url:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        scheme, host, port = parts.scheme.lower(), (parts.hostname or "").lower(), parts.port
    except ValueError:
        return None
    if not host or parts.username is not None or parts.password is not None:
        return None
    if scheme != "https" and not (scheme == "http" and _loopback(host)):
        return None
    return scheme, host, port or (443 if scheme == "https" else 80), parts.path


def _loopback(host: str) -> bool:
    return bool(_load_sibling("spectranox_account")._loopback(host))


def _endpoints() -> dict:
    eps = _load_sibling("spectranox_control").endpoints()
    return eps if isinstance(eps, dict) else {}


def site_base(eps=None) -> str:
    """The website's own address without a "/" at its end, or "". It is what stands before
    "/api/" in the address of a website program that is configured already."""
    eps = _endpoints() if eps is None else eps
    for key in ("remote", "plans_api"):
        url = eps.get(key)
        got = _split(url.strip()) if isinstance(url, str) else None
        if got is None:
            continue
        scheme, host, port, path = got
        name = f"[{host}]" if ":" in host else host
        shown = "" if port == (443 if scheme == "https" else 80) else f":{port}"
        folder = path.rsplit("/api/", 1)[0].rstrip("/") if "/api/" in path else ""
        return f"{scheme}://{name}{shown}{folder}"
    return ""


def address_ok(url, base: str) -> bool:
    """Is *url* the page <base>/os with one ticket, and nothing else?"""
    got, own = _split(url), _split(base)
    if got is None or own is None or got[:3] != own[:3] or got[3] != own[3] + "/os":
        return False
    return "?" not in url and bool(_HEX64.fullmatch(url.partition("#t=")[2]))


# --------------------------------------------------------------------------- #
# The secret of this laptop and one system user
# --------------------------------------------------------------------------- #

_SECRET_LOCK = threading.Lock()


def _user_name(uid: int) -> str:
    try:
        import pwd
        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return ""


def _secret_path(uid) -> Path:
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise ValueError("no such user")
    return Path(VAR_DIR) / f"{uid}.json"


def _read_secret(uid: int) -> str:
    """The kept secret, or "". A file that is not a plain root-only file, or that was made for
    another user who had the same number before, does not count."""
    try:
        fd = os.open(str(_secret_path(uid)), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return ""
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) & 0o077 or st.st_uid != os.geteuid():
                return ""
            data = json.loads(fh.read(4096).decode("utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict) or data.get("user") != _user_name(uid):
        return ""
    value = data.get("laptop")
    return value if isinstance(value, str) and _HEX64.fullmatch(value) else ""


def _forget_secret(uid: int) -> None:
    with _SECRET_LOCK:
        try:
            os.unlink(_secret_path(uid))
        except OSError:
            pass


def _secret(uid: int) -> str:
    """The secret of *uid*, made now when there is none."""
    with _SECRET_LOCK:
        value = _read_secret(uid)
        if value:
            return value
        value, path = secrets.token_hex(32), _secret_path(uid)
        tmp = path.with_name(path.name + ".tmp")
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.chmod(path.parent, 0o700)
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"laptop": value, "user": _user_name(uid)}, fh)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except OSError as exc:
            _detail("not_saved", f"the secret of a user could not be kept: {type(exc).__name__}, errno {exc.errno}")
            raise WebsiteError("not_saved") from None
        return value


# --------------------------------------------------------------------------- #
# Asking the website
# --------------------------------------------------------------------------- #

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None                                   # the proof goes to the configured address only


def _proof() -> dict:
    """The proof of the license as device-remote.php takes it."""
    account = _load_sibling("spectranox_account")
    try:
        key_hash, machine = account._ids()
    except account.AccountError:
        raise WebsiteError("no_license") from None
    token = account.stored_token()
    if not token:
        raise WebsiteError("no_license")
    return {"key_hash": key_hash, "machine": machine, "token": token}


def _ask(base: str, body: dict, wait: float) -> dict:
    """One question to the website: its answer, or WebsiteError. Never longer than *wait*
    seconds, whatever the network does (a name that is looked up can hang far longer)."""
    what = body["action"]
    held: dict = {}

    def work() -> None:
        try:
            held["answer"] = _send(base, body, wait)
        except WebsiteError as exc:
            held["error"] = exc
        except Exception as exc:                      # noqa: BLE001 - kept for root, the kind only
            held["error"] = WebsiteError("service_problem", ("internal", f"{what}: {type(exc).__name__}"))

    thread = threading.Thread(target=work, name="spx-website", daemon=True)
    thread.start()
    thread.join(wait)
    if thread.is_alive():
        _detail("offline", f"{what}: no answer in {wait:g} seconds")
        raise WebsiteError("offline")
    if "error" in held:
        # Written here and not in the thread: the service counts such a line for the user who asked.
        if held["error"].note:
            _detail(*held["error"].note)
        raise WebsiteError(held["error"].code)
    return held["answer"]


def _send(base: str, body: dict, wait: float) -> dict:
    what = body["action"]
    req = urllib.request.Request(base + "/api/os-link.php", data=json.dumps(body).encode("ascii"), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": USER_AGENT})
    handlers: list = [_NoRedirect()]
    if _loopback(urllib.parse.urlsplit(base).hostname or ""):
        handlers.append(urllib.request.ProxyHandler({}))
    if base.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with urllib.request.build_opener(*handlers).open(req, timeout=wait) as resp:
            raw = resp.read(ANSWER_BYTES)
    except urllib.error.HTTPError as err:
        with err:
            said = _parsed(err.read(ANSWER_BYTES) or b"")
        error = said.get("error") if isinstance(said.get("error"), dict) else {}
        code = error.get("code")
        code = code if isinstance(code, str) and _CODE_RE.fullmatch(code) else "no code"
        # The words of the answer are not kept: they could repeat what was sent.
        raise WebsiteError("service_problem" if err.code >= 500 else "refused",
                           ("refused", f"{what}: HTTP {err.code}, {code}")) from None
    except http.client.HTTPException as exc:
        raise WebsiteError("service_problem", ("service_problem", f"{what}: {type(exc).__name__}")) from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        why = getattr(exc, "reason", exc)
        raise WebsiteError("offline", ("offline", f"{what}: {type(exc).__name__}, {type(why).__name__} "
                                                  f"{getattr(why, 'errno', '') or ''}")) from None
    answer = _parsed(raw)
    if answer.get("ok") is not True:
        raise WebsiteError("service_problem",
                           ("bad_answer", f"{what}: an answer that is not the agreed one ({len(raw)} bytes)"))
    return answer


def _parsed(raw: bytes) -> dict:
    try:
        value = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return {}
    return value if isinstance(value, dict) else {}


def _who(answer: dict) -> dict:
    """The name and the masked e-mail address as they may be shown: one short line of letters
    that are seen, and an address only in the shape of a masked one."""
    name = answer.get("name") if isinstance(answer.get("name"), str) else ""
    name = " ".join("".join(c if c.isprintable() else " " for c in name[:400]).split())
    return {"name": name[:NAME_CHARS].strip(),
            "email": _load_sibling("spectranox_account").clean_hint(answer.get("email"))}


# --------------------------------------------------------------------------- #
# The door on 127.0.0.1 the browser comes back to
# --------------------------------------------------------------------------- #

class Door:
    """Listens on 127.0.0.1 only, for one good "GET /done?code=<64 hex>" of a browser. *finish*
    gets the code; then the browser is sent back to *landing* (the website's page /os, which says
    that the laptop is connected and goes on) and nothing else is answered."""

    def __init__(self, finish, landing: str, life: float = DOOR_LIFE):
        self.finish = finish
        self.landing = landing
        self.life = life
        self.asking = 0                               # tickets being asked for with this door's port
        self.tickets = 0                              # tickets that were made with it
        self.ends = time.monotonic() + life
        self.used = threading.Event()
        self.finishing = False                        # the browser came back; the website is being told
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(DOOR_VISITORS)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.sock.bind(("127.0.0.1", 0))
            self.sock.listen(16)
            self.sock.settimeout(0.25)
        except OSError:
            self.sock.close()
            raise
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, name="spx-website-door", daemon=True).start()

    def open(self) -> bool:
        return not self.used.is_set() and time.monotonic() < self.ends

    def longer(self) -> None:
        self.ends = time.monotonic() + self.life

    def close(self) -> None:
        self.used.set()

    def _loop(self) -> None:
        try:
            while self.open():
                try:
                    conn, _addr = self.sock.accept()
                except (socket.timeout, TimeoutError):
                    continue
                except OSError:
                    break
                if not self._slots.acquire(blocking=False):
                    conn.close()
                    continue
                threading.Thread(target=self._visit, args=(conn,), name="spx-website-visit", daemon=True).start()
        finally:
            self.used.set()
            self.sock.close()

    def _visit(self, conn) -> None:
        try:
            with conn:
                code = self._code(self._read(conn))
                if code:
                    with self._lock:                  # the first good one, and only that one
                        code = "" if self.used.is_set() else code
                        self.finishing = bool(code) or self.finishing
                        self.used.set()
                if not code:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    return
                try:
                    self.finish(code)
                except Exception as exc:              # noqa: BLE001 - the browser goes on all the same
                    if not isinstance(exc, WebsiteError):
                        _detail("internal", f"finish: {type(exc).__name__}")
                finally:
                    self.finishing = False
                conn.settimeout(DOOR_READ)
                conn.sendall(("HTTP/1.1 303 See Other\r\nLocation: " + self.landing + "\r\nContent-Length: 0\r\n"
                              "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n")
                             .encode("ascii"))
        except OSError:
            pass
        finally:
            self._slots.release()

    @staticmethod
    def _read(conn) -> str:
        """The head of one request, or "" when it is too long, too slow or cut off."""
        ends, buf = time.monotonic() + DOOR_READ, b""
        while b"\r\n\r\n" not in buf:
            left = ends - time.monotonic()
            if left <= 0 or len(buf) > REQUEST_BYTES:
                return ""
            conn.settimeout(left)
            try:
                chunk = conn.recv(8192)
            except (socket.timeout, TimeoutError):
                return ""
            if not chunk:
                return ""
            buf += chunk
        if len(buf) > REQUEST_BYTES:
            return ""
        return buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")

    def _code(self, head: str) -> str:
        """The code of a good request, else "". Good: exactly GET /done with one code, sent to
        this very address, and (when the browser says so) a page being opened, not a picture or
        a script of some other page."""
        lines = head.split("\r\n")
        found = _DONE_RE.fullmatch(lines[0])
        if not found:
            return ""
        fields: dict = {}
        for line in lines[1:]:
            name, sep, value = line.partition(":")
            if not sep:
                return ""
            fields.setdefault(name.strip().lower(), []).append(value.strip())
        if fields.get("host") != [f"127.0.0.1:{self.port}"]:
            return ""
        if fields.get("sec-fetch-dest", ["document"]) != ["document"]:
            return ""
        return found.group(1)


# --------------------------------------------------------------------------- #
# What the control service offers
# --------------------------------------------------------------------------- #

class Website:
    """The operations, for the control service. *uid* is always the caller as the system
    reports it."""

    def __init__(self):
        self._lock = threading.Lock()
        self._doors: dict = {}                        # uid -> Door

    # --- doors --- #

    def _door(self, uid: int, base: str):
        """The open door of *uid* (a second press uses the same one), or a new one; None when no
        port can be had: the page still opens, only the first connection cannot be made."""
        with self._lock:
            for other in [u for u, d in self._doors.items() if not d.open()]:
                self._doors.pop(other)
            door = self._doors.get(uid)
            if door is None:
                if len(self._doors) >= DOORS_MOST:
                    return None
                try:
                    door = Door(lambda code: self._finish(uid, code), base + "/os")
                except OSError as exc:
                    _detail("no_door", f"no port on this computer could be opened: errno {exc.errno}")
                    return None
                self._doors[uid] = door
            door.asking += 1
            return door

    def _asked(self, door, wanted: bool) -> None:
        """A ticket was made with *door* (wanted), or was not. A door nobody needs is closed."""
        if door is None:
            return
        with self._lock:
            door.asking -= 1
            if wanted:
                door.tickets += 1
                door.longer()
            elif not door.asking and not door.tickets:
                door.close()

    def _shut(self, uid: int) -> None:
        with self._lock:
            door = self._doors.pop(uid, None)
        if door is not None:
            door.close()

    def _waiting(self, uid: int) -> bool:
        with self._lock:
            door = self._doors.get(uid)
            return bool(door is not None and door.tickets and (door.open() or door.finishing))

    def close(self) -> None:
        with self._lock:
            doors, self._doors = list(self._doors.values()), {}
        for door in doors:
            door.close()

    # --- operations --- #

    def open(self, uid: int, to: str) -> dict:
        """{"url"}: the address to open now, once, for the page *to*."""
        if not isinstance(to, str) or not TARGET_RE.fullmatch(to):
            raise ValueError("no such page")
        proof = _proof()
        base = site_base()
        if not base:
            raise WebsiteError("not_set_up")
        laptop = _secret(uid)
        door, wanted = self._door(uid, base), False
        try:
            answer = _ask(base, {"action": "ticket", **proof, "laptop": laptop, "to": to,
                                 "port": door.port if door is not None else 0}, TICKET_WAIT)
            url = answer.get("url")
            if not isinstance(url, str) or not address_ok(url, base) or not isinstance(answer.get("linked"), bool):
                _detail("bad_answer", "ticket: the address is not the agreed page of the website; it was not opened")
                raise WebsiteError("service_problem")
            wanted = not answer["linked"]             # connected already: nobody comes back to the door
        finally:
            self._asked(door, wanted)
        return {"url": url}

    def _finish(self, uid: int, code: str) -> None:
        """The browser came back with *code*: only now the website makes the connection."""
        base, laptop = site_base(), _read_secret(uid)
        if not base or not laptop:
            raise WebsiteError("not_set_up")
        _ask(base, {"action": "finish", **_proof(), "laptop": laptop, "code": code}, CALL_WAIT)

    def status(self, uid: int) -> dict:
        """{"linked", "waiting", "name", "email"}. While a first connection waits for the person
        in the browser the website is not asked: it is not made before the door was used."""
        out = {"linked": False, "waiting": self._waiting(uid), "name": "", "email": ""}
        proof = _proof()
        laptop = _read_secret(uid)
        if out["waiting"] or not laptop:
            return out                                # never connected: nothing is sent
        base = site_base()
        if not base:
            raise WebsiteError("not_set_up")
        answer = _ask(base, {"action": "status", **proof, "laptop": laptop}, CALL_WAIT)
        if answer.get("linked") is True:
            out.update(_who(answer), linked=True)
        return out

    def unlink(self, uid: int) -> dict:
        """End the connection. The secret is forgotten too: the next one starts anew."""
        self._shut(uid)
        laptop = _read_secret(uid)
        if laptop:
            base = site_base()
            if not base:
                raise WebsiteError("not_set_up")
            _ask(base, {"action": "unlink", **_proof(), "laptop": laptop}, CALL_WAIT)
            _forget_secret(uid)
        return {"ok": True}
