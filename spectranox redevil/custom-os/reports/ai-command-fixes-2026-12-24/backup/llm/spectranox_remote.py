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

_CID_RE = __import__("re").compile(r"^[0-9]{13}-[0-9a-f]{8}$")


def _now() -> int:
    return int(time.time())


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
                 version: str = "1.0", enabled_check: Callable[[], bool] | None = None):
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
        self._why = ""
        self._online = False
        self._tok = ""
        self._tok_exp = 0
        self._pushed: dict[str, int] = {}     # sid -> highest item n sent
        self._meta_sig: dict[str, str] = {}   # sid -> last meta signature sent
        self._done: set[str] = set()

    # -- state ------------------------------------------------------------- #

    def _load_state(self) -> dict[str, Any]:
        try:
            d = json.loads(LINK_STATE.read_text(encoding="utf-8"))
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_state(self, **fields: Any) -> None:
        d = self._load_state()
        d.update(fields)
        try:
            LINK_STATE.parent.mkdir(parents=True, exist_ok=True)
            tmp = LINK_STATE.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(d, sort_keys=True) + "\n", encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, LINK_STATE)
        except OSError:
            pass

    def is_on(self) -> bool:
        return bool(self._load_state().get("on"))

    def status(self) -> dict[str, Any]:
        return {"on": self.is_on(), "account": bool(self._uid) or self._probe_account(),
                "online": self._online, "why": self._why}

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
            self._save_state(on=False)
            self.stop()
            self._mark_off()
        return self.status()

    # -- sign-in ----------------------------------------------------------- #

    def _fresh_token(self) -> str:
        with self._lock:
            if self._tok and _now() < self._tok_exp - TOKEN_EARLY:
                return self._tok
        ans = self._token_getter()
        if not ans or not ans.get("ok"):
            self._why = str((ans or {}).get("reason") or "unavailable")
            raise RuntimeError("no sign-in")
        tok = ans.get("id_token") or ans.get("custom_token") or ""
        if not tok:
            self._why = "unavailable"
            raise RuntimeError("no token")
        with self._lock:
            self._tok = tok
            self._tok_exp = _now() + int(ans.get("expires") or 3600)
            self._uid = str(ans.get("uid") or self._uid)
            db = str(ans.get("db") or "")
            if db and self._client is None:
                self._client = self._client_factory(db, self._fresh_token)
        self._save_state(account=True, uid=self._uid)
        return tok

    def _ensure_client(self) -> Any:
        self._fresh_token()
        return self._client

    # -- lifecycle --------------------------------------------------------- #

    def start(self) -> None:
        with self._lock:
            if self._threads and any(t.is_alive() for t in self._threads):
                return
            self._stop.clear()
            self._threads = [
                threading.Thread(target=self._mirror_loop, daemon=True),
                threading.Thread(target=self._inbox_loop, daemon=True),
            ]
            for t in self._threads:
                t.start()

    def stop(self) -> None:
        self._stop.set()
        self._online = False

    def _mark_off(self) -> None:
        try:
            _, machine, _ = self._ids()
            client = self._ensure_client()
            client.patch(f"spectranox/remote/{self._uid}/devices/{machine}", {"on": False, "seen": _now()})
        except Exception:
            pass

    # -- push conversations up -------------------------------------------- #

    def _mirror_loop(self) -> None:
        last_beat = 0
        while not self._stop.is_set():
            try:
                _, machine, name = self._ids()
                client = self._ensure_client()
                now = _now()
                if now - last_beat >= HEARTBEAT:
                    client.put(f"spectranox/remote/{self._uid}/devices/{machine}",
                               {"name": name[:60], "seen": now, "version": self.version, "on": True})
                    last_beat = now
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
            except Exception as exc:
                self._online = False
                self._why = "unavailable"
            self._stop.wait(PUSH_POLL)

    # -- receive messages from the website -------------------------------- #

    def _inbox_loop(self) -> None:
        while not self._stop.is_set():
            try:
                _, machine, _ = self._ids()
                client = self._ensure_client()
                path = f"spectranox/remote/{self._uid}/inbox/{machine}"
                # one catch-up read, then stream
                existing = client.get(path) or {}
                if isinstance(existing, dict):
                    for cid, msg in sorted(existing.items()):
                        self._apply(cid, msg)
                client.stream(path, lambda cid, msg: self._apply(cid, msg), self._stop)
            except Exception:
                self._why = "unavailable"
            self._stop.wait(2.0)

    def _apply(self, cid: str, msg: Any) -> None:
        if not _CID_RE.match(str(cid or "")) or not isinstance(msg, dict):
            return
        with self._lock:
            if cid in self._done:
                return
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
        with self._lock:
            self._done.add(cid)
        try:
            _, machine, _ = self._ids()
            client = self._ensure_client()
            client.put(f"spectranox/remote/{self._uid}/done/{machine}/{cid}",
                       {"ts": _now(), "ok": bool(ok), "why": why[:120]})
        except Exception:
            pass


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
            sys.modules[name] = mod
            spec.loader.exec_module(mod)
            return mod
    raise ImportError(name)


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
        # Ask the account service for a short-lived Firebase sign-in. The address list and the
        # account proof come from the device's own account module (signed config + root-only
        # token file); _post tries each https address in turn.
        try:
            key_hash, machine = account._ids()
            ans = account._post("remote/token",
                                {"key_hash": key_hash, "machine": machine, "token": account.stored_token()})
            if isinstance(ans, dict):
                return ans
        except Exception:
            pass
        return {"ok": False, "reason": "unavailable"}

    def enabled_check() -> bool:
        # The vendor can switch remote control off for everyone, an edition, a licence or a
        # device; the device obeys the signed flag when present, otherwise allows it.
        try:
            control = _sibling("spectranox_control")
            ent = control.entitlements() if hasattr(control, "entitlements") else {}
            feats = ent.get("features") if isinstance(ent, dict) else None
            if isinstance(feats, dict) and "remote" in feats:
                return bool(feats["remote"])
        except Exception:
            pass
        return True

    version = "1.0"
    try:
        version = guard.os_version() or "1.0"
    except Exception:
        pass
    return RemoteLink(store, runner, token_getter=token_getter, ids=ids,
                      version=version, enabled_check=enabled_check)
