"""Spectranox OS: the local store of AI conversations.

Until now the AI was a terminal program and nothing it said was kept. This module is the
memory behind the conversation page and, later, the account link: it keeps each conversation
on this machine so the page can show it, the user can come back to it, and (only when the user
turns the link on) it can be copied to the user's own account.

What it keeps, and where:
    /var/lib/spectranox/chat/            root only, mode 0700
      sessions/<sid>/meta.json           {"sid","title","created","updated","state"}
      sessions/<sid>/items.jsonl         one item per line, append only
      users/<uid>/sessions/...           the same, for each ordinary user of this machine

The folder stays root only. A program of an ordinary user never opens it: it asks the root
control service, which picks the folder from the user id the system reports for the caller
(never from a value the caller sends). `ServiceStore` is the store such a program uses.

A `sid` is 16 lowercase hex characters. Times are whole seconds since 1970 (UTC). `state` is
one of "idle", "working", "waiting" (waiting for an approval). The item shapes are written down
in live-build/security/REMOTE-CONTROL.md.

Two promises this module keeps, both owner rules:
  * Every text is passed through a redactor before it is written, so a password, key or token
    that appeared in a reply is not stored. The caller should redact too; this is the safety net.
  * Nothing a user never sees is kept here: no exception text, no program paths, no server
    addresses. The caller is responsible for that; the store does not add any.

Standard library only. Appends are guarded by a lock so the page's reader never sees half a line,
and by a lock on a file so two programs (the control service and the remote link) never give two
items the same number.
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable, Iterable

CHAT_DIR = Path(os.environ.get("SPECTRANOX_CHAT_VAR", "/var/lib/spectranox/chat"))
SESSIONS_DIR = CHAT_DIR / "sessions"

TEXT_MAX = 8000                 # a single item's text; longer is cut with a note
ARGS_MAX = 2000                 # a tool call's arguments, as JSON text
TITLE_MAX = 80
CUT_NOTE = "\n[... the rest was left out; it was too long to keep ...]"
_SID_RE = re.compile(r"^[0-9a-f]{16}$")
_ASK_RE = re.compile(r"^[0-9a-f]{8}$")

ITEM_TYPES = ("user", "ai", "tool", "ask", "answer", "note")
STATES = ("idle", "working", "waiting")

_LOCK = threading.RLock()
READ_MAX = 200                  # items one answer of the control service carries at most
USER_ITEM_TYPES = ("user", "ai", "tool", "ask", "note")   # what a user's program may add itself
MSG_NOT_READY = "Spectranox is not ready yet. Try again in a moment."


class StoreUnavailable(OSError):
    """The control service did not take a change. Its text is one plain sentence."""

    def __init__(self, message: str = ""):
        super().__init__(message or MSG_NOT_READY)
        self.message = str(message or MSG_NOT_READY)


def user_root(uid: Any) -> Path:
    """The folder of one user's conversations. Root (0) keeps the folder it always had."""
    if isinstance(uid, bool) or not isinstance(uid, int) or uid < 0:
        raise ValueError("bad user id")
    return CHAT_DIR if uid == 0 else CHAT_DIR / "users" / str(uid)

# A safety-net redactor. The caller (the event bridge) redacts with the CLI's full
# redact_secrets; these patterns catch the obvious shapes if a caller forgets. Kept small on
# purpose: over-eager redaction would hide legitimate scan output from the user's own history.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bspx1\.[0-9a-f]{32}\.[0-9a-f]{64}\b"), "spx1.[hidden]"),
    (re.compile(r"\b[0-9a-f]{64}\b"), "[hidden]"),
    (re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|bearer)\b(\s*[:=]\s*|\s+)(\S{6,})"),
     r"\1\2[hidden]"),
    (re.compile(r"\b(?:sk|rk|pk)-[A-Za-z0-9]{16,}\b"), "[hidden]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[hidden]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                re.S), "[hidden private key]"),
]


def _redact(text: str) -> str:
    out = str(text or "")
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _clip(text: str, limit: int) -> str:
    text = _redact(text)
    if len(text) <= limit:
        return text
    return text[: max(0, limit - len(CUT_NOTE))] + CUT_NOTE


def _now() -> int:
    return int(time.time())


def new_sid() -> str:
    return os.urandom(8).hex()


def _valid_sid(sid: str) -> bool:
    return bool(_SID_RE.match(str(sid or "")))


def _session_dir(sid: str) -> Path:
    if not _valid_sid(sid):
        raise ValueError("bad session id")
    return SESSIONS_DIR / sid


def _ensure_dir(path: Path, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except OSError:
        pass


class ChatStore:
    """One machine's conversations. Thread-safe. Call with no argument for the real folder;
    tests pass their own `root`."""

    def __init__(self, root: Path | str | None = None):
        self.root = Path(root) if root is not None else CHAT_DIR
        self.sessions = self.root / "sessions"
        self._depth = 0                    # how often this thread holds the store (see _held)

    def _make_root(self) -> None:
        """The store's folder, root only, and every folder above it that belongs to the store
        (a folder made on the way must not be open to other users even for a moment)."""
        for above in (CHAT_DIR, CHAT_DIR / "users"):
            if above in self.root.parents and not above.is_dir():
                _ensure_dir(above, 0o700)
        _ensure_dir(self.root, 0o700)

    @contextlib.contextmanager
    def _held(self):
        """One writer at a time: in this program (_LOCK) and between programs (a lock on a file
        in the store). Without the second, two programs could give two items the same number."""
        with _LOCK:
            fh = None
            # Only the outermost holder takes the lock on the file: a second lock on the same
            # file from the same program would wait for itself. (_LOCK is held, so the count
            # belongs to this thread.)
            if self._depth == 0:
                try:
                    import fcntl
                    self._make_root()
                    fh = open(self.root / "store.lock", "a+")
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                except (ImportError, OSError):
                    if fh is not None:
                        fh.close()
                        fh = None
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if fh is not None:
                    try:
                        fh.close()         # closing the file gives the lock back
                    except OSError:
                        pass

    # -- conversations ----------------------------------------------------- #

    def create(self, title: str = "", sid: str | None = None) -> str:
        sid = sid or new_sid()
        if not _valid_sid(sid):
            raise ValueError("bad session id")
        with self._held():
            self._make_root()
            _ensure_dir(self.sessions, 0o700)
            d = self.sessions / sid
            _ensure_dir(d, 0o700)
            now = _now()
            meta = {"sid": sid, "title": _clip(title, TITLE_MAX) or "New conversation",
                    "created": now, "updated": now, "state": "idle"}
            self._write_meta(sid, meta)
            items = d / "items.jsonl"
            if not items.exists():
                items.touch()
                try:
                    os.chmod(items, 0o600)
                except OSError:
                    pass
        return sid

    def exists(self, sid: str) -> bool:
        return _valid_sid(sid) and (self.sessions / sid / "meta.json").is_file()

    def _write_meta(self, sid: str, meta: dict[str, Any]) -> None:
        path = self.sessions / sid / "meta.json"
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(meta, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)

    def meta(self, sid: str) -> dict[str, Any]:
        if not _valid_sid(sid):
            return {}
        try:
            data = json.loads((self.sessions / sid / "meta.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def set_state(self, sid: str, state: str) -> None:
        if state not in STATES:
            raise ValueError("bad state")
        with self._held():
            m = self.meta(sid)
            if not m:
                return
            m["state"] = state
            m["updated"] = _now()
            self._write_meta(sid, m)

    def set_title(self, sid: str, title: str) -> None:
        with self._held():
            m = self.meta(sid)
            if not m:
                return
            m["title"] = _clip(title, TITLE_MAX) or m.get("title") or "New conversation"
            m["updated"] = _now()
            self._write_meta(sid, m)

    def list_sessions(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.sessions.is_dir():
            return out
        for d in self.sessions.iterdir():
            if d.is_dir() and _valid_sid(d.name):
                m = self.meta(d.name)
                if m:
                    out.append({"sid": m.get("sid", d.name), "title": m.get("title", ""),
                                "created": m.get("created", 0), "updated": m.get("updated", 0),
                                "state": m.get("state", "idle")})
        out.sort(key=lambda r: r.get("updated", 0), reverse=True)
        return out

    def delete(self, sid: str) -> None:
        with _LOCK:
            d = self.sessions / sid
            if not (_valid_sid(sid) and d.is_dir()):
                return
            for child in d.iterdir():
                try:
                    child.unlink()
                except OSError:
                    pass
            try:
                d.rmdir()
            except OSError:
                pass

    # -- items ------------------------------------------------------------- #

    def _count(self, sid: str) -> int:
        path = self.sessions / sid / "items.jsonl"
        try:
            with path.open("r", encoding="utf-8") as fh:
                return sum(1 for line in fh if line.strip())
        except OSError:
            return 0

    def _append(self, sid: str, item: dict[str, Any]) -> dict[str, Any]:
        with self._held():
            if not self.exists(sid):
                raise ValueError("no such conversation")
            n = self._count(sid) + 1
            item = {"n": n, "ts": _now(), **item}
            path = self.sessions / sid / "items.jsonl"
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(item, ensure_ascii=False) + "\n")
            m = self.meta(sid)
            if m:
                m["updated"] = item["ts"]
                # the first real user line names the conversation
                if m.get("title") in ("", "New conversation") and item.get("t") == "user":
                    m["title"] = _clip(item.get("text", ""), TITLE_MAX) or m["title"]
                self._write_meta(sid, m)
        return item

    def add_user(self, sid: str, text: str, origin: str = "device") -> dict[str, Any]:
        return self._append(sid, {"t": "user", "text": _clip(text, TEXT_MAX),
                                   "from": "remote" if origin == "remote" else "device"})

    def add_ai(self, sid: str, text: str) -> dict[str, Any]:
        return self._append(sid, {"t": "ai", "text": _clip(text, TEXT_MAX)})

    def add_tool(self, sid: str, name: str, args: Any, text: str) -> dict[str, Any]:
        if not isinstance(args, str):
            try:
                args = json.dumps(args, ensure_ascii=False)
            except (TypeError, ValueError):
                args = str(args)
        return self._append(sid, {"t": "tool", "name": str(name)[:64],
                                  "args": _clip(args, ARGS_MAX), "text": _clip(text, TEXT_MAX)})

    def add_ask(self, sid: str, ask_id: str, name: str, args: Any, why: str) -> dict[str, Any]:
        if not _ASK_RE.match(str(ask_id or "")):
            raise ValueError("bad ask id")
        if not isinstance(args, str):
            try:
                args = json.dumps(args, ensure_ascii=False)
            except (TypeError, ValueError):
                args = str(args)
        return self._append(sid, {"t": "ask", "ask": ask_id, "name": str(name)[:64],
                                  "args": _clip(args, ARGS_MAX), "why": _clip(why, TEXT_MAX)})

    def add_answer(self, sid: str, ask_id: str, allow: bool, origin: str = "device") -> dict[str, Any]:
        if not _ASK_RE.match(str(ask_id or "")):
            raise ValueError("bad ask id")
        return self._append(sid, {"t": "answer", "ask": ask_id, "allow": bool(allow),
                                  "from": "remote" if origin == "remote" else "device"})

    def add_note(self, sid: str, text: str) -> dict[str, Any]:
        return self._append(sid, {"t": "note", "text": _clip(text, TEXT_MAX)})

    def items(self, sid: str, after: int = 0) -> list[dict[str, Any]]:
        """Items with n > after, in order. `after=0` returns all. A bad id reads as empty,
        never a path outside the store."""
        out: list[dict[str, Any]] = []
        if not _valid_sid(sid):
            return out
        path = self.sessions / sid / "items.jsonl"
        try:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(obj, dict) and int(obj.get("n", 0)) > after:
                        out.append(obj)
        except OSError:
            return out
        return out

    def new_ask_id(self) -> str:
        return os.urandom(4).hex()

    def post_answer(self, sid: str, ask_id: str, allow: bool, origin: str = "device") -> bool:
        """Answer a waiting Allow/Deny question. The first answer wins: True when this one was
        written, False when there is no such question or it has its answer already. The program
        that asked may be another one (the remote link): it reads the answer from the store."""
        if not _valid_sid(sid) or not _ASK_RE.match(str(ask_id or "")):
            return False
        with self._held():
            asked = answered = False
            for it in self.items(sid):
                if it.get("ask") == ask_id:
                    asked = asked or it.get("t") == "ask"
                    answered = answered or it.get("t") == "answer"
            if not asked or answered:
                return False
            self.add_answer(sid, ask_id, allow, origin=origin)
            return True

    def append_item(self, sid: str, item: Any) -> dict[str, Any]:
        """Add one item a user's program hands in (through the control service). Only the kinds
        such a program writes itself; an answer goes through post_answer, so the first one wins.
        Every text is cut and cleaned by the same writers as always."""
        if not isinstance(item, dict) or item.get("t") not in USER_ITEM_TYPES:
            raise ValueError("bad item")
        kind = item["t"]

        def text(key: str) -> str:
            v = item.get(key, "")
            if not isinstance(v, str):
                raise ValueError("bad item")
            return v

        if kind == "user":
            return self.add_user(sid, text("text"))      # typed at this machine, whatever the item says
        if kind == "ai":
            return self.add_ai(sid, text("text"))
        if kind == "note":
            return self.add_note(sid, text("text"))
        if kind == "tool":
            return self.add_tool(sid, text("name"), text("args"), text("text"))
        return self.add_ask(sid, text("ask"), text("name"), text("args"), text("why"))

    def read(self, sid: str, after: int = 0, limit: int = READ_MAX) -> dict[str, Any]:
        """{"meta", "items", "more"}: at most `limit` items with n > after; "more" says there are
        further ones. An unknown conversation reads as an empty meta."""
        if not self.exists(sid):
            return {"meta": {}, "items": [], "more": False}
        items = self.items(sid, after)
        limit = max(1, int(limit))
        return {"meta": self.meta(sid), "items": items[:limit], "more": len(items) > limit}


class ServiceStore:
    """The store as a program of an ordinary user sees it: every read and every change is asked
    of the root control service, which keeps the conversations of each user apart by the user
    id the system reports for the caller. `call(op, args)` is spectranox_control.call.

    Reading never raises (a service that is not there reads as "nothing"); a change that the
    service did not take raises StoreUnavailable, whose text is one plain sentence."""

    def __init__(self, call: Callable[[str, dict[str, Any]], Any]):
        self._call = call

    def _ask(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            got = self._call(op, args)
        except Exception:
            raise StoreUnavailable() from None
        if not isinstance(got, dict):
            raise StoreUnavailable()
        return got

    def _read(self, sid: str, after: int = 0) -> dict[str, Any]:
        if not _valid_sid(sid):
            return {"meta": {}, "items": [], "more": False}
        try:
            got = self._ask("chat.read", {"sid": sid, "after": max(0, int(after))})
        except StoreUnavailable:
            return {"meta": {}, "items": [], "more": False}
        meta = got.get("meta") if isinstance(got.get("meta"), dict) else {}
        items = [it for it in (got.get("items") or []) if isinstance(it, dict)] \
            if isinstance(got.get("items"), list) else []
        return {"meta": meta, "items": items, "more": got.get("more") is True}

    # -- conversations ----------------------------------------------------- #

    def create(self, title: str = "", sid: str | None = None) -> str:
        got = self._ask("chat.create", {"title": str(title or "")[:TITLE_MAX]})
        new = got.get("sid")
        if not _valid_sid(new):
            raise StoreUnavailable()
        return str(new)

    def exists(self, sid: str) -> bool:
        return bool(self._read(sid, 1 << 60)["meta"])

    def meta(self, sid: str) -> dict[str, Any]:
        return self._read(sid, 1 << 60)["meta"]

    def set_state(self, sid: str, state: str) -> None:
        if state not in STATES:
            raise ValueError("bad state")
        self._ask("chat.state", {"sid": sid, "state": state})

    def list_sessions(self) -> list[dict[str, Any]]:
        try:
            got = self._ask("chat.list", {})
        except StoreUnavailable:
            return []
        rows = got.get("sessions")
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    # -- items ------------------------------------------------------------- #

    def read(self, sid: str, after: int = 0, limit: int = READ_MAX) -> dict[str, Any]:
        return self._read(sid, after)

    def items(self, sid: str, after: int = 0) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for _ in range(500):                       # never an endless loop on a strange answer
            got = self._read(sid, after)
            fresh = [it for it in got["items"] if isinstance(it.get("n"), int) and it["n"] > after]
            out.extend(fresh)
            if not got["more"] or not fresh:
                break
            after = fresh[-1]["n"]
        return out

    def _add(self, sid: str, item: dict[str, Any]) -> dict[str, Any]:
        got = self._ask("chat.append", {"sid": sid, "item": item})
        return got.get("item") if isinstance(got.get("item"), dict) else {}

    def add_user(self, sid: str, text: str, origin: str = "device") -> dict[str, Any]:
        return self._add(sid, {"t": "user", "text": str(text or "")[:TEXT_MAX]})

    def add_ai(self, sid: str, text: str) -> dict[str, Any]:
        return self._add(sid, {"t": "ai", "text": _clip(text, TEXT_MAX)})

    def add_note(self, sid: str, text: str) -> dict[str, Any]:
        return self._add(sid, {"t": "note", "text": _clip(text, TEXT_MAX)})

    def add_tool(self, sid: str, name: str, args: Any, text: str) -> dict[str, Any]:
        return self._add(sid, {"t": "tool", "name": str(name)[:64], "args": _args_text(args),
                               "text": _clip(text, TEXT_MAX)})

    def add_ask(self, sid: str, ask_id: str, name: str, args: Any, why: str) -> dict[str, Any]:
        return self._add(sid, {"t": "ask", "ask": str(ask_id), "name": str(name)[:64],
                               "args": _args_text(args), "why": _clip(why, TEXT_MAX)})

    def add_answer(self, sid: str, ask_id: str, allow: bool, origin: str = "device") -> dict[str, Any]:
        self.post_answer(sid, ask_id, allow, origin=origin)
        return {}

    def post_answer(self, sid: str, ask_id: str, allow: bool, origin: str = "device") -> bool:
        try:
            got = self._ask("chat.answer", {"sid": sid, "ask": str(ask_id), "allow": bool(allow)})
        except StoreUnavailable:
            return False
        return got.get("ok") is True

    def new_ask_id(self) -> str:
        return os.urandom(4).hex()


def _args_text(args: Any) -> str:
    if not isinstance(args, str):
        try:
            args = json.dumps(args, ensure_ascii=False)
        except (TypeError, ValueError):
            args = str(args)
    return _clip(args, ARGS_MAX)


def default_store() -> ChatStore:
    return ChatStore()
