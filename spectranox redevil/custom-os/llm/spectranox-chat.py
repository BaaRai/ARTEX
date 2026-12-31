#!/usr/bin/env python3
"""Spectranox OS: the conversation page.

This is the window the user talks to the AI in, instead of the black terminal: a page served
on this machine only (127.0.0.1), shown in the Spectranox browser. It keeps every conversation
in the local store (spectranox_chat.ChatStore) so the user can come back to it, and it is the
same engine the account link will later drive from the website.

Two halves:
  * ChatRunner  - runs one AI turn in the background, writes each message, tool result and
                  approval question into the store, and waits for Allow/Deny on a risky action.
                  The turn function is injected, so tests drive it without a model.
  * make_chat_server - the local web server, with the same protections as Spectranox Studio
                  (Host check, a one-time token turned into an HttpOnly SameSite=Strict cookie,
                  an Origin check and a header token on every change).

A risky action waits for an answer from either the page or (later) the website; the first
answer wins, and with no answer in APPROVAL_WAIT seconds it is denied. Nothing a user never
sees is written: the runner turns an engine failure into one plain sentence, never a trace.

Who may open the store: root only. Started by an ordinary user, the page keeps and reads that
user's conversations through the root control service (spectranox_chat.ServiceStore), and remote
control is carried by the root service spectranox-remote-link.service ("spectranox-chat --link").
An answer to Allow/Deny is written into the conversation, so it reaches the step that asked even
when another program runs that step.

Standard library only.
"""
from __future__ import annotations

import http.cookies
import importlib.util
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

APPROVAL_WAIT = 600          # seconds a risky action waits for Allow/Deny before it is denied
TURN_GUARD = 1800            # a single turn may not hold a worker longer than this
SAY_MAX = 4000
SESSION_COOKIE = "spx_chat"
TROUBLE = "Something went wrong and the step was stopped. Nothing was changed."
NOT_READY = "Spectranox is not ready yet. Try again in a moment."
ANSWER_POLL = 0.5            # how often a waiting step looks for an answer another program wrote
# The page is for a license that includes remote control (spectranox_remote.remote_included()).
# For any other license it opens with everything switched off and an upgrade panel over it.
PAID_HEADING = "A paid feature"
ENDED_HEADING = "Your license is not active"       # a license that ended: not a matter of the plan
# A Security or Ultimate license whose remote control the vendor switched off: the plan has it
# already, so the panel shows no plans and no upgrade button, only this and the line.
SWITCHED_OFF_HEADING = "Switched off for this license"
SWITCHED_OFF_LINE = "Remote control is switched off for this license. Contact support."
PAID_LINE = "Remote control and the AI Chat page come with Security Edition and Ultimate Security Edition."
PAID_BUTTON = "See plans and upgrade"
PAID_PLAN_LABELS = ("Security Edition", "Ultimate Security Edition")
PLANS_OPENING = "Settings is opening on the License page."
PLANS_NOT_OPENED = "Settings could not be opened. Open Settings from the home screen and choose License."
PLAN_KEEP = 5.0              # seconds an answer about the plan is used before it is asked again
PLANS_AGAIN = 300.0          # seconds before the prices are asked for again

_HERE = os.path.dirname(os.path.abspath(__file__))


# --------------------------------------------------------------------------- #
# Loading the store and the engine
# --------------------------------------------------------------------------- #

def _load(name: str, filename: str | None = None):
    if name in sys.modules:
        return sys.modules[name]
    fname = filename or (name + ".py")
    for base in (_HERE, "/usr/local/lib/spectranox", os.path.join(_HERE, "..", "..", "llm"), "/workspace/llm"):
        path = os.path.join(base, fname)
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules[name] = mod
            return mod
    raise ImportError(f"Spectranox module not found: {fname}")


def _chat_store_mod():
    return _load("spectranox_chat")


def _engine():
    """The Spectranox AI engine module (spectranox-cli.py in the source tree, installed as the
    `spectranox` command). Loaded lazily so the page and its tests do not need a model."""
    name = "spectranox_cli_engine"
    if name in sys.modules:
        return sys.modules[name]
    candidates = []
    for base in (_HERE, "/usr/local/lib/spectranox", os.path.join(_HERE, "..", "..", "llm"), "/workspace/llm"):
        candidates.append(os.path.join(base, "spectranox-cli.py"))
    candidates.append("/usr/local/bin/spectranox")      # the installed command is the engine script
    for path in candidates:
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            sys.modules[name] = mod
            return mod
    raise ImportError("Spectranox engine not found")


def real_turn_fn() -> Callable[..., Any]:
    return _engine().run_agentic_turn


# --------------------------------------------------------------------------- #
# The runner
# --------------------------------------------------------------------------- #

class _Pending:
    __slots__ = ("event", "allow", "answered")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.allow = False
        self.answered = False


class ChatRunner:
    """Runs AI turns against a ChatStore. One turn per conversation at a time."""

    def __init__(self, store: Any, turn_fn: Callable[..., Any] | None = None,
                 detect_fn: Callable[[], tuple[Any, Any]] | None = None):
        self.store = store
        self._turn_fn = turn_fn            # None => load the real one on first use
        self._detect_fn = detect_fn        # returns (ollama_url, model); None => use the CLI's
        self._lock = threading.RLock()
        self._busy: set[str] = set()            # sids with a running worker
        self._cancel: set[str] = set()          # sids asked to stop
        self._hist: dict[str, list[dict[str, str]]] = {}
        self._pending: dict[tuple[str, str], _Pending] = {}

    # -- public -------------------------------------------------------------- #

    def busy(self, sid: str) -> bool:
        with self._lock:
            return sid in self._busy

    def any_busy(self) -> bool:
        """A step is running in some conversation (the link is not handed over in the middle of one)."""
        with self._lock:
            return bool(self._busy)

    def say(self, sid: str, text: str, origin: str = "device") -> dict[str, Any]:
        text = (text or "").strip()
        if not text:
            return {"ok": False, "why": "empty"}
        if len(text) > SAY_MAX:
            text = text[:SAY_MAX]
        if not self.store.exists(sid):
            return {"ok": False, "why": "no_session"}
        if self._busy_elsewhere(sid):
            return {"ok": False, "why": "busy"}
        with self._lock:
            if sid in self._busy:
                return {"ok": False, "why": "busy"}
            self._busy.add(sid)
            self._cancel.discard(sid)
        try:
            self.store.add_user(sid, text, origin=origin)
            self.store.set_state(sid, "working")
        except Exception:
            with self._lock:
                self._busy.discard(sid)
            return {"ok": False, "why": "unavailable"}
        t = threading.Thread(target=self._run, args=(sid, text), daemon=True)
        t.start()
        return {"ok": True}

    def answer(self, sid: str, ask_id: str, allow: bool, origin: str = "device") -> dict[str, Any]:
        """Answer a waiting question. The answer is written into the conversation (the first one
        wins), so it also reaches a step that another program runs: the remote link when the
        page answers, or the page when the website answers."""
        key = (sid, ask_id)
        with self._lock:
            p = self._pending.get(key)
            if p is not None and p.answered:
                return {"ok": False, "why": "no_such_ask"}
        try:
            took = bool(self.store.post_answer(sid, ask_id, bool(allow), origin=origin))
        except Exception:
            took = False
        if not took:
            return {"ok": False, "why": "no_such_ask"}
        with self._lock:
            p = self._pending.get(key)
            if p is not None and not p.answered:
                p.allow = bool(allow)
                p.answered = True
                p.event.set()
        return {"ok": True}

    def stop(self, sid: str) -> dict[str, Any]:
        with self._lock:
            self._cancel.add(sid)
            # deny anything this conversation is waiting on
            for (s, a), p in list(self._pending.items()):
                if s == sid and not p.answered:
                    p.allow = False
                    p.answered = True
                    p.event.set()
        return {"ok": True}

    # -- internals ----------------------------------------------------------- #

    def _busy_elsewhere(self, sid: str) -> bool:
        """Another program (the remote link, or the page) is in the middle of a step in this
        conversation: two steps must never write into one conversation at once. A step that
        ended badly long ago does not block the conversation for ever."""
        with self._lock:
            if sid in self._busy:
                return False                # ours: say() answers "busy" itself
        try:
            meta = self.store.meta(sid)
            return (meta.get("state") in ("working", "waiting")
                    and 0 <= time.time() - int(meta.get("updated") or 0) <= TURN_GUARD)
        except Exception:
            return False

    def _stored_answer(self, sid: str, ask_id: str, after: int) -> bool | None:
        """The answer to this question in the conversation, or None while there is none."""
        try:
            for it in self.store.items(sid, after):
                if it.get("t") == "answer" and it.get("ask") == ask_id:
                    return it.get("allow") is True
        except Exception:
            pass
        return None

    def _turn(self) -> Callable[..., Any]:
        if self._turn_fn is None:
            self._turn_fn = real_turn_fn()
        return self._turn_fn

    def _confirm_fn(self, sid: str) -> Callable[[str, dict[str, Any], str], bool]:
        def confirm(tool_name: str, safe_args: dict[str, Any], reason: str) -> bool:
            if sid in self._cancel:
                return False
            ask_id = self.store.new_ask_id()
            p = _Pending()
            with self._lock:
                self._pending[(sid, ask_id)] = p
            asked = self.store.add_ask(sid, ask_id, tool_name, safe_args, reason)
            try:
                after = int((asked or {}).get("n") or 0)
            except (TypeError, ValueError):
                after = 0
            self.store.set_state(sid, "waiting")
            # Wait for Allow/Deny. An answer given in this program sets the event; an answer
            # another program wrote into the conversation is found by looking there.
            deadline = time.monotonic() + APPROVAL_WAIT
            allow: bool | None = None
            while allow is None:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                if p.event.wait(min(ANSWER_POLL, left)):
                    allow = bool(p.allow)
                    break
                allow = self._stored_answer(sid, ask_id, after)
            with self._lock:
                self._pending.pop((sid, ask_id), None)
            if allow is None:
                # no one answered in time: deny, and say so in the conversation
                try:
                    took = bool(self.store.post_answer(sid, ask_id, False, origin="device"))
                except Exception:
                    took = False
                late = None if took else self._stored_answer(sid, ask_id, after)
                if late is not None:
                    self.store.set_state(sid, "working")
                    return late                # an answer arrived in the very last moment: it counts
                self.store.add_note(sid, "No answer in time, so the step was not run.")
                self.store.set_state(sid, "working")
                return False
            self.store.set_state(sid, "working")
            return bool(allow)
        return confirm

    def _emit_fn(self, sid: str) -> Callable[[dict[str, Any]], None]:
        store = self.store

        def emit(item: dict[str, Any]) -> None:
            kind = item.get("t")
            if kind == "tool":
                store.add_tool(sid, item.get("name", ""), item.get("args", {}), item.get("text", ""))
            elif kind == "note":
                store.add_note(sid, item.get("text", ""))
        return emit

    def _detect(self) -> tuple[Any, Any]:
        if self._detect_fn is not None:
            return self._detect_fn()
        cli = _engine()
        ollama_url, models, _ = cli.detect_ollama(None)
        model = cli.select_chat_model(models, None)
        return ollama_url, model

    def _run(self, sid: str, text: str) -> None:
        try:
            hist = self._hist.get(sid, [])
            try:
                ollama_url, model = self._detect()
            except Exception:
                ollama_url, model = None, None
            if (not ollama_url or not model) and self._turn_fn is None:
                try:
                    msg = _engine()._ai_unavailable(ollama_url)
                except Exception:
                    msg = TROUBLE
                self.store.add_ai(sid, msg)
                return
            turn = self._turn()
            before = len(hist)
            new_hist = turn(
                user_text=text,
                history=list(hist),
                ollama_url=ollama_url,
                model=model,
                confirm_fn=self._confirm_fn(sid),
                emit=self._emit_fn(sid),
            )
            if isinstance(new_hist, list):
                self._hist[sid] = new_hist
                ai_text = ""
                for msg in reversed(new_hist):
                    if msg.get("role") == "assistant":
                        c = str(msg.get("content") or "")
                        if not (c.startswith("{") and c.endswith("}")):
                            ai_text = c
                            break
                if ai_text:
                    self.store.add_ai(sid, ai_text)
        except Exception:
            # the engine failed; the user gets one plain sentence, never a trace
            try:
                self.store.add_ai(sid, TROUBLE)
            except Exception:
                pass
        finally:
            try:
                self.store.set_state(sid, "idle")
            except Exception:
                pass
            with self._lock:
                self._busy.discard(sid)
                self._cancel.discard(sid)


# --------------------------------------------------------------------------- #
# The plan: is the page included, and what the upgrade panel shows
# --------------------------------------------------------------------------- #

class PlanGate:
    """What the page knows about the plan of this computer.

    `remote` is the remote-link library; its remote_included() is the one decision. Without the
    library nothing can be decided, and the page stays locked. The prices of the plans are asked
    of the website in a background thread (`fetch`, spectranox_plans.fetch) and only for a
    locked page: info() never waits for them, and the panel shows the names alone until they
    are there. `start` starts a program from a list of arguments (subprocess.Popen)."""

    def __init__(self, remote: Any, fetch: Callable[[], Any] | None = None,
                 address: Callable[[], str] | None = None,
                 start: Callable[[list[str]], Any] | None = None,
                 keep: float = PLAN_KEEP, clock: Callable[[], float] = time.monotonic):
        self._remote = remote
        self._fetch = fetch
        self._address = address
        self._start = start
        self._keep = float(keep)
        self._clock = clock
        self._lock = threading.Lock()
        self._got: dict[str, Any] | None = None
        self._got_at = 0.0
        self._fetched: Any = None
        self._site = ""
        self._asking = False
        self._asked_at: float | None = None

    def _decide(self) -> dict[str, Any]:
        try:
            inc = self._remote.remote_included()
        except Exception:
            inc = None
        if isinstance(inc, dict) and inc.get("included") is True:
            return {"included": True, "code": "", "reason": "", "heading": ""}
        # Not included: a remote control that was still on must not stay on. Asking for its
        # state lets the root service (or root itself) save it as off; the answer is not used.
        try:
            self._remote.remote_status()
        except Exception:
            pass
        if not isinstance(inc, dict) or not isinstance(inc.get("included"), bool):
            return {"included": False, "code": "plan", "reason": PAID_LINE, "heading": PAID_HEADING,
                    "upgrade": True}
        code = str(inc.get("code") or "plan")
        if code == "license":
            return {"included": False, "code": code, "reason": SWITCHED_OFF_LINE,
                    "heading": SWITCHED_OFF_HEADING, "upgrade": False}
        return {"included": False, "code": code, "reason": str(inc.get("reason") or PAID_LINE),
                "heading": ENDED_HEADING if code == "ended" else PAID_HEADING, "upgrade": True}

    def included(self) -> bool:
        return self.info()["included"] is True

    def info(self) -> dict[str, Any]:
        """{"included", "code", "reason", "heading", "plans": [{"label", "price"}], "address"} and,
        for a plan that is not included, "upgrade". For an included plan, and for a license the
        vendor switched remote control off for ("upgrade" is False: there is nothing to upgrade
        to), plans and address are empty and nothing is asked of the website."""
        with self._lock:
            now = self._clock()
            if self._got is None or now - self._got_at >= self._keep:
                self._got, self._got_at = self._decide(), now
            out = dict(self._got)
            if out["included"] or out.get("upgrade") is False:
                out.update(plans=[], address="")
                return out
            if not self._asking and (self._asked_at is None or now - self._asked_at >= PLANS_AGAIN):
                self._asking, self._asked_at = True, now
                threading.Thread(target=self._ask_plans, daemon=True).start()
            out.update(plans=self._plans(), address=self._site)
            return out

    def _plans(self) -> list[dict[str, str]]:
        try:
            rows = self._remote.paid_plans(self._fetched)
            rows = [{"label": str(r["label"])[:60], "price": str(r.get("price") or "")[:60]}
                    for r in rows if isinstance(r, dict) and r.get("label")]
        except Exception:
            rows = []
        return rows or [{"label": label, "price": ""} for label in PAID_PLAN_LABELS]

    def _ask_plans(self) -> None:
        fetched, site = None, ""
        try:
            if self._fetch is not None:
                fetched = self._fetch()
            else:
                fetched = _load("spectranox_plans").fetch()
        except Exception:
            fetched = None
        try:
            if self._address is not None:
                site = str(self._address() or "")
            else:
                plans = _load("spectranox_plans")
                site = plans._page(plans._endpoints().get("plans_url"))
        except Exception:
            site = ""
        with self._lock:
            if isinstance(fetched, dict) and fetched.get("ok") is True:
                self._fetched = fetched            # prices that were read once stay
            if site.lower().startswith("https://") and len(site) <= 200:
                self._site = site
            self._asking = False

    def open_plans(self) -> bool:
        """Open Settings on the License page, at the plans: the fixed list of arguments of the
        library, never a shell. True when the program was started."""
        try:
            cmd = self._remote.plans_command()
            if not cmd:
                return False
            if self._start is not None:
                self._start(list(cmd))
            else:
                import subprocess
                subprocess.Popen(list(cmd), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,   # noqa: S603
                                 stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
            return True
        except Exception as exc:
            _link_detail("no_start", "Settings could not be started: " + type(exc).__name__)
            return False


# --------------------------------------------------------------------------- #
# The web server
# --------------------------------------------------------------------------- #

def _page_html(token: str, locked: bool = False, heading: str = "", line: str = "",
               upgrade: bool = True) -> str:
    import html
    return (_PAGE.replace("__TOKEN__", token).replace("__LOCKED__", "true" if locked else "false")
            .replace("__BODY_CLASS__", "locked" if locked else "")
            .replace("__DOCKOFF__", ' class="off"' if locked else "")
            .replace("__OFF__", " disabled" if locked else "")
            .replace("__PAID_HEADING__", html.escape(heading or PAID_HEADING))
            .replace("__PAID_LINE__", html.escape(line or PAID_LINE))
            .replace("__PAID_BUTTON__", PAID_BUTTON)
            .replace("__NO_UPGRADE__", "" if upgrade else " hidden"))


def make_chat_server(store: Any, runner: ChatRunner, host: str = "127.0.0.1",
                     port: int = 17444, session_token: str | None = None,
                     link: Any = None, plan: Any = None) -> tuple[ThreadingHTTPServer, str]:
    """`plan` is a PlanGate. While it says the license does not include the page, the page is
    served locked and every request that reads, creates, sends or changes something is refused
    here, whatever the page in the browser does."""
    token = session_token or secrets.token_hex(24)
    allowed_hosts: set[str] = set()

    def _plan_info() -> dict[str, Any]:
        if plan is None:
            return {"included": True, "code": "", "reason": "", "heading": "", "plans": [], "address": ""}
        return plan.info()

    def _tok_ok(value: str | None) -> bool:
        return bool(value) and secrets.compare_digest(
            value.encode("utf-8", "replace"), token.encode("ascii"))

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        # -- helpers -- #
        def _json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _text(self, code: int, text: str, extra: dict[str, str] | None = None) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _body(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > 1024 * 1024:
                return {}
            raw = self.rfile.read(n).decode("utf-8", "replace")
            try:
                obj = json.loads(raw) if raw.strip() else {}
            except ValueError:
                return {}
            return obj if isinstance(obj, dict) else {}

        def _host_ok(self) -> bool:
            if (self.headers.get("Host") or "").strip().lower() in allowed_hosts:
                return True
            self._text(HTTPStatus.FORBIDDEN, "Forbidden\n")
            return False

        def _cookie_tok(self) -> str | None:
            raw = self.headers.get("Cookie")
            if not raw:
                return None
            try:
                jar = http.cookies.SimpleCookie()
                jar.load(raw)
            except http.cookies.CookieError:
                return None
            m = jar.get(SESSION_COOKIE)
            return m.value if m else None

        def _auth(self, allow_cookie: bool) -> bool:
            if _tok_ok(self.headers.get("X-Spectranox-Token")):
                return True
            return allow_cookie and _tok_ok(self._cookie_tok())

        def _csrf_ok(self) -> bool:
            origin = self.headers.get("Origin")
            if origin and origin.strip().lower().removeprefix("http://").removeprefix("https://") not in allowed_hosts:
                self._json(HTTPStatus.FORBIDDEN, {"error": "cross-origin"})
                return False
            if not self._auth(allow_cookie=False):
                self._json(HTTPStatus.UNAUTHORIZED, {"error": "token"})
                return False
            return True

        def _guarded(self, work: Callable[[], None]) -> None:
            try:
                work()
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception:
                # the store (or the service behind it) did not answer: one plain sentence
                try:
                    self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "unavailable", "message": NOT_READY})
                except OSError:
                    pass

        def do_GET(self) -> None:
            self._guarded(self._get)

        def do_POST(self) -> None:
            self._guarded(self._post)

        # -- GET -- #
        def _get(self) -> None:
            if not self._host_ok():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/", "/index.html"):
                self._serve_page(parsed)
                return
            if not self._auth(allow_cookie=True):
                self._json(HTTPStatus.UNAUTHORIZED, {"error": "token"})
                return
            info = _plan_info()
            if path == "/api/plan":
                self._json(HTTPStatus.OK, info)
                return
            if not info["included"]:
                self._refuse_plan(info)
                return
            if path == "/api/sessions":
                self._json(HTTPStatus.OK, {"sessions": store.list_sessions()})
                return
            if path == "/api/link":
                self._json(HTTPStatus.OK, link.status() if link else {"on": False, "account": False, "online": False})
                return
            if path == "/api/ai-route":
                try:
                    aiset = _load("spectranox_ai_settings")
                    ar = aiset.auto_route(with_secrets=False, net=True)
                    payload = {k: ar.get(k) for k in ("ok", "where", "label", "reason", "error", "fix", "hw_summary")}
                except Exception:
                    payload = {"ok": False, "where": "none", "label": "", "reason": "", "error": "", "fix": "", "hw_summary": ""}
                self._json(HTTPStatus.OK, payload)
                return
            if path.startswith("/api/sessions/"):
                rest = path[len("/api/sessions/"):]
                qs = urllib.parse.parse_qs(parsed.query)
                after = int((qs.get("after") or ["0"])[0] or 0)
                if rest.endswith("/events"):
                    self._events(rest[:-len("/events")], after)
                    return
                sid = rest
                if not store.exists(sid):
                    self._json(HTTPStatus.NOT_FOUND, {"error": "no_session"})
                    return
                self._json(HTTPStatus.OK, {"meta": store.meta(sid), "items": store.items(sid, after),
                                           "busy": runner.busy(sid)})
                return
            self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

        def _refuse_plan(self, info: dict[str, Any]) -> None:
            # the license does not include the page: nothing is read, created, sent or changed
            self._json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "license",
                                              "message": str(info.get("reason") or PAID_LINE)})

        def _serve_page(self, parsed: urllib.parse.ParseResult) -> None:
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            if "token" in qs:
                if not _tok_ok((qs.get("token") or [""])[0]):
                    self._text(HTTPStatus.FORBIDDEN, "Sign-in required.\n")
                    return
                self._text(HTTPStatus.SEE_OTHER, "ok\n", {
                    "Location": "/",
                    "Set-Cookie": f"{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/",
                })
                return
            if not _tok_ok(self._cookie_tok()):
                self._text(HTTPStatus.FORBIDDEN, "Sign-in required.\n")
                return
            info = _plan_info()
            raw = _page_html(token, locked=not info["included"], heading=str(info.get("heading") or ""),
                             line=str(info.get("reason") or ""),
                             upgrade=info.get("upgrade") is not False).encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _events(self, sid: str, after: int) -> None:
            if not store.exists(sid):
                self._json(HTTPStatus.NOT_FOUND, {"error": "no_session"})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            seen = after
            deadline = time.time() + 300
            try:
                while time.time() < deadline:
                    got = store.read(sid, seen)      # one question for the items and the state
                    items, meta = got["items"], got["meta"]
                    for it in items:
                        seen = max(seen, int(it.get("n", seen)))
                        self.wfile.write(b"event: item\ndata: " + json.dumps(it, ensure_ascii=False).encode("utf-8") + b"\n\n")
                    self.wfile.write(b"event: meta\ndata: " + json.dumps(
                        {"state": meta.get("state", "idle"), "busy": runner.busy(sid)}, ensure_ascii=False).encode("utf-8") + b"\n\n")
                    self.wfile.flush()
                    time.sleep(0.5)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return

        # -- POST -- #
        def _post(self) -> None:
            if not self._host_ok():
                return
            if not self._csrf_ok():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._body()
            info = _plan_info()
            if path == "/api/plan/open":
                # the button of the upgrade panel: Settings, License page, at the plans
                opened = ((not info["included"]) and info.get("upgrade") is not False
                          and plan is not None and bool(plan.open_plans()))
                self._json(HTTPStatus.OK, {"ok": opened, "message": PLANS_OPENING if opened else PLANS_NOT_OPENED})
                return
            if not info["included"]:
                self._refuse_plan(info)
                return
            if path == "/api/sessions":
                sid = store.create(str(body.get("title") or ""))
                self._json(HTTPStatus.OK, {"sid": sid})
                return
            if path == "/api/link":
                if link is None:
                    self._json(HTTPStatus.OK, {"on": False, "account": False, "online": False})
                    return
                self._json(HTTPStatus.OK, link.set_on(bool(body.get("on"))))
                return
            if path.startswith("/api/sessions/"):
                rest = path[len("/api/sessions/"):]
                if "/" in rest:
                    sid, action = rest.split("/", 1)
                else:
                    sid, action = rest, ""
                if not store.exists(sid):
                    self._json(HTTPStatus.NOT_FOUND, {"error": "no_session"})
                    return
                if action == "say":
                    self._json(HTTPStatus.OK, runner.say(sid, str(body.get("text") or ""), origin="device"))
                    return
                if action == "answer":
                    self._json(HTTPStatus.OK, runner.answer(sid, str(body.get("ask") or ""),
                                                            bool(body.get("allow")), origin="device"))
                    return
                if action == "stop":
                    self._json(HTTPStatus.OK, runner.stop(sid))
                    return
            self._json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    httpd = ThreadingHTTPServer((host, 0 if port is None else port), Handler)
    bound = httpd.server_address[1]
    for h in (host, "localhost", "127.0.0.1"):
        allowed_hosts.add(f"{h}:{bound}")
        allowed_hosts.add(h)
    url = f"http://{host}:{bound}/?token={token}"
    return httpd, url


_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Spectranox AI</title>
<style>
:root{
  --bg:#0a0e16;--panel:#0d1220;--ink:#e7edf7;--dim:#9aa7bd;--faint:#5f6b82;
  --line:#1b2233;--line2:#151b28;--blue:#2f6bf6;--blue-d:#2a5fe0;--blue-ink:#9db8ff;
  --userbub:#2f6bf6;--card:#111826;
  --hi-bg:#3a1d20;--hi-ink:#ff8d8d;--med-bg:#362c12;--med-ink:#f0c074;--lo-bg:#16233f;--lo-ink:#8fb6ff;
  --ok:#22c55e;--red:#ef4444;--amber:#f59e0b;--live:#0a1626;
}
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;font:14px/1.5 "Inter",system-ui,"Segoe UI",sans-serif;background:var(--bg);color:var(--ink);
  display:grid;grid-template-columns:272px 1fr;height:100vh;overflow:hidden}
svg{display:block}
::-webkit-scrollbar{width:10px;height:10px}::-webkit-scrollbar-thumb{background:#1e2838;border-radius:8px}::-webkit-scrollbar-track{background:transparent}
.ic{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.9;stroke-linecap:round;stroke-linejoin:round}
#side{background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column;min-width:0}
#brand{display:flex;align-items:center;gap:10px;padding:16px 18px 10px}
#brand .logo{width:30px;height:30px;border-radius:8px;background:linear-gradient(135deg,#2f90ff,#0d3f85);display:flex;align-items:center;justify-content:center}
#brand .logo svg{width:19px;height:19px}
#brand .nm{font:800 17px "Sora","Inter",sans-serif;letter-spacing:.5px;color:var(--ink)}
#brand .nm b{color:var(--blue)}
#newbtn{margin:8px 14px 10px;padding:12px 14px;border:0;border-radius:11px;background:var(--blue);color:#fff;
  font:600 14px Inter,sans-serif;cursor:pointer;display:flex;align-items:center;gap:9px;box-shadow:0 6px 16px rgba(37,99,235,.35)}
#newbtn:hover{background:var(--blue-d)}#newbtn:disabled{opacity:.5;cursor:default;box-shadow:none}
#search{margin:0 14px 14px;display:flex;align-items:center;gap:9px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;color:var(--faint);background:rgba(255,255,255,.03)}
#search input{border:0;outline:0;background:transparent;font:14px Inter;color:var(--ink);width:100%}
.lbl{padding:4px 20px;font:600 12px Inter;letter-spacing:.3px;color:var(--faint)}
#list{flex:1;overflow:auto;padding:4px 10px 10px}
.conv{display:flex;align-items:center;gap:11px;padding:11px 12px;border-radius:10px;cursor:pointer;color:var(--dim);white-space:nowrap;overflow:hidden}
.conv .ci{width:17px;height:17px;color:var(--faint);flex:none}
.conv .ct{overflow:hidden;text-overflow:ellipsis;font-size:14px}
.conv:hover{background:rgba(255,255,255,.05)}.conv.on{background:rgba(47,107,246,.16);color:var(--blue-ink)}
.conv.on .ci{color:var(--blue)}.conv.on .ct{font-weight:600}
#me{border-top:1px solid var(--line);padding:12px 16px;display:flex;align-items:center;gap:11px}
#me .av{width:34px;height:34px;border-radius:50%;background:rgba(47,107,246,.18);color:var(--blue-ink);display:flex;align-items:center;justify-content:center;font-weight:700;flex:none}
#me .nm{font-weight:600;font-size:13px;line-height:1.25;color:var(--ink)}#me .em{font-size:11px;color:var(--faint)}
#body{display:grid;grid-template-columns:1fr 340px;min-width:0;min-height:0}
#main{display:flex;flex-direction:column;min-width:0;min-height:0;background:var(--bg)}
#head{display:flex;align-items:center;gap:12px;padding:16px 22px;border-bottom:1px solid var(--line);background:var(--panel)}
#head .tgt{width:36px;height:36px;border-radius:10px;background:rgba(239,68,68,.14);color:var(--red);display:flex;align-items:center;justify-content:center;flex:none}
#head .ht{font:700 18px "Sora",Inter,sans-serif;color:var(--ink)}
#head .badge{font:600 12px Inter;padding:3px 10px;border-radius:999px;background:rgba(47,107,246,.16);color:var(--blue-ink)}
#head .badge.done{background:rgba(34,197,94,.15);color:#6ee7a0}
#head .sp{flex:1}
#head .conn{display:flex;align-items:center;gap:7px;color:#4ade80;font-weight:600;font-size:13px}
#head .conn.off{color:var(--faint)}
#head .conn .dot{width:8px;height:8px;border-radius:50%;background:var(--ok)}
#head .conn.off .dot{background:var(--faint)}
#head .menu{color:var(--faint);cursor:pointer;padding:4px}
#routeBar{padding:9px 22px;border-bottom:1px solid var(--line);background:rgba(47,107,246,.08);color:var(--dim);font-size:12.5px;line-height:1.4}
#routeBar b{color:var(--blue-ink);font-weight:600}
#routeBar.warn{background:rgba(245,158,11,.10)}
#routeBar.warn b{color:var(--med-ink)}
#routeBar[hidden]{display:none}
#log{flex:1;overflow:auto;padding:26px 28px;display:flex;flex-direction:column;gap:20px}
.msg{display:flex;gap:12px;max-width:760px}.msg.user{align-self:flex-end;max-width:620px}
.msg .av{width:34px;height:34px;border-radius:9px;flex:none;display:flex;align-items:center;justify-content:center;background:#16243d;border:1px solid #223455}
.msg .av svg{width:20px;height:20px;color:#cfe0ff}
.msg .who{font-weight:700;margin-bottom:4px;font-size:14px;color:var(--ink)}.msg .txt{color:#c4cfe0;white-space:pre-wrap}
.bub{background:var(--userbub);color:#fff;border-radius:16px 16px 4px 16px;padding:13px 17px;font-size:15px;line-height:1.5;white-space:pre-wrap}
.toolblk{color:#c4cfe0;font:13px ui-monospace,Consolas,monospace;background:rgba(255,255,255,.03);border:1px solid var(--line);border-radius:10px;padding:10px 13px;white-space:pre-wrap;max-width:620px;margin-top:8px}
.toolblk .t{color:var(--blue);font-weight:700}
.note{color:var(--dim);font-size:13px;font-style:italic}
.scan{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px 18px;margin-top:12px;max-width:620px;box-shadow:0 10px 26px rgba(0,0,0,.35)}
.scan .top{display:flex;align-items:center;gap:11px}.scan .wave{color:var(--blue)}
.scan .nm{font:700 16px Inter;flex:1;color:var(--ink)}.scan .pct{font:700 17px Inter;color:var(--blue)}
.scan .bar{height:7px;border-radius:999px;background:#1a2334;margin:13px 0 11px;overflow:hidden}
.scan .bar i{display:block;height:100%;border-radius:999px;background:linear-gradient(90deg,#3b82f6,#2563eb)}
.scan .meta{display:flex;justify-content:space-between;color:var(--dim);font-size:13px;margin-bottom:6px}
.scan .meta b{color:var(--ink)}
.finds{margin-top:10px;border-top:1px solid var(--line2);padding-top:4px}
.find{display:flex;align-items:flex-start;gap:14px;padding:11px 0;border-bottom:1px solid var(--line2)}
.find:last-child{border-bottom:0}
.sev{font:700 12px Inter;padding:3px 11px;border-radius:7px;flex:none;min-width:64px;text-align:center}
.sev.hi{background:var(--hi-bg);color:var(--hi-ink)}.sev.med{background:var(--med-bg);color:var(--med-ink)}.sev.lo{background:var(--lo-bg);color:var(--lo-ink)}
.find .ft{font-size:14px;color:#cbd5e8;padding-top:1px}
.stamp{color:var(--faint);font-size:12px;margin-top:10px}
.acts{display:flex;gap:11px;margin-top:12px}
.act{display:flex;align-items:center;gap:8px;padding:9px 15px;border:1px solid var(--line);border-radius:10px;background:rgba(255,255,255,.03);color:var(--dim);cursor:pointer;font:600 13px Inter}
.act:hover{border-color:var(--blue);color:var(--blue-ink)}.act .ic{width:16px;height:16px}
.ask{max-width:620px;background:rgba(47,107,246,.10);border:1px solid #24375e;border-radius:12px;padding:14px 16px}
.ask .q{margin-bottom:10px}.ask .q b{color:var(--ink)}.ask .why{color:var(--dim);font-size:13px}
.ask button{margin-right:9px;padding:8px 17px;border-radius:9px;border:0;cursor:pointer;font:700 13px Inter}
.allow{background:var(--ok);color:#06351b}.deny{background:rgba(255,255,255,.08);color:#c4cfe0}
.ans{font-weight:700;margin-top:4px}.ans.y{color:#4ade80}.ans.n{color:var(--dim)}
#up{margin:4px 0 2px;max-width:620px;display:flex;align-items:center;gap:16px;background:#121a2b;border:1px solid #223150;border-radius:14px;padding:14px 16px}
#up[hidden]{display:none}
#up .ut{flex:1}#up .uh{font:700 15px Inter;color:var(--ink)}#up .us{color:var(--dim);font-size:13px}
#up .ub{border:0;border-radius:10px;background:var(--red);color:#fff;font:700 14px Inter;padding:11px 20px;cursor:pointer;white-space:nowrap}
#up .ub:hover{filter:brightness(1.07)}
#upsaid{max-width:620px;color:var(--dim);font-size:13px}#upsaid:empty{display:none}
#bar{padding:14px 22px 18px;border-top:1px solid var(--line);background:var(--bg)}
#dock{display:flex;align-items:center;gap:12px;background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:8px 10px 8px 16px;box-shadow:0 4px 16px rgba(0,0,0,.3)}
#dock.off{opacity:.6}
#dock .plus{color:var(--faint)}
#in{flex:1;border:0;outline:0;background:transparent;font:15px Inter;color:var(--ink);resize:none;height:26px;padding:3px 0}
#in::placeholder{color:var(--faint)}
#mic{color:var(--faint);cursor:pointer;padding:4px}
#send{width:40px;height:40px;border:0;border-radius:11px;background:var(--blue);color:#fff;display:flex;align-items:center;justify-content:center;cursor:pointer;flex:none}
#send:hover{background:var(--blue-d)}#send:disabled{opacity:.5;cursor:default}
#rail{background:var(--panel);border-left:1px solid var(--line);display:flex;flex-direction:column;min-width:0;overflow:auto}
#rail .rh{display:flex;align-items:center;padding:18px 20px 12px}
#rail .rh .rt{font:700 17px "Sora",Inter,sans-serif;flex:1;color:var(--ink)}#rail .rh .exp{color:var(--faint);cursor:pointer}
.live{margin:0 20px;border-radius:12px;overflow:hidden;background:var(--live);border:1px solid #16263f}
.live .tb{display:flex;align-items:center;gap:8px;padding:7px 10px;color:#9fb3d1;font-size:11px;border-bottom:1px solid #16263f}
.live .tb .sp{flex:1}
.live .scr{display:flex;min-height:150px}
.live .dk{width:44px;background:#0a1626;border-right:1px solid #16263f;display:flex;flex-direction:column;align-items:center;gap:14px;padding:12px 0}
.live .dk i{width:18px;height:18px;border-radius:5px;display:block;opacity:.9}
.live .win{flex:1;padding:14px}
.live .wbar{display:flex;align-items:center;gap:8px;background:#0e2036;border:1px solid #1b3a5e;border-radius:7px 7px 0 0;padding:6px 9px;color:#cfe0f5;font-size:11px}
.live .wbar .sp{flex:1}
.live .wbody{background:#0b1a2e;border:1px solid #1b3a5e;border-top:0;border-radius:0 0 7px 7px;padding:11px}
.live .pbar{height:5px;border-radius:999px;background:#17304f;margin:0 0 12px;overflow:hidden}
.live .pbar i{display:block;height:100%;background:#2f90ff}
.live .chk{display:flex;align-items:center;gap:9px;color:#aebfd6;font-size:12px;margin:6px 0}
.live .chk .c{width:15px;height:15px;color:#22c55e}
.dev{display:flex;align-items:center;gap:12px;padding:16px 20px 8px}
.dev .gi{width:40px;height:40px;border-radius:10px;background:#14203a;color:#cfe0ff;display:flex;align-items:center;justify-content:center;flex:none}
.dev .dn{font:700 16px Inter;color:var(--ink)}.dev .ds{color:var(--dim);font-size:13px}
.kv{display:flex;justify-content:space-between;align-items:center;padding:10px 20px;border-top:1px solid var(--line2)}
.kv .k{color:var(--dim)}.kv .v{font-weight:700;color:var(--ink)}
.rbtns{display:flex;gap:11px;padding:14px 20px}
.rbtns button{flex:1;display:flex;align-items:center;justify-content:center;gap:8px;padding:11px;border-radius:11px;font:700 13px Inter;cursor:pointer}
.take{border:0;background:var(--blue);color:#fff}.take:hover{background:var(--blue-d)}
.end{border:1px solid rgba(239,68,68,.45);background:transparent;color:var(--red)}.end:hover{background:rgba(239,68,68,.12)}
.actv{padding:12px 20px 20px}.actv .at{font:700 15px Inter;margin:6px 0 10px;color:var(--ink)}
.arow{display:flex;align-items:flex-start;gap:11px;padding:9px 0}
.arow .ai{width:18px;height:18px;flex:none;margin-top:1px}.arow .atx{flex:1;font-size:13px;color:#c4cfe0}
.arow .aa{color:var(--faint);font-size:12px;white-space:nowrap}
.arow.i1 .ai{color:var(--blue)}.arow.i2 .ai{color:var(--red)}.arow.i3 .ai{color:var(--amber)}
.rnote{padding:0 20px 18px;color:var(--faint);font-size:12px}
/* In a narrow window (the page inside Settings) the conversation keeps the room: first the
   remote-session column goes, then the list of conversations. */
@media (max-width: 1000px){#body{grid-template-columns:1fr}#rail{display:none}}
@media (max-width: 720px){body{grid-template-columns:1fr}#side{display:none}}
</style></head>
<body class="__BODY_CLASS__">
<aside id="side">
  <div id="brand">
    <span class="logo"><svg viewBox="0 0 24 24" fill="none"><path d="M12 2.5l7 2.6v5.5c0 4.4-2.9 7.9-7 9.4-4.1-1.5-7-5-7-9.4V5.1l7-2.6z" fill="#bcd8ff" stroke="#eaf3ff" stroke-width="1.1"/><path d="M8.6 12.2l2.3 2.3 4.4-4.6" stroke="#0d3f85" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
    <span class="nm">SPECTRA<b>NOX</b></span>
  </div>
  <button id="newbtn"__OFF__><svg class="ic" viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg> New conversation</button>
  <div id="search"><svg class="ic" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.2-3.2"/></svg><input id="q" placeholder="Search"></div>
  <div class="lbl">Recent conversations</div>
  <div id="list"></div>
  <div id="me"><span class="av" id="meav">S</span><div><div class="nm" id="menm">Spectranox</div><div class="em">spectranox.in</div></div></div>
</aside>
<div id="body">
  <section id="main">
    <div id="head">
      <span class="tgt"><svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3.4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/></svg></span>
      <span class="ht" id="headTitle">Website scan</span>
      <span class="badge done" id="headBadge">Finished</span>
      <span class="sp"></span>
      <span class="conn off" id="conn"><span class="dot"></span><span id="connTxt">Not connected</span></span>
      <span class="menu"><svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="5" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="12" cy="19" r="1.4"/></svg></span>
    </div>
    <div id="routeBar" hidden></div>
    <div id="log"></div>
    <div id="bar">
      <div id="dock"__DOCKOFF__>
        <svg class="ic plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>
        <textarea id="in" rows="1" placeholder="Ask Spectranox AI…"__OFF__></textarea>
        <span id="mic"><svg class="ic" viewBox="0 0 24 24"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0M12 18v3"/></svg></span>
        <button id="send"__OFF__><svg class="ic" viewBox="0 0 24 24" stroke-width="2.1"><path d="M12 19V5M5 12l7-7 7 7"/></svg></button>
      </div>
    </div>
  </section>
  <aside id="rail">
    <div class="rh"><span class="rt">Remote session</span><span class="exp"><svg class="ic" viewBox="0 0 24 24"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg></span></div>
    <div class="live">
      <div class="tb"><span>Spectranox OS</span><span class="sp"></span><span>example.com</span></div>
      <div class="scr">
        <div class="dk"><i style="background:#e8662a"></i><i style="background:#3b82f6"></i><i style="background:#334155"></i><i style="background:#64748b"></i></div>
        <div class="win">
          <div class="wbar"><svg viewBox="0 0 24 24" fill="none" stroke="#9fb3d1" stroke-width="1.7" style="width:13px;height:13px"><path d="M12 3l7 2.6v5.5c0 4.4-2.9 7.9-7 9.4-4.1-1.5-7-5-7-9.4V5.6z"/></svg><span>Website scan</span><span class="sp"></span><span style="color:#5aa6ff">100%</span></div>
          <div class="wbody">
            <div class="pbar"><i style="width:100%"></i></div>
            <div class="chk"><svg class="c" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M20 6L9 17l-5-5"/></svg> Open doors</div>
            <div class="chk"><svg class="c" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M20 6L9 17l-5-5"/></svg> Login and forms</div>
            <div class="chk"><svg class="c" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M20 6L9 17l-5-5"/></svg> Plugins and versions</div>
          </div>
        </div>
      </div>
    </div>
    <div class="dev"><span class="gi"><svg class="ic" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg></span><div><div class="dn">example.com</div><div class="ds">Checked with Spectranox Security OS</div></div></div>
    <div class="kv"><span class="k">Latency</span><span class="v">24 ms</span></div>
    <div class="kv"><span class="k">Session time</span><span class="v">00:03:22</span></div>
    <div class="rbtns">
      <button class="take" id="takeBtn"><svg class="ic" viewBox="0 0 24 24" style="width:16px;height:16px"><path d="M5 3l14 9-14 9z"/></svg> Take control</button>
      <button class="end" id="endBtn"><svg class="ic" viewBox="0 0 24 24" style="width:16px;height:16px"><rect x="6" y="6" width="12" height="12" rx="2"/></svg> End session</button>
    </div>
    <div class="actv">
      <div class="at">Activity</div>
      <div class="arow i1"><svg class="ai" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M2 12h3l2.5-7 4 16 3-9 2 4h5.5"/></svg><span class="atx">Scan started on example.com</span><span class="aa">04:43 AM</span></div>
      <div class="arow i2"><svg class="ai" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16h.01"/></svg><span class="atx">Login page weakness found</span><span class="aa">04:47 AM</span></div>
    </div>
    <div class="rnote">A preview of a scan. Turn on remote control to connect a device.</div>
  </aside>
</div>
<script>
const TOKEN="__TOKEN__", LOCKED=__LOCKED__;
let sid=null, seen=0, es=null;
const $=s=>document.querySelector(s), log=$("#log");
const api=(m,p,b)=>fetch(p,{method:m,headers:{"X-Spectranox-Token":TOKEN,"Content-Type":"application/json"},body:b?JSON.stringify(b):undefined}).then(r=>r.json());
const esc=t=>{const d=document.createElement("div");d.textContent=t==null?"":String(t);return d.innerHTML;};
const AI_AV='<div class="av"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2.5l7 2.6v5.5c0 4.4-2.9 7.9-7 9.4-4.1-1.5-7-5-7-9.4V5.1z"/><path d="M8.6 12.2l2.3 2.3 4.4-4.6"/></svg></div>';

// The example.com scan shown as the welcome illustration (a preview of what a scan looks like).
const DEMO=log.innerHTML=`
  <div class="msg user"><div class="bub">Scan example.com. Tell me what an attacker could break into.</div></div>
  <div class="msg">${AI_AV}<div style="min-width:0">
    <div class="who">Spectranox AI</div>
    <div class="txt">I'm testing example.com the way an attacker would.</div>
    <div class="scan"><div class="top"><svg class="ic wave" viewBox="0 0 24 24"><path d="M2 12h3l2.5-7 4 16 3-9 2 4h5.5"/></svg><span class="nm">Scan of example.com</span><span class="pct">100%</span></div>
      <div class="bar"><i style="width:100%"></i></div>
      <div class="meta"><span>200 of 200 checks complete</span><b>3 findings</b></div>
      <div class="finds">
        <div class="find"><span class="sev hi">High</span><span class="ft">Attackers can read customer data through the login page</span></div>
        <div class="find"><span class="sev med">Medium</span><span class="ft">An outdated plugin has a known weakness</span></div>
        <div class="find"><span class="sev lo">Low</span><span class="ft">Two browser protections are switched off</span></div>
      </div></div>
    <div class="acts"><button class="act"><svg class="ic" viewBox="0 0 24 24"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.2-3.2"/></svg> View findings</button>
      <button class="act"><svg class="ic" viewBox="0 0 24 24"><path d="M12 3l7 2.6v5.5c0 4.4-2.9 7.9-7 9.4-4.1-1.5-7-5-7-9.4V5.6z"/></svg> Review fixes</button></div>
  </div></div>
  <div id="up"><div class="ut"><div class="uh">Upgrade to use Spectranox AI</div><div class="us">Use our exclusive AI models trained to do the job</div></div><button class="ub" id="upBtn"__NO_UPGRADE__>Upgrade Now</button></div>
  <div id="upsaid"></div>`;

function setHead(title, badge, badgeClass){
  $("#headTitle").textContent=title||"Spectranox AI";
  const b=$("#headBadge"); if(badge){b.textContent=badge;b.className="badge "+(badgeClass||"");b.hidden=false;} else {b.hidden=true;}
}
function row(cls){const d=document.createElement("div");d.className=cls;log.appendChild(d);log.scrollTop=log.scrollHeight;return d;}
function render(it){
  if(it.t==="user"){row("msg user").innerHTML='<div class="bub">'+esc(it.text)+'</div>';}
  else if(it.t==="ai"){row("msg").innerHTML=AI_AV+'<div style="min-width:0"><div class="who">Spectranox AI</div><div class="txt">'+esc(it.text)+'</div></div>';}
  else if(it.t==="tool"){row("toolblk").innerHTML='<span class="t">'+esc(it.name)+'</span> '+esc(it.args||"")+(it.text?'\\n'+esc(it.text):'');}
  else if(it.t==="note"){row("note").textContent=it.text;}
  else if(it.t==="ask"){
    const d=row("ask");d.dataset.ask=it.ask;
    d.innerHTML='<div class="q"><b>Allow this?</b> '+esc(it.name)+' '+esc(it.args||"")+'<div class="why">'+esc(it.why||"")+'</div></div>';
    const y=document.createElement("button");y.className="allow";y.textContent="Allow";
    const n=document.createElement("button");n.className="deny";n.textContent="Deny";
    y.onclick=()=>answer(it.ask,true);n.onclick=()=>answer(it.ask,false);
    d.appendChild(y);d.appendChild(n);
  }
  else if(it.t==="answer"){
    const d=log.querySelector('.ask[data-ask="'+CSS.escape(it.ask)+'"]');
    if(d){d.querySelectorAll("button").forEach(b=>b.remove());
      const s=document.createElement("div");s.className="ans "+(it.allow?"y":"n");s.textContent=it.allow?"Allowed":"Denied";d.appendChild(s);}
  }
}
function answer(ask,allow){api("POST","/api/sessions/"+sid+"/answer",{ask:ask,allow:allow});}
function openStream(){
  if(es)es.close();
  es=new EventSource("/api/sessions/"+sid+"/events?after="+seen);
  es.addEventListener("item",e=>{const it=JSON.parse(e.data);if(it.n>seen)seen=it.n;render(it);});
  es.addEventListener("meta",e=>{const m=JSON.parse(e.data);
    setHead($("#headTitle").textContent, m.state==="working"?"Working":(m.state==="waiting"?"Waiting for you":"Ready"), m.state==="working"?"":"done");
    $("#send").disabled=!!m.busy;});
}
async function openConv(id,title){
  sid=id;seen=0;log.innerHTML="";
  document.querySelectorAll(".conv").forEach(e=>e.classList.toggle("on",e.dataset.sid===id));
  setHead(title||"Conversation","Ready","done");
  const d=await api("GET","/api/sessions/"+id);
  (d.items||[]).forEach(it=>{if(it.n>seen)seen=it.n;render(it);});
  if(!(d.items||[]).length){const n=row("note");n.textContent="Ask Spectranox AI to do something to start.";}
  openStream();
}
async function refresh(){
  const d=await api("GET","/api/sessions");const l=$("#list");
  const list=d.sessions||[];
  l.innerHTML="";
  const ICON='<svg class="ci" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>';
  list.forEach(s=>{const e=document.createElement("div");e.className="conv"+(s.sid===sid?" on":"");
    e.dataset.sid=s.sid;e.innerHTML=ICON+'<span class="ct">'+esc(s.title||"New conversation")+'</span>';
    e.onclick=()=>openConv(s.sid,s.title);l.appendChild(e);});
  if(!list.length && sid===null){log.innerHTML=DEMO;wireUpgrade();}
}
async function newChat(){const d=await api("POST","/api/sessions",{});if(d.sid){await refresh();openConv(d.sid,"");}}
async function send(){
  const t=$("#in").value.trim();if(!t)return;
  if(!sid){const d=await api("POST","/api/sessions",{});if(!d.sid)return;await refresh();await openConv(d.sid,"");}
  $("#in").value="";
  await api("POST","/api/sessions/"+sid+"/say",{text:t});refresh();
}
function wireUpgrade(){const b=$("#upBtn");if(b)b.onclick=doUpgrade;}
async function doUpgrade(){try{const d=await api("POST","/api/plan/open",{});const s=$("#upsaid");if(s)s.textContent=d.message||"";}catch(e){}}
function showConn(d){
  const on=!!(d&&d.on), online=!!(d&&d.online);
  const c=$("#conn");c.className="conn"+(on&&online?"":" off");
  $("#connTxt").textContent=on?(online?"Connected":"On"):"Not connected";
}
async function loadLink(){try{showConn(await api("GET","/api/link"));}catch(e){}}
function showPlan(d){
  const up=$("#up"), btn=$("#upBtn");
  if(d.included){document.body.classList.remove("locked");$("#in").disabled=false;$("#send").disabled=false;$("#newbtn").disabled=false;$("#dock").classList.remove("off");if(up)up.hidden=true;return;}
  if(!up)return;
  up.hidden=false;
  if(d.upgrade===false){                       // the plan has it, the vendor switched it off: show why, no button
    if(btn)btn.hidden=true;
    if(d.heading)up.querySelector(".uh").textContent=d.heading;
    if(d.reason)up.querySelector(".us").textContent=d.reason;
  }else{                                        // free keeps the marketing wording; a license that ended says so
    if(btn)btn.hidden=false;
    if(d.code && d.code!=="plan"){
      if(d.heading)up.querySelector(".uh").textContent=d.heading;
      if(d.reason)up.querySelector(".us").textContent=d.reason;
    }
  }
}
async function loadPlan(){try{const d=await api("GET","/api/plan");showPlan(d);}catch(e){}}
async function loadRoute(){
  try{
    const r=await api("GET","/api/ai-route"), bar=$("#routeBar");
    if(!bar||!r||(!r.reason&&!r.error))return;
    const tag=r.where==="local"?"Local AI":(r.where==="cloud"?"Cloud AI":"AI route");
    const head=r.label?(tag+" ("+r.label+")"):tag;
    const body=r.ok?(r.reason||""):((r.error||r.reason||"")+(r.fix?(" "+r.fix):""));
    bar.className=r.ok?"":"warn";
    bar.innerHTML="<b>"+esc(head)+":</b> "+esc(body);
    bar.hidden=false;
  }catch(e){}
}

$("#send").onclick=send;
$("#in").addEventListener("keydown",e=>{if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();send();}});
$("#newbtn").onclick=newChat;
$("#takeBtn").onclick=()=>{const b=$("#in");b.focus();};
wireUpgrade();
if(LOCKED){loadPlan();setInterval(loadPlan,5000);}
else{refresh();loadLink();loadPlan();loadRoute();setInterval(refresh,4000);setInterval(loadLink,8000);setInterval(loadPlan,30000);}
</script>
</body></html>"""


def run_link(stop: threading.Event | None = None) -> int:
    """"spectranox-chat --link": keep remote control connected with no window and no page.

    Started at login. While remote control is off it ends at once: no store is opened, no link is
    built and nothing is sent anywhere. While it is on it carries the link (the same rules as the
    page: the same AI, the same approvals) until it is turned off, the license stops including
    it, or the conversation page opens and carries the link itself. It prints nothing."""
    try:
        remote = _load("spectranox_remote")
        if not remote.is_root():
            # An ordinary user (the login entry): the root service carries the link. When remote
            # control is on, ask for that service to be started again (after a restart); the
            # control service checks the license, the account and who turned it on.
            if remote.remote_is_on():
                remote.remote_set_on(True)
            return 0
        if not remote.remote_is_on():
            return 0
        # the conversations of the person who turned remote control on, and nobody else's
        chat = _chat_store_mod()
        store = chat.ChatStore(chat.user_root(remote.link_owner()))
        runner = ChatRunner(store)
        link = remote.build_link(store, runner)
    except Exception as exc:
        _link_detail("no_start", type(exc).__name__)
        return 0
    stop = stop or threading.Event()
    try:
        import signal
        for name in ("SIGTERM", "SIGINT", "SIGHUP"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), lambda *_: stop.set())
    except (ValueError, OSError):
        pass                  # not the main thread (a test): the caller's `stop` ends it
    try:
        remote.run_headless(link, stop, busy=runner.any_busy)
    except Exception as exc:
        _link_detail("fault", type(exc).__name__)
        try:
            link.close()
        except Exception:
            pass
    return 0


def _link_detail(code: str, detail: str) -> None:
    try:
        _load("spectranox_remote")._detail(code, detail)
    except Exception:
        pass


class ServiceLink:
    """What the page shows and changes about remote control when it does not carry the link
    itself (an ordinary user, or root while another user's remote control is on): the answers of
    remote_status() and remote_set_on(), which go through the root control service."""

    def __init__(self, remote: Any):
        self._remote = remote

    def status(self) -> dict[str, Any]:
        st = self._remote.remote_status()
        return {"on": bool(st.get("on")), "account": bool(st.get("account")),
                "online": bool(st.get("online")), "why": str(st.get("code") or ""),
                "reason": str(st.get("reason") or "")}

    def set_on(self, on: bool) -> dict[str, Any]:
        answer = self._remote.remote_set_on(bool(on))
        out = self.status()
        if not answer.get("ok"):
            out["why"] = str(answer.get("code") or "")
            out["reason"] = str(answer.get("reason") or out["reason"])   # the refusal, in its fixed sentence
        return out


def follow_setting(link: Any, stop: threading.Event, poll: float = 2.0,
                   mine: Callable[[], bool] | None = None) -> None:
    """While the page is open it carries the link (so Allow and Deny on the page reach the step
    that asked). This keeps the page in step with the on/off setting when Settings or the
    terminal changes it: on -> carry the link, asking the windowless program to hand it over;
    off -> stop at once. `mine` says whether remote control was turned on for this page's own
    conversations; when another user turned it on, the page leaves the link to the root service."""
    while not stop.wait(poll):
        try:
            on = link.is_on() and (mine is None or bool(mine()))
            if on and not link.active():
                if link.allowed():
                    link.start()
            elif not on and link.active():
                link.stop()
        except Exception:
            pass


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Spectranox conversation page")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=17444)
    ap.add_argument("--open", action="store_true", help="open it in the Spectranox browser")
    ap.add_argument("--link", action="store_true",
                    help="no page: keep remote control connected while it is turned on")
    args = ap.parse_args(argv)
    if args.link:
        return run_link()
    store, runner, link, remote, carries = build_page_parts()
    # Always with the plan: a license that does not include the page gets it locked, with the
    # upgrade panel, and the server refuses everything else.
    try:
        httpd, url = make_chat_server(store, runner, host=args.host, port=args.port, link=link,
                                      plan=PlanGate(remote))
    except OSError as exc:
        # The page is already running for this person (a second click on its menu entry, seen on a
        # real start 2026-12-31: it ended with an error text and opened nothing). The running one
        # is shown again; its address was noted in this person's own run folder when it started.
        import errno
        if exc.errno != errno.EADDRINUSE:
            print(MSG_PAGE_NOT_STARTED, file=sys.stderr)
            return 1
        url = _noted_page_address()
        if not url:
            print(MSG_PAGE_BUSY, file=sys.stderr)
            return 1
        print(MSG_PAGE_ALREADY_OPEN)
        if args.open:
            try:
                import webbrowser
                webbrowser.open(url)
            except Exception:
                pass
        return 0
    _note_page_address(url)
    print(f"Spectranox AI page: {url}")
    if args.open:
        try:
            import webbrowser
            webbrowser.open(url)
        except Exception:
            pass
    done = threading.Event()
    if carries:
        threading.Thread(target=follow_setting, args=(link, done),
                         kwargs={"mine": lambda: remote.link_owner() == 0}, daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        done.set()
        _note_page_address("")
        if carries:
            hand_back(link, remote)
    return 0


MSG_PAGE_ALREADY_OPEN = "The Spectranox AI page is already running. It is shown again."
MSG_PAGE_BUSY = "The Spectranox AI page could not be started: another program is using its place. Restart the computer and try again."
MSG_PAGE_NOT_STARTED = "The Spectranox AI page could not be started. Restart the computer and try again."


def _page_address_note() -> str:
    """Where the running page notes its address: this person's own run folder (nobody else reads it)."""
    folder = os.environ.get("XDG_RUNTIME_DIR") or ""
    return os.path.join(folder, "spectranox-chat.url") if folder and os.path.isdir(folder) else ""


def _note_page_address(url: str) -> None:
    """Note the running page's address (it carries the page's key), or take the note away ("")."""
    path = _page_address_note()
    if not path:
        return
    try:
        if not url:
            os.unlink(path)
            return
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(url + "\n")
    except OSError:
        pass


def _noted_page_address() -> str:
    """The address the running page noted, when the note is this person's own and private."""
    path = _page_address_note()
    try:
        st = os.stat(path)
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            return ""
        with open(path, encoding="utf-8") as fh:
            url = fh.read().strip()
    except (OSError, AttributeError):
        return ""
    return url if url.startswith("http://127.0.0.1:") or url.startswith("http://localhost:") else ""


def build_page_parts(remote: Any = None, call: Callable[..., Any] | None = None) -> tuple:
    """(store, runner, link, remote, carries) for the page.

    Root: the store is opened directly and, when remote control is root's own, the page carries
    the link while it is open (carries = True), as before. An ordinary user: the store and
    remote control go through the root control service (`call` is spectranox_control.call); the
    page never opens the root-only store or the license proof, and never carries the link."""
    chat = _chat_store_mod()
    try:
        remote = remote or _load("spectranox_remote")
    except Exception:
        remote = None
    as_root = bool(remote.is_root()) if remote is not None else (hasattr(os, "geteuid") and os.geteuid() == 0)
    if not as_root:
        if call is None:
            def call(op: str, args: dict[str, Any]) -> Any:
                return _load("spectranox_control").call(op, args)
        store = chat.ServiceStore(call)
        runner = ChatRunner(store)
        return store, runner, (ServiceLink(remote) if remote is not None else None), remote, False
    store = chat.ChatStore()
    runner = ChatRunner(store)
    if remote is None:
        return store, runner, None, None, False
    try:
        if remote.link_owner() != 0 and remote.remote_is_on():
            return store, runner, ServiceLink(remote), remote, False   # another user's remote control
        link = remote.build_link(store, runner)
        link.wants_turn = True     # while the page is open, the page carries the link
        if link.is_on() and link.allowed():
            link.start()
        return store, runner, link, remote, True
    except Exception:
        return store, runner, None, remote, False   # the page still works locally without the account link


def hand_back(link: Any, remote: Any, start_program: Callable[[], bool] | None = None) -> bool:
    """The page closes: give the link back to the windowless program when remote control is still
    on, so the laptop stays connected. True when that program was started."""
    if link is None or remote is None:
        return False
    try:
        link.close()
        if link.is_on() and link.allowed():
            return bool((start_program or remote._start_link_program)())
    except Exception:
        pass
    return False


if __name__ == "__main__":
    raise SystemExit(main())
