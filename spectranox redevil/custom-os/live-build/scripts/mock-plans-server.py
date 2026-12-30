#!/usr/bin/env python3
"""A local stand-in for the website's list of plans, for tests and the test machine only.

The real address (https://spectranox.in/api/security-os.php?editions=1) is public and needs
no sign-in. This program answers the same request on this computer, with the three plans as
the website words them today, so the plans view of the OS can be built and tried before the
website is uploaded.

    mock-plans-server.py PORT [--file plans.json] [--answer KIND] [--delay SECONDS] [--drip SECONDS]
                         [--bind ADDRESS]
    mock-plans-server.py --print            print the answer it gives, as a start for plans.json

plans.json holds the whole answer ({"success": true, "enabled": true, "editions": [...]}) and
is read again at every request: change a price in it and the next request gets the new price.
Without --file the built-in three plans are served.

--answer KIND, for tests (default: ok):
    ok           the plans
    not-found    404 with a web page (what spectranox.in answers until the website is uploaded)
    error        500 with the website's own error answer
    slow         waits --delay seconds (default 30), then the plans
    slow-headers sends the first lines of the answer one byte every --drip seconds (default 0.2)
    slow-body    sends the first lines at once, then the plans one byte every --drip seconds
    huge         a correct answer of about 5 MiB
    not-json     200 with a web page
    wrong-json   200 with JSON of another shape
    off          {"success": true, "enabled": false}
    empty        the answer with no plans in it
    redirect     302 to the address in --redirect-to (a request that carries moved=1 gets the plans)

In the OS, point the plans view at it with the environment variable
SPECTRANOX_PLANS_API=http://127.0.0.1:PORT/api/security-os.php?editions=1
(from a test machine the host computer is 10.0.2.2). The OS takes that variable only for
127.0.0.1, localhost and 10.0.2.2.

Tests load this file as a module and use PlansServer; `received` is what the server was sent.
"""
import argparse
import copy
import json
import select
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

API_PATH = "/api/security-os.php"
ANSWERS = ("ok", "not-found", "error", "slow", "slow-headers", "slow-body", "huge", "not-json", "wrong-json",
           "off", "empty", "redirect")

WEB_PAGE = ("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Spectranox</title></head>\n"
            "<body><div id=\"root\"></div><script src=\"/assets/index.js\"></script></body></html>\n")

# The website's own plans (spectranox-api/api/_licence_engine.php, LE_EDITIONS), 24 December 2026.
EDITIONS = (
    {"id": "student", "label": "Free Edition", "rank": 1, "free": True, "price_paise": None, "for_sale": False,
     "plan": {"max_devices": 1, "model_b": 8, "tokens_m": 0, "scan": "listed", "sites": 0, "months": 0,
              "max_tier": "8b"}},
    {"id": "security", "label": "Security Edition", "rank": 2, "free": False, "price_paise": 749900,
     "for_sale": True,
     "plan": {"max_devices": 2, "model_b": 32, "tokens_m": 1, "scan": "own", "sites": 10, "months": 12,
              "max_tier": "32b"}},
    {"id": "enterprise", "label": "Ultimate Security Edition", "rank": 3, "free": False, "price_paise": 1649900,
     "for_sale": True,
     "plan": {"max_devices": 5, "model_b": 92, "tokens_m": 10, "scan": "any", "sites": 0, "months": 12,
              "max_tier": "92b"}},
)


def _number(value) -> str:
    """8 -> "8", 1.5 -> "1.5" (as the website's number_format with the zeros taken off)."""
    return f"{float(value):.2f}".rstrip("0").rstrip(".")


def offer_lines(plan: dict, extras=()) -> list:
    """What a plan includes, in the website's words (lo_offer in _licence_orders.php)."""
    devices, sites = plan["max_devices"], plan["sites"]
    online = plan["tokens_m"] > 0
    scan = {"listed": "Scan our practice targets",
            "own": "Scan your own website, 1 a month" if sites == 1
            else f"Scan your own websites, up to {sites} a month"}.get(plan["scan"],
                                                                      "Scan unlimited websites you may test")
    lines = [
        {"kind": "computers", "text": "1 computer" if devices == 1 else f"{devices} computers"},
        {"kind": "model", "text": f"On-device AI up to {_number(plan['model_b'])}B"},
        {"kind": "online" if online else "offline",
         "text": f"Online AI, {_number(plan['tokens_m'])}M tokens a month" if online
         else "Works on your computer only, no online AI"},
        {"kind": "scan", "text": scan},
    ]
    return lines + [{"kind": "more", "text": text} for text in extras]


def edition(row: dict, extras=()) -> dict:
    """One plan as the website answers it (lo_editions)."""
    plan = copy.deepcopy(row["plan"])
    return {"months": plan["months"], "extras": list(extras), "lines": offer_lines(plan, extras), "plan": plan,
            "id": row["id"], "label": row["label"], "rank": row["rank"], "max_devices": plan["max_devices"],
            "max_tier": plan["max_tier"], "free": row["free"], "price_paise": row["price_paise"],
            "for_sale": row["for_sale"]}


def default_answer() -> dict:
    return {"success": True, "enabled": True, "editions": [edition(row) for row in EDITIONS]}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        pass

    def _send(self, status, data: bytes, kind="application/json; charset=utf-8", extra=()):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, private")
        self.send_header("Connection", "close")
        for name, value in extra:
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except OSError:
            pass
        self.close_connection = True

    def _gone(self) -> bool:
        """Has the other side closed the connection, or is the stand-in stopping?"""
        if self.server.owner.stopping.is_set():
            return True
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            return bool(readable) and self.connection.recv(1, 0x2) == b""      # 0x2: look, do not take
        except (OSError, ValueError):
            return True

    def _wait(self, seconds) -> bool:
        """Wait; False when the other side went away meanwhile."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if self._gone():
                return False
            time.sleep(min(0.05, max(0.0, end - time.monotonic())))
        return not self._gone()

    def _drip(self, data: bytes, head_at_once: bool):
        """The answer one byte at a time: a server that never stops sending and never gets done."""
        owner = self.server.owner
        head = ("HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                f"Content-Length: {len(data)}\r\nCache-Control: no-store, private\r\n"
                "Connection: close\r\n\r\n").encode("ascii")
        self.close_connection = True
        try:
            if head_at_once:
                self.connection.sendall(head)
                rest = data
            else:
                rest = head + data
            for n in range(len(rest)):
                if not self._wait(owner.drip):
                    return
                self.connection.sendall(rest[n:n + 1])
        except OSError:
            pass

    def _json(self, status, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def _page(self, status):
        self._send(status, WEB_PAGE.encode("utf-8"), "text/html; charset=utf-8")

    def _any(self):
        owner = self.server.owner
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(min(length, 1 << 20)) if length > 0 else b""
        with owner.lock:
            owner.received.append({"method": self.command, "path": self.path,
                                   "headers": {k.lower(): v for k, v in self.headers.items()},
                                   "body": body.decode("utf-8", "replace")})
        parts = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parts.query)
        if parts.path != API_PATH or self.command != "GET":
            return self._page(404)
        answer = owner.answer
        if answer == "not-found":
            return self._page(404)
        if answer == "error":
            return self._json(500, {"success": False, "message": "Editions cannot be loaded right now."})
        if answer == "redirect" and not query.get("moved"):
            return self._send(302, b"", extra=(("Location", owner.redirect_to),))
        if answer == "not-json":
            return self._page(200)
        if answer == "wrong-json":
            return self._json(200, ["success", True])
        if answer == "off":
            return self._json(200, {"success": True, "enabled": False})
        if not query.get("editions"):
            return self._json(200, {"success": True, "enabled": True})
        if answer == "slow" and not self._wait(owner.delay):
            self.close_connection = True
            return None
        if answer in ("slow-headers", "slow-body"):
            raw = owner.raw()
            if raw is None:
                raw = json.dumps(owner.plans(), ensure_ascii=False).encode("utf-8")
            return self._drip(raw, answer == "slow-body")
        if answer == "empty":
            return self._json(200, {"success": True, "enabled": True, "editions": []})
        if answer == "huge":
            data = owner.plans()
            if isinstance(data, dict):
                data = dict(data, padding="x" * (5 * 1024 * 1024))
            return self._json(200, data)
        raw = owner.raw()
        if raw is not None:
            return self._send(200, raw)
        return self._json(200, owner.plans())

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = _any


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class PlansServer:
    """The stand-in, for a test: start(), stop(), .url, .answer, .received, .set_plans()."""

    def __init__(self, port=0, file="", answer="ok", delay=30.0, bind="127.0.0.1", redirect_to="", drip=0.2):
        self.file = str(file or "")
        self.answer = answer
        self.delay = float(delay)
        self.drip = float(drip)
        self.redirect_to = redirect_to
        self.received: list = []
        self.lock = threading.Lock()
        self.stopping = threading.Event()
        self._own = None
        self._raw = None
        self._http = _Server((bind, int(port)), _Handler)
        self._http.owner = self
        self.port = self._http.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.url = f"{self.base}{API_PATH}?editions=1"
        self._thread = None

    def set_plans(self, answer) -> None:
        """Serve this answer (any JSON value) from now on; None goes back to the file or the built-in plans."""
        self._own, self._raw = (copy.deepcopy(answer), None)

    def set_raw(self, data) -> None:
        """Serve exactly these bytes with status 200; None switches it off."""
        self._raw = data

    def raw(self):
        if self._raw is not None:
            return self._raw
        if self._own is None and self.file:
            try:                                   # read again at every request, served as it is
                with open(self.file, "rb") as fh:
                    return fh.read()
            except OSError:
                return b""
        return None

    def plans(self):
        if self._own is not None:
            return copy.deepcopy(self._own)
        if self.file:
            try:
                with open(self.file, encoding="utf-8") as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return None
        return default_answer()

    def start(self):
        self._thread = threading.Thread(target=self._http.serve_forever, kwargs={"poll_interval": 0.05},
                                        daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.stopping.set()
        self._http.shutdown()
        self._http.server_close()
        if self._thread:
            self._thread.join(timeout=5)

    def serve_forever(self) -> None:
        try:
            self._http.serve_forever()
        finally:
            self._http.server_close()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="A local stand-in for the website's list of plans (tests only).")
    ap.add_argument("port", nargs="?", type=int, default=8791)
    ap.add_argument("--file", default="", help="the answer as JSON; read again at every request")
    ap.add_argument("--answer", choices=ANSWERS, default="ok")
    ap.add_argument("--delay", type=float, default=30.0, help="seconds to wait with --answer slow")
    ap.add_argument("--drip", type=float, default=0.2,
                    help="seconds between two bytes with --answer slow-headers and slow-body")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--redirect-to", default="http://localhost:9/elsewhere")
    ap.add_argument("--print", action="store_true", dest="show", help="print the built-in answer and end")
    args = ap.parse_args(argv)
    if args.show:
        sys.stdout.reconfigure(encoding="utf-8", newline="\n")
        print(json.dumps(default_answer(), indent=2, ensure_ascii=False))
        return 0
    server = PlansServer(args.port, args.file, args.answer, args.delay, args.bind, args.redirect_to, args.drip)
    print(f"plans stand-in: {server.url}  (answer: {args.answer}"
          + (f", file: {args.file}" if args.file else "") + ")", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
