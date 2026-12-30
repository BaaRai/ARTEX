#!/usr/bin/env python3
"""Spectranox OS admin panel: a web page on this PC for the vendor console.

    python panel.py                 open http://127.0.0.1:8765 in the browser
    python panel.py --port 9000
    python panel.py --no-browser

What it is. A small web server that only this PC can reach (127.0.0.1). The
page it serves is a face for the vendor console, spectranox-admin.py: every
button builds a console command, shows what that command would write, and runs
it when you confirm. The console and the signing key stay where they are, in
the builder container (/build/keys = C:\\SpectranoxOS-Build\\keys); this
server reaches them with `docker exec`, the same way `manage.ps1 control` does.

How it writes to the database.
  * /build/keys/service-account.json exists  -> live: changes go straight to
    the database (CONTROL-PLANE.md, section 2, says how to get that file).
  * it does not exist                        -> export: nothing is sent; the
    console keeps a mirror and writes <node>-to-import.json files into
    /build/import (C:\\SpectranoxOS-Build\\import) for the Firebase console's
    Import JSON.

For tests (never the real database):
    python panel.py --console-arg=--db --console-arg=http://127.0.0.1:18765 \
                    --console-arg=--keydir --console-arg=/tmp/scratch-keys

Safety. The server answers only requests that carry the token it put into the
page it served, with a Host header naming this machine, so another website
open in the browser cannot drive it. It runs only the console's own commands.
Standard library only.
"""
import argparse
import json
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTAINER = "spectranox-kali-builder"
BRIDGE = "/workspace/live-build/security/admin-panel/bridge.py"
SERVICE_ACCOUNT = "/build/keys/service-account.json"
EXPORT_DIR = "/build/import"
COMMANDS = ("init", "config", "endpoints", "catalog", "release", "links", "notice", "policy",
            "license", "events", "feedback", "errors", "presence", "rules", "doctor")
MAX_BODY = 256 * 1024
MAX_ARGS = 200
RUN_TIMEOUT = 900          # hashing a large model file for the catalog takes minutes

TOKEN = secrets.token_urlsafe(32)
LOCK = threading.Lock()    # one console command at a time: they share the ledger file
HISTORY = []               # this run's commands, newest last (kept in memory only)
SETTINGS = {"globals": [], "container": CONTAINER, "port": 8765}


def bridge(request, timeout=RUN_TIMEOUT):
    """One request to bridge.py inside the builder; returns its JSON answer."""
    request = dict(request, globals=SETTINGS["globals"])
    try:
        proc = subprocess.run(
            ["docker", "exec", "-i", SETTINGS["container"], "python3", BRIDGE],
            input=json.dumps(request).encode("utf-8"), capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return {"error": "the docker command was not found on this PC"}
    except subprocess.TimeoutExpired:
        return {"error": f"the console did not answer within {timeout} seconds"}
    text = proc.stdout.decode("utf-8", "replace").strip()
    if not text:
        why = proc.stderr.decode("utf-8", "replace").strip()[-400:]
        return {"error": f"the builder container did not answer ({why or 'no output'}). "
                         f"Is Docker Desktop running and the container '{SETTINGS['container']}' up?"}
    try:
        return json.loads(text)
    except ValueError:
        return {"error": "the console's answer could not be read: " + text[-300:]}


def choose_globals(extra):
    """Console options that say where writes go. Explicit ones win; else live when
    the service-account key is there, else export files."""
    if extra:
        return list(extra)
    try:
        found = subprocess.run(["docker", "exec", SETTINGS["container"], "test", "-s", SERVICE_ACCOUNT],
                               capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        found = False
    return ["--auth", SERVICE_ACCOUNT] if found else ["--export", EXPORT_DIR]


class Handler(BaseHTTPRequestHandler):
    server_version = "SpectranoxPanel/1"

    def log_message(self, fmt, *args):                 # quiet: the page shows its own history
        pass

    # ---- answers
    def send_json(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def local_host(self):
        host = (self.headers.get("Host") or "").lower()
        port = SETTINGS["port"]
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    # ---- the page
    def do_GET(self):
        if not self.local_host():
            return self.send_json(403, {"error": "this panel answers only on this PC"})
        if self.path.split("?", 1)[0] not in ("/", "/index.html"):
            return self.send_json(404, {"error": "not found"})
        page = (HERE / "index.html").read_text(encoding="utf-8").replace("__PANEL_TOKEN__", TOKEN)
        data = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                         "connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; "
                         "frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    # ---- the API
    def do_POST(self):
        if not self.local_host():
            return self.send_json(403, {"error": "this panel answers only on this PC"})
        if not secrets.compare_digest(self.headers.get("X-Panel-Token") or "", TOKEN):
            return self.send_json(403, {"error": "this page is out of date: reload it"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self.send_json(413, {"error": "request too large"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self.send_json(400, {"error": "bad request"})
        if not isinstance(body, dict):
            return self.send_json(400, {"error": "bad request"})

        if self.path == "/api/state":
            with LOCK:
                answer = bridge({"op": "state"}, timeout=120)
            answer["history"] = HISTORY[-200:]
            return self.send_json(200, answer)

        if self.path == "/api/run":
            argv = body.get("argv")
            if (not isinstance(argv, list) or not argv or len(argv) > MAX_ARGS
                    or not all(isinstance(a, str) and len(a) <= 8000 for a in argv)):
                return self.send_json(400, {"error": "bad command"})
            if argv[0] not in COMMANDS:
                return self.send_json(400, {"error": f"'{argv[0]}' is not a console command"})
            if any(a in ("--db", "--auth", "--db-secret-file", "--export", "--keydir", "--ledger") for a in argv):
                return self.send_json(400, {"error": "where the console writes is fixed when the panel starts"})
            dry = bool(body.get("dry"))
            with LOCK:
                answer = bridge({"op": "run", "argv": argv, "dry": dry})
                if not dry:
                    HISTORY.append({"at": time.strftime("%Y-%m-%d %H:%M:%S"), "argv": argv,
                                    "code": answer.get("code", 1), "out": answer.get("out", answer.get("error", ""))})
            return self.send_json(200, answer)

        return self.send_json(404, {"error": "not found"})


def main():
    parser = argparse.ArgumentParser(description="Spectranox OS admin panel (this PC only).")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--container", default=CONTAINER, help="the builder container that holds the console")
    parser.add_argument("--console-arg", action="append", default=[], metavar="ARG",
                        help="a console option that says where it writes (repeat it); for tests")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    SETTINGS["port"] = args.port
    SETTINGS["container"] = args.container
    SETTINGS["globals"] = choose_globals(args.console_arg)
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        print(f"Cannot open port {args.port}: {exc}. Another panel may be running; try --port.", file=sys.stderr)
        return 1
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Spectranox admin panel: {url}")
    print(f"Console options: {' '.join(SETTINGS['globals'])}")
    print("Close this window (or press Ctrl+C) to stop the panel.")
    sys.stdout.flush()
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
