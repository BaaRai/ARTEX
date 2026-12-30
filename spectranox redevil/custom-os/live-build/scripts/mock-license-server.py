#!/usr/bin/env python3
"""A local stand-in for the license server, for tests only.

Speaks the small part of the Firebase Realtime Database REST API that the guard
uses (GET/PUT of <path>.json) and keeps everything in memory, so tests never
touch the real database.

    mock-license-server.py PORT [CONTROL.json]

CONTROL.json is re-read on every request and may hold:
    {"db":    {"spectranox": {"licenses": {"<key hash>": {"issued": true}}}},
     "delay": 0,          seconds to wait before answering a license lookup
     "deny":  false}      answer every request with 401, as an unconfigured database does

GET /__dump returns everything written so far.
"""
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
CONTROL = sys.argv[2] if len(sys.argv) > 2 else ""
STORE = {}
LOCK = threading.Lock()


def control():
    if not CONTROL:
        return {}
    try:
        with open(CONTROL, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def lookup(tree, parts):
    node = tree
    for part in parts:
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _parts(self):
        path = self.path.split("?", 1)[0]
        if not path.endswith(".json"):
            return None
        return [p for p in path[:-5].split("/") if p]

    def do_GET(self):
        ctl = control()
        if self.path.startswith("/__dump"):
            with LOCK:
                return self._send(200, STORE)
        if ctl.get("deny"):
            return self._send(401, {"error": "Permission denied"})
        parts = self._parts()
        if parts is None:
            return self._send(404, {"error": "not found"})
        if "licenses" in parts and ctl.get("delay"):
            time.sleep(float(ctl["delay"]))
        with LOCK:
            value = lookup(STORE, parts)
        if value is None:
            value = lookup(ctl.get("db") or {}, parts)
        self._send(200, value)

    def do_PUT(self):
        ctl = control()
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        if ctl.get("deny"):
            return self._send(401, {"error": "Permission denied"})
        parts = self._parts()
        if not parts:
            return self._send(400, {"error": "bad path"})
        try:
            value = json.loads(raw.decode("utf-8"))
        except ValueError:
            return self._send(400, {"error": "bad json"})
        with LOCK:
            node = STORE
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node[parts[-1]] = value
        self._send(200, value)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
