#!/usr/bin/env python3
"""A stand-in for the Firebase Realtime Database REST API, for tests and demos.

Never shipped in the image. Standard library only, in memory, threaded.

    mock-rtdb.py PORT [SEED.json]

Binds 127.0.0.1 only. For /<path>.json it answers:
  GET     read (X-Firebase-ETag: true -> ETag header, If-None-Match -> 304,
          shallow=true, print=silent -> 204, print=pretty)
  PUT     replace the node, answer the data written
  PATCH   update the named children; keys containing "/" are multi-path updates
  POST    push under a generated, time-ordered key, answer {"name": key}
  DELETE  remove, answer null
  if-match on PUT and DELETE (412 with the current value and its ETag on mismatch,
  "null_etag" matches an empty location), server values {".sv": "timestamp"} and
  {".sv": {"increment": n}}, and streaming (server-sent events) when the request
  has "Accept: text/event-stream".
Nulls, empty objects and empty lists vanish and empty parents are pruned, as in
the real database. A path without ".json" answers 404.

Control endpoints (not part of Firebase):
  GET  /__dump                                      the whole tree
  POST /__rules {"deny_read": [prefixes], "deny_write": [prefixes]}
                                                    401 {"error": "Permission denied"}
  POST /__fail  {"status": 503, "count": n}         the next n data requests fail
  POST /__delay {"seconds": x}                      every data request waits x seconds

Importable (the file name has a dash, so load it by path):
  server, base_url = start(port=0, seed=None)
  server.tree            the live dict
  server.write(path, value)   a PUT that also notifies streams
  server.read(path)      the value as GET would answer it
  server.stop()
"""
import base64
import hashlib
import json
import queue
import random
import select
import socket
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

# Seconds between keep-alive events on an idle stream (tests shorten it).
KEEPALIVE_SEC = 15
# How often a stream thread checks for new events, a stopped server or a gone client.
POLL_SEC = 0.1
# Largest request body accepted.
MAX_BODY = 64 * 1024 * 1024

PUSH_CHARS = "-0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdefghijklmnopqrstuvwxyz"
NULL_ETAG = "null_etag"
BAD_KEY_CHARS = frozenset(".$#[]/")
INT64_MIN = -(2 ** 63)
INT64_MAX = 2 ** 63 - 1
BAD_JSON = "Invalid data; couldn't parse JSON object, array, or value."
_STOP = object()


class RTDBError(Exception):
    """An error answered to the client as {"error": message} with a status."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class _PreconditionFailed(Exception):
    def __init__(self, value, tag):
        super().__init__("precondition failed")
        self.value = value
        self.tag = tag


# ---------------------------------------------------------------- data rules

def _check_key(key):
    if not isinstance(key, str) or not key:
        raise RTDBError(400, "Invalid key: keys must be non-empty strings.")
    if len(key.encode("utf-8")) > 768:
        raise RTDBError(400, "Invalid key: longer than 768 bytes.")
    for ch in key:
        if ch in BAD_KEY_CHARS or ord(ch) < 32 or ord(ch) == 127:
            raise RTDBError(400, "Invalid key %r: keys cannot contain . $ # [ ] / or "
                                 "control characters." % key)


def _split_path(path):
    """Split "a/b/c" into validated segments (empty segments are ignored)."""
    parts = [p for p in str(path).split("/") if p]
    for p in parts:
        _check_key(p)
    return parts


def _is_index(key):
    return key.isascii() and key.isdigit() and (key == "0" or not key.startswith("0"))


def _list_to_dict(items):
    return {str(i): v for i, v in enumerate(items) if v is not None}


def _normalize(value):
    """Validate a JSON value and drop nulls, empty objects and empty lists."""
    if value is None:
        return None
    if isinstance(value, bool) or isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise RTDBError(400, BAD_JSON)
        return value
    if isinstance(value, list):
        items = [_normalize(v) for v in value]
        if all(v is not None for v in items):
            return items or None
        return _list_to_dict(items) or None
    if isinstance(value, dict):
        if ".value" in value:
            if set(value) - {".value", ".priority"}:
                raise RTDBError(400, "Invalid data; .value cannot sit next to other keys.")
            return _normalize(value[".value"])
        out = {}
        for key, child in value.items():
            if key == ".priority":
                continue
            _check_key(key)
            child = _normalize(child)
            if child is not None:
                out[key] = child
        return out or None
    raise RTDBError(400, BAD_JSON)


def _render(node):
    """A fresh copy of a stored node as the database answers it.

    An object whose keys are all integers, with more than half of the indexes
    from 0 to the largest one present, is answered as an array (gaps are null).
    """
    if isinstance(node, dict):
        out = {k: _render(v) for k, v in node.items()}
        if out and all(_is_index(k) for k in out):
            top = max(int(k) for k in out)
            if len(out) * 2 > top + 1:
                return [out.get(str(i)) for i in range(top + 1)]
        return out
    if isinstance(node, list):
        return [_render(v) for v in node]
    return node


def _child(node, key):
    if isinstance(node, dict):
        return node.get(key)
    if isinstance(node, list) and _is_index(key) and int(key) < len(node):
        return node[int(key)]
    return None


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def etag_of(value):
    """The ETag of a rendered value: stable across key order, "null_etag" for null."""
    if value is None:
        return NULL_ETAG
    digest = hashlib.sha1(_canonical(value).encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


def _clean_etag(text):
    text = (text or "").strip()
    if text.startswith("W/"):
        text = text[2:]
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    return text


# -------------------------------------------------------------------- server

class _Listener:
    def __init__(self, parts):
        self.parts = parts
        self.queue = queue.Queue()


class MockRTDB(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, address):
        super().__init__(address, _Handler)
        self.lock = threading.RLock()
        self.tree = {}
        self.listeners = set()
        self.deny_read = []
        self.deny_write = []
        self.fail_status = 503
        self.fail_count = 0
        self.delay_sec = 0.0
        self.stopping = False
        self.base_url = "http://127.0.0.1:%d" % self.server_address[1]
        self._thread = None
        self._last_push_ms = -1
        self._last_push_rand = [0] * 12

    # --- reading

    def _get(self, parts):
        node = self.tree
        for part in parts:
            node = _child(node, part)
            if node is None:
                return None
        return node

    def _render_at(self, parts):
        if not parts and not self.tree:
            return None
        return _render(self._get(parts))

    def read(self, path=""):
        """The value at path, as a GET would answer it."""
        parts = _split_path(_strip_json(path))
        with self.lock:
            return self._render_at(parts)

    def dump(self):
        with self.lock:
            return _render(self.tree)

    # --- writing (callers hold self.lock)

    def _set(self, parts, value):
        """Store an already normalized value at parts (None deletes and prunes)."""
        if not parts:
            if value is not None and not isinstance(value, (dict, list)):
                raise RTDBError(400, "The root of this mock database must be an object.")
            self.tree.clear()
            if isinstance(value, list):
                value = _list_to_dict(value)
            if value:
                self.tree.update(value)
            return
        node = self.tree
        chain = []
        for part in parts[:-1]:
            nxt = node.get(part)
            if isinstance(nxt, list):
                nxt = _list_to_dict(nxt)
                node[part] = nxt
            elif not isinstance(nxt, dict):
                if value is None:
                    return
                nxt = {}
                node[part] = nxt
            chain.append((node, part))
            node = nxt
        last = parts[-1]
        if value is not None:
            node[last] = value
            return
        node.pop(last, None)
        child = node
        while chain and not child:
            parent, key = chain.pop()
            parent.pop(key, None)
            child = parent

    def _server_value(self, sv, parts):
        if sv == "timestamp":
            return int(time.time() * 1000)
        if isinstance(sv, dict) and set(sv) == {"increment"}:
            delta = sv["increment"]
            if isinstance(delta, bool) or not isinstance(delta, (int, float)):
                raise RTDBError(400, "Invalid data; increment needs a number.")
            current = self._get(parts)
            if isinstance(current, bool) or not isinstance(current, (int, float)):
                return delta
            result = current + delta
            if isinstance(result, int) and not INT64_MIN <= result <= INT64_MAX:
                result = float(result)
            return result
        raise RTDBError(400, "Invalid data; unknown server value %s." % json.dumps(sv))

    def _resolve(self, value, parts):
        if isinstance(value, dict):
            if ".sv" in value:
                if len(value) != 1:
                    raise RTDBError(400, "Invalid data; .sv cannot sit next to other keys.")
                return self._server_value(value[".sv"], parts)
            return {k: self._resolve(v, parts + [k]) for k, v in value.items()}
        if isinstance(value, list):
            return [self._resolve(v, parts + [str(i)]) for i, v in enumerate(value)]
        return value

    def _mutate(self, kind, parts, apply, patch_data=None):
        """Apply a write and queue one event for every stream it touches."""
        depth = len(parts)
        above = [(lis, _canonical(self._render_at(lis.parts)))
                 for lis in self.listeners
                 if len(lis.parts) > depth and lis.parts[:depth] == parts]
        apply()
        put_data = self._render_at(parts) if kind == "put" else None
        for lis in self.listeners:
            n = len(lis.parts)
            if n <= depth and parts[:n] == lis.parts:
                rel = "/" + "/".join(parts[n:])
                if kind == "put":
                    lis.queue.put(("put", {"path": rel, "data": put_data}))
                else:
                    lis.queue.put(("patch", {"path": rel, "data": patch_data}))
        for lis, old in above:
            new = self._render_at(lis.parts)
            if _canonical(new) != old:
                lis.queue.put(("put", {"path": "/", "data": new}))

    def _op_set(self, parts, raw):
        value = _normalize(self._resolve(raw, parts))
        if not parts and value is not None and not isinstance(value, (dict, list)):
            raise RTDBError(400, "The root of this mock database must be an object.")
        self._mutate("put", parts, lambda: self._set(parts, value))
        return _render(value)

    def _op_update(self, parts, mapping):
        if not isinstance(mapping, dict):
            raise RTDBError(400, "Invalid data; a PATCH body must be an object.")
        entries = []
        for key, raw in mapping.items():
            sub = _split_path(key)
            if not sub:
                raise RTDBError(400, "Invalid data; empty path in a multi-path update.")
            entries.append((sub, raw))
        for i, (a, _) in enumerate(entries):
            for b, _ in entries[i + 1:]:
                n = min(len(a), len(b))
                if a[:n] == b[:n]:
                    raise RTDBError(400, "Invalid data; paths in a multi-path update overlap.")
        resolved = [(sub, _normalize(self._resolve(raw, parts + sub))) for sub, raw in entries]
        data = {"/".join(sub): _render(v) for sub, v in resolved}

        def apply():
            for sub, v in resolved:
                self._set(parts + sub, v)

        self._mutate("patch", parts, apply, data)
        return {"/".join(sub): _render(v) for sub, v in resolved}

    def _push_id(self):
        now = int(time.time() * 1000)
        if now <= self._last_push_ms:
            now = self._last_push_ms
            rand = self._last_push_rand
            i = 11
            while i >= 0 and rand[i] == 63:
                rand[i] = 0
                i -= 1
            if i >= 0:
                rand[i] += 1
            else:
                now += 1
                rand = [random.randrange(64) for _ in range(12)]
        else:
            rand = [random.randrange(64) for _ in range(12)]
        self._last_push_ms = now
        self._last_push_rand = rand
        stamp = []
        t = now
        for _ in range(8):
            stamp.append(PUSH_CHARS[t % 64])
            t //= 64
        return "".join(reversed(stamp)) + "".join(PUSH_CHARS[r] for r in rand)

    def _op_push(self, parts, raw):
        key = self._push_id()
        self._op_set(parts + [key], raw)
        return key

    def write(self, path, value):
        """PUT value at path ("a/b", "/a/b" or "/a/b.json") and notify streams."""
        parts = _split_path(_strip_json(path))
        with self.lock:
            return self._op_set(parts, value)

    # --- control

    def denied(self, kind, parts):
        rules = self.deny_read if kind == "read" else self.deny_write
        return any(parts[:len(rule)] == rule for rule in rules)

    def set_rules(self, deny_read=(), deny_write=()):
        with self.lock:
            self.deny_read = [_split_path(p) for p in deny_read]
            self.deny_write = [_split_path(p) for p in deny_write]

    def stop(self):
        """Stop serving and end every open stream. Safe to call twice."""
        with self.lock:
            first = not self.stopping
            self.stopping = True
            for lis in self.listeners:
                lis.queue.put(_STOP)
        if not first:
            return
        if self._thread is not None and self._thread.is_alive():
            self.shutdown()
            self._thread.join(5)
        self.server_close()


def _strip_json(path):
    path = str(path)
    return path[:-5] if path.endswith(".json") else path


# ------------------------------------------------------------------- handler

class _Handler(BaseHTTPRequestHandler):
    server_version = "mock-rtdb/1"
    protocol_version = "HTTP/1.0"

    def log_message(self, *_args):
        pass

    def do_GET(self):
        self._dispatch("GET")

    def do_PUT(self):
        self._dispatch("PUT")

    def do_POST(self):
        self._dispatch("POST")

    def do_PATCH(self):
        self._dispatch("PATCH")

    def do_DELETE(self):
        self._dispatch("DELETE")

    def do_HEAD(self):
        self._send_raw(405, b"", "text/plain")

    # --- plumbing

    def _dispatch(self, method):
        try:
            self._handle(method)
        except RTDBError as err:
            self._send_json(err.status, {"error": err.message})
        except _PreconditionFailed as pre:
            self._send_json(412, pre.value, etag=pre.tag)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_raw(self, status, data, ctype, extra=None):
        self.send_response(status)
        if status not in (204, 304):
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Access-Control-Allow-Origin", "*")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if status not in (204, 304) and data:
            self.wfile.write(data)

    def _send_json(self, status, value, etag=None, pretty=False, silent=False):
        extra = {"ETag": etag} if etag is not None else None
        if silent:
            return self._send_raw(204, b"", "", extra)
        text = json.dumps(value, indent=2 if pretty else None, ensure_ascii=False)
        self._send_raw(status, text.encode("utf-8"), "application/json; charset=utf-8", extra)

    def _read_body(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = []
            total = 0
            while True:
                line = self.rfile.readline(1024).strip()
                size = int(line.split(b";")[0] or b"0", 16)
                if size == 0:
                    while self.rfile.readline(1024).strip():
                        pass
                    break
                total += size
                if total > MAX_BODY:
                    raise RTDBError(400, "Request body too large.")
                chunks.append(self.rfile.read(size))
                self.rfile.readline(1024)
            return b"".join(chunks)
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise RTDBError(400, "Bad Content-Length.") from None
        if length < 0 or length > MAX_BODY:
            raise RTDBError(400, "Request body too large.")
        return self.rfile.read(length) if length else b""

    @staticmethod
    def _parse(raw, required=True):
        if not raw.strip():
            if required:
                raise RTDBError(400, "No data supplied.")
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise RTDBError(400, BAD_JSON) from None

    # --- requests

    def _handle(self, method):
        srv = self.server
        url = urlsplit(self.path)
        query = {k: v[-1] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        raw = self._read_body()

        if method == "POST":
            override = (self.headers.get("X-HTTP-Method-Override")
                        or query.get("x-http-method-override"))
            if override:
                method = override.strip().upper()
                if method not in ("GET", "PUT", "POST", "PATCH", "DELETE"):
                    raise RTDBError(400, "Unsupported method override %r." % override)

        if url.path == "/__dump":
            if method != "GET":
                raise RTDBError(405, "Use GET for /__dump.")
            return self._send_json(200, srv.dump())
        if url.path in ("/__rules", "/__fail", "/__delay"):
            if method != "POST":
                raise RTDBError(405, "Use POST for %s." % url.path)
            return self._control(url.path, self._parse(raw, required=False) or {})

        if not url.path.endswith(".json"):
            raise RTDBError(404, "404 Not Found")
        parts = _split_path("/".join(unquote(p) for p in url.path[:-5].split("/")))

        with srv.lock:
            delay = srv.delay_sec
        if delay > 0:
            time.sleep(delay)
        with srv.lock:
            if srv.fail_count > 0:
                srv.fail_count -= 1
                status = srv.fail_status
                try:
                    phrase = HTTPStatus(status).phrase
                except ValueError:
                    phrase = "Error"
                raise RTDBError(status, phrase)

        accept = (self.headers.get("Accept") or "").lower()
        if method == "GET" and "text/event-stream" in accept:
            return self._stream(parts)

        pretty = query.get("print") == "pretty"
        silent = query.get("print") == "silent"
        want_etag = (self.headers.get("X-Firebase-ETag") or "").strip().lower() == "true"
        if_match = self.headers.get("if-match")

        if method == "GET":
            return self._get(parts, query, pretty, silent, want_etag, if_match)
        if query.get("shallow") is not None:
            raise RTDBError(400, "shallow is supported on GET only.")
        if method in ("PUT", "DELETE"):
            if srv.denied("write", parts):
                raise RTDBError(401, "Permission denied")
            value = self._parse(raw) if method == "PUT" else None
            with srv.lock:
                if if_match is not None:
                    current = srv._render_at(parts)
                    tag = etag_of(current)
                    if _clean_etag(if_match) != tag:
                        raise _PreconditionFailed(current, tag)
                written = srv._op_set(parts, value)
                tag = etag_of(srv._render_at(parts))
            send_tag = tag if (want_etag or if_match is not None) else None
            return self._send_json(200, written if method == "PUT" else None,
                                   etag=send_tag, pretty=pretty, silent=silent)
        if if_match is not None:
            raise RTDBError(400, "if-match is supported on PUT and DELETE only.")
        if method == "PATCH":
            if want_etag:
                raise RTDBError(400, "ETags are not supported on PATCH.")
            mapping = self._parse(raw)
            if not isinstance(mapping, dict):
                raise RTDBError(400, "Invalid data; a PATCH body must be an object.")
            for key in mapping:
                if srv.denied("write", parts + _split_path(key)):
                    raise RTDBError(401, "Permission denied")
            if srv.denied("write", parts):
                raise RTDBError(401, "Permission denied")
            with srv.lock:
                data = srv._op_update(parts, mapping)
            return self._send_json(200, data, pretty=pretty, silent=silent)
        # POST
        if srv.denied("write", parts):
            raise RTDBError(401, "Permission denied")
        value = self._parse(raw)
        with srv.lock:
            key = srv._op_push(parts, value)
        return self._send_json(200, {"name": key}, pretty=pretty, silent=silent)

    def _get(self, parts, query, pretty, silent, want_etag, if_match):
        srv = self.server
        shallow = query.get("shallow") == "true"
        if if_match is not None:
            raise RTDBError(400, "if-match is supported on PUT and DELETE only.")
        if shallow and want_etag:
            raise RTDBError(400, "shallow cannot be mixed with X-Firebase-ETag.")
        if srv.denied("read", parts):
            raise RTDBError(401, "Permission denied")
        with srv.lock:
            value = srv._render_at(parts)
        tag = etag_of(value)
        none_match = self.headers.get("If-None-Match")
        if none_match is not None and _clean_etag(none_match) == tag:
            return self._send_raw(304, b"", "", {"ETag": tag})
        if shallow:
            if isinstance(value, dict):
                value = {k: True for k in value}
            elif isinstance(value, list):
                value = {str(i): True for i, v in enumerate(value) if v is not None}
        return self._send_json(200, value, etag=tag if want_etag else None,
                               pretty=pretty, silent=silent)

    def _control(self, path, body):
        srv = self.server
        if not isinstance(body, dict):
            raise RTDBError(400, "The body must be a JSON object.")
        if path == "/__rules":
            lists = {}
            for name in ("deny_read", "deny_write"):
                items = body.get(name) or []
                if not isinstance(items, list) or not all(isinstance(p, str) for p in items):
                    raise RTDBError(400, "%s must be a list of path strings." % name)
                lists[name] = items
            srv.set_rules(lists["deny_read"], lists["deny_write"])
            return self._send_json(200, lists)
        if path == "/__fail":
            status = body.get("status", 503)
            count = body.get("count", 1)
            if (isinstance(status, bool) or not isinstance(status, int)
                    or not 100 <= status <= 599):
                raise RTDBError(400, "status must be an HTTP status code.")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise RTDBError(400, "count must be a whole number, 0 or more.")
            with srv.lock:
                srv.fail_status = status
                srv.fail_count = count
            return self._send_json(200, {"status": status, "count": count})
        seconds = body.get("seconds", 0)
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds < 0:
            raise RTDBError(400, "seconds must be a number, 0 or more.")
        with srv.lock:
            srv.delay_sec = float(seconds)
        return self._send_json(200, {"seconds": seconds})

    # --- streaming

    def _event(self, name, data):
        text = "event: %s\ndata: %s\n\n" % (
            name, json.dumps(data, separators=(",", ":"), ensure_ascii=False))
        self.wfile.write(text.encode("utf-8"))

    def _client_gone(self):
        try:
            readable, _, _ = select.select([self.connection], [], [], 0)
            if not readable:
                return False
            return self.connection.recv(1, socket.MSG_PEEK) == b""
        except (OSError, ValueError):
            return True

    def _stream(self, parts):
        srv = self.server
        self.close_connection = True
        if srv.denied("read", parts):
            return self._send_raw(401, b"Permission denied", "text/plain; charset=utf-8")
        listener = _Listener(parts)
        with srv.lock:
            if srv.stopping:
                raise RTDBError(503, "Service Unavailable")
            initial = srv._render_at(parts)
            srv.listeners.add(listener)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self._event("put", {"path": "/", "data": initial})
            last = time.monotonic()
            while not srv.stopping:
                try:
                    item = listener.queue.get(timeout=POLL_SEC)
                except queue.Empty:
                    item = None
                if item is _STOP:
                    break
                now = time.monotonic()
                if item is not None:
                    self._event(*item)
                    last = now
                elif now - last >= KEEPALIVE_SEC:
                    self._event("keep-alive", None)
                    last = now
                if self._client_gone():
                    break
        except OSError:
            pass
        finally:
            with srv.lock:
                srv.listeners.discard(listener)


# ---------------------------------------------------------------- entry points

def start(port=0, seed=None):
    """Serve on 127.0.0.1:port in a background thread; returns (server, base_url).

    seed is a dict (or a path to a JSON file) loaded as the initial tree.
    """
    server = MockRTDB(("127.0.0.1", int(port)))
    if seed is not None:
        if isinstance(seed, (str, bytes)) or hasattr(seed, "__fspath__"):
            with open(seed, encoding="utf-8") as fh:
                seed = json.load(fh)
        try:
            with server.lock:
                server._op_set([], seed)
        except RTDBError as err:
            server.server_close()
            raise ValueError("bad seed: %s" % err.message) from None
    server._thread = threading.Thread(target=server.serve_forever, args=(0.05,),
                                      name="mock-rtdb", daemon=True)
    server._thread.start()
    return server, server.base_url


def main(argv):
    if len(argv) < 2:
        sys.stderr.write("usage: mock-rtdb.py PORT [SEED.json]\n")
        return 2
    try:
        server, url = start(int(argv[1]), argv[2] if len(argv) > 2 else None)
    except (OSError, ValueError) as err:
        sys.stderr.write("mock-rtdb: %s\n" % err)
        return 1
    print("mock-rtdb: serving %s" % url, flush=True)
    try:
        while server._thread.is_alive():
            server._thread.join(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
