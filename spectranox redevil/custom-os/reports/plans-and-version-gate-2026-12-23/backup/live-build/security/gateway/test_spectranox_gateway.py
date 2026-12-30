"""Tests for spectranox_gateway.py (vendor AI gateway).

Everything runs on loopback: a fake OpenAI-compatible model server, an in-memory
fake of the license database, fake Firebase REST and token servers, and
throwaway Ed25519 / RSA keys made with openssl in a temp folder.
"""

import base64
import copy
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("spectranox_gateway", os.path.join(HERE, "spectranox_gateway.py"))
gw = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gw)

LICENSE_KEY = "SPX-TEST-AAAA-BBBB-CCCC"
KH = "0123456789abcdef0123456789abcdef"
TOKEN = hmac.new(LICENSE_KEY.encode("ascii"), b"spectranox-cloud-v1", hashlib.sha256).hexdigest()
AUTH = hashlib.sha256(TOKEN.encode("ascii")).hexdigest()
BEARER = "spx1.%s.%s" % (KH, TOKEN)
MACHINE = "machine01"
UPSTREAM_KEY = "sk-upstream-secret-9999"
HAVE_OPENSSL = shutil.which("openssl") is not None
KEYS = {}


def setUpModule():
    if not HAVE_OPENSSL:
        return
    KEYS["dir"] = tempfile.TemporaryDirectory(prefix="gw-keys-")
    d = KEYS["dir"].name
    KEYS["ed_priv"] = os.path.join(d, "ed.pem")
    KEYS["ed_pub"] = os.path.join(d, "ed.pub.pem")
    KEYS["rsa_priv"] = os.path.join(d, "rsa.pem")
    KEYS["rsa_pub"] = os.path.join(d, "rsa.pub.pem")
    run = lambda *a: subprocess.run(["openssl"] + list(a), check=True, capture_output=True)
    run("genpkey", "-algorithm", "ed25519", "-out", KEYS["ed_priv"])
    run("pkey", "-in", KEYS["ed_priv"], "-pubout", "-out", KEYS["ed_pub"])
    run("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", KEYS["rsa_priv"])
    run("pkey", "-in", KEYS["rsa_priv"], "-pubout", "-out", KEYS["rsa_pub"])


def tearDownModule():
    if "dir" in KEYS:
        KEYS["dir"].cleanup()


def wait_for(predicate, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


# ---------------------------------------------------------------- fakes

class FakeDB:
    """In-memory stand-in for gateway.Database (get, patch, increment, push)."""

    def __init__(self, data):
        self.data = data
        self.lock = threading.Lock()
        self.down = False
        self.calls = []
        self.counter = 0

    def _node(self, path, create=False):
        node = self.data
        for part in [p for p in path.split("/") if p]:
            if not isinstance(node, dict):
                return None
            if part not in node:
                if not create:
                    return None
                node[part] = {}
            node = node[part]
        return node

    def _enter(self, op, path):
        if self.down:
            raise gw.DatabaseError("database unreachable: test")
        self.calls.append((op, path))

    def get(self, path):
        with self.lock:
            self._enter("get", path)
            return copy.deepcopy(self._node(path))

    def patch(self, path, value):
        with self.lock:
            self._enter("patch", path)
            self._node(path, create=True).update(copy.deepcopy(value))

    def increment(self, path, delta):
        with self.lock:
            self._enter("increment", path)
            parent, _, key = path.rpartition("/")
            node = self._node(parent, create=True)
            node[key] = node.get(key, 0) + delta

    def push(self, path, value):
        with self.lock:
            self._enter("push", path)
            self.counter += 1
            name = "-N%06d" % self.counter
            self._node(path, create=True)[name] = copy.deepcopy(value)
            return name

    # helpers for assertions
    def license(self):
        return self.data["spectranox"]["licenses"][KH]

    def usage(self):
        out = []
        days = self.data.get("spectranox", {}).get("usage", {}).get(KH, {})
        for day in sorted(days):
            for key in sorted(days[day]):
                out.append(days[day][key])
        return out


class FakeUpstream:
    """Loopback OpenAI-compatible model server with selectable behaviour."""

    def __init__(self):
        self.mode = "json"
        self.usage = (11, 7)
        self.reply = "Hello from the model."
        self.pieces = ["Hel", "lo ", "the", "re."]
        self.hold_after_first = False
        self.requests = []
        self.release = threading.Event()
        self.aborted = threading.Event()
        self.pending = 0
        self.lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                with outer.lock:
                    outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                    outer.pending += 1
                try:
                    outer.serve(self, body)
                except OSError:
                    outer.aborted.set()
                finally:
                    with outer.lock:
                        outer.pending -= 1

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = "http://127.0.0.1:%d/v1" % self.server.server_address[1]

    def stop(self):
        self.release.set()
        self.server.shutdown()
        self.server.server_close()

    def _json(self, h, status, obj):
        data = json.dumps(obj).encode()
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)

    def serve(self, h, body):
        mode = self.mode
        if mode == "error":
            return self._json(h, 500, {"error": {"message": "model crashed"}})
        if mode == "reject":
            return self._json(h, 400, {"error": {"message": "context too long"}})
        if mode == "sleep":
            time.sleep(1.5)
        if mode == "hold_json":
            self.release.wait(10)
        if mode in ("json", "sleep", "hold_json"):
            reply = {"id": "c1", "object": "chat.completion", "model": body.get("model"),
                     "choices": [{"index": 0, "message": {"role": "assistant", "content": self.reply},
                                  "finish_reason": "stop"}]}
            if self.usage:
                reply["usage"] = {"prompt_tokens": self.usage[0], "completion_tokens": self.usage[1],
                                  "total_tokens": sum(self.usage)}
            return self._json(h, 200, reply)
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.end_headers()
        if mode == "drip":
            try:
                for _ in range(3000):       # up to 30 s: it must end by being cut off, not by running out
                    chunk = {"object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": "abcd"}}]}
                    h.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                    h.wfile.flush()
                    time.sleep(0.01)
            except OSError:
                self.aborted.set()
            return
        for i, piece in enumerate(self.pieces):
            chunk = {"object": "chat.completion.chunk", "model": body.get("model"),
                     "choices": [{"index": 0, "delta": {"content": piece}}]}
            h.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            h.wfile.flush()
            if i == 0 and self.hold_after_first:
                self.release.wait(10)
        if self.usage and (body.get("stream_options") or {}).get("include_usage"):
            chunk = {"object": "chat.completion.chunk", "choices": [],
                     "usage": {"prompt_tokens": self.usage[0], "completion_tokens": self.usage[1],
                               "total_tokens": sum(self.usage)}}
            h.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
        h.wfile.write(b"data: [DONE]\n\n")
        h.wfile.flush()


def license_record(**over):
    rec = {"issued": True, "created": "2026-01-01T00:00:00Z", "edition": "student",
           "credits": {"balance": 1000, "granted": 1000, "used": 0, "updated": "2026-01-01T00:00:00Z"},
           "max_devices": 1, "devices": {MACHINE: {"blocked": False}}, "cloud": {"auth": AUTH}}
    rec.update(over)
    return rec


# ---------------------------------------------------------------- base

class GatewayTestCase(unittest.TestCase):
    def setUp(self):
        self.upstream = FakeUpstream()
        self.db = FakeDB({"spectranox": {"licenses": {KH: license_record()}}})
        self.config = gw.load_config(None, environ={})
        self.config.update({
            "upstreams": {t: {"url": self.upstream.url, "model": "up-" + t, "api_key": UPSTREAM_KEY}
                          for t in gw.TIERS},
            "license_cache_sec": 0,
            "pricing": {t: {"in_per_1k": 1000, "out_per_1k": 1000} for t in gw.TIERS},
        })
        self.server = None
        self.start()

    def start(self, **over):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        self.config.update(over)
        self.gateway = gw.Gateway(self.config, self.db)
        self.server = gw.GatewayServer(("127.0.0.1", 0), self.gateway)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.upstream.stop()

    def call(self, method, path, body=None, headers=None, auth=True, raw_body=None):
        h = {}
        if auth:
            h["Authorization"] = "Bearer " + BEARER
            h["X-Spectranox-Machine"] = MACHINE
        h.update(headers or {})
        h = {k: v for k, v in h.items() if v is not None}
        data = raw_body if raw_body is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            h["Content-Type"] = "application/json"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, path, body=data, headers=h)
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        return resp.status, resp, parsed, raw

    def chat(self, model="spectranox-4b", content="hello there", headers=None, **extra):
        body = {"model": model, "messages": [{"role": "user", "content": content}]}
        body.update(extra)
        return self.call("POST", "/v1/chat/completions", body, headers=headers)

    def assertRefused(self, result, status, code):
        self.assertEqual(result[0], status, result[3])
        self.assertEqual(result[2]["error"]["code"], code)
        self.assertIsInstance(result[2]["error"]["message"], str)

    def wait_usage(self, n=1):
        self.assertTrue(wait_for(lambda: len(self.db.usage()) >= n), "usage record not written")
        return self.db.usage()


# ---------------------------------------------------------------- refusals in check order

class RefusalTests(GatewayTestCase):
    def test_health_check_answers_without_authentication(self):
        status, _, data, _ = self.call("GET", "/healthz", auth=False)
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])

    def test_a_missing_bearer_is_refused_with_401_license_inactive(self):
        self.assertRefused(self.call("GET", "/v1/account", auth=False), 401, "license_inactive")

    def test_malformed_bearers_are_refused_with_401(self):
        for bad in ("spx1.%s.%s" % (KH.upper(), TOKEN), "spx2.%s.%s" % (KH, TOKEN),
                    "spx1.%s.%s" % (KH[:-1], TOKEN), "spx1.%s.%s" % (KH, TOKEN[:-1]), TOKEN):
            res = self.call("GET", "/v1/account", headers={"Authorization": "Bearer " + bad})
            self.assertRefused(res, 401, "license_inactive")

    def test_an_unknown_license_is_refused_with_401(self):
        other = "f" * 32
        res = self.call("GET", "/v1/account", headers={"Authorization": "Bearer spx1.%s.%s" % (other, TOKEN)})
        self.assertRefused(res, 401, "license_inactive")

    def test_a_wrong_cloud_token_is_refused_with_401_and_compared_in_constant_time(self):
        wrong = "spx1.%s.%s" % (KH, "0" * 64)
        with mock.patch.object(gw.hmac, "compare_digest", wraps=hmac.compare_digest) as cmp:
            res = self.call("GET", "/v1/account", headers={"Authorization": "Bearer " + wrong})
        self.assertRefused(res, 401, "license_inactive")
        self.assertTrue(cmp.called)

    def test_a_license_without_cloud_auth_is_refused_with_401(self):
        del self.db.license()["cloud"]
        self.assertRefused(self.call("GET", "/v1/account"), 401, "license_inactive")

    def test_a_revoked_license_is_refused_with_403(self):
        self.db.license().update(revoked=True, revoked_reason="refund")
        res = self.chat()
        self.assertRefused(res, 403, "license_inactive")
        self.assertIn("revoked", res[2]["error"]["message"])

    def test_an_expired_license_is_refused_and_a_future_expiry_is_accepted(self):
        self.db.license()["expires"] = "2020-01-01T00:00:00Z"
        self.assertRefused(self.call("GET", "/v1/account"), 403, "license_inactive")
        self.db.license()["expires"] = "2999-01-01T00:00:00Z"
        self.assertEqual(self.call("GET", "/v1/account")[0], 200)

    def test_a_suspended_license_is_refused_with_403(self):
        self.db.license()["status"] = "suspended"
        self.assertRefused(self.chat(), 403, "license_inactive")

    def test_a_missing_device_header_is_refused_with_403_device_not_allowed(self):
        self.assertRefused(self.call("GET", "/v1/account", headers={"X-Spectranox-Machine": None}),
                           403, "device_not_allowed")

    def test_a_blocked_device_is_refused_with_403_device_not_allowed(self):
        self.db.license()["devices"][MACHINE]["blocked"] = True
        self.assertRefused(self.chat(), 403, "device_not_allowed")

    def test_model_names_other_than_spectranox_known_tier_are_refused_with_400(self):
        for model in ("gpt-4o", "spectranox-3b", "spectranox-4B", "4b", None, 4):
            self.assertRefused(self.chat(model=model), 400, "bad_request")
        self.assertEqual(self.upstream.requests, [])

    def test_a_tier_above_the_edition_cap_is_refused_with_403_tier_not_allowed(self):
        self.assertRefused(self.chat(model="spectranox-8b"), 403, "tier_not_allowed")
        self.assertEqual(self.chat(model="spectranox-4b")[0], 200)

    def test_the_edition_and_cap_come_from_the_license_record_never_from_the_client(self):
        res = self.chat(model="spectranox-24b", edition="enterprise", max_tier="92b",
                        headers={"X-Spectranox-Edition": "enterprise"})
        self.assertRefused(res, 403, "tier_not_allowed")
        self.db.license()["edition"] = "security"
        self.assertEqual(self.chat(model="spectranox-24b")[0], 200)
        self.assertRefused(self.chat(model="spectranox-48b"), 403, "tier_not_allowed")

    def test_an_explicit_max_tier_on_the_license_overrides_the_edition_cap(self):
        self.db.license()["max_tier"] = "16b"
        self.assertEqual(self.chat(model="spectranox-16b")[0], 200)
        self.assertRefused(self.chat(model="spectranox-24b"), 403, "tier_not_allowed")

    def test_an_empty_balance_is_refused_with_402_insufficient_credits(self):
        self.db.license()["credits"]["balance"] = 0
        self.assertRefused(self.chat(), 402, "insufficient_credits")
        del self.db.license()["credits"]
        self.assertRefused(self.chat(), 402, "insufficient_credits")
        self.assertEqual(self.upstream.requests, [])

    def test_the_first_failing_check_in_contract_order_decides_the_refusal(self):
        lic = self.db.license()
        lic["credits"]["balance"] = 0
        lic["devices"][MACHINE]["blocked"] = True
        lic["status"] = "suspended"
        lic["revoked"] = True
        steps = [
            ({"Authorization": "Bearer nope"}, 401, "license_inactive", None),
            (None, 403, "license_inactive", lambda: lic.pop("revoked")),
            (None, 403, "license_inactive", lambda: lic.pop("status")),
            (None, 403, "device_not_allowed", lambda: lic["devices"][MACHINE].update(blocked=False)),
            (None, 400, "bad_request", None),
        ]
        for headers, status, code, after in steps:
            res = self.chat(model="spectranox-bogus", headers=headers)
            self.assertRefused(res, status, code)
            if after:
                after()
        self.assertRefused(self.chat(model="spectranox-8b"), 403, "tier_not_allowed")
        self.assertRefused(self.chat(model="spectranox-4b"), 402, "insufficient_credits")

    def test_an_oversized_request_is_refused_with_413_and_malformed_json_with_400(self):
        self.start(request_max_bytes=2048)
        res = self.chat(content="x" * 5000)
        self.assertRefused(res, 413, "bad_request")
        res = self.call("POST", "/v1/chat/completions", raw_body=b"{not json")
        self.assertRefused(res, 400, "bad_request")
        res = self.call("POST", "/v1/chat/completions", body={"model": "spectranox-4b", "messages": []})
        self.assertRefused(res, 400, "bad_request")
        self.assertEqual(self.upstream.requests, [])

    def test_more_concurrent_calls_than_the_limit_are_refused_with_429(self):
        self.upstream.mode = "hold_json"
        results = []
        threads = [threading.Thread(target=lambda: results.append(self.chat())) for _ in range(2)]
        for t in threads:
            t.start()
        self.assertTrue(wait_for(lambda: self.upstream.pending == 2))
        res = self.chat()
        self.assertRefused(res, 429, "rate_limited")
        self.assertEqual(res[1].getheader("Retry-After"), "2")
        self.upstream.release.set()
        for t in threads:
            t.join(10)
        self.assertEqual([r[0] for r in results], [200, 200])
        self.assertEqual(self.chat()[0], 200)
        self.assertEqual(self.gateway._active, {})


# ---------------------------------------------------------------- charging

class ChargingTests(GatewayTestCase):
    def test_the_credit_formula_rounds_up_and_charges_at_least_one(self):
        price = {"in_per_1k": gw.Decimal(1), "out_per_1k": gw.Decimal(1)}
        self.assertEqual(gw.credits_for(0, 0, price), 1)
        self.assertEqual(gw.credits_for(500, 500, price), 1)
        self.assertEqual(gw.credits_for(500, 501, price), 2)
        price = {"in_per_1k": gw.Decimal("1.5"), "out_per_1k": gw.Decimal("2.5")}
        self.assertEqual(gw.credits_for(1000, 1000, price), 4)
        self.assertEqual(gw.credits_for(1000, 1001, price), 5)
        self.assertEqual(gw.normalize_pricing({"4b": {"in_per_1k": -3, "out_per_1k": "x"}})["4b"],
                         {"in_per_1k": gw.Decimal(1), "out_per_1k": gw.Decimal(1)})

    def test_a_non_streaming_call_is_charged_from_the_usage_object_with_increments(self):
        self.start(pricing={"4b": {"in_per_1k": 1.5, "out_per_1k": 2.5}})
        self.upstream.usage = (1000, 1000)
        status, _, data, _ = self.chat(content="SECRET-PROMPT-TEXT")
        self.assertEqual(status, 200)
        self.assertEqual(data["choices"][0]["message"]["content"], "Hello from the model.")
        rec = self.wait_usage()[0]
        self.assertEqual((rec["prompt_tokens"], rec["completion_tokens"], rec["credits"]), (1000, 1000, 4))
        self.assertFalse(rec["estimated"])
        self.assertEqual(rec["status"], "ok")
        self.assertEqual(rec["tier"], "4b")
        self.assertEqual(rec["machine"], MACHINE)
        self.assertNotIn("SECRET-PROMPT-TEXT", json.dumps(self.db.data))
        credits = self.db.license()["credits"]
        self.assertEqual((credits["balance"], credits["used"]), (996, 4))
        ops = [c for c in self.db.calls if c[0] == "increment"]
        self.assertEqual(ops, [("increment", "spectranox/licenses/%s/credits/balance" % KH),
                               ("increment", "spectranox/licenses/%s/credits/used" % KH)])

    def test_a_reply_without_usage_is_charged_by_characters_divided_by_four(self):
        self.upstream.usage = None
        self.upstream.reply = "y" * 20
        self.chat(content="x" * 40)
        rec = self.wait_usage()[0]
        self.assertEqual((rec["prompt_tokens"], rec["completion_tokens"]), (10, 5))
        self.assertTrue(rec["estimated"])
        self.assertEqual(rec["credits"], 15)
        self.assertEqual(self.db.license()["credits"]["balance"], 985)

    def test_a_tiny_call_is_charged_the_minimum_of_one_credit(self):
        self.start(pricing={})
        self.upstream.usage = (3, 2)
        self.chat()
        self.assertEqual(self.wait_usage()[0]["credits"], 1)
        self.assertEqual(self.db.license()["credits"]["used"], 1)

    def test_the_request_is_rewritten_and_redirecting_fields_are_dropped(self):
        self.chat(base_url="http://evil.example/v1", api_key="sk-client", api_base="x",
                  headers={"X-Extra": "1"}, user="u", max_tokens=50, temperature=0.2,
                  stream_options={"include_usage": True})
        sent = self.upstream.requests[0]
        self.assertEqual(sent["path"], "/v1/chat/completions")
        self.assertEqual(sent["body"]["model"], "up-4b")
        for field in ("base_url", "api_key", "api_base", "user", "stream_options", "stream"):
            self.assertNotIn(field, sent["body"])
        self.assertEqual(sent["body"]["max_tokens"], 50)
        self.assertEqual(sent["headers"]["Authorization"], "Bearer " + UPSTREAM_KEY)

    def test_concurrent_calls_lose_no_credit_updates(self):
        self.start(max_concurrent_per_license=20)
        self.upstream.usage = (1, 1)
        threads = [threading.Thread(target=self.chat) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        self.wait_usage(10)
        credits = self.db.license()["credits"]
        self.assertEqual((credits["balance"], credits["used"]), (980, 20))

    def test_an_upstream_server_error_returns_502_and_charges_nothing(self):
        self.upstream.mode = "error"
        self.assertRefused(self.chat(), 502, "upstream")
        rec = self.wait_usage()[0]
        self.assertEqual((rec["credits"], rec["status"]), (0, "upstream_error"))
        self.assertEqual(self.db.license()["credits"], license_record()["credits"])

    def test_an_upstream_rejection_returns_400_with_its_reason_and_charges_nothing(self):
        self.upstream.mode = "reject"
        res = self.chat()
        self.assertRefused(res, 400, "bad_request")
        self.assertIn("context too long", res[2]["error"]["message"])
        self.assertEqual(self.db.license()["credits"]["balance"], 1000)

    def test_an_upstream_timeout_returns_502(self):
        self.start(upstream_timeout_sec=1)
        self.upstream.mode = "sleep"
        self.assertRefused(self.chat(), 502, "upstream")
        self.assertEqual(self.db.license()["credits"]["balance"], 1000)

    def test_an_unreachable_upstream_returns_502(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        self.start(upstreams={"4b": {"url": "http://127.0.0.1:%d/v1" % port, "model": "m"}})
        self.assertRefused(self.chat(), 502, "upstream")

    def test_a_tier_without_a_registered_upstream_returns_502(self):
        self.start(upstreams={"2b": {"url": self.upstream.url, "model": "m"}})
        self.assertRefused(self.chat(model="spectranox-4b"), 502, "upstream")

    def test_a_database_outage_fails_closed_with_503_and_no_chat(self):
        self.db.down = True
        with self.assertLogs("spectranox-gateway", level="ERROR"):
            self.assertRefused(self.chat(), 503, "upstream")
            self.assertRefused(self.call("GET", "/v1/models"), 503, "upstream")
        self.assertEqual(self.upstream.requests, [])

    def test_the_license_is_cached_for_license_cache_sec(self):
        self.start(license_cache_sec=30)
        self.chat()
        self.chat()
        gets = [c for c in self.db.calls if c == ("get", "spectranox/licenses/" + KH)]
        self.assertEqual(len(gets), 1)
        self.wait_usage(2)
        self.assertEqual(self.gateway._cache[KH][1]["credits"]["balance"], 1000 - 2 * 18)


# ---------------------------------------------------------------- streaming

class StreamingTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.upstream.mode = "stream"

    def open_stream(self, content="hello stream"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        body = json.dumps({"model": "spectranox-4b", "stream": True,
                           "messages": [{"role": "user", "content": content}]})
        conn.request("POST", "/v1/chat/completions", body=body, headers={
            "Authorization": "Bearer " + BEARER, "X-Spectranox-Machine": MACHINE,
            "Content-Type": "application/json"})
        return conn, conn.getresponse()

    def test_events_are_forwarded_as_they_arrive_and_charged_from_the_usage_chunk(self):
        self.upstream.hold_after_first = True
        self.upstream.usage = (100, 300)
        conn, resp = self.open_stream()
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("Content-Type"), "text/event-stream")
        line = resp.readline()
        while line and not line.startswith(b"data:"):
            line = resp.readline()
        self.assertIn(b'"Hel"', line)
        self.assertEqual(self.upstream.pending, 1, "the first event must arrive before the upstream finishes")
        self.assertEqual(self.db.usage(), [])
        self.upstream.release.set()
        rest = resp.read()
        conn.close()
        self.assertIn(b"data: [DONE]", rest)
        self.assertIn(b'"usage"', rest)
        sent = self.upstream.requests[0]["body"]
        self.assertEqual(sent["stream_options"], {"include_usage": True})
        self.assertEqual(sent["model"], "up-4b")
        rec = self.wait_usage()[0]
        self.assertEqual((rec["prompt_tokens"], rec["completion_tokens"], rec["credits"]), (100, 300, 400))
        self.assertTrue(rec["stream"])
        self.assertFalse(rec["estimated"])
        self.assertEqual(self.db.license()["credits"]["balance"], 600)

    def test_a_stream_without_usage_is_charged_by_characters_divided_by_four(self):
        self.upstream.usage = None
        self.upstream.pieces = ["abcd"] * 5
        conn, resp = self.open_stream(content="p" * 8)
        resp.read()
        conn.close()
        rec = self.wait_usage()[0]
        self.assertEqual((rec["prompt_tokens"], rec["completion_tokens"], rec["credits"]), (2, 5, 7))
        self.assertTrue(rec["estimated"])

    def test_an_early_client_disconnect_is_charged_for_what_was_produced(self):
        self.upstream.mode = "drip"
        body = json.dumps({"model": "spectranox-4b", "stream": True,
                           "messages": [{"role": "user", "content": "q" * 40}]}).encode()
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer "
                     + BEARER.encode() + b"\r\nX-Spectranox-Machine: " + MACHINE.encode()
                     + b"\r\nContent-Type: application/json\r\nContent-Length: "
                     + str(len(body)).encode() + b"\r\n\r\n" + body)
        buf = b""
        while buf.count(b"data:") < 3:
            buf += sock.recv(4096)
        sock.close()
        rec = self.wait_usage()[0]
        self.assertEqual(rec["status"], "client_disconnected")
        self.assertEqual(rec["prompt_tokens"], 10)
        self.assertGreaterEqual(rec["completion_tokens"], 3)
        self.assertLess(rec["completion_tokens"], 3000)
        self.assertEqual(rec["credits"], rec["prompt_tokens"] + rec["completion_tokens"])
        self.assertEqual(self.db.license()["credits"]["balance"], 1000 - rec["credits"])
        self.assertTrue(self.upstream.aborted.wait(15), "the upstream call must be closed too")

    def test_a_streaming_upstream_error_returns_502_and_charges_nothing(self):
        self.upstream.mode = "error"
        conn, resp = self.open_stream()
        data = json.loads(resp.read())
        conn.close()
        self.assertEqual(resp.status, 502)
        self.assertEqual(data["error"]["code"], "upstream")
        self.assertEqual(self.wait_usage()[0]["credits"], 0)
        self.assertEqual(self.db.license()["credits"]["balance"], 1000)


# ---------------------------------------------------------------- other endpoints

class EndpointTests(GatewayTestCase):
    def test_models_lists_only_the_tiers_this_license_may_use(self):
        status, _, data, _ = self.call("GET", "/v1/models")
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in data["data"]], ["spectranox-1.5b", "spectranox-2b", "spectranox-4b"])

    def test_account_reports_edition_status_credits_and_cap(self):
        self.db.license()["edition"] = "security"
        status, _, data, _ = self.call("GET", "/v1/account")
        self.assertEqual(status, 200)
        self.assertEqual(data, {"edition": "security", "status": "active", "credits": 1000, "max_tier": "24b"})

    def test_a_license_without_edition_gets_the_default_edition(self):
        del self.db.license()["edition"]
        self.assertEqual(self.call("GET", "/v1/account")[2]["edition"], "student")

    def test_downloads_return_urls_only_for_models_the_edition_allows(self):
        self.db.data["spectranox"]["gateway"] = {"downloads": {
            "model--small--1_0--m_gguf": {"tier": "2b", "urls": {"0": "https://a.example/m.gguf",
                                                                 "1": "http://insecure.example/m"}},
            "model--big--1_0--m_gguf": {"tier": "48b", "urls": ["https://a.example/big.gguf"]},
            "os--2_0": ["https://a.example/os.zst"]}}
        res = self.call("POST", "/v1/downloads", {"artifact": "model--small--1_0--m_gguf"})
        self.assertEqual((res[0], res[2]), (200, {"urls": ["https://a.example/m.gguf"]}))
        self.assertEqual(self.call("POST", "/v1/downloads", {"artifact": "os--2_0"})[2]["urls"],
                         ["https://a.example/os.zst"])
        self.assertRefused(self.call("POST", "/v1/downloads", {"artifact": "model--big--1_0--m_gguf"}),
                           403, "tier_not_allowed")
        self.assertRefused(self.call("POST", "/v1/downloads", {"artifact": "missing"}), 404, "bad_request")
        self.assertRefused(self.call("POST", "/v1/downloads", {"artifact": "../x"}), 400, "bad_request")

    def test_upstreams_and_pricing_can_come_from_the_database(self):
        self.db.data["spectranox"]["gateway"] = {
            "upstreams": {"2b": {"url": self.upstream.url, "model": "db-2b", "api_key": "k"}},
            "pricing": {"2b": {"in_per_1k": 2000, "out_per_1k": 0}}}
        self.start(upstreams={}, pricing={}, upstreams_from_db=True)
        self.assertEqual([m["id"] for m in self.call("GET", "/v1/models")[2]["data"]], ["spectranox-2b"])
        self.upstream.usage = (5, 9)
        self.assertEqual(self.chat(model="spectranox-2b")[0], 200)
        self.assertEqual(self.upstream.requests[-1]["body"]["model"], "db-2b")
        self.assertEqual(self.wait_usage()[0]["credits"], 10)
        self.assertRefused(self.chat(model="spectranox-4b"), 502, "upstream")

    def test_one_log_line_per_call_without_tokens_prompts_or_keys(self):
        with self.assertLogs("spectranox-gateway", level="INFO") as cm:
            self.chat(content="SECRET-PROMPT-TEXT")
            self.assertTrue(wait_for(lambda: any("path=/v1/chat/completions" in l for l in cm.output)))
            self.call("GET", "/v1/account", headers={"Authorization": "Bearer spx1.%s.%s" % (KH, "1" * 64)})
            self.assertTrue(wait_for(lambda: any("path=/v1/account" in l for l in cm.output)))
        text = "\n".join(cm.output)
        for secret in (TOKEN, "1" * 64, KH, UPSTREAM_KEY, "SECRET-PROMPT-TEXT", "Hello from the model"):
            self.assertNotIn(secret, text)
        chat_lines = [l for l in cm.output if "path=/v1/chat/completions" in l]
        self.assertEqual(len(chat_lines), 1)
        for part in ("key=" + KH[:8], "tier=4b", "status=200", "in=11", "out=7", "credits=18", "ms="):
            self.assertIn(part, chat_lines[0])
        self.assertIn("status=401", [l for l in cm.output if "path=/v1/account" in l][0])


@unittest.skipUnless(HAVE_OPENSSL, "openssl is not installed")
class HelloTests(GatewayTestCase):
    def setUp(self):
        super().setUp()
        self.start(identity_key=KEYS["ed_priv"], public_hosts=["gw.example.test", "10.0.0.5:8443"])

    def verify(self, message, sig):
        with tempfile.TemporaryDirectory() as tmp:
            m, s = os.path.join(tmp, "m"), os.path.join(tmp, "s")
            with open(m, "wb") as fh:
                fh.write(message)
            with open(s, "wb") as fh:
                fh.write(sig)
            proc = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", KEYS["ed_pub"],
                                   "-rawin", "-in", m, "-sigfile", s], capture_output=True)
            return proc.returncode == 0

    def test_hello_signs_exactly_the_contract_bytes_for_a_listed_host(self):
        nonce = "0f" * 16
        for host_header, host in (("GW.Example.Test", "gw.example.test"), ("10.0.0.5:8443", "10.0.0.5:8443")):
            status, _, data, _ = self.call("GET", "/v1/hello?nonce=" + nonce, auth=False,
                                           headers={"Host": host_header})
            self.assertEqual(status, 200)
            self.assertEqual((data["host"], data["nonce"]), (host, nonce))
            self.assertLessEqual(abs(time.time() - data["ts"]), 5)
            sig = base64.b64decode(data["sig"])
            message = b"spectranox-gateway-v1\n" + host.encode() + b"\n" + nonce.encode() + b"\n" + str(data["ts"]).encode()
            self.assertTrue(self.verify(message, sig))
            self.assertFalse(self.verify(message + b"0", sig))

    def test_hello_refuses_unlisted_hosts_and_bad_nonces(self):
        self.assertRefused(self.call("GET", "/v1/hello?nonce=" + "0f" * 16, auth=False,
                                     headers={"Host": "evil.example"}), 400, "bad_request")
        for nonce in ("0f" * 15, "0F" * 16, "zz" * 16, ""):
            self.assertRefused(self.call("GET", "/v1/hello?nonce=" + nonce, auth=False,
                                         headers={"Host": "gw.example.test"}), 400, "bad_request")

    def test_hello_without_an_identity_key_answers_503(self):
        self.start(identity_key="")
        self.assertRefused(self.call("GET", "/v1/hello?nonce=" + "0f" * 16, auth=False,
                                     headers={"Host": "gw.example.test"}), 503, "upstream")


# ---------------------------------------------------------------- REST database class and config

class FakeRest:
    """Loopback stand-in for the Firebase REST API and the Google token endpoint."""

    def __init__(self):
        self.seen = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _reply(self, status, obj):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                outer.seen.append({"method": self.command, "path": self.path,
                                   "headers": dict(self.headers), "body": raw})
                split = urllib.parse.urlsplit(self.path)
                if split.path == "/token":
                    return self._reply(200, {"access_token": "ya29.test", "expires_in": 3600})
                if split.path.startswith("/fail"):
                    return self._reply(401, {"error": "Permission denied"})
                if self.command == "POST":
                    return self._reply(200, {"name": "-Nnew"})
                if self.command == "GET":
                    return self._reply(200, {"a": 1})
                return self._reply(200, json.loads(raw or b"null"))

            do_GET = do_POST = do_PUT = do_PATCH = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.rest = FakeRest()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.rest.stop()
        self.tmp.cleanup()

    def test_the_rest_client_uses_the_secret_and_the_increment_server_value(self):
        secret = os.path.join(self.tmp.name, "secret")
        with open(secret, "w") as fh:
            fh.write("db-secret\n")
        db = gw.Database(self.rest.url, secret_file=secret)
        self.assertEqual(db.get("spectranox/licenses/" + KH), {"a": 1})
        db.increment("spectranox/licenses/%s/credits/balance" % KH, -3)
        db.patch("spectranox/licenses/%s/credits" % KH, {"updated": "t"})
        self.assertEqual(db.push("spectranox/usage/%s/20261222" % KH, {"credits": 3}), "-Nnew")
        get, inc, patch, push = self.rest.seen
        self.assertEqual(get["path"], "/spectranox/licenses/%s.json?auth=db-secret" % KH)
        self.assertEqual((inc["method"], json.loads(inc["body"])), ("PUT", {".sv": {"increment": -3}}))
        self.assertTrue(inc["path"].startswith("/spectranox/licenses/%s/credits/balance.json" % KH))
        self.assertEqual(patch["method"], "PATCH")
        self.assertEqual(push["method"], "POST")

    def test_database_errors_and_outages_raise_database_error(self):
        db = gw.Database(self.rest.url)
        with self.assertRaises(gw.DatabaseError):
            db.get("fail/x")
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        with self.assertRaises(gw.DatabaseError):
            gw.Database("http://127.0.0.1:%d" % port, timeout=2).get("spectranox/licenses/x")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl is not installed")
    def test_a_service_account_jwt_is_signed_with_rs256_and_exchanged_for_a_token(self):
        with open(KEYS["rsa_priv"]) as fh:
            pem = fh.read()
        sa = os.path.join(self.tmp.name, "sa.json")
        with open(sa, "w") as fh:
            json.dump({"client_email": "gw@test.iam", "private_key": pem,
                       "token_uri": self.rest.url + "/token"}, fh)
        db = gw.Database(self.rest.url, auth_file=sa)
        db.get("spectranox/licenses/" + KH)
        db.get("spectranox/licenses/" + KH)
        token_calls = [s for s in self.rest.seen if s["path"] == "/token"]
        self.assertEqual(len(token_calls), 1, "the access token is cached")
        form = urllib.parse.parse_qs(token_calls[0]["body"].decode())
        self.assertEqual(form["grant_type"], ["urn:ietf:params:oauth:grant-type:jwt-bearer"])
        head, claims, sig = form["assertion"][0].split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)
        self.assertEqual(json.loads(base64.urlsafe_b64decode(pad(head))), {"alg": "RS256", "typ": "JWT"})
        c = json.loads(base64.urlsafe_b64decode(pad(claims)))
        self.assertEqual((c["iss"], c["aud"]), ("gw@test.iam", self.rest.url + "/token"))
        self.assertIn("https://www.googleapis.com/auth/firebase.database", c["scope"])
        self.assertLessEqual(c["exp"] - c["iat"], 3600)
        with tempfile.TemporaryDirectory() as tmp:
            m, s = os.path.join(tmp, "m"), os.path.join(tmp, "s")
            with open(m, "wb") as fh:
                fh.write((head + "." + claims).encode())
            with open(s, "wb") as fh:
                fh.write(base64.urlsafe_b64decode(pad(sig)))
            proc = subprocess.run(["openssl", "dgst", "-sha256", "-verify", KEYS["rsa_pub"], "-signature", s, m],
                                  capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        db_calls = [s for s in self.rest.seen if s["path"] != "/token"]
        self.assertEqual(db_calls[0]["headers"]["Authorization"], "Bearer ya29.test")
        self.assertNotIn("auth=", db_calls[0]["path"])


class ConfigTests(unittest.TestCase):
    def test_the_config_file_is_read_and_environment_variables_override_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gw.json")
            with open(path, "w") as fh:
                json.dump({"listen": "127.0.0.1:9000", "db_url": "https://x.firebaseio.com",
                           "max_concurrent_per_license": 3}, fh)
            cfg = gw.load_config(path, environ={"SPECTRANOX_GATEWAY_LISTEN": "0.0.0.0:7000",
                                                "SPECTRANOX_GATEWAY_PUBLIC_HOSTS": "a.example, b.example"})
        self.assertEqual(cfg["listen"], "0.0.0.0:7000")
        self.assertEqual(cfg["public_hosts"], ["a.example", "b.example"])
        self.assertEqual(cfg["max_concurrent_per_license"], 3)
        self.assertEqual(cfg["license_cache_sec"], 30)
        self.assertEqual(cfg["request_max_bytes"], 2 * 1024 * 1024)
        self.assertEqual(gw.parse_listen("0.0.0.0:7000"), ("0.0.0.0", 7000))

    def test_the_example_config_file_loads(self):
        cfg = gw.load_config(os.path.join(HERE, "gateway.example.json"), environ={})
        self.assertTrue(gw.normalize_upstreams(cfg["upstreams"]))
        self.assertEqual(gw.normalize_editions(cfg["editions"]), gw.DEFAULT_EDITIONS)

    def test_the_gateway_does_not_start_without_database_credentials(self):
        cfg = gw.load_config(environ={})
        cfg["db_url"] = "https://x.firebaseio.com"
        with self.assertRaises(ValueError) as cm:
            gw.build_database(cfg)
        self.assertIn("no database credentials", str(cm.exception))
        # The test switch works only for a database on this machine, and only when it is exactly true.
        for url, flag in (("https://x.firebaseio.com", True), ("http://127.0.0.1:9", "yes"),
                          ("http://127.0.0.1:9", False), ("http://db.example:9", True)):
            with self.assertRaises(ValueError, msg=(url, flag)):
                gw.build_database(dict(cfg, db_url=url, allow_db_without_credentials_on_loopback=flag))
        for url in ("http://127.0.0.1:9", "http://localhost:9", "http://[::1]:9"):
            db = gw.build_database(dict(cfg, db_url=url, allow_db_without_credentials_on_loopback=True))
            self.assertEqual((db.token, db.secret), (None, ""))
        self.assertIs(gw.DEFAULT_CONFIG["allow_db_without_credentials_on_loopback"], False)
        with tempfile.TemporaryDirectory() as tmp:
            secret = os.path.join(tmp, "secret")
            with open(secret, "w") as fh:
                fh.write("s3\n")
            self.assertEqual(gw.build_database(dict(cfg, db_secret_file=secret)).secret, "s3")
            # A setting that names a file is not a credential: an empty file is refused too.
            empty = os.path.join(tmp, "empty")
            with open(empty, "w") as fh:
                fh.write("  \n")
            with self.assertRaises(ValueError) as cm:
                gw.build_database(dict(cfg, db_secret_file=empty))
            self.assertIn("no database credentials", str(cm.exception))

    def test_start_up_without_credentials_fails_with_a_plain_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "gw.json")
            with open(path, "w") as fh:
                json.dump({"db_url": "https://x.firebaseio.com", "listen": "127.0.0.1:0"}, fh)
            with mock.patch.dict(os.environ, {}, clear=False), \
                    self.assertLogs("spectranox-gateway", level="ERROR") as logs:
                for name in gw.ENV_KEYS:
                    os.environ.pop(name, None)
                self.assertEqual(gw.main(["--config", path]), 2)
        self.assertIn("no database credentials", "\n".join(logs.output))

    def test_rtdb_lists_are_normalised(self):
        self.assertEqual(gw.as_list(["a", None, "b"]), ["a", "b"])
        self.assertEqual(gw.as_list({"1": "b", "0": "a", "10": "c"}), ["a", "b", "c"])
        self.assertEqual(gw.as_list({"x": "a"}), [])
        self.assertEqual(gw.as_list("a"), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
