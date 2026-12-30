#!/usr/bin/env python3
"""Spectranox AI gateway (vendor side).

A small OpenAI-compatible HTTP server the vendor runs in front of its own model
servers (vLLM or llama.cpp on RunPod, or any OpenAI-compatible server). Licensed
Spectranox OS devices call it with

    Authorization: Bearer spx1.<key_hash>.<cloud_token>
    X-Spectranox-Machine: <machine id>

The gateway looks the license up in the Firebase Realtime Database, checks it,
enforces the edition's model-size cap, forwards the chat request to the model
server registered for the requested tier, meters credits with the database's
atomic increment and writes one usage record per call.

Standard library only, plus the `openssl` command for two signatures:
Ed25519 for /v1/hello (gateway identity) and RS256 for the Google
service-account token used to reach the database.

It never logs prompts, completions, bearer tokens or upstream API keys.
"""

import argparse
import hashlib
import hmac
import base64
import http.client
import json
import logging
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.0.0"

# Model-size tiers in rank order (SPEC.md 3.1). A chat model name is "spectranox-<tier>".
TIERS = ("1.5b", "2b", "4b", "8b", "16b", "24b", "48b", "72b", "92b")
MODEL_PREFIX = "spectranox-"

# Baked edition caps (SPEC.md 3.2). Overridable with the "editions" config key.
DEFAULT_EDITIONS = {"student": "4b", "security": "24b", "enterprise": "92b"}
EDITION_LABELS = {"student": "Free Edition", "security": "Security Edition",
                  "enterprise": "Ultimate Security Edition"}

DB_ROOT = "spectranox"
DB_TIMEOUT_SEC = 10
UPSTREAM_REFRESH_SEC = 60
UPSTREAM_MAX_BYTES = 32 * 1024 * 1024
STREAM_LINE_MAX = 1024 * 1024
CLIENT_SOCKET_TIMEOUT_SEC = 120
OPENSSL = "openssl"
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
DB_SCOPES = ("https://www.googleapis.com/auth/userinfo.email "
             "https://www.googleapis.com/auth/firebase.database")
HELLO_PREFIX = b"spectranox-gateway-v1\n"

DEFAULT_CONFIG = {
    "listen": "0.0.0.0:8080",
    "db_url": "",
    "auth": "",
    "db_secret_file": "",
    # Tests only: run against a stand-in database on this machine without credentials.
    "allow_db_without_credentials_on_loopback": False,
    "identity_key": "",
    "public_hosts": [],
    "upstreams": {},
    "upstreams_from_db": False,
    "pricing": {},
    "license_cache_sec": 30,
    "max_concurrent_per_license": 2,
    "request_max_bytes": 2 * 1024 * 1024,
    "editions": dict(DEFAULT_EDITIONS),
    "default_edition": "student",
    "upstream_timeout_sec": 120,
}

# Environment variables that override config keys.
ENV_KEYS = {
    "SPECTRANOX_GATEWAY_LISTEN": "listen",
    "SPECTRANOX_GATEWAY_DB_URL": "db_url",
    "SPECTRANOX_GATEWAY_AUTH": "auth",
    "SPECTRANOX_GATEWAY_DB_SECRET_FILE": "db_secret_file",
    "SPECTRANOX_GATEWAY_IDENTITY_KEY": "identity_key",
    "SPECTRANOX_GATEWAY_PUBLIC_HOSTS": "public_hosts",
}

# Request fields passed on to the model server. Everything else (base_url,
# api_key, api_base, headers, user, ...) is dropped so a client can never
# redirect or re-authenticate the upstream call.
FORWARD_FIELDS = frozenset({
    "messages", "max_tokens", "max_completion_tokens", "temperature", "top_p",
    "stop", "stream", "stream_options", "tools", "tool_choice", "response_format",
    "seed", "frequency_penalty", "presence_penalty", "reasoning_effort",
    "parallel_tool_calls",
})

BEARER_RE = re.compile(r"spx1\.([0-9a-f]{32})\.([0-9a-f]{64})\Z")
NONCE_RE = re.compile(r"[0-9a-f]{32}\Z")
MACHINE_RE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
ARTIFACT_RE = re.compile(r"[A-Za-z0-9_-]{1,200}\Z")

log = logging.getLogger("spectranox-gateway")


# ---------------------------------------------------------------- helpers

class GatewayError(Exception):
    """A refusal sent to the client as {"error": {"code", "message"}}."""

    def __init__(self, status, code, message, headers=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.headers = headers or {}


class DatabaseError(Exception):
    """The license database could not be reached or answered with an error."""


def as_list(value):
    """Normalise an RTDB list (array, or object with keys "0","1",...)."""
    if isinstance(value, list):
        return [v for v in value if v is not None]
    if isinstance(value, dict) and value and all(isinstance(k, str) and k.isdigit() for k in value):
        return [value[k] for k in sorted(value, key=int) if value[k] is not None]
    return []


def utc_iso(ts=None):
    return datetime.fromtimestamp(time.time() if ts is None else ts, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def tier_rank(tier):
    return TIERS.index(tier) if tier in TIERS else -1


def is_expired(value, now):
    """True when the license `expires` value is in the past. Unreadable values count as expired."""
    if value is None or value == "" or value is False:
        return False
    if isinstance(value, bool):
        return True
    if isinstance(value, (int, float)):
        ts = value / 1000.0 if value > 1e11 else float(value)
        return now >= ts
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z") or text.endswith("z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return True
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return now >= dt.timestamp()
    return True


def estimate_tokens(chars):
    """Token estimate used when the model server reports no usage: characters / 4."""
    return int(math.ceil(max(0, chars) / 4.0))


def _text_of(content):
    if isinstance(content, str):
        return len(content)
    if isinstance(content, list):
        total = 0
        for part in content:
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                total += len(part["text"])
            elif isinstance(part, str):
                total += len(part)
        return total
    return 0


def _tool_call_chars(calls):
    total = 0
    if isinstance(calls, list):
        for call in calls:
            fn = call.get("function") if isinstance(call, dict) else None
            if isinstance(fn, dict):
                for key in ("name", "arguments"):
                    if isinstance(fn.get(key), str):
                        total += len(fn[key])
    return total


def prompt_chars(messages):
    total = 0
    for msg in messages if isinstance(messages, list) else []:
        if isinstance(msg, dict):
            total += _text_of(msg.get("content"))
            total += _tool_call_chars(msg.get("tool_calls"))
    return total


def message_chars(msg):
    """Characters produced in one choice's message or delta."""
    if not isinstance(msg, dict):
        return 0
    total = _text_of(msg.get("content"))
    for key in ("reasoning_content", "reasoning"):
        if isinstance(msg.get(key), str):
            total += len(msg[key])
    return total + _tool_call_chars(msg.get("tool_calls"))


def read_usage(obj):
    """(prompt_tokens, completion_tokens) from an OpenAI usage object, or None."""
    usage = obj.get("usage") if isinstance(obj, dict) else None
    if not isinstance(usage, dict):
        return None
    p, c = usage.get("prompt_tokens"), usage.get("completion_tokens")
    if isinstance(p, bool) or isinstance(c, bool):
        return None
    if isinstance(p, (int, float)) and isinstance(c, (int, float)) and p >= 0 and c >= 0:
        return int(p), int(c)
    return None


def credits_for(prompt_tokens, completion_tokens, price):
    """max(1, ceil((prompt*in_per_1k + completion*out_per_1k) / 1000))."""
    total = (Decimal(int(prompt_tokens)) * price["in_per_1k"]
             + Decimal(int(completion_tokens)) * price["out_per_1k"])
    return max(1, int(math.ceil(total / Decimal(1000))))


def _price_value(value):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        return Decimal(1)
    try:
        dec = Decimal(str(value))
    except InvalidOperation:
        return Decimal(1)
    if not dec.is_finite() or dec < 0:
        return Decimal(1)
    return dec


def normalize_pricing(raw):
    out = {}
    if isinstance(raw, dict):
        for tier, entry in raw.items():
            if tier in TIERS and isinstance(entry, dict):
                out[tier] = {"in_per_1k": _price_value(entry.get("in_per_1k", 1)),
                             "out_per_1k": _price_value(entry.get("out_per_1k", 1))}
    return out


def normalize_upstreams(raw):
    out = {}
    if not isinstance(raw, dict):
        return out
    for tier, entry in raw.items():
        if tier not in TIERS or not isinstance(entry, dict):
            continue
        url = entry.get("url")
        model = entry.get("model")
        if not isinstance(url, str) or not isinstance(model, str) or not model:
            continue
        if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
            continue
        key = entry.get("api_key") if isinstance(entry.get("api_key"), str) else ""
        env_name = entry.get("api_key_env")
        if not key and isinstance(env_name, str) and env_name:
            key = os.environ.get(env_name, "")
        out[tier] = {"url": url.rstrip("/"), "model": model, "api_key": key}
    return out


def normalize_editions(raw):
    out = {}
    if isinstance(raw, dict):
        for name, entry in raw.items():
            cap = entry.get("max_tier") if isinstance(entry, dict) else entry
            if isinstance(name, str) and cap in TIERS:
                out[name] = cap
    return out or dict(DEFAULT_EDITIONS)


def load_config(path=None, environ=None):
    """Defaults, then the JSON file, then environment overrides."""
    environ = os.environ if environ is None else environ
    config = json.loads(json.dumps(DEFAULT_CONFIG))
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("the config file must hold a JSON object")
        config.update(data)
    for env, key in ENV_KEYS.items():
        value = environ.get(env)
        if value:
            config[key] = [h.strip() for h in value.split(",") if h.strip()] \
                if key == "public_hosts" else value
    return config


# ---------------------------------------------------------------- openssl signing

def _run_openssl(args, timeout=20):
    proc = subprocess.run([OPENSSL] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError("openssl failed: " + proc.stderr.decode("utf-8", "replace").strip()[:300])
    return proc.stdout


def sign_ed25519(key_path, data):
    """Raw Ed25519 signature of `data` with the private PEM key at `key_path`."""
    with tempfile.TemporaryDirectory(prefix="spx-gw-") as tmp:
        src = os.path.join(tmp, "msg")
        dst = os.path.join(tmp, "sig")
        with open(src, "wb") as fh:
            fh.write(data)
        _run_openssl(["pkeyutl", "-sign", "-inkey", key_path, "-rawin", "-in", src, "-out", dst])
        with open(dst, "rb") as fh:
            return fh.read()


def sign_rs256(private_key_pem, data):
    """RSASSA-PKCS1-v1_5 SHA-256 signature with a PEM key given as text."""
    with tempfile.TemporaryDirectory(prefix="spx-gw-") as tmp:
        key = os.path.join(tmp, "key.pem")
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(private_key_pem)
        src = os.path.join(tmp, "msg")
        with open(src, "wb") as fh:
            fh.write(data)
        return _run_openssl(["dgst", "-sha256", "-sign", key, src])


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# ---------------------------------------------------------------- database

class ServiceAccountToken:
    """Google OAuth2 access token from a service-account JSON file (JWT RS256 exchange)."""

    def __init__(self, path, timeout=DB_TIMEOUT_SEC):
        with open(path, "r", encoding="utf-8") as fh:
            info = json.load(fh)
        self.email = info["client_email"]
        self.private_key = info["private_key"]
        self.token_uri = info.get("token_uri") or GOOGLE_TOKEN_URI
        self.timeout = timeout
        self._token = None
        self._expires = 0.0
        self._lock = threading.Lock()

    def assertion(self, now=None):
        now = int(time.time() if now is None else now)
        header = {"alg": "RS256", "typ": "JWT"}
        claims = {"iss": self.email, "scope": DB_SCOPES, "aud": self.token_uri,
                  "iat": now, "exp": now + 3600}
        signing_input = (_b64url(json.dumps(header, separators=(",", ":")).encode())
                         + "." + _b64url(json.dumps(claims, separators=(",", ":")).encode()))
        sig = sign_rs256(self.private_key, signing_input.encode("ascii"))
        return signing_input + "." + _b64url(sig)

    def get(self):
        with self._lock:
            if self._token and time.time() < self._expires - 60:
                return self._token
            form = urllib.parse.urlencode({
                "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "assertion": self.assertion(),
            }).encode("ascii")
            req = urllib.request.Request(self.token_uri, data=form, method="POST", headers={
                "Content-Type": "application/x-www-form-urlencoded"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    data = json.loads(resp.read(1024 * 1024))
            except (OSError, ValueError, urllib.error.URLError, RuntimeError) as exc:
                raise DatabaseError("could not get a database access token: %s"
                                    % type(exc).__name__) from None
            token = data.get("access_token") if isinstance(data, dict) else None
            if not isinstance(token, str) or not token:
                raise DatabaseError("the token service returned no access token")
            self._token = token
            self._expires = time.time() + float(data.get("expires_in", 3600) or 3600)
            return token


class Database:
    """Firebase Realtime Database over REST: get, patch, increment, push.

    Authenticates with a service-account access token (`auth`) or a legacy
    database secret (`db_secret_file`). Every failure raises DatabaseError.
    """

    def __init__(self, db_url, auth_file="", secret_file="", timeout=DB_TIMEOUT_SEC):
        if not isinstance(db_url, str) or urllib.parse.urlsplit(db_url).scheme not in ("http", "https"):
            raise ValueError("db_url must be an http(s) URL")
        self.base = db_url.rstrip("/")
        self.timeout = timeout
        self.token = ServiceAccountToken(auth_file, timeout) if auth_file else None
        self.secret = ""
        if not self.token and secret_file:
            with open(secret_file, "r", encoding="utf-8") as fh:
                self.secret = fh.read().strip()

    def _url(self, path):
        segments = [urllib.parse.quote(s, safe="-_") for s in path.strip("/").split("/") if s]
        url = self.base + "/" + "/".join(segments) + ".json"
        if self.secret:
            url += "?" + urllib.parse.urlencode({"auth": self.secret})
        return url

    def _request(self, method, path, body=None):
        headers = {"Accept": "application/json", "User-Agent": "spectranox-gateway/" + VERSION}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token.get()
        req = urllib.request.Request(self._url(path), data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read(UPSTREAM_MAX_BYTES)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise DatabaseError("database answered HTTP %d for %s" % (exc.code, method)) from None
        except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
            raise DatabaseError("database unreachable: %s" % type(exc).__name__) from None
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            raise DatabaseError("database returned malformed JSON") from None

    def get(self, path):
        return self._request("GET", path)

    def patch(self, path, value):
        return self._request("PATCH", path, value)

    def increment(self, path, delta):
        return self._request("PUT", path, {".sv": {"increment": delta}})

    def push(self, path, value):
        reply = self._request("POST", path, value)
        return reply.get("name") if isinstance(reply, dict) else None


# ---------------------------------------------------------------- gateway logic

class Caller:
    """An authenticated license + device."""

    def __init__(self, key_hash, record, machine, edition, max_tier):
        self.key_hash = key_hash
        self.record = record
        self.machine = machine
        self.edition = edition
        self.max_tier = max_tier

    @property
    def balance(self):
        credits = self.record.get("credits")
        value = credits.get("balance") if isinstance(credits, dict) else None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0
        return value


class Gateway:
    def __init__(self, config, db):
        self.config = config
        self.db = db
        self.editions = normalize_editions(config.get("editions"))
        default = config.get("default_edition")
        self.default_edition = default if default in self.editions else (
            "student" if "student" in self.editions else sorted(self.editions)[0])
        self.public_hosts = {h.strip().lower() for h in config.get("public_hosts") or []
                             if isinstance(h, str) and h.strip()}
        self.cache_sec = max(0.0, float(config.get("license_cache_sec", 30)))
        self.max_concurrent = max(1, int(config.get("max_concurrent_per_license", 2)))
        self.request_max_bytes = max(1024, int(config.get("request_max_bytes", 2 * 1024 * 1024)))
        self.upstream_timeout = max(1.0, float(config.get("upstream_timeout_sec", 120)))
        self._lock = threading.Lock()
        self._cache = {}
        self._active = {}
        self._upstreams = normalize_upstreams(config.get("upstreams"))
        self._pricing = normalize_pricing(config.get("pricing"))
        self._from_db = bool(config.get("upstreams_from_db"))
        self._loaded_at = None

    # --- configuration that may come from the database

    def _refresh_from_db(self):
        if not self._from_db:
            return
        now = time.monotonic()
        with self._lock:
            if self._loaded_at is not None and now - self._loaded_at < UPSTREAM_REFRESH_SEC:
                return
            self._loaded_at = now
        try:
            ups = self.db.get(DB_ROOT + "/gateway/upstreams")
            pricing = self.db.get(DB_ROOT + "/gateway/pricing")
        except DatabaseError as exc:
            log.warning("could not refresh upstreams from the database: %s", exc)
            return
        new_ups = normalize_upstreams(ups)
        new_pricing = normalize_pricing(self.config.get("pricing"))
        new_pricing.update(normalize_pricing(pricing))
        with self._lock:
            self._upstreams = new_ups
            self._pricing = new_pricing

    def upstream_for(self, tier):
        self._refresh_from_db()
        with self._lock:
            return self._upstreams.get(tier)

    def upstream_tiers(self):
        self._refresh_from_db()
        with self._lock:
            return set(self._upstreams)

    def price_for(self, tier):
        with self._lock:
            return self._pricing.get(tier) or {"in_per_1k": Decimal(1), "out_per_1k": Decimal(1)}

    # --- license lookup and checks

    def license_record(self, key_hash):
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key_hash)
            if hit and hit[0] > now:
                return hit[1]
        record = self.db.get(DB_ROOT + "/licenses/" + key_hash)
        if not isinstance(record, dict) or not record:
            record = None
        with self._lock:
            if self.cache_sec > 0:
                self._cache[key_hash] = (now + self.cache_sec, record)
        return record

    def edition_of(self, record):
        edition = record.get("edition")
        return edition if edition in self.editions else self.default_edition

    def max_tier_of(self, record):
        override = record.get("max_tier")
        if override in TIERS:
            return override
        return self.editions[self.edition_of(record)]

    def authenticate(self, headers):
        """Checks 1-5 of SPEC-2 13.3, in order. Returns a Caller or raises."""
        auth = headers.get("Authorization") or ""
        parts = auth.split(None, 1)
        match = BEARER_RE.match(parts[1].strip()) if len(parts) == 2 and parts[0].lower() == "bearer" else None
        if not match:
            raise GatewayError(401, "license_inactive",
                               "Missing or malformed Spectranox cloud token. "
                               "Enter the license key in Settings to sign in again.")
        key_hash, cloud_token = match.group(1), match.group(2)
        record = self.license_record(key_hash)
        if record is None or record.get("issued") is False:
            raise GatewayError(401, "license_inactive", "This license is not known to the Spectranox cloud.")
        cloud = record.get("cloud")
        stored = cloud.get("auth") if isinstance(cloud, dict) else None
        presented = hashlib.sha256(cloud_token.encode("ascii")).hexdigest()
        if not isinstance(stored, str) or not hmac.compare_digest(
                presented.encode("ascii"), stored.strip().lower().encode("utf-8")):
            raise GatewayError(401, "license_inactive",
                               "The cloud sign-in token does not match this license. "
                               "Enter the license key in Settings to sign in again.")
        if record.get("revoked"):
            reason = record.get("revoked_reason")
            raise GatewayError(403, "license_inactive", "This license has been revoked."
                               + (" Reason: " + reason[:200] if isinstance(reason, str) and reason else ""))
        if is_expired(record.get("expires"), time.time()):
            raise GatewayError(403, "license_inactive", "This license has expired.")
        if record.get("status") == "suspended":
            reason = record.get("status_reason")
            raise GatewayError(403, "license_inactive", "This license is suspended."
                               + (" Reason: " + reason[:200] if isinstance(reason, str) and reason else ""))
        machine = (headers.get("X-Spectranox-Machine") or "").strip()
        if not machine or not MACHINE_RE.match(machine):
            raise GatewayError(403, "device_not_allowed",
                               "The request did not name this device (X-Spectranox-Machine header).")
        devices = record.get("devices")
        device = devices.get(machine) if isinstance(devices, dict) else None
        if isinstance(device, dict) and device.get("blocked"):
            raise GatewayError(403, "device_not_allowed", "This device has been blocked for this license.")
        return Caller(key_hash, record, machine, self.edition_of(record), self.max_tier_of(record))

    def check_tier(self, caller, model):
        if not isinstance(model, str) or not model.startswith(MODEL_PREFIX) \
                or model[len(MODEL_PREFIX):] not in TIERS:
            raise GatewayError(400, "bad_request",
                               "Unknown model. Use one of: " + ", ".join(MODEL_PREFIX + t for t in TIERS) + ".")
        tier = model[len(MODEL_PREFIX):]
        if tier_rank(tier) > tier_rank(caller.max_tier):
            label = EDITION_LABELS.get(caller.edition, caller.edition)
            raise GatewayError(403, "tier_not_allowed",
                               "This license (%s) allows models up to %s%s; %s is not included."
                               % (label, MODEL_PREFIX, caller.max_tier, model))
        return tier

    def check_credits(self, caller):
        if not caller.balance > 0:
            raise GatewayError(402, "insufficient_credits",
                               "No credits left on this license. Add credits to keep using the cloud models.")

    def acquire(self, key_hash):
        with self._lock:
            count = self._active.get(key_hash, 0)
            if count >= self.max_concurrent:
                raise GatewayError(429, "rate_limited",
                                   "Too many requests at the same time for this license (limit %d). "
                                   "Wait for one to finish." % self.max_concurrent,
                                   headers={"Retry-After": "2"})
            self._active[key_hash] = count + 1

    def release(self, key_hash):
        with self._lock:
            count = self._active.get(key_hash, 0) - 1
            if count > 0:
                self._active[key_hash] = count
            else:
                self._active.pop(key_hash, None)

    # --- metering

    def charge(self, caller, tier, prompt_tokens, completion_tokens, estimated, status,
               stream, duration_ms, billable=True):
        """Take credits with the database increment and write one usage record. Returns credits."""
        n = credits_for(prompt_tokens, completion_tokens, self.price_for(tier)) if billable else 0
        base = DB_ROOT + "/licenses/" + caller.key_hash + "/credits"
        if n:
            try:
                self.db.increment(base + "/balance", -n)
                self.db.increment(base + "/used", n)
                self.db.patch(base, {"updated": utc_iso()})
            except DatabaseError as exc:
                log.error("charge of %d credits for key %s failed: %s", n, caller.key_hash[:8], exc)
            with self._lock:
                hit = self._cache.get(caller.key_hash)
                if hit and isinstance(hit[1], dict):
                    record = dict(hit[1])
                    credits = dict(record.get("credits") or {})
                    bal = credits.get("balance")
                    if isinstance(bal, (int, float)) and not isinstance(bal, bool):
                        credits["balance"] = bal - n
                        record["credits"] = credits
                        self._cache[caller.key_hash] = (hit[0], record)
        usage = {
            "ts": utc_iso(), "machine": caller.machine, "edition": caller.edition,
            "tier": tier, "model": MODEL_PREFIX + tier, "stream": bool(stream), "status": status,
            "prompt_tokens": int(prompt_tokens), "completion_tokens": int(completion_tokens),
            "estimated": bool(estimated), "credits": n, "duration_ms": int(duration_ms),
        }
        day = datetime.now(timezone.utc).strftime("%Y%m%d")
        try:
            self.db.push(DB_ROOT + "/usage/" + caller.key_hash + "/" + day, usage)
        except DatabaseError as exc:
            log.error("usage record for key %s failed: %s", caller.key_hash[:8], exc)
        return n

    # --- identity proof

    def hello(self, host, nonce):
        if not isinstance(nonce, str) or not NONCE_RE.match(nonce):
            raise GatewayError(400, "bad_request", "nonce must be 32 lowercase hex characters.")
        host = (host or "").strip().lower()
        if not host or host not in self.public_hosts:
            raise GatewayError(400, "bad_request", "This gateway does not sign for that host name.")
        key = self.config.get("identity_key")
        if not key:
            raise GatewayError(503, "upstream", "This gateway has no identity key configured.")
        ts = int(time.time())
        message = HELLO_PREFIX + host.encode("ascii", "replace") + b"\n" + nonce.encode("ascii") \
            + b"\n" + str(ts).encode("ascii")
        try:
            sig = sign_ed25519(key, message)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            log.error("identity signing failed: %s", exc)
            raise GatewayError(503, "upstream", "The gateway could not sign its identity proof.") from None
        return {"host": host, "nonce": nonce, "ts": ts, "sig": base64.b64encode(sig).decode("ascii")}

    # --- downloads

    def download_urls(self, caller, artifact):
        if not isinstance(artifact, str) or not ARTIFACT_RE.match(artifact):
            raise GatewayError(400, "bad_request", "artifact must be an id made of letters, digits, '_' and '-'.")
        entry = self.db.get(DB_ROOT + "/gateway/downloads/" + artifact)
        tier = None
        if isinstance(entry, dict) and "urls" in entry:
            tier = entry.get("tier")
            urls = as_list(entry.get("urls"))
        else:
            urls = as_list(entry)
        urls = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
        if not urls:
            raise GatewayError(404, "bad_request", "No download is registered for that artifact.")
        if tier is not None and (tier not in TIERS or tier_rank(tier) > tier_rank(caller.max_tier)):
            raise GatewayError(403, "tier_not_allowed", "This license's edition does not include that model.")
        return urls


# ---------------------------------------------------------------- HTTP layer

def _error_body(code, message):
    return json.dumps({"error": {"code": code, "message": message}}).encode("utf-8")


class UpstreamFailure(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


class GatewayHandler(BaseHTTPRequestHandler):
    server_version = "spectranox-gateway/" + VERSION
    sys_version = ""
    timeout = CLIENT_SOCKET_TIMEOUT_SEC

    # The stdlib access log is replaced by one line per call (see _log_call).
    def log_message(self, fmt, *args):
        pass

    @property
    def gw(self):
        return self.server.gateway

    # --- plumbing

    def _send_json(self, status, obj, extra_headers=None):
        body = json.dumps(obj).encode("utf-8") if not isinstance(obj, bytes) else obj
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass
        self._info["status"] = status

    def _send_error(self, status, code, message, headers=None):
        self._send_json(status, _error_body(code, message), headers)
        self._info["error"] = code

    def _read_body(self):
        """Read the request body within request_max_bytes (413 when larger, 400 when unsized)."""
        if self.headers.get("Transfer-Encoding"):
            raise GatewayError(400, "bad_request", "Chunked request bodies are not supported; send Content-Length.")
        raw_len = self.headers.get("Content-Length")
        try:
            length = int(raw_len)
        except (TypeError, ValueError):
            raise GatewayError(400, "bad_request", "The request needs a Content-Length header.") from None
        if length < 0:
            raise GatewayError(400, "bad_request", "Invalid Content-Length.")
        limit = self.gw.request_max_bytes
        if length > limit:
            # Drain a moderately oversized body so the client can read the refusal
            # (closing with unread data resets the connection).
            if length <= 16 * limit:
                left = length
                while left > 0:
                    chunk = self.rfile.read(min(65536, left))
                    if not chunk:
                        break
                    left -= len(chunk)
            raise GatewayError(413, "bad_request", "The request is larger than %d bytes." % limit)
        return self.rfile.read(length) if length else b""

    def _log_call(self):
        info = self._info
        log.info("%s key=%s path=%s tier=%s status=%s in=%s out=%s credits=%s ms=%d%s",
                 utc_iso(), info.get("key", "-"), info.get("path", "-"), info.get("tier", "-"),
                 info.get("status", "-"), info.get("in", 0), info.get("out", 0),
                 info.get("credits", 0), int((time.monotonic() - info["start"]) * 1000),
                 (" note=" + info["note"]) if info.get("note") else "")

    def _dispatch(self, method):
        path = urllib.parse.urlsplit(self.path).path
        self._info = {"start": time.monotonic(), "path": path[:64]}
        try:
            body = self._read_body() if method == "POST" else b""
            if method == "GET" and path == "/healthz":
                self._send_json(200, {"ok": True, "version": VERSION})
            elif method == "GET" and path == "/v1/hello":
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
                nonce = (query.get("nonce") or [""])[0]
                self._send_json(200, self.gw.hello(self.headers.get("Host"), nonce))
            elif method == "GET" and path == "/v1/models":
                self._models()
            elif method == "GET" and path == "/v1/account":
                self._account()
            elif method == "POST" and path == "/v1/chat/completions":
                self._chat(body)
            elif method == "POST" and path == "/v1/downloads":
                self._downloads(body)
            else:
                raise GatewayError(404, "bad_request", "Unknown endpoint.")
        except GatewayError as exc:
            self._send_error(exc.status, exc.code, exc.message, exc.headers)
        except DatabaseError as exc:
            log.error("database error: %s", exc)
            self._send_error(503, "upstream",
                             "The license service is unreachable; cloud AI is unavailable until it is back.")
        except Exception as exc:  # never leak a traceback to the client
            log.error("internal error on %s: %s", path[:64], type(exc).__name__)
            if not self._info.get("headers_sent"):
                self._send_error(500, "upstream", "Internal gateway error.")
        finally:
            self._log_call()

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _authenticate(self):
        caller = self.gw.authenticate(self.headers)
        self._info["key"] = caller.key_hash[:8]
        return caller

    def _parse_json(self, body):
        try:
            data = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, ValueError):
            data = None
        if not isinstance(data, dict):
            raise GatewayError(400, "bad_request", "The request body must be a JSON object.")
        return data

    # --- endpoints

    def _models(self):
        caller = self._authenticate()
        available = self.gw.upstream_tiers()
        data = [{"id": MODEL_PREFIX + t, "object": "model", "owned_by": "spectranox"}
                for t in TIERS if tier_rank(t) <= tier_rank(caller.max_tier) and t in available]
        self._send_json(200, {"object": "list", "data": data})

    def _account(self):
        caller = self._authenticate()
        status = caller.record.get("status") or "active"
        self._send_json(200, {"edition": caller.edition, "status": status,
                              "credits": caller.balance, "max_tier": caller.max_tier})

    def _downloads(self, body):
        caller = self._authenticate()
        data = self._parse_json(body)
        self._send_json(200, {"urls": self.gw.download_urls(caller, data.get("artifact"))})

    def _chat(self, body):
        caller = self._authenticate()
        data = self._parse_json(body)
        tier = self.gw.check_tier(caller, data.get("model"))
        self._info["tier"] = tier
        messages = data.get("messages")
        if not isinstance(messages, list) or not messages:
            raise GatewayError(400, "bad_request", "messages must be a non-empty list.")
        self.gw.check_credits(caller)
        self.gw.acquire(caller.key_hash)
        try:
            upstream = self.gw.upstream_for(tier)
            if not upstream:
                raise GatewayError(502, "upstream", "No model server is registered for %s%s." % (MODEL_PREFIX, tier))
            stream = data.get("stream") is True
            out = {k: v for k, v in data.items() if k in FORWARD_FIELDS}
            out["model"] = upstream["model"]
            if stream:
                out["stream"] = True
                out["stream_options"] = {"include_usage": True}
            else:
                out.pop("stream_options", None)
                out.pop("stream", None)
            p_chars = prompt_chars(messages)
            if stream:
                self._chat_stream(caller, tier, upstream, out, p_chars)
            else:
                self._chat_plain(caller, tier, upstream, out, p_chars)
        finally:
            self.gw.release(caller.key_hash)

    def _open_upstream(self, upstream, payload, stream):
        headers = {"Content-Type": "application/json",
                   "Accept": "text/event-stream" if stream else "application/json",
                   "User-Agent": "spectranox-gateway/" + VERSION}
        if upstream["api_key"]:
            headers["Authorization"] = "Bearer " + upstream["api_key"]
        req = urllib.request.Request(upstream["url"] + "/chat/completions",
                                     data=json.dumps(payload).encode("utf-8"),
                                     headers=headers, method="POST")
        try:
            return urllib.request.urlopen(req, timeout=self.gw.upstream_timeout)
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                err = json.loads(exc.read(65536) or b"null")
                if isinstance(err, dict):
                    e = err.get("error")
                    msg = e.get("message") if isinstance(e, dict) else (e if isinstance(e, str) else err.get("message"))
                    if isinstance(msg, str):
                        detail = msg[:300]
            except (OSError, ValueError, http.client.HTTPException):
                pass
            finally:
                exc.close()
            if exc.code in (400, 413, 422):
                raise UpstreamFailure(400, "bad_request", "The model server rejected the request"
                                      + (": " + detail if detail else "."))
            if exc.code == 429:
                raise UpstreamFailure(429, "rate_limited", "The model server is busy; try again shortly.")
            raise UpstreamFailure(502, "upstream", "The model server failed (HTTP %d)." % exc.code)
        except (OSError, urllib.error.URLError, http.client.HTTPException) as exc:
            raise UpstreamFailure(502, "upstream", "The model server did not answer (%s)."
                                  % type(exc).__name__)

    def _upstream_failed(self, caller, tier, stream, exc, started):
        self._info["note"] = "upstream_failed"
        self.gw.charge(caller, tier, 0, 0, False, "upstream_error", stream,
                       (time.monotonic() - started) * 1000, billable=False)
        raise GatewayError(exc.status, exc.code, exc.message)

    def _chat_plain(self, caller, tier, upstream, payload, p_chars):
        started = time.monotonic()
        try:
            resp = self._open_upstream(upstream, payload, False)
            try:
                raw = resp.read(UPSTREAM_MAX_BYTES + 1)
            except (OSError, http.client.HTTPException) as exc:
                raise UpstreamFailure(502, "upstream", "The model server connection failed (%s)."
                                      % type(exc).__name__) from None
            finally:
                resp.close()
            if len(raw) > UPSTREAM_MAX_BYTES:
                raise UpstreamFailure(502, "upstream", "The model server reply is too large.")
            try:
                reply = json.loads(raw)
            except ValueError:
                reply = None
            if not isinstance(reply, dict):
                raise UpstreamFailure(502, "upstream", "The model server returned malformed JSON.")
        except UpstreamFailure as exc:
            self._upstream_failed(caller, tier, False, exc, started)
            return
        usage = read_usage(reply)
        if usage:
            p_tok, c_tok, estimated = usage[0], usage[1], False
        else:
            c_chars = sum(message_chars(ch.get("message")) for ch in reply.get("choices") or []
                          if isinstance(ch, dict))
            p_tok, c_tok, estimated = estimate_tokens(p_chars), estimate_tokens(c_chars), True
        try:
            self._send_json(200, raw)
        finally:
            n = self.gw.charge(caller, tier, p_tok, c_tok, estimated, "ok", False,
                               (time.monotonic() - started) * 1000)
            self._info.update({"in": p_tok, "out": c_tok, "credits": n})

    def _chat_stream(self, caller, tier, upstream, payload, p_chars):
        started = time.monotonic()
        try:
            resp = self._open_upstream(upstream, payload, True)
        except UpstreamFailure as exc:
            self._upstream_failed(caller, tier, True, exc, started)
            return
        usage = None
        c_chars = 0
        upstream_broke = False
        client_gone = False
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self._info["headers_sent"] = True
            self._info["status"] = 200
        except OSError:
            client_gone = True
        while not client_gone:
            try:
                line = resp.readline(STREAM_LINE_MAX)
            except (OSError, http.client.HTTPException):
                upstream_broke = True
                break
            if not line:
                break
            if line.startswith(b"data:"):
                text = line[5:].strip()
                if text and text != b"[DONE]":
                    try:
                        chunk = json.loads(text)
                    except ValueError:
                        chunk = None
                    if isinstance(chunk, dict):
                        got = read_usage(chunk)
                        if got:
                            usage = got
                        for ch in chunk.get("choices") or []:
                            if isinstance(ch, dict):
                                c_chars += message_chars(ch.get("delta"))
            try:
                self.wfile.write(line)
            except OSError:
                client_gone = True
        try:
            resp.close()
        except OSError:
            pass
        elapsed = (time.monotonic() - started) * 1000
        if upstream_broke and not client_gone:
            self._info["note"] = "upstream_broke"
            try:
                self.wfile.write(b"data: " + _error_body("upstream", "The model server connection broke.") + b"\n\n")
            except OSError:
                pass
            self.gw.charge(caller, tier, 0, 0, False, "upstream_error", True, elapsed, billable=False)
            return
        if usage and not client_gone:
            p_tok, c_tok, estimated = usage[0], usage[1], False
        else:
            p_tok = usage[0] if usage else estimate_tokens(p_chars)
            c_tok = estimate_tokens(c_chars)
            estimated = True
        status = "client_disconnected" if client_gone else "ok"
        if client_gone:
            self._info["note"] = "client_disconnected"
        n = self.gw.charge(caller, tier, p_tok, c_tok, estimated, status, True, elapsed)
        self._info.update({"in": p_tok, "out": c_tok, "credits": n})


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, gateway):
        self.gateway = gateway
        super().__init__(address, GatewayHandler)


def parse_listen(value):
    host, _, port = str(value).rpartition(":")
    host = host.strip("[]") or "0.0.0.0"
    return host, int(port)


def build_database(config):
    """The license database the gateway uses. Refuses to start without credentials.

    Without "auth" or "db_secret_file" the gateway could still read licenses
    (anyone may) but every credit charge would be refused by the database rules,
    so it would serve requests without charging for them. The only exception is
    "allow_db_without_credentials_on_loopback": true with a db_url on this
    machine (127.0.0.1, ::1, localhost), for tests against the stand-in database.
    """
    if not config.get("db_url"):
        raise ValueError("db_url is not set")
    auth, secret = config.get("auth") or "", config.get("db_secret_file") or ""
    db = Database(config["db_url"], auth_file=auth, secret_file=secret)
    # What counts is a credential that was really loaded, not a setting that names
    # a file: an empty secret file would otherwise pass.
    if not db.token and not db.secret:
        host = (urllib.parse.urlsplit(str(config["db_url"])).hostname or "").lower()
        if not (config.get("allow_db_without_credentials_on_loopback") is True
                and host in ("127.0.0.1", "::1", "localhost")):
            raise ValueError("the gateway has no database credentials: set \"auth\" (the service-account "
                             "file) or \"db_secret_file\" (a file that holds the secret). Without them "
                             "it could check licenses but not charge credits.")
    return db


def main(argv=None):
    parser = argparse.ArgumentParser(description="Spectranox AI gateway (OpenAI-compatible, license-checked).")
    parser.add_argument("--config", default=os.environ.get("SPECTRANOX_GATEWAY_CONFIG", ""),
                        help="JSON config file (see gateway.example.json)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    try:
        config = load_config(args.config or None)
        db = build_database(config)
        host, port = parse_listen(config.get("listen", "0.0.0.0:8080"))
    except (OSError, ValueError, KeyError) as exc:
        log.error("configuration error: %s", exc)
        return 2
    gateway = Gateway(config, db)
    server = GatewayServer((host, port), gateway)
    log.info("spectranox-gateway %s listening on %s:%d", VERSION, host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
