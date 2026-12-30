#!/usr/bin/env python3
"""End-to-end tests of the Spectranox OS control layer.

The pieces run together as they do in the field: the vendor console
(spectranox-admin.py, run as a program) writes to a stand-in Realtime Database
(mock-rtdb.py, real HTTP on loopback); the device modules read it, verify real
openssl Ed25519 signatures and act on it; the root service (spectranox-control.py
watch) runs as a subprocess. Model mirrors, update mirrors and the cloud gateway
are served over HTTPS on 127.0.0.1 with a throwaway certificate authority that is
trusted through SSL_CERT_FILE. AI servers and the model engine are small fakes on
loopback. Nothing under test is mocked.

Every path the modules use is redirected to one temporary sandbox through the
environment variables the modules read at import time; the sandbox is emptied
before each test. Nothing contacts an outside host and nothing is written to the
home folder, /etc or /var.
"""

from __future__ import annotations

import atexit
import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ADMIN_PY = HERE / ".." / "live-build" / "security" / "spectranox-admin.py"
MOCK_PY = HERE / ".." / "live-build" / "scripts" / "mock-rtdb.py"
BUNDLE_SH = HERE / ".." / "live-build" / "security" / "build-update-bundle.sh"
GATEWAY_PY = HERE / ".." / "live-build" / "security" / "gateway" / "spectranox_gateway.py"
SERVICE_PY = HERE / "spectranox-control.py"

# --------------------------------------------------------------------------- #
# Sandbox: every env-derived path points here before any module is loaded
# --------------------------------------------------------------------------- #

S = Path(tempfile.mkdtemp(prefix="spx-e2e-"))
atexit.register(shutil.rmtree, S, True)              # also when this file is only loaded, not run
os.chmod(S, 0o755)
_ENV = {
    "SPECTRANOX_GUARD_ETC": S / "etc",
    "SPECTRANOX_GUARD_VAR": S / "var" / "guard",
    "SPECTRANOX_GUARD_RUN": S / "grun",
    "SPECTRANOX_CONTROL_ETC": S / "etc",
    "SPECTRANOX_CONTROL_LIB": S / "lib",
    "SPECTRANOX_CONTROL_VAR": S / "var",
    "SPECTRANOX_CONTROL_RUN": S / "run",
    "SPECTRANOX_GUARD_CONFIG": S / "no-guard-config.json",
    "SPECTRANOX_UPDATE_ROOT": S / "root",
    "SPECTRANOX_MODELS_STAGING": S / "staging",
}
for _k, _v in _ENV.items():
    os.environ[_k] = str(_v)
for _k in ("SPECTRANOX_CONTROL_CONFIG", "SPECTRANOX_AI_LEGACY", "SPECTRANOX_FIREBASE_URL", "SSL_CERT_DIR"):
    os.environ.pop(_k, None)
os.environ["SPECTRANOX_OLLAMA_URL"] = "http://127.0.0.1:9"        # closed port until a test starts an engine


def _load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


# This file works with its OWN copies of the device modules, bound to its own sandbox. The modules
# work out their folders once, when they are loaded, and find each other through sys.modules. So
# when every test file runs in one process, a copy loaded by another file would point at that
# file's folders. The copies are loaded fresh here, and each test puts them into sys.modules for
# its own duration (E2E.setUp).
_DEVICE_MODULES = ("spectranox_guard", "spectranox_control", "spectranox_policy", "spectranox_hardware",
                   "spectranox_ai_providers", "spectranox_ai_settings", "spectranox_models", "spectranox_update")
_OTHERS = {name: sys.modules.pop(name, None) for name in _DEVICE_MODULES}
guard = _load("spectranox_guard", HERE / "spectranox_guard.py")
control = _load("spectranox_control", HERE / "spectranox_control.py")
policy = _load("spectranox_policy", HERE / "spectranox_policy.py")
_load("spectranox_hardware", HERE / "spectranox_hardware.py")
providers = _load("spectranox_ai_providers", HERE / "spectranox_ai_providers.py")
settings = _load("spectranox_ai_settings", HERE / "spectranox_ai_settings.py")
models = _load("spectranox_models", HERE / "spectranox_models.py")
update = _load("spectranox_update", HERE / "spectranox_update.py")
_MINE = {name: sys.modules[name] for name in _DEVICE_MODULES}
for _name, _mod in _OTHERS.items():                 # give the names back to whoever had them
    if _mod is not None:
        sys.modules[_name] = _mod
    else:
        sys.modules.pop(_name, None)
mockdb = _load("spectranox_mock_rtdb_e2e", MOCK_PY)
gateway = _load("spectranox_gateway_e2e", GATEWAY_PY)

OPENSSL = shutil.which("openssl")
K: dict = {}            # keys and certificates, made once per run


def _openssl(*argv):
    subprocess.run([OPENSSL, *map(str, argv)], check=True, capture_output=True)


def setUpModule():
    if not OPENSSL or not shutil.which("zstd"):
        raise unittest.SkipTest("openssl and zstd are needed")
    kd = Path(tempfile.mkdtemp(prefix="spx-e2e-keys-"))
    K["dir"] = kd
    for tag in ("vendor", "other"):
        (kd / tag).mkdir()
        priv, pub = kd / tag / "guard-private.pem", kd / tag / "guard-public.pem"
        _openssl("genpkey", "-algorithm", "ed25519", "-out", priv)
        _openssl("pkey", "-in", priv, "-pubout", "-out", pub)
        K[tag] = (priv, pub)
    K["gw"] = (kd / "gw-private.pem", kd / "gw-public.pem")
    _openssl("genpkey", "-algorithm", "ed25519", "-out", K["gw"][0])
    _openssl("pkey", "-in", K["gw"][0], "-pubout", "-out", K["gw"][1])
    # A certificate authority and a server certificate for 127.0.0.1, trusted through SSL_CERT_FILE.
    ca_key, ca, srv_key, csr, srv = (kd / n for n in ("ca.key", "ca.pem", "srv.key", "srv.csr", "srv.pem"))
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", ca_key, "-out", ca, "-days", "2", "-subj", "/CN=spx-e2e-ca",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", srv_key, "-out", csr, "-subj", "/CN=127.0.0.1")
    ext = kd / "srv.ext"
    ext.write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n"
                   "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n", encoding="utf-8")
    _openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", srv,
             "-days", "2", "-extfile", ext)
    K["cert"], K["key"], K["ca"] = srv, srv_key, ca
    os.environ["SSL_CERT_FILE"] = str(ca)


def tearDownModule():
    shutil.rmtree(S, ignore_errors=True)
    if K.get("dir"):
        shutil.rmtree(K["dir"], ignore_errors=True)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def sign(priv, data: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        msg, sig = Path(td) / "m", Path(td) / "s"
        msg.write_bytes(data)
        _openssl("pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", msg, "-out", sig)
        return sig.read_bytes()


def wait_for(pred, timeout: float):
    """(value, seconds): polls pred until it is truthy or the time is up."""
    t0 = time.monotonic()
    while True:
        value = pred()
        if value or time.monotonic() - t0 > timeout:
            return value, time.monotonic() - t0
        time.sleep(0.05)


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (OSError, ssl.SSLError)):
            super().handle_error(request, client_address)


def serve(handler, tls=False, server=None, **attrs):
    srv = server or _Server(("127.0.0.1", 0), handler)
    for k, v in attrs.items():
        setattr(srv, k, v)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(K["cert"]), str(K["key"]))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    srv.url = f"{'https' if tls else 'http'}://127.0.0.1:{srv.server_address[1]}"
    return srv


def halt(srv):
    srv.shutdown()
    srv.server_close()


class _Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj=None, raw=None, headers=None):
        body = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else b"")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def body(self) -> bytes:
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""


class FileHandler(_Base):
    """A download mirror: server.files {path: bytes}; Range "bytes=N-" answers 206; hits recorded."""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        rng = self.headers.get("Range")
        self.server.hits.append((path, rng))
        data = self.server.files.get(path)
        if data is None:
            return self.reply(404, {"error": "not found"})
        start = 0
        m = re.fullmatch(r"bytes=(\d+)-", (rng or "").strip())
        if m:
            start = int(m.group(1))
            if start >= len(data):
                return self.reply(416, raw=b"")
        part = data[start:]
        extra = {"Content-Range": f"bytes {start}-{len(data) - 1}/{len(data)}"} if m else {}
        self.send_response(206 if m else 200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(part)))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(part)


class EngineHandler(_Base):
    """A small Ollama: HEAD/POST /api/blobs/sha256:<hex>, POST /api/create, GET /api/tags, POST /api/copy."""

    BLOB = re.compile(r"/api/blobs/sha256:([0-9a-f]{64})")

    @staticmethod
    def norm(name):
        n = str(name or "").lower()
        return n if ":" in n.rsplit("/", 1)[-1] else n + ":latest"

    def do_HEAD(self):
        m = self.BLOB.fullmatch(self.path)
        self.reply(200 if m and m.group(1) in self.server.blobs else 404)

    def do_GET(self):
        if self.path == "/api/tags":
            rows = [{"name": n, "model": n, "digest": d} for n, d in self.server.tags.items()]
            return self.reply(200, {"models": rows})
        self.reply(404, {"error": "not found"})

    def do_POST(self):
        raw = self.body()
        self.server.calls.append(self.path)
        m = self.BLOB.fullmatch(self.path)
        if m:
            if hashlib.sha256(raw).hexdigest() != m.group(1):
                return self.reply(400, {"error": "digest mismatch"})
            self.server.blobs[m.group(1)] = len(raw)
            return self.reply(201, raw=b"")
        data = json.loads(raw or b"{}")
        if self.path == "/api/create":
            for digest in (data.get("files") or {}).values():
                if digest[len("sha256:"):] not in self.server.blobs:
                    return self.reply(400, {"error": "blob not found"})
            self.server.created.append(data)
            self.server.tags[self.norm(data["model"])] = "d-" + data["model"]
            return self.reply(200, {"status": "success"})
        if self.path == "/api/copy":
            self.server.tags[self.norm(data["destination"])] = self.server.tags.get(self.norm(data["source"]), "")
            return self.reply(200, raw=b"")
        self.reply(404, {"error": "not found"})


class AIHandler(_Base):
    """A fake model server for the OpenAI, Claude Messages and Ollama chat shapes."""

    def do_POST(self):
        raw = self.body()
        req = json.loads(raw or b"{}")
        self.server.requests.append((self.path, {k.lower(): v for k, v in self.headers.items()}, req))
        answer = self.server.answer
        if self.path.endswith("/chat/completions"):
            return self.reply(200, {"id": "x", "model": req.get("model"),
                                    "choices": [{"index": 0, "message": {"role": "assistant", "content": answer},
                                                 "finish_reason": "stop"}],
                                    "usage": {"prompt_tokens": 3, "completion_tokens": 4}})
        if self.path == "/v1/messages":
            return self.reply(200, {"type": "message", "role": "assistant", "model": req.get("model"),
                                    "content": [{"type": "text", "text": answer}], "stop_reason": "end_turn",
                                    "usage": {"input_tokens": 3, "output_tokens": 4}})
        if self.path == "/api/chat":
            return self.reply(200, {"model": req.get("model"), "message": {"role": "assistant", "content": answer},
                                    "done": True, "prompt_eval_count": 3, "eval_count": 4})
        self.reply(404, {"error": "not found"})


def ai_server(answer):
    return serve(AIHandler, requests=[], answer=answer)


# --------------------------------------------------------------------------- #
# The base case: a fresh sandbox, a fresh database, the vendor console
# --------------------------------------------------------------------------- #

class E2E(unittest.TestCase):
    def setUp(self):
        for child in S.iterdir():
            if child.is_dir() and not child.is_symlink():
                shutil.rmtree(child)
            else:
                child.unlink()
        for sub in ("etc", "lib", "var/guard", "grun", "run", "root", "admin", "bin", "work"):
            (S / sub).mkdir(parents=True, exist_ok=True)
        self.db, self.db_url = mockdb.start(port=0)
        self.addCleanup(self.db.stop)
        # The sandbox variables are set again for every test: when all test files run in one
        # process, the files imported after this one put their own sandbox into the environment,
        # and the service this test starts would read theirs.
        env = mock.patch.dict(os.environ, {**{k: str(v) for k, v in _ENV.items()},
                                           "SPECTRANOX_FIREBASE_URL": self.db_url,
                                           "SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:9"})
        env.start()
        self.addCleanup(env.stop)
        mods = mock.patch.dict(sys.modules, _MINE)          # this file's copies, for this test only
        mods.start()
        self.addCleanup(mods.stop)
        os.environ.pop("SPECTRANOX_AI_LEGACY", None)
        shutil.copy(K["vendor"][1], S / "etc" / "guard-public.pem")
        (S / "etc" / "version").write_text("1.0.0\n", encoding="utf-8")
        gcfg = {"firebase_db_url": self.db_url, "update_url": "", "site_url": "", "license_url": "",
                "support_url": "", "docs_url": "", "privacy_url": "", "verify_url": "", "network_timeout_sec": 3}
        (S / "etc" / "guard.json").write_text(json.dumps(gcfg), encoding="utf-8")
        settings._HELLO_CACHE.clear()
        self.ledger = S / "admin" / "licenses.json"

    # ---- the vendor console, as a program
    def admin_run(self, *argv, keydir=None):
        cmd = [sys.executable, str(ADMIN_PY), "--db", self.db_url, "--keydir",
               str(keydir or K["vendor"][0].parent), "--ledger", str(self.ledger), *map(str, argv)]
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60)

    def admin(self, *argv, keydir=None) -> str:
        p = self.admin_run(*argv, keydir=keydir)
        self.assertEqual(p.returncode, 0, f"admin {argv} failed:\n{p.stdout}\n{p.stderr}")
        return p.stdout

    def new_license(self, edition="student", *extra) -> tuple:
        out = self.admin("license", "new", "--edition", edition, *extra)
        keys = re.findall(r"^([A-Z2-9]{5}(?:-[A-Z2-9]{5}){4})\s+([0-9a-f]{32})$", out, re.M)
        self.assertTrue(keys, out)
        return keys[0]

    def activate(self, key):
        res = guard.activate_license(key)
        self.assertTrue(res.get("ok"), res)
        return res

    def licensed_device(self, edition="student", *extra) -> tuple:
        """init, a new license, activation through the guard and one sync."""
        self.admin("init")
        key, kh = self.new_license(edition, *extra)
        self.activate(key)
        self.sync()
        return key, kh

    def sync(self):
        res = control.sync_once()
        self.assertTrue(res["online"], res)
        return res

    def config_doc(self):
        st = control.load_state()
        return st["docs"]["config"], st["config"]


# --------------------------------------------------------------------------- #
# 1. Activation, signed config, tampering
# --------------------------------------------------------------------------- #

class ActivationAndConfig(E2E):
    def test_a_student_key_from_the_console_activates_through_the_guard_and_sync_verifies_the_config(self):
        self.admin("init")
        key, kh = self.new_license("student")
        self.assertEqual(guard.license_key_hash(key), kh)
        self.activate(key)
        self.assertEqual(guard.load_license_state()["key_hash"], kh)
        res = self.sync()
        self.assertTrue(res["ok"], res)
        doc, body = self.config_doc()
        self.assertTrue(doc["ok"], doc)
        self.assertEqual(doc["rev"], 1)
        self.assertEqual(body["kind"], "config")
        ent = control.entitlements()
        self.assertTrue(ent["licensed"], ent)
        self.assertEqual(ent["status"], "active")
        self.assertEqual(ent["edition"], "student")
        self.assertEqual(ent["edition_label"], "Free Edition")
        self.assertEqual(ent["max_tier"], "4b")
        self.assertEqual(control.load_state()["license"]["key_hash"], kh)
        # The guard's activation records reach the database where the console reads them.
        machine = guard.machine_id()
        self.assertEqual(set(self.db.read(f"spectranox/activations/{kh}") or {}), {machine})
        self.assertEqual((self.db.read(f"spectranox/machines/{machine}") or {}).get("key_hash"), kh)
        self.assertIn("activations (1):", self.admin("license", "show", key))

    def test_an_envelope_whose_payload_was_changed_in_the_database_is_rejected_and_the_last_good_config_stays(self):
        self.licensed_device()
        self.admin("config", "set", "poll_interval_sec=777")
        self.sync()
        self.assertEqual(control.vendor_config()["poll_interval_sec"], 777)
        env = self.db.read("spectranox/public/config")
        body = json.loads(env["payload"])
        body["poll_interval_sec"], body["rev"] = 5, body["rev"] + 1
        env["payload"] = json.dumps(body)
        self.db.write("spectranox/public/config", env)
        self.sync()
        doc, cfg = self.config_doc()
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["reason"], "not_confirmed")     # a code: every user can read the state file
        self.assertEqual(cfg["rev"], 2)
        self.assertEqual(control.vendor_config()["poll_interval_sec"], 777)


# --------------------------------------------------------------------------- #
# 2. Rollback and foreign keys
# --------------------------------------------------------------------------- #

class RollbackAndForeignKey(E2E):
    def test_a_config_with_a_lower_rev_than_the_accepted_one_is_rejected_as_a_rollback(self):
        self.licensed_device()
        old = self.db.read("spectranox/public/config")
        self.admin("config", "set", "poll_interval_sec=600")
        self.sync()
        self.assertEqual(self.config_doc()[1]["rev"], 2)
        self.db.write("spectranox/public/config", old)
        self.sync()
        doc, cfg = self.config_doc()
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["reason"], "old")
        self.assertEqual(cfg["rev"], 2)
        self.assertEqual(control.vendor_config()["poll_interval_sec"], 600)

    def test_a_config_signed_by_the_console_with_another_key_is_rejected(self):
        self.licensed_device()
        self.admin("config", "set", "poll_interval_sec=111", keydir=K["other"][0].parent)
        self.assertEqual(json.loads(self.db.read("spectranox/public/config")["payload"])["rev"], 2)
        self.sync()
        doc, cfg = self.config_doc()
        self.assertFalse(doc["ok"])
        self.assertEqual(doc["reason"], "not_confirmed")
        self.assertEqual(cfg["rev"], 1)
        self.assertNotEqual(control.vendor_config().get("poll_interval_sec"), 111)


# --------------------------------------------------------------------------- #
# 3. Notices
# --------------------------------------------------------------------------- #

class Notices(E2E):
    def test_notices_follow_their_audience_and_expiry_and_an_acknowledgement_survives_a_new_sync(self):
        key, _kh = self.licensed_device()
        self.admin("notice", "post", "--title", "For everyone", "--body", "Hello all.", "--id", "all-1")
        self.admin("notice", "post", "--title", "Security only", "--body", "Not for students.",
                   "--edition", "security", "--id", "sec-1")
        self.admin("notice", "post", "--title", "Your license", "--body", "Just for you.", "--license", key,
                   "--id", "lic-1")
        self.admin("notice", "post", "--title", "Old news", "--body", "Expired.", "--expires", "2020-01-01",
                   "--id", "old-1")
        self.sync()
        shown = {n["id"]: n for n in control.notices()}
        self.assertIn("all-1", shown)
        self.assertIn("lic-1", shown)
        self.assertEqual(shown["lic-1"]["source"], "license")
        self.assertNotIn("sec-1", shown)
        self.assertNotIn("old-1", shown)
        self.assertFalse(shown["all-1"]["read"])
        control.ack_notice("all-1")
        self.admin("notice", "post", "--title", "Later", "--body", "Another one.", "--id", "new-1")
        self.sync()
        shown = {n["id"]: n for n in control.notices()}
        self.assertTrue(shown["all-1"]["read"])
        self.assertFalse(shown["new-1"]["read"])
        self.assertFalse(shown["lic-1"]["read"])


# --------------------------------------------------------------------------- #
# 4. Scope policy
# --------------------------------------------------------------------------- #

class ScopePolicy(E2E):
    def test_a_global_block_and_a_license_allowlist_decide_commands_and_block_wins(self):
        key, _kh = self.licensed_device()
        self.admin("policy", "global", "block", "add", "both.example")
        self.admin("policy", "license", key, "mode", "allowlist")
        self.admin("policy", "license", key, "allow", "add", "allowed.example", "both.example")
        self.sync()
        pol = control.scope_policy()
        self.assertEqual(pol["mode"], "allowlist")
        ok = policy.check_command("nmap -sV allowed.example", pol)
        self.assertTrue(ok.allowed, ok)
        self.assertTrue(policy.check_command(["nmap", "-sV", "allowed.example"], pol).allowed)
        self.assertFalse(policy.check_command(["nmap", "-sV", "both.example"], pol).allowed)
        other = policy.check_command("nmap -sV other.example", pol)
        self.assertFalse(other.allowed, other)
        both = policy.check_command("nmap -sV both.example", pol)
        self.assertFalse(both.allowed, both)
        self.assertIn("blocked", both.reason)
        lab = policy.check_command("nmap -sV 10.0.0.5", pol)
        self.assertTrue(lab.allowed, lab)
        self.admin("policy", "license", key, "set", "allow_private=false")
        self.sync()
        pol = control.scope_policy()
        self.assertFalse(pol["allow_private"])
        lab = policy.check_command("nmap -sV 10.0.0.5", pol)
        self.assertFalse(lab.allowed, lab)
        self.assertTrue(policy.check_command("nmap -sV allowed.example", pol).allowed)


# --------------------------------------------------------------------------- #
# 7. Models
# --------------------------------------------------------------------------- #

class Models(E2E):
    def setUp(self):
        super().setUp()
        self.mirror = serve(FileHandler, tls=True, files={}, hits=[])
        self.addCleanup(halt, self.mirror)
        self.engine = serve(EngineHandler, blobs={}, tags={}, calls=[], created=[])
        self.addCleanup(halt, self.engine)
        os.environ["SPECTRANOX_OLLAMA_URL"] = self.engine.url
        self.licensed_device()

    def add_model(self, mid, name, data, urls):
        f = S / "work" / name
        f.write_bytes(data)
        self.admin("catalog", "add", mid, "--tier", "4b", "--version", "1.0.0", "--gguf", f,
                   "--ollama-name", f"spectranox-e2e:{mid}", "--url", *urls)
        return f

    def test_plan_download_from_the_second_mirror_after_a_corrupt_first_and_install_into_the_engine(self):
        data = os.urandom(300_000)
        self.mirror.files["/bad/m.gguf"] = bytes(b ^ 0xFF for b in data)
        self.mirror.files["/good/m.gguf"] = data
        self.add_model("e2e-main", "m.gguf", data, [self.mirror.url + "/bad/m.gguf", self.mirror.url + "/good/m.gguf"])
        self.sync()
        plan = models.plan("e2e-main")
        self.assertTrue(plan["ok"], plan)
        self.assertEqual(plan["urls"], [self.mirror.url + "/bad/m.gguf", self.mirror.url + "/good/m.gguf"])
        self.assertFalse(plan["have_blob"])
        res = models.download("e2e-main")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["mirror"], self.mirror.url + "/good/m.gguf")
        self.assertEqual([h[0] for h in self.mirror.hits], ["/bad/m.gguf", "/good/m.gguf"])
        self.assertEqual(Path(res["path"]).read_bytes(), data)
        inst = models.install("e2e-main", res["path"])
        self.assertTrue(inst["ok"], inst)
        sha = hashlib.sha256(data).hexdigest()
        self.assertEqual(self.engine.blobs.get(sha), len(data))
        self.assertIn("spectranox-e2e:e2e-main", self.engine.tags)
        self.assertEqual(self.engine.created[0]["files"], {"m.gguf": "sha256:" + sha})
        self.assertEqual(models.installed()["e2e-main"]["sha256"], sha)
        self.assertFalse(os.path.exists(res["path"]))

    def test_a_download_resumes_from_a_partial_file(self):
        data = os.urandom(200_000)
        self.mirror.files["/good/r.gguf"] = data
        self.add_model("e2e-resume", "r.gguf", data, [self.mirror.url + "/good/r.gguf"])
        self.sync()
        stage = S / "staging"
        stage.mkdir(mode=0o755)
        (stage / "r.gguf.part").write_bytes(data[:70_000])
        res = models.download("e2e-resume")
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.mirror.hits, [("/good/r.gguf", "bytes=70000-")])
        self.assertEqual(Path(res["path"]).read_bytes(), data)

    def test_a_catalog_entry_whose_file_hash_was_changed_after_signing_is_refused(self):
        data = os.urandom(50_000)
        self.mirror.files["/good/t.gguf"] = data
        self.add_model("e2e-tamper", "t.gguf", data, [self.mirror.url + "/good/t.gguf"])
        # The catalog document is re-signed by the console after the hash was changed in the database:
        # the envelope is valid, the per-file statement no longer matches.
        env = self.db.read("spectranox/public/catalog")
        body = json.loads(env["payload"])
        body["models"]["e2e-tamper"]["files"][0]["sha256"] = hashlib.sha256(b"other").hexdigest()
        env["payload"] = json.dumps(body)
        self.db.write("spectranox/public/catalog", env)
        self.admin("catalog", "publish")
        self.sync()
        self.assertTrue(control.load_state()["docs"]["catalog"]["ok"])
        plan = models.plan("e2e-tamper")
        self.assertFalse(plan["ok"])
        self.assertEqual(plan["codes"], ["not_confirmed"], plan)
        self.assertEqual(plan["problems"], [models.REASONS["not_confirmed"]])
        res = models.download("e2e-tamper")
        self.assertFalse(res["ok"])
        self.assertEqual((res["code"], res["reason"]), ("not_confirmed", models.REASONS["not_confirmed"]))
        self.assertEqual(self.mirror.hits, [])
        f = S / "work" / "t.gguf"
        inst = models.install("e2e-tamper", str(f))
        self.assertFalse(inst["ok"])
        self.assertEqual(inst["stage"], "signature")
        self.assertEqual(self.engine.calls, [])


# --------------------------------------------------------------------------- #
# 8. Updates
# --------------------------------------------------------------------------- #

class Updates(E2E):
    def setUp(self):
        super().setUp()
        self.mirror = serve(FileHandler, tls=True, files={}, hits=[])
        self.addCleanup(halt, self.mirror)
        self.admin("init")

    def build(self, version, keydir) -> Path:
        payload = S / "work" / f"payload-{version}"
        f = payload / "usr" / "share" / "spectranox-e2e" / "hello.txt"
        f.parent.mkdir(parents=True)
        f.write_text(f"hello from {version}\n", encoding="utf-8")
        out = S / "work" / f"out-{version}"
        p = subprocess.run(["bash", str(BUNDLE_SH), str(payload), version, str(keydir), "stable", str(out)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        return out / "stable"

    def test_a_bundle_built_by_the_script_and_published_by_the_console_is_installed_from_a_mirror(self):
        d = self.build("1.1.0", K["vendor"][0].parent)
        name = "spectranox-1.1.0.tar.zst"
        self.mirror.files["/rel/" + name] = (d / name).read_bytes()
        # The record names a dead mirror; the links node (read first) names a dead one and the good one.
        self.admin("release", "publish", "--channel", "stable", "--dir", d, "--notes", "e2e release",
                   "--url", self.mirror.url + "/record/" + name)
        self.admin("links", "set", control.artifact_id("os", "1.1.0"),
                   self.mirror.url + "/missing/" + name, self.mirror.url + "/rel/" + name)
        self.sync()
        self.assertEqual(control.links("os--1_1_0"), [self.mirror.url + "/missing/" + name,
                                                      self.mirror.url + "/rel/" + name])
        info = update.check()
        self.assertTrue(info["available"], info)
        self.assertEqual(info["latest"], "1.1.0")
        self.assertEqual(info["source"], "control")
        res = update.apply()
        self.assertTrue(res["ok"] and res["applied"], res)
        self.assertEqual((S / "root" / "usr/share/spectranox-e2e/hello.txt").read_text(), "hello from 1.1.0\n")
        self.assertEqual((S / "etc" / "version").read_text().strip(), "1.1.0")
        self.assertEqual([h[0] for h in self.mirror.hits], ["/missing/" + name, "/rel/" + name])

    def test_a_bundle_with_a_wrong_signature_is_refused_by_the_console_and_by_the_device_and_nothing_is_written(self):
        d = self.build("1.2.0", K["other"][0].parent)
        name = "spectranox-1.2.0.tar.zst"
        p = self.admin_run("release", "publish", "--channel", "stable", "--dir", d,
                           "--url", self.mirror.url + "/rel/" + name)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("does not verify", p.stderr)
        self.assertIsNone(self.db.read("spectranox/public/releases"))
        # A release document signed by the vendor but naming a bundle signature from another key.
        raw = (d / name).read_bytes()
        self.mirror.files["/rel/" + name] = raw
        body = {"kind": "release:stable", "rev": 1, "issued": control.utc_now(), "version": "1.2.0",
                "bundle": name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                "sig": base64.b64encode((d / (name + ".sig")).read_bytes()).decode(),
                "urls": [self.mirror.url + "/rel/" + name], "notes": "", "mandatory": False,
                "rollout": {"percent": 100}, "published": control.utc_now()}
        payload = json.dumps(body)
        env = {"payload": payload,
               "sig": base64.b64encode(sign(K["vendor"][0], control.signed_message("release:stable", payload))).decode()}
        self.db.write("spectranox/public/releases/stable", env)
        self.sync()
        info = update.check()
        self.assertTrue(info["available"], info)
        res = update.apply()
        self.assertFalse(res["ok"])
        self.assertFalse(res["applied"])
        self.assertEqual(res["code"], "not_confirmed")
        self.assertEqual(res["reason"], "The update was not installed because it could not be confirmed as a "
                                        "real Spectranox update. Nothing was changed.")
        self.assertEqual(self.mirror.hits, [("/rel/" + name, None)])
        self.assertEqual(list((S / "root").iterdir()), [])
        self.assertEqual((S / "etc" / "version").read_text().strip(), "1.0.0")


# --------------------------------------------------------------------------- #
# 9. Settings to answer
# --------------------------------------------------------------------------- #

MSGS = [{"role": "user", "content": "Say hello."}]
OPENAI_KEY = "sk-e2e-openai-0123456789abcdef"
CLAUDE_KEY = "sk-ant-e2e-0123456789abcdef"


class SettingsToAnswer(E2E):
    def setUp(self):
        super().setUp()
        self.oa, self.cl, self.lo = ai_server("openai answer"), ai_server("claude answer"), ai_server("local answer")
        for srv in (self.oa, self.cl, self.lo):
            self.addCleanup(halt, srv)
        self.key, self.kh = self.licensed_device()
        settings.set_secret("openai", OPENAI_KEY)
        settings.set_secret("anthropic", CLAUDE_KEY)
        self.routes = {
            "openai": {"mode": "online", "online": {"provider": "openai"},
                       "providers": {"openai": {"base_url": self.oa.url + "/v1", "model": "fake-gpt"}}},
            "anthropic": {"mode": "online", "online": {"provider": "anthropic"},
                          "providers": {"anthropic": {"base_url": self.cl.url, "model": "fake-claude"}}},
            "local": {"mode": "offline", "offline": {"source": "local_server", "server": {
                "kind": "ollama", "base_url": self.lo.url, "model": "fake-local"}}},
        }

    def test_each_saved_route_resolves_to_a_backend_whose_chat_returns_the_fake_answer(self):
        for name, srv, answer in (("openai", self.oa, "openai answer"), ("anthropic", self.cl, "claude answer"),
                                  ("local", self.lo, "local answer")):
            with self.subTest(route=name):
                settings.save_settings(self.routes[name])
                b = settings.resolve_backend()
                self.assertTrue(b.get("ok"), b)
                out = providers.chat(b, MSGS, timeout=10)
                self.assertEqual(out["message"]["content"], answer)
                path, headers, req = srv.requests[-1]
                if name == "openai":
                    self.assertEqual(path, "/v1/chat/completions")
                    self.assertEqual(headers["authorization"], "Bearer " + OPENAI_KEY)
                    self.assertEqual(req["model"], "fake-gpt")
                elif name == "anthropic":
                    self.assertEqual(path, "/v1/messages")
                    self.assertEqual(headers["x-api-key"], CLAUDE_KEY)
                    self.assertIn("anthropic-version", headers)
                    self.assertEqual(req["model"], "fake-claude")
                else:
                    self.assertEqual(path, "/api/chat")
                    self.assertNotIn("authorization", headers)
                    self.assertEqual(req["model"], "fake-local")

    def test_a_tier_above_the_edition_limit_is_refused(self):
        settings.save_settings({"mode": "offline", "offline": {"source": "builtin", "tier": "8b"}})
        b = settings.resolve_backend()
        self.assertFalse(b["ok"])
        self.assertEqual(b["code"], "tier")
        self.assertIn("Free Edition", b["error"])

    def test_a_suspended_license_is_refused_on_every_route_also_in_legacy_mode(self):
        self.admin("license", "suspend", self.key, "--reason", "payment failed")
        self.sync()
        self.assertEqual(control.entitlements()["status"], "suspended")
        for name, route in self.routes.items():
            with self.subTest(route=name):
                settings.save_settings(route)
                b = settings.resolve_backend()
                self.assertFalse(b["ok"], b)
                self.assertEqual(b["code"], "license")
                with mock.patch.dict(os.environ, {"SPECTRANOX_AI_LEGACY": "1"}):
                    b = settings.resolve_backend()
                self.assertFalse(b["ok"], b)
                self.assertEqual(b["code"], "license")
        for srv in (self.oa, self.cl, self.lo):
            self.assertEqual(srv.requests, [])


# --------------------------------------------------------------------------- #
# 10. Cloud gateway
# --------------------------------------------------------------------------- #

class CloudGateway(E2E):
    def setUp(self):
        super().setUp()
        self.up = ai_server("gateway answer")
        self.addCleanup(halt, self.up)
        srv = _Server(("127.0.0.1", 0), gateway.GatewayHandler)
        port = srv.server_address[1]
        config = gateway.load_config(environ={})
        config.update({"db_url": self.db_url, "allow_db_without_credentials_on_loopback": True,
                       "identity_key": str(K["gw"][0]),
                       "public_hosts": [f"127.0.0.1:{port}"], "license_cache_sec": 0,
                       "upstreams": {"4b": {"url": self.up.url + "/v1", "model": "upstream-model"}},
                       "pricing": {"4b": {"in_per_1k": 1000, "out_per_1k": 1000}}})
        srv.gateway = gateway.Gateway(config, gateway.build_database(config))
        self.gw = serve(None, tls=True, server=srv)
        self.addCleanup(halt, self.gw)
        self.key, self.kh = self.licensed_device("student", "--credits", "100")
        pem = K["gw"][1].read_text(encoding="ascii")
        self.admin("config", "set", "endpoints.cloud=[]", "endpoints.cloud_keys=" + json.dumps([pem]))
        self.admin("links", "set", "gateway", self.gw.url)
        self.sync()
        settings.save_settings({"mode": "online", "online": {"provider": "spectranox"}})
        self.assertTrue(settings.link_cloud(self.key)["ok"])

    def credits(self):
        return self.db.read(f"spectranox/licenses/{self.kh}/credits")

    def test_the_device_verifies_the_gateway_and_a_chat_is_answered_and_charged(self):
        nonce = "ab" * 16
        reply = settings._gateway_hello(self.gw.url, nonce)
        self.assertEqual(control.verify_gateway_hello(self.gw.url, reply, nonce, [K["gw"][1].read_text()]),
                         (True, "verified"))
        self.assertFalse(control.verify_gateway_hello(self.gw.url, reply, nonce, [K["vendor"][1].read_text()])[0])
        b = settings.resolve_backend()
        self.assertTrue(b.get("ok"), b)
        self.assertEqual(b["base_url"], self.gw.url + "/v1")
        self.assertIn(self.gw.url, settings._HELLO_CACHE)
        out = providers.chat(b, MSGS, timeout=10)
        self.assertEqual(out["message"]["content"], "gateway answer")
        self.assertEqual(self.up.requests[-1][2]["model"], "upstream-model")
        cred = self.credits()
        self.assertEqual(cred["balance"], 93)
        self.assertEqual(cred["used"], 7)

    def test_zero_credits_a_tier_above_the_edition_and_a_revoked_license_are_refused(self):
        b = settings.resolve_backend()
        self.assertTrue(b.get("ok"), b)
        self.admin("license", "credits", self.key, "set", "0")
        with self.assertRaises(providers.ProviderError) as cm:
            providers.chat(b, MSGS, timeout=10)
        self.assertEqual(cm.exception.code, "credits")
        self.assertIn("no credits left", providers.error_text(cm.exception, b))
        self.sync()
        r = settings.resolve_backend()
        self.assertEqual((r["ok"], r["code"]), (False, "credits"))
        self.assertIn("credits are used up", r["error"])
        self.admin("license", "credits", self.key, "set", "50")
        with self.assertRaises(providers.ProviderError) as cm:
            providers.chat(dict(b, model="spectranox-8b"), MSGS, timeout=10)
        self.assertEqual((cm.exception.code, cm.exception.status), ("blocked", 403))
        self.assertIn("spectranox-4b", cm.exception.message)
        self.admin("license", "revoke", self.key, "--reason", "e2e")
        with self.assertRaises(providers.ProviderError) as cm:
            providers.chat(b, MSGS, timeout=10)
        self.assertEqual((cm.exception.code, cm.exception.status), ("blocked", 403))
        self.assertIn("revoked", cm.exception.message)
        self.sync()
        r = settings.resolve_backend()
        self.assertEqual((r["ok"], r["code"]), (False, "license"))
        self.assertEqual(self.up.requests, [])
        self.assertEqual(self.credits()["balance"], 50)


# --------------------------------------------------------------------------- #
# 5, 6, 11. The root service
# --------------------------------------------------------------------------- #

class Service(E2E):
    def setUp(self):
        super().setUp()
        self.admin("init")
        self.key, self.kh = self.new_license("student")
        self.activate(self.key)
        for tool in ("nft", "systemctl", "spectranox-guard"):          # nothing on the host is touched
            stub = S / "bin" / tool
            stub.write_text("#!/bin/sh\necho \"$0 $*\" >> \"$(dirname \"$0\")/calls.log\"\nexit 0\n")
            stub.chmod(0o755)
        env = dict(os.environ, PATH=f"{S / 'bin'}:{os.environ.get('PATH', '')}",
                   SPECTRANOX_PLANS_API="http://127.0.0.1:9/")         # the website is never asked by a test
        self.log = open(S / "work" / "service.log", "wb")
        self.proc = subprocess.Popen([sys.executable, str(SERVICE_PY), "watch"], env=env, cwd=str(S / "work"),
                                     stdout=self.log, stderr=subprocess.STDOUT)
        self.addCleanup(self.stop_service)

        def ready():
            st = control.read_json(control.STATUS_PATH, {}) or {}
            trees = st.get("trees") or {}
            return (all((trees.get(t) or {}).get("mode") == "streaming" for t in ("public", "license"))
                    and control.load_state()["license"].get("key_hash") == self.kh
                    and control.load_state()["docs"]["config"].get("ok") is True)
        ok, _ = wait_for(ready, 15)
        self.assertTrue(ok, "the service did not start streaming:\n" + self.service_log())

    def stop_service(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(5)
        self.log.close()

    def service_log(self) -> str:
        try:
            return (S / "work" / "service.log").read_text(errors="replace")[-3000:]
        except OSError:
            return ""

    def ent(self):
        return control.entitlements(control.load_state())

    def test_credits_and_a_notice_posted_by_the_console_reach_the_device_state_over_the_stream(self):
        self.admin("license", "credits", self.key, "add", "25")
        got, secs = wait_for(lambda: self.ent()["credits"]["balance"] == 25, 3)
        self.assertTrue(got, f"credits did not arrive in 3 s: {self.ent()['credits']}")
        self.admin("notice", "post", "--title", "Realtime", "--body", "Pushed.", "--id", "rt-1")
        got, secs = wait_for(lambda: any(n["id"] == "rt-1" for n in control.notices()), 3)
        self.assertTrue(got, "the notice did not arrive in 3 s")

    def test_a_feature_switch_a_suspension_a_resume_and_a_revoke_reach_the_device_over_the_stream(self):
        self.assertTrue(self.ent()["licensed"])
        self.admin("license", "feature", self.key, "ai.cloud=false")
        got, _ = wait_for(lambda: self.ent()["features"].get("ai.cloud") is False, 3)
        self.assertTrue(got, self.ent()["features"])
        self.assertIs(self.ent()["features"].get("ai.offline"), True)
        self.admin("license", "suspend", self.key, "--reason", "e2e")
        got, _ = wait_for(lambda: self.ent()["status"] == "suspended", 3)
        self.assertTrue(got, self.ent()["status"])
        ai = {k: v for k, v in self.ent()["features"].items() if k.startswith("ai.") and k != "ai.cap_custom_local"}
        self.assertTrue(ai and not any(ai.values()), ai)
        self.assertFalse(self.ent()["licensed"])
        self.admin("license", "resume", self.key)
        got, _ = wait_for(lambda: self.ent()["licensed"] is True, 3)
        self.assertTrue(got, self.ent()["status"])
        self.assertIs(self.ent()["features"].get("ai.offline"), True)
        self.admin("license", "revoke", self.key, "--reason", "e2e")
        got, _ = wait_for(lambda: self.ent()["status"] == "revoked", 3)
        self.assertTrue(got, self.ent()["status"])
        ent = self.ent()
        self.assertFalse(ent["licensed"])
        ai = {k: v for k, v in ent["features"].items() if k.startswith("ai.") and k != "ai.cap_custom_local"}
        self.assertTrue(ai and not any(ai.values()), ai)
        self.assertIs(ent["features"].get("models.download"), False)
        # The service reacts to the revoked record by running the guard's license recheck.
        calls = S / "bin" / "calls.log"
        got, _ = wait_for(lambda: calls.is_file() and "spectranox-guard recheck" in calls.read_text(), 3)
        self.assertTrue(got, "the service did not run the license recheck:\n" + self.service_log())

    def test_the_socket_operations_answer_another_process_and_a_revoke_reaches_the_state_file(self):
        self.assertEqual(control.call("ping")["version"], control.VERSION)
        saved = control.call("settings.set", {"settings": {"mode": "online", "online": {"provider": "openai"},
                                                           "providers": {"openai": {"model": "fake-gpt"}}}})
        got = control.call("settings.get")
        self.assertEqual(got["settings"]["online"]["provider"], "openai")
        self.assertEqual(got["settings"]["providers"]["openai"]["model"], "fake-gpt")
        self.assertEqual(saved["settings"], got["settings"])
        status = control.call("secrets.set", {"provider": "openai", "api_key": OPENAI_KEY})
        self.assertTrue(status["openai"]["set"])
        self.assertNotIn(OPENAI_KEY, json.dumps(status))
        self.assertNotIn(OPENAI_KEY, json.dumps(control.call("settings.get")))
        backend = control.call("ai.backend")
        self.assertTrue(backend["ok"], backend)
        self.assertEqual(backend["headers"]["Authorization"], "Bearer " + OPENAI_KEY)
        # notices.ack
        self.admin("notice", "post", "--title", "Ack me", "--body", "Please.", "--id", "ack-1")
        wait_for(lambda: any(n["id"] == "ack-1" for n in control.notices()), 3)
        before = control.call("notices.list", {"unread": True})
        self.assertIn("ack-1", [n["id"] for n in before])
        res = control.call("notices.ack", {"id": "ack-1"})
        self.assertEqual(res["unread"], len(before) - 1)
        self.assertTrue({n["id"]: n for n in control.notices()}["ack-1"]["read"])
        # policy.check
        self.admin("policy", "global", "block", "add", "denied.example")
        wait_for(lambda: "denied.example" in control.scope_policy().get("block", []), 3)
        out = control.call("policy.check", {"targets": ["allowed.example", "denied.example"]})
        self.assertEqual([(o["target"], o["allowed"]) for o in out],
                         [("allowed.example", True), ("denied.example", False)])
        # models.plan
        f = S / "work" / "p.gguf"
        f.write_bytes(os.urandom(4096))
        self.admin("catalog", "add", "e2e-plan", "--tier", "4b", "--version", "1.0.0", "--gguf", f,
                   "--ollama-name", "spectranox-e2e:plan", "--url", "https://127.0.0.1:9/p.gguf")
        wait_for(lambda: "e2e-plan" in control.catalog().get("models", {}), 3)
        plan = control.call("models.plan", {"id": "e2e-plan"})
        self.assertTrue(plan["ok"], plan)
        # The answer on the socket goes to every local user: it says whether the model can be
        # downloaded and how large it is, never from where, and not its checksum or signature.
        self.assertEqual(plan["model"], {"id": "e2e-plan", "tier": "4b", "version": "1.0.0", "size": 4096,
                                         **{k: plan["model"][k] for k in ("title", "notes") if k in plan["model"]}})
        self.assertNotIn("urls", plan)
        self.assertNotIn("file", plan)
        self.assertNotIn("127.0.0.1:9", json.dumps(plan))
        self.assertNotIn(hashlib.sha256(f.read_bytes()).hexdigest(), json.dumps(plan))
        # ... the library, inside the service, still has all of it
        full = models.plan("e2e-plan")
        self.assertEqual(full["urls"], ["https://127.0.0.1:9/p.gguf"])
        self.assertEqual(full["file"]["sha256"], hashlib.sha256(f.read_bytes()).hexdigest())

        # A revoke in the database reaches the service's state file.
        self.admin("license", "revoke", self.key)

        def revoked():
            st = control.read_json(control.STATE_PATH, {}) or {}
            return (st.get("license") or {}).get("status") == "revoked" and \
                (st.get("entitlements") or {}).get("licensed") is False
        got, _ = wait_for(revoked, 3)
        self.assertTrue(got, "the revoke did not reach the state file in 3 s")
        r = control.call("ai.backend")
        self.assertEqual((r["ok"], r["code"]), (False, "license"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
