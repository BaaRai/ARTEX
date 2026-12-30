#!/usr/bin/env python3
"""Tests for spectranox_models: plan, download, install, remove, updates and jobs.

Everything runs against loopback servers (a fake Ollama, fake mirrors and a fake
gateway) and temporary folders. Signatures use a throwaway Ed25519 key made with
openssl for each run.
"""

import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from plain_text_checks import DetailLog, assert_answer_plain, assert_plain  # noqa: E402


def _load(name):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hub = _load("spectranox_control")
guard = _load("spectranox_guard")
models = _load("spectranox_models")

OPENSSL = shutil.which("openssl")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- #
# Loopback servers
# --------------------------------------------------------------------------- #

class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _start(handler, **attrs):
    srv = _Server(("127.0.0.1", 0), handler)
    for k, v in attrs.items():
        setattr(srv, k, v)
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    srv.base = f"http://127.0.0.1:{srv.server_address[1]}"
    return srv


def _stop(srv):
    srv.shutdown()
    srv.server_close()


class MirrorHandler(BaseHTTPRequestHandler):
    """Serves server.content at /<server.name>. Modes: ok, slow, stall, truncate, overlong,
    overlong_cl, corrupt, ignore_range, range416, chunked, redirect."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, body: bytes):
        srv = self.server
        step = srv.chunk
        for i in range(0, len(body), step):
            self.wfile.write(body[i:i + step])
            self.wfile.flush()
            if srv.mode == "slow":
                time.sleep(srv.delay)

    def do_GET(self):
        srv = self.server
        srv.log.append({"path": self.path, "range": self.headers.get("Range")})
        self.close_connection = True
        try:
            if srv.mode == "redirect":
                self.send_response(302)
                self.send_header("Location", srv.redirect)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if self.path != "/" + srv.name:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            data = srv.content
            if srv.mode == "corrupt":
                b = bytearray(data)
                b[len(b) // 2] ^= 0xFF
                data = bytes(b)
            rng = self.headers.get("Range")
            start, status = 0, 200
            if rng and srv.mode == "range416":
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{len(data)}")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            if rng and srv.mode != "ignore_range":
                m = re.fullmatch(r"bytes=(\d+)-", rng)
                start = int(m.group(1))
                status = 206
            body = data[start:]
            if srv.mode in ("overlong", "overlong_cl"):
                body = body + b"X" * 5000
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Connection", "close")
            if status == 206:
                self.send_header("Content-Range", f"bytes {start}-{len(data) - 1}/{len(data)}")
            if srv.mode == "chunked":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for i in range(0, len(body), 7000):
                    piece = body[i:i + 7000]
                    self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
                self.wfile.write(b"0\r\n\r\n")
                return
            if srv.mode != "overlong":
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if srv.mode == "stall":
                time.sleep(srv.delay)
                return
            if srv.mode == "truncate":
                body = body[:max(0, srv.truncate_at - start)]
            self._send(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


def mirror(content, name, mode="ok", **kw):
    attrs = {"content": content, "name": name, "mode": mode, "log": [], "chunk": 16384, "delay": 0.02,
             "truncate_at": len(content) // 2, "redirect": ""}
    attrs.update(kw)
    return _start(MirrorHandler, **attrs)


class OllamaHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _json(self, code, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    @staticmethod
    def _norm(name):
        n = name.strip().lower()
        return n if ":" in n.rsplit("/", 1)[-1] else n + ":latest"

    def do_HEAD(self):
        m = re.fullmatch(r"/api/blobs/sha256:([0-9a-f]{64})", self.path)
        code = 200 if m and m.group(1) in self.server.blobs else 404
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        srv = self.server
        m = re.fullmatch(r"/api/blobs/sha256:([0-9a-f]{64})", self.path)
        if m:
            cl = self.headers.get("Content-Length")
            srv.uploads.append({"digest": m.group(1), "content_length": cl,
                                "content_type": self.headers.get("Content-Type"),
                                "transfer_encoding": self.headers.get("Transfer-Encoding")})
            if cl is None:
                return self._json(411, {"error": "length required"})
            h, left = hashlib.sha256(), int(cl)
            while left > 0:
                chunk = self.rfile.read(min(65536, left))
                if not chunk:
                    break
                h.update(chunk)
                left -= len(chunk)
            if h.hexdigest() != m.group(1):
                return self._json(400, {"error": "digest mismatch"})
            srv.blobs.add(m.group(1))
            return self._json(201)
        if self.path == "/api/create":
            body = self._body()
            srv.creates.append(body)
            if srv.fail_create:
                return self._json(500, {"error": "create failed on purpose"})
            digests = [v.split(":", 1)[1] for v in body.get("files", {}).values()]
            if not digests or any(d not in srv.blobs for d in digests):
                return self._json(400, {"error": "missing blob"})
            srv.models[self._norm(body["model"])] = digests[0]
            return self._json(200, {"status": "success"})
        if self.path == "/api/copy":
            body = self._body()
            src, dst = self._norm(body["source"]), self._norm(body["destination"])
            srv.copies.append((src, dst))
            if src not in srv.models:
                return self._json(404, {"error": "model not found"})
            srv.models[dst] = srv.models[src]
            return self._json(200)
        self._json(404, {"error": "not found"})

    def do_DELETE(self):
        srv = self.server
        if self.path != "/api/delete":
            return self._json(404, {"error": "not found"})
        name = self._norm(self._body().get("model", ""))
        srv.deletes.append(name)
        if name not in srv.models:
            return self._json(404, {"error": f"model '{name}' not found"})
        del srv.models[name]
        self._json(200)

    def do_GET(self):
        if self.path == "/api/tags":
            rows = [{"name": n, "model": n, "digest": d, "size": 1} for n, d in self.server.models.items()]
            return self._json(200, {"models": rows})
        self._json(404, {"error": "not found"})


def fake_ollama():
    return _start(OllamaHandler, blobs=set(), models={}, uploads=[], creates=[], copies=[], deletes=[],
                  fail_create=False)


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        srv = self.server
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        srv.calls.append({"path": self.path, "body": body, "headers": dict(self.headers)})
        code, obj = srv.answer
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


# --------------------------------------------------------------------------- #
# Base test case
# --------------------------------------------------------------------------- #

@unittest.skipUnless(OPENSSL, "openssl is needed for the signature tests")
class Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.keydir = tempfile.TemporaryDirectory()
        cls.priv = os.path.join(cls.keydir.name, "priv.pem")
        cls.pub = os.path.join(cls.keydir.name, "pub.pem")
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", cls.priv], check=True,
                       capture_output=True)
        subprocess.run([OPENSSL, "pkey", "-in", cls.priv, "-pubout", "-out", cls.pub], check=True,
                       capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.keydir.cleanup()

    def sign(self, data: bytes) -> str:
        d = os.path.join(self.keydir.name, "data.bin")
        s = os.path.join(self.keydir.name, "sig.bin")
        with open(d, "wb") as fh:
            fh.write(data)
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", self.priv, "-rawin", "-in", d, "-out", s],
                       check=True, capture_output=True)
        with open(s, "rb") as fh:
            return base64.b64encode(fh.read()).decode()

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        root = self.td.name
        var = os.path.join(root, "var")
        S = hub._SPath
        self.paths = {
            "ETC_DIR": S(os.path.join(root, "etc")), "LIB_DIR": S(os.path.join(root, "lib")),
            "STATE_ROOT": S(var), "RUN_DIR": S(os.path.join(root, "run")),
            "CONTROL_DIR": S(os.path.join(var, "control")), "SETTINGS_DIR": S(os.path.join(var, "settings")),
            "MODELS_STATE_DIR": S(os.path.join(var, "models")),
            "BAKED_CONFIG_PATH": S(os.path.join(root, "lib", "control.json")),
            "STATE_PATH": S(os.path.join(var, "control", "state.json")),
            "REVS_PATH": S(os.path.join(var, "control", "revs.json")),
            "STATUS_PATH": S(os.path.join(root, "run", "status.json")),
            "SOCKET_PATH": S(os.path.join(root, "run", "control.sock")),
            "AI_SETTINGS_PATH": S(os.path.join(var, "settings", "ai.json")),
            "SECRETS_PATH": S(os.path.join(var, "settings", "secrets.json")),
        }
        for name, value in self.paths.items():
            p = mock.patch.object(hub, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.staging = os.path.join(root, "staging")
        # The root-only detail log, in a temporary folder: what the person is not told is here.
        self.details = DetailLog(self, guard)
        self.events = []
        for p in (mock.patch.object(guard, "PUBLIC_KEY_PATH", pathlib.Path(self.pub)),
                  mock.patch.object(guard, "load_config", lambda *a, **k: {}),
                  mock.patch.object(guard, "machine_id", lambda *a, **k: "machine-test-1"),
                  mock.patch.object(guard, "os_version", lambda *a, **k: "1.0.0"),
                  mock.patch.object(guard, "report_event",
                                    lambda kind, detail=None, cfg=None, defer=False:
                                    self.events.append((kind, detail, defer)) or {}),
                  mock.patch.object(models, "_is_root", lambda: True)):
            p.start()
            self.addCleanup(p.stop)
        self.ollama = fake_ollama()
        self.addCleanup(_stop, self.ollama)
        env = {"SPECTRANOX_MODELS_STAGING": self.staging, "SPECTRANOX_OLLAMA_URL": self.ollama.base}
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("SPECTRANOX_CONTROL_CONFIG", None)
        self.content = os.urandom(300 * 1024)

    # builders ---------------------------------------------------------- #
    def entry(self, model_id, content, *, version="1.2.0", tier="1.5b", urls=(), name=None, sig=None, **over):
        sha, size = _sha(content), len(content)
        statement = f"spectranox-model-v1\n{model_id}\n{version}\n{size}\n{sha}\n".encode()
        m = {"tier": tier, "title": f"Spectranox Security AI {tier.upper()}", "version": version,
             "ollama_name": f"spectranox-security-ai:{tier}-v{version}", "alias_latest": True,
             "edition_min": "student", "gated": False, "released": "2026-12-22",
             "requirements": {"vram_mb": 2048, "ram_mb": 4096, "disk_mb": 3500}, "context": 6144,
             "parameters": {"temperature": 0.35, "top_p": 0.9, "stop": ["<|im_end|>"]},
             "system": "You are Spectranox Security AI.", "template": None,
             "files": [{"name": name or f"{model_id}-q8_0.gguf", "role": "weights", "size": size, "sha256": sha,
                        "sig": sig if sig is not None else self.sign(statement), "urls": list(urls)}],
             "notes": "", "cloud": {"available": False}}
        m.update(over)
        return m

    def state(self, catalog_models, *, links=None, edition="student", rank=1, max_tier="4b",
              download=True, kill=False, config=None):
        ent = {"licensed": True, "status": "active", "status_reason": "", "edition": edition,
               "edition_label": edition.title() + " Edition", "edition_rank": rank, "max_tier": max_tier,
               "max_params_b": None, "features": {"models.download": download, "ai.offline": True},
               "credits": {"balance": 0, "updated": None}, "expires": None, "plan": None, "max_devices": 1,
               "device_blocked": False, "kill": {"cloud": False, "downloads": kill, "byo": False},
               "min_version_ok": True, "update_channel": "stable", "diagnostics": "errors",
               "diagnostics_locked": False}
        st = {"schema": 1, "license": {"status": "active", "edition": edition, "present": True},
              "catalog": {"kind": "catalog", "rev": 1, "issued": "2026-12-22T00:00:00Z", "models": catalog_models},
              "links": links or {}, "entitlements": ent, "config": config or {}}
        hub.write_json(hub.STATE_PATH, st)
        return st

    def url(self, srv, model_id="spectranox-security-ai-1_5b"):
        return f"{srv.base}/{srv.name}"

    def one(self, model_id="spectranox-security-ai-1_5b", mode="ok", content=None, **kw):
        """A catalog with one model served by one mirror; returns the mirror."""
        content = self.content if content is None else content
        name = f"{model_id}-q8_0.gguf"
        srv = mirror(content, name, mode, **kw)
        self.addCleanup(_stop, srv)
        self.state({model_id: self.entry(model_id, content, urls=[self.url(srv)])})
        return srv

    def staged(self, model_id="spectranox-security-ai-1_5b"):
        return os.path.join(self.staging, f"{model_id}-q8_0.gguf")


# --------------------------------------------------------------------------- #
# plan()
# --------------------------------------------------------------------------- #

class PlanTests(Base):

    def test_a_well_formed_signed_entry_is_accepted_with_the_unsigned_links_first(self):
        mid = "spectranox-security-ai-1_5b"
        e = self.entry(mid, self.content, urls=["http://127.0.0.1:9/b.gguf", "https://mirror.example/c.gguf"])
        aid = hub.artifact_id("model", mid, "1.2.0", e["files"][0]["name"])
        self.state({mid: e}, links={aid: ["https://links.example/a.gguf"]})
        p = models.plan(mid)
        self.assertTrue(p["ok"], p["problems"])
        self.assertEqual(p["urls"], ["https://links.example/a.gguf", "http://127.0.0.1:9/b.gguf",
                                     "https://mirror.example/c.gguf"])
        self.assertFalse(p["have_blob"])
        self.assertEqual(p["need_mb"], 1)
        self.assertEqual(p["model"]["id"], mid)
        self.assertEqual(p["file"]["sha256"], _sha(self.content))

    def test_plain_http_mirrors_on_public_hosts_are_left_out(self):
        mid = "spectranox-security-ai-1_5b"
        self.state({mid: self.entry(mid, self.content, urls=["http://mirror.example/x.gguf",
                                                             "ftp://127.0.0.1/x", "https://ok.example/x.gguf"])})
        p = models.plan(mid)
        self.assertEqual(p["urls"], ["https://ok.example/x.gguf"])

    def test_a_bad_file_signature_is_refused_before_anything_is_downloaded(self):
        mid = "spectranox-security-ai-1_5b"
        srv = mirror(self.content, f"{mid}-q8_0.gguf")
        self.addCleanup(_stop, srv)
        wrong = self.sign(b"spectranox-model-v1\nother\n1.2.0\n1\n" + b"0" * 64 + b"\n")
        self.state({mid: self.entry(mid, self.content, urls=[self.url(srv)], sig=wrong)})
        p = models.plan(mid)
        self.assertFalse(p["ok"])
        self.assertEqual((p["codes"], p["problems"]), (["not_confirmed"], [models.REASONS["not_confirmed"]]))
        self.assertIn("the file signature of spectranox-security-ai-1_5b does not match", self.details.text())
        d = models.download(mid)
        self.assertFalse(d["ok"])
        self.assertEqual(d["code"], "not_confirmed")
        assert_answer_plain(d)
        self.assertEqual(srv.log, [])
        self.assertFalse(os.path.exists(self.staging))

    def test_a_bigger_file_relabelled_with_a_smaller_files_signature_is_refused(self):
        mid = "spectranox-security-ai-1_5b"
        small = self.entry(mid, b"small file")
        e = self.entry(mid, self.content, sig=small["files"][0]["sig"])
        self.state({mid: e})
        p = models.plan(mid)
        self.assertFalse(p["ok"])
        self.assertEqual(p["codes"], ["not_confirmed"])

    # A mistake in the vendor's list is nothing the person can fix, and its words name the
    # list's fields: the person gets one sentence, the full list of mistakes is for root.
    def test_a_malformed_entry_is_refused_with_a_clear_problem_list(self):
        mid = "spectranox-security-ai-1_5b"
        e = self.entry(mid, self.content, ollama_name="bad name;rm")
        e["files"][0].update(size=0, sha256="XYZ", name="../evil.gguf")
        self.state({mid: e})
        p = models.plan(mid)
        self.assertFalse(p["ok"])
        self.assertEqual((p["codes"], p["problems"]), (["list_fault"], [models.REASONS["list_fault"]]))
        text = self.details.text()
        for needle in ("file name", "size", "sha256", "Ollama name"):
            self.assertIn(needle, text)
            self.assertNotIn(needle, json.dumps(p["problems"]))

    def test_missing_fields_and_a_path_separator_in_the_file_name_are_problems(self):
        mid = "spectranox-security-ai-1_5b"
        e = self.entry(mid, self.content, name="sub/dir.gguf")
        del e["version"]
        del e["edition_min"]
        self.state({mid: e})
        self.assertEqual(models.plan(mid)["codes"], ["list_fault"])
        text = self.details.text()
        self.assertIn("version", text)
        self.assertIn("minimum edition", text)
        self.assertIn("file name", text)

    def test_an_entry_without_exactly_one_weights_file_is_refused(self):
        mid = "spectranox-security-ai-1_5b"
        e = self.entry(mid, self.content)
        e["files"].append(dict(e["files"][0]))
        self.state({mid: e})
        self.assertEqual(models.plan(mid)["codes"], ["list_fault"])
        self.assertIn("exactly one weights file", self.details.text())

    def test_a_model_that_is_not_in_the_catalog_is_refused(self):
        self.state({"spectranox-security-ai-1_5b": self.entry("spectranox-security-ai-1_5b", self.content)})
        p = models.plan("spectranox-security-ai-8b")
        self.assertFalse(p["ok"])
        self.assertEqual((p["code"], p["reason"]), ("unknown_model", models.REASONS["unknown_model"]))
        self.assertIn("not in the model catalog", self.details.text())

    def test_an_empty_catalog_says_the_catalog_has_not_arrived(self):
        self.state({})
        p = models.plan("spectranox-security-ai-1_5b")
        self.assertEqual((p["code"], p["problems"]), ("no_list", [models.REASONS["no_list"]]))

    def test_a_tier_above_the_edition_limit_is_refused(self):
        mid = "spectranox-security-ai-8b"
        self.state({mid: self.entry(mid, self.content, tier="8b")}, max_tier="4b")
        p = models.plan(mid)
        self.assertFalse(p["ok"])
        self.assertTrue(any("higher edition" in x for x in p["problems"]), p["problems"])

    def test_an_edition_below_the_models_minimum_edition_is_refused(self):
        mid = "spectranox-security-ai-1_5b"
        self.state({mid: self.entry(mid, self.content, edition_min="security")}, rank=1)
        p = models.plan(mid)
        self.assertTrue(any("Security Edition or higher" in x for x in p["problems"]), p["problems"])

    def test_downloads_switched_off_by_license_or_by_the_kill_switch_are_refused(self):
        mid = "spectranox-security-ai-1_5b"
        self.state({mid: self.entry(mid, self.content)}, download=False)
        self.assertTrue(any("not included" in x for x in models.plan(mid)["problems"]))
        self.state({mid: self.entry(mid, self.content)}, kill=True)
        self.assertTrue(any("paused" in x for x in models.plan(mid)["problems"]))

    def test_too_little_disk_space_is_a_problem_unless_the_blob_is_already_in_the_store(self):
        mid = "spectranox-security-ai-1_5b"
        content = b"x" * (3 * 1024 * 1024)
        self.state({mid: self.entry(mid, content, urls=["https://m.example/a"])})
        p = models.plan(mid, hw={"storage": {"free_mb": 4}})
        self.assertFalse(p["ok"])
        self.assertEqual(p["need_mb"], 7)
        self.assertTrue(any("disk space" in x for x in p["problems"]))
        self.ollama.blobs.add(_sha(content))
        p = models.plan(mid, hw={"storage": {"free_mb": 4}})
        self.assertTrue(p["ok"], p["problems"])
        self.assertTrue(p["have_blob"])

    def test_with_the_downloads_folder_on_another_disk_each_disk_needs_room_for_one_copy(self):
        mid = "spectranox-security-ai-1_5b"
        content = b"x" * (3 * 1024 * 1024)
        self.state({mid: self.entry(mid, content, urls=["https://m.example/a"])})
        store = models.store_dir()
        free = {"stage": 100, "store": 100}
        with mock.patch.object(models, "_same_filesystem", return_value=False), \
                mock.patch.object(models, "_free_mb", side_effect=lambda path: free["store" if str(path) == store else "stage"]):
            p = models.plan(mid)
            self.assertTrue(p["ok"], p["problems"])
            self.assertEqual((p["need_mb"], p["store_need_mb"]), (4, 4))      # one copy each, not two on one disk
            free["store"] = 2
            p = models.plan(mid)
            self.assertFalse(p["ok"])
            self.assertTrue(any("system disk" in x and "4 MB is needed and 2 MB is free" in x for x in p["problems"]), p["problems"])
            self.assertFalse(any("downloads folder" in x for x in p["problems"]), p["problems"])
            free.update(stage=1, store=100)
            p = models.plan(mid)
            self.assertTrue(any("downloads folder" in x and "1 MB is free" in x for x in p["problems"]), p["problems"])

    @unittest.skipUnless(os.geteuid() == 0, "the folder rule applies to the root service")
    def test_the_root_service_refuses_a_downloads_folder_that_a_user_could_rearrange(self):
        base = tempfile.mkdtemp(prefix="spx-stage-")
        self.addCleanup(shutil.rmtree, base, True)
        good = os.path.join(base, "good")
        os.mkdir(good, 0o755)
        self.assertEqual(models._staging_problem(good), "")
        self.assertEqual(models._staging_problem(os.path.join(good, "not", "made", "yet")), "")
        owned = os.path.join(base, "owned-by-a-user")
        os.mkdir(owned, 0o755)
        os.chown(owned, 1000, 1000)
        self.assertIn("can be changed by other users", models._staging_problem(owned))
        self.assertIn("can be changed by other users", models._staging_problem(os.path.join(owned, "inside")))
        loose = os.path.join(base, "writable-by-all")
        os.mkdir(loose)
        os.chmod(loose, 0o777)
        self.assertIn("can be changed by other users", models._staging_problem(loose))
        os.chmod(loose, 0o1777)                                   # a sticky folder, like /tmp, is fine
        self.assertEqual(models._staging_problem(os.path.join(loose, "mine")), "")
        link = os.path.join(base, "link")
        os.symlink("/etc", link)
        self.assertIn("is a link", models._staging_problem(link))
        self.assertIn("is a link", models._staging_problem(os.path.join(link, "under-the-link")))
        afile = os.path.join(base, "file")
        open(afile, "w").close()
        self.assertIn("is not a folder", models._staging_problem(os.path.join(afile, "x")))

    @unittest.skipUnless(os.geteuid() == 0, "the folder rule applies to the root service")
    def test_plan_and_download_name_the_folder_problem_and_write_nothing_there(self):
        mid = "spectranox-security-ai-1_5b"
        content = b"y" * 4096
        srv = mirror(content, f"{mid}-q8_0.gguf")
        self.addCleanup(_stop, srv)
        self.state({mid: self.entry(mid, content, urls=[self.url(srv)])})
        base = tempfile.mkdtemp(prefix="spx-stage-")
        self.addCleanup(shutil.rmtree, base, True)
        owned = os.path.join(base, "user")
        os.mkdir(owned)
        os.chown(owned, 1000, 1000)
        target = os.path.join(owned, "downloads")
        with mock.patch.dict(os.environ, {"SPECTRANOX_MODELS_STAGING": target}):
            p = models.plan(mid)
            self.assertFalse(p["ok"])
            # The folder's path and the command that makes a good one are for root; the person
            # is told that the folder cannot be used and what to do.
            self.assertEqual((p["codes"], p["problems"]), (["folder"], [models.REASONS["folder"]]))
            self.assertNotIn(base, json.dumps(p["problems"]))
            self.assertIn("can be changed by other users", self.details.text())
            self.assertIn(owned, self.details.text())
            r = models.download(mid)
            self.assertFalse(r["ok"])
            self.assertEqual((r["code"], r["reason"]), ("folder", models.REASONS["folder"]))
            self.assertNotIn(base, json.dumps(r))
        self.assertFalse(os.path.exists(target))
        self.assertEqual(srv.log, [])                              # no request was sent to the mirror

    def test_a_gated_model_without_a_cloud_link_says_to_connect_it_under_settings_license(self):
        mid = "spectranox-security-ai-24b"
        self.state({mid: self.entry(mid, self.content, tier="1.5b", gated=True)})
        p = models.plan(mid)
        self.assertFalse(p["ok"])
        self.assertEqual(p["codes"], ["needs_link"])
        self.assertEqual(p["problems"],
                         ["This model is downloaded with your license. Connect it under Settings > License."])

    def test_a_gated_model_gets_its_addresses_from_the_gateway_with_the_cloud_bearer(self):
        mid = "spectranox-security-ai-24b"
        gw = _start(GatewayHandler, calls=[], answer=(200, {"urls": ["https://dl.example/x.gguf",
                                                                     "http://public.example/y"]}))
        self.addCleanup(_stop, gw)
        e = self.entry(mid, self.content, gated=True, urls=["https://public.example/not-used"])
        self.state({mid: e}, config={"endpoints": {"cloud": [gw.base]}})
        hub.write_json(hub.SECRETS_PATH, {"spectranox": {"cloud_token": "a" * 64, "key_hash": "b" * 32}}, 0o600)
        p = models.plan(mid)
        self.assertTrue(p["ok"], p["problems"])
        self.assertEqual(p["urls"], ["https://dl.example/x.gguf"])
        call = gw.calls[0]
        self.assertEqual(call["path"], "/v1/downloads")
        self.assertEqual(call["body"], {"artifact": hub.artifact_id("model", mid, "1.2.0", e["files"][0]["name"])})
        self.assertEqual(call["headers"]["Authorization"], f"Bearer spx1.{'b' * 32}.{'a' * 64}")
        self.assertEqual(call["headers"]["X-Spectranox-Machine"], "machine-test-1")
        self.assertEqual(call["headers"]["X-Spectranox-Version"], "1.0.0")

    def test_a_gateway_that_refuses_the_license_points_to_settings_license(self):
        mid = "spectranox-security-ai-24b"
        gw = _start(GatewayHandler, calls=[],
                    answer=(401, {"error": {"code": "license_inactive", "message": "license is suspended"}}))
        self.addCleanup(_stop, gw)
        self.state({mid: self.entry(mid, self.content, gated=True)}, config={"endpoints": {"cloud": [gw.base]}})
        hub.write_json(hub.SECRETS_PATH, {"spectranox": {"cloud_token": "a" * 64, "key_hash": "b" * 32}}, 0o600)
        p = models.plan(mid)
        self.assertFalse(p["ok"])
        self.assertEqual((p["codes"], p["problems"]), (["cloud_refused"], [models.REASONS["cloud_refused"]]))
        self.assertIn("Settings > License", p["problems"][0])
        # What the server said, its address and the status are for root only.
        said = json.dumps(p)
        for piece in ("license_inactive", "license is suspended", "401", gw.base):
            self.assertNotIn(piece, said)
        self.assertIn("HTTP 401 (license_inactive, license is suspended)", self.details.text())


# --------------------------------------------------------------------------- #
# download()
# --------------------------------------------------------------------------- #

class DownloadTests(Base):

    def test_a_good_mirror_gives_a_verified_file_in_a_0755_staging_folder(self):
        srv = self.one()
        r = models.download("spectranox-security-ai-1_5b")
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(r["path"], self.staged())
        self.assertEqual(r["mirror"], self.url(srv))
        with open(r["path"], "rb") as fh:
            self.assertEqual(fh.read(), self.content)
        self.assertFalse(os.path.exists(self.staged() + ".part"))
        self.assertEqual(os.stat(self.staging).st_mode & 0o777, 0o755)

    def test_a_chunked_answer_is_decoded(self):
        self.one(mode="chunked")
        r = models.download("spectranox-security-ai-1_5b")
        self.assertTrue(r["ok"], r["reason"])

    def test_the_next_mirror_is_used_when_the_first_fails(self):
        mid = "spectranox-security-ai-1_5b"
        good = mirror(self.content, f"{mid}-q8_0.gguf")
        self.addCleanup(_stop, good)
        self.state({mid: self.entry(mid, self.content, urls=[good.base + "/missing", self.url(good)])})
        r = models.download(mid)
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(r["mirror"], self.url(good))

    def test_an_unreachable_https_link_falls_back_to_the_catalog_mirror(self):
        mid = "spectranox-security-ai-1_5b"
        good = mirror(self.content, f"{mid}-q8_0.gguf")
        self.addCleanup(_stop, good)
        e = self.entry(mid, self.content, urls=[self.url(good)])
        aid = hub.artifact_id("model", mid, "1.2.0", e["files"][0]["name"])
        self.state({mid: e}, links={aid: ["https://127.0.0.1:1/never.gguf"]})
        r = models.download(mid)
        self.assertTrue(r["ok"], r["reason"])

    def test_a_truncated_download_is_resumed_from_the_next_mirror_with_range(self):
        mid = "spectranox-security-ai-1_5b"
        name = f"{mid}-q8_0.gguf"
        cut = mirror(self.content, name, "truncate", truncate_at=100000)
        good = mirror(self.content, name)
        self.addCleanup(_stop, cut)
        self.addCleanup(_stop, good)
        self.state({mid: self.entry(mid, self.content, urls=[self.url(cut), self.url(good)])})
        r = models.download(mid)
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(good.log[0]["range"], "bytes=100000-")
        with open(r["path"], "rb") as fh:
            self.assertEqual(_sha(fh.read()), _sha(self.content))

    def test_a_server_that_ignores_range_makes_the_download_start_over(self):
        srv = self.one(mode="ignore_range")
        os.makedirs(self.staging)
        with open(self.staged() + ".part", "wb") as fh:
            fh.write(b"garbage that must be thrown away" * 100)
        r = models.download("spectranox-security-ai-1_5b")
        self.assertTrue(r["ok"], r["reason"])
        self.assertIsNotNone(srv.log[0]["range"])
        with open(r["path"], "rb") as fh:
            self.assertEqual(fh.read(), self.content)

    def test_a_416_answer_restarts_the_download_from_zero(self):
        srv = self.one(mode="range416")
        os.makedirs(self.staging)
        with open(self.staged() + ".part", "wb") as fh:
            fh.write(self.content[:5000])
        r = models.download("spectranox-security-ai-1_5b")
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual([x["range"] for x in srv.log], ["bytes=5000-", None])

    def test_a_server_that_sends_more_than_the_size_fails_that_mirror_and_leaves_no_part(self):
        for mode in ("overlong", "overlong_cl"):
            with self.subTest(mode=mode):
                self.one(mode=mode)
                self.details.clear()
                r = models.download("spectranox-security-ai-1_5b")
                self.assertFalse(r["ok"])
                self.assertEqual((r["code"], r["reason"]), ("server_problem", models.REASONS["server_problem"]))
                why = self.details.text()
                self.assertTrue("more than the signed size" in why or "announced" in why, why)
                self.assertFalse(os.path.exists(self.staged() + ".part"))
                self.assertFalse(os.path.exists(self.staged()))
                if mode == "overlong":
                    self.assertIn("more than the signed size", why)

    def test_a_corrupt_mirror_fails_on_the_hash_and_the_part_file_is_deleted(self):
        self.one(mode="corrupt")
        r = models.download("spectranox-security-ai-1_5b")
        self.assertFalse(r["ok"])
        self.assertEqual((r["code"], r["reason"]), ("damaged", models.REASONS["damaged"]))
        self.assertIn("does not match the signed sha256", self.details.text())
        self.assertFalse(os.path.exists(self.staged() + ".part"))

    def test_after_a_corrupt_mirror_the_next_mirror_downloads_the_whole_file_again(self):
        mid = "spectranox-security-ai-1_5b"
        name = f"{mid}-q8_0.gguf"
        bad = mirror(self.content, name, "corrupt")
        good = mirror(self.content, name)
        self.addCleanup(_stop, bad)
        self.addCleanup(_stop, good)
        self.state({mid: self.entry(mid, self.content, urls=[self.url(bad), self.url(good)])})
        r = models.download(mid)
        self.assertTrue(r["ok"], r["reason"])
        self.assertIsNone(good.log[0]["range"])

    def test_a_resume_that_ends_in_a_hash_mismatch_retries_the_same_mirror_from_zero(self):
        srv = self.one()
        os.makedirs(self.staging)
        with open(self.staged() + ".part", "wb") as fh:
            fh.write(b"\0" * 1000)              # wrong bytes left by some earlier mirror
        r = models.download("spectranox-security-ai-1_5b")
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual([x["range"] for x in srv.log], ["bytes=1000-", None])

    def test_a_redirect_to_plain_http_is_refused(self):
        mid = "spectranox-security-ai-1_5b"
        target = mirror(self.content, f"{mid}-q8_0.gguf")
        hop = mirror(self.content, "x", "redirect", redirect=self.url(target))
        self.addCleanup(_stop, target)
        self.addCleanup(_stop, hop)
        self.state({mid: self.entry(mid, self.content, urls=[hop.base + "/x"])})
        r = models.download(mid)
        self.assertFalse(r["ok"])
        self.assertEqual(r["code"], "server_problem")
        assert_answer_plain(r)
        self.assertNotIn("127.0.0.1", json.dumps(r["reason"]))
        self.assertIn("refused a redirect", self.details.text())
        self.assertEqual(target.log, [])

    def test_a_stalled_mirror_is_given_up_after_the_idle_timeout(self):
        mid = "spectranox-security-ai-1_5b"
        name = f"{mid}-q8_0.gguf"
        stall = mirror(self.content, name, "stall", delay=5)
        good = mirror(self.content, name)
        self.addCleanup(_stop, stall)
        self.addCleanup(_stop, good)
        self.state({mid: self.entry(mid, self.content, urls=[self.url(stall), self.url(good)])})
        with mock.patch.object(models, "IDLE_TIMEOUT", 0.6):
            t0 = time.monotonic()
            r = models.download(mid)
        self.assertTrue(r["ok"], r["reason"])
        self.assertLess(time.monotonic() - t0, 4)

    def test_progress_is_reported_at_most_four_times_a_second_and_ends_at_the_total(self):
        self.one(mode="slow", chunk=8192, delay=0.02)
        calls = []
        r = models.download("spectranox-security-ai-1_5b",
                            progress=lambda d, t, s: calls.append((time.monotonic(), d, t, s)))
        self.assertTrue(r["ok"], r["reason"])
        self.assertGreaterEqual(len(calls), 3)
        gaps = [b[0] - a[0] for a, b in zip(calls, calls[1:])]
        self.assertTrue(all(g >= 0.24 for g in gaps), gaps)
        self.assertEqual(calls[-1][1], len(self.content))
        self.assertEqual(calls[-1][2], len(self.content))
        self.assertTrue(any(c[3] > 0 for c in calls))

    def test_cancel_is_honoured_within_about_a_second_and_keeps_the_part_for_resume(self):
        big = os.urandom(3 * 1024 * 1024)
        self.one(mode="slow", content=big, chunk=8192, delay=0.05)
        ev = threading.Event()
        box = {}
        t = threading.Thread(target=lambda: box.update(models.download("spectranox-security-ai-1_5b", cancel=ev)))
        t.start()
        time.sleep(0.8)
        ev.set()
        t0 = time.monotonic()
        t.join(5)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 1.5)
        self.assertEqual((box["code"], box["reason"]), ("cancelled", models.REASONS["cancelled"]))
        self.assertTrue(os.path.exists(self.staged() + ".part"))

    def test_a_complete_correct_part_file_is_used_without_contacting_a_mirror(self):
        srv = self.one()
        os.makedirs(self.staging)
        with open(self.staged() + ".part", "wb") as fh:
            fh.write(self.content)
        r = models.download("spectranox-security-ai-1_5b")
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(srv.log, [])

    def test_a_staging_folder_from_the_settings_is_used_when_no_override_is_set(self):
        with mock.patch.dict(os.environ, {"SPECTRANOX_MODELS_STAGING": ""}):
            self.assertEqual(str(models.staging_dir({"models_dir": "/data/models"})), "/data/models")
            self.assertEqual(str(models.staging_dir({})), "/var/lib/ollama/.ollama/spectranox-staging")
        self.assertEqual(str(models.staging_dir()), self.staging)

    def test_the_ollama_address_defaults_to_loopback(self):
        with mock.patch.dict(os.environ, {"SPECTRANOX_OLLAMA_URL": ""}):
            self.assertEqual(models.ollama_url(), "http://127.0.0.1:11434")


# --------------------------------------------------------------------------- #
# install(), installed(), remove(), updates()
# --------------------------------------------------------------------------- #

class InstallTests(Base):
    MID = "spectranox-security-ai-1_5b"

    def downloaded(self):
        self.one()
        r = models.download(self.MID)
        self.assertTrue(r["ok"], r["reason"])
        return r["path"]

    def test_install_uploads_the_blob_creates_the_model_and_records_it(self):
        path = self.downloaded()
        calls = []
        r = models.install(self.MID, path, progress=lambda d, t, s: calls.append(d))
        self.assertTrue(r["ok"], r["reason"])
        sha = _sha(self.content)
        up = self.ollama.uploads[0]
        self.assertEqual(up["content_length"], str(len(self.content)))
        self.assertEqual(up["content_type"], "application/octet-stream")
        self.assertIsNone(up["transfer_encoding"])
        self.assertEqual(self.ollama.creates[0], {
            "model": "spectranox-security-ai:1.5b-v1.2.0",
            "files": {f"{self.MID}-q8_0.gguf": f"sha256:{sha}"},
            "system": "You are Spectranox Security AI.",
            "parameters": {"temperature": 0.35, "top_p": 0.9, "stop": ["<|im_end|>"], "num_ctx": 6144},
            "stream": False})
        self.assertIn("spectranox-security-ai:latest", self.ollama.models)
        rec = hub.read_json(os.path.join(hub.MODELS_STATE_DIR, "installed.json"))[self.MID]
        self.assertEqual((rec["version"], rec["ollama_name"], rec["tier"], rec["sha256"], rec["size"]),
                         ("1.2.0", "spectranox-security-ai:1.5b-v1.2.0", "1.5b", sha, len(self.content)))
        self.assertTrue(rec["installed"])
        self.assertFalse(os.path.exists(path))
        self.assertEqual(calls[-1], len(self.content))
        self.assertEqual(self.events[-1][0], "model_installed")
        self.assertEqual(self.events[-1][1]["model_id"], self.MID)

    def test_a_template_is_sent_only_when_the_catalog_gives_one(self):
        content = self.content
        srv = mirror(content, f"{self.MID}-q8_0.gguf")
        self.addCleanup(_stop, srv)
        self.state({self.MID: self.entry(self.MID, content, urls=[self.url(srv)], template="{{ .Prompt }}")})
        path = models.download(self.MID)["path"]
        self.assertTrue(models.install(self.MID, path)["ok"])
        self.assertEqual(self.ollama.creates[0]["template"], "{{ .Prompt }}")

    def test_the_old_latest_is_kept_as_previous_only_when_previous_does_not_exist(self):
        path = self.downloaded()
        self.ollama.models["spectranox-security-ai:latest"] = "old-digest"
        r = models.install(self.MID, path)
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.copies[0], ("spectranox-security-ai:latest", "spectranox-security-ai:previous"))
        self.assertEqual(self.ollama.models["spectranox-security-ai:previous"], "old-digest")
        self.assertEqual(self.ollama.copies[1], ("spectranox-security-ai:1.5b-v1.2.0", "spectranox-security-ai:latest"))
        self.ollama.copies.clear()
        self.ollama.models["spectranox-security-ai:latest"] = "newer-digest"
        r = models.install(self.MID, "")
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.copies, [("spectranox-security-ai:1.5b-v1.2.0", "spectranox-security-ai:latest")])
        self.assertEqual(self.ollama.models["spectranox-security-ai:previous"], "old-digest")

    def test_the_record_says_which_installed_model_is_the_default(self):
        path = self.downloaded()
        installed_path = os.path.join(hub.MODELS_STATE_DIR, "installed.json")
        hub.write_json(installed_path, {"older": {"version": "1.0.0", "ollama_name": "spectranox-security-ai:4b-v1.0.0",
                                                  "tier": "4b", "default": True}})
        self.ollama.models["spectranox-security-ai:4b-v1.0.0"] = "other-digest"
        self.assertTrue(models.install(self.MID, path)["ok"])
        data = hub.read_json(installed_path)
        self.assertIs(data[self.MID]["default"], True)           # alias_latest: it is the default now
        self.assertIs(data["older"]["default"], False)
        # Removing the default hands the default back to the other installed model, and says so.
        hub.write_json(hub.AI_SETTINGS_PATH, {"mode": "offline", "offline": {"source": "auto", "tier": "4b", "model": ""}})
        self.assertTrue(models.remove(self.MID)["ok"])
        self.assertIs(hub.read_json(installed_path)["older"]["default"], True)

    def test_no_alias_is_touched_when_alias_latest_is_false(self):
        srv = mirror(self.content, f"{self.MID}-q8_0.gguf")
        self.addCleanup(_stop, srv)
        self.state({self.MID: self.entry(self.MID, self.content, urls=[self.url(srv)], alias_latest=False)})
        r = models.install(self.MID, models.download(self.MID)["path"])
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.copies, [])

    def test_the_upload_is_skipped_when_the_blob_is_already_in_the_store(self):
        self.one()
        self.ollama.blobs.add(_sha(self.content))
        r = models.install(self.MID, "")
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.uploads, [])

    def test_a_create_failure_names_the_stage_and_keeps_a_file_whose_hash_matched(self):
        path = self.downloaded()
        self.ollama.fail_create = True
        r = models.install(self.MID, path)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "create")
        self.assertEqual((r["code"], r["reason"]), ("install", models.REASONS["install"]))
        self.assertIn("step create: the AI engine could not create", self.details.text())
        self.assertTrue(os.path.exists(path))
        self.assertEqual(self.events[-1][0], "model_failed")
        self.assertEqual(self.events[-1][1]["stage"], "create")

    def test_a_staged_file_with_the_wrong_hash_is_refused_at_the_blob_stage_and_deleted(self):
        self.one()
        os.makedirs(self.staging)
        path = self.staged()
        with open(path, "wb") as fh:
            fh.write(b"\1" * len(self.content))
        r = models.install(self.MID, path)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "blob")
        self.assertFalse(os.path.exists(path))
        self.assertEqual(self.ollama.creates, [])

    def test_an_engine_that_does_not_answer_fails_at_the_blob_stage(self):
        path = self.downloaded()
        with mock.patch.dict(os.environ, {"SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:1"}):
            r = models.install(self.MID, path)
        self.assertFalse(r["ok"])
        self.assertEqual(r["stage"], "blob")
        self.assertEqual((r["code"], r["reason"]), ("install", models.REASONS["install"]))
        assert_answer_plain(r)
        self.assertNotIn("127.0.0.1", json.dumps(r))             # the engine's address is not in the answer
        self.assertIn("is not answering at http://127.0.0.1:1", self.details.text())
        self.assertTrue(os.path.exists(path))

    def test_no_event_is_queued_when_not_running_as_root(self):
        path = self.downloaded()
        with mock.patch.object(models, "_is_root", lambda: False):
            self.assertTrue(models.install(self.MID, path)["ok"])
        self.assertEqual(self.events, [])

    def test_a_failing_event_queue_never_breaks_the_install(self):
        path = self.downloaded()

        def boom(*a, **k):
            raise RuntimeError("outbox is broken")

        with mock.patch.object(guard, "report_event", boom):
            self.assertTrue(models.install(self.MID, path)["ok"])

    def test_installed_drops_entries_whose_tag_is_gone_but_keeps_the_file_when_ollama_is_down(self):
        hub.write_json(os.path.join(hub.MODELS_STATE_DIR, "installed.json"), {
            "a-model": {"version": "1.0.0", "ollama_name": "spectranox-security-ai:a"},
            "b-model": {"version": "1.0.0", "ollama_name": "spectranox-security-ai:b"}})
        self.ollama.models["spectranox-security-ai:a"] = "d"
        self.assertEqual(list(models.installed()), ["a-model"])
        with mock.patch.dict(os.environ, {"SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:1"}):
            self.assertEqual(sorted(models.installed()), ["a-model", "b-model"])

    def test_remove_refuses_the_model_the_settings_use_and_removes_others(self):
        path = self.downloaded()
        self.assertTrue(models.install(self.MID, path)["ok"])
        hub.write_json(hub.AI_SETTINGS_PATH, {"mode": "offline", "offline": {"source": "auto", "tier": "1.5b",
                                                                             "model": ""}})
        r = models.remove(self.MID)
        self.assertFalse(r["ok"])
        self.assertEqual((r["code"], r["reason"]), ("in_use", models.REASONS["in_use"]))
        self.assertIn("Settings > AI", r["reason"])
        hub.write_json(hub.AI_SETTINGS_PATH, {"mode": "offline", "offline": {
            "source": "auto", "tier": "auto", "model": "spectranox-security-ai:1.5b-v1.2.0"}})
        self.assertFalse(models.remove(self.MID)["ok"])
        hub.write_json(hub.AI_SETTINGS_PATH, {"mode": "offline", "offline": {"source": "auto", "tier": "4b",
                                                                             "model": ""}})
        # The settings no longer use it, but the default tag is still an alias of it and nothing
        # else is installed: removing it now would leave the AI without a model.
        r = models.remove(self.MID)
        self.assertFalse(r["ok"])
        self.assertEqual((r["code"], r["reason"]), ("is_default", models.REASONS["is_default"]))
        self.assertEqual(self.ollama.deletes, [])
        # With an earlier default kept as the fallback tag, that one becomes the default again.
        self.ollama.models["spectranox-security-ai:previous"] = "old-digest"
        self.ollama.copies.clear()
        r = models.remove(self.MID)
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.copies, [("spectranox-security-ai:previous", "spectranox-security-ai:latest")])
        self.assertEqual(self.ollama.models["spectranox-security-ai:latest"], "old-digest")
        self.assertEqual(self.ollama.deletes, ["spectranox-security-ai:previous", "spectranox-security-ai:1.5b-v1.2.0"])
        self.assertNotIn("spectranox-security-ai:1.5b-v1.2.0", self.ollama.models)
        self.assertNotIn(self.MID, hub.read_json(os.path.join(hub.MODELS_STATE_DIR, "installed.json")))

    def test_removing_the_default_model_makes_another_installed_model_the_default(self):
        path = self.downloaded()
        self.assertTrue(models.install(self.MID, path)["ok"])
        installed_path = os.path.join(hub.MODELS_STATE_DIR, "installed.json")
        data = hub.read_json(installed_path)
        data["other-model"] = {"version": "1.0.0", "ollama_name": "spectranox-security-ai:4b-v1.0.0", "tier": "4b"}
        hub.write_json(installed_path, data)
        self.ollama.models["spectranox-security-ai:4b-v1.0.0"] = "other-digest"
        hub.write_json(hub.AI_SETTINGS_PATH, {"mode": "offline", "offline": {"source": "auto", "tier": "4b", "model": ""}})
        self.ollama.copies.clear()
        r = models.remove(self.MID)
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.copies, [("spectranox-security-ai:4b-v1.0.0", "spectranox-security-ai:latest")])
        self.assertEqual(self.ollama.models["spectranox-security-ai:latest"], "other-digest")
        self.assertEqual(self.ollama.deletes, ["spectranox-security-ai:1.5b-v1.2.0"])

    def test_removing_a_model_that_is_only_the_fallback_tag_drops_that_tag_too(self):
        self.state({self.MID: self.entry(self.MID, self.content, alias_latest=False)})
        hub.write_json(os.path.join(hub.MODELS_STATE_DIR, "installed.json"), {
            self.MID: {"version": "1.2.0", "ollama_name": "spectranox-security-ai:1.5b-v1.2.0", "tier": "1.5b"}})
        self.ollama.models.update({"spectranox-security-ai:1.5b-v1.2.0": "mine",
                                   "spectranox-security-ai:previous": "mine",
                                   "spectranox-security-ai:latest": "someone-else"})
        hub.write_json(hub.AI_SETTINGS_PATH, {"mode": "offline", "offline": {"source": "auto", "tier": "4b", "model": ""}})
        r = models.remove(self.MID)
        self.assertTrue(r["ok"], r["reason"])
        self.assertEqual(self.ollama.deletes, ["spectranox-security-ai:previous", "spectranox-security-ai:1.5b-v1.2.0"])
        self.assertEqual(self.ollama.models, {"spectranox-security-ai:latest": "someone-else"})

    def test_updates_lists_installed_models_whose_catalog_version_is_newer(self):
        self.state({self.MID: self.entry(self.MID, self.content, version="1.3.0"),
                    "other-model": self.entry("other-model", self.content, version="1.0.0")})
        hub.write_json(os.path.join(hub.MODELS_STATE_DIR, "installed.json"), {
            self.MID: {"version": "1.2.0", "ollama_name": "spectranox-security-ai:a"},
            "other-model": {"version": "1.0.0", "ollama_name": "spectranox-security-ai:b"}})
        self.ollama.models.update({"spectranox-security-ai:a": "d", "spectranox-security-ai:b": "e"})
        ups = models.updates()
        self.assertEqual([(u["model_id"], u["installed_version"], u["version"]) for u in ups],
                         [(self.MID, "1.2.0", "1.3.0")])


# --------------------------------------------------------------------------- #
# Jobs
# --------------------------------------------------------------------------- #

class JobTests(Base):
    MID = "spectranox-security-ai-1_5b"

    def wait(self, jobs, jid, stages=("done", "failed", "cancelled"), timeout=20):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            job = jobs.get(jid)
            if job.get("stage") in stages:
                return job
            time.sleep(0.05)
        self.fail(f"job {jid} did not reach {stages}: {jobs.get(jid)}")

    def test_a_job_downloads_and_installs_a_model_and_ends_done(self):
        self.one()
        jobs = models.Jobs()
        jid = jobs.start(self.MID)
        job = self.wait(jobs, jid)
        self.assertEqual(job["stage"], "done", job)
        self.assertEqual(job["done_bytes"], len(self.content))
        self.assertEqual(job["total_bytes"], len(self.content))
        for key in ("id", "model_id", "stage", "done_bytes", "total_bytes", "speed_bps", "started", "updated",
                    "error"):
            self.assertIn(key, job)
        on_disk = hub.read_json(os.path.join(hub.MODELS_STATE_DIR, "jobs", jid + ".json"))
        self.assertEqual(on_disk["stage"], "done")
        self.assertIn("spectranox-security-ai:1.5b-v1.2.0", self.ollama.models)
        self.assertEqual([j["id"] for j in jobs.list()], [jid])

    def test_starting_the_same_model_twice_returns_the_running_job(self):
        self.one(mode="slow", chunk=8192, delay=0.02)
        jobs = models.Jobs()
        a = jobs.start(self.MID)
        self.assertEqual(jobs.start(self.MID), a)
        self.wait(jobs, a)

    def test_jobs_run_one_at_a_time(self):
        name_b = "spectranox-security-ai-2b"
        slow = mirror(self.content, f"{self.MID}-q8_0.gguf", "slow", chunk=8192, delay=0.02)
        other = mirror(self.content[:1000], f"{name_b}-q8_0.gguf")
        self.addCleanup(_stop, slow)
        self.addCleanup(_stop, other)
        self.state({self.MID: self.entry(self.MID, self.content, urls=[self.url(slow)]),
                    name_b: self.entry(name_b, self.content[:1000], tier="2b", urls=[self.url(other)])})
        jobs = models.Jobs()
        a, b = jobs.start(self.MID), jobs.start(name_b)
        seen_a_running = False
        while jobs.get(a)["stage"] not in ("done", "failed", "cancelled"):
            if jobs.get(a)["stage"] in ("downloading", "verifying", "installing"):
                seen_a_running = True
                self.assertEqual(jobs.get(b)["stage"], "queued")
            time.sleep(0.02)
        self.assertTrue(seen_a_running)
        self.assertEqual(self.wait(jobs, b)["stage"], "done")
        self.assertEqual(jobs.get(a)["stage"], "done")

    def test_cancel_during_the_download_ends_the_job_cancelled(self):
        self.one(mode="slow", content=os.urandom(2 * 1024 * 1024), chunk=8192, delay=0.05)
        jobs = models.Jobs()
        jid = jobs.start(self.MID)
        self.wait(jobs, jid, stages=("downloading",))
        time.sleep(0.4)
        self.assertTrue(jobs.cancel(jid))
        job = self.wait(jobs, jid)
        self.assertEqual(job["stage"], "cancelled")
        self.assertTrue(os.path.exists(self.staged() + ".part"))
        self.assertFalse(jobs.cancel(jid))

    def test_a_queued_job_can_be_cancelled_before_it_starts(self):
        name_b = "spectranox-security-ai-2b"
        slow = mirror(self.content, f"{self.MID}-q8_0.gguf", "slow", chunk=8192, delay=0.02)
        self.addCleanup(_stop, slow)
        self.state({self.MID: self.entry(self.MID, self.content, urls=[self.url(slow)]),
                    name_b: self.entry(name_b, self.content, tier="2b", urls=[self.url(slow)])})
        jobs = models.Jobs()
        a, b = jobs.start(self.MID), jobs.start(name_b)
        self.assertTrue(jobs.cancel(b))
        self.assertEqual(jobs.get(b)["stage"], "cancelled")
        self.assertEqual(self.wait(jobs, a)["stage"], "done")
        self.assertEqual(jobs.get(b)["stage"], "cancelled")

    def test_a_job_whose_plan_fails_ends_failed_with_the_reason(self):
        self.state({})
        jobs = models.Jobs()
        job = self.wait(jobs, jobs.start(self.MID))
        self.assertEqual(job["stage"], "failed")
        # The job file can be read by every user: a code and its fixed sentence, no step name.
        self.assertEqual((job["code"], job["error"]), ("no_list", models.REASONS["no_list"]))

    def test_a_job_left_running_by_a_gone_process_is_marked_failed_at_start_up(self):
        proc = subprocess.Popen([sys.executable, "-c", "pass"])
        proc.wait()
        folder = os.path.join(hub.MODELS_STATE_DIR, "jobs")
        stale = {"id": "0123456789abcdef", "model_id": self.MID, "stage": "downloading", "done_bytes": 5,
                 "total_bytes": 10, "speed_bps": 1, "started": "x", "updated": "x", "error": "",
                 "pid": proc.pid, "boot": models._boot_id()}
        live = dict(stale, id="fedcba9876543210", pid=os.getpid())
        hub.write_json(os.path.join(folder, stale["id"] + ".json"), stale)
        hub.write_json(os.path.join(folder, live["id"] + ".json"), live)
        jobs = models.Jobs()
        self.assertEqual(jobs.get(stale["id"])["stage"], "failed")
        self.assertEqual((jobs.get(stale["id"])["code"], jobs.get(stale["id"])["error"]),
                         ("interrupted", models.REASONS["interrupted"]))
        self.assertEqual(jobs.get(live["id"])["stage"], "downloading")
        self.assertEqual(jobs.get("../../etc/passwd"), {})

    def test_a_running_job_can_be_polled_from_another_process(self):
        self.one(mode="slow", content=os.urandom(1024 * 1024), chunk=8192, delay=0.03)
        jobs = models.Jobs()
        jid = jobs.start(self.MID)
        self.wait(jobs, jid, stages=("downloading",))
        script = ("import importlib.util, json, sys\n"
                  "spec = importlib.util.spec_from_file_location('spectranox_models', sys.argv[1])\n"
                  "m = importlib.util.module_from_spec(spec); sys.modules['spectranox_models'] = m\n"
                  "spec.loader.exec_module(m)\n"
                  "print(json.dumps(m.Jobs().get(sys.argv[2])))\n")
        env = dict(os.environ, SPECTRANOX_CONTROL_VAR=str(hub.STATE_ROOT),
                   SPECTRANOX_CONTROL_ETC=str(hub.ETC_DIR), SPECTRANOX_CONTROL_LIB=str(hub.LIB_DIR),
                   SPECTRANOX_CONTROL_RUN=str(hub.RUN_DIR),
                   SPECTRANOX_GUARD_ETC=os.path.join(self.td.name, "getc"),
                   SPECTRANOX_GUARD_VAR=os.path.join(self.td.name, "gvar"),
                   SPECTRANOX_GUARD_RUN=os.path.join(self.td.name, "grun"))
        out = subprocess.run([sys.executable, "-c", script, os.path.join(HERE, "spectranox_models.py"), jid],
                             env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        polled = json.loads(out.stdout)
        self.assertEqual(polled["id"], jid)
        self.assertIn(polled["stage"], ("downloading", "verifying", "installing", "done"))
        self.assertTrue(jobs.cancel(jid) or jobs.get(jid)["stage"] == "done")
        self.wait(jobs, jid)
        self.assertNotEqual(jobs.get(jid)["stage"], "failed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
