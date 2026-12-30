"""What the admin center's tests share: a stand-in licence database, a throwaway signing key, the
server on a loopback port, and a small HTTP client that behaves like the console's pages.

Nothing here touches the real database or any outside host.
"""
from __future__ import annotations

import http.cookies
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SECURITY = ROOT.parent
CUSTOM_OS = SECURITY.parent.parent
MOCK_PATH = CUSTOM_OS / "live-build" / "scripts" / "mock-rtdb.py"

sys.path.insert(0, str(ROOT))


def load(name: str, path: Path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


mockdb = load("spectranox_mock_rtdb", MOCK_PATH)
server_mod = load("spx_admin_center_server", ROOT / "server.py")

from acenter import accounts, layers, security            # noqa: E402
from acenter.app import App                               # noqa: E402
from acenter.backend import Backend, find_openssl         # noqa: E402
from acenter.store import Store                           # noqa: E402

OPENSSL = find_openssl()
PASSWORD = "Correct-Horse-9-Battery"
MACHINE_A = "a1b2c3d4e5f6a1b2c3d4e5f6"
MACHINE_B = "b1b2c3d4e5f6a1b2c3d4e5f6"
MACHINE_C = "c1b2c3d4e5f6a1b2c3d4e5f6"


class Client:
    """One browser: keeps the session cookie and sends the CSRF token like the pages do."""

    def __init__(self, base: str):
        self.base = base
        self.cookie = ""
        self.csrf = ""
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, method: str, path: str, body=None, headers=None, raw=False):
        hdrs = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        if self.cookie:
            hdrs["Cookie"] = self.cookie
        if self.csrf and method != "GET":
            hdrs["X-CSRF-Token"] = self.csrf
        hdrs.update(headers or {})
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
        try:
            with self.opener.open(req, timeout=30) as resp:
                status, payload, got = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as err:
            status, payload, got = err.code, err.read(), err.headers
            err.close()
        for value in got.get_all("Set-Cookie") or []:
            jar = http.cookies.SimpleCookie()
            jar.load(value)
            for name, morsel in jar.items():
                self.cookie = f"{name}={morsel.value}" if morsel.value else ""
        self.last_headers = got
        if raw:
            return status, payload
        try:
            return status, json.loads(payload.decode("utf-8")) if payload else None
        except ValueError:
            return status, payload

    def get(self, path):
        return self.call("GET", path)

    def post(self, path, body=None):
        return self.call("POST", path, body if body is not None else {})

    def put(self, path, body):
        return self.call("PUT", path, body)

    def patch(self, path, body):
        return self.call("PATCH", path, body)

    def delete(self, path):
        return self.call("DELETE", path)

    def refresh(self):
        status, body = self.get("/api/session")
        self.csrf = (body or {}).get("csrf") or ""
        return body

    def login(self, email: str, password: str = PASSWORD, secret: str | None = None):
        self.cookie, self.csrf = "", ""
        status, body = self.call("POST", "/api/login", {"email": email, "password": password})
        if status == 200 and body.get("mfa_required"):
            code = security.totp_code(secret, security.totp_counter())
            status, body = self.call("POST", "/api/login/mfa", {"code": code})
        self.refresh()
        return status, body

    def elevate(self, password: str = PASSWORD, secret: str | None = None):
        body = {"password": password}
        if secret:
            body["code"] = security.totp_code(secret, security.totp_counter() + 1)
        return self.post("/api/session/elevate", body)


class Case(unittest.TestCase):
    """A fresh database, key, server and super administrator for every test class."""

    mfa = "optional"
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        if not OPENSSL:
            raise unittest.SkipTest("openssl is needed (the vendor console signs with it)")
        cls.tmp = Path(tempfile.mkdtemp(prefix="spx-admin-center-"))
        cls.keydir = cls.tmp / "keys"
        cls.keydir.mkdir()
        subprocess.run([OPENSSL, "genpkey", "-algorithm", "ed25519", "-out", str(cls.keydir / "guard-private.pem")],
                       check=True, capture_output=True)
        subprocess.run([OPENSSL, "pkey", "-in", str(cls.keydir / "guard-private.pem"), "-pubout", "-out",
                        str(cls.keydir / "guard-public.pem")], check=True, capture_output=True)
        cls.db, cls.db_url = mockdb.start(port=0)
        cls.backend = Backend(server_mod.CONSOLE, keydir=cls.keydir, db_url=cls.db_url)
        cls.store = Store(str(cls.tmp / "data" / "admin-center.sqlite3"))
        cls.outbox = cls.tmp / "outbox"
        cls.app = App(store=cls.store, backend=cls.backend, data_dir=cls.tmp / "data", mfa=cls.mfa,
                      outbox=cls.outbox)
        handler = type("TestHandler", (server_mod.Handler,), {
            "app": cls.app,
            "settings": {"tls": False, "behind_proxy": False, "hosts": {"127.0.0.1", "localhost"}, "quiet": True,
                         "debug": True}})
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        cls.httpd.daemon_threads = True
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:%d" % cls.httpd.server_address[1]
        cls.m = cls.backend.mod
        cls.root_email = "root@spectranox.test"
        cls.root = cls.browser()
        status, body = cls.root.post("/api/setup", {"code": cls.app.setup_code, "name": "Root Admin",
                                                    "email": cls.root_email, "password": PASSWORD})
        assert status == 200, body
        cls.root.refresh()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        cls.backend.close()
        cls.store.close()
        cls.db.stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def browser(cls) -> Client:
        return Client(cls.base)

    # ---- shortcuts
    def ok(self, result, status=200):
        got, body = result
        self.assertEqual(got, status, body)
        return body

    def refused(self, result, status, code=None):
        got, body = result
        self.assertEqual(got, status, body)
        if code:
            self.assertEqual(body["error"]["code"], code, body)
        return body["error"]

    def init_config(self):
        """Publish the first signed configuration (needs a fresh password confirmation)."""
        if not self.backend.snapshot(fresh=True)["config"]:
            self.ok(self.root.elevate())
            self.ok(self.root.post("/api/settings/init"))

    def issue(self, count=1, edition="student", **extra):
        body = dict({"count": count, "edition": edition}, **extra)
        return self.ok(self.root.post("/api/licenses", body))["licenses"]

    def admin(self, role: str, name: str | None = None) -> Client:
        """A second administrator with this role, signed in, first-sign-in password already changed."""
        email = f"{role}-{int(time.time() * 1000) % 100000000}@spectranox.test"
        self.ok(self.root.elevate())
        made = self.ok(self.root.post("/api/admins", {"email": email, "name": name or role.title(), "role": role}))
        client = self.browser()
        self.ok(client.login(email, made["temporary_password"]))
        self.ok(client.post("/api/account/password", {"current": made["temporary_password"], "new": PASSWORD}))
        client.refresh()
        client.email = email
        client.admin_id = made["admin"]["id"]
        return client

    def activate(self, key_hash: str, machine: str, version="1.0.0", when="2026-12-20T10:00:00Z", presence=True):
        """What a device writes when it activates a licence and checks in."""
        m = self.m
        self.db.write(f"{m.ACTIVATIONS}/{key_hash}/{machine}",
                      {"machine": machine, "activated": when, "seen": int(time.time() * 1000),
                       "product": "Spectranox Security OS", "version": version})
        self.db.write(f"{m.ROOT}/machines/{machine}", {"key_hash": key_hash, "activated": when})
        if presence:
            self.db.write(f"{m.PRESENCE}/{key_hash}/{machine}",
                          {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "version": version,
                           "edition": "student", "mode": "offline", "tier": "4b", "live": False})
        self.backend.forget()

    def record(self, key_hash: str) -> dict:
        return self.db.read(f"{self.m.LICENSES}/{key_hash}")

    def last_code(self) -> str:
        """The newest one-time code that would have been sent to a user."""
        import re
        files = sorted(self.outbox.glob("*.json"))
        self.assertTrue(files, "no message was written")
        text = json.loads(files[-1].read_text(encoding="utf-8"))["text"]
        return re.search(r"code is (\d{6})", text).group(1)
