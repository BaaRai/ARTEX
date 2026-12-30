#!/usr/bin/env python3
"""Tests for live-build/security/spectranox-admin.py (the vendor console).

Everything runs against the in-process stand-in database (mock-rtdb.py), a
throwaway Ed25519 key in a temp key folder and a temp ledger. Signed documents
are checked with the device's own verifiers in spectranox_control.py.
"""
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ADMIN_PATH = HERE / ".." / "live-build" / "security" / "spectranox-admin.py"
MOCK_PATH = HERE / ".." / "live-build" / "scripts" / "mock-rtdb.py"
NEWLIC_PATH = HERE / ".." / "live-build" / "security" / "new-license.py"
GUARD_JSON = HERE / ".." / "live-build" / "security" / "guard.json"
RULES_PATH = HERE / ".." / "live-build" / "security" / "firebase-rules.json"


def load(name, path):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


hub = load("spectranox_control", HERE / "spectranox_control.py")
admin = load("spectranox_admin_under_test", ADMIN_PATH)
mockdb = load("spectranox_mock_rtdb", MOCK_PATH)
newlic = load("spectranox_new_license_under_test", NEWLIC_PATH)
OPENSSL = shutil.which("openssl")


def openssl(*argv, data=None) -> bytes:
    proc = subprocess.run([OPENSSL, *argv], input=data, capture_output=True, check=True)
    return proc.stdout


def sign_file(priv, data: bytes) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        msg, sig = os.path.join(td, "m"), os.path.join(td, "s")
        Path(msg).write_bytes(data)
        openssl("pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", msg, "-out", sig)
        return Path(sig).read_bytes()


@unittest.skipUnless(OPENSSL, "openssl is required")
class AdminCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._keys = tempfile.TemporaryDirectory()
        k = Path(cls._keys.name)
        cls.priv = k / "guard-private.pem"
        cls.pub = k / "guard-public.pem"
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(cls.priv))
        openssl("pkey", "-in", str(cls.priv), "-pubout", "-out", str(cls.pub))
        der = openssl("pkey", "-in", str(cls.priv), "-pubout", "-outform", "DER")
        cls.fingerprint = hashlib.sha256(der).hexdigest()
        cls.other_priv = k / "other-private.pem"
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(cls.other_priv))

    @classmethod
    def tearDownClass(cls):
        cls._keys.cleanup()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.keydir = self.tmp / "keys"
        self.keydir.mkdir()
        shutil.copy(self.priv, self.keydir / "guard-private.pem")
        self.ledger_path = self.keydir / "licenses.json"
        self.server, self.url = mockdb.start(port=0)
        self.addCleanup(self.server.stop)
        etc = self.tmp / "etc"
        etc.mkdir()
        for name, value in (("ETC_DIR", hub._SPath(str(etc))),
                            ("BAKED_CONFIG_PATH", hub._SPath(str(self.tmp / "no-control.json"))),
                            ("REVS_PATH", hub._SPath(str(self.tmp / "revs.json")))):
            p = mock.patch.object(hub, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(hub.guard, "PUBLIC_KEY_PATH", Path(self.pub))
        p.start()
        self.addCleanup(p.stop)

    # ---- helpers
    def run_admin(self, *argv, db=None, extra=()):
        args = ["--keydir", str(self.keydir), "--db", db or self.url, *extra, *argv]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = admin.main(args)
        return code, out.getvalue(), err.getvalue()

    def ok(self, *argv, **kw):
        code, out, err = self.run_admin(*argv, **kw)
        self.assertEqual(code, 0, f"{argv} failed: {err}\n{out}")
        return out

    def refused(self, *argv, **kw):
        code, out, err = self.run_admin(*argv, **kw)
        self.assertEqual(code, 1, f"{argv} was not refused:\n{out}")
        self.assertTrue(err.startswith("error: "), err)
        return err

    def read(self, path):
        return self.server.read(path)

    def verify(self, kind, env):
        body, why = hub.verify_envelope(kind, env, enforce_rev=True, remember=False)
        self.assertIsNotNone(body, why)
        return body

    def ledger(self):
        return json.loads(self.ledger_path.read_text(encoding="utf-8"))

    def new_license(self, *extra):
        out = self.ok("license", "new", "--edition", "student", *extra)
        keys = re.findall(r"^([A-Z2-9]{5}(?:-[A-Z2-9]{5}){4})\s+([0-9a-f]{32})$", out, re.M)
        self.assertTrue(keys, out)
        return keys[0]


class InitAndConfigTests(AdminCase):
    def test_init_publishes_a_signed_config_an_empty_catalog_and_the_rev_map(self):
        out = self.ok("init")
        self.assertIn(f"sha256:{self.fingerprint}", out)
        env = self.read("spectranox/public/config")
        self.assertIsInstance(env["payload"], str)
        self.assertEqual(env["kid"], self.fingerprint[:16])
        body = self.verify("config", env)
        self.assertEqual(body["rev"], 1)
        self.assertRegex(body["issued"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        g = json.loads(GUARD_JSON.read_text(encoding="utf-8"))
        eps = body["endpoints"]
        self.assertEqual(eps["cloud"], [])
        self.assertEqual(eps["cloud_keys"], [])
        for name in ("buy_url", "upgrade_url", "credits_url"):
            self.assertEqual(eps[name], g["license_url"])
        self.assertEqual(eps["account_url"], g["site_url"])
        for name in ("support_url", "docs_url", "privacy_url"):
            self.assertEqual(eps[name], g[name])
        self.assertEqual(body["trusted_link_hosts"], ["spectranox.in"])
        cat = self.verify("catalog", self.read("spectranox/public/catalog"))
        self.assertEqual(cat.get("models", {}), {})
        rev = self.read("spectranox/public/rev")
        self.assertEqual(rev["config"], 1)
        self.assertEqual(rev["catalog"], 1)
        for k in ("releases", "notices", "policy", "links"):
            self.assertEqual(rev[k], 0)

    def test_init_twice_is_refused_without_force_and_force_bumps_the_rev(self):
        self.ok("init")
        self.refused("init")
        self.ok("init", "--force")
        self.assertEqual(self.verify("config", self.read("spectranox/public/config"))["rev"], 2)

    def test_signing_is_refused_when_the_private_key_is_missing_and_no_key_is_created(self):
        (self.keydir / "guard-private.pem").unlink()
        err = self.refused("init")
        self.assertIn("never creates", err)
        self.assertFalse((self.keydir / "guard-private.pem").exists())
        self.assertIsNone(self.read("spectranox"))

    def test_config_set_signs_a_new_rev_with_nested_keys(self):
        self.ok("init")
        self.ok("config", "set", "realtime=poll", "kill.cloud=true", "banner.text=Maintenance tonight")
        body = self.verify("config", self.read("spectranox/public/config"))
        self.assertEqual(body["rev"], 2)
        self.assertEqual(body["realtime"], "poll")
        self.assertIs(body["kill"]["cloud"], True)
        self.assertEqual(body["banner"]["text"], "Maintenance tonight")
        self.assertEqual(self.read("spectranox/public/rev/config"), 2)

    def test_config_set_refuses_the_signing_fields_and_bad_values(self):
        self.ok("init")
        self.refused("config", "set", "kind=catalog")
        self.refused("config", "set", "rev=99")
        self.refused("config", "set", "realtime=sometimes")
        self.assertEqual(self.verify("config", self.read("spectranox/public/config"))["rev"], 1)

    def test_config_publish_signs_a_body_from_a_file(self):
        self.ok("init")
        f = self.tmp / "cfg.json"
        f.write_text(json.dumps({"kind": "x", "rev": 50, "diagnostics": "full", "min_version": "1.0.0"}))
        self.ok("config", "publish", str(f))
        body = self.verify("config", self.read("spectranox/public/config"))
        self.assertEqual((body["kind"], body["rev"], body["diagnostics"]), ("config", 2, "full"))
        out = self.ok("config", "show")
        self.assertIn("signature: valid", out)
        self.assertIn('"diagnostics": "full"', out)

    def test_endpoints_set_and_cloud_are_stored_in_the_signed_config(self):
        self.ok("init")
        self.ok("endpoints", "set", "buy_url=https://shop.example.com/buy")
        gw_priv = self.tmp / "gw.pem"
        gw_pub = self.tmp / "gw-pub.pem"
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(gw_priv))
        openssl("pkey", "-in", str(gw_priv), "-pubout", "-out", str(gw_pub))
        self.ok("endpoints", "cloud", "https://gw.example.com/v1", "--key", str(gw_pub))
        body = self.verify("config", self.read("spectranox/public/config"))
        self.assertEqual(body["rev"], 3)
        self.assertEqual(body["endpoints"]["buy_url"], "https://shop.example.com/buy")
        self.assertIn("shop.example.com", body["trusted_link_hosts"])
        self.assertEqual(body["endpoints"]["cloud"], ["https://gw.example.com/v1"])
        self.assertEqual(body["endpoints"]["cloud_keys"], [gw_pub.read_text()])

    def test_endpoints_refuse_plain_http_and_private_keys(self):
        self.ok("init")
        self.refused("endpoints", "set", "buy_url=http://shop.example.com/buy")
        self.refused("endpoints", "set", "nowhere_url=https://x.example.com")
        self.refused("endpoints", "cloud", "https://gw.example.com/v1", "--key", str(self.priv))
        self.assertEqual(self.verify("config", self.read("spectranox/public/config"))["rev"], 1)


class CatalogAndReleaseTests(AdminCase):
    def make_gguf(self, size=5000):
        f = self.tmp / "spectranox-security-ai-1.5b-q8_0.gguf"
        f.write_bytes(b"GGUF" + os.urandom(size - 4))
        return f

    def test_catalog_add_hashes_the_file_and_signs_a_statement_the_device_accepts(self):
        self.ok("init")
        gguf = self.make_gguf()
        sysf = self.tmp / "system.txt"
        sysf.write_text("You are Spectranox Security AI.", encoding="utf-8")
        out = self.ok("catalog", "add", "spectranox-security-ai-1_5b", "--tier", "1.5b", "--version", "1.2.0",
                      "--gguf", str(gguf), "--ollama-name", "spectranox-security-ai:1.5b-v1.2.0",
                      "--system-file", str(sysf), "--param", "temperature=0.35", "stop=[\"<|im_end|>\"]",
                      "--url", "https://dl.example.com/a.gguf", "--alias-latest", "--context", "8192")
        self.assertIn("model--spectranox-security-ai-1_5b--1_2_0--spectranox-security-ai-1_5b-q8_0_gguf", out)
        body = self.verify("catalog", self.read("spectranox/public/catalog"))
        self.assertEqual(body["rev"], 2)
        m = body["models"]["spectranox-security-ai-1_5b"]
        f = m["files"][0]
        self.assertEqual(f["size"], 5000)
        self.assertEqual(f["sha256"], hashlib.sha256(gguf.read_bytes()).hexdigest())
        self.assertEqual(f["role"], "weights")
        self.assertEqual(f["urls"], ["https://dl.example.com/a.gguf"])
        ok, why = hub.verify_model_file("spectranox-security-ai-1_5b", "1.2.0", f["size"], f["sha256"], f["sig"])
        self.assertTrue(ok, why)
        ok, _ = hub.verify_model_file("spectranox-security-ai-1_5b", "1.3.0", f["size"], f["sha256"], f["sig"])
        self.assertFalse(ok)
        self.assertEqual((m["tier"], m["context"], m["alias_latest"]), ("1.5b", 8192, True))
        self.assertEqual(m["parameters"], {"temperature": 0.35, "stop": ["<|im_end|>"]})
        self.assertEqual(m["system"], "You are Spectranox Security AI.")
        self.assertEqual(m["requirements"]["vram_mb"], 2900)

    def test_catalog_remove_and_publish_bump_the_rev_and_show_prints_it(self):
        self.ok("init")
        gguf = self.make_gguf()
        self.ok("catalog", "add", "m-one", "--tier", "2b", "--version", "1", "--gguf", str(gguf),
                "--ollama-name", "m:1")
        self.ok("catalog", "publish")
        self.assertIn("m-one", self.ok("catalog", "show"))
        self.ok("catalog", "remove", "m-one")
        body = self.verify("catalog", self.read("spectranox/public/catalog"))
        self.assertEqual(body["rev"], 4)
        self.assertNotIn("m-one", body.get("models", {}))
        self.assertEqual(self.read("spectranox/public/rev/catalog"), 4)

    def test_catalog_add_refuses_bad_ids_tiers_and_urls(self):
        self.ok("init")
        gguf = self.make_gguf()
        base = ["--version", "1", "--gguf", str(gguf), "--ollama-name", "m:1"]
        self.refused("catalog", "add", "Bad.Id", "--tier", "2b", *base)
        self.refused("catalog", "add", "good-id", "--tier", "3b", *base)
        self.refused("catalog", "add", "good-id", "--tier", "2b", *base, "--url", "http://x.example.com/f")
        self.refused("catalog", "add", "good-id", "--tier", "2b", *base, "--url", "http://8.8.8.8/f")
        self.refused("links", "set", "model/lan-id/1.0.0/f", "http://192.168.1.20:8080/f")   # links stay https
        self.assertEqual(self.verify("catalog", self.read("spectranox/public/catalog"))["rev"], 1)
        # A mirror on the local network may be plain http: the device checks the file's signature
        # and applies the same rule. Anywhere else http is refused (above).
        self.ok("catalog", "add", "lan-id", "--tier", "2b", *base, "--url", "http://192.168.1.20:8080/f",
                "http://127.0.0.1:8080/f")
        body = self.verify("catalog", self.read("spectranox/public/catalog"))
        self.assertEqual(body["rev"], 2)
        self.assertEqual(body["models"]["lan-id"]["files"][0]["urls"],
                         ["http://192.168.1.20:8080/f", "http://127.0.0.1:8080/f"])

    def test_a_gated_models_addresses_go_to_the_gateway_and_never_into_the_public_catalog(self):
        self.ok("init")
        gguf = self.make_gguf()
        base = ["--tier", "8b", "--version", "1.0.0", "--gguf", str(gguf), "--ollama-name", "m:8b-v1.0.0"]
        self.refused("catalog", "add", "gated-8b", *base, "--gated")                       # needs an address
        self.refused("catalog", "add", "gated-8b", *base, "--gated", "--url", "http://192.168.1.20/f")
        self.assertEqual(self.verify("catalog", self.read("spectranox/public/catalog"))["rev"], 1)
        self.ok("catalog", "add", "gated-8b", *base, "--gated", "--url", "https://files.example.com/m.gguf")
        entry = self.verify("catalog", self.read("spectranox/public/catalog"))["models"]["gated-8b"]
        self.assertIs(entry["gated"], True)
        self.assertEqual(entry["files"][0]["urls"], [])
        self.assertNotIn("files.example.com", json.dumps(self.read("spectranox/public")))
        nodes = self.read("spectranox/gateway/downloads")
        self.assertEqual(len(nodes), 1)
        (aid, node), = nodes.items()
        self.assertEqual(node, {"tier": "8b", "urls": ["https://files.example.com/m.gguf"]})
        self.assertIn("gated-8b", aid)

    def make_release(self, priv=None, tamper=False):
        d = self.tmp / "updates" / "stable"
        d.mkdir(parents=True, exist_ok=True)
        data = os.urandom(4096)
        name = "spectranox-1.1.0.tar.zst"
        (d / name).write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        (d / (name + ".sig")).write_bytes(sign_file(priv or self.priv, sha.encode("ascii")))
        (d / "latest.json").write_text(json.dumps({"version": "1.1.0", "bundle": name, "sha256": sha,
                                                   "sig": name + ".sig"}))
        if tamper:
            (d / name).write_bytes(data[:-1] + b"\x00")
        return d, sha

    def test_release_publish_verifies_the_bundle_and_signs_a_release_document(self):
        self.ok("init")
        d, sha = self.make_release()
        self.ok("release", "publish", "--channel", "stable", "--dir", str(d), "--notes", "Fixes.",
                "--mandatory", "--rollout", "50")
        env = self.read("spectranox/public/releases/stable")
        body = self.verify("release:stable", env)
        self.assertEqual((body["version"], body["sha256"], body["size"]), ("1.1.0", sha, 4096))
        self.assertEqual(base64.b64decode(body["sig"]), (d / "spectranox-1.1.0.tar.zst.sig").read_bytes())
        self.assertEqual(body["urls"], ["https://spectranox.in/securityos/updates/stable/spectranox-1.1.0.tar.zst"])
        self.assertEqual((body["mandatory"], body["rollout"], body["notes"]), (True, {"percent": 50}, "Fixes."))
        self.assertEqual(self.read("spectranox/public/rev/releases"), 1)
        self.ok("release", "publish", "--channel", "stable", "--dir", str(d), "--url", "https://m.example.com/b")
        self.assertEqual(self.verify("release:stable", self.read("spectranox/public/releases/stable"))["rev"], 2)
        self.assertEqual(self.read("spectranox/public/rev/releases"), 2)

    def test_release_publish_refuses_a_changed_bundle_or_a_foreign_signature(self):
        self.ok("init")
        d, _ = self.make_release(tamper=True)
        self.assertIn("sha256", self.refused("release", "publish", "--channel", "stable", "--dir", str(d)))
        d, _ = self.make_release(priv=self.other_priv)
        self.assertIn("signature", self.refused("release", "publish", "--channel", "stable", "--dir", str(d)))
        self.refused("release", "publish", "--channel", "Bad_Channel", "--dir", str(d))
        self.assertIsNone(self.read("spectranox/public/releases"))

    def test_links_set_show_and_remove_with_the_rev_map(self):
        self.ok("links", "set", "os--1_1_0", "https://a.example.com/x", "https://b.example.com/x")
        self.assertEqual(self.read("spectranox/public/links/os--1_1_0"),
                         ["https://a.example.com/x", "https://b.example.com/x"])
        self.assertIn("https://b.example.com/x", self.ok("links", "show"))
        self.ok("links", "remove", "os--1_1_0")
        self.assertIsNone(self.read("spectranox/public/links"))
        self.assertEqual(self.read("spectranox/public/rev/links"), 2)
        self.refused("links", "set", "os--1.1.0", "https://a.example.com/x")
        self.refused("links", "set", "gateway", "http://a.example.com/x")
        self.assertIsNone(self.read("spectranox/public/links"))


class NoticeAndPolicyTests(AdminCase):
    def test_a_public_notice_gets_a_generated_id_and_an_absolute_expiry(self):
        self.ok("notice", "post", "--title", "Update", "--body", "Version 1.1 is out.", "--severity", "warning",
                "--edition", "student", "security", "--days", "7", "--url", "https://spectranox.in/n",
                "--url-label", "Read more", "--no-popup")
        notices = self.read("spectranox/public/notices")
        (nid, n), = notices.items()
        self.assertRegex(nid, r"^n-\d{8}-\d{6}-[0-9a-f]{4}$")
        exp = datetime.strptime(n["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        self.assertLess(abs((exp - datetime.now(timezone.utc) - timedelta(days=7)).total_seconds()), 120)
        self.assertEqual(n["audience"], {"editions": ["security", "student"]})
        self.assertEqual((n["severity"], n["popup"], n["url_label"]), ("warning", False, "Read more"))
        self.assertEqual(self.read("spectranox/public/rev/notices"), 1)
        self.assertIn(nid, self.ok("notice", "list"))
        self.ok("notice", "remove", nid)
        self.assertIsNone(self.read("spectranox/public/notices"))
        self.assertEqual(self.read("spectranox/public/rev/notices"), 2)

    def test_a_license_notice_goes_under_the_license_record(self):
        key, h = self.new_license()
        self.ok("notice", "post", "--title", "Hi", "--body", "For you.", "--license", key, "--id", "welcome",
                "--expires", "2027-01-31T12:00:00Z")
        n = self.read(f"spectranox/licenses/{h}/notices/welcome")
        self.assertEqual((n["title"], n["expires"], n["popup"]), ("Hi", "2027-01-31T12:00:00Z", True))
        self.assertIsNone(self.read("spectranox/public/rev"))
        self.assertIn("welcome", self.ok("notice", "list", "--license", h))
        self.ok("notice", "remove", "welcome", "--license", h)
        self.assertIsNone(self.read(f"spectranox/licenses/{h}/notices"))

    def test_notices_over_the_text_limits_or_with_bad_fields_are_refused(self):
        self.refused("notice", "post", "--title", "x" * 121, "--body", "b")
        self.refused("notice", "post", "--title", "t", "--body", "b" * 2001)
        self.refused("notice", "post", "--title", "t", "--body", "b", "--severity", "urgent")
        self.refused("notice", "post", "--title", "t", "--body", "b", "--url", "http://x.example.com")
        self.refused("notice", "post", "--title", "t", "--body", "b", "--id", "bad id")
        self.assertIsNone(self.read("spectranox"))

    def test_global_policy_rules_are_checked_by_the_device_parser_and_stored_canonically(self):
        self.ok("policy", "global", "mode", "allowlist")
        self.ok("policy", "global", "allow", "add", "Example.COM", "*.lab.example.com", "203.0.113.0/24")
        self.ok("policy", "global", "block", "add", "*.gov", "198.51.100.7")
        self.ok("policy", "global", "set", "allow_private=false", "enforcement=tools", "note=Client sites only")
        pol = self.read("spectranox/public/policy")
        self.assertEqual(pol["mode"], "allowlist")
        self.assertEqual(pol["allow"], ["example.com", "*.lab.example.com", "203.0.113.0/24"])
        self.assertEqual(pol["block"], ["*.gov", "198.51.100.7"])
        self.assertEqual((pol["allow_private"], pol["enforcement"], pol["rev"]), (False, "tools", 4))
        self.assertEqual(self.read("spectranox/public/rev/policy"), 4)
        self.ok("policy", "global", "allow", "remove", "example.com")
        self.assertEqual(self.read("spectranox/public/policy/allow"), ["*.lab.example.com", "203.0.113.0/24"])
        self.assertIn("allowlist", self.ok("policy", "global", "show"))
        self.ok("policy", "global", "clear")
        self.assertIsNone(self.read("spectranox/public/policy"))

    def test_an_invalid_rule_refuses_the_whole_command_and_writes_nothing(self):
        err = self.refused("policy", "global", "allow", "add", "example.com", "not a rule")
        self.assertIn("not a valid rule", err)
        self.refused("policy", "global", "set", "enforcement=everything")
        self.assertIsNone(self.read("spectranox"))

    def test_a_license_policy_is_stored_under_the_license(self):
        key, h = self.new_license()
        self.ok("policy", "license", key, "allow", "add", "client.example.com")
        self.ok("policy", "license", h, "mode", "allowlist")
        pol = self.read(f"spectranox/licenses/{h}/policy")
        self.assertEqual((pol["mode"], pol["allow"], pol["rev"]), ("allowlist", ["client.example.com"], 2))
        self.ok("policy", "license", h, "clear")
        self.assertIsNone(self.read(f"spectranox/licenses/{h}/policy"))


class LicenseTests(AdminCase):
    def test_license_new_writes_the_ledger_and_a_record_without_key_or_label(self):
        out = self.ok("license", "new", "2", "--edition", "security", "--credits", "25", "--expires",
                      "2027-12-31", "--label", "ACME Corp seat")
        keys = re.findall(r"^([A-Z2-9]{5}(?:-[A-Z2-9]{5}){4})\s+([0-9a-f]{32})$", out, re.M)
        self.assertEqual(len(keys), 2)
        ledger = self.ledger()
        for key, h in keys:
            self.assertEqual(h, admin.key_hash(key))
            self.assertEqual(ledger[h]["key"], key)
            self.assertEqual(ledger[h]["label"], "ACME Corp seat")
            rec = self.read(f"spectranox/licenses/{h}")
            self.assertIs(rec["issued"], True)
            self.assertEqual((rec["edition"], rec["expires"], rec["max_devices"]), ("security", "2027-12-31", 2))
            self.assertEqual((rec["credits"]["balance"], rec["credits"]["granted"]), (25, 25))
            self.assertNotIn("status", rec)
            token = hmac.new(key.encode("ascii"), b"spectranox-cloud-v1", hashlib.sha256).hexdigest()
            self.assertEqual(rec["cloud"]["auth"], hashlib.sha256(token.encode("ascii")).hexdigest())
        dump = json.dumps(self.server.dump())
        self.assertNotIn("ACME", dump)
        for key, _ in keys:
            self.assertNotIn(key, dump)
        self.assertEqual(stat.S_IMODE(os.stat(self.ledger_path).st_mode), 0o600)

    def test_key_hashes_match_new_license_py_and_the_guard(self):
        for _ in range(20):
            key = admin.new_key()
            self.assertTrue(set(key.replace("-", "")) <= set(newlic.ALPHABET))
            messy = " " + key.lower().replace("-", " ") + " "
            self.assertEqual(admin.key_hash(messy), newlic.key_hash(key))
            self.assertEqual(admin.key_hash(key), hub.guard.license_key_hash(messy))
        self.assertEqual(admin.ALPHABET, newlic.ALPHABET)

    def test_new_license_py_reads_the_ledger_and_its_keys_publish(self):
        key, h = self.new_license("--label", "lab")
        with mock.patch.object(newlic, "LEDGER", self.ledger_path):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                newlic.cmd_list(None)
                newlic.cmd_new(type("A", (), {"count": 1, "label": "old tool", "expires": None})())
        self.assertIn(key, out.getvalue())
        old_hash = [x for x in self.ledger() if x != h][0]
        self.ok("license", "publish")
        rec = self.read(f"spectranox/licenses/{old_hash}")
        self.assertEqual((rec["issued"], rec["edition"], rec["max_devices"]), (True, "student", 1))
        self.assertEqual(rec["credits"]["balance"], 0)

    def test_license_list_and_show_print_keys_only_where_allowed(self):
        key, h = self.new_license("--label", "Lab seat")
        self.assertIn(key, self.ok("license", "list"))
        out = self.ok("license", "show", key)
        self.assertNotIn(key, out)
        self.assertIn(h, out)
        self.assertIn("Lab seat", out)
        self.assertNotIn(self.read(f"spectranox/licenses/{h}/cloud/auth"), out)

    def test_revoke_unrevoke_suspend_and_resume_set_the_fields_the_guard_reads(self):
        key, h = self.new_license()
        self.ok("license", "revoke", key, "--reason", "chargeback")
        rec = self.read(f"spectranox/licenses/{h}")
        self.assertIs(rec["revoked"], True)
        self.assertRegex(rec["revoked_at"], r"Z$")
        self.assertEqual(rec["revoked_reason"], "chargeback")
        self.assertTrue(self.ledger()[h]["revoked"])
        self.ok("license", "unrevoke", h)
        rec = self.read(f"spectranox/licenses/{h}")
        self.assertNotIn("revoked", rec)
        self.assertNotIn("revoked_at", rec)
        self.assertFalse(self.ledger()[h]["revoked"])
        self.ok("license", "suspend", h, "--reason", "unpaid")
        rec = self.read(f"spectranox/licenses/{h}")
        self.assertEqual((rec["status"], rec["status_reason"]), ("suspended", "unpaid"))
        self.ok("license", "resume", h)
        self.assertNotIn("status", self.read(f"spectranox/licenses/{h}"))
        self.assertNotIn("status", self.ledger()[h])

    def test_license_set_cancel_and_feature_update_record_and_ledger(self):
        key, h = self.new_license()
        self.ok("license", "set", key, "edition=security", "max_tier=24b", "max_devices=3", "expires=2027-01-01")
        rec = self.read(f"spectranox/licenses/{h}")
        self.assertEqual((rec["edition"], rec["max_tier"], rec["max_devices"], rec["expires"]),
                         ("security", "24b", 3, "2027-01-01"))
        self.assertEqual(self.ledger()[h]["max_tier"], "24b")
        self.ok("license", "set", h, "max_tier=none")
        self.assertNotIn("max_tier", self.read(f"spectranox/licenses/{h}"))
        self.refused("license", "set", h, "max_tier=7b")
        self.refused("license", "set", h, "label=x")
        self.ok("license", "cancel", h, "--period-end", "2027-02-01")
        self.assertEqual(self.read(f"spectranox/licenses/{h}/plan"),
                         {"status": "cancelled", "period_end": "2027-02-01"})
        self.ok("license", "feature", h, "ctf=false", "updates=true")
        # remote=True comes from the edition: "license set edition=security" above re-synced the
        # security edition's features, so the paid "remote" switch is on. It is edition-derived, not a
        # per-licence override, so it shows in the published record but not in the ledger's features.
        self.assertEqual(self.read(f"spectranox/licenses/{h}/features"),
                         {"ctf": False, "remote": True, "updates": True})
        self.assertEqual(self.ledger()[h]["features"], {"ctf": False, "updates": True})
        # A dotted feature name is stored one level per dot, because the database refuses a dot in a key.
        self.ok("license", "feature", h, "ai.cloud=false", "models.download=false")
        feats = self.read(f"spectranox/licenses/{h}/features")
        self.assertEqual(feats["ai"], {"cloud": False})
        self.assertEqual(feats["models"], {"download": False})
        self.assertEqual(self.ledger()[h]["features"]["ai.cloud"], False)
        err = self.refused("license", "feature", h, "AI/Cloud=false")
        self.assertIn("not valid", err)

    def test_credits_use_the_server_increment_and_update_the_ledger_view(self):
        key, h = self.new_license("--credits", "5")
        self.server.write(f"spectranox/licenses/{h}/credits/balance", 100)   # the gateway changed it
        self.ok("license", "credits", key, "add", "5")
        c = self.read(f"spectranox/licenses/{h}/credits")
        self.assertEqual((c["balance"], c["granted"]), (105, 10))
        self.assertEqual(self.ledger()[h]["credits"]["balance"], 105)
        self.ok("license", "credits", h, "remove", "5")
        self.assertEqual(self.read(f"spectranox/licenses/{h}/credits/balance"), 100)
        self.refused("license", "credits", h, "remove", "101")
        self.ok("license", "credits", h, "set", "7")
        self.assertEqual(self.read(f"spectranox/licenses/{h}/credits/balance"), 7)
        self.assertEqual(self.ledger()[h]["credits"]["balance"], 7)
        self.refused("license", "credits", h, "add", "-3")

    def test_license_publish_keeps_live_credits_and_devices_unless_forced(self):
        key, h = self.new_license("--credits", "10")
        self.server.write(f"spectranox/licenses/{h}/credits/balance", 3)
        self.server.write(f"spectranox/licenses/{h}/devices/m1", {"blocked": True})
        ledger = self.ledger()
        ledger[h]["expires"] = "2028-01-01"
        self.ledger_path.write_text(json.dumps(ledger))
        self.ok("license", "publish")
        rec = self.read(f"spectranox/licenses/{h}")
        self.assertEqual(rec["expires"], "2028-01-01")
        self.assertEqual(rec["credits"]["balance"], 3)
        self.assertEqual(rec["devices"], {"m1": {"blocked": True}})
        self.ok("license", "publish", "--force")
        rec = self.read(f"spectranox/licenses/{h}")
        self.assertEqual(rec["credits"]["balance"], 10)
        self.assertNotIn("devices", rec)

    def test_devices_block_unblock_and_enforce_keep_the_oldest(self):
        key, h = self.new_license("--max-devices", "1")
        self.server.write(f"spectranox/activations/{h}", {
            "m3": {"machine": "m3", "activated": "2026-03-01T00:00:00Z"},
            "m1": {"machine": "m1", "activated": "2026-01-01T00:00:00Z"},
            "m2": {"machine": "m2", "activated": "2026-02-01T00:00:00Z"}})
        out = self.ok("license", "enforce-devices", key)
        self.assertIn("m2, m3", out)
        devs = self.read(f"spectranox/licenses/{h}/devices")
        self.assertEqual(devs, {"m2": {"blocked": True}, "m3": {"blocked": True}})
        self.assertIn("nothing to do", self.ok("license", "enforce-devices"))
        self.ok("license", "devices", h, "block", "m1")
        self.ok("license", "devices", h, "unblock", "m3")
        self.assertEqual(self.read(f"spectranox/licenses/{h}/devices/m1/blocked"), True)
        self.assertEqual(self.read(f"spectranox/licenses/{h}/devices/m3/blocked"), False)
        listing = self.ok("license", "devices", h)
        self.assertRegex(listing, r"m1\s+blocked")
        self.assertRegex(listing, r"m3\s+allowed")
        self.refused("license", "devices", h, "block")

    def test_machines_are_ordered_by_the_server_time_not_the_device_clock(self):
        key, h = self.new_license("--max-devices", "1")
        self.server.write(f"spectranox/activations/{h}", {
            # m9 claims to be the oldest, but the database saw it last. m0 has no server time at
            # all: it was written before the rules required one, so it is the oldest of the four.
            "m9": {"machine": "m9", "activated": "2000-01-01T00:00:00Z", "seen": 1_700_000_300_000},
            "m5": {"machine": "m5", "activated": "2026-05-01T00:00:00Z", "seen": 1_700_000_100_000},
            "m7": {"machine": "m7", "activated": "2026-01-01T00:00:00Z", "seen": 1_700_000_200_000},
            "m0": {"machine": "m0", "activated": "1999-01-01T00:00:00Z"}})
        listing = self.ok("license", "devices", h)
        order = [line.split()[0] for line in listing.splitlines() if line.strip()]
        self.assertEqual(order, ["m0", "m5", "m7", "m9"])
        out = self.ok("license", "enforce-devices", key)
        # the first machine keeps its place; the newest ones are the ones over the limit
        self.assertIn("m5, m7, m9", out)
        self.assertEqual(sorted(self.read(f"spectranox/licenses/{h}/devices")), ["m5", "m7", "m9"])
        show = self.ok("license", "show", key)
        self.assertLess(show.index("  m0  "), show.index("  m5  "))

    def test_a_key_argument_must_be_a_key_or_a_hash(self):
        self.refused("license", "show", "hello")
        self.refused("license", "credits", "1234", "add", "5")


class ModesAndTransportTests(AdminCase):
    def test_export_mode_writes_the_mirror_and_import_files_without_network(self):
        out_dir = self.tmp / "export"
        closed = "http://127.0.0.1:9"
        ex = ["--export", str(out_dir)]
        self.ok("init", db=closed, extra=ex)
        self.ok("config", "set", "diagnostics=full", db=closed, extra=ex)
        self.ok("notice", "post", "--title", "t", "--body", "b", db=closed, extra=ex)
        out = self.ok("license", "new", "--edition", "enterprise", "--credits", "3", db=closed, extra=ex)
        h = re.search(r"\s([0-9a-f]{32})$", out, re.M).group(1)
        self.ok("license", "credits", h, "add", "4", db=closed, extra=ex)
        pub_out = self.ok("license", "publish", db=closed, extra=ex)
        self.assertIn("REPLACES", pub_out)
        public = json.loads((out_dir / "public-to-import.json").read_text())
        body = self.verify("config", public["config"])
        self.assertEqual((body["rev"], body["diagnostics"]), (2, "full"))
        self.assertEqual(public["rev"]["config"], 2)
        self.assertEqual(public["rev"]["notices"], 1)
        lics = json.loads((out_dir / "licenses-to-import.json").read_text())
        self.assertEqual(lics[h]["credits"]["balance"], 7)
        self.assertEqual(lics[h]["edition"], "enterprise")
        mirror = json.loads((self.keydir / "control-db.json").read_text())
        self.assertEqual(mirror["spectranox"]["public"]["config"], public["config"])
        self.assertIsNone(self.read("spectranox"))

    def test_dry_run_prints_the_writes_and_writes_nothing(self):
        out = self.ok("init", "--dry-run")
        self.assertIn("would PATCH /spectranox/public", out)
        out = self.ok("--dry-run", "license", "new", "--edition", "student")
        self.assertIn("would PUT /spectranox/licenses/", out)
        self.ok("policy", "global", "allow", "add", "example.com", "--dry-run")
        self.assertIsNone(self.read("spectranox"))
        self.assertFalse(self.ledger_path.exists())
        out_dir = self.tmp / "export"
        self.ok("init", "--dry-run", extra=["--export", str(out_dir)])
        self.assertFalse(out_dir.exists())
        self.assertFalse((self.keydir / "control-db.json").exists())

    def test_output_never_shows_private_keys_secrets_or_cloud_tokens(self):
        secret = self.tmp / "db.secret"
        secret.write_text("SuperSecretDbValue123\n")
        outputs = []
        extra = ["--db-secret-file", str(secret)]
        outputs.append(self.ok("init", extra=extra))
        key, h = self.new_license()
        outputs.append(self.ok("license", "show", key, extra=extra))
        outputs.append(self.ok("license", "publish", extra=extra))
        outputs.append(self.ok("config", "show", extra=extra))
        text = "\n".join(outputs)
        token = admin.cloud_token(key)
        for bad in ("PRIVATE KEY", "SuperSecretDbValue123", token, self.priv.read_text().splitlines()[1], key):
            self.assertNotIn(bad, text)


class _Capture(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode())
        self.server.seen.append(("POST", self.path, dict(self.headers), form))
        self._reply({"access_token": "tok-%d" % len(self.server.seen), "expires_in": 3600, "token_type": "Bearer"})

    def do_GET(self):
        self.server.seen.append(("GET", self.path, dict(self.headers), None))
        self._reply(None)


class AuthTests(AdminCase):
    def start_capture(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Capture)
        srv.seen = []
        t = threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))
        return srv, f"http://127.0.0.1:{srv.server_address[1]}"

    def test_a_service_account_gets_one_cached_token_from_a_signed_jwt(self):
        srv, base = self.start_capture()
        rsa = self.tmp / "rsa.pem"
        openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(rsa))
        rsa_pub = self.tmp / "rsa-pub.pem"
        openssl("pkey", "-in", str(rsa), "-pubout", "-out", str(rsa_pub))
        sa = self.tmp / "sa.json"
        sa.write_text(json.dumps({"type": "service_account", "client_email": "admin@p.iam.gserviceaccount.com",
                                  "private_key": rsa.read_text(), "private_key_id": "k1",
                                  "token_uri": base + "/token"}))
        scratch = self.tmp / "scratch"
        scratch.mkdir()
        modes = []
        real_run = subprocess.run

        def spy(argv, *a, **kw):
            if "dgst" in argv:
                modes.append(stat.S_IMODE(os.stat(argv[-1]).st_mode))
            return real_run(argv, *a, **kw)

        db = admin.Db(base, auth_file=str(sa))
        with mock.patch.object(tempfile, "tempdir", str(scratch)), mock.patch.object(admin.subprocess, "run", spy):
            db.get("spectranox/public/rev")
            db.get("spectranox/public/config")
        self.assertEqual(os.listdir(scratch), [])
        self.assertEqual(modes, [0o600])
        self.assertEqual(db.token_requests, 1)
        posts = [s for s in srv.seen if s[0] == "POST"]
        gets = [s for s in srv.seen if s[0] == "GET"]
        self.assertEqual(len(posts), 1)
        self.assertEqual([g[2].get("Authorization") for g in gets], ["Bearer tok-1", "Bearer tok-1"])
        form = posts[0][3]
        self.assertEqual(form["grant_type"], ["urn:ietf:params:oauth:grant-type:jwt-bearer"])
        jwt = form["assertion"][0]
        h64, c64, s64 = jwt.split(".")
        dec = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        header, claims = json.loads(dec(h64)), json.loads(dec(c64))
        self.assertEqual((header["alg"], header["kid"]), ("RS256", "k1"))
        self.assertEqual(claims["iss"], "admin@p.iam.gserviceaccount.com")
        self.assertEqual(claims["aud"], base + "/token")
        self.assertEqual(set(claims["scope"].split()), {"https://www.googleapis.com/auth/firebase.database",
                                                         "https://www.googleapis.com/auth/userinfo.email"})
        self.assertLessEqual(claims["exp"] - claims["iat"], 3600)
        data, sig = self.tmp / "jwt.data", self.tmp / "jwt.sig"
        data.write_bytes(f"{h64}.{c64}".encode())
        sig.write_bytes(dec(s64))
        out = openssl("dgst", "-sha256", "-verify", str(rsa_pub), "-signature", str(sig), str(data))
        self.assertIn(b"Verified OK", out)
        db._token_expiry = time.time() + 60          # inside the safety margin: a new token is fetched
        db.get("spectranox/public/rev")
        self.assertEqual(db.token_requests, 2)

    def test_a_legacy_secret_is_sent_as_the_auth_query_parameter(self):
        srv, base = self.start_capture()
        secret = self.tmp / "db.secret"
        secret.write_text("abc123secret\n")
        admin.Db(base, secret_file=str(secret)).get("spectranox/public/rev")
        (method, path, headers, _), = srv.seen
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)["auth"], ["abc123secret"])
        self.assertNotIn("Authorization", headers)

    def test_a_non_https_database_url_is_refused(self):
        self.refused("config", "show", db="http://db.example.com")


class DoctorEventsRulesTests(AdminCase):
    def test_doctor_fails_on_an_open_database_and_removes_its_probe(self):
        code, out, _ = self.run_admin("doctor")
        self.assertEqual(code, 1)
        self.assertIn("FAIL  root closed", out)
        self.assertIn("PASS  public readable", out)
        self.assertIn("PASS  license lookup", out)
        self.assertIn("FAIL  public write-protected", out)
        self.assertIn("FAIL  nothing else writable", out)
        self.assertIsNone(self.read("spectranox/public/doctor_probe"))
        self.assertEqual(self.server.dump(), {})          # every probe it could write was removed again

    def test_doctor_in_a_dry_run_skips_the_write_probe(self):
        self.server.set_rules(deny_write=["spectranox"])
        self.server.denied = lambda kind, parts, _real=self.server.denied: (
            parts == [] if kind == "read" else _real(kind, parts))
        code, out, _ = self.run_admin("doctor", "--dry-run")
        self.assertEqual(code, 0, out)
        self.assertIn("SKIP  public write-protected", out)
        self.server.set_rules()
        self.server.denied = lambda kind, parts: False
        code, out, _ = self.run_admin("doctor", "--dry-run")
        self.assertEqual(code, 1)
        self.assertIsNone(self.read("spectranox"))

    def test_doctor_passes_when_the_rules_are_right(self):
        def denied(kind, parts):
            if kind == "read":
                return parts == []
            return True                    # the stand-in cannot check data: every probe is refused
        self.server.denied = denied
        code, out, _ = self.run_admin("doctor")
        self.assertEqual(code, 0, out)
        self.assertEqual(out.count("PASS"), 5)
        self.assertIn("PASS  nothing else writable", out)

    def test_doctor_fails_when_events_take_any_record_and_removes_its_probes(self):
        self.server.denied = lambda kind, parts: (parts == [] if kind == "read"
                                                  else parts[:2] != ["spectranox", "events"])
        code, out, _ = self.run_admin("doctor")
        self.assertEqual(code, 1, out)
        self.assertIn("PASS  public write-protected", out)
        self.assertIn("FAIL  nothing else writable", out)
        self.assertEqual(out.count("/spectranox/events/doctor_probe/"), 2 + 2)   # named, then removed
        self.assertIsNone(self.read("spectranox/events"))

    def test_the_write_probes_touch_no_real_record_and_cover_the_four_device_kinds(self):
        a, b = admin.write_probes(), admin.write_probes()
        paths = [p for p, _ in a]
        for node in ("events", "activations", "machines", "presence", "licenses", "usage", "gateway"):
            self.assertTrue(any(p.startswith(f"spectranox/{node}/") for p in paths), node)
        self.assertIn("doctor_probe", paths)
        records = ("licenses", "activations", "machines", "presence", "events")
        mine = {p for p in paths if p.split("/")[1:2] and p.split("/")[1] in records}
        theirs = {p for p, _ in b if p.split("/")[1:2] and p.split("/")[1] in records}
        self.assertEqual(len(mine), 6)
        self.assertTrue(mine.isdisjoint(theirs))           # a random license and machine every time

    def test_events_feedback_errors_and_presence_are_listed(self):
        self.server.write("spectranox/events", {
            "feedback": {"-a1": {"kind": "feedback", "machine": "m1", "version": "1.0.0",
                                 "ts": "2026-12-01T00:00:00Z", "detail": {"text": "great"}}},
            "client_error": {"-b1": {"kind": "client_error", "machine": "m2", "version": "1.0.0",
                                     "ts": "2026-12-02T00:00:00Z", "detail": {"message": "boom"}},
                             "-b2": {"kind": "client_error", "machine": "m2", "version": "1.0.0",
                                     "ts": "2026-12-03T00:00:00Z", "detail": {"message": "bang"}}}})
        self.server.write("spectranox/presence/" + "a" * 32, {"m1": {"ts": "2026-12-04T00:00:00Z",
                          "version": "1.0.0", "edition": "student", "mode": "offline", "tier": "4b", "live": True}})
        out = self.ok("events", "tail", "--limit", "2")
        self.assertNotIn("great", out)
        self.assertIn("bang", out)
        self.assertIn("boom", out)
        self.assertIn("great", self.ok("feedback", "list"))
        errs = self.ok("errors", "list")
        self.assertLess(errs.index("boom"), errs.index("bang"))
        self.assertIn("offline", self.ok("presence", "list"))
        self.assertIn("no events", self.ok("events", "tail", "scope_violation"))

    def test_event_detail_in_the_string_form_devices_send_is_shown(self):
        m = "ab" * 12
        self.server.write("spectranox/events", {
            "feedback": {f"{m}-20261201T000000Z-aaaaaa": {
                "kind": "feedback", "machine": m, "version": "1.0.0", "ts": "2026-12-01T00:00:00Z",
                "detail": json.dumps({"text": "Привет мир", "a.b": {"c": 1}}, ensure_ascii=False)}},
            "client_error": {f"{m}-20261202T000000Z-bbbbbb": {
                "kind": "client_error", "machine": m, "ts": "2026-12-02T00:00:00Z", "detail": "not json {"}}})
        out = self.ok("feedback", "list")
        self.assertIn('"text": "Привет мир"', out)
        self.assertIn('"a.b": {"c": 1}', out)
        self.assertIn('{"raw": "not json {"}', self.ok("errors", "list"))
        self.assertEqual(admin.event_detail({"detail": {"old": "object"}}), {"old": "object"})
        self.assertEqual(admin.event_detail({"detail": "[1, 2]"}), [1, 2])
        self.assertIsNone(admin.event_detail({}))

    def test_text_a_device_wrote_cannot_drive_the_terminal(self):
        evil = "\x1b]0;owned\x07\x1b[2J\x9b31m"
        m = "cd" * 12
        self.server.write("spectranox/events", {
            "feedback": {f"{m}-20261201T000000Z-aaaaaa": {
                "kind": "feedback", "machine": m + evil, "version": "1" + evil, "ts": "2026-12-01T00:00:00Z",
                "detail": json.dumps({"text": "hi" + evil + "\nline2\tcol"}, ensure_ascii=False)}}})
        self.server.write("spectranox/presence/" + "a" * 32, {m: {"ts": "2026-12-04T00:00:00Z",
                          "version": "1" + evil, "edition": "student" + evil, "mode": "x", "tier": "4b"}})
        for out in (self.ok("feedback", "list"), self.ok("events", "tail"), self.ok("presence", "list")):
            self.assertFalse(any(ord(c) < 32 and c not in "\n\t" or 127 <= ord(c) < 160 for c in out), repr(out))
        # escape sequences go; a line break or tab from a device becomes a space, so its text
        # can never start a line of its own; direction overrides and zero-width characters go;
        # the two joiners that Indian scripts need stay
        self.assertEqual(admin.term_safe("a\x1b[31mb\x9bc\nd\te\x7f\rf"), "a[31mbc d e f")
        self.assertEqual(admin.term_safe("ok\n2026-12-22  PASS fake line \u202eevil\u200b\ufeff \x1b[2J"),
                         "ok 2026-12-22  PASS fake line evil [2J")
        self.assertEqual(admin.term_safe("\u0c15\u0c4d\u200c\u0c37 a\u200db"), "\u0c15\u0c4d\u200c\u0c37 a\u200db")

    def test_device_text_cannot_add_lines_to_the_console_output(self):
        m = "0123456789abcdef01234567"
        forged = "1.0\n2026-12-22T00:00:00Z  " + "f" * 32 + "  forged-machine   9.9"
        self.server.write("spectranox/presence/" + "a" * 32, {m: {"ts": "2026-12-04T00:00:00Z",
                          "version": forged, "edition": "student", "mode": "x", "tier": "4b"}})
        self.server.write("spectranox/events", {"feedback": {f"{m}-20261201T000000Z-aaaaaa": {
            "kind": "feedback", "machine": m, "version": forged, "ts": "2026-12-01T00:00:00Z",
            "detail": json.dumps({"text": "hi"})}}})
        for out in (self.ok("presence", "list"), self.ok("feedback", "list")):
            lines = [line for line in out.splitlines() if line.strip()]
            self.assertEqual(len(lines), 1, out)

    def test_a_detail_too_deeply_nested_to_read_is_shown_as_text(self):
        deep = "[" * 5999 + "]" * 5999          # 11,998 characters: fits the rules, breaks an old json reader
        with mock.patch.object(admin.json, "loads", side_effect=RecursionError("too deep")):
            self.assertEqual(admin.event_detail({"detail": deep}), {"raw": deep})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            admin.print_events([("2026-12-01T00:00:00Z", "id", "feedback", {"machine": "m", "detail": deep})])
        self.assertIn("feedback", out.getvalue())
        self.assertEqual(len(out.getvalue().splitlines()), 1)

    def test_rules_print_and_init_work_when_run_as_a_program(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run([sys.executable, str(ADMIN_PATH), "rules", "print"], capture_output=True,
                              text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, RULES_PATH.read_text(encoding="utf-8"))
        proc = subprocess.run([sys.executable, str(ADMIN_PATH), "--keydir", str(self.keydir), "--db", self.url,
                               "init"], capture_output=True, text=True, env=env, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("published config rev 1", proc.stdout)
        self.verify("config", self.read("spectranox/public/config"))
        proc = subprocess.run([sys.executable, str(ADMIN_PATH), "--keydir", str(self.tmp / "nokeys"), "--db",
                               self.url, "config", "set", "realtime=off"], capture_output=True, text=True,
                              env=env, timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertTrue(proc.stderr.startswith("error: "), proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
