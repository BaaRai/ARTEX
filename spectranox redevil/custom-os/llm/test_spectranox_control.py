#!/usr/bin/env python3
"""Tests for spectranox_control (the control plane hub).

Everything runs in temporary folders with patched module constants. The database
is a loopback HTTP server started here; signatures use throwaway Ed25519 keys made
with openssl. Nothing reads /etc/spectranox, /var/lib/spectranox or the home folder,
and nothing contacts an outside host.
"""

from __future__ import annotations

import atexit
import base64
import copy
import http.server
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))

# Point every env-derived default at a sandbox before the modules are loaded.
_SANDBOX = tempfile.mkdtemp(prefix="spx-control-env-")
atexit.register(shutil.rmtree, _SANDBOX, True)       # also when this file is only loaded, not run
for _name, _sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                    ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                    ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                    ("SPECTRANOX_CONTROL_RUN", "run")):
    os.environ[_name] = os.path.join(_SANDBOX, _sub)
os.environ["SPECTRANOX_GUARD_CONFIG"] = os.path.join(_SANDBOX, "no-guard-config.json")
os.environ.pop("SPECTRANOX_FIREBASE_URL", None)
os.environ.pop("SPECTRANOX_CONTROL_CONFIG", None)


def _load(name: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


guard = _load("spectranox_guard")
control = _load("spectranox_control")

KH = "0123456789abcdef0123456789abcdef"
MACHINE = "a1b2c3d4e5f6a1b2c3d4e5f6"
KEYS: dict = {}


def setUpModule():
    if not shutil.which("openssl"):
        raise unittest.SkipTest("openssl is needed for the signature tests")
    kd = tempfile.mkdtemp(prefix="spx-control-keys-")
    KEYS["dir"] = kd
    for tag in ("a", "b"):
        priv, pub = os.path.join(kd, f"{tag}-priv.pem"), os.path.join(kd, f"{tag}-pub.pem")
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", priv], check=True,
                       capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", priv, "-pubout", "-out", pub], check=True, capture_output=True)
        KEYS[tag] = (priv, pub)


def tearDownModule():
    if KEYS.get("dir"):
        shutil.rmtree(KEYS["dir"], ignore_errors=True)
    shutil.rmtree(_SANDBOX, ignore_errors=True)


def sign_bytes(message: bytes, tag: str = "a") -> bytes:
    with tempfile.TemporaryDirectory() as td:
        msg, sig = os.path.join(td, "msg"), os.path.join(td, "sig")
        with open(msg, "wb") as fh:
            fh.write(message)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", KEYS[tag][0], "-rawin", "-in", msg,
                        "-out", sig], check=True, capture_output=True)
        with open(sig, "rb") as fh:
            return fh.read()


def envelope(kind: str, body, tag: str = "a", sign_kind: str | None = None) -> dict:
    payload = json.dumps(body)
    sig = sign_bytes(control.signed_message(sign_kind or kind, payload), tag)
    return {"payload": payload, "sig": base64.b64encode(sig).decode("ascii")}


def body(kind: str, rev: int, **extra) -> dict:
    out = {"kind": kind, "rev": rev, "issued": "2026-12-01T00:00:00Z"}
    out.update(extra)
    return out


def iso_in(days: float) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- #
# Loopback database
# --------------------------------------------------------------------------- #

SSE_BODY = (
    b'event: put\ndata: {"path": "/", "data": {"a": 1}}\n\n'
    b": a comment line\n"
    b"event: keep-alive\ndata: null\n\n"
    b'event: patch\r\ndata: {"path": "/b", "data": {"c": 2}}\r\n\r\n'
    b'event: put\ndata: {"path": "/m",\ndata:  "data": "x"}\n\n'
    b"event: cancel\ndata: null\n\n"
    b'event: put\ndata: {"path": "/after", "data": 1}\n\n'
)
CHUNKED_BODY = (b'event: put\ndata: {"path": "/k", "data": true}\n\n'
                b"event: auth_revoked\ndata: \"credential is no longer valid\"\n\n")


class _DbHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, raw=b"", ctype="application/json", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def _sse_head(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        self.wfile.flush()

    def do_GET(self):
        srv = self.server
        path = self.path.split("?", 1)[0]
        srv.hits.append((path, {k.lower(): v for k, v in self.headers.items()}))
        if path == "/tree.json":
            if self.headers.get("If-None-Match") == '"e1"':
                self.send_response(304)
                self.end_headers()
                return
            self._send(200, b'{"a": 1}', extra={"ETag": '"e1"'})
        elif path == "/null.json":
            self._send(200, b"null", extra={"ETag": '"n0"'})
        elif path in ("/denied.json", "/sdenied.json"):
            self._send(401, b'{"error": "Permission denied"}')
        elif path == "/forbidden.json":
            self._send(403, b'{"error": "Permission denied"}')
        elif path in ("/broken.json", "/s500.json"):
            self._send(500, b"{}")
        elif path == "/notjson.json":
            self._send(200, b"abc")
        elif path == "/redirect.json":
            self._send(307, b"", extra={"Location": "/stream.json"})
        elif path == "/stream.json":
            self._sse_head()
            for i in range(0, len(SSE_BODY), 13):
                self.wfile.write(SSE_BODY[i:i + 13])
                self.wfile.flush()
        elif path == "/chunked.json":
            self.protocol_version = "HTTP/1.1"
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(CHUNKED_BODY), 11):
                piece = CHUNKED_BODY[i:i + 11]
                self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.close_connection = True
        elif path == "/silent.json":
            self._sse_head()
            srv.release.wait(10)
        elif path in srv.tree:
            self._send(200, json.dumps(srv.tree[path]).encode("utf-8"))
        else:
            self._send(200, b"null")


class _DbServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        """The client closing a stream early (after cancel or stop) is expected here."""
        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, client_address)


class DbCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = _DbServer(("127.0.0.1", 0), _DbHandler)
        cls.server.hits = []
        cls.server.tree = {}
        cls.server.release = threading.Event()
        cls.url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.release.set()
        cls.server.shutdown()
        cls.server.server_close()


# --------------------------------------------------------------------------- #
# Sandbox
# --------------------------------------------------------------------------- #

class Sandbox:
    """Mixin: temp folders, patched constants and patched guard system calls."""

    def make_sandbox(self):
        self._td = tempfile.TemporaryDirectory(prefix="spx-control-")
        self.addCleanup(self._td.cleanup)
        r = self.root = self._td.name

        def d(*p):
            return os.path.join(r, *p)

        for sub in ("etc", "lib", "guard", "run"):
            os.makedirs(d(sub), exist_ok=True)
        consts = {
            "ETC_DIR": d("etc"), "LIB_DIR": d("lib"), "STATE_ROOT": d("var"),
            "CONTROL_DIR": d("var", "control"), "SETTINGS_DIR": d("var", "settings"),
            "MODELS_STATE_DIR": d("var", "models"), "RUN_DIR": d("run"),
            "BAKED_CONFIG_PATH": d("lib", "control.json"),
            "PUBLIC_CACHE": d("var", "control", "public.json"), "LICENSE_CACHE": d("var", "control", "license.json"),
            "STATE_PATH": d("var", "control", "state.json"), "REVS_PATH": d("var", "control", "revs.json"),
            "READ_PATH": d("var", "control", "notices-read.json"),
            "ACTIONS_DONE_PATH": d("var", "control", "actions-done.json"),
            "ERRORS_RATE_PATH": d("var", "control", "errors-rate.json"),
            "WEBSITE_CACHE": d("var", "control", "website.json"),
            "STATUS_PATH": d("run", "status.json"), "SOCKET_PATH": d("run", "control.sock"),
            "AI_SETTINGS_PATH": d("var", "settings", "ai.json"),
            "SECRETS_PATH": d("var", "settings", "secrets.json"),
        }
        for k, v in consts.items():
            self.patch(control, k, v)
        gconsts = {
            "ETC_DIR": Path(d("etc")), "VAR_DIR": Path(d("guard")), "RUN_DIR": Path(d("run")),
            "CONFIG_PATH": Path(d("etc", "guard.json")), "PUBLIC_KEY_PATH": Path(KEYS["a"][1]),
            "OS_VERSION_PATH": Path(d("etc", "version")), "LICENSE_STATE_PATH": Path(d("guard", "license.json")),
            "OUTBOX_DIR": Path(d("guard", "outbox")), "MACHINE_ID_CACHE": Path(d("run", "machine-id")),
        }
        for k, v in gconsts.items():
            self.patch(guard, k, v)
        with open(d("etc", "version"), "w", encoding="utf-8") as fh:
            fh.write("1.0.0\n")
        self.lic = {"status": "unlicensed", "activated": False, "reason": "no license activated"}
        self.gstate = None
        self.patch(guard, "license_status", lambda cfg=None: dict(self.lic))
        self.patch(guard, "load_license_state", lambda: copy.deepcopy(self.gstate))
        self.patch(guard, "machine_id", lambda: MACHINE)
        self.patch(guard, "is_live_boot", lambda: False)
        self.events = mock.Mock(return_value={"spooled": "x", "delivered": False})
        self.patch(guard, "report_event", self.events)
        self.puts = mock.Mock(return_value=Path("x"))
        self.patch(guard, "_queue_put", self.puts)
        self.root_mode = True
        self.patch(control, "_is_root", lambda: self.root_mode)
        env = mock.patch.dict(os.environ, {})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("SPECTRANOX_FIREBASE_URL", None)
        os.environ.pop("SPECTRANOX_CONTROL_CONFIG", None)

    def patch(self, obj, name, value):
        p = mock.patch.object(obj, name, value)
        p.start()
        self.addCleanup(p.stop)

    def activate(self, status="active", reason="license active", expires=None):
        self.gstate = {"key_hash": KH, "expires": expires, "activated": "2026-01-01T00:00:00Z"}
        self.lic = {"status": status, "activated": status == "active", "reason": reason}

    def set_record(self, record):
        control.apply_license(record)

    def publish(self, config=None, catalog=None, releases=None, notices=None, links=None, policy=None,
                raw=None):
        tree = dict(raw or {})
        if config is not None:
            tree["config"] = envelope("config", config)
        if catalog is not None:
            tree["catalog"] = envelope("catalog", catalog)
        if releases:
            tree["releases"] = {ch: envelope(f"release:{ch}", b) for ch, b in releases.items()}
        if notices is not None:
            tree["notices"] = notices
        if links is not None:
            tree["links"] = links
        if policy is not None:
            tree["policy"] = policy
        control.apply_public(tree)

    def write_ai(self, data):
        control.write_json(control.AI_SETTINGS_PATH, data)


class SandboxCase(Sandbox, unittest.TestCase):
    def setUp(self):
        self.make_sandbox()


# --------------------------------------------------------------------------- #
# Defaults, paths and helpers
# --------------------------------------------------------------------------- #

class DefaultsAndHelpers(unittest.TestCase):
    def test_defaults_equal_the_baked_control_json_key_for_key(self):
        path = os.path.join(HERE, "..", "live-build", "security", "control.json")
        if not os.path.isfile(path):
            self.skipTest("live-build/security/control.json is not in this tree")
        with open(path, encoding="utf-8") as fh:
            baked = json.load(fh)
        self.assertEqual(sorted(baked), sorted(control.DEFAULTS))
        for key in baked:
            self.assertEqual(baked[key], control.DEFAULTS[key], key)

    def test_tier_ids_match_the_default_tier_table_in_order(self):
        self.assertEqual(tuple(r["id"] for r in control.DEFAULTS["tiers"]), control.TIER_IDS)

    def test_path_constants_derive_from_the_state_root_and_behave_like_strings_and_paths(self):
        self.assertEqual(control.CONTROL_DIR, os.path.join(control.STATE_ROOT, "control"))
        self.assertEqual(control.STATE_PATH, os.path.join(control.CONTROL_DIR, "state.json"))
        self.assertEqual(control.AI_SETTINGS_PATH, os.path.join(control.SETTINGS_DIR, "ai.json"))
        self.assertEqual(control.SOCKET_PATH, os.path.join(control.RUN_DIR, "control.sock"))
        self.assertEqual(control.BAKED_CONFIG_PATH, os.path.join(control.LIB_DIR, "control.json"))
        self.assertIsInstance(control.STATE_PATH, str)
        self.assertEqual(control.STATE_PATH.name, "state.json")
        self.assertEqual(str(control.CONTROL_DIR / "x.json"), os.path.join(control.CONTROL_DIR, "x.json"))
        json.dumps({"p": control.STATE_PATH})

    def test_utc_now_has_the_contract_format_and_parse_time_reads_it(self):
        now = control.utc_now()
        self.assertRegex(now, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertAlmostEqual(control.parse_time(now), time.time(), delta=5)

    def test_parse_time_reads_dates_and_offsets_and_returns_none_for_garbage(self):
        self.assertEqual(control.parse_time("1970-01-02"), 86400.0)
        self.assertEqual(control.parse_time("1970-01-01T01:00:00+01:00"), 0.0)
        for bad in (None, "", "yesterday", 12, "2026-13-40"):
            self.assertIsNone(control.parse_time(bad), bad)

    def test_deep_merge_merges_dicts_replaces_lists_and_does_not_change_its_inputs(self):
        base = {"a": {"x": 1, "y": [1, 2]}, "b": 1}
        over = {"a": {"y": [3], "z": 2}, "c": {"d": 1}}
        out = control.deep_merge(base, over)
        self.assertEqual(out, {"a": {"x": 1, "y": [3], "z": 2}, "b": 1, "c": {"d": 1}})
        self.assertEqual(base, {"a": {"x": 1, "y": [1, 2]}, "b": 1})
        out["c"]["d"] = 9
        self.assertEqual(over["c"]["d"], 1)

    def test_as_list_accepts_arrays_and_digit_keyed_objects_only(self):
        self.assertEqual(control.as_list([1, None, 2]), [1, 2])
        self.assertEqual(control.as_list({"1": "b", "0": "a", "10": "c"}), ["a", "b", "c"])
        self.assertEqual(control.as_list({"a": 1}), [])
        self.assertEqual(control.as_list("text"), [])
        self.assertEqual(control.as_list(None), [])

    def test_version_comparison_uses_dotted_numbers_and_unreadable_is_never_newer(self):
        self.assertEqual(control.version_tuple("1.2.10"), (1, 2, 10))
        self.assertEqual(control.version_tuple("bad"), ())
        self.assertTrue(control.version_newer("1.10.0", "1.9.9"))
        self.assertFalse(control.version_newer("1.2", "1.2.0"))
        self.assertFalse(control.version_newer("x", "1.0.0"))
        self.assertFalse(control.version_newer("2.0.0", "x"))

    def test_normalize_tier_accepts_the_spellings_of_the_contract_and_rejects_unknown_tiers(self):
        for text, want in (("4B", "4b"), ("4b", "4b"), (" 4 b", "4b"), ("4", "4b"), ("1.5B", "1.5b"),
                           ("92", "92b"), ("3b", None), ("", None), (None, None), ("abc", None), (True, None)):
            self.assertEqual(control.normalize_tier(text), want, text)

    def test_tier_rank_and_label_follow_the_tier_table(self):
        self.assertEqual(control.tier_rank("1.5b"), 0)
        self.assertEqual(control.tier_rank("24B"), 5)
        self.assertEqual(control.tier_rank("7b"), -1)
        self.assertEqual(control.tier_label("1.5b"), "1.5B")
        self.assertEqual(len(control.tier_table(control.DEFAULTS)), 9)

    def test_host_of_returns_the_lowercase_host_or_an_empty_string(self):
        self.assertEqual(control.host_of("https://Docs.Spectranox.IN:8443/x"), "docs.spectranox.in")
        self.assertEqual(control.host_of("https://user@evil.com/"), "evil.com")
        self.assertEqual(control.host_of("not a url"), "")
        self.assertEqual(control.host_of(None), "")

    def test_artifact_id_joins_parts_and_replaces_other_characters(self):
        self.assertEqual(control.artifact_id("model", "id", "1.2.0", "file.gguf"), "model--id--1_2_0--file_gguf")
        self.assertEqual(control.artifact_id("os", "1.1.0"), "os--1_1_0")


class JsonFiles(SandboxCase):
    def test_write_json_is_atomic_creates_folders_sets_the_mode_and_leaves_no_temp_file(self):
        path = os.path.join(self.root, "a", "b", "c.json")
        control.write_json(path, {"x": 1}, mode=0o600)
        self.assertEqual(control.read_json(path), {"x": 1})
        self.assertEqual(os.listdir(os.path.dirname(path)), ["c.json"])
        if os.name == "posix":
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        with open(path, "rb") as fh:
            raw = fh.read()
        self.assertNotIn(b"\r\n", raw)

    def test_read_json_returns_the_default_for_missing_and_corrupt_files(self):
        path = os.path.join(self.root, "bad.json")
        self.assertEqual(control.read_json(path, {"d": 1}), {"d": 1})
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.assertEqual(control.read_json(path, []), [])

    def test_load_config_layers_the_baked_file_and_the_env_file_over_defaults(self):
        control.write_json(control.BAKED_CONFIG_PATH, {"poll_interval_sec": 60, "endpoints": {"cloud": ["https://a"]}})
        extra = os.path.join(self.root, "extra.json")
        control.write_json(extra, {"poll_interval_sec": 30})
        os.environ["SPECTRANOX_CONTROL_CONFIG"] = extra
        cfg = control.load_config()
        self.assertEqual(cfg["poll_interval_sec"], 30)
        self.assertEqual(cfg["endpoints"], {"cloud": ["https://a"], "cloud_keys": []})
        self.assertEqual(cfg["editions"], control.DEFAULTS["editions"])

    def test_db_url_comes_from_the_guard_config_without_a_trailing_slash(self):
        self.assertEqual(control.db_url(), "")
        os.environ["SPECTRANOX_FIREBASE_URL"] = "https://db.example/"
        self.assertEqual(control.db_url(), "https://db.example")


# --------------------------------------------------------------------------- #
# Trust
# --------------------------------------------------------------------------- #

class Envelopes(SandboxCase):
    def test_a_signed_envelope_is_verified_and_its_rev_remembered(self):
        b, why = control.verify_envelope("config", envelope("config", body("config", 3)))
        self.assertEqual(why, "verified")
        self.assertEqual(b["rev"], 3)
        self.assertEqual(control.read_json(control.REVS_PATH), {"config": 3})

    def test_remember_false_does_not_store_the_rev(self):
        b, _ = control.verify_envelope("config", envelope("config", body("config", 3)), remember=False)
        self.assertIsNotNone(b)
        self.assertIsNone(control.read_json(control.REVS_PATH))

    def test_a_changed_payload_fails_the_signature_check(self):
        env = envelope("config", body("config", 3))
        env["payload"] = env["payload"].replace('"rev": 3', '"rev": 4')
        b, why = control.verify_envelope("config", env)
        self.assertIsNone(b)
        self.assertIn("signature", why)

    def test_a_signature_for_another_kind_is_rejected(self):
        env = envelope("catalog", body("config", 3), sign_kind="catalog")
        b, why = control.verify_envelope("config", env)
        self.assertIsNone(b)
        self.assertIn("signature", why)

    def test_a_body_whose_kind_differs_is_rejected_even_when_signed(self):
        b, why = control.verify_envelope("config", envelope("config", body("catalog", 3), sign_kind="config"))
        self.assertIsNone(b)
        self.assertIn("kind", why)

    def test_an_untrusted_key_is_rejected_and_the_second_control_key_is_trusted(self):
        env = envelope("config", body("config", 2), tag="b")
        self.assertIsNone(control.verify_envelope("config", env)[0])
        shutil.copy(KEYS["b"][1], os.path.join(control.ETC_DIR, "control-public.pem"))
        self.assertEqual(len(control.trusted_key_paths()), 2)
        self.assertEqual(control.verify_envelope("config", env)[1], "verified")

    def test_no_trusted_key_means_nothing_verifies(self):
        self.patch(guard, "PUBLIC_KEY_PATH", Path(self.root, "missing.pem"))
        b, why = control.verify_envelope("config", envelope("config", body("config", 1)))
        self.assertIsNone(b)
        self.assertIn("no trusted public key", why)

    def test_rev_must_be_an_integer_of_at_least_one_and_not_a_bool(self):
        for rev in (True, 0, -1, "3", 2.0, None):
            b, why = control.verify_envelope("config", envelope("config", body("config", rev)))
            self.assertIsNone(b, rev)
            self.assertIn("rev", why)

    def test_the_baked_rev_floor_is_enforced(self):
        control.write_json(control.BAKED_CONFIG_PATH, {"min_rev": {"config": 5}})
        self.assertIsNone(control.verify_envelope("config", envelope("config", body("config", 4)))[0])
        self.assertIsNotNone(control.verify_envelope("config", envelope("config", body("config", 5)))[0])

    def test_an_older_rev_is_rejected_an_equal_rev_accepted_and_enforce_rev_false_skips_the_check(self):
        self.assertIsNotNone(control.verify_envelope("config", envelope("config", body("config", 3)))[0])
        b, why = control.verify_envelope("config", envelope("config", body("config", 2)))
        self.assertIsNone(b)
        self.assertIn("older", why)
        self.assertIsNotNone(control.verify_envelope("config", envelope("config", body("config", 3)))[0])
        self.assertIsNotNone(control.verify_envelope("config", envelope("config", body("config", 2)),
                                                     enforce_rev=False)[0])

    def test_expiry_and_issued_times_are_checked(self):
        ok = control.verify_envelope("config", envelope("config", body("config", 1, expires=None)))[0]
        self.assertIsNotNone(ok)
        self.assertIsNotNone(control.verify_envelope("config", envelope("config",
                                                                         body("config", 1, expires=iso_in(1))))[0])
        b, why = control.verify_envelope("config", envelope("config", body("config", 1, expires=iso_in(-1))))
        self.assertIsNone(b)
        self.assertIn("expired", why)
        self.assertIsNone(control.verify_envelope("config", envelope("config",
                                                                     body("config", 1, expires="soon")))[0])
        bad = body("config", 1)
        bad["issued"] = "yesterday"
        self.assertIn("issued", control.verify_envelope("config", envelope("config", bad))[1])

    def test_malformed_envelopes_are_rejected_before_any_signature_check(self):
        good = envelope("config", body("config", 1))
        cases = [None, [], "text", {"payload": 1, "sig": good["sig"]}, {"payload": good["payload"]},
                 {"payload": good["payload"], "sig": "!!!notbase64!!!"},
                 {"payload": good["payload"], "sig": base64.b64encode(b"short").decode()},
                 {"payload": "x" * (2 * 1024 * 1024 + 1), "sig": good["sig"]}]
        for env in cases:
            self.assertIsNone(control.verify_envelope("config", env)[0], str(env)[:60])
        self.assertIn("2 MiB", control.verify_envelope("config", cases[-1])[1])

    def test_a_signed_payload_that_is_not_an_object_is_rejected(self):
        payload = "[1, 2]"
        sig = base64.b64encode(sign_bytes(control.signed_message("config", payload))).decode()
        b, why = control.verify_envelope("config", {"payload": payload, "sig": sig})
        self.assertIsNone(b)
        self.assertIn("object", why)

    def test_release_kinds_need_a_valid_channel_name(self):
        env = envelope("release:beta-2", body("release:beta-2", 1, version="1.1.0"))
        self.assertEqual(control.verify_envelope("release:beta-2", env)[1], "verified")
        self.assertIsNone(control.verify_envelope("release:Bad_Channel", env)[0])
        self.assertIsNone(control.verify_envelope("other", env)[0])


class ModelAndGatewaySignatures(SandboxCase):
    SHA = "ab" * 32

    def test_a_model_statement_signature_binds_id_version_size_and_hash(self):
        stmt = f"spectranox-model-v1\nspectranox-security-ai-1_5b\n1.2.0\n1000\n{self.SHA}\n".encode()
        sig = base64.b64encode(sign_bytes(stmt)).decode()
        self.assertEqual(control.verify_model_file("spectranox-security-ai-1_5b", "1.2.0", 1000, self.SHA, sig),
                         (True, "verified"))
        self.assertFalse(control.verify_model_file("spectranox-security-ai-1_5b", "1.2.0", 1001, self.SHA, sig)[0])
        self.assertFalse(control.verify_model_file("spectranox-security-ai-8b", "1.2.0", 1000, self.SHA, sig)[0])
        self.assertFalse(control.verify_model_file("spectranox-security-ai-1_5b", "1.2.1", 1000, self.SHA, sig)[0])
        self.assertFalse(control.verify_model_file("spectranox-security-ai-1_5b", "1.2.0", 1000, "AB" * 32, sig)[0])
        self.assertFalse(control.verify_model_file("Bad Id", "1.2.0", 1000, self.SHA, sig)[0])
        self.assertFalse(control.verify_model_file("spectranox-security-ai-1_5b", "1.2.0", True, self.SHA, sig)[0])

    def hello(self, host="gw.example", nonce="ab" * 16, ts=None, tag="a"):
        ts = int(time.time()) if ts is None else ts
        msg = b"spectranox-gateway-v1\n" + host.encode() + b"\n" + nonce.encode() + b"\n" + str(ts).encode()
        return {"host": host, "nonce": nonce, "ts": ts, "sig": base64.b64encode(sign_bytes(msg, tag)).decode()}

    def pem(self, tag="a"):
        with open(KEYS[tag][1], encoding="utf-8") as fh:
            return fh.read()

    def test_a_gateway_hello_signed_by_a_listed_key_is_accepted(self):
        ok = control.verify_gateway_hello("https://gw.example/v1", self.hello(), "ab" * 16, [self.pem("b"), self.pem()])
        self.assertEqual(ok, (True, "verified"))

    def test_a_gateway_on_an_explicit_port_signs_host_and_port(self):
        reply = self.hello(host="gw.example:8443")
        self.assertTrue(control.verify_gateway_hello("https://GW.example:8443/v1", reply, "ab" * 16, [self.pem()])[0])

    def test_gateway_hello_failures_are_reported(self):
        base, nonce = "https://gw.example/v1", "ab" * 16
        cases = {
            "nonce": (self.hello(), "cd" * 16, [self.pem()]),
            "host": (self.hello(host="other.example"), nonce, [self.pem()]),
            "timestamp": (self.hello(ts=int(time.time()) - 400), nonce, [self.pem()]),
            "signature": (self.hello(tag="b"), nonce, [self.pem()]),
            "keys": (self.hello(), nonce, []),
        }
        for word, (reply, n, keys) in cases.items():
            ok, why = control.verify_gateway_hello(base, reply, n, keys)
            self.assertFalse(ok, word)
            self.assertIn(word, why)
        self.assertFalse(control.verify_gateway_hello(base, "x", nonce, [self.pem()])[0])


# --------------------------------------------------------------------------- #
# Database client
# --------------------------------------------------------------------------- #

class DbGet(Sandbox, DbCase):
    def setUp(self):
        self.make_sandbox()
        os.environ["SPECTRANOX_FIREBASE_URL"] = self.url

    def test_db_get_returns_value_etag_and_changed_and_sends_the_etag_header(self):
        value, etag, changed = control.db_get("tree")
        self.assertEqual((value, etag, changed), ({"a": 1}, '"e1"', True))
        self.assertEqual(self.server.hits[-1][1].get("x-firebase-etag"), "true")

    def test_db_get_with_a_matching_etag_gets_304_and_reports_no_change(self):
        self.assertEqual(control.db_get("tree", etag='"e1"'), (None, '"e1"', False))
        self.assertEqual(self.server.hits[-1][1].get("if-none-match"), '"e1"')

    def test_a_json_null_answer_is_a_valid_value(self):
        self.assertEqual(control.db_get("/null/"), (None, '"n0"', True))

    def test_http_401_and_403_raise_a_denied_db_error(self):
        for path, code in (("denied", 401), ("forbidden", 403)):
            with self.assertRaises(control.DbError) as cm:
                control.db_get(path)
            self.assertTrue(cm.exception.denied)
            self.assertEqual(cm.exception.status, code)

    def test_other_http_errors_and_bad_json_raise_a_db_error_that_is_not_denied(self):
        with self.assertRaises(control.DbError) as cm:
            control.db_get("broken")
        self.assertEqual(cm.exception.status, 500)
        self.assertFalse(cm.exception.denied)
        with self.assertRaises(control.DbError):
            control.db_get("notjson")

    def test_an_unreachable_or_missing_database_raises_a_db_error_without_a_status(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        with self.assertRaises(control.DbError) as cm:
            control.db_get("tree", timeout=2)
        self.assertIsNone(cm.exception.status)
        os.environ.pop("SPECTRANOX_FIREBASE_URL")
        with self.assertRaises(control.DbError):
            control.db_get("tree")


class DbStream(Sandbox, DbCase):
    def setUp(self):
        self.make_sandbox()
        os.environ["SPECTRANOX_FIREBASE_URL"] = self.url
        self.got = []

    def on_event(self, name, data):
        self.got.append((name, data))

    def test_put_and_patch_events_are_delivered_and_cancel_ends_the_stream(self):
        result = control.db_stream("stream", self.on_event, threading.Event(), idle_timeout=10)
        self.assertEqual(result, "cancel")
        self.assertEqual(self.got, [("put", {"path": "/", "data": {"a": 1}}),
                                    ("patch", {"path": "/b", "data": {"c": 2}}),
                                    ("put", {"path": "/m", "data": "x"})])
        self.assertEqual(self.server.hits[-1][1].get("accept"), "text/event-stream")

    def test_a_307_redirect_is_followed(self):
        self.assertEqual(control.db_stream("redirect", self.on_event, threading.Event(), idle_timeout=10), "cancel")
        self.assertEqual(len(self.got), 3)

    def test_chunked_transfer_and_auth_revoked_are_handled(self):
        self.assertEqual(control.db_stream("chunked", self.on_event, threading.Event(), idle_timeout=10), "cancel")
        self.assertEqual(self.got, [("put", {"path": "/k", "data": True})])

    def test_http_401_ends_as_denied_and_other_codes_as_http_code(self):
        self.assertEqual(control.db_stream("sdenied", self.on_event, threading.Event()), "denied")
        # One word leaves the library; the status number is kept for root only.
        self.assertEqual(control.db_stream("s500", self.on_event, threading.Event()), "server_error")

    def test_setting_stop_ends_a_silent_stream_within_about_two_seconds(self):
        stop = threading.Event()
        threading.Timer(0.5, stop.set).start()
        t0 = time.monotonic()
        self.assertEqual(control.db_stream("silent", self.on_event, stop, idle_timeout=90), "stopped")
        self.assertLess(time.monotonic() - t0, 2.6)

    def test_a_stream_with_no_lines_for_the_idle_timeout_ends_as_idle(self):
        t0 = time.monotonic()
        self.assertEqual(control.db_stream("silent", self.on_event, threading.Event(), idle_timeout=1), "idle")
        self.assertLess(time.monotonic() - t0, 4)

    def test_a_stop_set_before_the_call_returns_stopped_and_no_database_is_an_error(self):
        stop = threading.Event()
        stop.set()
        self.assertEqual(control.db_stream("stream", self.on_event, stop), "stopped")
        os.environ.pop("SPECTRANOX_FIREBASE_URL")
        self.assertEqual(control.db_stream("stream", self.on_event, threading.Event()), "not_set_up")

    def test_a_failing_event_handler_ends_the_stream_with_an_error(self):
        def boom(name, data):
            raise RuntimeError("handler broke")
        result = control.db_stream("stream", boom, threading.Event(), idle_timeout=10)
        self.assertEqual(result, "error")       # the handler's own words are not in the result


class StreamEvents(unittest.TestCase):
    def test_put_at_the_root_replaces_the_tree(self):
        self.assertEqual(control.apply_stream_event({"a": 1}, "put", {"path": "/", "data": {"b": 2}}), {"b": 2})

    def test_put_at_a_nested_path_creates_the_path_and_leaves_the_input_unchanged(self):
        tree = {"a": {"x": 1}}
        out = control.apply_stream_event(tree, "put", {"path": "/a/y/z", "data": 5})
        self.assertEqual(out, {"a": {"x": 1, "y": {"z": 5}}})
        self.assertEqual(tree, {"a": {"x": 1}})

    def test_put_null_deletes_the_node_and_prunes_empty_parents(self):
        tree = {"a": {"b": {"c": 1}}, "d": 2}
        self.assertEqual(control.apply_stream_event(tree, "put", {"path": "/a/b/c", "data": None}), {"d": 2})
        self.assertIsNone(control.apply_stream_event(tree, "put", {"path": "/", "data": None}))

    def test_patch_merges_children_and_a_null_child_deletes_it(self):
        tree = {"n": {"a": 1, "b": 2}}
        out = control.apply_stream_event(tree, "patch", {"path": "/n", "data": {"b": None, "c": 3, "d/e": 4}})
        self.assertEqual(out, {"n": {"a": 1, "c": 3, "d": {"e": 4}}})

    def test_a_patch_into_an_array_turns_it_into_a_keyed_object(self):
        out = control.apply_stream_event({"l": ["x", "y"]}, "patch", {"path": "/l", "data": {"1": "z"}})
        self.assertEqual(control.as_list(out["l"]), ["x", "z"])

    def test_unknown_events_leave_the_tree_unchanged(self):
        self.assertEqual(control.apply_stream_event({"a": 1}, "keep-alive", None), {"a": 1})


# --------------------------------------------------------------------------- #
# State, entitlements and derived views
# --------------------------------------------------------------------------- #

STATE_KEYS = {"schema", "built", "sync", "docs", "config", "catalog", "releases", "links", "policy", "guardrails",
              "license", "notices", "banners", "actions", "entitlements", "prices", "tools",
              "redteam"}          # the admin-granted red-team layer (per device or account, never for all)
LICENSE_KEYS = {"present", "key_hash", "status", "reason", "edition", "expires", "credits", "plan", "max_devices",
                "device_blocked", "features", "max_tier", "config", "group", "feature_sources", "config_sources",
                "cloud_linked", "checked", "reachable"}
LAYERED_KEYS = {"global", "edition", "group", "license", "device", "effective"}   # test_device_layers.py covers the layers
ENT_KEYS = {"licensed", "status", "status_reason", "edition", "edition_label", "edition_rank", "max_tier",
            "max_params_b", "features", "credits", "expires", "plan", "max_devices", "device_blocked", "kill",
            "min_version_ok", "update_channel", "diagnostics", "diagnostics_locked"}


class DefaultState(SandboxCase):
    def check_shape(self, st):
        self.assertEqual(set(st), STATE_KEYS)
        self.assertEqual(set(st["license"]), LICENSE_KEYS)
        self.assertEqual(set(st["entitlements"]), ENT_KEYS)
        self.assertEqual(set(st["sync"]), {"last_attempt", "last_ok", "online", "source"})
        self.assertEqual(set(st["policy"]), LAYERED_KEYS)
        self.assertEqual(set(st["guardrails"]), LAYERED_KEYS)
        self.assertEqual(set(st["prices"]), {"tools", "features"})

    def test_a_missing_state_file_gives_the_complete_default_state(self):
        st = control.load_state()
        self.check_shape(st)
        self.assertEqual(st["license"]["status"], "unlicensed")
        self.assertEqual(st["catalog"], {"models": {}})

    def test_a_corrupt_or_mistyped_state_file_still_gives_every_key(self):
        os.makedirs(control.CONTROL_DIR, exist_ok=True)
        with open(control.STATE_PATH, "w", encoding="utf-8") as fh:
            fh.write("{broken")
        self.check_shape(control.load_state())
        control.write_json(control.STATE_PATH, {"license": "x", "sync": {"online": "yes"}, "notices": {},
                                                "policy": {"effective": None}, "prices": "free"})
        st = control.load_state()
        self.check_shape(st)
        self.assertIs(st["sync"]["online"], False)
        self.assertEqual(st["notices"], [])
        self.assertEqual(st["prices"], {"tools": {}, "features": {}})
        self.assertEqual(st["policy"]["effective"]["mode"], "open")

    def test_every_derived_view_works_on_the_default_state(self):
        ent = control.entitlements()
        self.assertFalse(ent["licensed"])
        self.assertEqual(ent["edition"], "student")
        self.assertEqual(ent["max_tier"], "4b")
        self.assertTrue(control.feature("ai.offline"))
        self.assertEqual(control.feature("nope", "d"), "d")
        self.assertEqual(control.scope_policy()["mode"], "open")
        self.assertEqual(control.catalog(), {"models": {}})
        self.assertIsNone(control.release())
        self.assertEqual(control.links("os--1_1_0"), [])
        ep = control.endpoints()
        self.assertEqual(ep["cloud"], [])
        self.assertEqual(ep["cloud_keys"], [])
        self.assertEqual(ep["buy_url"], guard.DEFAULT_CONFIG["license_url"])
        self.assertEqual(control.notices(), [])
        self.assertEqual(control.unread_count(), 0)
        self.assertEqual(control.pending_actions(), [])
        self.assertEqual(control.diagnostics_level(), "errors")
        self.assertEqual(control.vendor_config()["realtime"], "stream")

    def test_write_status_merges_fields(self):
        control.write_status(connection="stream")
        control.write_status(pid=5)
        st = control.read_json(control.STATUS_PATH)
        self.assertEqual((st["connection"], st["pid"]), ("stream", 5))
        self.assertIn("updated", st)


class Rebuild(SandboxCase):
    def test_a_verified_remote_config_is_applied_and_reported_as_changed(self):
        self.publish(config=body("config", 2, trusted_link_hosts=["example.org"], realtime="poll"))
        st, changed = control.rebuild_state()
        self.assertIn("config", changed)
        self.assertEqual(st["docs"]["config"]["reason"], "verified")
        self.assertTrue(st["docs"]["config"]["ok"])
        self.assertEqual(control.vendor_config()["realtime"], "poll")
        self.assertEqual(control.load_state()["config"]["rev"], 2)
        self.assertEqual(control.rebuild_state()[1], [])

    def test_a_rejected_config_keeps_the_previous_body_and_records_the_reason(self):
        self.publish(config=body("config", 2, realtime="poll"))
        control.rebuild_state()
        control.apply_public({"config": envelope("config", body("config", 3, realtime="off"), tag="b")})
        st, changed = control.rebuild_state()
        self.assertNotIn("config", changed)
        self.assertEqual(st["config"]["realtime"], "poll")
        self.assertFalse(st["docs"]["config"]["ok"])
        # The state file (every user can read it) keeps a code; the words go to the vendor.
        self.assertEqual(st["docs"]["config"]["reason"], "not_confirmed")
        self.assertEqual(st["docs"]["config"]["rev"], 2)
        kinds = [c.args[0] for c in self.events.call_args_list]
        self.assertIn("control_doc_rejected", kinds)
        rejected = [c.args[1] for c in self.events.call_args_list if c.args[0] == "control_doc_rejected"]
        self.assertIn("signature", rejected[-1]["reason"])

    def test_an_older_config_rev_is_a_rollback_and_is_refused(self):
        self.publish(config=body("config", 5, realtime="poll"))
        control.rebuild_state()
        self.publish(config=body("config", 4, realtime="off"))
        st, _ = control.rebuild_state()
        self.assertEqual(st["config"]["rev"], 5)
        self.assertEqual(st["docs"]["config"]["reason"], "old")

    def test_a_config_removed_from_the_database_keeps_the_accepted_body(self):
        self.publish(config=body("config", 1, realtime="poll"))
        control.rebuild_state()
        control.apply_public({})
        st, _ = control.rebuild_state()
        self.assertEqual(st["config"]["realtime"], "poll")
        self.assertEqual(st["docs"]["config"]["reason"], "absent")

    def test_catalog_releases_and_links_are_stored(self):
        model = {"tier": "1.5b", "version": "1.2.0", "files": []}
        self.publish(catalog=body("catalog", 1, models={"spectranox-security-ai-1_5b": model, "Bad Id": {}}),
                     releases={"stable": body("release:stable", 4, version="1.1.0"),
                               "beta": body("release:beta", 1, version="1.2.0")},
                     links={"os--1_1_0": ["https://dl.example/a", "http://dl.example/b", "ftp://x"],
                            "gateway": {"0": "https://gw.example", "1": "https://gw2.example"},
                            "bad id!": ["https://x.example"]})
        st, changed = control.rebuild_state()
        self.assertTrue({"catalog", "release", "links"} <= set(changed))
        self.assertEqual(list(control.catalog()["models"]), ["spectranox-security-ai-1_5b"])
        self.assertEqual(control.release()["version"], "1.1.0")
        self.assertEqual(control.release("beta")["version"], "1.2.0")
        self.assertIsNone(control.release("nightly"))
        self.assertEqual(control.links("os--1_1_0"), ["https://dl.example/a"])
        self.assertEqual(control.links("gateway"), ["https://gw.example", "https://gw2.example"])
        self.assertNotIn("bad id!", st["links"])

    def test_an_unlicensed_machine_keeps_the_ai_features_of_the_unlicensed_edition(self):
        st, _ = control.rebuild_state()
        ent = st["entitlements"]
        self.assertFalse(ent["licensed"])
        self.assertEqual(ent["status"], "unlicensed")
        self.assertEqual(ent["edition"], "student")
        self.assertTrue(all(ent["features"][k] for k in ("ai.offline", "ai.cloud", "models.download")))

    def test_an_active_license_is_licensed_with_the_record_edition_and_its_cap(self):
        self.activate()
        self.set_record({"issued": True, "edition": "security", "credits": {"balance": 40, "updated": "x"},
                         "plan": {"name": "Pro", "status": "active"}, "cloud": {"auth": "f" * 64}})
        self.assertNotIn("cloud", control.read_json(control.LICENSE_CACHE)["record"])
        st, changed = control.rebuild_state()
        ent = st["entitlements"]
        self.assertIn("license", changed)
        self.assertTrue(ent["licensed"])
        self.assertEqual((ent["edition"], ent["edition_label"], ent["edition_rank"]),
                         ("security", "Security Edition", 2))
        self.assertEqual((ent["max_tier"], ent["max_params_b"], ent["max_devices"]), ("24b", 24.0, 2))
        self.assertEqual(ent["credits"], {"balance": 40, "updated": "x"})
        self.assertEqual(st["license"]["key_hash"], KH)
        self.assertTrue(st["license"]["reachable"])

    def test_a_license_max_tier_overrides_the_edition_cap_and_an_unknown_edition_falls_back(self):
        self.activate()
        self.set_record({"edition": "platinum", "max_tier": "8B", "max_devices": 3})
        ent = control.rebuild_state()[0]["entitlements"]
        self.assertEqual((ent["edition"], ent["max_tier"], ent["max_params_b"], ent["max_devices"]),
                         ("student", "8b", 8.0, 3))

    def test_inactive_licenses_switch_off_every_ai_feature_and_downloads_but_not_updates(self):
        for status in ("revoked", "expired", "stale"):
            with self.subTest(status=status):
                self.activate(status=status, reason=f"license {status}")
                ent = control.rebuild_state()[0]["entitlements"]
                self.assertFalse(ent["licensed"])
                self.assertEqual(ent["status"], status)
                self.assertTrue(all(v is False for k, v in ent["features"].items()
                                    if (k.startswith("ai.") and k != "ai.cap_custom_local") or k == "models.download"))
                self.assertTrue(ent["features"]["updates"])

    def test_a_suspended_or_revoked_record_overrides_an_active_guard_verdict(self):
        self.activate()
        self.set_record({"status": "suspended", "status_reason": "payment overdue"})
        st = control.rebuild_state()[0]
        self.assertEqual((st["license"]["status"], st["license"]["reason"]), ("suspended", "payment overdue"))
        self.assertFalse(st["entitlements"]["features"]["ai.cloud"])
        self.set_record({"revoked": True})
        self.assertEqual(control.rebuild_state()[0]["license"]["status"], "revoked")

    def test_a_blocked_device_is_not_licensed_and_loses_the_ai_features(self):
        self.activate()
        self.set_record({"devices": {MACHINE: {"blocked": True}, "other": {"blocked": False}}})
        ent = control.rebuild_state()[0]["entitlements"]
        self.assertTrue(ent["device_blocked"])
        self.assertFalse(ent["licensed"])
        self.assertFalse(ent["features"]["ai.offline"])

    def test_features_layer_baked_then_config_then_config_edition_then_license(self):
        self.activate()
        self.publish(config=body("config", 1, features={"ctf": False, "ai.byo": False, "x.global": 1},
                                 editions={"security": {"features": {"ctf": True, "x.edition": 2}}}))
        self.set_record({"edition": "security", "features": {"ai.byo": True, "x.edition": 3}})
        f = control.rebuild_state()[0]["entitlements"]["features"]
        self.assertEqual((f["ctf"], f["ai.byo"], f["x.global"], f["x.edition"], f["ai.offline"]),
                         (True, True, 1, 3, True))

    def test_a_non_root_caller_leaves_the_license_block_untouched(self):
        self.activate()
        self.set_record({"edition": "security"})
        before = control.rebuild_state()[0]["license"]
        self.root_mode = False
        self.activate(status="revoked")
        after = control.rebuild_state()[0]["license"]
        self.assertEqual(after, before)
        self.assertEqual(after["status"], "active")

    def test_update_channel_kill_switches_min_version_and_cloud_link_are_derived(self):
        self.activate()
        self.set_record({"config": {"update_channel": "beta", "realtime": "poll", "secret": 1}})
        self.publish(config=body("config", 1, kill={"cloud": True}, min_version="9.0.0"))
        control.write_json(control.SECRETS_PATH, {"spectranox": {"cloud_token": "c" * 64, "key_hash": KH}}, 0o600)
        st = control.rebuild_state()[0]
        ent = st["entitlements"]
        self.assertEqual(ent["update_channel"], "beta")
        self.assertEqual(ent["kill"], {"cloud": True, "downloads": False, "byo": False})
        self.assertFalse(ent["min_version_ok"])
        self.assertTrue(st["license"]["cloud_linked"])
        self.assertEqual(st["license"]["config"], {"update_channel": "beta", "realtime": "poll"})
        self.set_record({"config": {"update_channel": "Bad Channel!"}})
        self.assertEqual(control.rebuild_state()[0]["entitlements"]["update_channel"], "stable")

    def test_diagnostics_follow_the_license_lock_then_the_user_then_the_vendor(self):
        self.write_ai({"diagnostics": "off"})
        control.rebuild_state()
        self.assertEqual(control.diagnostics_level(), "off")
        self.activate()
        self.set_record({"config": {"diagnostics": "full"}})
        ent = control.rebuild_state()[0]["entitlements"]
        self.assertEqual((ent["diagnostics"], ent["diagnostics_locked"]), ("full", True))
        self.assertEqual(control.diagnostics_level(), "full")
        self.set_record({"features": {"diagnostics.required": True}})
        control.rebuild_state()
        self.assertEqual(control.diagnostics_level(), "errors")
        self.write_ai({})
        self.set_record({})
        self.publish(config=body("config", 1, diagnostics="full"))
        control.rebuild_state()
        self.assertEqual(control.diagnostics_level(), "full")

    def test_endpoints_start_from_the_guard_urls_and_take_the_verified_config_overlay(self):
        self.publish(config=body("config", 1, endpoints={"buy_url": "https://shop.example/buy",
                                                         "cloud": ["https://ai.example/v1", 5],
                                                         "cloud_keys": {"0": "PEM"}}))
        control.rebuild_state()
        ep = control.endpoints()
        g = guard.DEFAULT_CONFIG
        self.assertEqual(ep["buy_url"], "https://shop.example/buy")
        self.assertEqual(ep["upgrade_url"], g["license_url"])
        self.assertEqual(ep["credits_url"], g["license_url"])
        self.assertEqual(ep["account_url"], g["site_url"])
        self.assertEqual(ep["support_url"], g["support_url"])
        self.assertEqual(ep["cloud"], ["https://ai.example/v1"])
        self.assertEqual(ep["cloud_keys"], ["PEM"])

    # ---- the three addresses of the plans view -------------------------------------------- #

    PLAN_KEYS = ("plans_url", "plans_api", "buy_page")

    def plan_addresses(self):
        ep = control.endpoints()
        return tuple(ep[k] for k in self.PLAN_KEYS)

    def test_endpoints_give_the_three_addresses_of_the_plans(self):
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        self.assertEqual(self.plan_addresses(), ("https://spectranox.in/securityos/license",
                                                 "https://spectranox.in/api/security-os.php?editions=1",
                                                 "https://spectranox.in/portal/security-os/buy/"))
        self.assertEqual(control.endpoints()["plans_url"], guard.DEFAULT_CONFIG["license_url"])

    def test_the_signed_config_can_move_the_plan_addresses_within_the_vendor_site(self):
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        self.publish(config=body("config", 1, endpoints={
            "plans_url": "https://spectranox.in/securityos/plans",
            "plans_api": "https://www.spectranox.in/api/v2/editions",
            "buy_page": "https://shop.spectranox.in/buy/"}))
        control.rebuild_state()
        self.assertEqual(self.plan_addresses(), ("https://spectranox.in/securityos/plans",
                                                 "https://www.spectranox.in/api/v2/editions",
                                                 "https://shop.spectranox.in/buy/"))

    def test_the_baked_config_can_move_the_plan_addresses_and_the_signed_config_wins(self):
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        control.write_json(control.BAKED_CONFIG_PATH, {"endpoints": {
            "plans_api": "https://spectranox.in/api/baked", "buy_page": "https://spectranox.in/baked/buy/"}})
        self.assertEqual(self.plan_addresses(), ("https://spectranox.in/securityos/license",
                                                 "https://spectranox.in/api/baked",
                                                 "https://spectranox.in/baked/buy/"))
        self.publish(config=body("config", 1, endpoints={"plans_api": "https://spectranox.in/api/signed"}))
        control.rebuild_state()
        self.assertEqual(self.plan_addresses(), ("https://spectranox.in/securityos/license",
                                                 "https://spectranox.in/api/signed",
                                                 "https://spectranox.in/baked/buy/"))

    def test_a_plan_address_on_another_host_is_refused_and_the_one_before_it_stays(self):
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        before = self.plan_addresses()
        refused = ("https://plans.example.com/api", "http://spectranox.in/api/security-os.php?editions=1",
                   "https://spectranox.in.example.com/api", "https://notspectranox.in/api",
                   "https://spectranox.in@example.com/api", "https://user:pw@spectranox.in/api",
                   "//spectranox.in/api", "ftp://spectranox.in/api", "file:///etc/passwd", "javascript:alert(1)",
                   "https://spectranox.in/a b", " https://spectranox.in/api", "https://spectranox.in/\u202eapi",
                   "https://spectranox.in/<b>", "https://spectranox.in:port/api", "https://192.168.1.7/api",
                   "http://10.0.2.3/api", "http://127.0.0.1.example.com/api", "https://spectranox.in/" + "a" * 300,
                   "", 5, ["https://spectranox.in/api"], {"0": "https://spectranox.in/api"}, True)
        for rev, bad in enumerate(refused, start=1):
            with self.subTest(bad=bad):
                self.publish(config=body("config", rev, endpoints={k: bad for k in self.PLAN_KEYS}))
                control.rebuild_state()
                self.assertEqual(self.plan_addresses(), before)
        control.write_json(control.BAKED_CONFIG_PATH, {"endpoints": {k: "https://plans.example.com/x"
                                                                     for k in self.PLAN_KEYS}})
        self.assertEqual(self.plan_addresses(), before)

    def test_a_buy_page_that_is_only_a_host_is_refused_and_the_one_before_it_stays(self):
        """The id of a plan is put at the end of buy_page: after "https://spectranox.in" the id
        "fo" would make the host spectranox.info."""
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        before = self.plan_addresses()
        only_a_host = ("https://spectranox.in", "https://spectranox.in/", "https://spectranox.in//",
                       "https://shop.spectranox.in", "https://spectranox.in:443", "http://127.0.0.1:8791",
                       "http://10.0.2.2:8791/", "https://spectranox.in?buy=", "https://spectranox.in/buy/?plan=",
                       "https://spectranox.in/buy/#", "https://spectranox.in#buy")
        for rev, bad in enumerate(only_a_host, start=1):
            with self.subTest(bad=bad):
                self.assertFalse(control.plans_buy_page_ok(bad))
                self.publish(config=body("config", rev, endpoints={"buy_page": bad}))
                control.rebuild_state()
                self.assertEqual(self.plan_addresses(), before)
                control.write_json(control.BAKED_CONFIG_PATH, {"endpoints": {"buy_page": bad}})
                self.assertEqual(self.plan_addresses(), before)
        # the same addresses are fine for the other two: only buy_page gets an id at its end
        self.assertTrue(control.plans_address_ok("https://spectranox.in"))
        control.write_json(control.BAKED_CONFIG_PATH, {"endpoints": {"plans_url": "https://spectranox.in",
                                                                     "buy_page": "https://spectranox.in"}})
        self.assertEqual(self.plan_addresses(), ("https://spectranox.in", before[1], before[2]))
        # a buy_page that names a page passes, with or without the last slash
        for rev, good in enumerate(("https://spectranox.in/portal/buy", "https://shop.spectranox.in/buy/",
                                    "http://10.0.2.2:8791/buy/"), start=100):
            with self.subTest(good=good):
                self.assertTrue(control.plans_buy_page_ok(good))
                self.publish(config=body("config", rev, endpoints={"buy_page": good}))
                control.rebuild_state()
                self.assertEqual(control.endpoints()["buy_page"], good)
        self.assertFalse(control.plans_buy_page_ok("https://plans.example.com/buy/"))
        self.assertTrue(control.plans_buy_page_ok("https://plans.example.com/buy/", ("plans.example.com",)))
        self.assertTrue(control.plans_buy_page_ok(control.PLANS_ENDPOINTS["buy_page"]))

    def test_a_refused_buy_page_goes_to_the_detail_log(self):
        sys.path.insert(0, HERE)
        from plain_text_checks import DetailLog
        log = DetailLog(self, control.guard)
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        self.patch(control, "_PLANS_REFUSED", set())
        self.publish(config=body("config", 1, endpoints={"buy_page": "https://spectranox.in"}))
        control.rebuild_state()
        self.assertEqual(control.endpoints()["buy_page"], control.PLANS_ENDPOINTS["buy_page"])
        lines = [ln for ln in log.lines() if "plans_address_refused" in ln]
        self.assertEqual(len(lines), 1, log.text())
        self.assertIn("buy_page", lines[0])

    def test_a_host_the_signed_config_names_may_serve_the_plans_and_only_the_signed_config_can_name_one(self):
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        before = self.plan_addresses()
        moved = {"plans_url": "https://plans.example.com/p", "plans_api": "https://api.plans.example.com/e",
                 "buy_page": "https://plans.example.com/buy/"}
        # named by the baked file only: not enough
        control.write_json(control.BAKED_CONFIG_PATH, {"trusted_link_hosts": ["plans.example.com"],
                                                       "endpoints": moved})
        self.assertEqual(self.plan_addresses(), before)
        # named by the signed config: allowed, for the baked addresses and for its own
        self.publish(config=body("config", 1, trusted_link_hosts=["https://plans.example.com/"]))
        control.rebuild_state()
        self.assertEqual(self.plan_addresses(), tuple(moved[k] for k in self.PLAN_KEYS))
        self.publish(config=body("config", 2, trusted_link_hosts=["other.example.org"], endpoints=moved))
        control.rebuild_state()
        self.assertEqual(self.plan_addresses(), before)

    def test_test_hosts_are_allowed_as_plan_addresses_also_without_https(self):
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        for rev, (host, ok) in enumerate((("127.0.0.1:8791", True), ("localhost:8791", True),
                                          ("10.0.2.2:8791", True), ("10.0.2.20:8791", False),
                                          ("127.0.0.2:8791", False), ("localhost.example.com", False)), start=1):
            with self.subTest(host=host):
                self.publish(config=body("config", rev, endpoints={"plans_api": f"http://{host}/api/e"}))
                control.rebuild_state()
                want = f"http://{host}/api/e" if ok else control.PLANS_ENDPOINTS["plans_api"]
                self.assertEqual(control.endpoints()["plans_api"], want)

    def test_the_environment_moves_the_plans_api_to_a_test_host_only(self):
        normal = control.PLANS_ENDPOINTS["plans_api"]
        for own, want in (("http://127.0.0.1:8791/api/security-os.php?editions=1", None),
                          ("http://localhost:8791/x", None), ("http://10.0.2.2:8791/x", None),
                          ("https://127.0.0.1:8791/x", None),
                          ("https://spectranox.in/api/other", normal), ("https://plans.example.com/x", normal),
                          ("http://127.0.0.1.example.com/x", normal), ("http://user@127.0.0.1/x", normal),
                          ("127.0.0.1:8791", normal), ("ftp://127.0.0.1/x", normal), ("", normal)):
            with self.subTest(own=own):
                os.environ["SPECTRANOX_PLANS_API"] = own
                ep = control.endpoints()
                self.assertEqual(ep["plans_api"], own if want is None else want)
                # the other two addresses never follow the environment
                self.assertEqual(ep["plans_url"], control.PLANS_ENDPOINTS["plans_url"])
                self.assertEqual(ep["buy_page"], control.PLANS_ENDPOINTS["buy_page"])

    def test_a_refused_plan_address_goes_to_the_detail_log_once_and_the_other_addresses_are_untouched(self):
        sys.path.insert(0, HERE)
        from plain_text_checks import DetailLog
        log = DetailLog(self, control.guard)
        os.environ.pop("SPECTRANOX_PLANS_API", None)
        self.patch(control, "_PLANS_REFUSED", set())
        self.publish(config=body("config", 1, endpoints={"plans_api": "https://plans.example.com/api",
                                                         "buy_url": "https://shop.example/buy"}))
        control.rebuild_state()
        for _ in range(3):
            ep = control.endpoints()
        self.assertEqual(ep["plans_api"], control.PLANS_ENDPOINTS["plans_api"])
        self.assertEqual(ep["buy_url"], "https://shop.example/buy")         # as before this change
        lines = [ln for ln in log.lines() if "plans_address_refused" in ln]
        self.assertEqual(len(lines), 1, log.text())
        self.assertIn("plans.example.com", lines[0])

    def test_the_effective_scope_policy_falls_back_to_open_when_the_policy_module_fails(self):
        real = control._load_sibling

        def broken(name):
            if name == "spectranox_policy":
                raise ImportError("missing")
            return real(name)

        self.patch(control, "_load_sibling", broken)
        self.publish(policy={"mode": "allowlist", "allow": ["example.com"]})
        st = control.rebuild_state()[0]
        self.assertEqual(st["policy"]["global"]["mode"], "allowlist")
        self.assertEqual(control.scope_policy(), control._open_policy())

    def test_the_effective_scope_policy_comes_from_the_policy_module_when_present(self):
        if not os.path.isfile(os.path.join(HERE, "spectranox_policy.py")):
            self.skipTest("spectranox_policy.py is not written yet")
        self.publish(policy={"mode": "allowlist", "allow": ["example.com"]})
        eff = control.rebuild_state()[0]["policy"]["effective"]
        self.assertIsInstance(eff, dict)
        self.assertIn("mode", eff)

    def test_pending_actions_skip_bad_types_expired_and_done_actions(self):
        self.activate()
        self.set_record({"actions": {"a1": {"type": "sync", "created": "2026-12-01T00:00:00Z"},
                                     "a2": {"type": "format_disk", "created": "2026-12-01T00:00:00Z"},
                                     "a3": {"type": "diagnostics", "created": "2026-12-02T00:00:00Z",
                                            "expires": iso_in(-1)},
                                     "a4": {"type": "update_check", "created": "2026-12-03T00:00:00Z"}}})
        control.rebuild_state()
        self.assertEqual([a["id"] for a in control.pending_actions()], ["a1", "a4"])
        control.mark_action_done("a1")
        self.assertEqual([a["id"] for a in control.pending_actions()], ["a4"])


class Sync(Sandbox, DbCase):
    def setUp(self):
        self.make_sandbox()
        self.server.tree.clear()

    def test_sync_once_fetches_both_trees_and_rebuilds_state(self):
        os.environ["SPECTRANOX_FIREBASE_URL"] = self.url
        self.activate()
        self.server.tree["/spectranox/public.json"] = {
            "config": envelope("config", body("config", 1, realtime="poll")),
            "notices": {"n1": {"title": "Hello", "body": "x", "created": "2026-12-01T00:00:00Z"}}}
        self.server.tree[f"/spectranox/licenses/{KH}.json"] = {"issued": True, "edition": "enterprise",
                                                               "cloud": {"auth": "a" * 64}}
        res = control.sync_once()
        self.assertTrue(res["ok"], res)
        self.assertTrue(res["online"])
        self.assertTrue({"config", "notices", "license", "entitlements"} <= set(res["changed"]))
        st = control.load_state()
        self.assertEqual(st["entitlements"]["edition"], "enterprise")
        self.assertEqual(st["sync"]["source"], "sync")
        self.assertIsNotNone(st["sync"]["last_ok"])
        self.assertNotIn("cloud", control.read_json(control.LICENSE_CACHE)["record"])
        self.assertEqual(control.sync_once()["changed"], [])

    def test_sync_once_never_raises_when_the_database_is_unreachable_or_unset(self):
        res = control.sync_once()
        self.assertFalse(res["ok"])
        self.assertTrue(res["errors"])
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        os.environ["SPECTRANOX_FIREBASE_URL"] = f"http://127.0.0.1:{port}"
        self.activate()
        res = control.sync_once()
        self.assertEqual((res["ok"], res["online"]), (False, False))
        # Both parts failed the same way: the sentence is given once, with its code.
        self.assertEqual((res["codes"], res["errors"]), (["offline"], [control.MSG_OFFLINE]))
        self.assertFalse(control.load_state()["sync"]["online"])


# --------------------------------------------------------------------------- #
# Notices
# --------------------------------------------------------------------------- #

class Notices(SandboxCase):
    def vendor(self, **notices):
        self.publish(notices=notices)
        control.rebuild_state()
        return {n["id"]: n for n in control.notices()}

    def test_text_limits_truncate_title_and_body(self):
        got = self.vendor(n1={"title": "T" * 300, "body": "B" * 5000, "severity": "loud"})
        self.assertEqual(len(got["n1"]["title"]), 120)
        self.assertEqual(len(got["n1"]["body"]), 2000)
        self.assertEqual(got["n1"]["severity"], "info")
        self.assertEqual(got["n1"]["source"], "vendor")

    def test_the_audience_filter_uses_edition_and_version_and_expired_notices_are_dropped(self):
        got = self.vendor(
            mine={"title": "a", "audience": {"editions": ["student"]}},
            other={"title": "b", "audience": {"editions": ["security"]}},
            newer={"title": "c", "audience": {"min_version": "2.0.0"}},
            older={"title": "d", "audience": {"max_version": "0.9.0"}},
            fits={"title": "e", "audience": {"min_version": "1.0.0", "max_version": "1.0.0"}},
            gone={"title": "f", "expires": iso_in(-1)},
            bad_id_ok={"title": "g"})
        self.assertEqual(sorted(got), ["bad_id_ok", "fits", "mine"])

    def test_links_are_clickable_only_for_https_on_a_trusted_host_or_its_subdomains(self):
        cases = {"https://spectranox.in/x": True, "https://docs.spectranox.in/a": True,
                 "http://spectranox.in/x": False, "https://evilspectranox.in/": False,
                 "https://spectranox.in.evil.com/": False, "https://spectranox.in@evil.com/": False,
                 "javascript:alert(1)": False, "": False}
        for url, want in cases.items():
            self.assertEqual(control.url_trusted(url), want, url)
        got = self.vendor(a={"title": "a", "url": "https://docs.spectranox.in/a"},
                          b={"title": "b", "url": "https://spectranox.in.evil.com/"})
        self.assertTrue(got["a"]["url_ok"])
        self.assertFalse(got["b"]["url_ok"])
        self.assertEqual(got["b"]["url"], "https://spectranox.in.evil.com/")

    def test_a_configured_trusted_host_list_replaces_the_guard_hosts(self):
        self.publish(config=body("config", 1, trusted_link_hosts=["example.org"]))
        control.rebuild_state()
        self.assertTrue(control.url_trusted("https://www.example.org/x"))
        self.assertFalse(control.url_trusted("https://spectranox.in/x"))

    def test_license_notices_come_from_the_license_record(self):
        self.activate()
        self.set_record({"notices": {"l1": {"title": "Your seat", "severity": "warning"}}})
        control.rebuild_state()
        got = {n["id"]: n for n in control.notices()}
        self.assertEqual(got["l1"]["source"], "license")

    def test_system_notices_have_stable_ids(self):
        self.activate(expires=(datetime.now(timezone.utc) + timedelta(days=5)).strftime("%Y-%m-%d"))
        self.set_record({"credits": {"balance": 5}, "expires":
                         (datetime.now(timezone.utc) + timedelta(days=5)).strftime("%Y-%m-%d")})
        self.write_ai({"provider": "spectranox"})
        self.publish(config=body("config", 1, banner={"text": "Maintenance tonight", "severity": "warning"},
                                 min_version="2.0.0"),
                     releases={"stable": body("release:stable", 1, version="1.1.0", notes="Fixes")})
        control.rebuild_state()
        ids = {n["id"]: n for n in control.notices()}
        for nid in ("sys-update-1.1.0", "sys-update-required", "sys-license-expiring", "sys-credits-low",
                    "sys-banner"):
            self.assertIn(nid, ids)
            self.assertEqual(ids[nid]["source"], "system")
        self.assertEqual(ids["sys-banner"]["severity"], "warning")
        self.assertEqual(ids["sys-update-required"]["severity"], "critical")
        self.assertTrue(ids["sys-license-expiring"]["url_ok"])
        self.set_record({"credits": {"balance": 0}})
        control.rebuild_state()
        ids = {n["id"] for n in control.notices()}
        self.assertIn("sys-credits-out", ids)
        self.assertNotIn("sys-credits-low", ids)
        self.write_ai({"provider": "openai"})
        self.assertNotIn("sys-credits-out", {n["id"] for n in control.notices()})

    def test_the_state_file_carries_the_list_as_shown_with_system_notices_and_read_marks(self):
        # The pop-up agent and the bell on the top bar read only this file.
        self.activate()
        self.set_record({"notices": {"l1": {"title": "Your seat", "severity": "info"}}})
        self.publish(config=body("config", 1), releases={"stable": body("release:stable", 1, version="1.1.0",
                                                                         notes="Fixes")})
        control.rebuild_state()
        stored = {n["id"]: n for n in control.read_json(control.STATE_PATH, {})["notices"]}
        self.assertIn("l1", stored)
        self.assertIn("sys-update-1.1.0", stored)
        self.assertIs(stored["sys-update-1.1.0"]["popup"], True)        # an update is announced
        self.assertIs(stored["sys-update-1.1.0"]["read"], False)
        first_seen = stored["sys-update-1.1.0"]["created"]
        control.ack_notice("sys-update-1.1.0")
        stored = {n["id"]: n for n in control.read_json(control.STATE_PATH, {})["notices"]}
        self.assertIs(stored["sys-update-1.1.0"]["read"], True)         # the file shows the read mark at once
        self.assertIs(stored["l1"]["read"], False)
        control.rebuild_state()
        again = {n["id"]: n for n in control.read_json(control.STATE_PATH, {})["notices"]}
        self.assertEqual(again["sys-update-1.1.0"]["created"], first_seen)   # not "just now" on every rebuild
        self.assertEqual(len([n for n in control.notices() if n["id"] == "sys-update-1.1.0"]), 1)

    def test_a_system_notice_that_no_longer_applies_leaves_the_list(self):
        self.activate()
        self.publish(config=body("config", 1), releases={"stable": body("release:stable", 1, version="1.1.0")})
        control.rebuild_state()
        self.assertIn("sys-update-1.1.0", {n["id"] for n in control.notices()})
        with open(os.path.join(self.root, "etc", "version"), "w", encoding="utf-8") as fh:
            fh.write("1.1.0\n")                                          # the update was installed
        control.rebuild_state()
        self.assertNotIn("sys-update-1.1.0", {n["id"] for n in control.notices()})
        self.assertNotIn("sys-update-1.1.0",
                         {n["id"] for n in control.read_json(control.STATE_PATH, {})["notices"]})

    def test_license_status_and_blocked_device_produce_system_notices(self):
        for status in ("revoked", "expired", "suspended", "stale"):
            with self.subTest(status=status):
                self.activate(status=status if status != "suspended" else "active")
                self.set_record({"status": "suspended"} if status == "suspended" else {})
                control.rebuild_state()
                self.assertIn(f"sys-license-{status}", {n["id"] for n in control.notices()})
        self.activate()
        self.set_record({"devices": {MACHINE: {"blocked": True}}})
        control.rebuild_state()
        self.assertIn("sys-device-blocked", {n["id"] for n in control.notices()})

    def test_unread_critical_notices_sort_first_then_newest_and_read_marks_persist(self):
        self.vendor(n1={"title": "old info", "created": "2026-12-20T00:00:00Z"},
                    n2={"title": "critical", "severity": "critical", "created": "2026-12-01T00:00:00Z"},
                    n3={"title": "new", "severity": "warning", "created": "2026-12-21T00:00:00Z"})
        self.assertEqual([n["id"] for n in control.notices()], ["n2", "n3", "n1"])
        self.assertEqual(control.unread_count(), 3)
        control.ack_notice("n2")
        self.assertEqual([n["id"] for n in control.notices()], ["n3", "n1", "n2"])
        self.assertEqual(control.unread_count(), 2)
        self.assertEqual([n["id"] for n in control.notices(include_read=False)], ["n3", "n1"])
        self.assertIn("n2", control.read_json(control.READ_PATH)["read"])
        control.ack_notice("all")
        self.assertEqual(control.unread_count(), 0)
        self.assertTrue(all(n["read"] for n in control.notices()))


# --------------------------------------------------------------------------- #
# Telemetry
# --------------------------------------------------------------------------- #

class Sanitize(unittest.TestCase):
    def test_sanitize_text_redacts_addresses_hosts_paths_and_secrets(self):
        text = ("connect 192.168.1.20 and fe80::1 and 2001:db8:0:0:0:0:2:1 via https://target.example.com/login?x=1 "
                "host db.internal.corp mail bob@example.org file /home/alice/notes.txt and /root/.ssh/id_rsa "
                "key sk-abcdef1234567890 hash 0123456789abcdef0123456789abcdef "
                "token QWxhZGRpbjpvcGVuIHNlc2FtZQ9Xy7AbCdEfGhIjKlMn license ABCDE-12345-FGHIJ-67890-KLMNO "
                "at 12:30:45 in module.py")
        out = control.sanitize_text(text, 2000)
        for leak in ("192.168", "fe80", "2001:db8", "target.example", "db.internal", "bob@", "alice", ".ssh",
                     "sk-abc", "0123456789abcdef0123", "QWxhZGRp", "ABCDE-12345"):
            self.assertNotIn(leak, out)
        for keep in ("12:30:45", "module.py", "connect", "/home/<user>"):
            self.assertIn(keep, out)

    def test_sanitize_text_truncates_to_the_limit_and_accepts_non_text(self):
        self.assertEqual(len(control.sanitize_text("word " * 300, 50)), 50)
        self.assertEqual(len(control.sanitize_text("word " * 300)), 500)
        self.assertEqual(control.sanitize_text("a" * 40), "<hex>")
        self.assertEqual(control.sanitize_text(None), "")
        self.assertEqual(control.sanitize_text(42), "42")


def _raise_value_error():
    raise ValueError("cannot open /home/alice/target.txt for 10.0.0.5")


class Telemetry(SandboxCase):
    def error(self):
        try:
            _raise_value_error()
        except ValueError as exc:
            return exc

    def test_report_error_queues_a_sanitized_client_error_record(self):
        self.activate()
        control.rebuild_state()
        self.write_ai({"mode": "offline", "tier": "1.5b"})
        res = control.report_error("ai-chat", self.error(), context={"step": "load", "n": 2, "obj": object()})
        self.assertTrue(res["queued"], res)
        kind, record = self.events.call_args.args[:2]
        self.assertEqual(kind, "client_error")
        self.assertEqual(self.events.call_args.kwargs.get("defer"), True)
        self.assertEqual(set(record) - {"context"}, {"component", "type", "message", "where", "fingerprint",
                                                     "edition", "mode", "tier", "python", "key_hash"})
        self.assertEqual(record["type"], "ValueError")
        self.assertNotIn("alice", record["message"])
        self.assertNotIn("10.0.0.5", record["message"])
        self.assertEqual(record["where"][-1][0], "test_spectranox_control.py")
        self.assertEqual(record["where"][-1][1], "_raise_value_error")
        self.assertRegex(record["fingerprint"], r"^[0-9a-f]{16}$")
        self.assertEqual((record["mode"], record["tier"], record["key_hash"]), ("offline", "1.5b", KH))
        self.assertEqual(record["context"], {"step": "load", "n": 2})

    def test_nothing_is_queued_when_diagnostics_are_off(self):
        self.write_ai({"diagnostics": "off"})
        res = control.report_error("ai-chat", self.error())
        self.assertFalse(res["queued"])
        self.events.assert_not_called()

    def test_the_same_error_is_sent_at_most_three_times_a_day_and_thirty_reports_in_total(self):
        results = [control.report_error("ai-chat", self.error())["queued"] for _ in range(5)]
        self.assertEqual(results, [True, True, True, False, False])
        for i in range(40):
            control.report_error(f"component-{i}", message="x")
        self.assertEqual(self.events.call_count, 30)
        self.assertEqual(len(control.read_json(control.ERRORS_RATE_PATH)["events"]), 30)

    def test_a_non_root_caller_hands_the_report_to_the_daemon_and_never_raises(self):
        self.root_mode = False
        res = control.report_error("ai-chat", self.error())
        self.assertFalse(res["queued"])
        self.assertEqual((res["code"], res["reason"]), ("service_down", control.MSG_SERVICE_DOWN))
        self.events.assert_not_called()
        calls = []
        self.patch(control, "call", lambda op, args=None, timeout=15.0: calls.append((op, args)) or {"queued": True})
        self.assertTrue(control.report_error("ai-chat", self.error())["queued"])
        self.assertEqual(calls[0][0], "telemetry.error")
        self.assertEqual(calls[0][1]["record"]["type"], "ValueError")
        self.assertTrue(control.send_feedback("Nice", "idea")["queued"])
        self.assertEqual(calls[1], ("feedback.send", {"text": "Nice", "category": "idea", "rating": None,
                                                      "include_diagnostics": False, "contact": ""}))

    def test_feedback_is_validated_and_sent_even_when_diagnostics_are_off(self):
        self.write_ai({"diagnostics": "off"})
        self.assertFalse(control.send_feedback("   ")["queued"])
        res = control.send_feedback("x" * 5000, category="rant", rating=7, contact="c" * 300,
                                    include_diagnostics=True)
        self.assertTrue(res["queued"])
        kind, record = self.events.call_args.args[:2]
        self.assertEqual(kind, "feedback")
        self.assertEqual((len(record["text"]), record["category"], record["rating"], len(record["contact"])),
                         (4000, "general", None, 120))
        self.assertIn("diagnostics", record)
        control.send_feedback("ok", category="bug", rating=5)
        self.assertEqual(self.events.call_args.args[1]["rating"], 5)
        self.assertEqual(control.send_feedback("ok", rating=True) and self.events.call_args.args[1]["rating"], None)

    def test_the_diagnostics_snapshot_has_versions_and_no_secrets(self):
        self.activate()
        control.write_json(control.SECRETS_PATH, {"spectranox": {"cloud_token": "d" * 64},
                                                  "openai": {"api_key": "sk-secretsecret1234"}}, 0o600)
        control.rebuild_state()
        snap = control.diagnostics_snapshot()
        for key in ("control_version", "os_version", "python", "edition", "mode", "tier", "hardware",
                    "integrity_ok", "docs"):
            self.assertIn(key, snap)
        text = json.dumps(snap)
        for leak in ("d" * 64, "sk-secret", KH):
            self.assertNotIn(leak, text)

    def test_heartbeat_queues_presence_only_for_a_licensed_root_caller(self):
        self.assertFalse(control.heartbeat()["queued"])
        self.activate()
        control.rebuild_state()
        self.write_ai({"mode": "online"})
        self.assertTrue(control.heartbeat()["queued"])
        path, payload = self.puts.call_args.args
        self.assertEqual(path, f"spectranox/presence/{KH}/{MACHINE}")
        self.assertEqual(set(payload), {"ts", "version", "edition", "mode", "tier", "live"})
        self.assertEqual(payload["mode"], "online")
        self.root_mode = False
        self.assertFalse(control.heartbeat()["queued"])
        self.root_mode = True
        self.write_ai({"diagnostics": "off"})
        self.assertFalse(control.heartbeat()["queued"])


    def test_the_presence_record_says_when_the_tool_wrappers_are_off_or_removed(self):
        self.activate()
        control.rebuild_state()
        self.assertEqual(control.scope_wrappers_state(), "")          # an open policy needs no wrappers
        self.set_record({"policy": {"mode": "allowlist", "allow": ["client.example"], "enforcement": "tools"}})
        control.rebuild_state()
        bin_dir = os.path.join(self.root, "bin")
        os.makedirs(bin_dir)
        with open(os.path.join(self.root, "lib", "scope-shims.list"), "w", encoding="utf-8") as fh:
            fh.write("nmap\nsqlmap\n")
        with mock.patch.dict(os.environ, {"SPECTRANOX_SCOPE_BIN": bin_dir}):
            self.assertEqual(control.scope_wrappers_state(), "missing")
            for name in ("nmap", "sqlmap"):
                os.symlink("spectranox-scope", os.path.join(bin_dir, name))
            self.assertEqual(control.scope_wrappers_state(), "ok")
            self.assertTrue(control.heartbeat()["queued"])
            self.assertEqual(self.puts.call_args.args[1]["scope"], "ok")
            os.unlink(os.path.join(bin_dir, "nmap"))
            os.symlink("/usr/bin/nmap", os.path.join(bin_dir, "nmap"))      # replaced by a direct link
            self.assertEqual(control.scope_wrappers_state(), "missing")
            open(os.path.join(self.root, "etc", "scope-shims.off"), "w").close()
            self.assertEqual(control.scope_wrappers_state(), "off")
            self.assertTrue(control.heartbeat()["queued"])
            self.assertEqual(self.puts.call_args.args[1]["scope"], "off")
        self.set_record({"policy": {"mode": "allowlist", "allow": ["client.example"], "enforcement": "ai"}})
        control.rebuild_state()
        self.assertEqual(control.scope_wrappers_state(), "")          # only the AI is checked: no wrappers needed


# --------------------------------------------------------------------------- #
# Daemon client
# --------------------------------------------------------------------------- #

class DaemonClient(SandboxCase):
    def test_a_missing_socket_raises_control_unavailable(self):
        with self.assertRaises(control.ControlUnavailable):
            control.call("ping")

    def test_a_system_without_local_sockets_raises_control_unavailable(self):
        self.patch(control, "socket", types.SimpleNamespace())
        with self.assertRaises(control.ControlUnavailable):
            control.call("ping")

    def test_call_returns_the_result_and_raises_control_error_with_the_code(self):
        if not hasattr(socket, "AF_UNIX"):
            self.skipTest("no AF_UNIX on this system")
        path = str(control.SOCKET_PATH)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(2)
        self.addCleanup(srv.close)

        def serve():
            for _ in range(2):
                conn, _ = srv.accept()
                with conn:
                    buf = b""
                    while b"\n" not in buf:
                        buf += conn.recv(4096)
                    req = json.loads(buf)
                    if req["op"] == "echo":
                        reply = {"ok": True, "result": req["args"]}
                    else:
                        reply = {"ok": False, "error": "unknown operation", "code": "bad_op"}
                    conn.sendall(json.dumps(reply).encode() + b"\n")

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.assertEqual(control.call("echo", {"a": 1}, timeout=5), {"a": 1})
        with self.assertRaises(control.ControlError) as cm:
            control.call("nope", timeout=5)
        self.assertEqual(cm.exception.code, "bad_op")
        t.join(5)

    def test_ack_notice_as_non_root_falls_back_to_the_daemon_without_raising(self):
        self.root_mode = False
        os.makedirs(control.CONTROL_DIR, exist_ok=True)
        self.patch(control, "READ_PATH", os.path.join(self.root, "no-such-dir-file", "x", "\0bad"))
        control.ack_notice("n1")


class FeatureNames(unittest.TestCase):
    """The database cannot hold a dot in a key, so license feature overrides arrive nested."""

    def test_nested_feature_overrides_become_dotted_names(self):
        flat = control.flatten_features({"ai": {"cloud": False, "byo": True}, "models": {"download": False},
                                         "ctf": True, "ai.offline": True})
        self.assertEqual(flat, {"ai.cloud": False, "ai.byo": True, "models.download": False,
                                "ctf": True, "ai.offline": True})

    def test_a_limit_flag_is_not_switched_off_with_the_features_a_bad_license_loses(self):
        self.assertIn("ai.cap_custom_local", control.RESTRICTION_FEATURES)
        base = control.DEFAULTS
        for status in ("revoked", "suspended", "expired", "stale"):
            lic = dict(control._default_license(), present=True, status=status, edition="student")
            feats = control._compute_entitlements({"license": lic, "config": {}}, base, base)["features"]
            self.assertIs(feats["ai.offline"], False, status)
            self.assertIs(feats["models.download"], False, status)
            self.assertIs(feats["ai.cap_custom_local"], True, status)      # the size limit stays

    def test_odd_feature_input_never_raises_and_is_dropped(self):
        self.assertEqual(control.flatten_features(None), {})
        self.assertEqual(control.flatten_features(["ai.cloud"]), {})
        self.assertEqual(control.flatten_features({"ai": {"cloud": [1, 2]}, 5: True, "": True}), {})
        deep = {"a": {"b": {"c": {"d": {"e": {"f": {"g": True}}}}}}}
        self.assertEqual(control.flatten_features(deep), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
