#!/usr/bin/env python3
"""Tests for spectranox_ai_settings.py and the spectranox-ai-settings command (spectranox-ai.py).

Every file lives in a temp folder; the hub's path constants are patched; the command runs as a
subprocess with SPECTRANOX_CONTROL_* and SPECTRANOX_GUARD_* pointing at temp folders. Only
loopback servers are used.
"""

import atexit
import base64
import hashlib
import hmac
import http.server
import importlib.util
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "spectranox-ai.py")

# Point every module at a throw-away folder before anything is imported, so no import ever
# looks at /etc/spectranox or /var/lib/spectranox.
_BOOT = tempfile.mkdtemp(prefix="spx-aiset-boot-")
atexit.register(shutil.rmtree, _BOOT, True)
for _name, _sub in (("SPECTRANOX_GUARD_ETC", "getc"), ("SPECTRANOX_GUARD_VAR", "gvar"),
                    ("SPECTRANOX_GUARD_RUN", "grun"), ("SPECTRANOX_CONTROL_ETC", "etc"),
                    ("SPECTRANOX_CONTROL_LIB", "lib"), ("SPECTRANOX_CONTROL_VAR", "var"),
                    ("SPECTRANOX_CONTROL_RUN", "run")):
    os.environ[_name] = os.path.join(_BOOT, _sub)
os.environ.pop("SPECTRANOX_CONTROL_CONFIG", None)
os.environ.pop("SPECTRANOX_GUARD_CONFIG", None)


def _load(name, filename):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


S = _load("spectranox_ai_settings", "spectranox_ai_settings.py")
hub = sys.modules["spectranox_control"]
guard = sys.modules["spectranox_guard"]

KEY = "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY"
OTHER_KEY = "ZZZZZ-FGHIJ-KLMNO-PQRST-UVWXY"
KH = guard.license_key_hash(KEY)
MACHINE = "a" * 32
BACKEND_KEYS = {"ok", "route", "provider", "base_url", "model", "headers", "label", "local", "tier",
                "options", "api_version", "allow_insecure"}
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0
HAVE_OPENSSL = shutil.which("openssl") is not None
ON_POSIX = os.name == "posix"


def entitlements(**over):
    ent = hub._static_entitlements()
    ent.update({"licensed": True, "status": "active", "edition": "student", "edition_label": "Free Edition",
                "max_tier": "4b", "max_params_b": 4.0})
    ent["features"] = dict(hub._EDITION_FEATURES)
    ent.update(over)
    return ent


def catalog_model(tier, version="1.0.0", cloud_id=None, size=None):
    m = {"tier": tier, "title": f"Spectranox Security AI {tier.upper()}", "version": version,
         "ollama_name": f"spectranox-security-ai:{tier}-v{version}", "context": 6144,
         "files": [{"name": f"w-{tier}.gguf", "role": "weights", "size": size or 1048576 * 100}]}
    if cloud_id:
        m["cloud"] = {"available": True, "id": cloud_id}
    return m


class Sandbox(unittest.TestCase):
    """Every test gets its own folders, patched hub and guard paths and an empty hello cache."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="spx-aiset-")
        self.root = Path(self._tmp.name)
        var, run, etc, lib = (self.root / "var", self.root / "run", self.root / "etc", self.root / "lib")
        for d in (var / "control", var / "settings", var / "models", run, etc, lib, self.root / "getc",
                  self.root / "gvar"):
            d.mkdir(parents=True, exist_ok=True)
        sp = hub._SPath
        consts = {
            "ETC_DIR": sp(str(etc)), "LIB_DIR": sp(str(lib)), "STATE_ROOT": sp(str(var)), "RUN_DIR": sp(str(run)),
            "CONTROL_DIR": sp(str(var / "control")), "SETTINGS_DIR": sp(str(var / "settings")),
            "MODELS_STATE_DIR": sp(str(var / "models")), "BAKED_CONFIG_PATH": sp(str(lib / "control.json")),
            "PUBLIC_CACHE": sp(str(var / "control" / "public.json")),
            "LICENSE_CACHE": sp(str(var / "control" / "license.json")),
            "STATE_PATH": sp(str(var / "control" / "state.json")),
            "REVS_PATH": sp(str(var / "control" / "revs.json")),
            "READ_PATH": sp(str(var / "control" / "notices-read.json")),
            "ACTIONS_DONE_PATH": sp(str(var / "control" / "actions-done.json")),
            "ERRORS_RATE_PATH": sp(str(var / "control" / "errors-rate.json")),
            "STATUS_PATH": sp(str(run / "status.json")), "SOCKET_PATH": sp(str(run / "control.sock")),
            "AI_SETTINGS_PATH": sp(str(var / "settings" / "ai.json")),
            "SECRETS_PATH": sp(str(var / "settings" / "secrets.json")),
        }
        for name, value in consts.items():
            p = mock.patch.object(hub, name, value)
            p.start()
            self.addCleanup(p.stop)
        for name, value in (("CONFIG_PATH", self.root / "getc" / "guard.json"),
                            ("LICENSE_STATE_PATH", self.root / "gvar" / "license.json"),
                            ("OS_VERSION_PATH", self.root / "getc" / "version")):
            p = mock.patch.object(guard, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(guard, "machine_id", lambda: MACHINE)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.dict(S._HELLO_CACHE, {}, clear=True)
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.dict(os.environ)
        p.start()
        self.addCleanup(p.stop)
        os.environ.pop("SPECTRANOX_AI_LEGACY", None)
        (self.root / "getc" / "guard.json").write_text(json.dumps({
            "license_url": "https://shop.example.test/buy", "support_url": "https://help.example.test/",
            "version": "1.4.0"}), encoding="utf-8")
        self.addCleanup(self._tmp.cleanup)
        self.write_state()

    # -- helpers ------------------------------------------------------------ #

    def write_state(self, *, ent=None, license=None, catalog=None, links=None, config=None):
        lic = hub._default_license()
        lic.update({"present": True, "key_hash": KH, "status": "active", "edition": "student"})
        lic.update(license or {})
        state = {"license": lic, "entitlements": ent or entitlements(),
                 "catalog": {"rev": 1, "models": catalog or {}}, "links": links or {}, "config": config or {}}
        hub.write_json(hub.STATE_PATH, state)
        return state

    def write_settings(self, **sections):
        s = json.loads(json.dumps(S.DEFAULT_SETTINGS))
        for key, value in sections.items():
            if isinstance(value, dict) and isinstance(s.get(key), dict):
                s[key] = hub.deep_merge(s[key], value)
            else:
                s[key] = value
        s["configured"] = True
        hub.write_json(hub.AI_SETTINGS_PATH, s)
        return s

    def write_installed(self, entries):
        hub.write_json(os.path.join(str(hub.MODELS_STATE_DIR), "installed.json"), entries)

    def link(self):
        S._write_secrets({"spectranox": {"cloud_token": S.cloud_token_for(KEY), "key_hash": KH}})

    def assertBackend(self, b):
        self.assertTrue(b.get("ok"), b)
        self.assertTrue(BACKEND_KEYS <= set(b), set(BACKEND_KEYS) - set(b))
        self.assertTrue({"num_ctx", "keep_alive", "max_tokens", "effort"} <= set(b["options"]))

    def assertFailure(self, b, code):
        self.assertFalse(b.get("ok"), b)
        self.assertEqual(b.get("code"), code, b)
        self.assertTrue(isinstance(b.get("error"), str) and b["error"].endswith("."), b)
        self.assertTrue(isinstance(b.get("fix"), str) and b["fix"], b)


# --------------------------------------------------------------------------- #
# Validation and the settings store
# --------------------------------------------------------------------------- #

class ValidationTests(Sandbox):

    def test_unknown_keys_are_dropped_and_bad_values_are_replaced_by_defaults(self):
        clean, problems = S.validate_settings({"mode": "sideways", "extra": 1, "online": {"provider": "openai",
                                                                                          "bogus": True}})
        self.assertEqual(clean["mode"], "offline")
        self.assertEqual(clean["online"]["provider"], "openai")
        self.assertNotIn("extra", clean)
        self.assertNotIn("bogus", clean["online"])
        self.assertTrue(any("mode" in p for p in problems))
        self.assertTrue(any("extra" in p for p in problems))

    def test_validate_settings_never_raises_on_hostile_input(self):
        deep = {}
        node = deep
        for _ in range(500):
            node["offline"] = {}
            node = node["offline"]
        hostile = [None, [], "x", 5, 1.5, True, {1: 2}, deep,
                   {"mode": ["offline"]}, {"offline": "text"}, {"offline": {"server": []}},
                   {"offline": {"num_ctx": True}}, {"offline": {"num_ctx": float("nan")}},
                   {"offline": {"num_ctx": 10 ** 30}}, {"offline": {"keep_alive": "5 minutes"}},
                   {"offline": {"model": "a" * 10000}}, {"offline": {"model": "bad\x00name"}},
                   {"offline": {"model": "rtl\u202eoverride"}}, {"providers": {"custom": {"allow_insecure": "yes"}}},
                   {"providers": {"custom": {"base_url": "http://user:pw@example.test"}}},
                   {"models_dir": "../../etc"}, {"updated": {"x": 1}}, {"schema": 99},
                   {"diagnostics": None}, {"providers": None}, {"\x07bell": 1}]
        for candidate in hostile:
            clean, problems = S.validate_settings(candidate)
            self.assertEqual(set(clean), set(S.DEFAULT_SETTINGS), candidate if not isinstance(candidate, dict)
                             or candidate is not deep else "deep")
            self.assertEqual(clean["schema"], 1)
            self.assertIsInstance(problems, list)
        json.dumps(S.validate_settings({"offline": {"model": "bad\x00name"}})[0])

    def test_hostile_values_fall_back_to_their_defaults(self):
        clean, problems = S.validate_settings({"offline": {"model": "a" * 201, "num_ctx": True, "keep_alive": "x"},
                                               "providers": {"custom": {"base_url": "http://u:p@h.test",
                                                                        "allow_insecure": "yes"}},
                                               "models_dir": "relative/path"})
        self.assertEqual(clean["offline"]["model"], "")
        self.assertEqual(clean["offline"]["num_ctx"], 0)
        self.assertEqual(clean["offline"]["keep_alive"], "")
        self.assertEqual(clean["providers"]["custom"]["base_url"], "")
        self.assertIs(clean["providers"]["custom"]["allow_insecure"], False)
        self.assertEqual(clean["models_dir"], "")
        self.assertGreaterEqual(len(problems), 6)

    def test_a_200_character_string_is_kept_and_a_201_character_one_is_refused(self):
        self.assertEqual(S.validate_settings({"offline": {"model": "m" * 200}})[0]["offline"]["model"], "m" * 200)
        self.assertEqual(S.validate_settings({"offline": {"model": "m" * 201}})[0]["offline"]["model"], "")

    def test_urls_must_be_http_or_https_with_a_host_and_no_password(self):
        good = ["http://192.168.1.5:11434", "https://api.example.test/v1", ""]
        bad = ["ftp://example.test", "example.test", "http://", "https://:80", "http://a b.test",
               "http://user:pw@example.test", "http://example.test:99999", "javascript:alert(1)", 5, None]
        for url in good:
            self.assertTrue(S.check_url(url)[0], url)
        for url in bad:
            self.assertFalse(S.check_url(url)[0], url)

    def test_model_sizes_are_normalized_and_unknown_sizes_refused(self):
        clean, _ = S.validate_settings({"offline": {"tier": "4B"}, "providers": {"spectranox": {"model": " 24b"}}})
        self.assertEqual(clean["offline"]["tier"], "4b")
        self.assertEqual(clean["providers"]["spectranox"]["model"], "24b")
        clean, problems = S.validate_settings({"offline": {"tier": "5b"}})
        self.assertEqual(clean["offline"]["tier"], "auto")
        self.assertTrue(problems)

    def test_load_settings_gives_the_defaults_when_the_file_is_missing_or_corrupt(self):
        self.assertEqual(S.load_settings(), S.DEFAULT_SETTINGS)
        Path(hub.AI_SETTINGS_PATH).write_text("{not json", encoding="utf-8")
        self.assertEqual(S.load_settings(), S.DEFAULT_SETTINGS)
        Path(hub.AI_SETTINGS_PATH).write_text('{"mode": "online", "offline": {"tier": "2b"}}', encoding="utf-8")
        s = S.load_settings()
        self.assertEqual((s["mode"], s["offline"]["tier"], s["offline"]["source"]), ("online", "2b", "auto"))

    def test_save_settings_marks_the_file_configured_and_writes_it_world_readable(self):
        out = S.save_settings({"mode": "online"})
        self.assertIs(out["configured"], True)
        self.assertIsNotNone(hub.parse_time(out["updated"]))
        on_disk = json.loads(Path(hub.AI_SETTINGS_PATH).read_text(encoding="utf-8"))
        self.assertEqual(on_disk["mode"], "online")
        if ON_POSIX:
            self.assertEqual(stat.S_IMODE(os.stat(hub.AI_SETTINGS_PATH).st_mode), 0o644)

    def test_set_value_coerces_text_and_refuses_unknown_keys_and_bad_values(self):
        self.assertEqual(S.set_value("offline.num_ctx", "4096")["offline"]["num_ctx"], 4096)
        self.assertIs(S.set_value("online.fallback_offline", "off")["online"]["fallback_offline"], False)
        self.assertEqual(S.set_value("offline.tier", "8B")["offline"]["tier"], "8b")
        with self.assertRaises(KeyError):
            S.set_value("offline.nothing", "1")
        with self.assertRaises(KeyError):
            S.set_value("configured", "false")
        with self.assertRaises(ValueError):
            S.set_value("offline.num_ctx", "lots")
        self.assertEqual(S.load_settings()["offline"]["num_ctx"], 4096)

    def test_reset_removes_the_settings_and_keeps_the_saved_keys(self):
        S.save_settings({"mode": "online"})
        S.set_secret("openai", "sk-abcdefghijklmnop")
        S.reset_settings()
        self.assertFalse(os.path.exists(hub.AI_SETTINGS_PATH))
        self.assertTrue(S.secret_status()["openai"]["set"])
        S.reset_settings()          # a second reset is harmless

    def test_the_default_route_holds_until_settings_are_saved_or_when_legacy_is_forced(self):
        self.assertTrue(S.is_default_route())
        S.save_settings({})
        self.assertFalse(S.is_default_route())
        os.environ["SPECTRANOX_AI_LEGACY"] = "1"
        self.assertTrue(S.is_default_route())
        self.assertTrue(S.is_default_route({"configured": True}))


# --------------------------------------------------------------------------- #
# Secrets and the cloud link
# --------------------------------------------------------------------------- #

class SecretTests(Sandbox):

    @unittest.skipUnless(ON_POSIX, "file modes are POSIX")
    def test_the_secrets_file_is_created_0600_even_with_an_open_umask_and_a_leftover_temp_file(self):
        tmp = f"{hub.SECRETS_PATH}.tmp-{os.getpid()}"
        Path(tmp).write_text("old", encoding="utf-8")
        os.chmod(tmp, 0o666)
        old = os.umask(0)
        try:
            S.set_secret("openai", "sk-proj-abcdefgh1234")
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(hub.SECRETS_PATH).st_mode), 0o600)
        self.assertFalse(os.path.exists(tmp))
        self.assertEqual(S.load_secrets()["openai"]["api_key"], "sk-proj-abcdefgh1234")

    def test_secret_status_never_returns_a_key_and_hints_only_the_last_four_characters(self):
        S.set_secret("openai", "sk-proj-abcdefgh1234")
        S.set_secret("anthropic", "short-key")
        st = S.secret_status()
        self.assertEqual(st["openai"], {"set": True, "hint": "\u20261234"})
        self.assertEqual(st["anthropic"], {"set": True, "hint": ""})
        self.assertEqual(st["custom"], {"set": False, "hint": ""})
        self.assertEqual(st["spectranox"], {"linked": False})
        text = json.dumps(st)
        self.assertNotIn("abcdefgh", text)
        self.assertNotIn("short-key", text)

    def test_an_empty_key_deletes_and_bad_providers_or_keys_are_refused(self):
        S.set_secret("custom", "token-abcdefghijkl")
        S.set_secret("custom", "")
        self.assertNotIn("custom", S.load_secrets())
        with self.assertRaises(ValueError):
            S.set_secret("spectranox", "x" * 20)
        with self.assertRaises(ValueError):
            S.set_secret("openai", "has a space")
        with self.assertRaises(ValueError):
            S.set_secret("openai", "x" * 5000)

    def test_the_cloud_token_is_the_hmac_of_the_normalized_license_key(self):
        expected = hmac.new(KEY.encode("ascii"), b"spectranox-cloud-v1", hashlib.sha256).hexdigest()
        self.assertEqual(S.cloud_token_for(KEY), expected)
        self.assertEqual(S.cloud_token_for(KEY.lower().replace("-", " ")), expected)
        self.assertEqual(len(expected), 64)

    def test_link_cloud_stores_the_token_and_key_hash_and_never_the_key(self):
        result = S.link_cloud(KEY.lower())
        self.assertTrue(result["ok"], result)
        raw = Path(hub.SECRETS_PATH).read_text(encoding="utf-8")
        self.assertNotIn(KEY, raw)
        self.assertNotIn(KEY.replace("-", ""), raw)
        self.assertEqual(S.load_secrets()["spectranox"], {"cloud_token": S.cloud_token_for(KEY), "key_hash": KH})
        self.assertTrue(S.secret_status()["spectranox"]["linked"])
        # what the hub expects to find
        self.assertTrue(hub._cloud_linked(KH))
        S.unlink_cloud()
        self.assertNotIn("spectranox", S.load_secrets())

    def test_link_cloud_refuses_another_key_a_malformed_key_and_a_device_without_a_license(self):
        self.assertFalse(S.link_cloud(OTHER_KEY)["ok"])
        self.assertFalse(S.link_cloud("ABCDE")["ok"])
        self.assertFalse(S.link_cloud(None)["ok"])
        self.assertFalse(os.path.exists(hub.SECRETS_PATH))
        self.write_state(license={"key_hash": "", "status": "unlicensed", "present": False})
        result = S.link_cloud(KEY)
        self.assertFalse(result["ok"])
        self.assertIn("No license is activated", result["reason"])

    def test_on_license_activated_links_with_the_guard_record_and_never_raises(self):
        self.write_state(license={"key_hash": "", "status": "unlicensed", "present": False})
        S.on_license_activated(KEY, {"key_hash": KH, "status": "active"})
        self.assertEqual(S.load_secrets()["spectranox"]["key_hash"], KH)
        S.on_license_activated(None, None)
        S.on_license_activated(12345, {"key_hash": 5})


# --------------------------------------------------------------------------- #
# resolve_backend
# --------------------------------------------------------------------------- #

class RouteTests(Sandbox):

    def test_unconfigured_settings_give_the_legacy_backend_with_every_key(self):
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["route"], b["provider"], b["base_url"], b["model"], b["tier"]),
                         ("ollama", "builtin", "", "", None))
        self.assertIs(b["legacy"], True)
        self.assertIs(b["auto"], True)

    def test_the_license_check_comes_before_the_default_route(self):
        for status, word in (("revoked", "revoked"), ("expired", "expired"), ("stale", "check its license"),
                             ("suspended", "suspended")):
            b = S.resolve_backend(ent=entitlements(status=status))
            self.assertFailure(b, "license")
            self.assertIn(word, b["error"])
        b = S.resolve_backend(ent=entitlements(device_blocked=True))
        self.assertFailure(b, "license")
        self.assertIn("blocked", b["error"])

    def test_legacy_mode_skips_the_settings_but_never_the_license_check(self):
        self.write_settings(mode="online")
        self.write_state(ent=entitlements())
        os.environ["SPECTRANOX_AI_LEGACY"] = "1"
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertTrue(b["legacy"])
        # An environment variable anyone can set must not switch a revoked license back on.
        for status in ("revoked", "expired", "suspended", "stale"):
            self.write_state(ent=entitlements(status=status))
            self.assertFailure(S.resolve_backend(), "license")
        self.write_state(ent=entitlements(device_blocked=True))
        self.assertFailure(S.resolve_backend(), "license")

    def test_the_expired_message_points_at_the_vendor_page(self):
        self.write_state(ent=entitlements(status="expired"))
        b = S.resolve_backend()
        self.assertIn("https://shop.example.test/buy", b["fix"])

    def test_offline_needs_the_offline_feature(self):
        self.write_settings(offline={"source": "builtin"})
        feats = dict(hub._EDITION_FEATURES, **{"ai.offline": False})
        self.assertFailure(S.resolve_backend(ent=entitlements(features=feats)), "feature")

    def test_offline_auto_with_nothing_installed_leaves_the_choice_to_the_assistant(self):
        self.write_settings()
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["base_url"], b["model"], b["tier"], b["auto"], b["legacy"]), ("", "", None, True, False))

    def test_offline_auto_picks_the_recommended_installed_model_within_the_edition(self):
        self.write_settings(offline={"source": "builtin"})
        self.write_installed({"m15": {"tier": "1.5b", "version": "1.0.0", "ollama_name": "spx:1.5b"},
                              "m4": {"tier": "4b", "version": "1.0.0", "ollama_name": "spx:4b"},
                              "m8": {"tier": "8b", "version": "1.0.0", "ollama_name": "spx:8b"}})
        big = {"accelerated_vram_mb": 24000, "ram_mb": 64000, "cpu": {"threads": 16, "avx2": True},
               "storage": {"free_mb": 500000}}
        with mock.patch.object(S, "_detect_hw", lambda *_a, **_k: big):
            b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["base_url"], b["model"], b["tier"]), ("http://127.0.0.1:11434", "spx:4b", "4b"))
        self.assertEqual(b["label"], "On this device: Spectranox 4B")

    def test_a_model_size_above_the_edition_is_refused_with_code_tier(self):
        self.write_settings(offline={"source": "builtin", "tier": "8b"})
        b = S.resolve_backend()
        self.assertFailure(b, "tier")
        self.assertIn("Free Edition includes models up to 4B", b["error"])

    def test_a_chosen_size_that_is_not_installed_is_reported(self):
        self.write_settings(offline={"source": "builtin", "tier": "2b"})
        self.assertFailure(S.resolve_backend(), "not_installed")

    def test_a_chosen_size_that_is_installed_uses_its_model_and_catalog_context(self):
        self.write_state(catalog={"m2": dict(catalog_model("2b"), context=8192)})
        self.write_settings(offline={"source": "builtin", "tier": "2b", "keep_alive": "10m"})
        self.write_installed({"m2": {"tier": "2b", "version": "1.0.0", "ollama_name": "spx:2b"}})
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["model"], b["options"]["num_ctx"], b["options"]["keep_alive"]), ("spx:2b", 8192, "10m"))

    def test_an_exact_model_name_wins_over_the_size(self):
        self.write_settings(offline={"source": "builtin", "tier": "2b", "model": "llama3.2:3b", "num_ctx": 4096})
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["model"], b["tier"], b["options"]["num_ctx"]), ("llama3.2:3b", None, 4096))

    def test_an_exact_model_name_of_a_catalog_model_above_the_edition_is_refused(self):
        self.write_installed({"m8": {"tier": "8b", "version": "1.0.0", "ollama_name": "spx:8b"}})
        self.write_settings(offline={"source": "builtin", "model": "spx:8b"})
        self.assertFailure(S.resolve_backend(), "tier")

    def test_a_local_server_needs_its_feature_and_an_address(self):
        self.write_settings(offline={"source": "local_server"})
        self.assertFailure(S.resolve_backend(), "address")
        feats = dict(hub._EDITION_FEATURES, **{"ai.local_server": False})
        self.write_settings(offline={"source": "local_server", "server": {"base_url": "http://192.168.1.9:11434"}})
        self.assertFailure(S.resolve_backend(ent=entitlements(features=feats)), "feature")

    def test_a_local_server_must_be_on_this_machine_or_the_local_network(self):
        def resolver(host, timeout=3.0):
            # stands in for name resolution: the test never looks a name up for real
            return {"gpu-box.example.com": ["10.1.2.3"], "public.example.com": ["93.184.216.34"],
                    "mixed.example.com": ["10.0.0.5", "93.184.216.34"]}.get(host, [])
        ok_urls = ["http://192.168.1.20:11434", "http://localhost:11434", "http://ollama:11434",
                   "http://10.0.2.2:11434", "http://127.0.0.1:8080", "http://gpu-box.example.com:11434",
                   "http://[::1]:11434", "http://printer.lan:8080"]
        bad_urls = ["http://8.8.8.8:11434", "https://public.example.com", "http://mixed.example.com",
                    "http://does-not-resolve.example.com"]
        with mock.patch.object(S, "_resolve_host", resolver):
            for url in ok_urls:
                self.write_settings(offline={"source": "local_server", "server": {"base_url": url, "model": "m"}})
                b = S.resolve_backend()
                self.assertBackend(b)
                self.assertEqual((b["provider"], b["route"], b["base_url"], b["model"]),
                                 ("local_server", "ollama", url, "m"))
            for url in bad_urls:
                self.write_settings(offline={"source": "local_server", "server": {"base_url": url}})
                b = S.resolve_backend()
                self.assertFailure(b, "address")
                self.assertIn("not on this computer or your local network", b["error"])
                self.assertIn("Custom server", b["fix"])

    def test_an_openai_compatible_local_server_uses_the_openai_route(self):
        self.write_settings(offline={"source": "local_server",
                                     "server": {"kind": "openai", "base_url": "http://192.168.1.20:8000/v1"}})
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["route"], b["model"], b["headers"]), ("openai", "", {}))

    # -- Spectranox Cloud --------------------------------------------------- #

    def cloud_state(self, **ent_over):
        return self.write_state(ent=entitlements(**ent_over),
                                config={"endpoints": {"cloud": ["https://gw.example.test"]}},
                                catalog={"m4": catalog_model("4b", cloud_id="spectranox-security-4b")})

    def test_spectranox_cloud_obeys_the_kill_switch_and_the_feature(self):
        self.write_settings(mode="online")
        self.link()
        self.cloud_state(kill={"cloud": True, "downloads": False, "byo": False})
        self.assertFailure(S.resolve_backend(), "feature")
        self.cloud_state(features=dict(hub._EDITION_FEATURES, **{"ai.cloud": False}))
        self.assertFailure(S.resolve_backend(), "feature")

    def test_spectranox_cloud_needs_the_cloud_link(self):
        self.write_settings(mode="online")
        self.cloud_state()
        b = S.resolve_backend()
        self.assertFailure(b, "cloud_link")
        self.assertIn("Settings > License", b["fix"])
        # a token for another license does not count
        S._write_secrets({"spectranox": {"cloud_token": "0" * 64, "key_hash": "f" * 32}})
        self.assertFailure(S.resolve_backend(), "cloud_link")

    def test_spectranox_cloud_with_no_credits_left_says_where_to_buy_them(self):
        self.write_settings(mode="online")
        self.link()
        self.cloud_state(credits={"balance": 0, "updated": "2026-12-20T10:00:00Z"})
        b = S.resolve_backend()
        self.assertFailure(b, "credits")
        self.assertIn("https://shop.example.test/buy", b["fix"])
        # an unknown balance does not block
        self.cloud_state(credits={"balance": 0, "updated": None})
        self.assertTrue(S.resolve_backend()["ok"])

    def test_spectranox_cloud_uses_the_signed_gateway_and_the_contract_headers(self):
        self.write_settings(mode="online")
        self.link()
        self.cloud_state(credits={"balance": 50, "updated": "2026-12-20T10:00:00Z"})
        with mock.patch.object(S, "_gateway_hello", side_effect=AssertionError("no hello for a signed URL")):
            b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["route"], b["provider"], b["base_url"], b["model"], b["tier"], b["local"]),
                         ("spectranox", "spectranox", "https://gw.example.test/v1", "spectranox-security-4b", "4b",
                          False))
        self.assertEqual(b["headers"]["Authorization"], f"Bearer spx1.{KH}.{S.cloud_token_for(KEY)}")
        self.assertEqual(b["headers"]["X-Spectranox-Machine"], MACHINE)
        self.assertEqual(b["headers"]["X-Spectranox-Version"], "1.4.0")
        self.assertEqual(b["label"], "Spectranox Cloud: 4B")

    def test_spectranox_cloud_caps_the_size_to_the_edition_and_names_uncatalogued_sizes(self):
        self.write_settings(mode="online", providers={"spectranox": {"model": "24b"}})
        self.link()
        self.cloud_state()
        self.assertEqual(S.resolve_backend()["tier"], "4b")
        self.write_settings(mode="online", providers={"spectranox": {"model": "2b"}})
        b = S.resolve_backend()
        self.assertEqual((b["tier"], b["model"]), ("2b", "spectranox-2b"))

    def test_spectranox_cloud_without_any_gateway_address_reports_code_gateway(self):
        self.write_settings(mode="online")
        self.link()
        self.write_state()
        self.assertFailure(S.resolve_backend(), "gateway")

    def test_without_secrets_the_backend_is_the_same_minus_the_secret_headers(self):
        self.write_settings(mode="online")
        self.link()
        self.cloud_state()
        full = S.resolve_backend()
        bare = S.resolve_backend(with_secrets=False)
        self.assertNotIn("Authorization", bare["headers"])
        full["headers"].pop("Authorization")
        self.assertEqual(full, bare)
        S.set_secret("anthropic", "sk-ant-abcdefghijklmnop")
        self.write_settings(mode="online", online={"provider": "anthropic"})
        full, bare = S.resolve_backend(), S.resolve_backend(with_secrets=False)
        self.assertEqual(bare["headers"], {})
        full["headers"] = {}
        self.assertEqual(full, bare)


@unittest.skipUnless(HAVE_OPENSSL, "openssl is needed to sign gateway answers")
class GatewayHelloTests(Sandbox):
    """An address from the unsigned links list is used only after the gateway proves its identity."""

    def setUp(self):
        super().setUp()
        self.priv = self.root / "gw.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.priv)], check=True,
                       capture_output=True)
        self.pub = subprocess.run(["openssl", "pkey", "-in", str(self.priv), "-pubout"], check=True,
                                  capture_output=True, text=True).stdout
        other = self.root / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(other)], check=True,
                       capture_output=True)
        self.other_priv = other
        self.calls = []

    def sign(self, message: bytes, key) -> bytes:
        msg = self.root / "msg.bin"
        sig = self.root / "sig.bin"
        msg.write_bytes(message)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(msg),
                        "-out", str(sig)], check=True, capture_output=True)
        return sig.read_bytes()

    def hello(self, key=None, host_override=None):
        def fake(base_url, nonce, timeout=5.0):
            self.calls.append(base_url)
            host = host_override or hub._host_port(base_url)
            ts = int(time.time())
            message = b"spectranox-gateway-v1\n" + host.encode() + b"\n" + nonce.encode() + b"\n" + str(ts).encode()
            sig = self.sign(message, key or self.priv)
            return {"host": host, "nonce": nonce, "ts": ts, "sig": base64.b64encode(sig).decode()}
        return fake

    def setup_links(self):
        self.write_settings(mode="online")
        self.link()
        self.write_state(config={"endpoints": {"cloud": [], "cloud_keys": [self.pub]}},
                         links={"gateway": ["https://gw-new.example.test", "https://gw-two.example.test"]})

    def test_a_linked_gateway_that_proves_its_identity_is_used_and_remembered(self):
        self.setup_links()
        with mock.patch.object(S, "_gateway_hello", self.hello()):
            b = S.resolve_backend()
            self.assertBackend(b)
            self.assertEqual(b["base_url"], "https://gw-new.example.test/v1")
            S.resolve_backend()
        self.assertEqual(self.calls, ["https://gw-new.example.test"])

    def test_a_linked_gateway_signed_by_an_unknown_key_or_for_another_host_is_not_used(self):
        self.setup_links()
        with mock.patch.object(S, "_gateway_hello", self.hello(key=self.other_priv)):
            self.assertFailure(S.resolve_backend(), "gateway")
        with mock.patch.object(S, "_gateway_hello", self.hello(host_override="evil.example.test")):
            self.assertFailure(S.resolve_backend(), "gateway")

    def test_the_hello_request_reads_the_gateway_answer_over_http(self):
        answer = {"host": "x", "nonce": "n", "ts": 1, "sig": "AA=="}

        class Handler(http.server.BaseHTTPRequestHandler):
            seen = []

            def do_GET(self):
                Handler.seen.append(self.path)
                if self.path.startswith("/v1/hello?nonce="):
                    body = json.dumps(answer).encode()
                    self.send_response(200)
                else:
                    body = b"no"
                    self.send_response(404)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            self.assertEqual(S._gateway_hello(base, "abc123"), answer)
            self.assertEqual(Handler.seen[-1], "/v1/hello?nonce=abc123")
            self.assertIsNone(S._gateway_hello(base + "/missing", "abc"))
        finally:
            server.shutdown()
            server.server_close()


class OwnKeyRouteTests(Sandbox):

    def test_openai_needs_a_key_and_a_model_and_uses_the_preset_address(self):
        self.write_settings(mode="online", online={"provider": "openai"})
        b = S.resolve_backend()
        self.assertFailure(b, "key")
        # The window's step is the fix; the command for it is a field of its own, which only a
        # terminal program shows.
        self.assertEqual(b["fix"], "Save one under Settings > AI > Online provider.")
        self.assertEqual(b["command"], "spectranox-ai-settings key openai")
        S.set_secret("openai", "sk-proj-abcdefgh1234")
        self.assertFailure(S.resolve_backend(), "model")
        self.write_settings(mode="online", online={"provider": "openai"}, providers={"openai": {"model": "gpt-5"}})
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["route"], b["base_url"], b["model"], b["headers"]),
                         ("openai", "https://api.openai.com/v1", "gpt-5",
                          {"Authorization": "Bearer sk-proj-abcdefgh1234"}))
        self.write_settings(mode="online", online={"provider": "openai"},
                            providers={"openai": {"model": "gpt-5", "base_url": "https://proxy.example.test/v1"}})
        self.assertEqual(S.resolve_backend()["base_url"], "https://proxy.example.test/v1")

    def test_claude_uses_x_api_key_the_default_model_the_api_version_and_the_effort(self):
        S.set_secret("anthropic", "sk-ant-abcdefghijklmnop")
        self.write_settings(mode="online", online={"provider": "anthropic"},
                            providers={"anthropic": {"effort": "high"}})
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["route"], b["base_url"], b["model"], b["api_version"], b["options"]["effort"]),
                         ("anthropic", "https://api.anthropic.com", "claude-opus-5-5", "2026-10-21", "high"))
        self.assertEqual(b["headers"], {"x-api-key": "sk-ant-abcdefghijklmnop"})

    def test_own_key_providers_obey_the_kill_switch_and_the_feature(self):
        S.set_secret("anthropic", "sk-ant-abcdefghijklmnop")
        self.write_settings(mode="online", online={"provider": "anthropic"})
        self.write_state(ent=entitlements(kill={"cloud": False, "downloads": False, "byo": True}))
        self.assertFailure(S.resolve_backend(), "feature")
        self.write_state(ent=entitlements(features=dict(hub._EDITION_FEATURES, **{"ai.byo": False})))
        self.assertFailure(S.resolve_backend(), "feature")

    def test_a_custom_server_needs_an_address_and_a_model_and_its_key_is_optional(self):
        self.write_settings(mode="online", online={"provider": "custom"})
        self.assertFailure(S.resolve_backend(), "address")
        self.write_settings(mode="online", online={"provider": "custom"},
                            providers={"custom": {"base_url": "http://203.0.113.5:8000/v1"}})
        self.assertFailure(S.resolve_backend(), "model")
        self.write_settings(mode="online", online={"provider": "custom"},
                            providers={"custom": {"base_url": "http://203.0.113.5:8000/v1", "model": "qwen",
                                                  "label": "Lab box", "allow_insecure": True}})
        b = S.resolve_backend()
        self.assertBackend(b)
        self.assertEqual((b["route"], b["provider"], b["headers"], b["allow_insecure"], b["label"]),
                         ("openai", "custom", {}, True, "Lab box: qwen"))
        S.set_secret("custom", "token-abcdefghijkl")
        self.assertEqual(S.resolve_backend()["headers"], {"Authorization": "Bearer token-abcdefghijkl"})
        self.write_settings(mode="online", online={"provider": "custom"},
                            providers={"custom": {"base_url": "https://c.example.test", "model": "m",
                                                  "kind": "anthropic"}})
        self.assertEqual(S.resolve_backend()["headers"], {"x-api-key": "token-abcdefghijkl"})

    def test_offline_fallback_resolves_the_same_settings_in_offline_mode(self):
        self.write_settings(mode="online", online={"provider": "openai"})
        self.assertFalse(S.resolve_backend()["ok"])
        b = S.offline_fallback()
        self.assertBackend(b)
        self.assertEqual(b["provider"], "builtin")

    def test_resolve_backend_never_raises_on_a_corrupt_state_or_settings_file(self):
        Path(hub.STATE_PATH).write_text("[1, 2", encoding="utf-8")
        Path(hub.AI_SETTINGS_PATH).write_text('{"configured": true, "mode": 5}', encoding="utf-8")
        b = S.resolve_backend()
        self.assertIn("ok", b)
        with mock.patch.object(hub, "entitlements", side_effect=RuntimeError("boom")):
            self.assertFailure(S.resolve_backend(), "internal")

    def test_describe_says_what_the_assistant_uses_in_plain_words(self):
        d = S.describe()
        self.assertEqual(set(d), {"mode", "provider", "provider_label", "model", "tier", "label", "ok", "code",
                                  "error", "fix", "command", "default_route"})
        self.assertTrue(d["default_route"])
        self.write_settings(mode="online", online={"provider": "openai"})
        d = S.describe()
        self.assertEqual((d["provider"], d["provider_label"], d["ok"]), ("openai", "OpenAI", False))
        self.assertTrue(d["error"] and d["fix"])

    def test_local_models_are_capped_at_the_edition_with_fifteen_percent_slack(self):
        ent = entitlements()
        self.assertEqual(S.local_model_allowed("x", None, ent), (True, ""))
        self.assertTrue(S.local_model_allowed("x", 4.3, ent)[0])
        ok, why = S.local_model_allowed("llama3.1:8b", 8.0, ent)
        self.assertFalse(ok)
        self.assertIn("Free Edition includes models up to 4B", why)
        off = entitlements(features=dict(hub._EDITION_FEATURES, **{"ai.cap_custom_local": False}))
        self.assertTrue(S.local_model_allowed("x", 70, off)[0])


# --------------------------------------------------------------------------- #
# tiers_view
# --------------------------------------------------------------------------- #

class TierViewTests(Sandbox):
    HW = {"accelerated_vram_mb": 0, "ram_mb": 8000, "cpu": {"threads": 8, "avx2": True},
          "storage": {"free_mb": 100000}}

    def setUp(self):
        super().setUp()
        self.write_state(ent=entitlements(edition="security", edition_label="Security Edition", max_tier="24b",
                                          max_params_b=24.0),
                         catalog={"m15": catalog_model("1.5b", "1.2.0", cloud_id="spectranox-1.5b"),
                                  "m2": catalog_model("2b", "1.0.0"), "m4": catalog_model("4b", "1.0.0"),
                                  "m8": catalog_model("8b", "1.0.0"), "m48": catalog_model("48b", "1.0.0")})
        self.installed = {"m15": {"tier": "1.5b", "version": "1.0.0", "ollama_name": "spx:1.5b-v1.0.0"},
                          "m2": {"tier": "2b", "version": "1.0.0", "ollama_name": "spx:2b-v1.0.0"}}

    def test_every_tier_gets_one_row_with_the_contract_state(self):
        self.write_settings(offline={"source": "builtin", "tier": "2b"})
        rows = S.tiers_view(hw=self.HW, installed_map=self.installed)
        self.assertEqual([r["id"] for r in rows], list(hub.TIER_IDS))
        states = {r["id"]: r["state"] for r in rows}
        self.assertEqual(states, {"1.5b": "update", "2b": "active", "4b": "available", "8b": "too_large",
                                  "16b": "unreleased", "24b": "unreleased", "48b": "locked", "72b": "locked",
                                  "92b": "locked"})
        keys = {"id", "label", "params_b", "state", "allowed", "lock_reason", "fit", "speed", "fit_reason",
                "disk_ok", "installed", "installed_version", "model_id", "available", "version",
                "update_available", "size_mb", "active", "recommended", "cloud"}
        for r in rows:
            self.assertEqual(set(r), keys)
        by = {r["id"]: r for r in rows}
        self.assertTrue(by["1.5b"]["update_available"])
        self.assertEqual((by["1.5b"]["installed_version"], by["1.5b"]["version"]), ("1.0.0", "1.2.0"))
        self.assertTrue(by["1.5b"]["cloud"])
        self.assertIn("Security Edition includes models up to 24B", by["48b"]["lock_reason"])
        self.assertEqual(by["4b"]["size_mb"], 100)
        self.assertEqual([r["id"] for r in rows if r["active"]], ["2b"])

    def test_before_any_setting_is_saved_the_default_installed_model_is_the_one_in_use(self):
        Path(str(hub.AI_SETTINGS_PATH)).unlink(missing_ok=True)       # the default route
        installed = json.loads(json.dumps(self.installed))
        rows = S.tiers_view(hw=self.HW, installed_map=installed)
        self.assertEqual([r["id"] for r in rows if r["active"]], [])   # no model was made the default
        first = sorted(installed)[0]
        installed[first]["default"] = True
        rows = S.tiers_view(hw=self.HW, installed_map=installed)
        self.assertEqual([r["id"] for r in rows if r["active"]], [installed[first]["tier"]])
        self.assertEqual({r["id"]: r["state"] for r in rows}[installed[first]["tier"]], "active")

    def test_at_most_one_row_is_recommended(self):
        rows = S.tiers_view(hw=self.HW, installed_map=self.installed)
        self.assertEqual([r["id"] for r in rows if r["recommended"]], ["4b"])
        tiny = {"accelerated_vram_mb": 0, "ram_mb": 1000, "cpu": {"threads": 1}, "storage": {"free_mb": 0}}
        rows = S.tiers_view(hw=tiny, installed_map={})
        self.assertEqual([r["id"] for r in rows if r["recommended"]], [])
        self.assertEqual({r["id"]: r["state"] for r in rows}["4b"], "too_large")

    def test_a_missing_model_manager_counts_as_nothing_installed(self):
        real = S._optional
        with mock.patch.object(S, "_optional", lambda name: None if name == "spectranox_models" else real(name)):
            rows = S.tiers_view(hw=self.HW)
        self.assertFalse(any(r["installed"] for r in rows))

    def test_the_cloud_tier_is_active_when_spectranox_cloud_is_chosen(self):
        self.write_settings(mode="online", providers={"spectranox": {"model": "1.5b"}})
        self.link()
        rows = S.tiers_view(hw=self.HW, installed_map=self.installed)
        self.assertEqual([r["id"] for r in rows if r["active"]], ["1.5b"])


# --------------------------------------------------------------------------- #
# The command
# --------------------------------------------------------------------------- #

class FakeDaemon:
    """A loopback control socket that records requests and answers from a table."""

    def __init__(self, path, answers):
        self.path = path
        self.answers = answers
        self.requests = []
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(path)
        self.sock.listen(8)
        self.stop = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                buf = b""
                while b"\n" not in buf:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                try:
                    req = json.loads(buf.split(b"\n", 1)[0])
                except ValueError:
                    continue
                self.requests.append(req)
                answer = self.answers.get(req.get("op"), {"ok": False, "code": "unknown", "error": "unknown op"})
                conn.sendall((json.dumps(answer) + "\n").encode())

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


@unittest.skipUnless(ON_POSIX and hasattr(socket, "AF_UNIX"), "the command runs on Linux")
class CommandTests(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="spx-aicli-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o755)
        self.dirs = {k: self.root / k for k in ("var", "run", "etc", "lib", "getc", "gvar", "grun", "home")}
        for d in self.dirs.values():
            d.mkdir(parents=True)
            os.chmod(d, 0o777)
        (self.dirs["var"] / "control").mkdir()
        (self.dirs["var"] / "settings").mkdir()
        os.chmod(self.dirs["var"] / "settings", 0o755)
        (self.dirs["getc"] / "guard.json").write_text(json.dumps({"license_url": "https://shop.example.test/buy"}),
                                                     encoding="utf-8")
        lic = hub._default_license()
        lic.update({"present": True, "key_hash": KH, "status": "active", "edition": "student"})
        state = {"license": lic, "entitlements": entitlements(), "catalog": {"rev": 1, "models": {}},
                 "links": {}, "config": {}}
        (self.dirs["var"] / "control" / "state.json").write_text(json.dumps(state), encoding="utf-8")
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1",
                    "HOME": str(self.dirs["home"]), "LANG": "C.UTF-8",
                    "SPECTRANOX_CONTROL_VAR": str(self.dirs["var"]), "SPECTRANOX_CONTROL_RUN": str(self.dirs["run"]),
                    "SPECTRANOX_CONTROL_ETC": str(self.dirs["etc"]), "SPECTRANOX_CONTROL_LIB": str(self.dirs["lib"]),
                    "SPECTRANOX_GUARD_ETC": str(self.dirs["getc"]), "SPECTRANOX_GUARD_VAR": str(self.dirs["gvar"]),
                    "SPECTRANOX_GUARD_RUN": str(self.dirs["grun"]),
                    "SPECTRANOX_OLLAMA_URL": "http://127.0.0.1:9",
                    "SPECTRANOX_MODELS_STAGING": str(self.root / "staging")}
        self.ai = self.dirs["var"] / "settings" / "ai.json"
        self.secrets = self.dirs["var"] / "settings" / "secrets.json"

    def run_cli(self, *args, stdin="", **kw):
        return subprocess.run([sys.executable, CLI, *args], input=stdin, capture_output=True, text=True,
                              env=self.env, timeout=120, **kw)

    def daemon(self, answers):
        d = FakeDaemon(str(self.dirs["run"] / "control.sock"), answers)
        self.addCleanup(d.close)
        return d

    def test_the_job_list_says_what_each_download_is_doing(self):
        jobs = self.dirs["var"] / "models" / "jobs"
        jobs.mkdir(parents=True)
        rows = {"a1": {"stage": "downloading", "done_bytes": 410, "total_bytes": 1000, "speed_bps": 46137344},
                "b2": {"stage": "verifying", "done_bytes": 1000, "total_bytes": 1000},
                "c3": {"stage": "installing", "done_bytes": 0, "total_bytes": 1000},
                "d4": {"stage": "done", "done_bytes": 1000, "total_bytes": 1000},
                "e5": {"stage": "failed", "done_bytes": 10, "total_bytes": 1000, "code": "offline",
                       "error": "The download did not finish. Check the internet connection and try again."},
                # a record written by an older version: its text named servers, so it is not shown
                "f6": {"stage": "failed", "done_bytes": 10, "total_bytes": 1000,
                       "error": "download: every download address failed: https://dl.example.invalid/m.gguf: "
                                "could not connect: [Errno -3] Temporary failure in name resolution"}}
        for jid, row in rows.items():
            row.update(id=jid, model_id="spectranox-security-ai-4b")
            (jobs / f"{jid}.json").write_text(json.dumps(row), encoding="utf-8")
        r = self.run_cli("models", "jobs")                       # no service: the job files are read
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = {line.split()[0]: line for line in r.stdout.splitlines() if line.strip()}
        self.assertIn("downloading 41% (44 MB/s)", lines["a1"])
        self.assertIn("checking the file", lines["b2"])
        self.assertIn("installing 0%", lines["c3"])
        self.assertTrue(lines["d4"].rstrip().endswith("done"), lines["d4"])
        self.assertIn("failed: The download did not finish. Check the internet connection and try again.",
                      lines["e5"])
        self.assertTrue(lines["f6"].rstrip().endswith("failed: the download did not finish. Start it again."),
                        lines["f6"])
        self.assertNotIn("example.invalid", r.stdout)
        self.assertNotIn("Errno", r.stdout)

    def test_get_prints_one_json_document_of_the_default_settings(self):
        r = self.run_cli("get", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), S.DEFAULT_SETTINGS)
        r = self.run_cli("--json", "get", "online.provider")
        self.assertEqual(json.loads(r.stdout), {"key": "online.provider", "value": "spectranox"})

    def test_usage_errors_exit_2_and_refused_values_exit_1(self):
        self.assertEqual(self.run_cli("mode", "sideways").returncode, 2)
        self.assertEqual(self.run_cli("set", "no.such.key", "1").returncode, 2)
        self.assertEqual(self.run_cli("get", "no.such.key").returncode, 2)
        self.assertEqual(self.run_cli().returncode, 2)
        r = self.run_cli("set", "offline.num_ctx", "lots")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Not saved", r.stderr)
        self.assertFalse(self.ai.exists())

    @unittest.skipUnless(IS_ROOT, "root acts directly when the service is down")
    def test_root_changes_the_files_directly_when_the_service_is_not_running(self):
        r = self.run_cli("mode", "online")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(self.ai.read_text(encoding="utf-8"))
        self.assertEqual((data["mode"], data["configured"]), ("online", True))
        self.assertIn("Spectranox Cloud", r.stdout)          # the describe line says what is missing
        r = self.run_cli("set", "providers.openai.model", "gpt-5")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_cli("reset")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(self.ai.exists())

    @unittest.skipUnless(IS_ROOT, "root acts directly when the service is down")
    def test_the_key_command_reads_standard_input_saves_0600_and_never_prints_the_key(self):
        secret = "sk-proj-zyxwvutsrq9876"
        r = self.run_cli("key", "openai", stdin=secret + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(secret, r.stdout + r.stderr)
        self.assertIn("\u20269876", r.stdout)
        self.assertEqual(stat.S_IMODE(os.stat(self.secrets).st_mode), 0o600)
        self.assertEqual(json.loads(self.secrets.read_text())["openai"]["api_key"], secret)
        r = self.run_cli("key", "openai", stdin="\n")
        self.assertEqual(r.returncode, 1)
        r = self.run_cli("key", "openai", "--remove")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("openai", json.loads(self.secrets.read_text()))

    @unittest.skipUnless(IS_ROOT, "root acts directly when the service is down")
    def test_link_accepts_only_the_activated_license_key_from_standard_input(self):
        r = self.run_cli("link", stdin=OTHER_KEY + "\n")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(self.secrets.exists())
        r = self.run_cli("link", stdin=KEY + "\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(KEY, self.secrets.read_text())
        self.assertEqual(json.loads(self.secrets.read_text())["spectranox"]["key_hash"], KH)
        r = self.run_cli("--json", "status")
        doc = json.loads(r.stdout)
        self.assertTrue(doc["secrets"]["spectranox"]["linked"])
        r = self.run_cli("unlink")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("spectranox", json.loads(self.secrets.read_text()))

    @unittest.skipUnless(IS_ROOT, "root acts directly when the service is down")
    def test_test_reports_the_resolve_error_and_its_fix(self):
        self.assertEqual(self.run_cli("mode", "online").returncode, 0)
        self.assertEqual(self.run_cli("provider", "openai").returncode, 0)
        r = self.run_cli("test")
        self.assertEqual(r.returncode, 1)
        self.assertIn("No OpenAI API key is saved", r.stderr)
        self.assertIn("Fix:", r.stderr)
        r = self.run_cli("--json", "test")
        self.assertEqual(json.loads(r.stdout)["code"], "key")

    def test_writes_go_through_the_service_and_keys_never_travel_in_argv(self):
        status = {"openai": {"set": False, "hint": ""}, "anthropic": {"set": True, "hint": "\u2026wxyz"},
                  "custom": {"set": False, "hint": ""}, "spectranox": {"linked": False}}
        d = self.daemon({"settings.set": {"ok": True, "result": {}},
                         "secrets.set": {"ok": True, "result": status},
                         "cloud.link": {"ok": True, "result": {"ok": False, "reason": "That is not the license key "
                                                                                      "activated on this device."}},
                         "models.download": {"ok": True, "result": {"job": "j1"}},
                         "models.cancel": {"ok": False, "code": "not_found", "error": "No such download job."}})
        r = self.run_cli("mode", "online")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(d.requests[-1], {"op": "settings.set", "args": {"settings": {"mode": "online"}}})
        self.assertFalse(self.ai.exists())
        r = self.run_cli("key", "anthropic", stdin="sk-ant-abcdefghijkwxyz\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(d.requests[-1], {"op": "secrets.set",
                                          "args": {"provider": "anthropic", "api_key": "sk-ant-abcdefghijkwxyz"}})
        self.assertIn("\u2026wxyz", r.stdout)
        r = self.run_cli("link", stdin=OTHER_KEY + "\n")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(d.requests[-1]["op"], "cloud.link")
        r = self.run_cli("models", "download", "spectranox-security-ai-4b")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("j1", r.stdout)
        r = self.run_cli("--json", "models", "cancel", "j9")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout), {"ok": False, "error": "No such download job."})
        self.assertEqual(self.run_cli("models", "download", "../etc").returncode, 2)

    @unittest.skipUnless(IS_ROOT, "needs root to run the command as an ordinary user")
    def test_an_ordinary_user_is_told_the_service_is_not_running(self):
        r = self.run_cli("mode", "online", user=65534, group=65534)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("settings service is not running", r.stderr)
        self.assertFalse(self.ai.exists())

    def test_status_tiers_and_recommend_print_json(self):
        r = self.run_cli("--json", "status")
        self.assertEqual(r.returncode, 0, r.stderr)
        doc = json.loads(r.stdout)
        self.assertTrue(doc["describe"]["default_route"])
        self.assertEqual(doc["license"]["edition"], "student")
        r = self.run_cli("--json", "tiers")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = json.loads(r.stdout)
        self.assertEqual(len(rows), 9)
        self.assertEqual({r["id"]: r["state"] for r in rows}["8b"], "locked")
        r = self.run_cli("--json", "recommend")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("why", json.loads(r.stdout))
        r = self.run_cli("tiers")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("locked", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
