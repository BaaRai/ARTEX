#!/usr/bin/env python3
"""Tests for control-plane release records in the signed OTA updater.

Real bundles (tar + zstd) signed with a throwaway Ed25519 key, served by
loopback mirrors (good, corrupt, truncated, missing, redirecting); the
control-plane hub reads a state file in a temp folder. No outside network.
Needs openssl and zstd (both are in the builder container and in the OS)."""
import base64
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import subprocess
import shutil
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import DetailLog, FakeTerminal, assert_answer_plain, assert_plain  # noqa: E402

_spec = importlib.util.spec_from_file_location("spectranox_update", str(_HERE / "spectranox_update.py"))
u = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(u)
g = u.guard

HUB_FILE = _HERE / "spectranox_control.py"
HAVE_TOOLS = bool(shutil.which("openssl") and shutil.which("zstd"))
MACHINE = "testmachine0123"


def _load_hub():
    """The hub, loaded by path and registered the way the runtime registers it."""
    if "spectranox_control" in sys.modules:
        return sys.modules["spectranox_control"]
    spec = importlib.util.spec_from_file_location("spectranox_control", str(HUB_FILE))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spectranox_control"] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop("spectranox_control", None)
        raise
    return mod


hub = _load_hub() if HUB_FILE.is_file() else None


class Mirror(http.server.BaseHTTPRequestHandler):
    """Serves self.server.routes[path] = (status, body, headers, declared_length)."""

    def log_message(self, *_a):
        pass

    def do_GET(self):  # noqa: N802
        self.server.hits.append(self.path)
        route = self.server.routes.get(self.path)
        if route is None:
            self.send_error(404)
            return
        status, body, headers, declared = route
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body) if declared is None else declared))
        self.end_headers()
        self.wfile.write(body)


def serve():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Mirror)
    httpd.routes, httpd.hits = {}, []
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@unittest.skipUnless(HAVE_TOOLS, "openssl and zstd required")
@unittest.skipUnless(hub is not None, "spectranox_control.py is not present yet")
class ControlRelease(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.priv, self.pub = self.tmp / "priv.pem", self.tmp / "pub.pem"
        self.keygen(self.priv)
        subprocess.run(["openssl", "pkey", "-in", str(self.priv), "-pubout", "-out", str(self.pub)],
                       check=True, capture_output=True)

        self.root = self.tmp / "root"
        (self.root / "usr/local/lib/spectranox").mkdir(parents=True)
        (self.root / "etc/spectranox").mkdir(parents=True)
        self.version_file = self.root / "etc/spectranox/version"
        self.version_file.write_text("1.0.0\n")
        self.old = self.root / "usr/local/lib/spectranox/a.py"
        self.old.write_text("# old a\n")
        self.state_path = self.tmp / "control/state.json"
        self.state_path.parent.mkdir()
        for obj, name, value in ((u, "INSTALL_ROOT", self.root), (u, "BACKUP_DIR", self.tmp / "backup"),
                                 (g, "OS_VERSION_PATH", self.version_file), (g, "PUBLIC_KEY_PATH", self.pub),
                                 (g, "VAR_DIR", self.tmp / "var"), (g, "OUTBOX_DIR", self.tmp / "var/outbox"),
                                 (hub, "STATE_PATH", hub._SPath(str(self.state_path)))):
            self.enterContext(mock.patch.object(obj, name, value))
        self.enterContext(mock.patch.dict(sys.modules, {"spectranox_control": hub}))
        self.events = []
        self.enterContext(mock.patch.object(
            g, "report_event", side_effect=lambda kind, detail=None, *a, **k: self.events.append((kind, detail))))
        self.enterContext(mock.patch.object(g, "license_status",
                                             return_value={"status": "active", "activated": True, "reason": ""}))
        self.enterContext(mock.patch.object(g, "verify_integrity", return_value={"ok": True, "reason": "ok"}))
        self.enterContext(mock.patch.object(g, "machine_id", return_value=MACHINE))
        self.log = DetailLog(self, g)

        self.httpd, self.url = serve()
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        # No legacy channel unless a test sets one: nothing leaves loopback.
        self.cfg = dict(g.DEFAULT_CONFIG, update_url="", update_channel="stable", network_timeout_sec=5)

    # ---- helpers ----------------------------------------------------------
    @staticmethod
    def keygen(path):
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(path)],
                       check=True, capture_output=True)

    def sign_hex(self, sha_hex, key=None):
        hexfile = self.tmp / "sha.hex"
        hexfile.write_text(sha_hex)
        sig = self.tmp / "sha.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key or self.priv), "-rawin",
                        "-in", str(hexfile), "-out", str(sig)], check=True, capture_output=True)
        return sig.read_bytes()

    def bundle(self, version="1.1.0", members=None):
        """A real .tar.zst bundle; returns its bytes."""
        members = members if members is not None else [
            ("VERSION", version.encode()), ("usr/local/lib/spectranox/a.py", b"# new a\n"),
            ("usr/local/lib/spectranox/b.py", b"# new b\n")]
        plain = self.tmp / f"b-{version}.tar"
        with tarfile.open(plain, "w") as tf:
            for name, data in members:
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(data), 0o644
                tf.addfile(info, io.BytesIO(data))
        out = self.tmp / f"b-{version}.tar.zst"
        subprocess.run(["zstd", "-q", "-f", str(plain), "-o", str(out)], check=True)
        return out.read_bytes()

    def route(self, path, body, status=200, headers=None, declared=None):
        self.httpd.routes[path] = (status, body, headers or {}, declared)
        return self.url + path

    def record(self, data, version="1.1.0", urls=None, **over):
        sha = hashlib.sha256(data).hexdigest()
        rec = {"kind": "release:stable", "rev": 4, "issued": "2026-12-01T00:00:00Z",
               "version": version, "bundle": f"spectranox-{version}.tar.zst", "size": len(data),
               "sha256": sha, "sig": base64.b64encode(self.sign_hex(sha)).decode(),
               "urls": urls if urls is not None else [self.route("/good.tar.zst", data)],
               "notes": "Fixes the scanner.", "mandatory": False, "rollout": {"percent": 100},
               "published": "2026-12-01T00:00:00Z"}
        rec.update(over)
        return rec

    def write_state(self, releases=None, links=None, channel="stable"):
        state = {"schema": 1, "built": "2026-12-01T00:00:00Z",
                 "releases": releases or {}, "links": links or {},
                 "entitlements": {"licensed": True, "status": "active", "features": {},
                                  "update_channel": channel}}
        self.state_path.write_text(json.dumps(state))

    def publish(self, version="1.1.0", data=None, links=None, **over):
        data = data if data is not None else self.bundle(version)
        rec = self.record(data, version, **over)
        self.write_state({"stable": rec}, links)
        return rec, data

    def assertUntouched(self):
        self.assertEqual(self.old.read_text(), "# old a\n")
        self.assertFalse((self.root / "usr/local/lib/spectranox/b.py").exists())
        self.assertEqual(self.version_file.read_text().strip(), "1.0.0")

    def assertInstalled(self, version="1.1.0"):
        self.assertEqual(self.old.read_text(), "# new a\n")
        self.assertEqual((self.root / "usr/local/lib/spectranox/b.py").read_text(), "# new b\n")
        self.assertEqual(self.version_file.read_text().strip(), version)

    def assertAnswer(self, answer, code):
        """The code, its fixed sentence, and nothing in the sentence a user must not see."""
        self.assertEqual(answer["code"], code, answer)
        self.assertEqual(answer["reason"], u.REASONS[code])
        assert_answer_plain(answer)

    def failed(self):
        return [(d["stage"], d["code"], d["cause"], d["source"]) for k, d in self.events if k == "update_failed"]

    def raw_links(self, artifact, state=None):
        """hub.links() without its https-only filter: loopback mirrors stand in for https ones."""
        return list(json.loads(self.state_path.read_text())["links"].get(artifact, []))

    # ---- installing -------------------------------------------------------
    def test_a_control_release_is_offered_with_its_source_and_signed_fields(self):
        rec, _ = self.publish(mandatory=True)
        info = u.check(self.cfg)
        self.assertTrue(info["available"])
        self.assertEqual(info["latest"], "1.1.0")
        self.assertEqual(info["source"], "control")
        self.assertAnswer(info, "available")
        self.assertTrue(info["checked"])
        meta = info["meta"]
        for key in ("version", "bundle", "sig", "sha256"):
            self.assertIn(key, meta)
        self.assertEqual(meta["source"], "control")
        self.assertEqual(meta["urls"], rec["urls"])
        self.assertEqual(meta["sig_b64"], rec["sig"])
        self.assertTrue(meta["mandatory"])
        self.assertEqual(meta["notes"], "Fixes the scanner.")

    def test_a_control_release_is_installed_from_a_mirror(self):
        self.publish()
        res = u.apply(self.cfg)
        self.assertTrue(res["ok"] and res["applied"], res["reason"])
        self.assertEqual(res["source"], "control")
        self.assertInstalled()
        self.assertEqual((self.tmp / "backup/1.0.0/usr/local/lib/spectranox/a.py").read_text(), "# old a\n")
        applied = [d for k, d in self.events if k == "update_applied"]
        self.assertEqual(applied[0]["source"], "control")
        self.assertEqual(applied[0]["to"], "1.1.0")
        self.assertAnswer(res, "updated")
        self.assertAnswer(u.apply(self.cfg), "up_to_date")

    def test_hub_links_are_https_only_so_a_plain_http_link_is_not_used(self):
        data = self.bundle()
        bad = self.route("/corrupt.tar.zst", b"x" * len(data))
        self.publish(data=data, links={"os--1_1_0": [bad]})
        self.assertEqual(hub.links(hub.artifact_id("os", "1.1.0")), [])
        self.assertTrue(u.apply(self.cfg)["applied"])
        self.assertNotIn("/corrupt.tar.zst", self.httpd.hits)

    def test_mirrors_from_the_links_come_first_and_bad_ones_are_skipped(self):
        data = self.bundle()
        corrupt = self.route("/corrupt.tar.zst", bytes(b ^ 0xFF for b in data))
        truncated = self.route("/truncated.tar.zst", data[: len(data) // 2], declared=len(data))
        missing = self.url + "/missing.tar.zst"
        self.publish(data=data, links={"os--1_1_0": [missing, corrupt, truncated]})
        with mock.patch.object(hub, "links", side_effect=self.raw_links):
            res = u.apply(self.cfg)
        self.assertTrue(res["applied"], res["reason"])
        self.assertEqual(self.httpd.hits, ["/missing.tar.zst", "/corrupt.tar.zst",
                                           "/truncated.tar.zst", "/good.tar.zst"])
        self.assertInstalled()

    def test_a_mirror_that_gives_another_file_means_not_confirmed_and_the_log_lists_every_mirror(self):
        # A file that does not match the signed checksum is not "a failed download": something
        # was received that could not be confirmed as the vendor's. The mirrors and what each
        # of them did are in the root-only detail log, never in the sentence.
        data = self.bundle()
        corrupt = self.route("/corrupt.tar.zst", data + b"tail")
        missing = self.url + "/missing.tar.zst"
        self.publish(data=data, urls=[missing, corrupt])
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        for piece in (missing, corrupt, self.url, "sha256", "mirror"):
            self.assertNotIn(piece, res["reason"])
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "checksum", "control")])
        log = self.log.text()
        self.assertIn(f"update download_problem http_error: GET {missing}: HTTPError: HTTP Error 404", log)
        self.assertIn(f"update not_confirmed checksum: {corrupt} gave a file with sha256", log)
        self.assertUntouched()

    def test_when_every_mirror_answers_with_an_error_the_service_is_not_ready(self):
        data = self.bundle()
        self.publish(data=data, urls=[self.url + "/missing.tar.zst", self.url + "/gone.tar.zst"])
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "download_problem")
        self.assertEqual(self.failed(), [("download", "download_problem", "http_error", "control")])
        self.assertEqual(self.log.text().count("HTTP Error 404"), 2)
        self.assertUntouched()

    def test_a_token_in_a_download_link_reaches_neither_the_answer_nor_the_log(self):
        secret = "s3cretT0kenValue99"
        self.publish(urls=[self.url + "/missing.tar.zst?token=" + secret + "&x=1"])
        res = u.apply(self.cfg)
        self.assertAnswer(res, "download_problem")
        self.assertNotIn(secret, json.dumps(res))
        log = self.log.text()
        self.assertIn(f"GET {self.url}/missing.tar.zst?[hidden]: HTTPError: HTTP Error 404", log)
        self.assertNotIn(secret, log)
        self.assertIn("/missing.tar.zst?token=" + secret + "&x=1", self.httpd.hits, "the link itself was used whole")

    def test_when_no_mirror_answers_it_is_the_connection(self):
        import socket
        ports = []
        for _ in range(2):
            probe = socket.socket()             # ports on which nothing listens: refused at once
            probe.bind(("127.0.0.1", 0))
            ports.append(probe.getsockname()[1])
            probe.close()
        self.publish(urls=[f"http://127.0.0.1:{port}/b.tar.zst" for port in ports])
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "download_offline")
        self.assertEqual(self.failed(), [("download", "download_offline", "refused", "control")])
        self.assertIn("Connection refused", self.log.text())
        self.assertUntouched()

    def test_a_disk_that_cannot_keep_the_download_is_a_fault_of_this_computer(self):
        self.publish()
        real = open

        def full(path, mode="r", *a, **k):
            if str(path).endswith("download.part") and "w" in mode:
                raise OSError(28, "No space left on device", str(path))
            return real(path, mode, *a, **k)

        with mock.patch("builtins.open", side_effect=full):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "install")
        self.assertEqual(self.failed(), [("download", "install", "local_write", "control")])
        self.assertIn("[Errno 28] No space left on device", self.log.text())
        self.assertUntouched()

    def test_a_redirect_to_plain_http_is_refused(self):
        data = self.bundle()
        good = self.route("/good.tar.zst", data)
        hop = self.route("/hop", b"", status=302, headers={"Location": good})
        self.publish(data=data, urls=[hop])
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "download_problem")
        self.assertIn("redirect to a non-https address refused", self.log.text())
        self.assertNotIn("/good.tar.zst", self.httpd.hits)
        self.assertUntouched()

    def test_a_download_over_the_size_cap_is_refused(self):
        self.publish()
        with mock.patch.object(u, "MAX_BUNDLE_BYTES", 64):
            res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "download_problem")
        self.assertEqual(self.failed(), [("download", "download_problem", "too_large", "control")])
        self.assertIn("TooLarge: the download is larger than the 64 bytes allowed", self.log.text())
        self.assertUntouched()

    # ---- refusals -----------------------------------------------------------
    def test_a_wrong_signature_is_refused(self):
        other = self.tmp / "other.pem"
        self.keygen(other)
        data = self.bundle()
        sha = hashlib.sha256(data).hexdigest()
        self.publish(data=data, sig=base64.b64encode(self.sign_hex(sha, key=other)).decode())
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "signature", "control")])
        self.assertIn("update not_confirmed sign_check: the bundle of release 1.1.0", self.log.text())
        self.assertUntouched()

    def test_a_release_signature_that_is_not_base64_is_refused(self):
        rec, _ = self.publish()
        meta = dict(u.check(self.cfg)["meta"], sig_b64="not base64!")
        with mock.patch.object(u, "_check", return_value=({"available": True, "meta": meta, "code": "available"}, "")):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "not_confirmed")
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "signature", "control")])
        self.assertUntouched()

    def test_an_older_release_is_not_offered_and_not_installed(self):
        self.publish("0.9.0")
        info = u.check(self.cfg)
        self.assertFalse(info["available"])
        self.assertEqual(info["source"], "control")
        res = u.apply(self.cfg, force=True)
        self.assertFalse(res["applied"])
        self.assertUntouched()

    def test_a_bundle_whose_inner_version_is_older_than_the_record_is_refused(self):
        data = self.bundle("1.1.0", members=[("VERSION", b"0.9.0"),
                                             ("usr/local/lib/spectranox/a.py", b"# old vulnerable a\n")])
        self.publish("1.1.0", data=data)
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "other_version", "control")])
        self.assertIn("the bundle is version 0.9.0, not the announced 1.1.0", self.log.text())
        self.assertUntouched()

    def test_a_revoked_license_still_blocks_a_mandatory_release(self):
        self.publish(mandatory=True)
        for status in ("revoked", "expired", "stale"):
            with mock.patch.object(g, "license_status",
                                   return_value={"status": status, "activated": False, "reason": ""}):
                res = u.apply(dict(self.cfg, auto_update=False))
                self.assertFalse(res["ok"], status)
                self.assertAnswer(res, "license_" + status)
        self.assertUntouched()

    # ---- rollout and mandatory -------------------------------------------------
    def test_rollout_zero_is_not_offered(self):
        self.publish(rollout={"percent": 0})
        self.assertIsNone(u.control_release(self.cfg))
        info = u.check(self.cfg)
        self.assertFalse(info["available"])
        self.assertIsNone(info["source"])
        self.assertFalse(u.apply(self.cfg)["applied"])
        self.assertUntouched()

    def test_the_rollout_bucket_follows_the_contract_rule(self):
        bucket = int(hashlib.sha256((MACHINE + ":1.1.0").encode()).hexdigest()[:8], 16) % 100
        self.publish(rollout={"percent": bucket})
        self.assertIsNone(u.control_release(self.cfg))
        self.publish(rollout={"percent": bucket + 1})
        self.assertEqual(u.control_release(self.cfg)["rollout"], bucket + 1)

    def test_a_missing_rollout_means_everyone(self):
        rec, data = self.publish()
        del rec["rollout"]
        self.write_state({"stable": rec})
        self.assertEqual(u.control_release(self.cfg)["rollout"], 100)

    def test_a_mandatory_release_installs_with_automatic_updates_off(self):
        self.publish(mandatory=True)
        res = u.apply(dict(self.cfg, auto_update=False))
        self.assertTrue(res["applied"], res["reason"])
        self.assertInstalled()

    def test_a_normal_release_waits_when_automatic_updates_are_off(self):
        self.publish()
        res = u.apply(dict(self.cfg, auto_update=False))
        self.assertTrue(res["ok"])
        self.assertFalse(res["applied"])
        self.assertAnswer(res, "auto_off")
        self.assertUntouched()

    # ---- validation -------------------------------------------------------------
    def test_malformed_records_are_ignored(self):
        data = self.bundle()
        good = self.record(data)
        bad_values = {
            "version": ["1.1.0\n", "1.1.0-rc1", 110, ""],
            "bundle": ["../x.tar.zst", "a/b", "", None],
            "sha256": ["0" * 63, "g" * 64, None],
            "sig": [base64.b64encode(b"\x00" * 63).decode(), "not base64!", base64.b64encode(b"\x00" * 65).decode(), 7],
            "urls": [[], "https://x.example/b", ["http://203.0.113.9/b.tar.zst"], ["ftp://127.0.0.1/b"],
                     ["https://"], [5]],
            "rollout": [{"percent": 101}, {"percent": -1}, {"percent": True}, {"percent": "50"}, 50],
        }
        for key, values in bad_values.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    self.write_state({"stable": dict(good, **{key: value})})
                    self.assertIsNone(u.control_release(self.cfg))
        self.write_state({"stable": good})
        self.assertIsNotNone(u.control_release(self.cfg))

    def test_only_the_release_for_the_devices_channel_is_read(self):
        data = self.bundle()
        self.write_state({"beta": self.record(data)}, channel="stable")
        self.assertIsNone(u.control_release(self.cfg))
        self.write_state({"beta": self.record(data)}, channel="beta")
        self.assertEqual(u.control_release(self.cfg)["channel"], "beta")

    def test_urls_are_https_or_http_to_a_private_host(self):
        for url in ("https://spectranox.in/x.tar.zst", "http://127.0.0.1:8080/x", "http://localhost/x",
                    "http://10.1.2.3/x", "http://172.20.0.5/x", "http://192.168.1.10/x", "http://[::1]:9/x"):
            self.assertTrue(u._url_allowed(url), url)
        for url in ("http://spectranox.in/x", "http://203.0.113.9/x", "http://172.32.0.1/x",
                    "http://169.254.1.1/x", "http://[fe80::1]/x", "file:///etc/passwd", "ftp://10.0.0.1/x",
                    "https://", "https://a b/x", "http://127.0.0.1:99999/x", None):
            self.assertFalse(u._url_allowed(url), url)

    # ---- choosing between the control plane and the legacy channel ---------------
    def legacy_channel(self, version):
        """A legacy latest.json on loopback announcing *version* (its bundle is never fetched here)."""
        self.route("/stable/latest.json", json.dumps(
            {"version": version, "bundle": f"spectranox-{version}.tar.zst", "sha256": "a" * 64,
             "sig": f"spectranox-{version}.tar.zst.sig"}).encode())
        return dict(self.cfg, update_url=self.url)

    def test_the_legacy_channel_wins_when_it_offers_a_newer_version(self):
        self.publish("1.1.0")
        info = u.check(self.legacy_channel("1.2.0"))
        self.assertEqual((info["source"], info["latest"]), ("channel", "1.2.0"))
        self.assertNotIn("source", info["meta"])
        self.assertAnswer(info, "available")

    def test_the_control_release_wins_when_it_is_at_least_as_new(self):
        self.publish("1.1.0")
        self.assertEqual(u.check(self.legacy_channel("1.1.0"))["source"], "control")
        self.assertEqual(u.check(self.legacy_channel("1.0.5"))["source"], "control")

    def test_the_control_release_wins_when_the_legacy_channel_does_not_work(self):
        # One line used to say both: "up to date (control plane release); legacy channel:
        # could not reach ...". The answer is the release, in one plain sentence; that the
        # other source failed is still there for programs, as a code.
        import socket
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        closed = f"http://127.0.0.1:{probe.getsockname()[1]}"
        probe.close()
        self.publish("1.1.0")
        for address, other in ((self.url + "/nowhere", "server_problem"), (closed, "offline"),
                               ("not an address", "setup_problem")):
            with self.subTest(address=address):
                info = u.check(dict(self.cfg, update_url=address))
                self.assertEqual(info["source"], "control")
                self.assertAnswer(info, "available")
                self.assertEqual(info["channel_code"], other)
                self.assertNotIn("unreachable", info)
        self.version_file.write_text("1.1.0\n")
        info = u.check(dict(self.cfg, update_url=self.url + "/nowhere"))
        self.assertAnswer(info, "up_to_date")
        self.assertEqual(info["reason"], "Spectranox Security OS is up to date.")
        self.assertEqual(info["channel_code"], "server_problem")
        self.assertNotIn("channel_code", u.check(self.cfg), "no address is set: nothing failed")

    # ---- without the hub ------------------------------------------------------------
    def test_without_the_hub_the_legacy_channel_is_used(self):
        self.publish("1.1.0")
        cfg = self.legacy_channel("1.2.0")
        sys.modules.pop("spectranox_control", None)
        with mock.patch.object(u, "_CONTROL_CANDIDATES", (str(self.tmp / "absent/spectranox_control.py"),)):
            self.assertIsNone(u.control_release(cfg))
            info = u.check(cfg)
            self.assertEqual((info["source"], info["latest"]), ("channel", "1.2.0"))
            self.assertAnswer(u.apply(dict(cfg, auto_update=False)), "auto_off")
        self.assertNotIn("spectranox_control", sys.modules)

    def test_a_broken_hub_file_means_the_legacy_channel(self):
        broken = self.tmp / "broken/spectranox_control.py"
        broken.parent.mkdir()
        broken.write_text("raise RuntimeError('half-written module')\n")
        sys.modules.pop("spectranox_control", None)
        with mock.patch.object(u, "_CONTROL_CANDIDATES", (str(broken),)):
            self.assertIsNone(u._control_module())
            self.assertIsNone(u.control_release(self.cfg))
            self.assertAnswer(u.check(self.cfg), "not_set_up")
        self.assertNotIn("spectranox_control", sys.modules)

    def test_a_hub_that_fails_while_reading_means_the_legacy_channel(self):
        self.publish()
        with mock.patch.object(hub, "load_state", side_effect=OSError("disk gone")):
            self.assertIsNone(u.control_release(self.cfg))

    # ---- the command ------------------------------------------------------------------
    def test_the_command_says_what_is_ready_in_plain_words_and_names_no_source(self):
        spec = importlib.util.spec_from_file_location("spectranox_update_cli", str(_HERE / "spectranox-update.py"))
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        self.publish(mandatory=True)
        shown = ""
        with mock.patch.object(cli, "u", u), mock.patch.object(g, "load_config", return_value=self.cfg):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(["check"])
            self.assertEqual(code, 10)
            self.assertEqual(out.getvalue(), "Installed version: 1.0.0\nNewest version: 1.1.0\n"
                                             "A new version of Spectranox Security OS is ready to install.\n")
            shown += out.getvalue()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["status"]), 0)
            self.assertEqual(out.getvalue(), "Installed version: 1.0.0\nAutomatic updates: on\n"
                                             "Ready to install: version 1.1.0 (required update)\n")
            shown += out.getvalue()
            self.write_state({})
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["status"]), 0)
                self.assertEqual(cli.main(["check"]), 0)
            self.assertEqual(out.getvalue(), "Installed version: 1.0.0\nAutomatic updates: on\n"
                                             "Updates are not set up on this computer.\n"
                                             "Installed version: 1.0.0\n"
                                             "Updates are not set up on this computer.\n")
            shown += out.getvalue()
            assert_plain(shown)
            for word in ("control plane", "legacy", "channel", "source", "latest.json", MACHINE, self.url):
                self.assertNotIn(word, shown)

            # Root, with the debug switch, on a terminal, is told where the release comes from.
            self.publish(mandatory=True)
            err = FakeTerminal()
            with mock.patch.object(g, "_is_root", return_value=True), \
                    mock.patch.dict("os.environ", {"SPECTRANOX_DEBUG": "1"}), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                cli.main(["status"])
                cli.main(["check"])
            self.assertIn("detail: release in the vendor's signed list: 1.1.0 for channel stable", err.getvalue())
            self.assertIn("detail: code available; offered by: control", err.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
