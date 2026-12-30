#!/usr/bin/env python3
"""Tests for the signed OTA updater: a throwaway Ed25519 key, bundles served by
a local HTTP server, and every way a bundle must be refused.

And for what a person is told when a check or an update does not work (the owner's
rule of 2026-12-24, docs/ERROR-MESSAGES.md): every answer carries a code and one
fixed plain sentence; the exception text, the address and the server's reply go to
the root-only detail log and nowhere else; "no connection" (exit 75) is kept apart
from "the update service answered something else" (exit 76), and both from a fault of this
computer (exit 1).
Needs openssl and zstd (both are in the builder container and in the OS)."""
import contextlib
import errno
import http.server
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import (CODE_RE, DetailLog, FakeTerminal, assert_answer_plain,  # noqa: E402
                               assert_plain, exception_text_uses)

_spec = importlib.util.spec_from_file_location("spectranox_update", str(_HERE / "spectranox_update.py"))
u = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(u)
g = u.guard

HAVE = bool(shutil.which("openssl") and shutil.which("zstd"))

# The sentences a person reads, word for word. A change to one of them is a change to what
# users see: it has to be made here as well.
SENTENCES = {
    "up_to_date": "Spectranox Security OS is up to date.",
    "available": "A new version of Spectranox Security OS is ready to install.",
    "offline": "Could not check for updates. Check the internet connection and try again.",
    "server_problem": "The update service is not ready right now. Nothing is wrong with your computer. "
                      "Try again later.",
    "not_set_up": "Updates are not set up on this computer.",
    "setup_problem": "Updates are not set up correctly on this computer. Contact support.",
    "auto_off": "Automatic updates are switched off, so nothing was installed. "
                "To install an update now, run 'sudo spectranox-update apply --force' in a terminal.",
    "license_revoked": "Updates are paused because the license on this computer is no longer valid. "
                       "Open Settings > License to see why.",
    "license_place": "Updates are paused because this computer has no place in your license. "
                     "Open Settings > License to see what to do.",
    "license_expired": "Updates are paused because the license on this computer has run out. "
                       "Open Settings > License to see what to do.",
    "license_stale": "Updates are paused because this computer has been offline for too long. "
                     "Connect to the internet and try again.",
    "needs_root": "Run this command with sudo.",
    "download_offline": "The update could not be downloaded. Check the internet connection and try again.",
    "download_problem": "The update could not be downloaded because the update service is not ready right now. "
                        "Nothing is wrong with your computer. Try again later.",
    "not_confirmed": "The update was not installed because it could not be confirmed as a real Spectranox "
                     "update. Nothing was changed.",
    "faulty_update": "The update was not installed because the update file is faulty. Nothing was changed. "
                     "Try again later.",
    "install": "The update could not be installed, so nothing was changed. Free some disk space or restart "
               "the computer, then try again.",
    "restore": "The update could not be installed, and some files could not be put back as they were. "
               "Restart the computer, then check for updates again.",
    "updated": "Spectranox Security OS was updated.",
    "updated_unconfirmed": "Spectranox Security OS was updated, but the system files could not be confirmed as original "
                           "afterwards. Restart the computer. If Settings > About still shows a problem, "
                           "contact support.",
}
PAGE = b"<!doctype html><html><head><title>Spectranox</title></head><body>Welcome</body></html>"


class Web(http.server.SimpleHTTPRequestHandler):
    """Serves the files of a folder; a path in server.routes is answered with
    (status, body, content type) instead."""

    def log_message(self, *_a):
        pass

    def do_GET(self):  # noqa: N802
        route = getattr(self.server, "routes", {}).get(self.path)
        if route is None:
            return super().do_GET()
        status, body, ctype = route
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class QuietServer(socketserver.TCPServer):
    def handle_error(self, request, client_address):     # a client that hangs up is not a test failure
        pass


def serve(directory: Path, tls=None):
    """A web server for *directory* on loopback. Returns (server, address). *tls*: (certificate, key)."""
    handler = lambda *a, **k: Web(*a, directory=str(directory), **k)   # noqa: E731
    httpd = QuietServer(("127.0.0.1", 0), handler)
    httpd.routes = {}
    scheme = "http"
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"{scheme}://127.0.0.1:{httpd.server_address[1]}"


def load_cli():
    """The spectranox-update command as a module (its file name has a dash)."""
    spec = importlib.util.spec_from_file_location("spectranox_update_cli", str(_HERE / "spectranox-update.py"))
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    return cli


def strings_in(value):
    """Every text inside an answer, however deep."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings_in(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings_in(item)


class Machine(unittest.TestCase):
    """A stand-in machine: a throwaway vendor key, an install root, a web folder that is the
    update address, the detail log in a temporary folder, and the command as a module."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.priv, self.pub = self.tmp / "priv.pem", self.tmp / "pub.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(self.priv)],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(self.priv), "-pubout", "-out", str(self.pub)],
                       check=True, capture_output=True)

        self.root = self.tmp / "root"
        (self.root / "usr/local/lib/spectranox").mkdir(parents=True)
        (self.root / "etc/spectranox").mkdir(parents=True)
        self.version_file = self.root / "etc/spectranox/version"
        self.version_file.write_text("1.0.0\n")
        self.old = self.root / "usr/local/lib/spectranox/a.py"
        self.old.write_text("# old a\n")
        for obj, name, value in ((u, "INSTALL_ROOT", self.root), (u, "BACKUP_DIR", self.tmp / "backup"),
                                 (g, "OS_VERSION_PATH", self.version_file), (g, "PUBLIC_KEY_PATH", self.pub),
                                 (g, "VAR_DIR", self.tmp / "var"), (g, "OUTBOX_DIR", self.tmp / "var/outbox")):
            self.enterContext(mock.patch.object(obj, name, value))
        self.events = []                # (kind, detail) of every report to the vendor
        self.enterContext(mock.patch.object(
            g, "report_event", side_effect=lambda kind, detail=None, *a, **k: self.events.append((kind, detail))))
        self.enterContext(mock.patch.object(g, "license_status",
                                             return_value={"status": "active", "activated": True, "reason": ""}))
        self.enterContext(mock.patch.object(g, "verify_integrity", return_value={"ok": True, "reason": "ok"}))
        self.enterContext(mock.patch.object(u, "_TIMEOUT_NOTED", False))
        self.log = DetailLog(self, g)

        self.web = self.tmp / "web"
        self.chan = self.web / "stable"
        self.chan.mkdir(parents=True)
        self.httpd, self.url = serve(self.web)
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)
        self.cfg = dict(g.DEFAULT_CONFIG, update_url=self.url, network_timeout_sec=5)
        self.cli = load_cli()

    # ---- building bundles ------------------------------------------------
    def publish(self, version, members, announce=None, bad_sig=False, name=None):
        """members: list of (name, bytes | None for a directory, mode) or TarInfo objects."""
        plain = self.tmp / f"b-{version}-{len(list(self.chan.iterdir()))}.tar"
        with tarfile.open(plain, "w") as tf:
            for m in members:
                if isinstance(m, tarfile.TarInfo):
                    tf.addfile(m)
                    continue
                mname, data, mode = m
                info = tarfile.TarInfo(mname)
                if data is None:
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                    tf.addfile(info)
                else:
                    info.size, info.mode = len(data), mode
                    tf.addfile(info, io.BytesIO(data))
        bundle = self.chan / (name or f"spectranox-{version}.tar.zst")
        subprocess.run(["zstd", "-q", "-f", str(plain), "-o", str(bundle)], check=True)
        sha = subprocess.run(["sha256sum", str(bundle)], check=True, capture_output=True,
                             text=True).stdout.split()[0]
        hexfile = self.tmp / "sha.hex"
        hexfile.write_text(sha)
        sig = self.chan / (bundle.name + ".sig")
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(self.priv), "-rawin",
                        "-in", str(hexfile), "-out", str(sig)], check=True, capture_output=True)
        if bad_sig:
            sig.write_bytes(b"\x00" * len(sig.read_bytes()))
        (self.chan / "latest.json").write_text(json.dumps(
            {"version": announce or version, "bundle": bundle.name, "sha256": sha, "sig": sig.name}))
        return bundle

    def good(self, version="1.1.0", extra=()):
        return self.publish(version, [("VERSION", version.encode(), 0o644),
                                      ("usr/local/lib/spectranox/a.py", b"# new a\n", 0o644),
                                      ("usr/local/lib/spectranox/b.py", b"# new b\n", 0o755), *extra])

    def answer(self, body, status=200, ctype="application/json"):
        """What the update address answers when asked for its update list."""
        self.httpd.routes["/stable/latest.json"] = (status, body, ctype)

    # ---- what is checked everywhere ----------------------------------------
    def assertUntouched(self):
        self.assertEqual(self.old.read_text(), "# old a\n")
        self.assertFalse((self.root / "usr/local/lib/spectranox/b.py").exists())
        self.assertEqual(self.version_file.read_text().strip(), "1.0.0")

    def assertAnswer(self, answer, code):
        """The code, the exact sentence for it, and nothing in the answer a user must not see."""
        self.assertEqual(answer["code"], code, answer)
        self.assertEqual(answer["reason"], SENTENCES[code])
        assert_answer_plain(answer)
        for key, value in answer.items():
            if key not in ("code", "meta"):
                for text in strings_in(value):
                    assert_plain(text, where=f"{key!r} of the answer")
        if answer.get("meta") is None:              # a failure: nothing of the request is in the answer
            flat = json.dumps(answer)
            for piece in (self.url, "127.0.0.1", "latest.json", "Errno", "Expecting", "Error"):
                self.assertNotIn(piece, flat)

    def failed(self):
        """The reports to the vendor about a failed update: [(stage, code, cause), ...]."""
        return [(d["stage"], d["code"], d["cause"]) for k, d in self.events if k == "update_failed"]

    def command(self, *argv, cfg=None, stderr=None):
        """Run the spectranox-update command. Returns (exit code, what it printed, what it wrote
        to stderr). Everything printed must be plain."""
        out, err = io.StringIO(), stderr if stderr is not None else io.StringIO()
        with mock.patch.object(self.cli, "u", u), \
                mock.patch.object(g, "load_config", return_value=cfg or self.cfg), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.cli.main(list(argv))
        assert_plain(out.getvalue(), where="printed by the command")
        if stderr is None:
            assert_plain(err.getvalue(), where="written to stderr by the command")
        return code, out.getvalue(), err.getvalue()

    def assertCheckFails(self, cfg, code, exit_code, in_log, cause=None):
        """One failed check, looked at from every side: the library's answer, apply()'s answer and
        its report to the vendor, both commands with their exit codes, and the detail log."""
        info = u.check(cfg)
        self.assertAnswer(info, code)
        self.assertFalse(info["available"])
        self.assertFalse(info["checked"], "nothing was learned, so this is no finished check")
        self.assertIsNone(info["latest"])
        self.assertEqual(bool(info.get("unreachable")), exit_code == 75, info)

        self.events.clear()
        u._forget_check_report()                # what an earlier case reported does not count here
        res = u.apply(cfg)
        self.assertAnswer(res, code)
        self.assertFalse(res["ok"])
        self.assertFalse(res["applied"])
        self.assertEqual(bool(res.get("offline")), exit_code == 75, res)
        if exit_code == 75:
            self.assertEqual(self.events, [], "no connection is not a failure to report")
        else:
            self.assertEqual(self.failed(), [("check", code, cause)])

        for sub in ("check", "apply"):
            with self.subTest(command=sub):
                got, out, err = self.command(sub, cfg=cfg)
                self.assertEqual(got, exit_code, out + err)
                self.assertEqual(out.splitlines()[-1], SENTENCES[code])
                self.assertEqual(err, "")
        text = self.log.text()
        for piece in in_log:
            self.assertIn(piece, text)
        self.assertUntouched()


@unittest.skipUnless(HAVE, "openssl and zstd required")
class OTA(Machine):
    # ---- the normal path -------------------------------------------------
    def test_check_sees_the_update(self):
        self.good()
        info = u.check(self.cfg)
        self.assertTrue(info["available"])
        self.assertEqual(info["latest"], "1.1.0")
        self.assertTrue(info["checked"])
        self.assertAnswer(info, "available")
        self.assertEqual(self.log.text(), "", "nothing went wrong, so nothing is in the detail log")

    def test_apply_installs_backs_up_and_records_the_version(self):
        self.good()
        res = u.apply(self.cfg)
        self.assertTrue(res["ok"] and res["applied"], res["reason"])
        self.assertAnswer(res, "updated")
        self.assertEqual(self.old.read_text(), "# new a\n")
        self.assertEqual((self.root / "usr/local/lib/spectranox/b.py").read_text(), "# new b\n")
        self.assertEqual(self.version_file.read_text().strip(), "1.1.0")
        self.assertEqual((self.tmp / "backup/1.0.0/usr/local/lib/spectranox/a.py").read_text(), "# old a\n")
        self.assertIn("update_applied", [k for k, _ in self.events])
        again = u.apply(self.cfg)
        self.assertAnswer(again, "up_to_date")
        self.assertTrue(again["ok"])
        self.assertFalse(again["applied"])

    def test_dangerous_mode_bits_are_dropped(self):
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644),
                               ("usr/local/lib/spectranox/x.py", b"x", 0o6777)])
        self.assertTrue(u.apply(self.cfg)["applied"])
        mode = stat.S_IMODE((self.root / "usr/local/lib/spectranox/x.py").stat().st_mode)
        self.assertEqual(mode & 0o7022, 0, oct(mode))       # no setuid/setgid/sticky, not group/world writable

    # ---- an update that cannot be confirmed as the vendor's ---------------------
    def test_wrong_signature_is_refused(self):
        self.good(version="1.1.0")
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644),
                               ("usr/local/lib/spectranox/a.py", b"# evil\n", 0o644)], bad_sig=True)
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        self.assertUntouched()
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "signature")])
        self.assertIn("update not_confirmed sign_check: spectranox-1.1.0.tar.zst with the signature from",
                      self.log.text())
        code, out, _ = self.command("apply")
        self.assertEqual((code, out), (1, SENTENCES["not_confirmed"] + "\n"))

    def test_bundle_changed_after_signing_is_refused(self):
        bundle = self.good()
        bundle.write_bytes(bundle.read_bytes() + b"garbage")
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        self.assertUntouched()
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "checksum")])
        self.assertIn("checksum: spectranox-1.1.0.tar.zst has sha256", self.log.text())
        self.assertEqual(self.command("apply")[0], 1)

    def test_signed_by_another_key_is_refused(self):
        self.good()
        other = self.tmp / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(other)],
                       check=True, capture_output=True)
        with mock.patch.object(self, "priv", other):
            self.good()                                      # republished, signed with the wrong key
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        self.assertUntouched()

    def test_a_missing_vendor_key_file_is_not_named_to_the_user(self):
        self.good()
        missing = self.tmp / "nowhere" / "guard-public.pem"
        with mock.patch.object(g, "PUBLIC_KEY_PATH", missing):
            res = u.apply(self.cfg)
            code, out, err = self.command("apply")
        self.assertAnswer(res, "not_confirmed")
        self.assertNotIn("guard-public", json.dumps(res) + out + err)
        self.assertEqual(code, 1)
        self.assertIn(str(missing), self.log.text(), "the path is in the root-only log")
        self.assertUntouched()

    def test_a_signature_that_cannot_be_downloaded_is_a_download_fault_not_a_wrong_signature(self):
        bundle = self.good()
        (self.chan / (bundle.name + ".sig")).unlink()        # the address answers "not found" for it
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "download_problem")
        self.assertEqual(self.failed(), [("download", "download_problem", "http_error")])
        self.assertIn("(the signature): HTTPError: HTTP Error 404", self.log.text())
        code, out, _ = self.command("apply")
        self.assertEqual((code, out), (1, SENTENCES["download_problem"] + "\n"))
        self.assertUntouched()

    def test_a_signature_download_that_gets_no_answer_is_a_connection_fault(self):
        self.good()
        real = u._http_get

        def no_signature(url, *a, **k):
            if url.endswith(".sig"):
                raise urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"))
            return real(url, *a, **k)

        with mock.patch.object(u, "_http_get", side_effect=no_signature):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "download_offline")
        self.assertEqual(self.failed(), [("download", "download_offline", "refused")])
        self.assertIn("Connection refused", self.log.text())
        self.assertUntouched()

    def test_a_bundle_that_cannot_be_downloaded(self):
        bundle = self.good()
        bundle.unlink()
        res = u.apply(self.cfg)
        self.assertAnswer(res, "download_problem")
        self.assertEqual(self.failed(), [("download", "download_problem", "http_error")])
        self.assertIn("HTTP Error 404", self.log.text())
        self.assertIn(f"GET {self.url}/stable/spectranox-1.1.0.tar.zst", self.log.text())
        self.assertEqual(self.command("apply")[0], 1)
        self.assertUntouched()

    def test_a_bundle_larger_than_allowed_is_not_downloaded(self):
        self.good()
        with mock.patch.object(u, "MAX_BUNDLE_BYTES", 64):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "download_problem")
        self.assertEqual(self.failed(), [("download", "download_problem", "too_large")])
        self.assertIn("TooLarge", self.log.text())
        self.assertUntouched()

    # ---- an update file that is not as it should be -------------------------------
    def test_path_that_climbs_out_is_refused(self):
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644), ("../../../../etc/evil", b"x", 0o644)])
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "faulty_update")
        self.assertEqual(self.failed(), [("unpack", "faulty_update", "contents")])
        self.assertIn("unsafe path in bundle: '../../../../etc/evil'", self.log.text())
        self.assertUntouched()

    def test_absolute_path_is_refused(self):
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644), ("/etc/evil", b"x", 0o644)])
        self.assertAnswer(u.apply(self.cfg), "faulty_update")
        self.assertIn("/etc/evil", self.log.text())
        self.assertUntouched()

    def test_symlink_is_refused(self):
        link = tarfile.TarInfo("opt/x")
        link.type, link.linkname = tarfile.SYMTYPE, "/root/.ssh"
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644), link,
                               ("opt/x/authorized_keys", b"ssh-ed25519 AAAA evil", 0o644)])
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "faulty_update")
        self.assertIn("link or special file", self.log.text())
        self.assertFalse((self.root / "opt").exists())

    def test_hardlink_is_refused(self):
        link = tarfile.TarInfo("usr/x")
        link.type, link.linkname = tarfile.LNKTYPE, "/etc/shadow"
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644), link])
        self.assertAnswer(u.apply(self.cfg), "faulty_update")
        self.assertIn("link or special file", self.log.text())

    def test_writing_outside_the_allowed_directories_is_refused(self):
        self.publish("1.1.0", [("VERSION", b"1.1.0", 0o644), ("root/.bashrc", b"x", 0o644)])
        self.assertAnswer(u.apply(self.cfg), "faulty_update")
        self.assertIn("outside the allowed directories", self.log.text())
        self.assertFalse((self.root / "root").exists())

    def test_old_bundle_announced_as_new_is_refused(self):
        # latest.json is not signed: it may claim anything. The signed VERSION decides.
        self.publish("0.9.0", [("VERSION", b"0.9.0", 0o644),
                               ("usr/local/lib/spectranox/a.py", b"# old vulnerable a\n", 0o644)],
                     announce="9.9.9")
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "not_confirmed")
        self.assertEqual(self.failed(), [("verify", "not_confirmed", "other_version")])
        self.assertIn("the bundle is version 0.9.0, not the announced 9.9.9", self.log.text())
        self.assertUntouched()

    def test_same_version_is_not_reinstalled_even_when_forced(self):
        self.version_file.write_text("1.1.0\n")
        self.good("1.1.0")
        res = u.apply(self.cfg, force=True)
        self.assertFalse(res.get("applied"))
        self.assertAnswer(res, "up_to_date")
        self.assertEqual(self.old.read_text(), "# old a\n")

    def test_bundle_without_a_version_is_refused(self):
        self.publish("1.1.0", [("usr/local/lib/spectranox/a.py", b"# new a\n", 0o644)])
        res = u.apply(self.cfg)
        self.assertAnswer(res, "faulty_update")
        self.assertEqual(self.failed(), [("unpack", "faulty_update", "no_version")])
        self.assertIn("no readable VERSION file", self.log.text())
        self.assertUntouched()

    def test_a_version_file_that_is_not_text_or_not_a_number_is_refused(self):
        for content, cause in ((b"\xff\xfe\x00junk", "no_version"), (b"latest", "bad_version")):
            with self.subTest(content=content):
                self.events.clear()
                self.publish("1.1.0", [("VERSION", content, 0o644),
                                       ("usr/local/lib/spectranox/a.py", b"# new a\n", 0o644)])
                res = u.apply(self.cfg)
                self.assertAnswer(res, "faulty_update")
                self.assertEqual(self.failed(), [("unpack", "faulty_update", cause)])
                self.assertUntouched()

    # ---- an update that this computer could not install ---------------------------
    def test_failed_write_undoes_everything(self):
        # b.py cannot be written because a directory is in its place: a.py, already
        # replaced by then, must come back, and no half-written file may remain.
        (self.root / "usr/local/lib/spectranox/b.py").mkdir()
        self.good()
        res = u.apply(self.cfg)
        self.assertFalse(res["ok"])
        self.assertAnswer(res, "install")
        self.assertEqual(self.failed(), [("write", "install", "write")])
        self.assertIn("failed writing usr/local/lib/spectranox/b.py", self.log.text())
        self.assertEqual(self.old.read_text(), "# old a\n")
        self.assertEqual(self.version_file.read_text().strip(), "1.0.0")
        leftovers = [p.name for p in (self.root / "usr/local/lib/spectranox").iterdir() if ".spx-" in p.name]
        self.assertEqual(leftovers, [])

    def test_a_full_disk_is_told_in_plain_words_and_everything_is_undone(self):
        self.good()
        real = shutil.copy2

        def full(src, dst, *a, **k):
            if str(dst).endswith("b.py.spx-new"):
                raise OSError(errno.ENOSPC, "No space left on device", str(dst))
            return real(src, dst, *a, **k)

        with mock.patch.object(u.shutil, "copy2", side_effect=full):
            res = u.apply(self.cfg)
            code, out, err = self.command("apply")
        self.assertAnswer(res, "install")
        self.assertEqual((code, out, err), (1, SENTENCES["install"] + "\n", ""))
        self.assertIn("[Errno 28] No space left on device", self.log.text())
        self.assertUntouched()

    def test_files_that_cannot_be_put_back_are_not_called_unchanged(self):
        # The write of b.py fails, and then a.py cannot be put back either: "nothing was
        # changed" would not be true, so another sentence is used.
        (self.root / "usr/local/lib/spectranox/b.py").mkdir()
        self.good()
        real = shutil.copy2

        def no_way_back(src, dst, *a, **k):
            if str(dst).endswith(".spx-rollback"):
                raise OSError(errno.EIO, "Input/output error", str(dst))
            return real(src, dst, *a, **k)

        with mock.patch.object(u.shutil, "copy2", side_effect=no_way_back):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "restore")
        self.assertNotIn("nothing was changed", res["reason"])
        self.assertEqual(self.failed(), [("write", "restore", "write")])
        self.assertIn("could not put back usr/local/lib/spectranox/a.py", self.log.text())
        self.assertEqual(self.old.read_text(), "# new a\n", "the stand-in fault really left the new file")

    def test_a_backup_folder_that_cannot_be_made(self):
        self.good()
        (self.tmp / "backup").write_text("a file where the folder should be")
        with mock.patch.object(u, "_is_root", return_value=True):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "install")
        self.assertEqual(self.failed(), [("write", "install", "backup")])
        self.assertIn(str(self.tmp / "backup"), self.log.text())
        self.assertUntouched()

    def test_without_root_rights_the_command_says_to_use_sudo_before_downloading_anything(self):
        self.good()
        asked = []
        real = u._http_get
        with mock.patch.object(u, "_is_root", return_value=False), \
                mock.patch.object(u, "_can_write_below", return_value=False), \
                mock.patch.object(u, "_http_get", side_effect=lambda url, *a, **k: (asked.append(url),
                                                                                    real(url, *a, **k))[1]):
            res = u.apply(self.cfg)
            code, out, _ = self.command("apply")
        self.assertAnswer(res, "needs_root")
        self.assertEqual((code, out), (1, "Run this command with sudo.\n"))
        self.assertTrue(asked and all(url.endswith("/latest.json") for url in asked), asked)
        self.assertEqual(self.events, [])
        self.assertUntouched()

    def test_a_write_refused_for_lack_of_root_rights_says_to_use_sudo(self):
        self.good()
        with mock.patch.object(u, "_is_root", return_value=False):
            self.assertTrue(u._needs_root(PermissionError()))
        with mock.patch.object(u, "_is_root", return_value=True):
            self.assertFalse(u._needs_root(PermissionError()), "root is never told to use sudo")
        self.assertFalse(u._needs_root(OSError(errno.ENOSPC, "No space left on device")))
        real = shutil.copy2

        def refused(src, dst, *a, **k):
            if str(dst).endswith(".spx-new"):
                raise PermissionError(errno.EACCES, "Permission denied", str(dst))
            return real(src, dst, *a, **k)

        with mock.patch.object(u, "_is_root", return_value=False), \
                mock.patch.object(u, "_can_write_below", return_value=True), \
                mock.patch.object(u.shutil, "copy2", side_effect=refused):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "needs_root")
        self.assertUntouched()

    def test_a_missing_unpacking_program_is_a_fault_of_this_computer(self):
        self.good()
        which = shutil.which
        with mock.patch.object(u.tarfile, "open", side_effect=tarfile.ReadError("not a tar file")), \
                mock.patch.object(u.shutil, "which",
                                  side_effect=lambda name, *a, **k: None if name == "zstd" else which(name, *a, **k)):
            res = u.apply(self.cfg)
        self.assertAnswer(res, "install")
        self.assertEqual(self.failed(), [("unpack", "install", "unpack")])
        self.assertUntouched()

    def test_an_update_after_which_the_system_files_cannot_be_confirmed(self):
        self.good()
        integrity = {"ok": False, "reason": "manifest unreadable: [Errno 2] No such file or directory: "
                                            "'/etc/spectranox/integrity-manifest.json'",
                     "mismatches": ["usr/local/lib/spectranox/a.py"], "missing": []}
        with mock.patch.object(g, "verify_integrity", return_value=integrity):
            res = u.apply(self.cfg)
        self.assertTrue(res["ok"] and res["applied"])
        self.assertIs(res["integrity_after"], False)
        self.assertAnswer(res, "updated_unconfirmed")
        self.assertIn("integrity-manifest.json", self.log.text())
        self.assertEqual(self.version_file.read_text().strip(), "1.1.0")

    def test_the_command_prints_the_new_version_after_an_update(self):
        self.good()
        code, out, err = self.command("apply")
        self.assertEqual(code, 0)
        self.assertEqual(out, "Spectranox Security OS was updated.\nInstalled version: 1.1.0 (before: 1.0.0)\n")
        self.assertEqual(err, "")

    # ---- settings ----------------------------------------------------------------------
    def test_automatic_updates_can_be_switched_off(self):
        self.good()
        res = u.apply(dict(self.cfg, auto_update=False))
        self.assertTrue(res["ok"])
        self.assertFalse(res["applied"])
        self.assertAnswer(res, "auto_off")
        self.assertUntouched()
        code, out, _ = self.command("apply", cfg=dict(self.cfg, auto_update=False))
        self.assertEqual((code, out), (0, SENTENCES["auto_off"] + "\n"))
        self.assertTrue(u.apply(dict(self.cfg, auto_update=False), force=True)["applied"])

    def test_revoked_machine_is_not_updated(self):
        self.good()
        for status in ("revoked", "expired", "stale"):
            with self.subTest(status=status), \
                    mock.patch.object(g, "license_status",
                                      return_value={"status": status, "activated": False, "reason": ""}):
                res = u.apply(self.cfg)
                self.assertFalse(res["ok"], status)
                self.assertAnswer(res, "license_" + status)
                self.assertEqual(self.command("apply")[0], 1)
        self.assertUntouched()

    def test_a_computer_without_a_place_is_not_told_that_its_license_is_bad(self):
        self.good()
        for code in ("device_limit", "device_removed"):
            with self.subTest(code), mock.patch.object(g, "license_status", return_value={
                    "status": "revoked", "activated": False, "code": code, "reason": ""}):
                self.assertAnswer(u.apply(self.cfg), "license_place")
                self.assertEqual(self.command("apply")[0], 1)
        self.assertUntouched()

    def test_a_time_limit_setting_that_is_not_a_number_is_not_a_network_fault(self):
        self.good()
        for odd in ("soon", None, [], 0, -3, 10 ** 30, "6.5.1"):
            with self.subTest(setting=odd), mock.patch.object(u, "_TIMEOUT_NOTED", False):
                self.log.clear()
                cfg = dict(self.cfg, network_timeout_sec=odd)
                self.assertEqual(u._timeout(cfg), 6)
                info = u.check(cfg)
                self.assertAnswer(info, "available")
                self.assertNotIn("unreachable", info)
                self.assertIn("update setting network_timeout_sec is", self.log.text())
        self.assertEqual(u._timeout(dict(self.cfg, network_timeout_sec="12")), 12)

    def test_version_comparison(self):
        self.assertTrue(u.is_newer("1.1.0", "1.0.0"))
        self.assertTrue(u.is_newer("1.10", "1.9.9"))
        self.assertTrue(u.is_newer("2", "1.99.99"))
        self.assertFalse(u.is_newer("1.0.0", "1.0.0"))
        self.assertFalse(u.is_newer("1.0", "1.0.0"))
        self.assertFalse(u.is_newer("0.9", "1.0.0"))
        for junk in ("", "latest", "1.1.0-rc1", "9.9.9; rm -rf /", "1..2"):
            self.assertFalse(u.is_newer(junk, "1.0.0"), junk)


@unittest.skipUnless(HAVE, "openssl and zstd required")
class TheUpdateAddressAnswersSomethingElse(Machine):
    """The owner's case (2026-12-24): the update address was reached and answered, but not with
    an update list. That is a fault on the vendor's side. It is not "no network": the person is
    told that the service is not ready and the vendor is told. It is not a fault of this computer
    either: the command ends with its own exit code (76), which the timer's service does not
    count as a failure."""

    def test_a_web_page_instead_of_the_update_list(self):
        # What https://spectranox.in/securityos/updates/stable/latest.json answered on
        # 2026-12-24: HTTP 200 with the website's own page.
        self.answer(PAGE, ctype="text/html")
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="not_json", in_log=(
            "update server_problem not_json: GET " + self.url + "/stable/latest.json", "HTTP 200, text/html",
            f"{len(PAGE)} bytes", "<!doctype html>", "JSONDecodeError: Expecting value: line 1 column 1 (char 0)"))

    def test_an_empty_reply(self):
        self.answer(b"")
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="not_json", in_log=(
            "0 bytes", "JSONDecodeError: Expecting value: line 1 column 1 (char 0)"))

    def test_not_found(self):
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="http_error", in_log=(
            "update server_problem http_error: GET " + self.url + "/stable/latest.json",
            "HTTPError: HTTP Error 404"))

    def test_a_server_error(self):
        self.answer(b"<html><body>Internal Server Error</body></html>", status=500, ctype="text/html")
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="http_error", in_log=("HTTP Error 500",))

    def test_refused_by_the_server(self):
        self.answer(b"Forbidden", status=403, ctype="text/plain")
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="http_error", in_log=("HTTP Error 403",))

    def test_a_reply_over_the_size_limit(self):
        self.answer(json.dumps({"version": "1.1.0", "notes": "x" * (64 * 1024)}).encode())
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="too_large", in_log=(
            "update server_problem too_large", "TooLarge: the reply is larger than the 65536 bytes allowed"))

    def test_a_reply_that_is_not_text(self):
        self.answer(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff\xab\xae\x05\x00")
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="not_text", in_log=(
            "UnicodeDecodeError: 'utf-8' codec can't decode byte 0x8b",))

    def test_json_of_the_wrong_shape(self):
        for body in (b"[]", b'"1.1.0"', b"null", b"17"):
            with self.subTest(body=body):
                self.log.clear()
                self.answer(body)
                self.assertCheckFails(self.cfg, "server_problem", 76, cause="wrong_shape",
                                      in_log=("update server_problem wrong_shape",))

    def test_json_nested_too_deep_to_read(self):
        self.answer(b"[" * 30000)
        self.assertCheckFails(self.cfg, "server_problem", 76, cause="not_json", in_log=("not_json",))

    def test_an_update_list_with_unusable_fields(self):
        good = {"version": "1.1.0", "bundle": "spectranox-1.1.0.tar.zst", "sha256": "0" * 64, "sig": "s"}
        for field, value in (("bundle", "../../x.tar.zst"), ("version", "1.1.0-rc1"), ("version", "1.1.0\n"),
                             ("sha256", "0" * 63), ("sig", "a/b"), ("bundle", "x.tar.zst\n"), ("bundle", "")):
            with self.subTest(field=field, value=value):
                self.log.clear()
                self.answer(json.dumps(dict(good, **{field: value})).encode())
                self.assertCheckFails(self.cfg, "server_problem", 76, cause="wrong_fields",
                                      in_log=("unusable fields: " + field,))


@unittest.skipUnless(HAVE, "openssl and zstd required")
class NothingAnswers(Machine):
    """No connection is the everyday case for the timer that runs "spectranox-update apply"
    three minutes after every start. On a real boot with no network (2026-12-22) that run ended
    with exit code 1 and left spectranox-update.service in the failed state. Not reaching the
    update address is not a failure of the machine: the command says so with its own exit code
    (75), which the service counts as success, and nothing is reported to the vendor."""

    def closed_port(self):
        probe = socket.socket()                 # a port on which nothing listens: refused at once
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_a_refused_connection(self):
        cfg = dict(self.cfg, update_url=f"http://127.0.0.1:{self.closed_port()}", network_timeout_sec=2)
        self.assertCheckFails(cfg, "offline", 75, in_log=(
            "update offline refused: GET http://127.0.0.1:", "[Errno 111] Connection refused"))

    def test_a_name_that_cannot_be_looked_up(self):
        cfg = dict(self.cfg, update_url="https://updates.spectranox.test/securityos/updates")
        lookup = socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
        with mock.patch("socket.getaddrinfo", side_effect=lookup):
            self.assertCheckFails(cfg, "offline", 75, in_log=(
                "update offline name_lookup: GET https://updates.spectranox.test/securityos/updates/stable/"
                "latest.json", "Temporary failure in name resolution"))

    def test_no_answer_in_time(self):
        silent = socket.socket()                # takes the connection and never answers
        silent.bind(("127.0.0.1", 0))
        silent.listen(8)
        self.addCleanup(silent.close)
        cfg = dict(self.cfg, update_url=f"http://127.0.0.1:{silent.getsockname()[1]}", network_timeout_sec=1)
        self.assertCheckFails(cfg, "offline", 75, in_log=("update offline no_answer_in_time", "timed out"))

    def test_a_certificate_that_cannot_be_trusted(self):
        cert, key = self.tmp / "cert.pem", self.tmp / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=127.0.0.1",
                        "-addext", "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True)
        httpd, url = serve(self.web, tls=(str(cert), str(key)))
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.good()
        self.assertCheckFails(dict(self.cfg, update_url=url), "offline", 75, in_log=(
            "update offline secure_connection: GET https://127.0.0.1:", "CERTIFICATE_VERIFY_FAILED"))

    def test_a_connection_that_is_dropped_before_the_answer(self):
        dropper = socket.socket()
        dropper.bind(("127.0.0.1", 0))
        dropper.listen(8)
        self.addCleanup(dropper.close)
        stop = threading.Event()
        self.addCleanup(stop.set)

        def hang_up():
            dropper.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = dropper.accept()
                    conn.recv(4096)
                    conn.close()
                except OSError:
                    pass

        threading.Thread(target=hang_up, daemon=True).start()
        cfg = dict(self.cfg, update_url=f"http://127.0.0.1:{dropper.getsockname()[1]}", network_timeout_sec=3)
        self.assertCheckFails(cfg, "offline", 75, in_log=("update offline dropped",))

    def test_the_command_has_its_own_exit_code_for_no_connection(self):
        self.assertEqual(self.cli.EXIT_CHANNEL_UNREACHABLE, 75)
        cases = (({"ok": True, "reason": SENTENCES["up_to_date"]}, 0),
                 ({"ok": False, "offline": True, "code": "offline", "reason": SENTENCES["offline"]}, 75),
                 ({"ok": False, "code": "not_confirmed", "reason": SENTENCES["not_confirmed"]}, 1),
                 ({"ok": False, "offline": False, "code": "server_problem",
                   "reason": SENTENCES["server_problem"]}, 76),
                 ({"ok": False, "offline": False, "code": "setup_problem",
                   "reason": SENTENCES["setup_problem"]}, 1),
                 ({"ok": False, "offline": False, "code": "license_revoked",
                   "reason": SENTENCES["license_revoked"]}, 1))
        for result, code in cases:
            with self.subTest(result=result), mock.patch.object(self.cli.u, "apply", return_value=result), \
                    mock.patch("builtins.print"):
                self.assertEqual(self.cli.main(["apply"]), code)

    def test_the_service_counts_that_exit_code_as_success(self):
        script = (_HERE.parent / "live-build" / "scripts" / "apply-guard.sh").read_text(encoding="utf-8")
        script = script.replace("\r\n", "\n")
        start = script.index('cat > "$SYSD/spectranox-update.service" <<')
        unit = script[start:script.index("\nEOF\n", start)]
        self.assertIn("ExecStart=/usr/local/bin/spectranox-update apply", unit)
        self.assertRegex(unit, r"(?m)^SuccessExitStatus=75( |$)")


@unittest.skipUnless(HAVE, "openssl and zstd required")
class NotSetUp(Machine):
    def test_no_update_address_is_not_an_error(self):
        cfg = dict(self.cfg, update_url="")
        info = u.check(cfg)
        self.assertAnswer(info, "not_set_up")
        self.assertFalse(info["checked"])
        self.assertNotIn("unreachable", info)
        res = u.apply(cfg)
        self.assertAnswer(res, "not_set_up")
        self.assertTrue(res["ok"], "nothing failed: updates are simply not set up")
        self.assertFalse(res.get("offline"))
        self.assertEqual(self.events, [])
        self.assertEqual(self.log.text(), "", "nothing went wrong, so nothing is in the detail log")
        for sub in ("check", "apply"):
            code, out, err = self.command(sub, cfg=cfg)
            self.assertEqual((code, out.splitlines()[-1], err), (0, SENTENCES["not_set_up"], ""))

    def test_an_address_that_cannot_be_used_is_a_fault_of_the_set_up_not_of_the_network(self):
        for address in ("spectranox.in/securityos/updates", "ftp://spectranox.in/updates", "file:///srv/updates",
                        "https://", "https://spectranox.in:99999/u", "https://spec tranox.in/u"):
            with self.subTest(address=address):
                self.log.clear()
                self.assertCheckFails(dict(self.cfg, update_url=address), "setup_problem", 1, cause="bad_address",
                                      in_log=("update setup_problem bad_address",
                                              address.rstrip("/").split()[0]))

    def test_a_channel_name_that_cannot_be_used(self):
        self.good()
        self.assertCheckFails(dict(self.cfg, update_channel="../stable"), "setup_problem", 1,
                              cause="bad_channel_name", in_log=("update setup_problem bad_channel_name",))


@unittest.skipUnless(HAVE, "openssl and zstd required")
class TheCommand(Machine):
    def test_check_prints_the_versions_and_one_plain_sentence(self):
        self.good()
        code, out, err = self.command("check")
        self.assertEqual(code, 10)
        self.assertEqual(out, "Installed version: 1.0.0\nNewest version: 1.1.0\n"
                              "A new version of Spectranox Security OS is ready to install.\n")
        self.assertEqual(err, "")
        self.version_file.write_text("1.1.0\n")
        code, out, err = self.command("check")
        self.assertEqual((code, out, err), (0, "Installed version: 1.1.0\nNewest version: 1.1.0\n"
                                               "Spectranox Security OS is up to date.\n", ""))

    def test_status_shows_no_address_no_device_id_and_no_internal_name(self):
        release = {"version": "1.1.0", "channel": "stable", "mandatory": True}
        shown = ""
        with mock.patch.object(u, "control_release", return_value=None):
            code, out, err = self.command("status")
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(out, "Installed version: 1.0.0\nAutomatic updates: on\n")
            shown += out
            code, out, _ = self.command("status", cfg=dict(self.cfg, auto_update=False, update_url=""))
            self.assertEqual(out, "Installed version: 1.0.0\nAutomatic updates: off\n"
                                  "Updates are not set up on this computer.\n")
            shown += out
        with mock.patch.object(u, "control_release", return_value=release):
            code, out, _ = self.command("status")
            self.assertEqual(out, "Installed version: 1.0.0\nAutomatic updates: on\n"
                                  "Ready to install: version 1.1.0 (required update)\n")
            shown += out
            release["mandatory"] = False
            self.assertEqual(self.command("status")[1].splitlines()[-1], "Ready to install: version 1.1.0")
        for piece in (self.url, "127.0.0.1", g.machine_id(), "update_url", "auto_update", "channel", "machine",
                      "control plane", "legacy", "source"):
            self.assertNotIn(piece, shown)

    def test_status_gives_root_the_technical_lines_with_the_debug_switch(self):
        stream = FakeTerminal()
        with mock.patch.object(u, "control_release", return_value=None), \
                mock.patch.object(g, "_is_root", return_value=True), \
                mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": "1"}):
            code, out, err = self.command("status", stderr=stream)
        self.assertEqual((code, out), (0, "Installed version: 1.0.0\nAutomatic updates: on\n"))
        self.assertIn("detail: update address: " + self.url, err)
        self.assertIn("detail: update channel: stable", err)

    def test_the_detail_is_shown_only_to_root_with_the_debug_switch_on_a_terminal(self):
        self.answer(PAGE, ctype="text/html")
        detail = "JSONDecodeError: Expecting value"
        cases = (("root, switch on, terminal", True, "1", FakeTerminal(), True),
                 ("not root", False, "1", FakeTerminal(), False),
                 ("switch off", True, "", FakeTerminal(), False),
                 ("switch set to something else", True, "yes", FakeTerminal(), False),
                 ("not a terminal (a service, a pipe)", True, "1", io.StringIO(), False))
        for name, root, switch, stream, shown in cases:
            with self.subTest(case=name), mock.patch.object(g, "_is_root", return_value=root), \
                    mock.patch.dict(os.environ, {"SPECTRANOX_DEBUG": switch}), \
                    mock.patch.object(g, "_DETAIL_MEMORY", []):
                code, out, err = self.command("check", stderr=stream)
                self.assertEqual(code, 76)
                self.assertEqual(out.splitlines()[-1], SENTENCES["server_problem"])
                self.assertEqual(detail in err, shown, err)
                if shown:
                    self.assertIn("detail: ", err)
                    self.assertIn(self.url + "/stable/latest.json", err)
                else:
                    self.assertEqual(err, "")

    def test_something_unexpected_gives_one_plain_sentence_and_the_story_goes_to_the_log(self):
        boom = RuntimeError("boom in /usr/local/lib/spectranox/spectranox_update.py")
        for sub, sentence in (("check", "Something went wrong and the command stopped. Nothing was changed."),
                              ("status", "Something went wrong and the command stopped. Nothing was changed."),
                              ("apply", "Something went wrong and the update stopped. "
                                        "Restart the computer, then check for updates again.")):
            with self.subTest(command=sub), mock.patch.object(u, "check", side_effect=boom), \
                    mock.patch.object(u, "apply", side_effect=boom), \
                    mock.patch.object(u, "installed_version", side_effect=boom):
                self.log.clear()
                code, out, err = self.command(sub)
                self.assertEqual((code, out, err), (1, "", sentence + "\n"))
                self.assertIn(f"update crash {sub}: RuntimeError: boom in /usr/local/lib/spectranox", self.log.text())

    def test_a_broken_or_missing_library_is_told_in_plain_words_without_a_traceback(self):
        assert_plain(self.cli.MISSING_TEXT, sentence=True)
        folder = self.tmp / "bin"
        folder.mkdir()
        shutil.copy(_HERE / "spectranox-update.py", folder / "spectranox-update.py")
        (folder / "spectranox_update.py").write_text("raise RuntimeError('half-written file')\n")
        script = (folder / "spectranox-update.py").read_text(encoding="utf-8")
        # Only the copy beside the command is tried: the installed one and the source tree are left out.
        script = script.replace('"/usr/local/lib/spectranox/spectranox_update.py"', repr(str(folder / "none.py")))
        script = script.replace('"/workspace/llm/spectranox_update.py"', repr(str(folder / "none.py")))
        (folder / "spectranox-update.py").write_text(script, encoding="utf-8")
        run = subprocess.run([sys.executable, "-B", str(folder / "spectranox-update.py"), "check"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual((run.returncode, run.stdout, run.stderr), (3, "", self.cli.MISSING_TEXT + "\n"))

    def test_a_mistyped_command_is_answered_in_plain_words(self):
        for argv, expected in ((["chek"], "argument command: invalid choice: 'chek'"),
                               ([], "the following arguments are required: command"),
                               (["apply", "--now"], "unrecognized arguments: --now")):
            with self.subTest(argv=argv):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()), \
                        self.assertRaises(SystemExit) as stop:
                    self.cli.main(argv)
                self.assertEqual(stop.exception.code, 2)
                self.assertIn(expected, err.getvalue())
                assert_plain(err.getvalue())
                self.assertNotIn("cmd", err.getvalue())
                self.assertNotIn("error", err.getvalue())
                self.assertEqual(err.getvalue().splitlines()[-1],
                                 "Run 'spectranox-update -h' to see how the command is used.")

    def test_the_help_is_plain(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as stop:
            self.cli.main(["--help"])
        self.assertEqual(stop.exception.code, 0)
        assert_plain(out.getvalue())
        for word in ("over-the-air", "bundle", "channel", "component", "positional", "cmd"):
            self.assertNotIn(word, out.getvalue())
        for line in ("commands:", "    check     see whether a newer version is ready",
                     "    apply     download, check and install the update (needs sudo)",
                     "    status    show the installed version and the update settings"):
            self.assertIn(line, out.getvalue())


# =============================================================================
# The review of the first fix round (2026-12-24): findings rv1-1 to rv1-5
# =============================================================================

def unit_text(name="spectranox-update.service"):
    """The text of one unit as live-build/scripts/apply-guard.sh writes it into the OS."""
    script = (_HERE.parent / "live-build" / "scripts" / "apply-guard.sh").read_text(encoding="utf-8")
    script = script.replace("\r\n", "\n")
    start = script.index('cat > "$SYSD/' + name + '" <<')
    return script[script.index("\n", start) + 1:script.index("\nEOF\n", start)]


@unittest.skipUnless(HAVE, "openssl and zstd required")
class TheTimerAndTheExitCodes(Machine):
    """rv1-1. The update address answers with the website's own page today, and only the owner
    can publish an update list there. With exit code 1 for that, every machine sat in the failed
    state after each run of the timer (three minutes after a start, then every 12 hours) and
    sent a report each time. The fault is not the machine's: the command ends with 76, the unit
    counts 76 as "nothing failed here", and the vendor is told once a day."""

    def test_the_unit_counts_exactly_the_exit_codes_the_command_names(self):
        unit = unit_text()
        lines = [line for line in unit.splitlines() if line.startswith("SuccessExitStatus=")]
        self.assertEqual(len(lines), 1, unit)
        listed = [int(n) for n in lines[0].split("=", 1)[1].split()]
        self.assertEqual(sorted(listed), sorted(self.cli.UNIT_SUCCESS_EXIT_CODES))
        self.assertEqual(sorted(listed), [75, 76])
        self.assertEqual((self.cli.EXIT_CHANNEL_UNREACHABLE, self.cli.EXIT_SERVICE_NOT_READY), (75, 76))
        self.assertIn("ExecStart=/usr/local/bin/spectranox-update apply\n", unit)
        self.assertIn("Type=oneshot\n", unit)
        timer = unit_text("spectranox-update.timer")
        self.assertIn("OnBootSec=3min\n", timer)
        self.assertIn("OnUnitActiveSec=12h\n", timer)

    def test_only_a_fault_that_is_not_this_computers_is_counted_as_no_failure(self):
        fine = set(self.cli.UNIT_SUCCESS_EXIT_CODES) | {0}
        for code in u.REASONS:
            with self.subTest(code=code):
                ended = self.cli.apply_exit_code({"ok": False, "code": code, "reason": u.REASONS[code]})
                self.assertEqual(ended, 76 if code == "server_problem" else 1)
                self.assertEqual(ended in fine, code == "server_problem")
                self.assertEqual(self.cli.apply_exit_code({"ok": True, "code": code}), 0)
        self.assertEqual(self.cli.apply_exit_code({"ok": False, "offline": True, "code": "offline"}), 75)
        self.assertEqual(self.cli.check_exit_code({"available": False, "code": "server_problem"}), 76)
        self.assertEqual(self.cli.check_exit_code({"available": False, "code": "setup_problem"}), 1)
        self.assertEqual(self.cli.check_exit_code({"available": False, "code": "offline", "unreachable": True}), 75)
        self.assertEqual(self.cli.check_exit_code({"available": True, "code": "available"}), 10)
        for code in (1, 2, 3, 10, 130):          # a fault of this computer, a damaged part, a mistyped command
            self.assertNotIn(code, self.cli.UNIT_SUCCESS_EXIT_CODES)

    def test_the_timers_run_does_not_fail_when_the_address_answers_with_a_web_page(self):
        self.answer(PAGE, ctype="text/html")
        listed = [int(n) for n in re.search(r"(?m)^SuccessExitStatus=(.*)$", unit_text()).group(1).split()]
        code, out, err = self.command("apply")
        self.assertEqual((code, out, err), (76, SENTENCES["server_problem"] + "\n", ""))
        self.assertIn(code, listed, "the unit must not be left in the failed state for this")
        self.assertEqual(self.failed(), [("check", "server_problem", "not_json")])
        # A fault of the set-up of this computer still fails the unit.
        code, out, _ = self.command("apply", cfg=dict(self.cfg, update_url="ftp://spectranox.in/updates"))
        self.assertEqual((code, out), (1, SENTENCES["setup_problem"] + "\n"))
        self.assertNotIn(code, listed)

    def test_the_vendor_is_told_once_a_day_while_the_cause_is_the_same(self):
        self.answer(PAGE, ctype="text/html")
        day = 24 * 3600
        with mock.patch.object(u.time, "time", return_value=1_800_000_000.0) as clock:
            for _ in range(3):                                  # three runs of the timer
                self.assertAnswer(u.apply(self.cfg), "server_problem")
            self.assertEqual(self.failed(), [("check", "server_problem", "not_json")])
            clock.return_value += 12 * 3600                     # the next run, 12 hours later
            u.apply(self.cfg)
            self.assertEqual(len(self.failed()), 1, "the same cause within a day is not reported again")
            clock.return_value += 12 * 3600                     # a day after the report
            u.apply(self.cfg)
            self.assertEqual(self.failed(), [("check", "server_problem", "not_json")] * 2)
            clock.return_value += day - 1
            u.apply(self.cfg)
            self.assertEqual(len(self.failed()), 2)
        self.assertEqual(u.CHECK_REPORT_EVERY, day)

    def test_a_cause_that_changes_is_reported_at_once(self):
        with mock.patch.object(u.time, "time", return_value=1_800_000_000.0):
            self.answer(PAGE, ctype="text/html")
            u.apply(self.cfg)
            u.apply(self.cfg)
            self.answer(b"gone", status=404, ctype="text/plain")        # another cause, the same code
            u.apply(self.cfg)
            u.apply(self.cfg)
            u.apply(dict(self.cfg, update_channel="../x"))              # another code
            u.apply(dict(self.cfg, update_channel="../x"))
            self.answer(PAGE, ctype="text/html")                        # the first cause again
            u.apply(self.cfg)
        self.assertEqual(self.failed(), [("check", "server_problem", "not_json"),
                                         ("check", "server_problem", "http_error"),
                                         ("check", "setup_problem", "bad_channel_name"),
                                         ("check", "server_problem", "not_json")])

    def test_a_check_that_works_in_between_makes_the_next_fault_a_new_one(self):
        with mock.patch.object(u.time, "time", return_value=1_800_000_000.0):
            self.answer(PAGE, ctype="text/html")
            u.apply(self.cfg)
            self.version_file.write_text("1.1.0\n")
            self.answer(json.dumps({"version": "1.1.0", "bundle": "b.tar.zst", "sha256": "0" * 64}).encode())
            self.assertAnswer(u.apply(self.cfg), "up_to_date")
            self.answer(PAGE, ctype="text/html")
            u.apply(self.cfg)
            self.assertEqual(len(self.failed()), 2)
            # No connection in between says nothing about the fault: it is not reported anew.
            dead = dict(self.cfg, update_url="http://127.0.0.1:9", network_timeout_sec=1)
            self.assertAnswer(u.apply(dead), "offline")
            u.apply(self.cfg)
            self.assertEqual(len(self.failed()), 2)

    def test_nothing_is_sent_when_the_note_about_the_last_report_cannot_be_kept(self):
        self.answer(PAGE, ctype="text/html")
        (self.tmp / "var").write_text("not a folder")          # the guard's folder cannot be written
        with mock.patch.object(u, "_is_root", return_value=True):
            self.assertAnswer(u.apply(self.cfg), "server_problem")
            self.assertAnswer(u.apply(self.cfg), "server_problem")
        self.assertEqual(self.failed(), [], "without the note the computer would report at every run")
        self.assertIn("update report_not_noted", self.log.text())

    def test_the_note_holds_no_address_and_no_text_of_the_fault(self):
        self.answer(PAGE, ctype="text/html")
        u.apply(self.cfg)
        note = json.loads((self.tmp / "var" / u.CHECK_REPORT_NAME).read_text())
        self.assertEqual(sorted(note), ["at", "cause", "code"])
        self.assertEqual((note["code"], note["cause"]), ("server_problem", "not_json"))
        self.assertEqual(stat.S_IMODE((self.tmp / "var" / u.CHECK_REPORT_NAME).stat().st_mode), 0o600)


@unittest.skipUnless(HAVE, "openssl and zstd required")
class AVersionNumberNoComputerCanRead(Machine):
    """rv1-2. A faulty or hostile update server names a version of thousands of digits. Python
    refuses to turn that into a number; the check stopped with "restart the computer", which was
    untrue: the fault is the server's."""

    def offer(self, version):
        self.answer(json.dumps({"version": version, "bundle": "b.tar.zst", "sha256": "a" * 64}).encode())

    def test_a_version_of_5000_digits_is_a_fault_of_the_update_service(self):
        for version in ("9" * 5000, "1." + "9" * 5000, "1.0.0." + "7" * 4301, "1" * 10):
            with self.subTest(digits=len(version)):
                self.log.clear()
                self.offer(version)
                self.assertCheckFails(self.cfg, "server_problem", 76, cause="wrong_fields",
                                      in_log=("unusable fields: version",))

    def test_nine_digits_are_still_a_version(self):
        self.offer("999999999.1")
        info = u.check(self.cfg)
        self.assertAnswer(info, "available")
        self.assertEqual(info["latest"], "999999999.1")

    def test_comparing_never_stops_on_a_number_python_refuses(self):
        long = "9" * 5000
        with mock.patch.object(u, "_VERSION_RE", re.compile(r"^[0-9]+(\.[0-9]+){0,3}$")):   # the old, open rule
            self.assertFalse(u.is_newer(long, "1.0.0"))
            self.assertFalse(u.is_newer("2.0.0", long))
            self.offer(long)
            self.assertFalse(u.check(self.cfg)["available"])
        release = {"version": long, "bundle": "b.tar.zst", "sha256": "0" * 64, "sig_b64": "", "urls": [],
                   "mandatory": False, "notes": "", "rollout": 100, "channel": "stable"}
        self.assertFalse(u._control_result(release, "1.0.0")["available"])
        self.assertIsNone(u._valid_release(dict(release, sig="A" * 86 + "==", urls=["https://x.test/b"]), "stable"))


@unittest.skipUnless(HAVE, "openssl and zstd required")
class AVersionFileThatIsNotText(Machine):
    """rv1-4, seen through the updater. A damaged version file (bytes that are not UTF-8) stopped
    every spectranox-update command with "Something went wrong"."""

    def test_the_updater_goes_on_with_the_version_of_the_settings(self):
        self.version_file.write_bytes(b"\xff\xfe\xfd")
        self.good("1.1.0")
        fallback = str(g.DEFAULT_CONFIG.get("version", "1.0.0"))
        self.assertEqual(u.installed_version(), fallback)
        code, out, err = self.command("check")
        self.assertEqual((code, err), (10, ""))
        self.assertEqual(out, f"Installed version: {fallback}\nNewest version: 1.1.0\n"
                              "A new version of Spectranox Security OS is ready to install.\n")
        code, out, err = self.command("status")
        self.assertEqual((code, err), (0, ""))
        self.assertIn(f"Installed version: {fallback}\n", out)

    def test_the_updater_does_not_depend_on_the_license_part_catching_it(self):
        broken = UnicodeDecodeError("utf-8", b"\xff\xfe\xfd", 0, 1, "invalid start byte")
        with mock.patch.object(g, "os_version", side_effect=broken):
            self.assertRegex(u.installed_version(), r"^[0-9]+(\.[0-9]+){0,3}$")
            info = u.check(dict(self.cfg, update_url=""))
            self.assertAnswer(info, "not_set_up")
            self.assertIn("update version_unreadable", self.log.text())
            self.assertIn("UnicodeDecodeError", self.log.text())
        with mock.patch.object(g, "os_version", side_effect=OSError(5, "Input/output error")):
            self.assertRegex(u.installed_version(), r"^[0-9]+(\.[0-9]+){0,3}$")


@unittest.skipUnless(HAVE, "openssl and zstd required")
class AnAddressWithANameAndPasswordInIt(Machine):
    """rv1-5. An update address with "user:password@" in it was answered with "Check the
    internet connection" (exit 75, which the timer counts as success, for ever). The internet is
    fine: the address is what cannot be used."""

    def test_it_is_a_fault_of_the_set_up_not_of_the_network(self):
        host = self.url.split("://", 1)[1]
        for address in (f"http://user:hunter2pw@{host}", f"http://user@{host}", f"http://:hunter2pw@{host}",
                        "https://updates:hunter2pw@spectranox.test/u"):
            with self.subTest(address=address):
                self.log.clear()
                self.good()
                self.assertCheckFails(dict(self.cfg, update_url=address), "setup_problem", 1, cause="bad_address",
                                      in_log=("update setup_problem bad_address",))
                self.assertNotIn("hunter2pw", self.log.text(), "the password is not kept in the log either")

    def test_the_same_for_the_download_addresses_of_a_release(self):
        self.assertFalse(u._url_allowed("https://user:pw@dl.spectranox.test/b.tar.zst"))
        self.assertFalse(u._url_allowed("https://user@dl.spectranox.test/b.tar.zst"))
        self.assertTrue(u._url_allowed("https://dl.spectranox.test/b.tar.zst"))
        self.assertTrue(u._address_ok("https://spectranox.test/securityos/updates"))


class WhereTheAnswerIsPrintedCanFail(unittest.TestCase):
    """rv1-3. The command run for real, as its own process, with the output going somewhere that
    fails: a full disk, a reader that has gone, a terminal that knows only ASCII. Python's own
    words ("Exception ignored ... OSError: [Errno 28]", a traceback with the path of the file)
    must not appear, and the exit code must not be Python's 120."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.tmp / "etc").mkdir()
        # No update address: nothing here asks the network.
        (self.tmp / "etc" / "guard.json").write_text(json.dumps({"update_url": "", "firebase_db_url": ""}))
        (self.tmp / "etc" / "version").write_text("1.0.0\n")
        self.env = dict(os.environ, SPECTRANOX_GUARD_ETC=str(self.tmp / "etc"),
                        SPECTRANOX_GUARD_VAR=str(self.tmp / "var"), SPECTRANOX_GUARD_RUN=str(self.tmp / "run"),
                        SPECTRANOX_DETAIL_LOG_DIR=str(self.tmp / "log"), PYTHONDONTWRITEBYTECODE="1")
        self.env.pop("PYTHONIOENCODING", None)
        self.script = str(_HERE / "spectranox-update.py")

    def run_command(self, *argv, stdout, flags=(), env=None):
        run = subprocess.run([sys.executable, "-B", *flags, self.script, *argv], stdout=stdout,
                             stderr=subprocess.PIPE, env=env or self.env, timeout=120)
        err = run.stderr.decode("utf-8", "replace")
        for piece in ("Traceback", "Exception ignored", "Errno", "Error", "BrokenPipe", ".py", "line "):
            self.assertNotIn(piece, err)
        assert_plain(err, where="written to stderr by the command")
        return run.returncode, err

    def closed_pipe(self):
        """The writing end of a pipe whose reader has gone, as in "spectranox-update status | true"."""
        r, w = os.pipe()
        os.close(r)
        self.addCleanup(os.close, w)
        return w

    def test_the_plain_run_works(self):
        run = subprocess.run([sys.executable, "-B", self.script, "check"], capture_output=True, text=True,
                             env=self.env, timeout=120)
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertEqual(run.stdout.splitlines()[-1], SENTENCES["not_set_up"])

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_a_full_disk_behind_the_output(self):
        cli = load_cli()
        for argv in (("check",), ("status",), ("apply",), ("-h",)):
            for flags in ((), ("-u",)):                 # -u: every line is written at once
                with self.subTest(argv=argv, flags=flags), open("/dev/full", "wb") as full:
                    code, err = self.run_command(*argv, stdout=full, flags=flags)
                    if argv == ("-h",) and flags:
                        # Python's own help printer drops a failed write without a word.
                        self.assertEqual((code, err), (0, ""))
                        continue
                    self.assertEqual(err, cli.OUTPUT_LOST_TEXT + "\n")
                    self.assertEqual(code, 1, "the answer was lost, so this is not reported as success")
        assert_plain(cli.OUTPUT_LOST_TEXT, sentence=True)

    def test_a_reader_that_has_gone(self):
        for argv in (("status",), ("check",), ("-h",)):
            for flags in ((), ("-u",)):
                with self.subTest(argv=argv, flags=flags):
                    code, err = self.run_command(*argv, stdout=self.closed_pipe(), flags=flags)
                    self.assertEqual((code, err), (0, ""), "nobody reads any more: no message, and no failure")

    def test_the_help_on_a_terminal_that_knows_only_ascii(self):
        env = dict(self.env, PYTHONIOENCODING="ascii")
        for argv in (("-h",), ("apply", "-h"), ("status",)):
            with self.subTest(argv=argv):
                run = subprocess.run([sys.executable, "-B", self.script, *argv], capture_output=True, env=env,
                                     timeout=120)
                self.assertEqual((run.returncode, run.stderr), (0, b""))
                self.assertTrue(run.stdout.isascii() and run.stdout.strip())
        source = (_HERE / "spectranox-update.py").read_text(encoding="utf-8")
        self.assertTrue(source.isascii(), "every word the command can print is plain ASCII")

    def test_a_character_the_terminal_cannot_show_is_replaced_not_fatal(self):
        (self.tmp / "etc" / "version").write_text("1.0.0\u2014beta\n", encoding="utf-8")
        run = subprocess.run([sys.executable, "-B", self.script, "status"], capture_output=True,
                             env=dict(self.env, PYTHONIOENCODING="ascii"), timeout=120)
        self.assertEqual((run.returncode, run.stderr), (0, b""))
        self.assertIn(b"Installed version: 1.0.0?beta\n", run.stdout)

    def test_arguments_that_cannot_be_read_end_in_one_plain_sentence(self):
        cli = load_cli()
        err = io.StringIO()
        boom = UnicodeEncodeError("ascii", "\u2014", 0, 1, "ordinal not in range(128)")
        with mock.patch.object(cli.argparse.ArgumentParser, "parse_args", side_effect=boom), \
                mock.patch.object(cli.u.guard, "detail_log") as kept, contextlib.redirect_stderr(err):
            self.assertEqual(cli.main(["-h"]), 1)
        self.assertEqual(err.getvalue(), cli.CRASH_TEXT + "\n")
        self.assertIn("arguments: UnicodeEncodeError", kept.call_args[0][2])


class TheSentences(unittest.TestCase):
    def test_the_sentences_are_the_ones_agreed_word_for_word(self):
        self.assertEqual(u.REASONS, SENTENCES)

    def test_every_sentence_is_plain_and_every_code_is_a_code(self):
        for code, sentence in u.REASONS.items():
            with self.subTest(code=code):
                self.assertTrue(CODE_RE.fullmatch(code))
                assert_plain(sentence, sentence=True)

    def test_the_library_decides_by_the_code_and_never_by_the_sentence(self):
        # With every sentence replaced, each decision stays the same: nothing compares text.
        other = {code: f"Sentence number {n}." for n, code in enumerate(u.REASONS)}
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (tmp / "version").write_text("1.0.0\n")
        for obj, name, value in ((g, "OS_VERSION_PATH", tmp / "version"), (g, "VAR_DIR", tmp / "var"),
                                 (g, "OUTBOX_DIR", tmp / "var/outbox")):
            self.enterContext(mock.patch.object(obj, name, value))
        self.enterContext(mock.patch.object(g, "report_event", return_value={}))
        self.enterContext(mock.patch.object(g, "license_status", return_value={"status": "active"}))
        DetailLog(self, g)
        cfg = dict(g.DEFAULT_CONFIG, update_url="")
        with mock.patch.object(u, "control_release", return_value=None):
            for table in (u.REASONS, other):
                with self.subTest(sentences="real" if table is u.REASONS else "replaced"), \
                        mock.patch.dict(u.REASONS, table):
                    res = u.apply(cfg)
                    self.assertEqual((res["code"], res["ok"]), ("not_set_up", True))
        release = {"version": "1.1.0", "bundle": "b.tar.zst", "sha256": "0" * 64, "sig_b64": "", "urls": [],
                   "mandatory": False, "notes": "", "rollout": 100, "channel": "stable"}
        with mock.patch.object(u, "control_release", return_value=release), mock.patch.dict(u.REASONS, other):
            info = u.check(cfg)
            self.assertEqual((info["code"], info["reason"]), ("available", other["available"]))
            self.assertNotIn("channel_code", info, "no address is set: that is not a fault of the other source")

    def test_a_caught_exception_becomes_text_only_on_its_way_to_the_detail_log(self):
        for name in ("spectranox_update.py", "spectranox-update.py"):
            with self.subTest(file=name):
                self.assertEqual(exception_text_uses((_HERE / name).read_text(encoding="utf-8")), [])

    def test_a_value_error_is_not_a_network_fault(self):
        self.assertNotIn(ValueError, u._NET_ERRORS)
        self.assertNotIn(ValueError, u._REQUEST_ERRORS)
        self.assertFalse(issubclass(u.TooLarge, OSError), "the size limit has its own class")
        self.assertEqual(u._why(u.TooLarge("x")), (True, "too_large"))
        not_found = urllib.error.HTTPError("http://x.test/", 404, "Not Found", None, io.BytesIO(b""))
        self.addCleanup(not_found.close)
        self.assertEqual(u._why(not_found), (True, "http_error"))
        self.assertEqual(u._why(urllib.error.URLError(socket.gaierror(-2, "Name or service not known"))),
                         (False, "name_lookup"))
        self.assertEqual(u._why(TimeoutError("timed out")), (False, "no_answer_in_time"))
        self.assertEqual(u._why(urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))),
                         (False, "refused"))
        self.assertEqual(u._why(ssl.SSLCertVerificationError(1, "certificate verify failed")),
                         (False, "secure_connection"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
