#!/usr/bin/env python3
"""Tests for the Tor identity engine (no real Tor needed; a fake control server stands in)."""
import os
import socket
import tempfile
import threading
import unittest

import spectranox_tor_identity as tor


class FakeControl:
    """A minimal Tor control port: records AUTHENTICATE and SIGNAL lines, always replies 250."""

    def __init__(self, cookie_path: str):
        self.cookie_path = cookie_path
        self.lines: list[str] = []
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        try:
            conn, _ = self.srv.accept()
        except OSError:
            return
        f = conn.makefile("rwb")
        try:
            for raw in f:
                line = raw.decode("ascii", "replace").rstrip("\r\n")
                self.lines.append(line)
                if line.startswith("PROTOCOLINFO"):
                    f.write(b"250-PROTOCOLINFO 1\r\n")
                    f.write(f'250-AUTH METHODS=COOKIE COOKIEFILE="{self.cookie_path}"\r\n'.encode())
                    f.write(b'250-VERSION Tor="0.4.9.18"\r\n250 OK\r\n')
                    f.flush()
                elif line.startswith("AUTHENTICATE"):
                    f.write(b"250 OK\r\n"); f.flush()
                elif line.startswith("SIGNAL"):
                    f.write(b"250 OK\r\n"); f.flush()
                elif line.startswith("QUIT"):
                    f.write(b"250 closing connection\r\n"); f.flush()
                    break
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        try:
            self.srv.close()
        except OSError:
            pass


class ControlClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tor-id-test-")
        os.environ["SPECTRANOX_STATE_DIR"] = self.tmp
        self.cookie = os.path.join(self.tmp, "cookie")
        self.cookie_bytes = bytes(range(32))
        with open(self.cookie, "wb") as fh:
            fh.write(self.cookie_bytes)
        self._orig_port = tor.CONTROL_PORT

    def tearDown(self):
        tor.CONTROL_PORT = self._orig_port

    def test_newnym_authenticates_with_cookie_hex_then_signals(self):
        fake = FakeControl(self.cookie)
        tor.CONTROL_PORT = fake.port
        ok, detail = tor._control_new_identity(timeout=5)
        fake.thread.join(timeout=3)
        self.assertTrue(ok, detail)
        auth = [l for l in fake.lines if l.startswith("AUTHENTICATE")]
        self.assertEqual(auth, [f"AUTHENTICATE {self.cookie_bytes.hex()}"])
        self.assertIn("SIGNAL NEWNYM", fake.lines)
        fake.close()


class RotationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tor-rot-test-")
        os.environ["SPECTRANOX_STATE_DIR"] = self.tmp

    def test_interval_is_clamped_to_tor_floor(self):
        # No real worker: pretend the spawn succeeded and the pidfile never appears.
        calls = {}

        class DummyProc:
            pid = os.getpid()  # a genuinely alive pid, so rotation_status sees it running

        def fake_popen(cmd, **kw):
            calls["cmd"] = cmd
            return DummyProc()

        import subprocess
        orig = subprocess.Popen
        subprocess.Popen = fake_popen
        try:
            res = tor.rotation_start(5)
        finally:
            subprocess.Popen = orig
        self.assertTrue(res["ok"])
        self.assertEqual(res["interval"], tor.TOR_NEWNYM_FLOOR)
        self.assertIn(str(tor.TOR_NEWNYM_FLOOR), calls["cmd"])
        # status reflects the running pid
        st = tor.rotation_status()
        self.assertTrue(st["running"])
        self.assertEqual(st["interval"], tor.TOR_NEWNYM_FLOOR)

    def test_interval_above_floor_is_kept(self):
        class DummyProc:
            pid = 4243

        import subprocess
        orig = subprocess.Popen
        subprocess.Popen = lambda cmd, **kw: DummyProc()
        try:
            res = tor.rotation_start(30)
        finally:
            subprocess.Popen = orig
        self.assertEqual(res["interval"], 30)

    def test_status_off_when_nothing_running(self):
        # fresh state dir, no pidfile
        self.assertFalse(tor.rotation_status()["running"])


class NewIdentityFallbackTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tor-fb-test-")
        os.environ["SPECTRANOX_STATE_DIR"] = self.tmp

    def test_plain_failure_message_when_tor_absent(self):
        orig_ctrl, orig_pid, orig_ip = tor._control_new_identity, tor._tor_pid, tor.exit_ip
        import shutil
        orig_which = shutil.which
        tor._control_new_identity = lambda timeout=10.0: (False, "control port unreachable")
        tor._tor_pid = lambda: None
        tor.exit_ip = lambda timeout=12.0: ""
        shutil.which = lambda name: None  # no anonsurf, no curl
        try:
            res = tor.new_identity()
        finally:
            tor._control_new_identity, tor._tor_pid, tor.exit_ip = orig_ctrl, orig_pid, orig_ip
            shutil.which = orig_which
        self.assertFalse(res["ok"])
        # user message must be plain: no path, no exception text
        self.assertNotIn("/", res["message"])
        self.assertNotIn("Traceback", res["message"])

    def test_run_action_routes(self):
        orig = tor.new_identity
        tor.new_identity = lambda check_ip=True: {"ok": True, "message": "changed"}
        try:
            self.assertEqual(tor.run_action("new")["message"], "changed")
        finally:
            tor.new_identity = orig
        self.assertFalse(tor.run_action("status")["running"])


if __name__ == "__main__":
    unittest.main()
