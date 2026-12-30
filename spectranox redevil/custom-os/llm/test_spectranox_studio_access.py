#!/usr/bin/env python3
"""
Who may talk to the Spectranox Studio web server.

Starts the real Studio server on 127.0.0.1 with port 0 and a temporary knowledge
folder, then walks the access flow with http.client: Host header check, the page
only for token holders, the ?token= link that sets the session cookie, the token
on every /api/ route, and the 400 answer for unsafe ids taken from the URL.
"""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import io
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))


def _load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


studio_mod = _load_mod("spectranox_studio_access_under_test", "spectranox-studio.py")
# What only an administrator of the OS may do is tested here as an administrator; who is one, and
# what everybody else is refused, is tested in test_os_admin_role.py.
studio_mod.os_admin = lambda: True


class _StudioCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.kdir = Path(self._tmp.name)
        self.server, self.token, self.cm, _ = studio_mod.make_studio_server(self.kdir, host="127.0.0.1", port=0)
        self.port = self.server.server_address[1]
        self.host_hdr = f"127.0.0.1:{self.port}"
        self.cookie = f"spx_studio={self.token}"
        self._th = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._th.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def req(self, method: str, path: str, headers: dict[str, str] | None = None, body: dict | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": self.host_hdr}
        hdrs.update(headers or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw.decode("utf-8", errors="replace")
        finally:
            conn.close()

    def tok(self) -> dict[str, str]:
        return {"X-Spectranox-Token": self.token}


class TestStudioAccessFlow(_StudioCase):
    def test_the_page_without_cookie_or_token_is_refused_and_does_not_contain_the_token(self):
        st, _, body = self.req("GET", "/")
        self.assertEqual(st, 403)
        self.assertNotIn(self.token, body)
        self.assertIn("terminal", body.lower())
        st, _, body = self.req("GET", "/index.html")
        self.assertEqual(st, 403)
        self.assertNotIn(self.token, body)

    def test_a_wrong_query_token_is_refused(self):
        st, hdrs, body = self.req("GET", "/?token=" + "0" * 48)
        self.assertEqual(st, 403)
        self.assertNotIn("set-cookie", hdrs)
        self.assertNotIn(self.token, body)

    def test_a_wrong_host_header_is_refused_on_every_method_even_with_the_token(self):
        for host in ("evil.example", f"evil.example:{self.port}", "127.0.0.1", f"127.0.0.1:{self.port + 1}", f"localhost.evil.example:{self.port}"):
            hdrs = {"Host": host, "Cookie": self.cookie, **self.tok()}
            st, _, body = self.req("GET", "/", headers=hdrs)
            self.assertEqual(st, 403, host)
            self.assertNotIn(self.token, body)
            st, _, body = self.req("GET", "/api/overview", headers=hdrs)
            self.assertEqual(st, 403, host)
            self.assertNotIn("topics", body)
            st, _, _ = self.req("GET", "/?token=" + self.token, headers=hdrs)
            self.assertEqual(st, 403, host)
            st, _, _ = self.req("POST", "/api/snapshots", headers=hdrs, body={"label": "x"})
            self.assertEqual(st, 403, host)
        self.assertEqual(self.cm.list_snapshots(), [])

    def test_loopback_host_names_with_the_right_port_are_accepted(self):
        for host in (f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"LOCALHOST:{self.port}", f"[::1]:{self.port}"):
            st, _, _ = self.req("GET", "/api/overview", headers={"Host": host, **self.tok()})
            self.assertEqual(st, 200, host)

    def test_the_token_link_sets_the_session_cookie_and_redirects_to_a_clean_address(self):
        st, hdrs, body = self.req("GET", "/?token=" + self.token)
        self.assertIn(st, (302, 303))
        self.assertEqual(hdrs.get("location"), "/")
        cookie = hdrs.get("set-cookie", "")
        self.assertIn(f"spx_studio={self.token}", cookie)
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/", cookie)
        self.assertNotIn(self.token, body)

    def test_the_token_link_keeps_the_initial_view_in_the_redirect(self):
        st, hdrs, _ = self.req("GET", f"/?view=train&token={self.token}")
        self.assertIn(st, (302, 303))
        self.assertEqual(hdrs.get("location"), "/?view=train")

    def test_the_page_with_the_cookie_is_served_with_the_token_for_its_own_script(self):
        st, _, html = self.req("GET", "/", headers={"Cookie": self.cookie})
        self.assertEqual(st, 200)
        self.assertIn("SPECTRANOX STUDIO", html)
        self.assertIn(f'const TOKEN = "{self.token}";', html)
        self.assertIn('"X-Spectranox-Token": TOKEN', html)
        st, _, _ = self.req("GET", "/", headers={"Cookie": "spx_studio=" + "f" * 48})
        self.assertEqual(st, 403)

    def test_api_gets_without_the_token_are_refused(self):
        for path in ("/api/overview", "/api/snapshots", "/api/search?q=x", "/api/guardrails/audit", "/api/health",
                     "/api/train/status", "/api/self-train/status", "/api/export",
                     "/api/topic/reasoning_and_logic", "/api/topic/reasoning_and_logic/diff",
                     "/api/topic/reasoning_and_logic/export-jsonl", "/api/no-such-route"):
            st, _, body = self.req("GET", path)
            self.assertIn(st, (401, 403), path)
            self.assertNotIn("topics", body)
            st, _, _ = self.req("GET", path, headers={"X-Spectranox-Token": "0" * 48, "Cookie": "spx_studio=" + "0" * 48})
            self.assertIn(st, (401, 403), path)

    def test_every_api_get_the_page_makes_succeeds_with_the_header_or_the_cookie(self):
        for path in ("/api/overview", "/api/snapshots", "/api/search?q=CERT-In", "/api/guardrails/audit", "/api/health",
                     "/api/train/status", "/api/self-train/status", "/api/export",
                     "/api/topic/reasoning_and_logic", "/api/topic/reasoning_and_logic/diff",
                     "/api/topic/ethics_and_legalities/export-jsonl"):
            st, _, _ = self.req("GET", path, headers=self.tok())
            self.assertEqual(st, 200, path)
            # Downloads are opened with window.location, which sends only the cookie.
            st, _, _ = self.req("GET", path, headers={"Cookie": self.cookie})
            self.assertEqual(st, 200, path)

    def test_a_changing_route_still_needs_the_token_header(self):
        st, _, _ = self.req("POST", "/api/snapshots", body={"label": "a"})
        self.assertEqual(st, 401)
        st, _, _ = self.req("POST", "/api/snapshots", headers={"Cookie": self.cookie}, body={"label": "a"})
        self.assertEqual(st, 401)
        st, _, _ = self.req("DELETE", "/api/topic/ethics_and_legalities/item/x", headers={"Cookie": self.cookie})
        self.assertEqual(st, 401)
        st, _, _ = self.req("PUT", "/api/topic/ethics_and_legalities/item/x", headers={"Cookie": self.cookie}, body={})
        self.assertEqual(st, 401)
        self.assertEqual(self.cm.list_snapshots(), [])
        st, _, body = self.req("POST", "/api/snapshots", headers={**self.tok(), "Cookie": self.cookie}, body={"label": "a"})
        self.assertEqual(st, 200, body)
        self.assertEqual(len(self.cm.list_snapshots()), 1)

    def test_a_same_server_origin_is_accepted_and_a_foreign_origin_is_refused(self):
        st, _, _ = self.req("POST", "/api/snapshots", headers={**self.tok(), "Origin": f"http://127.0.0.1:{self.port}"}, body={})
        self.assertEqual(st, 200)
        st, _, _ = self.req("POST", "/api/snapshots", headers={**self.tok(), "Origin": "https://evil.example"}, body={})
        self.assertEqual(st, 403)
        st, _, _ = self.req("POST", "/api/snapshots", headers={**self.tok(), "Origin": f"http://127.0.0.1:{self.port + 1}"}, body={})
        self.assertEqual(st, 403)

    def test_a_non_ascii_token_header_is_refused_without_breaking_the_server(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("GET", "/api/overview", skip_host=True)
            conn.putheader("Host", self.host_hdr)
            conn.putheader("X-Spectranox-Token", "\u00e9".encode("latin-1"))
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            self.assertIn(resp.status, (401, 403))
        finally:
            conn.close()
        st, _, _ = self.req("GET", "/api/overview", headers=self.tok())
        self.assertEqual(st, 200)


class TestStudioUrlIds(_StudioCase):
    BAD_SEGMENTS = ("..", "%2E%2E", ".hidden", "a%2Fb", "a%5Cb", "a..b", "a%00b", "a%0Ab", "a%1Fb", "%20")

    def test_deleting_snapshot_dotdot_is_refused_and_the_store_survives(self):
        snap = self.cm.create_snapshot("keep")
        sentinel = self.cm.snapshots_dir / snap["id"] if "id" in snap else None
        custom_dir = Path(self.cm.custom_dir)
        st, _, body = self.req("DELETE", "/api/snapshots/%2E%2E", headers=self.tok())
        self.assertEqual(st, 400, body)
        self.assertTrue(custom_dir.is_dir())
        self.assertTrue(self.cm.snapshots_dir.is_dir())
        if sentinel is not None:
            self.assertTrue(sentinel.is_dir())
        self.assertEqual(len(self.cm.list_snapshots()), 1)

    def test_unsafe_ids_from_the_url_get_400_before_the_store_is_called(self):
        watched = ("delete_snapshot", "restore_snapshot", "delete_item", "toggle_item", "reset_item", "update_item",
                   "edit_training_example", "clone_qa", "delete_nmap_profile")
        mocks = {name: mock.patch.object(self.cm, name, side_effect=AssertionError(f"{name} was called")) for name in watched}
        started = {name: m.start() for name, m in mocks.items()}
        try:
            for seg in self.BAD_SEGMENTS:
                cases = [
                    ("DELETE", f"/api/snapshots/{seg}", None),
                    ("POST", f"/api/snapshots/{seg}/restore", {}),
                    ("DELETE", f"/api/topic/ethics_and_legalities/item/{seg}", None),
                    ("DELETE", f"/api/topic/agentic_tools_and_routing/nmap-profile/{seg}", None),
                    ("PUT", f"/api/topic/ethics_and_legalities/item/{seg}", {}),
                    ("PUT", f"/api/topic/ethics_and_legalities/qa/{seg}", {}),
                    ("POST", f"/api/topic/ethics_and_legalities/item/{seg}/toggle", {}),
                    ("POST", f"/api/topic/ethics_and_legalities/item/{seg}/reset", {}),
                    ("POST", f"/api/topic/ethics_and_legalities/qa/{seg}/clone", {}),
                    ("POST", f"/api/self-train/candidate/{seg}", {"action": "reject"}),
                    ("POST", f"/api/topic/{seg}/wipe", {}),
                    ("GET", f"/api/topic/{seg}/diff", None),
                    ("GET", f"/api/topic/{seg}/export-jsonl", None),
                    ("GET", f"/api/topic/{seg}", None),
                ]
                for method, path, body in cases:
                    st, _, text = self.req(method, path, headers=self.tok(), body=body)
                    self.assertEqual(st, 400, f"{method} {path}: {text}")
                    self.assertNotIn("Traceback", text)
                    self.assertNotIn("was called", text)
            for name, m in started.items():
                self.assertFalse(m.called, name)
        finally:
            for m in mocks.values():
                m.stop()

    def test_a_valueerror_from_the_store_gives_400_without_a_traceback(self):
        snap = self.cm.create_snapshot("v")
        sid = snap.get("id") or snap.get("snapshot_id") or "x"
        with mock.patch.object(self.cm, "restore_snapshot", side_effect=ValueError("invalid snapshot id")), \
             mock.patch.object(self.cm, "delete_snapshot", side_effect=ValueError("invalid snapshot id")), \
             mock.patch.object(self.cm, "diff_topic_vs_factory", side_effect=ValueError("bad id")), \
             mock.patch.object(self.cm, "save_workflow", side_effect=ValueError("invalid workflow file name")):
            for method, path, body in (
                ("POST", f"/api/snapshots/{sid}/restore", {}),
                ("DELETE", f"/api/snapshots/{sid}", None),
                ("GET", "/api/topic/reasoning_and_logic/diff", None),
                ("POST", "/api/topic/workflows_and_procedures/workflow", {"stem": "../x", "content": "y"}),
            ):
                st, hdrs, text = self.req(method, path, headers=self.tok(), body=body)
                self.assertEqual(st, 400, f"{method} {path}")
                self.assertIn("application/json", hdrs.get("content-type", ""))
                self.assertNotIn("Traceback", text)
                self.assertIn("error", json.loads(text))

    def test_valid_ids_still_reach_the_store(self):
        snap = self.cm.create_snapshot("ok")
        sid = snap.get("id") or snap.get("snapshot_id")
        self.assertTrue(sid)
        st, _, body = self.req("POST", f"/api/snapshots/{sid}/restore", headers=self.tok(), body={})
        self.assertEqual(st, 200, body)
        st, _, body = self.req("POST", "/api/topic/reasoning_and_logic/qa/rsn-001/clone", headers=self.tok(), body={})
        self.assertEqual(st, 200, body)
        st, _, body = self.req("DELETE", f"/api/snapshots/{sid}", headers=self.tok())
        self.assertEqual(st, 200, body)


class TestStudioMain(unittest.TestCase):
    def _run_main(self, argv: list[str], fake_factory=None):
        out, err = io.StringIO(), io.StringIO()
        real_factory = studio_mod.make_studio_server
        captured: dict = {}

        def wrapped(*a, **kw):
            server, token, cm, trainer = (fake_factory or real_factory)(*a, **kw)
            captured["token"] = token
            captured["kwargs"] = kw

            def stop():
                raise KeyboardInterrupt

            server.serve_forever = stop
            return server, token, cm, trainer

        with mock.patch.object(studio_mod, "make_studio_server", side_effect=wrapped), \
             mock.patch.object(studio_mod.webbrowser, "open") as wb, \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = studio_mod.main(argv)
        return rc, out.getvalue(), err.getvalue(), captured, wb

    def test_main_prints_a_link_that_carries_the_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, out, _, cap, _ = self._run_main(["--knowledge-dir", tmp, "--port", "0", "--no-open", "--view", "train"])
        self.assertEqual(rc, 0)
        self.assertIn(f"?token={cap['token']}", out)
        self.assertIn("view=train", out)
        self.assertNotIn("WARNING", out)

    def test_main_refuses_a_non_loopback_host_without_allow_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(studio_mod, "make_studio_server", side_effect=AssertionError("server was started")):
                err = io.StringIO()
                with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                    rc = studio_mod.main(["--knowledge-dir", tmp, "--host", "0.0.0.0", "--no-open"])
                self.assertNotEqual(rc, 0)
                self.assertIn("--allow-remote", err.getvalue())
                with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                    rc = studio_mod.main(["--knowledge-dir", tmp, "--host", "192.168.1.20", "--no-open"])
                self.assertNotEqual(rc, 0)

    def test_main_warns_when_a_remote_host_is_allowed(self):
        class FakeServer:
            server_address = ("192.168.1.20", 17425)

            def server_close(self):
                pass

        class FakeCm:
            custom_dir = "/tmp/x"

        def fake_factory(*a, **kw):
            return FakeServer(), "t" * 48, FakeCm(), None

        with tempfile.TemporaryDirectory() as tmp:
            rc, out, err, cap, _ = self._run_main(["--knowledge-dir", tmp, "--host", "192.168.1.20", "--allow-remote", "--no-open"], fake_factory)
        self.assertEqual(rc, 0)
        self.assertIn("WARNING", out + err)
        self.assertNotIn("Loopback-only", out)
        self.assertEqual(cap["kwargs"].get("host"), "192.168.1.20")

    def test_main_does_not_warn_for_loopback_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, out, err, _, _ = self._run_main(["--knowledge-dir", tmp, "--host", "localhost", "--port", "0", "--no-open"])
        self.assertEqual(rc, 0)
        self.assertNotIn("WARNING", out + err)
        self.assertIn("http://localhost:", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
