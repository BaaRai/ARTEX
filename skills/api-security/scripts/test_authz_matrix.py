import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import authz_matrix


class Handler(BaseHTTPRequestHandler):
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        token = self.headers.get("Authorization", "")
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/private")
            self.end_headers()
            return
        if self.path == "/object/owned" and token == "Bearer alice-secret":
            body, status = b'{"id":"owned","owner":"alice"}', 200
        elif self.path == "/object/owned":
            body, status = b"forbidden", 403
        else:
            body, status = b"not found", 404
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class AuthzMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self):
        Handler.hits = 0
        self.env = patch.dict(os.environ, {
            "ARTEX_AUTH_ALICE": json.dumps({"Authorization": "Bearer alice-secret"}),
            "ARTEX_AUTH_BOB": json.dumps({"Authorization": "Bearer bob-secret"}),
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.matrix = {
            "scope_origins": [self.origin],
            "profiles": [
                {"name": "alice", "headers_env": "ARTEX_AUTH_ALICE"},
                {"name": "bob", "headers_env": "ARTEX_AUTH_BOB"},
            ],
            "cases": [{
                "id": "alice-owned-object",
                "method": "GET",
                "url": self.origin + "/object/owned",
                "allow": ["alice"],
                "deny": ["bob"],
            }],
        }

    def test_reports_role_boundary_and_never_emits_secrets(self):
        report = authz_matrix.run_matrix(self.matrix, delay_ms=0)
        self.assertEqual(report["requests_sent"], 2)
        self.assertEqual(report["issues"], [])
        self.assertEqual(report["results"][0]["profiles"]["alice"]["status"], 200)
        self.assertEqual(report["results"][0]["profiles"]["bob"]["status"], 403)
        self.assertNotIn("alice-secret", json.dumps(report))
        self.assertNotIn("bob-secret", json.dumps(report))

    def test_flags_success_for_denied_profile(self):
        # Simulate an endpoint that incorrectly returns success to the other profile.
        original = authz_matrix._fetch

        def success_for_bob(url, method, headers, body, timeout):
            if headers.get("Authorization") == "Bearer bob-secret":
                return authz_matrix.Response(200, 0, "0" * 64, "application/json", False)
            return original(url, method, headers, body, timeout)

        with patch.object(authz_matrix, "_fetch", side_effect=success_for_bob):
            report = authz_matrix.run_matrix(self.matrix, delay_ms=0)
        self.assertEqual(report["issues"], [{"case": "alice-owned-object", "profile": "bob",
                                               "expected": "deny", "status": 200}])

    def test_warns_when_denied_body_matches_allowed_body(self):
        expected = authz_matrix.Response(200, 4, "same-body", "application/json", False)
        denied = authz_matrix.Response(403, 4, "same-body", "application/json", False)
        with patch.object(authz_matrix, "_fetch", side_effect=[expected, denied]):
            report = authz_matrix.run_matrix(self.matrix, delay_ms=0)
        self.assertEqual(report["warnings"], [{
            "case": "alice-owned-object",
            "denied_profile": "bob",
            "allowed_profile": "alice",
            "signal": "denied_response_body_matches_allowed_response",
        }])

    def test_out_of_scope_url_is_rejected_before_network(self):
        self.matrix["cases"][0]["url"] = "http://example.invalid/object/owned"
        with self.assertRaisesRegex(authz_matrix.MatrixError, "outside the exact approved origins"):
            authz_matrix.run_matrix(self.matrix, delay_ms=0)
        self.assertEqual(Handler.hits, 0)

    def test_redirect_is_not_followed(self):
        self.matrix["cases"][0]["url"] = self.origin + "/redirect"
        report = authz_matrix.run_matrix(self.matrix, delay_ms=0)
        self.assertEqual(Handler.hits, 2)
        self.assertEqual(report["results"][0]["profiles"]["alice"]["status"], 302)
        self.assertEqual(report["results"][0]["profiles"]["bob"]["status"], 302)

    def test_writes_need_explicit_opt_in_and_safe_marker(self):
        case = self.matrix["cases"][0]
        case.update(method="PATCH", body='{"display_name":"test"}')
        with self.assertRaisesRegex(authz_matrix.MatrixError, "require --allow-write"):
            authz_matrix.validate_matrix(self.matrix)
        case["safe_mutation"] = True
        authz_matrix.validate_matrix(self.matrix, allow_write=True)

    def test_delete_is_never_supported(self):
        self.matrix["cases"][0]["method"] = "DELETE"
        with self.assertRaisesRegex(authz_matrix.MatrixError, "only GET, HEAD, POST, PUT and PATCH"):
            authz_matrix.validate_matrix(self.matrix, allow_write=True)

    def test_worker_image_installs_cli(self):
        dockerfile = Path(__file__).resolve().parents[3] / "Dockerfile.worker"
        contents = dockerfile.read_text(encoding="utf-8")
        self.assertIn("COPY skills/api-security/scripts/authz_matrix.py /usr/local/bin/artex-authz-matrix", contents)
        self.assertIn("chmod 0755 /usr/local/bin/artex-exec-wrap /usr/local/bin/artex-authz-matrix", contents)

    def test_output_path_cannot_escape_working_directory(self):
        report = {"ok": True}
        with self.assertRaisesRegex(authz_matrix.MatrixError, "inside the current working directory"):
            authz_matrix._write_report(Path("../outside.json"), report)


if __name__ == "__main__":
    unittest.main()
