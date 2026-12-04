import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    schema = {}
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        if self.path == "/openapi.json":
            body = json.dumps(self.schema).encode("utf-8")
        elif self.path == "/health":
            body = b'{"status":"ok"}'
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_TRACE(self):
        self._method_not_allowed()

    def do_POST(self):
        self._method_not_allowed()

    def do_PUT(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self._method_not_allowed
        raise AttributeError(name)

    def _method_not_allowed(self):
        body = b"method not allowed"
        self.send_response(405)
        self.send_header("Allow", "GET")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class SchemathesisSmokeTests(unittest.TestCase):
    def test_worker_image_installs_hash_locked_cli(self):
        root = Path(__file__).resolve().parents[3]
        dockerfile = (root / "Dockerfile.worker").read_text(encoding="utf-8")
        self.assertIn("COPY requirements-schemathesis.lock", dockerfile)
        self.assertIn("--require-hashes -r /tmp/requirements-schemathesis.lock", dockerfile)
        self.assertIn("/usr/local/bin/schemathesis", dockerfile)

    def test_bounded_schema_fuzz_against_local_fixture(self):
        binary = os.environ.get("ARTEX_SCHEMATHESIS_BIN") or shutil.which("schemathesis")
        if not binary:
            self.fail("Schemathesis CLI is required; install requirements-schemathesis.lock first")

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        origin = f"http://127.0.0.1:{server.server_port}"
        Handler.hits = 0
        Handler.schema = {
            "openapi": "3.0.3",
            "info": {"title": "ARTEX local fixture", "version": "1.0.0"},
            "servers": [{"url": origin}],
            "paths": {
                "/health": {
                    "get": {
                        "operationId": "health",
                        "responses": {
                            "200": {
                                "description": "healthy",
                                "content": {"application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["status"],
                                        "properties": {"status": {"type": "string", "enum": ["ok"]}},
                                    }
                                }},
                            }
                        },
                    }
                }
            },
        }
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as workdir:
                report = Path(workdir) / "report.json"
                result = subprocess.run(
                    [
                        binary, "run", f"{origin}/openapi.json",
                        "--workers", "1",
                        "--rate-limit", "2/s",
                        "--max-time", "5",
                        "--max-examples", "2",
                        "--include-method", "GET",
                        "--output-sanitize", "true",
                        "--report", "json",
                        "--report-json-path", str(report),
                    ],
                    cwd=workdir,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stdout[-2000:] + result.stderr[-2000:])
                self.assertTrue(report.is_file(), "Schemathesis did not write the requested JSON report")
                payload = json.loads(report.read_text(encoding="utf-8"))
                self.assertTrue(payload, "Schemathesis JSON report is empty")
                self.assertGreater(Handler.hits, 1, "schema and health endpoints were not both requested")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
