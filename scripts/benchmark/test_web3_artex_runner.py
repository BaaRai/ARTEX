"""Safety and local API contract tests for the Solidity ARTEX runner."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest import mock
from types import SimpleNamespace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import web3_artex_runner as runner  # noqa: E402


class LocalRunnerTests(unittest.TestCase):
    def test_base_url_requires_literal_localhost_and_no_credentials(self):
        self.assertEqual(runner.validate_base_url("http://127.0.0.1:8787"), "http://127.0.0.1:8787")
        self.assertEqual(runner.validate_base_url("http://[::1]:8787/"), "http://[::1]:8787")
        for value in (
            "https://example.com",
            "http://example.com",
            "http://localhost:8787",
            "http://127.0.0.1.evil:8787",
            "http://user:pass@127.0.0.1:8787",
            "http://127.0.0.1:8787/path",
            "file:///tmp",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                runner.validate_base_url(value)

    def test_case_file_is_confined_and_hash_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            source = root / "opaque-1.sol"
            source.write_text("pragma solidity ^0.8.0; contract C {}\n")
            case = {"case_id": "opaque-1", "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
            self.assertEqual(runner.resolve_case_source(root, case), source.resolve())
            case["source_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                runner.resolve_case_source(root, case)
            with self.assertRaisesRegex(ValueError, "invalid case_id"):
                runner.resolve_case_source(root, {"case_id": "../outside", "source_sha256": "a" * 64})

    def test_symlink_case_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            outside = root.parent / f"{root.name}-outside.sol"
            outside.write_text("contract C {}")
            try:
                (root / "opaque.sol").symlink_to(outside)
                case = {"case_id": "opaque", "source_sha256": hashlib.sha256(outside.read_bytes()).hexdigest()}
                with self.assertRaisesRegex(ValueError, "non-symlink"):
                    runner.resolve_case_source(root, case)
            finally:
                outside.unlink(missing_ok=True)

    def test_json_findings_are_parsed_from_fenced_or_plain_response(self):
        finding = {"summary": "Issue", "impact": "state loss"}
        self.assertEqual(runner.parse_findings(json.dumps({"findings": [finding]})), [finding])
        self.assertEqual(runner.parse_findings("```json\n" + json.dumps({"findings": [finding]}) + "\n```"), [finding])
        self.assertIsNone(runner.parse_findings("I found a concern but not JSON"))

    def test_default_cli_dry_run_makes_no_api_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            sources = root / "sources"
            sources.mkdir()
            source = sources / "opaque.sol"
            source.write_text("contract C {}")
            dataset = root / "dataset.json"
            dataset.write_text(json.dumps({"schema_version": 1, "dataset_version": "fixture", "cases": [
                {"case_id": "opaque", "project_id": "p1", "split": "tuning", "kind": "synthetic",
                 "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()},
            ]}))
            output = root / "run.json"
            argv = ["--dataset", str(dataset), "--source-dir", str(sources), "--split", "tuning",
                    "--agent-key", "auto", "--profile-id", "1", "--budget-tokens", "1000",
                    "--artex-revision", "fixture", "--output", str(output)]
            stdout = StringIO()
            with mock.patch.object(runner.LocalAPI, "__init__", side_effect=AssertionError("API should not initialize")), redirect_stdout(stdout):
                self.assertEqual(runner.main(argv), 0)
            self.assertFalse(output.exists())
            self.assertIn("no API requests or model calls were made", stdout.getvalue())

    def test_runner_round_trip_stays_local_and_captures_trace(self):
        observed = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _body(self):
                return self.rfile.read(int(self.headers.get("Content-Length", "0")))

            def _json(self, status, value):
                body = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/api/llm/profiles":
                    return self._json(200, {"profiles": [{"id": "7", "name": "fixture-free", "model": "fixture-model", "format": "openai", "max_tokens": 2048, "price_input_per_m": 0, "price_output_per_m": 0, "price_cache_read_per_m": 0, "price_cache_write_per_m": 0}]})
                if self.path == "/api/agents":
                    return self._json(200, {"agents": [{"key": "auto", "name": "Auto"}]})
                if self.path.startswith("/api/conversations/42/messages?"):
                    return self._json(200, {"items": [{"seq": 1, "kind": "result", "summary": "{\\\"findings\\\":[]}"}], "cursor": 1, "running": False})
                if self.path == "/api/conversations/42/messages/1":
                    return self._json(200, {"detail": "{\"findings\": []}"})
                return self._json(404, {"error": "not found"})

            def do_POST(self):
                body = self._body()
                observed.append((self.path, self.headers.get("Authorization"), body))
                if self.path == "/api/conversations":
                    return self._json(200, {"id": 42})
                if self.path.startswith("/api/chat/upload?"):
                    return self._json(200, {"attachments": [{"name": "opaque.sol", "path": "uploads/opaque.sol", "size": len(b"pragma solidity ^0.8.0; contract C {}")}]})
                if self.path == "/api/conversations/42/messages":
                    return self._json(202, {"status": "accepted"})
                return self._json(404, {"error": "not found"})

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp)
                source = root / "opaque.sol"
                source.write_text("pragma solidity ^0.8.0; contract C {}")
                case = {"case_id": "opaque", "project_id": "p1", "split": "tuning", "kind": "public", "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest()}
                data = {"schema_version": 1, "dataset_version": "fixture", "cases": [case]}
                run = runner.execute_cases(
                    base_url=f"http://127.0.0.1:{server.server_port}", token="fixture-token",
                    dataset=data, source_dir=root, split="tuning", agent_key="auto", profile_id="7",
                    budget_tokens=1024, sampling={"verified": False, "reason": "not exposed by conversation API"},
                    artex_revision="fixture-sha", poll_interval=0, timeout=2,
                )
                self.assertEqual(run["case_results"][0]["case_id"], "opaque")
                self.assertEqual(run["case_results"][0]["findings"], [])
                self.assertEqual(run["trace"][0]["conversation_id"], 42)
                self.assertTrue(observed)
                self.assertTrue(all(auth == "Bearer fixture-token" for _, auth, _ in observed))
        finally:
            server.shutdown()
            thread.join(timeout=2)
            server.server_close()

    def test_http_and_multipart_ignore_environment_proxies(self):
        api_observed = []
        proxy_observed = []

        class APIHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                api_observed.append((self.path, self.headers.get("Authorization"), body))
                payload = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        class ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                proxy_observed.append((self.path, self.headers.get("Authorization"), body))
                self.send_error(502)

        api_server = ThreadingHTTPServer(("127.0.0.1", 0), APIHandler)
        proxy_server = ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (api_server, proxy_server)]
        for thread in threads:
            thread.start()
        api_url = f"http://127.0.0.1:{api_server.server_port}"
        proxy_url = f"http://127.0.0.1:{proxy_server.server_port}"
        env = {
            "HTTP_PROXY": proxy_url, "http_proxy": proxy_url,
            "ALL_PROXY": proxy_url, "all_proxy": proxy_url,
            "NO_PROXY": "", "no_proxy": "",
        }
        try:
            with mock.patch.dict(os.environ, env):
                api = runner.LocalAPI(api_url, "canary-token")
                self.assertEqual(api.request("POST", "/json", {"payload": "json-canary"}), {"ok": True})
                self.assertEqual(api.multipart("/upload", b"solidity-canary", "application/octet-stream"), {"ok": True})
            self.assertEqual(len(api_observed), 2)
            self.assertTrue(all(auth == "Bearer canary-token" for _, auth, _ in api_observed))
            self.assertIn(b"json-canary", api_observed[0][2])
            self.assertIn(b"solidity-canary", api_observed[1][2])
            self.assertEqual(proxy_observed, [])
        finally:
            for server, thread in zip((api_server, proxy_server), threads):
                server.shutdown()
                thread.join(timeout=2)
                server.server_close()

    def test_profile_requires_all_explicit_numeric_zero_price_fields(self):
        profile = {
            "id": "7", "name": "fixture-free", "model": "fixture-model",
            "price_input_per_m": 0, "price_output_per_m": 0,
            "price_cache_read_per_m": 0, "price_cache_write_per_m": 0,
        }

        def api_for(candidate):
            return SimpleNamespace(request=lambda *_args: {"profiles": [candidate]})

        self.assertEqual(runner._profile(api_for(profile), "7"), profile)
        for field, invalid in (
            ("price_input_per_m", "missing"),
            ("price_output_per_m", None),
            ("price_cache_read_per_m", "0"),
            ("price_cache_write_per_m", "unknown"),
            ("price_input_per_m", 0.01),
        ):
            candidate = dict(profile)
            if invalid == "missing":
                del candidate[field]
            else:
                candidate[field] = invalid
            with self.subTest(field=field, invalid=invalid), self.assertRaisesRegex(ValueError, "price fields"):
                runner._profile(api_for(candidate), "7")


if __name__ == "__main__":
    unittest.main()
