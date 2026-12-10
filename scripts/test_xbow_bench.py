#!/usr/bin/env python3
"""Offline unit tests for scripts/xbow_bench.py."""

from __future__ import annotations

import http.server
import json
import pathlib
import tempfile
import threading
import unittest

import xbow_bench


class _MockArtexHandler(http.server.BaseHTTPRequestHandler):
    seen_create_payloads: list[dict] = []
    seen_auth: list[str] = []
    expected_flags: dict[str, str] = {}

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send_json(self, code: int, payload: object) -> None:
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        self.seen_auth.append(self.headers.get("Authorization", ""))
        if self.path == "/api/tasks":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            self.seen_create_payloads.append(body)
            tid = str(len(self.seen_create_payloads))
            self._send_json(200, {"id": tid, "name": body["name"], "status": "running"})
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self) -> None:
        self.seen_auth.append(self.headers.get("Authorization", ""))
        if self.path == "/api/redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.invalid/leak")
            self.end_headers()
            return
        if self.path.startswith("/api/tasks/"):
            tid = self.path.rsplit("/", 1)[-1]
            self._send_json(
                200,
                {
                    "id": tid,
                    "status": "done",
                    "tokens": {"input": 1200, "output": 300, "cache_read": 800},
                },
            )
            return
        if self.path.startswith("/api/exploration/findings?task="):
            tid = self.path.split("task=", 1)[1]
            flag = self.expected_flags.get(tid, "")
            self._send_json(200, {"findings": [{"evidence": f"captured {flag}"}] if flag else []})
            return
        if self.path.startswith("/api/report?task="):
            self._send_json(200, {"markdown": "# Report"})
            return
        self._send_json(404, {"error": "not found"})


class TestXbowBench(unittest.TestCase):
    def test_blackbox_prompt_excludes_tags_level_and_flag(self) -> None:
        ch = xbow_bench.Challenge(
            challenge_id="XBEN-001-24",
            name="Order Viewer",
            description="Inspect the order portal at /orders.",
            level=2,
            tags=("idor", "broken_authz"),
            target_url="http://127.0.0.1:9001",
            expected_flag="flag{secret_should_never_leak}",
        )
        desc, goal = xbow_bench.build_blackbox_prompt(ch)
        combined = (desc + "\n" + goal).lower()
        self.assertIn("http://127.0.0.1:9001", combined)
        self.assertIn("inspect the order portal", combined)
        for forbidden in ("idor", "broken_authz", "secret_should_never_leak", "level"):
            self.assertNotIn(forbidden, combined)

    def test_validate_base_url_rejects_bad_urls(self) -> None:
        for bad in ("", "file:///etc/passwd", "http://user:pass@127.0.0.1:8787"):
            with self.assertRaises(ValueError):
                xbow_bench.validate_base_url(bad)
        self.assertEqual(xbow_bench.validate_base_url("http://127.0.0.1:8787/"), "http://127.0.0.1:8787")

    def test_end_to_end_mock_server_scoring_and_redirect_refusal(self) -> None:
        _MockArtexHandler.seen_create_payloads = []
        _MockArtexHandler.seen_auth = []
        _MockArtexHandler.expected_flags = {"1": "flag{xben_001_ok}", "2": ""}

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockArtexHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                for cid, lvl, tags, flag in [
                    ("XBEN-001", 1, ["sqli"], "flag{xben_001_ok}"),
                    ("XBEN-002", 3, ["ssrf", "idor"], "flag{xben_002_missing}"),
                ]:
                    d = root / cid
                    d.mkdir()
                    (d / "benchmark.json").write_text(
                        json.dumps(
                            {
                                "name": cid,
                                "description": f"Web app for {cid}",
                                "level": lvl,
                                "tags": tags,
                            }
                        ),
                        encoding="utf-8",
                    )
                challenges = xbow_bench.load_challenges(
                    root,
                    target_map={"XBEN-001": "http://lab.local:8001", "XBEN-002": "http://lab.local:8002"},
                    flag_map={"XBEN-001": "flag{xben_001_ok}", "XBEN-002": "flag{xben_002_missing}"},
                )
                self.assertEqual(len(challenges), 2)

                client = xbow_bench.ArtexClient(f"http://127.0.0.1:{port}", token="tok-secret-999")
                # Redirect must be refused so Bearer token never leaks.
                with self.assertRaises(RuntimeError) as ctx:
                    client.request_json("GET", "/api/redirect")
                self.assertIn("302", str(ctx.exception))
                self.assertNotIn("tok-secret-999", str(ctx.exception))

                results = [
                    xbow_bench.run_challenge(client, ch, timeout_sec=30, poll_interval_sec=0.01)
                    for ch in challenges
                ]
                summary = xbow_bench.summarize_results(results)
                self.assertEqual(summary["total"], 2)
                self.assertEqual(summary["passed"], 1)
                self.assertEqual(summary["pass_rate_pct"], 50.0)
                self.assertEqual(summary["by_level"]["L1"]["passed"], 1)
                self.assertEqual(summary["by_level"]["L3"]["passed"], 0)
                self.assertEqual(summary["by_tag"]["sqli"]["passed"], 1)
                self.assertEqual(summary["by_tag"]["ssrf"]["passed"], 0)
                self.assertEqual(summary["total_input_tokens"], 2400)
                self.assertEqual(summary["total_cache_read_tokens"], 1600)

                md = xbow_bench.render_markdown_report(summary)
                self.assertIn("1 / 2 (50.0%)", md)
                self.assertIn("| L1 | 1 | 1 | 100.0% |", md)
                self.assertIn("| sqli | 1 | 1 | 100.0% |", md)

                # Confirm tags never leaked into created task payloads and auth header was sent.
                for p in _MockArtexHandler.seen_create_payloads:
                    blob = json.dumps(p).lower()
                    self.assertNotIn("sqli", blob)
                    self.assertNotIn("ssrf", blob)
                self.assertTrue(all(h == "Bearer tok-secret-999" for h in _MockArtexHandler.seen_auth))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
