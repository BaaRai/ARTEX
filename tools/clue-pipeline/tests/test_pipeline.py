#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""clue-pipeline 回归测试（python3 stdlib unittest，无第三方依赖）。

覆盖独立复核报告里的必修/建议项：

P1 模板审计白名单
  - CASE A 单文件 critical 模板必须被跳过
  - CASE B 子目录 POST 模板必须被跳过
  - CASE C 顶层 info+POST 模板必须被跳过
  - 只允许 GET + info/low + 安全 matcher；raw/payloads 同样跳过
  - verify 只把 approved-templates（staging）交给 nuclei，被跳过的模板不会加载
P2 多行线索
  - 生成模板的 clue 强制单行，不产生顶层注入键，nuclei -validate 通过
P3 坏输入
  - 缺失文件/坏 JSON/越界端口/list 输入 → SystemExit(1)，不抛 traceback
P4 退出码
  - census 全量失败返回非零并写 ok=false

运行：
  python3 -m unittest discover -s tools/clue-pipeline/tests -v
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIPELINE_PATH = HERE.parent / "pipeline.py"

_spec = importlib.util.spec_from_file_location("clue_pipeline_under_test", PIPELINE_PATH)
cp = importlib.util.module_from_spec(_spec)
sys.modules["clue_pipeline_under_test"] = cp
_spec.loader.exec_module(cp)


SAFE_TEMPLATE = """id: safe-get
info:
  name: "safe get template"
  author: "clue-pipeline-tests"
  severity: info
  tags: "gitlab,fingerprint"
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status:
          - 200
"""

POST_TEMPLATE = """id: unsafe-post
info:
  name: "post template"
  author: "clue-pipeline-tests"
  severity: info
  tags: "gitlab"
http:
  - method: POST
    path:
      - "{{BaseURL}}/users/sign_in"
    body: "user=admin&password=admin"
    matchers:
      - type: status
        status:
          - 200
"""

CRITICAL_TEMPLATE = """id: unsafe-critical
info:
  name: "critical template"
  author: "clue-pipeline-tests"
  severity: critical
  tags: "gitlab"
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status:
          - 200
"""

RAW_TEMPLATE = """id: unsafe-raw
info:
  name: "raw template"
  author: "clue-pipeline-tests"
  severity: info
  tags: "gitlab"
http:
  - raw:
      - |
        POST /api/v4/projects/1/ci/lint HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status:
          - 200
"""


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.mkdtemp(prefix="clue-pipeline-test-")
        self.tmp = Path(self._tmp)
        self.out = self.tmp / "out"

    def tearDown(self) -> None:
        shutil.rmtree(self._tmp, ignore_errors=True)

    def write(self, rel: str, text: str) -> Path:
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run_main(self, argv, expect_exit: bool = False):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try:
                code = cp.main(argv)
            except SystemExit as exc:
                self.last_stderr = stderr.getvalue()
                if not expect_exit:
                    raise
                self.assertEqual(int(exc.code or 0), 1, "SystemExit 应为 1")
                return 1
        self.last_stderr = stderr.getvalue()
        self.assertFalse(expect_exit, "预期 SystemExit(1)，但正常返回了")
        return code


class TestTemplateWhitelist(TempCase):
    """P1：单文件/子目录/POST 三类绕过 + raw 模板。"""

    def test_single_critical_file_is_skipped(self):
        path = self.write("tmpl/critical-valid.yaml", CRITICAL_TEMPLATE)
        audit = cp.audit_templates(path, self.tmp / "staging")
        self.assertEqual(audit["mode"], "file")
        self.assertEqual(audit["counts"]["found"], 1)
        self.assertEqual(audit["allowed"], [])
        self.assertEqual(len(audit["blocked"]), 1)
        self.assertIn("severity=critical", audit["blocked"][0]["reasons"])
        self.assertFalse(audit["ok"])
        self.assertEqual(list((self.tmp / "staging").glob("*.yaml")), [])

    def test_nested_post_template_is_skipped(self):
        self.write("tmpl/sub/info-post.yaml", POST_TEMPLATE)
        staging = self.tmp / "staging"
        audit = cp.audit_templates(self.tmp / "tmpl", staging)
        self.assertEqual(audit["counts"]["found"], 1)
        self.assertEqual(audit["allowed"], [])
        self.assertEqual(audit["skipped"], ["sub/info-post.yaml"])
        reasons = " ".join(audit["blocked"][0]["reasons"])
        self.assertIn("method=POST", reasons)
        self.assertEqual(list(staging.rglob("*.yaml")), [])

    def test_top_level_post_template_is_skipped(self):
        self.write("tmpl/info-post.yaml", POST_TEMPLATE)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertEqual(audit["allowed"], [])
        self.assertEqual(len(audit["blocked"]), 1)
        self.assertIn("method=POST", " ".join(audit["blocked"][0]["reasons"]))

    def test_raw_template_is_skipped(self):
        self.write("tmpl/raw.yaml", RAW_TEMPLATE)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertEqual(audit["allowed"], [])
        reasons = " ".join(audit["blocked"][0]["reasons"])
        self.assertTrue("request-key=raw" in reasons or "no-method" in reasons, reasons)

    def test_workflow_and_flow_templates_are_skipped(self):
        workflow = """id: wf
info:
  name: "workflow"
  severity: info
workflows:
  - template: some/nonexistent.yaml
"""
        flow = """id: fl
info:
  name: "flow"
  severity: info
flow: |
  http(1)
"""
        self.write("tmpl/wf.yaml", workflow)
        self.write("tmpl/flow.yaml", flow)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertEqual(audit["allowed"], [])
        self.assertEqual(audit["counts"]["blocked"], 2)
        blocked_keys = " ".join(" ".join(b["reasons"]) for b in audit["blocked"])
        self.assertIn("request-key", blocked_keys)

    def test_safe_get_template_is_allowed_and_staged(self):
        self.write("tmpl/safe.yaml", SAFE_TEMPLATE)
        staging = self.tmp / "staging"
        audit = cp.audit_templates(self.tmp / "tmpl", staging)
        self.assertTrue(audit["ok"])
        self.assertEqual(audit["counts"]["allowed"], 1)
        self.assertEqual(audit["blocked"], [])
        self.assertTrue((staging / "safe.yaml").exists())
        self.assertEqual(audit["allowed"][0]["methods"], ["GET"])

    def test_generated_template_passes_whitelist(self):
        record = {
            "clue": "CVE-2026-97229 GitLab Onigmo RCE",
            "product": "GitLab CE/EE",
            "affected_versions": [">=19.3.0, <19.3.5"],
            "fingerprint_hints": ["登录页 /users/sign_in 标题含 GitLab"],
            "references": ["https://example.test/advisory"],
        }
        template_id, text = cp.generate_nuclei_template(record)
        self.assertTrue(template_id.startswith("clue-"))
        path = self.write("generated/t.yaml", text)
        audit = cp.audit_templates(path, self.tmp / "staging")
        self.assertTrue(audit["ok"], json.dumps(audit, ensure_ascii=False))
        self.assertEqual(audit["allowed"][0]["methods"], ["GET"])
        self.assertTrue(set(audit["allowed"][0]["matcher_types"]) <= cp.SAFE_MATCHER_TYPES)

    def test_verify_uses_staging_and_records_skips(self):
        templates = self.tmp / "tmpl"
        self.write("tmpl/safe.yaml", SAFE_TEMPLATE)
        self.write("tmpl/info-post.yaml", POST_TEMPLATE)
        targets = self.write("targets.txt", "http://127.0.0.1:9\n")
        code = self.run_main(
            [
                "verify",
                "--out-dir",
                str(self.out),
                "--targets",
                str(targets),
                "--templates",
                str(templates),
                "--dry-run",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        artifact = json.loads((self.out / "verify" / "affected.json").read_text(encoding="utf-8"))
        self.assertTrue(artifact["dry_run"])
        self.assertEqual(artifact["template_audit"]["counts"]["blocked"], 1)
        self.assertEqual(artifact["template_audit"]["counts"]["allowed"], 1)
        staging = Path(artifact["template_staging_dir"])
        self.assertEqual(staging, (self.out / "verify" / "approved-templates").resolve())
        self.assertIn("-t " + str(staging), artifact["command"])
        self.assertNotIn(str(templates) + " ", artifact["command"])
        self.assertTrue((staging / "safe.yaml").exists())
        self.assertFalse((staging / "info-post.yaml").exists())

    def test_verify_single_file_template_uses_staging(self):
        safe = self.write("single/safe.yaml", SAFE_TEMPLATE)
        targets = self.write("targets.txt", "http://127.0.0.1:9\n")
        code = self.run_main(
            [
                "verify",
                "--out-dir",
                str(self.out),
                "--targets",
                str(targets),
                "--templates",
                str(safe),
                "--dry-run",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        artifact = json.loads((self.out / "verify" / "affected.json").read_text(encoding="utf-8"))
        staging = Path(artifact["template_staging_dir"])
        self.assertEqual(artifact["template_audit"]["mode"], "file")
        self.assertEqual(artifact["template_audit"]["counts"]["allowed"], 1)
        self.assertIn("-t " + str(staging), artifact["command"])
        self.assertTrue((staging / "safe.yaml").exists())

    def test_verify_refuses_when_nothing_allowed(self):
        self.write("tmpl/critical.yaml", CRITICAL_TEMPLATE)
        targets = self.write("targets.txt", "http://127.0.0.1:9\n")
        code = self.run_main(
            [
                "verify",
                "--out-dir",
                str(self.out),
                "--targets",
                str(targets),
                "--templates",
                str(self.tmp / "tmpl"),
                "--dry-run",
            ],
            expect_exit=True,
        )
        self.assertEqual(code, 1)
        artifact = json.loads((self.out / "verify" / "affected.json").read_text(encoding="utf-8"))
        self.assertFalse(artifact["ok"])


FLOW_MIXED = """id: flow-mixed
info:
  name: "flow mixed"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
  - {method: POST, path: ["{{BaseURL}}/api/delete"], body: "id=1", matchers: [{type: status, status: [200]}]}
"""

FLOW_PAYLOAD = """id: flow-payload
info:
  name: "flow payload"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
  - {method: GET, path: ["{{BaseURL}}/x?a=1"], payloads: {a: ["1","2"]}, attack: clusterbomb, matchers: [{type: status, status: [200]}]}
"""

QUOTED_RAW = """id: quoted-raw
info:
  name: "quoted raw"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
  - "raw":
      - |
        POST /api/delete HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status: [200]
"""

QUOTED_METHOD = """id: quoted-method
info:
  name: "quoted method"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
  - "method": POST
    "path":
      - "{{BaseURL}}/api/delete"
    "body": "id=1"
    matchers:
      - type: status
        status: [200]
"""

HEADLESS_MIXED = """id: headless-mixed
info:
  name: "headless mixed"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}/admin"
"""

NETWORK_MIXED = """id: network-mixed
info:
  name: "network mixed"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
network:
  - inputs:
      - data: "DEADBEEF"
        type: hex
        read: 1024
"""

MULTIDOC = """id: multi-safe
info:
  name: "multi safe"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
---
id: multi-evil
info:
  name: "evil"
  author: "tests"
  severity: info
http:
  - method: POST
    path:
      - "{{BaseURL}}/api/delete"
    body: "id=1"
"""

MERGED_RAW = """id: merged
info:
  name: "merged"
  author: "tests"
  severity: info
base: &base
  method: POST
  body: "id=1"
http:
  - <<: *base
    path:
      - "{{BaseURL}}/api/delete"
    matchers:
      - type: status
        status: [200]
"""

FLOW_SAFE = """id: flow-safe
info:
  name: "flow safe"
  author: "tests"
  severity: info
  tags: "gitlab,fingerprint"
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
"""

QUOTED_SAFE = """id: quoted-safe
info:
  name: "quoted safe"
  author: "tests"
  severity: info
http:
  - "method": GET
    "path":
      - "{{BaseURL}}/"
    matchers:
      - "type": status
        status:
          - 200
"""


class TestYamlWhitelistVariants(TempCase):
    """P1-R：flow 风格、引号键、headless/network/file、多文档、锚点都必须跳过。"""

    def assert_blocked(self, filename: str, text: str, expect_reason: str):
        self.write(f"tmpl/{filename}", text)
        staging = self.tmp / "staging"
        audit = cp.audit_templates(self.tmp / "tmpl", staging)
        self.assertFalse(audit["ok"], f"{filename} 不应通过白名单")
        self.assertEqual(audit["allowed"], [], f"{filename} 不应进入 staging")
        self.assertEqual(len(audit["blocked"]), 1)
        reasons = " ".join(audit["blocked"][0]["reasons"])
        self.assertIn(expect_reason, reasons, f"{filename} reasons={reasons}")
        self.assertEqual(list(staging.glob("*.yaml")), [])
        return audit

    def test_flow_style_second_request_post_is_blocked(self):
        audit = self.assert_blocked("flow_mixed.yaml", FLOW_MIXED, "method=POST")
        self.assertEqual(audit["blocked"][0]["http_items"], 2)

    def test_flow_style_payloads_and_attack_are_blocked(self):
        reasons = " ".join(self.assert_blocked("flow_payload.yaml", FLOW_PAYLOAD, "request-key=payloads")["blocked"][0]["reasons"])
        self.assertIn("request-key=attack", reasons)

    def test_quoted_raw_key_is_normalized_and_blocked(self):
        self.assert_blocked("quoted_raw.yaml", QUOTED_RAW, "request-key=raw")

    def test_quoted_method_and_body_are_blocked(self):
        reasons = " ".join(
            self.assert_blocked("quoted_method.yaml", QUOTED_METHOD, "method=POST")["blocked"][0]["reasons"]
        )
        self.assertIn("request-key=body", reasons)

    def test_headless_section_is_blocked(self):
        self.assert_blocked("headless_mixed.yaml", HEADLESS_MIXED, "headless")

    def test_network_section_is_blocked(self):
        self.assert_blocked("network_mixed.yaml", NETWORK_MIXED, "network")

    def test_file_section_is_blocked(self):
        text = """id: file-mixed
info:
  name: "file mixed"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status: [200]
file:
  - extensions:
      - "txt"
    max-size: 1024
"""
        self.assert_blocked("file_mixed.yaml", text, "file")

    def test_multidoc_is_blocked(self):
        self.assert_blocked("multidoc.yaml", MULTIDOC, "多文档")

    def test_anchor_and_merge_key_are_blocked(self):
        self.assert_blocked("merged.yaml", MERGED_RAW, "anchor")

    def test_duplicate_top_level_key_is_blocked(self):
        text = FLOW_SAFE + "http:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n"
        self.assert_blocked("dup.yaml", text, "重复键")

    def test_method_override_header_is_blocked(self):
        text = """id: override
info:
  name: "override"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/api/delete"
    headers:
      X-HTTP-Method-Override: DELETE
    matchers:
      - type: status
        status: [200]
"""
        self.assert_blocked("override.yaml", text, "x-http-method-override")

    def test_yaml_unicode_escaped_header_is_decoded_and_blocked(self):
        text = (
            'id: header-escape\n'
            'info:\n'
            '  name: "header escape"\n'
            '  author: "tests"\n'
            '  severity: info\n'
            'http:\n'
            '  - method: GET\n'
            '    path:\n'
            '      - "{{BaseURL}}/"\n'
            '    headers:\n'
            '      "X-HTTP-Method-\\u004fverride": "POST"\n'
            '    matchers:\n'
            '      - type: status\n'
            '        status: [200]\n'
        )
        self.assertIn("\\u004f", text)
        audit = self.assert_blocked("header_escape.yaml", text, "header=x-http-method-override")
        self.assertEqual(audit["blocked"][0]["methods"], ["GET"])

    def test_yaml_unicode_escape_in_method_value_is_decoded(self):
        text = (
            'id: method-escape\n'
            'info:\n'
            '  name: "method escape"\n'
            '  author: "tests"\n'
            '  severity: info\n'
            'http:\n'
            '  - method: "G\\u0045T"\n'
            '    path:\n'
            '      - "{{BaseURL}}/"\n'
            '    matchers:\n'
            '      - type: status\n'
            '        status: [200]\n'
        )
        self.write("tmpl/method_escape.yaml", text)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertTrue(audit["ok"], audit["blocked"])
        self.assertEqual(audit["allowed"][0]["methods"], ["GET"])

    def test_yaml_unknown_escape_fails_closed(self):
        text = (
            'id: bad-escape\n'
            'info:\n'
            '  name: "a\\qb"\n'
            '  author: "tests"\n'
            '  severity: info\n'
            'http:\n'
            '  - method: GET\n'
            '    path:\n'
            '      - "{{BaseURL}}/"\n'
            '    matchers:\n'
            '      - type: status\n'
            '        status: [200]\n'
        )
        self.assert_blocked("bad_escape.yaml", text, "yaml-parse")

    def test_header_outside_allowlist_is_blocked(self):
        text = """id: custom-header
info:
  name: "custom header"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    headers:
      X-Custom-Header: "value"
    matchers:
      - type: status
        status: [200]
"""
        self.assert_blocked("custom_header.yaml", text, "header=x-custom-header")

    def test_safe_headers_are_allowed(self):
        text = """id: safe-headers
info:
  name: "safe headers"
  author: "tests"
  severity: info
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    headers:
      User-Agent: "clue-pipeline"
      Accept: "*/*"
      Content-Type: "application/json"
    matchers:
      - type: status
        status: [200]
"""
        self.write("tmpl/safe_headers.yaml", text)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertTrue(audit["ok"], audit["blocked"])

    def test_flow_style_safe_template_is_allowed(self):
        self.write("tmpl/flow_safe.yaml", FLOW_SAFE)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertTrue(audit["ok"], audit["blocked"])
        self.assertEqual(audit["allowed"][0]["methods"], ["GET"])

    def test_quoted_safe_keys_are_normalized_and_allowed(self):
        self.write("tmpl/quoted_safe.yaml", QUOTED_SAFE)
        audit = cp.audit_templates(self.tmp / "tmpl", self.tmp / "staging")
        self.assertTrue(audit["ok"], audit["blocked"])
        self.assertEqual(audit["allowed"][0]["methods"], ["GET"])


class TestStagingIntegration(TempCase):
    """真实 nuclei 集成：staging 里只应有 GET 模板，测试服务不得收到 POST。"""

    @unittest.skipUnless(shutil.which("nuclei"), "nuclei 未安装")
    def test_verify_only_sends_get_to_local_server(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        methods = []
        seen_override_headers = []

        class Handler(BaseHTTPRequestHandler):
            def _record(self):
                override = self.headers.get("X-HTTP-Method-Override")
                if override:
                    seen_override_headers.append(override)

            def _respond(self):
                body = b"<html><title>GitLab</title><body>GitLab</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self._record()
                methods.append(("GET", self.path))
                self._respond()

            def do_POST(self):
                self._record()
                methods.append(("POST", self.path))
                self._respond()

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            self.write("tmpl/safe.yaml", SAFE_TEMPLATE)
            self.write("tmpl/flow_mixed.yaml", FLOW_MIXED)
            self.write("tmpl/quoted_raw.yaml", QUOTED_RAW)
            self.write("tmpl/headless.yaml", HEADLESS_MIXED)
            self.write(
                "tmpl/header_escape.yaml",
                'id: header-escape\n'
                'info:\n'
                '  name: "header escape"\n'
                '  author: "tests"\n'
                '  severity: info\n'
                'http:\n'
                '  - method: GET\n'
                '    path:\n'
                '      - "{{BaseURL}}/"\n'
                '    headers:\n'
                '      "X-HTTP-Method-\\u004fverride": "POST"\n'
                '    matchers:\n'
                '      - type: status\n'
                '        status: [200]\n',
            )
            targets = self.write("targets.txt", f"http://127.0.0.1:{port}\n")
            code = self.run_main(
                [
                    "verify",
                    "--out-dir",
                    str(self.out),
                    "--targets",
                    str(targets),
                    "--templates",
                    str(self.tmp / "tmpl"),
                    "--limit",
                    "1",
                    "--timeout",
                    "120",
                ]
            )
            self.assertEqual(code, 0, self.last_stderr)
            self.assertTrue(methods, "本地测试服务没有收到任何请求")
            self.assertEqual([m for m, _ in methods if m != "GET"], [], f"出现了非 GET 请求: {methods}")
            self.assertEqual(seen_override_headers, [], "服务端收到了 X-HTTP-Method-Override 头")
            artifact = json.loads((self.out / "verify" / "affected.json").read_text(encoding="utf-8"))
            self.assertEqual(artifact["template_audit"]["counts"]["allowed"], 1)
            self.assertEqual(artifact["template_audit"]["counts"]["blocked"], 4)
            staged = list((self.out / "verify" / "approved-templates").rglob("*.yaml"))
            self.assertEqual([p.name for p in staged], ["safe.yaml"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


class TestMultilineClue(TempCase):
    """P2：多行线索不得生成非法 YAML / 注入顶层键。"""

    INJECTED = "CVE-2026-97229 GitLab\nid: injected-key\nhttp:\n  - method: POST"

    def _top_level_keys(self, text: str):
        keys = []
        for line in text.splitlines():
            if not line or line[0] in " #":
                continue
            if ":" in line:
                keys.append(line.split(":", 1)[0].strip())
        return keys

    def test_multiline_clue_is_flattened(self):
        _, text = cp.generate_nuclei_template({"clue": self.INJECTED, "product": "GitLab"})
        self.assertIn("# clue: CVE-2026-97229 GitLab id: injected-key http: - method: POST", text)
        self.assertNotIn("\nid: injected-key", text)
        self.assertNotIn("\nhttp:\n  - method: POST", text)
        keys = self._top_level_keys(text)
        self.assertEqual(sorted(set(keys)), ["http", "id", "info"], keys)
        self.assertEqual(keys.count("id"), 1)
        self.assertEqual(keys.count("http"), 1)

    def test_crlf_tabs_quotes_do_not_break_yaml(self):
        clue = 'GitLab\r\n\t"quoted" \\ backslash\r\nid: evil'
        _, text = cp.generate_nuclei_template({"clue": clue, "product": "GitLab CE"})
        keys = self._top_level_keys(text)
        self.assertEqual(sorted(set(keys)), ["http", "id", "info"], keys)
        self.assertNotIn("\t", text)
        self.assertNotIn("\r", text)

    def test_cve_survives_clue_truncation(self):
        padding = "很长的线索描述" * 60
        clue = padding + " CVE-2026-97229 tail"
        _, text = cp.generate_nuclei_template({"clue": clue, "product": "GitLab"})
        self.assertIn("CVE-2026-97229", text)
        self.assertIn("CVE-2026-97229", text.splitlines()[1])
        self.assertEqual(len([l for l in text.splitlines() if l.startswith("# clue:")]), 1)

    @unittest.skipUnless(shutil.which("nuclei"), "nuclei 未安装")
    def test_multiline_clue_template_validates_with_nuclei(self):
        _, text = cp.generate_nuclei_template({"clue": self.INJECTED, "product": "GitLab"})
        path = self.write("multi/t.yaml", text)
        rc, stdout, stderr = cp.run_cmd(
            ["nuclei", "-t", str(path), "-validate", "-nc", "-duc"], timeout=120
        )
        self.assertEqual(rc, 0, (stdout or "") + (stderr or ""))


class TestBadInputs(TempCase):
    """P3：坏输入必须 SystemExit(1)，不能 traceback。"""

    def test_verify_missing_targets_file(self):
        templates = self.tmp / "tmpl"
        self.write("tmpl/safe.yaml", SAFE_TEMPLATE)
        code = self.run_main(
            [
                "verify",
                "--out-dir",
                str(self.out),
                "--targets",
                str(self.tmp / "nope.txt"),
                "--templates",
                str(templates),
                "--dry-run",
            ],
            expect_exit=True,
        )
        self.assertEqual(code, 1)
        self.assertIn("目标文件不存在", self.last_stderr)

    def test_census_from_file_bad_json(self):
        bad = self.write("bad.json", '{"targets": [oops}')
        code = self.run_main(
            ["census", "--out-dir", str(self.out), "--from-file", str(bad)], expect_exit=True
        )
        self.assertEqual(code, 1)

    def test_census_from_file_bad_port(self):
        bad = self.write("bad-port.txt", "http://example.com:99999\n")
        code = self.run_main(
            ["census", "--out-dir", str(self.out), "--from-file", str(bad)], expect_exit=True
        )
        self.assertEqual(code, 1)

    def test_census_from_file_skips_bad_lines_keeps_good(self):
        mixed = self.write("mixed.txt", "http://example.com:99999\n127.0.0.1:8080\n")
        code = self.run_main(["census", "--out-dir", str(self.out), "--from-file", str(mixed)])
        self.assertEqual(code, 0)
        artifact = json.loads((self.out / "census" / "targets.json").read_text(encoding="utf-8"))
        self.assertEqual(artifact["total"], 1)
        self.assertEqual(artifact["targets"][0]["url"], "http://127.0.0.1:8080")

    def test_intel_offline_on_json_list(self):
        self.write("out/intel/intel.json", "[1, 2, 3]")
        code = self.run_main(["intel", "--offline", "--out-dir", str(self.out)], expect_exit=True)
        self.assertEqual(code, 1)

    def test_fingerprint_on_json_list(self):
        bad = self.write("intel-list.json", "[]")
        code = self.run_main(
            ["fingerprint", "--out-dir", str(self.out), "--intel", str(bad)],
            expect_exit=True,
        )
        self.assertEqual(code, 1)

    def test_campaign_from_targets_on_json_list(self):
        bad = self.write("targets-list.json", "[]")
        code = self.run_main(
            ["campaign", "--out-dir", str(self.out), "--from-targets", str(bad), "--dry-run"],
            expect_exit=True,
        )
        self.assertEqual(code, 1)


class TestExitCodes(TempCase):
    """P4：全量失败必须非零。"""

    def test_census_all_queries_failed_returns_nonzero(self):
        fake_frs = self.tmp / "fake-frs"
        fake_frs.write_text("#!/bin/sh\nexit 3\n", encoding="utf-8")  # 静默失败:无 stderr 也必须判失败
        os.chmod(fake_frs, 0o755)
        code = self.run_main(
            [
                "census",
                "--out-dir",
                str(self.out),
                "--frs",
                str(fake_frs),
                "--query",
                'app="GitLab"',
                "--max-queries",
                "1",
                "--size",
                "1",
            ]
        )
        self.assertEqual(code, 1)
        artifact = json.loads((self.out / "census" / "targets.json").read_text(encoding="utf-8"))
        self.assertFalse(artifact["ok"])
        self.assertEqual(artifact["query_failed"], 1)
        self.assertEqual(artifact["total"], 0)
        self.assertFalse(artifact["query_records"][0]["ok"])
        self.assertTrue(artifact["query_records"][0]["error"])

    def test_census_dry_run_returns_zero(self):
        fp_dir = self.out / "fingerprint"
        fp_dir.mkdir(parents=True, exist_ok=True)
        (fp_dir / "fingerprint.json").write_text(
            json.dumps({"clue": "c", "product": "p", "fofa": {"selected": ['app="X"']}}),
            encoding="utf-8",
        )
        code = self.run_main(
            ["census", "--out-dir", str(self.out), "--max-queries", "1", "--size", "1", "--dry-run"]
        )
        self.assertEqual(code, 0)
        artifact = json.loads((self.out / "census" / "targets.json").read_text(encoding="utf-8"))
        self.assertTrue(artifact["dry_run"])



# ==========================================================================
# 二期：ARTEX 真实下发 / 凭据收割 / 横向侦察 / 版本区间 DSL
# ==========================================================================

ARTEX_ENV_KEYS = (
    "ARTEX_CREDENTIALS_FILE",
    "ARTEX_BASE_URL",
    "ARTEX_USERNAME",
    "ARTEX_PASSWORD",
    "ARTEX_BEARER_TOKEN",
    "ARTEX_API_TOKEN",
)


SCOPE_KIND_ENUM = {"company", "root_domain", "subdomain", "ip", "cidr", "icp", "keyword"}


class ArtexMockServer:
    """本地 mock ARTEX REST API（按同仓库 server/ + db/task_scope.go 的真实契约实现）。

    - `POST /api/tasks/{id}/scope` 只接收 {kind,value,reason}；kind 必须在枚举内、
      value 不能为空，否则 400（与 server.go taskScopeAdd / db/task_scope.go 一致）。
    - `GET /api/exploration/findings?task=<id>` 返回裸数组；只有 `limit` 而无 `task`
      时返回 {"items": [...], "total": n}。
    一切网络交互都只在 127.0.0.1；绝不触碰真实 ARTEX。
    """

    def __init__(self, findings=None):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        outer = self
        self.requests = []
        self.tasks = 0
        self.fail_tasks = False
        self.fail_scope = False
        self.findings = findings or []
        self.findings_shape = "auto"  # auto | items | bare | findings

        class Handler(BaseHTTPRequestHandler):
            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    body = {"_raw": raw.decode("utf-8", "replace")}
                outer.requests.append(
                    {
                        "method": self.command,
                        "path": self.path,
                        "body": body,
                        "authorization": self.headers.get("Authorization") or "",
                    }
                )
                status, payload = outer.route(self.command, self.path, body)
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = _handle
            do_POST = _handle

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def route(self, method, path, body):
        parsed = urllib.parse.urlparse(path)
        query = urllib.parse.parse_qs(parsed.query)
        if method == "POST" and parsed.path == "/api/auth/login":
            if body.get("username") == "clue" and body.get("password") == "mock-password":
                return 200, {"token": "mock-jwt-token"}
            return 401, {"error": "bad credentials"}
        if method == "GET" and parsed.path == "/api/health":
            return 200, {"ok": True, "status": "healthy"}
        if method == "POST" and parsed.path == "/api/tasks":
            if self.fail_tasks:
                return 500, {"error": "boom"}
            self.tasks += 1
            return 201, {"id": f"task-{self.tasks}"}
        if method == "POST" and parsed.path.startswith("/api/tasks/") and parsed.path.endswith("/scope"):
            if self.fail_scope:
                return 400, {"error": "value must not be empty"}
            kind = str(body.get("kind") or "")
            value = str(body.get("value") or "").strip()
            if "scope" in body:
                return 400, {"error": "unknown field scope"}  # 数组 body 在真实服务端会被解成空 value
            if kind not in SCOPE_KIND_ENUM:
                return 400, {
                    "error": f"unsupported kind: {kind} "
                    "(company/root_domain/subdomain/ip/cidr/icp/keyword)"
                }
            if not value:
                return 400, {"error": "value must not be empty"}
            return 200, {"id": len(self.requests), "kind": kind, "value": value}
        if method == "GET" and parsed.path == "/api/exploration/findings":
            if "task" in query:
                # 真实服务端任务维度返回裸数组
                return 200, list(self.findings)
            if self.findings_shape == "items":
                return 200, {"items": list(self.findings), "total": len(self.findings)}
            if self.findings_shape == "findings":
                return 200, {"findings": list(self.findings)}
            if "limit" in query or "page" in query:
                return 200, {"items": list(self.findings), "total": len(self.findings)}
            return 200, list(self.findings)
        return 404, {"error": "not found"}

    def sequence(self):
        return [(item["method"], item["path"]) for item in self.requests]

    def scope_bodies(self):
        return [
            item["body"]
            for item in self.requests
            if item["method"] == "POST" and item["path"].endswith("/scope")
        ]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class ArtifactCase(TempCase):
    """带 ARTEX 环境隔离的基类：绝不读真实 ~/.config/credentials/artex.env。"""

    @contextlib.contextmanager
    def artex_env(self, creds_text=None, extra=None):
        saved = {key: os.environ.get(key) for key in ARTEX_ENV_KEYS}
        for key in ARTEX_ENV_KEYS:
            os.environ.pop(key, None)
        if creds_text is not None:
            cred_file = self.write("creds/artex.env", creds_text)
            os.chmod(cred_file, 0o600)
            os.environ["ARTEX_CREDENTIALS_FILE"] = str(cred_file)
        else:
            os.environ["ARTEX_CREDENTIALS_FILE"] = str(self.tmp / "creds" / "missing.env")
        for key, value in (extra or {}).items():
            os.environ[key] = value
        try:
            yield
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def targets_file(self) -> Path:
        return self.write(
            "targets/targets.json",
            json.dumps(
                {
                    "clue": "Spring Boot 3.5.0-3.5.11 信息泄露",
                    "targets": [
                        {"url": "http://example.test:8080", "host": "example.test:8080"},
                        {"url": "https://second.test", "host": "second.test"},
                    ],
                }
            ),
        )


class TestCampaignFire(ArtifactCase):
    """campaign 真实下发：默认 dry-run，--fire 才登录 + POST /api/tasks。"""

    def test_default_is_dry_run_and_never_touches_network(self):
        server = ArtexMockServer()
        try:
            with self.artex_env(f"ARTEX_BASE_URL={server.base_url}\n"):
                code = self.run_main(
                    [
                        "campaign",
                        "--out-dir",
                        str(self.out),
                        "--from-targets",
                        str(self.targets_file()),
                        "--limit",
                        "1",
                        "--base-url",
                        server.base_url,
                    ]
                )
            self.assertEqual(code, 0, self.last_stderr)
            self.assertEqual(server.requests, [], "默认 dry-run 不得发出任何 HTTP 请求")
            artifact = json.loads((self.out / "campaign" / "artex_tasks.json").read_text(encoding="utf-8"))
            self.assertTrue(artifact["dry_run"])
            self.assertFalse(artifact["fire"])
            self.assertFalse((self.out / "campaign" / "submitted.json").exists())
        finally:
            server.close()

    def test_fire_logs_in_then_creates_task_then_scope(self):
        server = ArtexMockServer()
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                code = self.run_main(
                    [
                        "campaign",
                        "--out-dir",
                        str(self.out),
                        "--from-targets",
                        str(self.targets_file()),
                        "--limit",
                        "1",
                        "--fire",
                    ]
                )
            self.assertEqual(code, 0, self.last_stderr)
            self.assertEqual(
                server.sequence(),
                [
                    ("POST", "/api/auth/login"),
                    ("GET", "/api/health"),
                    ("POST", "/api/tasks"),
                    ("POST", "/api/tasks/task-1/scope"),
                ],
            )
            # scope 必须是真实契约：逐条 {kind,value,reason}，不是 {"scope": [...]}
            scope_bodies = server.scope_bodies()
            self.assertEqual(len(scope_bodies), 1)
            self.assertEqual(set(scope_bodies[0]), {"kind", "value", "reason"})
            self.assertEqual(scope_bodies[0]["kind"], "subdomain")
            self.assertEqual(scope_bodies[0]["value"], "example.test")
            self.assertTrue(scope_bodies[0]["reason"])
            login = server.requests[0]
            self.assertEqual(login["body"], {"username": "clue", "password": "mock-password"})
            for item in server.requests[1:]:
                self.assertEqual(item["authorization"], "Bearer mock-jwt-token")
            submitted = json.loads(
                (self.out / "campaign" / "submitted.json").read_text(encoding="utf-8")
            )
            self.assertEqual(submitted["auth"]["source"], "login")
            self.assertEqual(submitted["tasks"][0]["task_id"], "task-1")
            artifact = json.loads((self.out / "campaign" / "artex_tasks.json").read_text(encoding="utf-8"))
            self.assertTrue(artifact["fire"])
            self.assertFalse(artifact["dry_run"])
            self.assertEqual(artifact["submitted_count"], 1)
            self.assertTrue(artifact["ok"])
        finally:
            server.close()

    def test_fire_requires_credentials_and_has_no_traceback(self):
        server = ArtexMockServer()
        try:
            with self.artex_env(None):
                code = self.run_main(
                    [
                        "campaign",
                        "--out-dir",
                        str(self.out),
                        "--from-targets",
                        str(self.targets_file()),
                        "--fire",
                        "--base-url",
                        server.base_url,
                    ],
                    expect_exit=True,
                )
            self.assertEqual(code, 1)
            self.assertIn("凭据", self.last_stderr)
            self.assertNotIn("Traceback", self.last_stderr)
            self.assertEqual(server.requests, [])
            artifact = json.loads((self.out / "campaign" / "artex_tasks.json").read_text(encoding="utf-8"))
            self.assertFalse(artifact["ok"])
            self.assertIn("凭据", artifact["error"])
        finally:
            server.close()

    def test_fire_conflicts_with_dry_run(self):
        with self.artex_env(None):
            code = self.run_main(
                ["campaign", "--out-dir", str(self.out), "--from-targets", str(self.targets_file()), "--fire", "--dry-run"],
                expect_exit=True,
            )
        self.assertEqual(code, 1)
        self.assertIn("互斥", self.last_stderr)

    def test_fire_http_500_is_clean_failure(self):
        server = ArtexMockServer()
        server.fail_tasks = True
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                code = self.run_main(
                    ["campaign", "--out-dir", str(self.out), "--from-targets", str(self.targets_file()), "--fire"]
                )
            self.assertEqual(code, 1)
            self.assertNotIn("Traceback", self.last_stderr)
            artifact = json.loads((self.out / "campaign" / "artex_tasks.json").read_text(encoding="utf-8"))
            self.assertFalse(artifact["ok"])
            self.assertIn("下发失败", artifact["error"])
        finally:
            server.close()

    def test_fire_flag_is_visible_in_help(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            with self.assertRaises(SystemExit) as ctx:
                cp.main(["campaign", "--fire", "--help"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("--fire", buffer.getvalue())


class TestVersionRangeDsl(TempCase):
    """受影响版本区间 → nuclei dsl matcher。"""

    def test_hyphen_range_is_inclusive(self):
        groups = cp.parse_version_range("3.5.0-3.5.11")
        self.assertEqual(groups, [[(">=", "3.5.0"), ("<=", "3.5.11")]])

    def test_and_comparators(self):
        self.assertEqual(
            cp.parse_version_range(">=3.4.0,<3.4.14"),
            [[(">=", "3.4.0"), ("<", "3.4.14")]],
        )
        self.assertEqual(
            cp.parse_version_range(">= 3.4.0 < 3.4.14"),
            [[(">=", "3.4.0"), ("<", "3.4.14")]],
        )

    def test_open_ranges(self):
        self.assertEqual(cp.parse_version_range(">=4.0"), [[(">=", "4.0.0")]])
        self.assertEqual(cp.parse_version_range("< 2.0"), [[("<", "2.0.0")]])

    def test_exact_version(self):
        self.assertEqual(cp.parse_version_range("= 3.4.14"), [[("=", "3.4.14")]])
        self.assertEqual(cp.parse_version_range("3.4.14"), [[("=", "3.4.14")]])

    def test_multi_segment_is_or(self):
        groups = cp.parse_version_range(">=3.0,<3.2;>=3.4,<3.4.14")
        self.assertEqual(
            groups,
            [[(">=", "3.0.0"), ("<", "3.2.0")], [(">=", "3.4.0"), ("<", "3.4.14")]],
        )
        self.assertEqual(
            cp.compile_version_dsl(groups),
            [
                "compare_versions(version, '>= 3.0.0', '< 3.2.0')",
                "compare_versions(version, '>= 3.4.0', '< 3.4.14')",
            ],
        )

    def test_fullwidth_and_prose_ranges(self):
        self.assertEqual(
            cp.parse_version_range("３．５．０-３．５．１１"),
            [[(">=", "3.5.0"), ("<=", "3.5.11")]],
        )
        self.assertEqual(
            cp.parse_version_range("Affected versions: 3.5.0 through 3.5.11"),
            [[(">=", "3.5.0"), ("<=", "3.5.11")]],
        )
        self.assertEqual(
            cp.parse_version_range(">=3.4.0，<3.4.14"),
            [[(">=", "3.4.0"), ("<", "3.4.14")]],
        )

    def test_product_prefixed_spec(self):
        self.assertEqual(
            cp.parse_version_range("Spring Boot 3.5.0-3.5.11"),
            [[(">=", "3.5.0"), ("<=", "3.5.11")]],
        )
        self.assertEqual(
            cp.parse_version_range("产品 3.5.0 到 3.5.11"),
            [[(">=", "3.5.0"), ("<=", "3.5.11")]],
        )
        # CVE 编号不能被误当版本区间
        self.assertEqual(cp.parse_version_range("CVE-2024-1234"), [])
        self.assertEqual(cp.parse_version_range("CVE-2024-2025"), [])

    def test_wildcards(self):
        self.assertEqual(cp.parse_version_range("3.4.x"), [[(">=", "3.4.0"), ("<", "3.5.0")]])

    def test_invalid_specs_are_rejected(self):
        for bad in ("", "abc", "3.5.0-3.4.0", "^^1.2", "not-a-version"):
            self.assertEqual(cp.parse_version_range(bad), [], f"{bad!r} 应被拒绝")

    def test_compile_to_nuclei_dsl(self):
        groups = cp.parse_version_range("3.5.0-3.5.11")
        self.assertEqual(
            cp.compile_version_dsl(groups),
            ["compare_versions(version, '>= 3.5.0', '<= 3.5.11')"],
        )
        multi = cp.build_version_plan([">=3.4.0,<3.4.14", "3.5.0-3.5.11"])
        self.assertEqual(len(multi["dsl"]), 2)
        self.assertEqual(multi["matcher"]["type"], "dsl")
        self.assertEqual(multi["rejected_specs"], [])

    def test_template_with_version_range_still_passes_whitelist(self):
        record = {
            "clue": "Spring Boot 3.5.0-3.5.11 信息泄露",
            "product": "Spring Boot",
            "affected_versions": ["3.5.0-3.5.11"],
            "fingerprint_hints": ["/actuator 返回 _links"],
            "references": ["https://example.test/advisory"],
        }
        template_id, text = cp.generate_nuclei_template(record)
        # 宽指纹模板不带 DSL（有指纹无版本号也要命中）
        self.assertNotIn("compare_versions", text)
        self.assertNotIn("- type: dsl", text)
        self.assertIn("internal: true", text)
        affected_id, affected_text = cp.generate_affected_template(record)
        self.assertTrue(affected_id.endswith("-affected"))
        self.assertIn("compare_versions(version, '>= 3.5.0', '<= 3.5.11')", affected_text)
        for name, body in (("generated/fp.yaml", text), ("generated/aff.yaml", affected_text)):
            path = self.write(name, body)
            audit = cp.audit_templates(path, self.tmp / ("staging-" + path.stem))
            self.assertTrue(audit["ok"], json.dumps(audit, ensure_ascii=False))
        self.assertNotIn("dsl", cp.audit_templates(
            self.write("generated/fp2.yaml", text), self.tmp / "staging-fp2"
        )["allowed"][0]["matcher_types"])

    @unittest.skipUnless(shutil.which("nuclei"), "nuclei 未安装")
    def test_version_range_template_validates_with_nuclei(self):
        intel = self.write(
            "intel/intel.json",
            json.dumps(
                {
                    "clue": "Spring Boot 3.5.0-3.5.11 Actuator 信息泄露",
                    "product": "Spring Boot",
                    "affected_versions": ["3.5.0-3.5.11"],
                    "fingerprint_hints": ["/actuator"],
                    "references": ["https://example.test/advisory"],
                }
            ),
        )
        code = self.run_main(
            [
                "fingerprint",
                "--out-dir",
                str(self.out),
                "--intel",
                str(intel),
                "--skip-lint",
            ]
        )
        self.assertEqual(code, 0, self.last_stderr)
        artifact = json.loads(
            (self.out / "fingerprint" / "fingerprint.json").read_text(encoding="utf-8")
        )
        self.assertTrue(artifact["nuclei"]["validation"]["validated"], artifact["nuclei"]["validation"])
        self.assertEqual(
            artifact["nuclei"]["version_dsl"]["dsl"],
            ["compare_versions(version, '>= 3.5.0', '<= 3.5.11')"],
        )
        self.assertTrue(artifact["nuclei"]["dual_template"])
        roles = {entry["role"]: entry for entry in artifact["nuclei"]["templates"]}
        self.assertEqual(set(roles), {"fingerprint", "affected"})
        fingerprint_path = Path(roles["fingerprint"]["path"])
        affected_path = Path(roles["affected"]["path"])
        self.assertTrue(fingerprint_path.exists() and affected_path.exists())
        self.assertNotIn("compare_versions", fingerprint_path.read_text(encoding="utf-8"))
        self.assertIn("compare_versions(version", affected_path.read_text(encoding="utf-8"))
        self.assertTrue(roles["fingerprint"]["validation"]["validated"])
        self.assertTrue(roles["affected"]["validation"]["validated"])
        self.assertEqual(artifact["nuclei"]["template_path"], str(fingerprint_path))
        self.assertEqual(artifact["nuclei"]["affected_template_path"], str(affected_path))

    def test_fingerprint_affected_override(self):
        intel = self.write(
            "intel/intel.json", json.dumps({"clue": "c", "product": "Spring Boot"})
        )
        code = self.run_main(
            [
                "fingerprint",
                "--out-dir",
                str(self.out),
                "--intel",
                str(intel),
                "--skip-lint",
                "--affected",
                ">=3.4.0,<3.4.14",
                "--skip-template-validate",
            ]
        )
        self.assertEqual(code, 0, self.last_stderr)
        artifact = json.loads(
            (self.out / "fingerprint" / "fingerprint.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            artifact["nuclei"]["version_dsl"]["dsl"],
            ["compare_versions(version, '>= 3.4.0', '< 3.4.14')"],
        )


CRED_EVIDENCE_CONFIG = """# deploy notes
DB_URL=postgres://svc:Passw0rd!23@db.internal:5432/app
api_key = "AKIA1234567890ABCDEF"
password: hunter2!
"""

CRED_EVIDENCE_LEAK = """Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.c2lnbmF0dXJlX2hlcmU
ssh hint http://admin:s3cr3t@127.0.0.1:8080/
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=
-----END OPENSSH PRIVATE KEY-----
password = ${DB_PASSWORD}
pwd=******
"""


class TestCollectCredentials(TempCase):
    """凭据收割：按类型归类 + 脱敏 + 去重 + 结构化输出。"""

    def _evidence(self) -> Path:
        self.write("evidence/app.conf", CRED_EVIDENCE_CONFIG)
        self.write("evidence/leak.txt", CRED_EVIDENCE_LEAK)
        self.write("evidence/binary.bin", "\x00\x01\x02ssh\x00")
        return self.tmp / "evidence"

    def test_classifies_and_redacts(self):
        artifact_dir = self.out / "campaign" / "creds"
        artifact = cp.collect_credentials_stage(
            "",
            artifact_dir=artifact_dir,
            evidence_dirs=[self._evidence()],
        )
        by_type = artifact["summary"]["by_type"]
        self.assertEqual(by_type["ssh_private_key"], 1)
        self.assertEqual(by_type["jwt"], 1)
        self.assertEqual(by_type["api_key"], 1)
        self.assertEqual(by_type["db_url"], 1)
        self.assertEqual(by_type["password"], 2)
        self.assertEqual(artifact["summary"]["total"], 6)
        self.assertTrue(artifact["summary"]["redacted"])

        raw = (artifact_dir / "credentials.json").read_text(encoding="utf-8")
        for secret in ("Passw0rd!23", "AKIA1234567890ABCDEF", "hunter2!", "s3cr3t"):
            self.assertNotIn(secret, raw, f"明文 {secret} 不得落盘")
        self.assertNotIn("BEGIN OPENSSH PRIVATE KEY-----\nb3Bl", raw)
        self.assertFalse((artifact_dir / "credentials.plaintext.json").exists())

        for entry in artifact["credentials"]:
            self.assertTrue(entry["id"].startswith("cred-"))
            self.assertEqual(len(entry["sha256"]), 64)
            self.assertIn(entry["type"], cp.CRED_TYPES)
            self.assertTrue(entry["masked"])
        db_entry = next(e for e in artifact["credentials"] if e["type"] == "db_url")
        self.assertEqual(db_entry["masked"], "postgres://***@db.internal:5432/app")
        self.assertEqual(db_entry["confidence"], "high")
        self.assertNotIn("svc", db_entry["masked"])
        self.assertNotIn("Passw0rd", db_entry["masked"])

    def test_cross_redaction_of_context(self):
        artifact = cp.collect_credentials_stage(
            "", artifact_dir=self.out / "creds", evidence_dirs=[self._evidence()]
        )
        for entry in artifact["credentials"]:
            context = entry["context"]
            for secret in ("Passw0rd!23", "AKIA1234567890ABCDEF", "hunter2!", "s3cr3t"):
                self.assertNotIn(secret, context, f"{entry['id']} 的 context 泄露了其他凭据")

    def test_plaintext_is_opt_in_and_locked_down(self):
        artifact_dir = self.out / "creds"
        artifact = cp.collect_credentials_stage(
            "",
            artifact_dir=artifact_dir,
            evidence_dirs=[self._evidence()],
            include_plaintext=True,
        )
        plaintext = artifact_dir / "credentials.plaintext.json"
        self.assertTrue(plaintext.exists())
        self.assertEqual(plaintext.stat().st_mode & 0o777, 0o600)
        self.assertTrue(artifact["summary"]["plaintext_written"])
        data = json.loads(plaintext.read_text(encoding="utf-8"))
        self.assertTrue(any("Passw0rd!23" in item["value"] for item in data["credentials"]))

    def test_findings_json_input(self):
        findings = self.write(
            "findings.json",
            json.dumps(
                {
                    "findings": [
                        {
                            "title": "config leak",
                            "evidence": {
                                "response": "redis://default:redispass@cache.internal:6379/0\n"
                                "x-api-key: abcdef1234567890abcdef\n"
                            },
                        }
                    ]
                }
            ),
        )
        artifact = cp.collect_credentials_stage(
            "", artifact_dir=self.out / "creds", findings=findings
        )
        self.assertEqual(artifact["sources"][0]["kind"], "findings-file")
        types = {entry["type"] for entry in artifact["credentials"]}
        self.assertIn("db_url", types)
        self.assertIn("api_key", types)
        self.assertEqual(artifact["credentials"][0]["location"], "$.findings[0].evidence.response")

    def test_token_fingerprints_and_generic_url_credentials(self):
        self.write(
            "tokens/tokens.txt",
            "aws AKIA1234567890ABCDEF\n"
            "gh ghp_" + "a" * 36 + "\n"
            "gl glpat-" + "b" * 20 + "\n"
            "ldap ldap://cn=svc:ldapsecret@ldap.internal:389/dc=corp\n",
        )
        artifact = cp.collect_credentials_stage(
            "", artifact_dir=self.out / "creds", evidence_dirs=[self.tmp / "tokens"]
        )
        found = {(entry["type"], entry["subtype"]) for entry in artifact["credentials"]}
        self.assertIn(("api_key", "aws_access_key_id"), found)
        self.assertIn(("api_key", "github_token"), found)
        self.assertIn(("api_key", "gitlab_token"), found)
        self.assertIn(("password", "url-credential"), found)
        raw = (self.out / "creds" / "credentials.json").read_text(encoding="utf-8")
        for secret in ("AKIA1234567890ABCDEF", "ldapsecret", "glpat-b"):
            self.assertNotIn(secret, raw)

    def test_rejects_empty_input(self):
        with self.assertRaises(SystemExit) as ctx:
            cp.collect_credentials_stage("", artifact_dir=self.out / "creds")
        self.assertEqual(int(ctx.exception.code or 0), 1)

    def test_missing_evidence_dir_is_clean_error(self):
        with self.assertRaises(SystemExit) as ctx:
            cp.collect_credentials_stage(
                "", artifact_dir=self.out / "creds", evidence_dirs=[self.tmp / "nope"]
            )
        self.assertEqual(int(ctx.exception.code or 0), 1)

    def test_cli_end_to_end(self):
        evidence = self._evidence()
        code = self.run_main(
            [
                "collect-credentials",
                "--out-dir",
                str(self.out),
                "--evidence-dir",
                str(evidence),
            ]
        )
        self.assertEqual(code, 0, self.last_stderr)
        artifact = json.loads(
            (self.out / "campaign" / "creds" / "credentials.json").read_text(encoding="utf-8")
        )
        self.assertEqual(artifact["summary"]["total"], 6)
        self.assertEqual(artifact["stage"], "collect_credentials")


class TestCollectCredentialsFromArtex(ArtifactCase):
    """--task-id + 触网：mock ARTEX 上验证登录 + findings 拉取序列。"""

    def test_fetches_findings_from_mock_artex(self):
        server = ArtexMockServer(
            findings=[
                {
                    "id": "f-1",
                    "title": "leaked env",
                    "evidence": "DB_PASSWORD=hunter2!\nssh://root:toor@127.0.0.1:22/",
                }
            ]
        )
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                artifact = cp.collect_credentials_stage(
                    "task-9",
                    artifact_dir=self.out / "creds",
                    dry_run=False,
                )
            self.assertEqual(
                server.sequence(),
                [("POST", "/api/auth/login"), ("GET", "/api/exploration/findings?task=task-9&limit=200")],
            )
            self.assertEqual(server.requests[1]["authorization"], "Bearer mock-jwt-token")
            self.assertEqual(artifact["sources"][0]["kind"], "artex-findings")
            types = {entry["type"] for entry in artifact["credentials"]}
            self.assertIn("password", types)
            self.assertTrue(artifact["ok"], artifact["errors"])
        finally:
            server.close()

    def test_dry_run_never_calls_artex(self):
        server = ArtexMockServer()
        try:
            with self.artex_env(f"ARTEX_BASE_URL={server.base_url}\n"):
                artifact = cp.collect_credentials_stage(
                    "task-9",
                    artifact_dir=self.out / "creds",
                    evidence_dirs=[self.write("ev/a.txt", "password=topsecret1")],
                )
            self.assertEqual(server.requests, [])
            self.assertTrue(artifact["sources"])
            self.assertTrue(any("dry_run" in warning for warning in artifact["warnings"]))
        finally:
            server.close()

    def test_login_failure_reports_clean_error(self):
        server = ArtexMockServer()
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=wrong-password\n"
            ):
                code = self.run_main(
                    ["collect-credentials", "--out-dir", str(self.out), "--task-id", "task-9"],
                    expect_exit=True,
                )
            self.assertEqual(code, 1)
            self.assertIn("登录失败", self.last_stderr)
            self.assertNotIn("Traceback", self.last_stderr)
            self.assertEqual(server.sequence(), [("POST", "/api/auth/login")])
            artifact = json.loads(
                (self.out / "campaign" / "creds" / "credentials.json").read_text(encoding="utf-8")
            )
            self.assertFalse(artifact["ok"])
            self.assertIn("登录失败", artifact["error"])
        finally:
            server.close()


class TestLateralMovement(TempCase):
    """横向侦察：默认只产计划；--fire 仅在 --allow 授权目标上被动 banner grab。"""

    def _credentials(self):
        return [
            {"id": "cred-001-ssh-private-key", "type": "ssh_private_key", "masked": "..."},
            {"id": "cred-002-password", "type": "password", "masked": "..."},
            {"id": "cred-003-jwt", "type": "jwt", "masked": "..."},
            {"id": "cred-004-db-url", "type": "db_url", "masked": "postgres://u:***@h:5432/d"},
        ]

    def test_dry_run_plan_has_no_network_and_no_secrets(self):
        artifact = cp.lateral_movement_stage(
            "",
            artifact_dir=self.out / "lateral",
            credentials=self._credentials(),
            hosts=["203.0.113.9"],
            ports=[22, 80, 443],
        )
        self.assertTrue(artifact["dry_run"])
        self.assertEqual(artifact["probes"], [])
        step = artifact["plan"]["steps"][0]
        self.assertEqual(step["host"], "203.0.113.9")
        self.assertEqual([probe["kind"] for probe in step["probes"]], ["ssh-banner", "http-banner", "tls-banner"])
        for probe in step["probes"]:
            self.assertTrue(probe["read_only"])
            self.assertEqual(probe["sends_bytes"], 0)
        self.assertTrue(artifact["plan"]["paths"])
        self.assertTrue(all(path["requires_approval"] for path in artifact["plan"]["paths"]))
        self.assertTrue(artifact["plan"]["plan_hash"])
        saved = (self.out / "lateral" / "lateral_plan.json").read_text(encoding="utf-8")
        self.assertNotIn("ssh_private_key\": \"", saved)  # 只带 id/type，不带任何凭据原始值

    def test_allow_matching(self):
        self.assertTrue(cp.host_allowed("a.example.com", ["*.example.com"]))
        self.assertTrue(cp.host_allowed("example.com", ["*.example.com"]))
        self.assertFalse(cp.host_allowed("evilexample.com", ["*.example.com"]))
        self.assertTrue(cp.host_allowed("203.0.113.9", ["203.0.113.0/24"]))
        self.assertFalse(cp.host_allowed("203.0.114.9", ["203.0.113.0/24"]))
        self.assertTrue(cp.host_allowed("host1", ["host1"]))
        self.assertFalse(cp.host_allowed("host2", ["host1"]))

    def test_fire_without_allow_is_refused(self):
        with self.assertRaises(SystemExit) as ctx:
            cp.lateral_movement_stage(
                "",
                artifact_dir=self.out / "lateral",
                credentials=self._credentials(),
                hosts=["203.0.113.9"],
                dry_run=False,
            )
        self.assertEqual(int(ctx.exception.code or 0), 1)

    def test_fire_skips_unauthorized_targets(self):
        artifact = cp.lateral_movement_stage(
            "",
            artifact_dir=self.out / "lateral",
            credentials=self._credentials(),
            hosts=["203.0.113.9"],
            allow=["*.example.com"],
            dry_run=False,
        )
        self.assertEqual(artifact["probes"], [])
        self.assertEqual(artifact["skipped"], [{"host": "203.0.113.9", "reason": "not-in-allow-list"}])
        self.assertFalse(artifact["ok"])
        self.assertEqual(artifact["_exit_code"], 1)

    def test_fire_banner_grab_is_read_only(self):
        import socket
        import threading

        received = []
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
                conn.settimeout(2.0)
                try:
                    received.append(conn.recv(64))
                except OSError:
                    received.append(b"")
                conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            artifact = cp.lateral_movement_stage(
                "",
                artifact_dir=self.out / "lateral",
                credentials=self._credentials(),
                hosts=["127.0.0.1"],
                allow=["127.0.0.1"],
                ports=[port],
                dry_run=False,
                timeout=2.0,
            )
            thread.join(timeout=5)
            self.assertTrue(artifact["ok"], artifact)
            self.assertEqual(len(artifact["probes"]), 1)
            probe = artifact["probes"][0]
            self.assertEqual(probe["status"], "open")
            self.assertIn("SSH-2.0-OpenSSH", probe["banner"])
            self.assertEqual(probe["product_hint"], "ssh")
            self.assertEqual(probe["sends_bytes"], 0)
            self.assertEqual([chunk for chunk in received if chunk], [], "不得向目标发送任何字节")
        finally:
            server.close()

    def test_cli_plan_from_credentials_and_targets(self):
        cred_file = self.write(
            "artifact/creds.json",
            json.dumps({"credentials": self._credentials()}),
        )
        target_file = self.write("targets.txt", "203.0.113.9\n")
        code = self.run_main(
            [
                "lateral-movement",
                "--out-dir",
                str(self.out),
                "--credentials",
                str(cred_file),
                "--targets",
                str(target_file),
                "--allow",
                "203.0.113.9",
            ]
        )
        self.assertEqual(code, 0, self.last_stderr)
        artifact = json.loads(
            (self.out / "campaign" / "lateral" / "lateral_plan.json").read_text(encoding="utf-8")
        )
        self.assertTrue(artifact["dry_run"])
        self.assertEqual(artifact["target_count"], 1)
        self.assertEqual(artifact["credential_count"], 4)

    def test_cli_fire_requires_targets(self):
        code = self.run_main(
            ["lateral-movement", "--out-dir", str(self.out), "--fire", "--allow", "127.0.0.1"],
            expect_exit=True,
        )
        self.assertEqual(code, 1)
        self.assertIn("目标文件不存在", self.last_stderr)

    def test_blocked_address_classes(self):
        self.assertEqual(cp.blocked_host_reason("0.0.0.0"), "multicast/unspecified/reserved")
        self.assertEqual(cp.blocked_host_reason("169.254.1.1"), "link-local")
        self.assertIsNone(cp.blocked_host_reason("127.0.0.1"))
        self.assertIsNone(cp.blocked_host_reason("example.com"))



# ==========================================================================
# 二期返修回归：scope 真实契约 / db_url 打码 / findings 契约 /
#               双模板（有指纹无版本号）/ DNS 保留地址 / 明文创建即 0600
# ==========================================================================


class TestCampaignScopeContract(ArtifactCase):
    """POST /api/tasks/{id}/scope 的真实契约：逐条 {kind,value,reason} + 返回码校验。"""

    def _mixed_targets(self) -> Path:
        return self.write(
            "targets/mixed.json",
            json.dumps(
                {
                    "clue": "mixed scope targets",
                    "targets": [
                        {"url": "http://example.test:8080", "host": "example.test:8080"},
                        {"url": "http://8.140.203.118:8090", "host": "8.140.203.118:8090"},
                        {"url": "https://10.20.0.0/16", "host": "10.20.0.0/16"},
                    ],
                }
            ),
        )

    def test_scope_sent_one_item_per_scope_with_real_fields(self):
        server = ArtexMockServer()
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                code = self.run_main(
                    [
                        "campaign",
                        "--out-dir",
                        str(self.out),
                        "--from-targets",
                        str(self._mixed_targets()),
                        "--single-task",
                        "--limit",
                        "3",
                        "--fire",
                    ]
                )
            self.assertEqual(code, 0, self.last_stderr)
            bodies = server.scope_bodies()
            self.assertEqual(
                [(b["kind"], b["value"]) for b in bodies],
                [("subdomain", "example.test"), ("ip", "8.140.203.118"), ("cidr", "10.20.0.0/16")],
            )
            for body in bodies:
                self.assertEqual(set(body), {"kind", "value", "reason"})
                self.assertTrue(body["reason"])
            artifact = json.loads((self.out / "campaign" / "artex_tasks.json").read_text(encoding="utf-8"))
            self.assertTrue(artifact["ok"], artifact.get("error"))
            self.assertEqual(artifact["scope_sent"], 3)
            self.assertEqual(artifact["scope_failed"], [])
            submitted = json.loads(
                (self.out / "campaign" / "submitted.json").read_text(encoding="utf-8")
            )
            scope = submitted["tasks"][0]["scope"]
            self.assertTrue(scope["ok"])
            self.assertEqual(len(scope["items"]), 3)
            self.assertTrue(all(item["status_code"] == 200 for item in scope["items"]))
            self.assertEqual(submitted["scope_sent"], 3)
        finally:
            server.close()

    def test_scope_400_is_a_hard_failure(self):
        server = ArtexMockServer()
        server.fail_scope = True
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                code = self.run_main(
                    ["campaign", "--out-dir", str(self.out), "--from-targets", str(self.targets_file()), "--fire"]
                )
            self.assertEqual(code, 1)
            self.assertNotIn("Traceback", self.last_stderr)
            artifact = json.loads((self.out / "campaign" / "artex_tasks.json").read_text(encoding="utf-8"))
            self.assertFalse(artifact["ok"])
            self.assertEqual(len(artifact["scope_failed"]), 2)
            self.assertIn("scope", artifact["error"])
            self.assertEqual(server.scope_bodies()[0]["kind"], "subdomain")
            submitted = json.loads(
                (self.out / "campaign" / "submitted.json").read_text(encoding="utf-8")
            )
            self.assertEqual(len(submitted["scope_failed"]), 2)
            self.assertFalse(submitted["tasks"][0]["scope"]["ok"])
        finally:
            server.close()

    def test_scope_item_kind_inference(self):
        cases = {
            "http://example.test:8080": ("subdomain", "example.test"),
            "example.test": ("subdomain", "example.test"),
            "*.example.test": ("subdomain", "example.test"),
            "8.140.203.118:8090": ("ip", "8.140.203.118"),
            "https://8.140.203.118": ("ip", "8.140.203.118"),
            "10.20.0.0/16": ("cidr", "10.20.0.0/16"),
            "[2001:db8::1]:443": ("ip", "2001:db8::1"),
            "2001:db8::1": ("ip", "2001:db8::1"),
        }
        for raw, expected in cases.items():
            item = cp.scope_item(raw)
            self.assertEqual((item["kind"], item["value"]), expected, raw)
            self.assertEqual(item["reason"], "clue-pipeline auto scope")
        keyword = cp.scope_item("Cacti 1.2.x")
        self.assertEqual(keyword["kind"], "keyword")
        self.assertEqual(cp.scope_item(""), {})

    def test_scope_items_are_limited(self):
        items = [f"host{i}.example.test" for i in range(cp.MAX_SCOPE_ITEMS + 5)]
        server = ArtexMockServer()
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                targets = self.write(
                    "targets/many.json",
                    json.dumps({"targets": [{"url": f"http://{item}", "host": item} for item in items]}),
                )
                code = self.run_main(
                    ["campaign", "--out-dir", str(self.out), "--from-targets", str(targets),
                     "--single-task", "--limit", str(len(items)), "--fire"]
                )
            self.assertEqual(code, 0, self.last_stderr)
            self.assertEqual(len(server.scope_bodies()), cp.MAX_SCOPE_ITEMS)
        finally:
            server.close()


class TestDbUrlMasking(TempCase):
    """db_url 打码：用户名含 @、口令含 @、正常三种都要把 userinfo 整段遮掉。"""

    def test_mask_matrix(self):
        cases = [
            (
                "postgres://svc:Passw0rd!23@db.internal:5432/app",
                "postgres://***@db.internal:5432/app",
                ["Passw0rd", "svc"],
            ),
            (
                "postgres://user@corp.com:Sup3rSecret@db:5432/app",
                "postgres://***@db:5432/app",
                ["Sup3rSecret", "user@corp"],
            ),
            (
                "postgres://u:p@ssw0rd-At-Db@db:5432/app",
                "postgres://***@db:5432/app",
                ["ssw0rd", "p@ssw0rd"],
            ),
            (
                "mongodb+srv://root:At@Last@cluster0.example.net/app?retryWrites=true",
                "mongodb+srv://***@cluster0.example.net/app?***",
                ["At@Last", "root"],
            ),
            (
                # 无 userinfo、只有查询参数：查询串整体折叠
                "jdbc:mysql://db:3306/app?user=root&password=Secr3t!",
                "jdbc:mysql://db:3306/app?***",
                ["Secr3t!", "root"],
            ),
            (
                # 口令里有未编码的 ? / #：userinfo 无法结构化识别 → 整体兜底
                "postgres://svc:OddPw?x@db:5432/app",
                "postgres://[REDACTED]",
                ["OddPw"],
            ),
            (
                "postgres://svc:OddPw#y@db:5432/app",
                "postgres://[REDACTED]",
                ["OddPw"],
            ),
        ]
        for value, expected, secrets in cases:
            masked = cp.mask_credential("db_url", value)
            if expected is not None:
                self.assertEqual(masked, expected)
            self.assertTrue(
                "***" in masked or "[REDACTED]" in masked, f"{masked} 没有任何脱敏标记"
            )
            if "***@" in masked:
                # userinfo 遮掉但主机/库名保留（整体兜底成 [REDACTED] 时不再要求）
                host = urllib.parse.urlparse(
                    value.split(":", 1)[-1] if value.startswith("jdbc:") else value
                ).hostname or ""
                if host:
                    self.assertIn(host.split(".")[0], masked)
            for secret in secrets:
                self.assertNotIn(secret, masked, f"{value} 的 masked 泄漏了 {secret}")

    def test_default_artifact_never_contains_db_secrets(self):
        evidence = self.write(
            "evidence/urls.conf",
            'SPRING_DATASOURCE_URL=postgres://user@corp.com:Sup3rSecret@db.internal:5432/app\n'
            'CACHE_URL=postgres://u:p@ssw0rd-At-Db@cache.internal:5432/cache\n',
        )
        artifact_dir = self.out / "creds"
        artifact = cp.collect_credentials_stage(
            "", artifact_dir=artifact_dir, evidence_dirs=[evidence.parent]
        )
        db_entries = [e for e in artifact["credentials"] if e["type"] == "db_url"]
        self.assertEqual(len(db_entries), 2)
        raw = (artifact_dir / "credentials.json").read_text(encoding="utf-8")
        for secret in ("Sup3rSecret", "ssw0rd-At-Db", "user@corp.com", "p@ssw0rd"):
            self.assertNotIn(secret, raw)
        for entry in db_entries:
            self.assertRegex(entry["masked"], r"^(postgres|mysql|mongodb)://\*\*\*@")
        # masked 本身不得含任何原始凭据子串
        for entry in artifact["credentials"]:
            for secret in ("Sup3rSecret", "ssw0rd-At-Db", "Passw0rd", "hunter2!"):
                self.assertNotIn(secret, entry["masked"])


class TestFindingsContract(ArtifactCase):
    """GET /api/exploration/findings：参数 task=、响应兼容裸数组/items/findings。"""

    def test_findings_items_shapes(self):
        payload = [{"id": 1}]
        self.assertEqual(cp.findings_items(payload), (payload, "$"))
        self.assertEqual(cp.findings_items({"items": payload, "total": 1}), (payload, "$.items"))
        self.assertEqual(cp.findings_items({"findings": payload}), (payload, "$.findings"))
        self.assertEqual(cp.findings_items({"unexpected": 1}), ([], "$"))
        self.assertEqual(cp.findings_items("nope"), ([], "$"))

    def test_request_uses_task_param_and_bare_array(self):
        server = ArtexMockServer(
            findings=[{"id": "f-1", "evidence": "password=hunter2!\n"}]
        )
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                artifact = cp.collect_credentials_stage(
                    "task-9", artifact_dir=self.out / "creds", dry_run=False
                )
            self.assertEqual(server.requests[1]["path"], "/api/exploration/findings?task=task-9&limit=200")
            source = artifact["sources"][0]
            self.assertEqual(source["kind"], "artex-findings")
            self.assertEqual(source["findings"], 1)
            self.assertEqual(source["response_root"], "$")
            self.assertTrue(artifact["credentials"])
            self.assertEqual(artifact["credentials"][0]["type"], "password")
        finally:
            server.close()

    def test_items_shape_is_parsed_too(self):
        server = ArtexMockServer(findings=[{"id": "f-1", "evidence": "password=hunter2!\n"}])
        server.findings_shape = "items"
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                # 模拟"无 task 参数的分页响应"：直接走 fetch + findings_items
                code, body = cp.artex_request(
                    "GET",
                    "/api/exploration/findings?limit=200",
                    base_url=server.base_url,
                    token="mock-jwt-token",
                )
            self.assertEqual(code, 200)
            items, root = cp.findings_items(body)
            self.assertEqual(root, "$.items")
            self.assertEqual(len(items), 1)
        finally:
            server.close()

    def test_zero_findings_warns_instead_of_silence(self):
        server = ArtexMockServer(findings=[])
        try:
            with self.artex_env(
                f"ARTEX_BASE_URL={server.base_url}\nARTEX_USERNAME=clue\nARTEX_PASSWORD=mock-password\n"
            ):
                artifact = cp.collect_credentials_stage(
                    "task-77", artifact_dir=self.out / "creds", dry_run=False
                )
            self.assertEqual(artifact["sources"][0]["findings"], 0)
            self.assertTrue(
                any("0 条" in warning for warning in artifact["warnings"]),
                artifact["warnings"],
            )
            self.assertTrue(artifact["ok"])
        finally:
            server.close()


class NucleiRunner(TempCase):
    """跑 nuclei 并汇总 (template_id, 目标端口) 命中集合。"""

    def run_nuclei(self, template: Path, targets: List[str], tag: str) -> set:
        targets_file = self.write(f"nuclei/{tag}-targets.txt", "\n".join(targets) + "\n")
        out_file = self.tmp / f"nuclei/{tag}.jsonl"
        rc, stdout, stderr = cp.run_cmd(
            [
                "nuclei",
                "-l",
                str(targets_file),
                "-t",
                str(template),
                "-j",
                "-o",
                str(out_file),
                "-silent",
                "-nc",
                "-duc",
                "-ni",
                "-timeout",
                "5",
                "-retries",
                "0",
            ],
            timeout=120,
        )
        self.assertEqual(rc, 0, (stdout or "") + (stderr or ""))
        hits = set()
        if out_file.exists():
            for line in out_file.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                matched = record.get("matched-at") or record.get("url") or ""
                hits.add((record.get("template-id"), urllib.parse.urlparse(matched).port))
        return hits


class TestDualTemplateRegression(NucleiRunner):
    """6a 回归：有指纹无版本号时，宽指纹模板必须命中；窄版本模板才做区间过滤。"""

    CACTI = {
        "clue": "CVE-2022-46169 Cacti 命令注入",
        "product": "Cacti",
        "affected_versions": ["1.2.17-1.2.23"],
        "fingerprint_hints": ["/index.php 标题含 Cacti"],
        "references": ["https://example.test/cacti"],
    }

    def _start_servers(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        bodies = {
            "nover": "<html><title>Login | Cacti</title><body>Login | Cacti</body></html>",
            "inrange": "<html><title>Cacti</title>Cacti Version 1.2.20</html>",
            "outrange": "<html><title>Cacti</title>Cacti Version 3.0.0</html>",
        }
        def make_handler(payload: bytes):
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

                def log_message(self, *args):
                    pass

            return Handler

        servers = {}
        for name, body in bodies.items():
            server = HTTPServer(("127.0.0.1", 0), make_handler(body.encode("utf-8")))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            servers[name] = (server, thread, server.server_address[1])
        return servers

    @unittest.skipUnless(shutil.which("nuclei"), "nuclei 未安装")
    def test_fingerprint_hits_without_version_affect_filters_range(self):
        fp_id, fp_text = cp.generate_nuclei_template(self.CACTI)
        aff_id, aff_text = cp.generate_affected_template(self.CACTI)
        self.assertNotIn("compare_versions", fp_text)
        self.assertIn("compare_versions(version, '>= 1.2.17', '<= 1.2.23')", aff_text)
        fp_template = self.write("tmpl/fp.yaml", fp_text)
        aff_template = self.write("tmpl/aff.yaml", aff_text)

        servers = self._start_servers()
        try:
            targets = [f"http://127.0.0.1:{servers[name][2]}" for name in ("nover", "inrange", "outrange")]
            ports = {name: servers[name][2] for name in servers}
            fp_hits = self.run_nuclei(fp_template, targets, "fp")
            aff_hits = self.run_nuclei(aff_template, targets, "aff")
        finally:
            for server, thread, _ in servers.values():
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

        self.assertEqual(
            fp_hits,
            {(fp_id, ports["nover"]), (fp_id, ports["inrange"]), (fp_id, ports["outrange"])},
            "宽指纹模板必须在无版本号目标上命中",
        )
        self.assertEqual(aff_hits, {(aff_id, ports["inrange"])}, "窄版本模板只应命中区间内的版本")

    @unittest.skipUnless(shutil.which("nuclei"), "nuclei 未安装")
    def test_verify_marks_version_checked_only_for_affected_template(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        payload = b"<html><title>Cacti</title>Cacti Version 1.2.20</html>"

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            templates_dir = self.out / "nuclei"
            templates_dir.mkdir(parents=True, exist_ok=True)
            fp_id, fp_text = cp.generate_nuclei_template(self.CACTI)
            aff_id, aff_text = cp.generate_affected_template(self.CACTI)
            (templates_dir / f"{fp_id}.yaml").write_text(fp_text, encoding="utf-8")
            (templates_dir / f"{aff_id}.yaml").write_text(aff_text, encoding="utf-8")
            targets = self.write("targets.txt", f"http://127.0.0.1:{port}\n")
            code = self.run_main(
                [
                    "verify",
                    "--out-dir",
                    str(self.out),
                    "--targets",
                    str(targets),
                    "--templates",
                    str(templates_dir),
                    "--limit",
                    "1",
                    "--timeout",
                    "120",
                ]
            )
            self.assertEqual(code, 0, self.last_stderr)
            artifact = json.loads((self.out / "verify" / "affected.json").read_text(encoding="utf-8"))
            self.assertEqual(artifact["template_audit"]["counts"]["allowed"], 2)
            target = artifact["targets"][0]
            self.assertTrue(target["version_checked"])
            by_id = {match["template_id"]: match for match in target["matches"]}
            self.assertFalse(by_id[fp_id]["version_checked"])
            self.assertTrue(by_id[aff_id]["version_checked"])
            self.assertIn("affected", artifact["verdict_note"])
            self.assertIn("version_checked", artifact["verdict_note"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


class TestLateralDnsGuard(TempCase):
    """--fire 前先解析域名，解析结果落在保留/链路本地段也拒绝。"""

    def test_resolve_literal_ip_needs_no_dns(self):
        self.assertEqual(cp.resolve_host_addresses("127.0.0.1", 22), (["127.0.0.1"], None))
        self.assertEqual(cp.resolve_host_addresses("::1", 22), (["::1"], None))

    def test_blocked_addresses(self):
        self.assertEqual(
            cp.blocked_addresses(["127.0.0.1", "169.254.169.254", "fe80::1", "8.8.8.8"]),
            [
                {"address": "169.254.169.254", "reason": "link-local"},
                {"address": "fe80::1", "reason": "link-local"},
            ],
        )

    def test_fire_refuses_hostname_resolving_to_link_local(self):
        import socket

        real = socket.getaddrinfo

        def fake(host, port, *args, **kwargs):
            if host == "svc.invalid":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
            return real(host, port, *args, **kwargs)

        with mock.patch.object(cp.socket, "getaddrinfo", side_effect=fake):
            artifact = cp.lateral_movement_stage(
                "",
                artifact_dir=self.out / "lateral",
                credentials=[],
                hosts=["svc.invalid"],
                allow=["*.invalid"],
                ports=[22],
                dry_run=False,
                timeout=1.0,
            )
        self.assertEqual(artifact["probes"], [])
        self.assertEqual(len(artifact["skipped"]), 1)
        self.assertEqual(artifact["skipped"][0]["reason"], "resolves-to-link-local")
        self.assertEqual(artifact["skipped"][0]["addresses"], ["169.254.169.254"])
        self.assertFalse(artifact["ok"])
        self.assertEqual(artifact["_exit_code"], 1)

    def test_fire_connects_to_resolved_address(self):
        import socket
        import threading

        received = []
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve():
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"SSH-2.0-OpenSSH_resolved\r\n")
                conn.settimeout(2.0)
                try:
                    received.append(conn.recv(64))
                except OSError:
                    received.append(b"")

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        real = socket.getaddrinfo

        def fake(host, wanted_port, *args, **kwargs):
            if host == "svc.invalid":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", wanted_port))]
            return real(host, wanted_port, *args, **kwargs)

        try:
            with mock.patch.object(cp.socket, "getaddrinfo", side_effect=fake):
                artifact = cp.lateral_movement_stage(
                    "",
                    artifact_dir=self.out / "lateral",
                    credentials=[],
                    hosts=["svc.invalid"],
                    allow=["svc.invalid"],
                    ports=[port],
                    dry_run=False,
                    timeout=2.0,
                )
            thread.join(timeout=5)
            self.assertTrue(artifact["ok"], artifact)
            probe = artifact["probes"][0]
            self.assertEqual(probe["host"], "svc.invalid")
            self.assertEqual(probe["connect_ip"], "127.0.0.1")
            self.assertIn("OpenSSH_resolved", probe["banner"])
            self.assertEqual([chunk for chunk in received if chunk], [])
        finally:
            server.close()

    def test_dns_failure_is_skipped_not_fatal(self):
        import socket

        def fake(host, port, *args, **kwargs):
            raise socket.gaierror("no such host")

        with mock.patch.object(cp.socket, "getaddrinfo", side_effect=fake):
            artifact = cp.lateral_movement_stage(
                "",
                artifact_dir=self.out / "lateral",
                credentials=[],
                hosts=["nope.invalid"],
                allow=["*.invalid"],
                ports=[22],
                dry_run=False,
                timeout=1.0,
            )
        self.assertEqual(artifact["probes"], [])
        self.assertTrue(artifact["skipped"][0]["reason"].startswith("dns-failed"))


class TestPlaintextFileMode(TempCase):
    """明文凭据文件必须创建即 0600（不依赖写后 chmod）。"""

    def test_created_with_0600_even_without_chmod(self):
        self.write("evidence/a.conf", "password=hunter2!\n")
        old_umask = os.umask(0)
        try:
            with mock.patch("os.chmod", side_effect=OSError("chmod disabled")):
                artifact = cp.collect_credentials_stage(
                    "",
                    artifact_dir=self.out / "creds",
                    evidence_dirs=[self.tmp / "evidence"],
                    include_plaintext=True,
                )
        finally:
            os.umask(old_umask)
        plaintext = Path(artifact["plaintext_path"])
        self.assertTrue(plaintext.exists())
        self.assertEqual(plaintext.stat().st_mode & 0o777, 0o600)
        self.assertIn("hunter2!", plaintext.read_text(encoding="utf-8"))

    def test_not_written_without_flag(self):
        self.write("evidence/a.conf", "password=hunter2!\n")
        artifact = cp.collect_credentials_stage(
            "", artifact_dir=self.out / "creds", evidence_dirs=[self.tmp / "evidence"]
        )
        self.assertFalse((self.out / "creds" / "credentials.plaintext.json").exists())
        self.assertFalse(artifact["summary"]["plaintext_written"])



# ==========================================================================
# 终审返修回归：S-B1 context 跨条目泄漏 / S-B2 userinfo+?password= 并存
# 复现样例直接取终审 evidence-final/03-mask/residual_leaks.py（口令为合成假值）
# ==========================================================================

# 终审复现用的 .env（相邻行都是较长的数据库连接串）
FINAL_LEAK_ENV = """# .env style dump (synthetic; no real secrets)
DATABASE_URL=postgres://app:SuperSecret1@db.internal:5432/app?sslmode=require&application_name=svc
SPRING_DATASOURCE_URL=postgres://app:QueryLeak42@db.internal:5432/app?password=ParamSecret77&sslmode=require
JDBC_URL=jdbc:mysql://admin:JdbcPw11@db.internal:3306/app?user=svc&password=JdbcSecret42
"""

FINAL_LEAK_SECRETS = (
    "SuperSecret1",
    "QueryLeak42",
    "ParamSecret77",
    "JdbcPw11",
    "JdbcSecret42",
)


class TestFinalReviewLeaks(TempCase):
    """终审 S-B1/S-B2：默认 credentials.json 全文不得出现任何明文口令。"""

    def _collect(self, env_text: str):
        self.write("evidence/dump.env", env_text)
        artifact_dir = self.out / "creds"
        artifact = cp.collect_credentials_stage(
            "", artifact_dir=artifact_dir, evidence_dirs=[self.tmp / "evidence"]
        )
        text = (artifact_dir / "credentials.json").read_text(encoding="utf-8")
        return artifact, text

    def test_residual_samples_leave_no_plaintext_in_default_artifact(self):
        artifact, text = self._collect(FINAL_LEAK_ENV)
        for secret in FINAL_LEAK_SECRETS:
            self.assertNotIn(secret, text, f"默认产物泄漏了明文口令 {secret}")
        self.assertEqual(artifact["summary"]["by_type"]["db_url"], 3)
        for entry in artifact["credentials"]:
            if entry["type"] != "db_url":
                continue
            self.assertRegex(entry["masked"], r"^(?:jdbc:[a-z0-9]+|[a-z][a-z0-9+.\-]*)://\*\*\*@")
            self.assertTrue(entry["masked"].endswith("?***"), entry["masked"])
            for secret in FINAL_LEAK_SECRETS:
                self.assertNotIn(secret, entry["masked"])
                self.assertNotIn(secret, entry["context"])
        self.assertFalse((self.out / "creds" / "credentials.plaintext.json").exists())

    def test_userinfo_plus_query_password_is_fully_masked(self):
        value = "postgres://app:QueryLeak42@db.internal:5432/app?password=ParamSecret77&sslmode=require"
        self.assertEqual(
            cp.mask_credential("db_url", value),
            "postgres://***@db.internal:5432/app?***",
        )

    def test_jdbc_userinfo_plus_user_param_is_fully_masked(self):
        value = "jdbc:mysql://admin:JdbcPw11@db.internal:3306/app?user=svc&password=JdbcSecret42"
        self.assertEqual(
            cp.mask_credential("db_url", value),
            "jdbc:mysql://***@db.internal:3306/app?***",
        )

    def test_context_never_carries_neighbour_line_password(self):
        artifact, _ = self._collect(FINAL_LEAK_ENV)
        for entry in artifact["credentials"]:
            context = entry["context"]
            for secret in FINAL_LEAK_SECRETS:
                self.assertNotIn(secret, context)
            # 上下文只应来自同一行：不该同时出现两个赋值键
            keys = [k for k in ("DATABASE_URL", "SPRING_DATASOURCE_URL", "JDBC_URL") if k in context]
            self.assertLessEqual(len(keys), 1, f"context 混入了相邻行: {context}")
            self.assertNotIn("\n", context)

    def test_two_long_urls_on_one_line_do_not_leak_into_each_other(self):
        line = (
            "A=postgres://svc:FirstPass11@db.internal:5432/app?sslmode=require&application_name=svc "
            "B=mysql://admin:SecondPass22@db.internal:3306/app?user=ops&password=ThirdPass33\n"
        )
        artifact, text = self._collect(line)
        for secret in ("FirstPass11", "SecondPass22", "ThirdPass33"):
            self.assertNotIn(secret, text)
        for entry in artifact["credentials"]:
            for secret in ("FirstPass11", "SecondPass22", "ThirdPass33"):
                self.assertNotIn(secret, entry["context"])

    def test_multiline_pem_context_does_not_include_following_lines(self):
        pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEogIBAAKCAQEA0000SyntheticKeyMaterial0000\n"
            "-----END RSA PRIVATE KEY-----\n"
            "DB=postgres://svc:AfterPemPass44@db.internal:5432/app?sslmode=require\n"
        )
        artifact, text = self._collect(pem)
        self.assertNotIn("AfterPemPass44", text)
        self.assertNotIn("MIIEogIBAAKCAQEA0000SyntheticKeyMaterial0000", text)
        key_entry = next(e for e in artifact["credentials"] if e["type"] == "ssh_private_key")
        self.assertNotIn("AfterPemPass44", key_entry["context"])
        self.assertNotIn("BEGIN", key_entry["context"].replace("-----BEGIN", ""))

    def test_context_still_shows_same_line_orientation(self):
        artifact, _ = self._collect("deploy: password=Hunter2Safe!\n")
        entry = artifact["credentials"][0]
        self.assertEqual(entry["type"], "password")
        self.assertIn("deploy", entry["context"])
        self.assertIn("«…»", entry["context"])
        self.assertNotIn("Hunter2Safe!", entry["context"])
        self.assertNotIn("Hunter2Safe!", entry["masked"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
