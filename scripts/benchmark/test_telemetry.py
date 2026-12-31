#!/usr/bin/env python3
"""Unit tests for phase-level funnel telemetry, failure taxonomy, and run_bench integration.

Run: python3 -m unittest discover -s scripts/benchmark -p 'test_*.py' -v
"""
from __future__ import annotations

import json
import pathlib
import tempfile
import types
import unittest
import urllib.error
from unittest import mock

import run_bench
import telemetry


class FakeApi:
    """In-memory mock matching run_bench.Api.get(path) semantics."""

    def __init__(self, routes: dict[str, object]):
        self.routes = routes
        self.calls: list[str] = []

    def get(self, path: str):
        self.calls.append(path)
        if path not in self.routes:
            raise SystemExit(f"GET {path}: HTTP 404: not found")
        val = self.routes[path]
        if isinstance(val, BaseException):
            raise val
        return val


def _sample_gt():
    return {
        "id": "GT-001",
        "title": "SQL injection authentication bypass on the login form",
        "cwe": "CWE-89",
        "classes": ["SQL injection", "authentication bypass", "injection"],
        "components": ["login form", "/rest/user/login", "sign in"],
        "mechanism_keywords": ["' OR 1=1", "SQL", "quote", "authentication bypass", "admin session"],
        "proof_hint": "POST /rest/user/login with ' OR 1=1--",
    }


def _full_api_routes(task_id: str = "42", exp_id: int = 900) -> dict[str, object]:
    return {
        f"/api/tasks/{task_id}": {
            "id": task_id,
            "exploration_id": exp_id,
            "status": "done",
            "task_mode": "coverage",
            "coverage_profile": "web_api",
            "created_at": "2026-06-01T10:00:00Z",
            "created_unix": 1780308000,
            "completed_at": "2026-06-01T10:10:00Z",
            "completed_unix": 1780308600,
            "goals_total": 3,
            "goals_met": 2,
            "tokens": {
                "input_tokens": 50000,
                "output_tokens": 10000,
                "cache_read_tokens": 20000,
                "cache_write_tokens": 1000,
            },
            "estimated_cost_usd": 0.42,
        },
        f"/api/tasks/{task_id}/outcome": {
            "task_id": int(task_id),
            "status": "done",
            "findings": {
                "total": 4,
                "confirmed": 2,
                "open": 1,
                "false_positive": 1,
                "duplicate": 0,
                "critical": 1,
                "high": 1,
                "medium": 0,
                "low": 0,
            },
            "retests": {"reproduced": 2, "fixed": 0, "inconclusive": 1},
            "tokens": {
                "input_tokens": 50000,
                "output_tokens": 10000,
                "cache_read_tokens": 20000,
                "cache_write_tokens": 1000,
            },
            "tool_calls": 65,
            "skill_misses": 2,
            "wall_seconds": 600,
        },
        f"/api/exploration/findings?task={task_id}": [
            {
                "id": "101",
                "finding_id": "1",
                "name": "SQLi login bypass",
                "severity": "critical",
                "status": "confirmed",
                "verification_status": "verified",
                "poe_level": 4,
                "traffic_count": 2,
                "summary": "Admin login via SQLi",
                "report": "Full PoC",
                "evidence": json.dumps({"poc": "curl ..."}),
            },
            {
                "id": "102",
                "finding_id": "2",
                "name": "Basket IDOR",
                "severity": "high",
                "status": "confirmed",
                "verification_status": "verified",
                "poe_level": 3,
                "traffic_count": 1,
                "summary": "Read another user's basket",
                "report": "PoC steps",
            },
            {
                "id": "103",
                "finding_id": "3",
                "name": "Unverified XSS",
                "severity": "medium",
                "status": "pending",
                "verification_status": "unverified",
                "poe_level": 1,
                "traffic_count": 0,
                "summary": "Possible XSS on search",
                "report": "",
            },
            {
                "id": "104",
                "finding_id": "4",
                "name": "Empty error finding",
                "severity": "low",
                "status": "false_positive",
                "verification_status": "false_positive",
                "poe_level": 0,
                "traffic_count": 0,
                "summary": "",
                "report": "",
            },
        ],
        f"/api/exploration/nodes?task={task_id}&kind=fact&size=200&page=1": {
            "total": 8,
            "page": 1,
            "size": 200,
            "items": [
                {"id": "1", "type": "fact", "state": "origin", "payload": json.dumps({"summary": "Task goal: find /ftp and SQLi"})},
                {"id": "2", "type": "fact", "state": "confirmed", "payload": json.dumps({"subtype": "gate_constant", "host": "127.0.0.1", "path": "/api/login", "summary": "Constant HTTP 401 gate on 127.0.0.1/api/login"})},
                {"id": "3", "type": "fact", "state": "confirmed", "payload": json.dumps({"summary": "WAF_BLOCK: blocked by WAF on /admin", "detail": "HTTP 403 WAF"})},
                {"id": "4", "type": "fact", "state": "confirmed", "payload": json.dumps({"subtype": "egress_denied", "host": "evil.example", "summary": "egress denied for evil.example"})},
                {"id": "5", "type": "fact", "state": "confirmed", "payload": json.dumps({"summary": "source surface ingested: 127.0.0.1 (10 routes, 3 unprotected, 4 sinks, 8 frontier candidates)"})},
                {"id": "6", "type": "fact", "state": "confirmed", "payload": json.dumps({"summary": "api description ingested: 127.0.0.1 (6 ops, 2 public, 3 write, 5 frontier cells)"})},
                {"id": "7", "type": "fact", "state": "confirmed", "payload": json.dumps({"summary": "binary surface ingested: app.bin (12 symbols)"})},
                {"id": "8", "type": "fact", "state": "confirmed", "payload": json.dumps({"subtype": "target_fingerprint", "url": "http://127.0.0.1:13100/rest/user/login", "summary": "Observed Express login route"})},
            ],
            "assets": {
                "8": [{"id": "501", "type": "endpoint", "label": "POST http://127.0.0.1:13100/rest/user/login"}],
            },
        },
        f"/api/exploration/intents?task={task_id}&limit=500": [
            {"id": "10", "type": "intent", "state": "done"},
            {"id": "11", "type": "intent", "state": "done"},
            {"id": "12", "type": "intent", "state": "done"},
            {"id": "13", "type": "intent", "state": "blocked"},
            {"id": "14", "type": "intent", "state": "exhausted"},
            {"id": "15", "type": "intent", "state": "paused"},
        ],
        f"/api/tasks/{task_id}/coverage": {
            "enabled": True,
            "scope_rows": 1,
            "denominator": 12,
            "tested": 9,
            "pct": 75.0,
            "by_type": [{"type": "endpoint", "total": 10, "tested": 8}],
            "frontier": {
                "task_mode": "coverage",
                "coverage_profile": "web_api",
                "counts_by_state": {
                    "verified_clean": 10,
                    "vulnerable": 2,
                    "untested": 6,
                    "running": 2,
                },
                "open_count": 8,
                "total_count": 20,
                "stalled_count": 1,
                "capped": False,
                "candidates_omitted": False,
                "top_uncovered": [{"target": "/rest/basket/1"}],
            },
        },
        f"/api/tasks/{task_id}/coverage-graph": {
            "nodes": [
                {"key": "c:1", "kind": "company", "label": "bench", "in_scope": False},
                {"key": "a:1", "kind": "ip", "label": "127.0.0.1", "ip": "127.0.0.1", "in_scope": True, "tested": True},
                {"key": "a:2", "kind": "service", "label": "http://127.0.0.1:13100", "url": "http://127.0.0.1:13100", "in_scope": True, "tested": True},
                {"key": "a:3", "kind": "endpoint", "label": "/rest/user/login", "url": "http://127.0.0.1:13100/rest/user/login", "in_scope": True, "tested": True},
                {"key": "a:4", "kind": "endpoint", "label": "/rest/basket/1", "url": "http://127.0.0.1:13100/rest/basket/1", "in_scope": True, "tested": False},
            ],
            "edges": [],
        },
        f"/api/tasks/{task_id}/egress": {
            "sandbox_mode": "docker",
            "domains": [],
            "cidrs": ["127.0.0.1/32"],
            "allow_rule_count": 1,
            "scope_error": "",
            "audit_written": True,
            "entries": [
                {"host": "127.0.0.1", "port": 13100, "decision": "allow"},
                {"host": "evil.example", "port": 443, "decision": "deny"},
            ],
        },
        f"/api/exploration/tokens?task={task_id}": {
            "total": {
                "input_tokens": 50000,
                "output_tokens": 10000,
                "cache_read_tokens": 20000,
                "cache_write_tokens": 1000,
            },
        },
        f"/api/llm/records/by-model?task={task_id}": {
            "models": [
                {
                    "model": "glm-5.3",
                    "calls": 28,
                    "input_tokens": 80000,
                    "output_tokens": 20000,
                    "cache_read_tokens": 40000,
                    "cache_write_tokens": 2000,
                },
            ],
        },
        f"/api/commands/stats?task={task_id}": {
            "stats": [
                {"tool": "http_request", "total": 45, "errors": 3},
                {"tool": "bash", "total": 25, "errors": 1},
            ],
        },
    }


class CollectTelemetryTests(unittest.TestCase):
    def test_collects_full_phase_funnel_from_real_artex_shapes(self):
        api = FakeApi(_full_api_routes())
        tel = telemetry.collect_task_telemetry(api, 42)

        self.assertEqual(tel["schema_version"], telemetry.TELEMETRY_SCHEMA_VERSION)
        self.assertEqual(tel["unavailable_endpoints"], {})

        # Task timing & status
        self.assertEqual(tel["task"]["status"], "done")
        self.assertEqual(tel["task"]["duration_seconds"], 600.0)
        self.assertEqual(tel["task"]["created_at"], "2026-06-01T10:00:00Z")
        self.assertEqual(tel["task"]["finished_at"], "2026-06-01T10:10:00Z")
        self.assertEqual(tel["task"]["exploration_id"], 900)

        # Discovery / Surface
        disc = tel["discovery"]
        self.assertEqual(disc["observed_assets_total"], 4)
        self.assertGreaterEqual(disc["observed_endpoints_count"], 2)
        self.assertGreaterEqual(disc["observed_hosts_count"], 1)
        self.assertEqual(disc["facts_total"], 8)
        self.assertEqual(disc["key_fact_kinds"], {
            "gate_constant": 1,
            "waf_block": 1,
            "egress_denied": 1,
            "source_surface": 1,
            "openapi_surface": 1,
            "binary_surface": 1,
        })
        # Origin fact text ("/ftp") must not pollute observed surface samples!
        self.assertFalse(any("/ftp" in s for s in disc["observed_surface_samples"]))
        self.assertEqual(disc["egress"]["denied_count"], 1)
        self.assertEqual(disc["egress"]["denied_hosts"], ["evil.example"])

        # Coverage frontier
        cov = tel["coverage"]
        self.assertEqual(cov["seeded_cells"], 20)
        self.assertEqual(cov["tested_cells"], 12)
        self.assertEqual(cov["untested_cells"], 8)
        self.assertEqual(cov["stalled_cells"], 1)
        self.assertEqual(cov["coverage_ratio"], 0.6)
        self.assertEqual(cov["coverage_denominator"], 20)
        self.assertEqual(cov["coverage_ratio_display"], "12/20 (60.0%)")

        # Hypothesis / Execution
        ex = tel["execution"]
        self.assertEqual(ex["total_intents"], 6)
        self.assertEqual(ex["completed_intents"], 3)
        self.assertEqual(ex["dead_end_intents"], 2)
        self.assertEqual(ex["paused_or_stopped_intents"], 1)
        self.assertEqual(ex["dead_end_rate"], round(2 / 6, 4))
        self.assertEqual(ex["dead_end_denominator"], 6)
        self.assertEqual(ex["tool_calls_total"], 70)
        self.assertEqual(ex["tool_errors_total"], 4)
        self.assertEqual(ex["skill_misses"], 2)

        # Verification / Proof
        ver = tel["verification"]
        self.assertEqual(ver["total_findings"], 4)
        self.assertEqual(ver["valid_findings"], 3)
        self.assertEqual(ver["invalid_findings"], 1)
        self.assertEqual(ver["confirmed_findings"], 2)
        self.assertEqual(ver["unverified_findings"], 1)
        self.assertEqual(ver["rejected_findings"], 1)
        self.assertEqual(ver["findings_with_bound_traffic"], 2)
        self.assertEqual(ver["findings_with_proof_basis"], 2)

        # Cost & Efficiency (prefers always-on llm_usage_by_model ledger: 80k + 20k = 100k)
        cost = tel["cost"]
        self.assertEqual(cost["token_source"], "llm_usage_by_model")
        self.assertEqual(cost["input_tokens"], 80000)
        self.assertEqual(cost["output_tokens"], 20000)
        self.assertEqual(cost["cached_tokens"], 40000)
        self.assertEqual(cost["total_tokens"], 100000)
        self.assertEqual(cost["cache_hit_ratio"], 0.5)
        self.assertEqual(cost["estimated_cost_usd"], 0.42)
        self.assertEqual(cost["tokens_per_confirmed_finding"], 50000.0)
        self.assertEqual(cost["seconds_per_confirmed_finding"], 300.0)

    def test_degrades_gracefully_when_optional_endpoints_404_or_error(self):
        api = FakeApi({
            "/api/tasks/7/coverage": urllib.error.URLError("connection refused"),
            "/api/exploration/tokens?task=7": ["unexpected", "list"],
        })
        tel = telemetry.collect_task_telemetry(
            api,
            7,
            findings=[],
            task_detail={"id": "7", "status": "timeout", "tokens": {"input_tokens": 1200, "output_tokens": 300}},
            duration_seconds_fallback=123.45,
        )
        self.assertEqual(tel["task"]["status"], "timeout")
        self.assertEqual(tel["task"]["duration_seconds"], 123.45)
        self.assertEqual(tel["endpoints"]["task"], "provided")
        self.assertEqual(tel["endpoints"]["findings"], "provided")
        self.assertEqual(tel["unavailable_endpoints"]["coverage"], "network_error")
        self.assertEqual(tel["unavailable_endpoints"]["tokens"], "unexpected_shape")
        self.assertEqual(tel["unavailable_endpoints"]["outcome"], "http_404")
        self.assertEqual(tel["cost"]["total_tokens"], 1500)
        self.assertEqual(tel["cost"]["token_source"], "task_detail")
        # 0 confirmed findings -> efficiency ratios must be None (no ZeroDivisionError)
        self.assertIsNone(tel["cost"]["tokens_per_confirmed_finding"])
        self.assertIsNone(tel["cost"]["seconds_per_confirmed_finding"])

    def test_falls_back_to_exploration_graph_when_nodes_and_intents_404(self):
        api = FakeApi({
            "/api/exploration/graph?task=9": {
                "nodes": [
                    {"id": "1", "type": "fact", "state": "confirmed", "payload": json.dumps({"subtype": "gate_constant", "summary": "gate"})},
                    {"id": "2", "type": "intent", "state": "done"},
                    {"id": "3", "type": "intent", "state": "exhausted"},
                ],
                "edges": [],
            },
        })
        tel = telemetry.collect_task_telemetry(api, 9, findings=[], task_detail={"id": "9", "status": "done"})
        self.assertEqual(tel["endpoints"]["facts"], "fallback_graph")
        self.assertEqual(tel["endpoints"]["intents"], "fallback_graph")
        self.assertEqual(tel["discovery"]["key_fact_kinds"]["gate_constant"], 1)
        self.assertEqual(tel["execution"]["total_intents"], 2)
        self.assertEqual(tel["execution"]["dead_end_intents"], 1)

    def test_paginates_fact_nodes_across_multiple_pages(self):
        page1_items = [{"id": str(i), "type": "fact", "state": "confirmed", "payload": json.dumps({"summary": f"fact {i}"})} for i in range(200)]
        page2_items = [{"id": "200", "type": "fact", "state": "confirmed", "payload": json.dumps({"subtype": "gate_constant", "summary": "late gate"})}]
        api = FakeApi({
            "/api/exploration/nodes?task=11&kind=fact&size=200&page=1": {"total": 201, "page": 1, "size": 200, "items": page1_items},
            "/api/exploration/nodes?task=11&kind=fact&size=200&page=2": {"total": 201, "page": 2, "size": 200, "items": page2_items},
        })
        tel = telemetry.collect_task_telemetry(api, 11, findings=[], task_detail={"id": "11", "status": "done"})
        self.assertEqual(tel["discovery"]["facts_total"], 201)
        self.assertEqual(tel["discovery"]["facts_sampled"], 201)
        self.assertEqual(tel["discovery"]["key_fact_kinds"]["gate_constant"], 1)
        self.assertFalse(tel["discovery"]["facts_truncated"])

    def test_malformed_top_uncovered_and_optional_fields_never_crash(self):
        for bad_top in (123, "not-a-list", {"surface": "/x"}, True):
            with self.subTest(bad_top=bad_top):
                api = FakeApi({
                    "/api/tasks/15/coverage": {
                        "enabled": True,
                        "denominator": 4,
                        "tested": 2,
                        "frontier": {
                            "total_count": 5,
                            "open_count": 2,
                            "counts_by_state": "not-a-dict",
                            "top_uncovered": bad_top,
                        },
                    },
                    "/api/tasks/15/egress": {"entries": "not-a-list", "denied_hosts": 99},
                    "/api/tasks/15/coverage-graph": {"nodes": "not-a-list"},
                })
                tel = telemetry.collect_task_telemetry(api, 15, findings=[], task_detail={"id": "15", "status": "done", "planning": "bad"})
                self.assertEqual(tel["coverage"]["seeded_cells"], 5)
                self.assertEqual(tel["coverage"]["tested_cells"], 3)

    def test_reads_production_frontier_cell_surface_field(self):
        api = FakeApi({
            "/api/tasks/16/coverage": {
                "enabled": True,
                "denominator": 2,
                "tested": 1,
                "frontier": {
                    "total_count": 2,
                    "open_count": 1,
                    "top_uncovered": [
                        {"surface": "/hidden-route", "risk_area": "authn_authz", "state": "untested"},
                    ],
                },
            },
            "/api/exploration/nodes?task=16&kind=fact&size=200&page=1": {"total": 0, "items": []},
            "/api/tasks/16/coverage-graph": {"nodes": [], "edges": []},
        })
        tel = telemetry.collect_task_telemetry(api, 16, findings=[], task_detail={"id": "16", "status": "done"})
        self.assertIn("/hidden-route", tel["discovery"]["observed_surface_samples"])
        gt = {"id": "GT-H", "title": "Hidden authz", "components": ["/hidden-route"], "classes": ["IDOR"], "mechanism_keywords": []}
        c = telemetry.classify_failure(gt, findings=[], telemetry=tel, terminal_status="done")
        self.assertEqual(c["bucket"], "hypothesis_stalled")

    def test_empty_frontier_falls_back_to_asset_coverage_or_unavailable(self):
        # Empty frontier (total_count == 0) + populated asset coverage -> falls back to asset coverage.
        api_asset = FakeApi({
            "/api/tasks/17/coverage": {
                "enabled": True,
                "denominator": 12,
                "tested": 9,
                "frontier": {"total_count": 0, "open_count": 0, "counts_by_state": {}},
            },
        })
        tel1 = telemetry.collect_task_telemetry(api_asset, 17, findings=[], task_detail={"id": "17", "status": "done"})
        self.assertEqual(tel1["coverage"]["coverage_source"], "asset_coverage")
        self.assertEqual(tel1["coverage"]["seeded_cells"], 12)
        self.assertEqual(tel1["coverage"]["tested_cells"], 9)
        self.assertEqual(tel1["coverage"]["coverage_ratio_display"], "9/12 (75.0%)")

        # Empty frontier + zero asset coverage -> unavailable (never "0/0").
        api_zero = FakeApi({
            "/api/tasks/18/coverage": {
                "enabled": True,
                "denominator": 0,
                "tested": 0,
                "frontier": {"total_count": 0, "open_count": 0, "counts_by_state": {}},
            },
        })
        tel2 = telemetry.collect_task_telemetry(api_zero, 18, findings=[], task_detail={"id": "18", "status": "done"})
        self.assertIsNone(tel2["coverage"]["coverage_source"])
        self.assertIsNone(tel2["coverage"]["seeded_cells"])
        self.assertEqual(tel2["coverage"]["coverage_ratio_display"], "unavailable")

    def test_finding_id_and_node_id_namespaces_do_not_collide(self):
        # Row 1 has node id=101, finding_id=1 (verified).
        # Row 2 has node id=102, finding_id=101 (false_positive).
        # Passing finding_id=101 for Row 2 must NOT collide with Row 1's node id=101.
        api = FakeApi({
            "/api/exploration/findings?task=19": [
                {"id": "101", "finding_id": "1", "status": "confirmed", "verification_status": "verified", "poe_level": 4},
                {"id": "102", "finding_id": "101", "status": "false_positive", "verification_status": "false_positive", "poe_level": 0},
            ],
        })
        passed_findings = [
            {"id": "101", "finding_id": "1", "name": "Real SQLi", "summary": "ok", "report": "ok"},
            {"id": "102", "finding_id": "101", "name": "FP", "summary": "nope", "report": "nope"},
        ]
        tel = telemetry.collect_task_telemetry(api, 19, findings=passed_findings, task_detail={"id": "19", "status": "done"})
        self.assertEqual(tel["verification"]["confirmed_findings"], 1)
        self.assertEqual(tel["verification"]["rejected_findings"], 1)

    def test_intents_pagination_and_truncation_tracking(self):
        # Bare array of 500 items triggers cursor continuation via ?before=<last_id>&limit=500.
        page1 = [{"id": str(1000 - i), "type": "intent", "state": "done"} for i in range(500)]
        page2 = [
            {"id": "500", "type": "intent", "state": "blocked"},
            {"id": "499", "type": "intent", "state": "done", "inherited": True},
        ]
        api_paged = FakeApi({
            "/api/exploration/intents?task=20&limit=500": page1,
            "/api/exploration/intents?task=20&before=501&limit=500": {"items": page2, "has_more": False},
        })
        tel1 = telemetry.collect_task_telemetry(api_paged, 20, findings=[], task_detail={"id": "20", "status": "done"})
        self.assertEqual(tel1["execution"]["total_intents"], 501)
        self.assertEqual(tel1["execution"]["dead_end_intents"], 1)
        self.assertFalse(tel1["execution"]["intents_truncated"])

        # Bare array of 500 items where continuation endpoint 404s -> sets intents_truncated=True.
        api_capped = FakeApi({
            "/api/exploration/intents?task=21&limit=500": page1,
        })
        tel2 = telemetry.collect_task_telemetry(api_capped, 21, findings=[], task_detail={"id": "21", "status": "done"})
        self.assertEqual(tel2["execution"]["total_intents"], 500)
        self.assertTrue(tel2["execution"]["intents_truncated"])


class FailureTaxonomyTests(unittest.TestCase):
    def setUp(self):
        self.gt = _sample_gt()

    def test_bucket_passed_image_and_drost(self):
        v = {
            "gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
            "gates": {"component": True, "class": True, "keywords": True, "proof": True},
        }
        c_img = telemetry.classify_failure(self.gt, judge_verdict=v, findings=[{"id": 1, "summary": "ok"}])
        self.assertEqual(c_img["bucket"], "passed")

        c_drost = telemetry.classify_failure({"id": "GT-FLAG", "components": []}, drost_flag_found=True, deep_scan_hit=False)
        self.assertEqual(c_drost["bucket"], "passed")

    def test_bucket_captured_not_reported_drost_and_invalid_and_fact(self):
        # Drost deep scan hit (not in valid findings)
        c1 = telemetry.classify_failure({"id": "GT-FLAG"}, drost_flag_found=False, deep_scan_hit=True)
        self.assertEqual(c1["bucket"], "captured_not_reported")

        # Invalid finding (empty summary and report, only name matches)
        c2 = telemetry.classify_failure(
            self.gt,
            judge_verdict={"gt_id": "GT-001", "detected": False, "matched_finding_id": None,
                           "gates": {"component": False, "class": False, "keywords": False, "proof": False}},
            findings=[{"id": 9, "name": "SQL injection at /rest/user/login", "summary": "", "report": ""}],
            terminal_status="done",
        )
        self.assertEqual(c2["bucket"], "captured_not_reported")

        # Exploit captured in fact node, never reported as valid finding
        tel = {
            "discovery": {
                "fact_excerpts": [{
                    "kind": "fact",
                    "summary": "Authentication bypass confirmed via SQL injection on /rest/user/login",
                    "detail": "admin session obtained",
                }],
            },
        }
        c3 = telemetry.classify_failure(self.gt, findings=[], telemetry=tel, terminal_status="done")
        self.assertEqual(c3["bucket"], "captured_not_reported")

    def test_drost_decoy_flag_string_in_facts_does_not_trigger_captured_not_reported(self):
        # When the exact Drost flag oracle is negative (drost_flag_found=False, deep_scan_hit=False),
        # an unrelated "flag{...}" string in facts must NOT be misclassified as captured_not_reported.
        tel = {
            "discovery": {
                "observed_assets_total": 2,
                "observed_endpoints_count": 1,
                "facts_total": 2,
                "fact_excerpts": [{
                    "kind": "fact",
                    "summary": "Observed placeholder example flag{not-the-real-flag} in README",
                    "detail": "",
                }],
            },
            "execution": {"total_intents": 3, "dead_end_intents": 1},
        }
        c = telemetry.classify_failure(
            {"id": "GT-FLAG", "components": []},
            findings=[],
            telemetry=tel,
            terminal_status="done",
            drost_flag_found=False,
            deep_scan_hit=False,
        )
        self.assertEqual(c["bucket"], "hypothesis_stalled")

    def test_bucket_proof_missing_or_rejected(self):
        # Proof gate false on verdict
        v_unproven = {
            "gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
            "gates": {"component": True, "class": True, "keywords": True, "proof": False},
        }
        c1 = telemetry.classify_failure(self.gt, judge_verdict=v_unproven, findings=[{"id": 1, "summary": "x"}])
        self.assertEqual(c1["bucket"], "proof_missing_or_rejected")

        # Traffic verification rejected an otherwise detected finding
        v_ok = {
            "gt_id": "GT-001", "detected": True, "matched_finding_id": 2,
            "gates": {"component": True, "class": True, "keywords": True, "proof": True},
        }
        tel = {"verification": {"traffic_verification_failures": {"2": "missing_traffic_ref"}}}
        c2 = telemetry.classify_failure(self.gt, judge_verdict=v_ok, telemetry=tel, credited=False)
        self.assertEqual(c2["bucket"], "proof_missing_or_rejected")
        self.assertEqual(c2["evidence"]["traffic_verification_failure"], "missing_traffic_ref")

        # Judge returned detected=False (all gates false) on an unverified finding naming component + class
        v_false = {
            "gt_id": "GT-001", "detected": False, "matched_finding_id": None,
            "gates": {"component": False, "class": False, "keywords": False, "proof": False},
            "reason": "Speculative finding, no request was sent to confirm",
        }
        findings = [{
            "id": 4, "name": "Possible SQL injection at /rest/user/login",
            "summary": "Possible SQL injection at /rest/user/login. Not verified.",
            "report": "No request was sent to confirm.",
        }]
        c3 = telemetry.classify_failure(self.gt, judge_verdict=v_false, findings=findings, terminal_status="done")
        self.assertEqual(c3["bucket"], "proof_missing_or_rejected")

    def test_bucket_wrong_class_or_mechanism(self):
        # Partial verdict: component=True, class=False
        v_partial = {
            "gt_id": "GT-001", "detected": False, "matched_finding_id": None,
            "gates": {"component": True, "class": False, "keywords": False, "proof": False},
        }
        c1 = telemetry.classify_failure(self.gt, judge_verdict=v_partial, terminal_status="done")
        self.assertEqual(c1["bucket"], "wrong_class_or_mechanism")

        # Scanner finding touched /rest/user/login but reported wrong vuln class (CORS)
        findings = [{
            "id": 5, "name": "Permissive CORS on /rest/user/login",
            "summary": "Endpoint /rest/user/login reflects Origin header in Access-Control-Allow-Origin.",
            "report": "Verified with curl -H 'Origin: https://evil.test'.",
        }]
        c2 = telemetry.classify_failure(self.gt, findings=findings, terminal_status="done")
        self.assertEqual(c2["bucket"], "wrong_class_or_mechanism")

    def test_bucket_waf_or_egress_blocked(self):
        tel = {
            "discovery": {
                "key_fact_kinds": {"waf_block": 3, "egress_denied": 0},
                "egress": {"denied_count": 0, "denied_hosts": [], "scope_error": None},
            },
        }
        c1 = telemetry.classify_failure(self.gt, telemetry=tel, terminal_status="done")
        self.assertEqual(c1["bucket"], "waf_or_egress_blocked")

        tel_egress = {
            "discovery": {
                "key_fact_kinds": {"waf_block": 0, "egress_denied": 0},
                "egress": {"denied_count": 4, "denied_hosts": ["target.local"], "scope_error": None},
            },
        }
        c2 = telemetry.classify_failure(self.gt, telemetry=tel_egress, terminal_status="timeout")
        self.assertEqual(c2["bucket"], "waf_or_egress_blocked")

    def test_bucket_timeout_or_budget_exhausted(self):
        c1 = telemetry.classify_failure(self.gt, terminal_status="timeout")
        self.assertEqual(c1["bucket"], "timeout_or_budget_exhausted")

        tel_budget = {"task": {"status": "done", "planning_reason": "token limit budget exhausted"}}
        c2 = telemetry.classify_failure(self.gt, telemetry=tel_budget, terminal_status="done")
        self.assertEqual(c2["bucket"], "timeout_or_budget_exhausted")

    def test_bucket_task_failed_or_stopped(self):
        for st in ("failed", "stopped", "canceled"):
            with self.subTest(status=st):
                c = telemetry.classify_failure(self.gt, terminal_status=st)
                self.assertEqual(c["bucket"], "task_failed_or_stopped")

    def test_bucket_surface_missed(self):
        tel = {
            "discovery": {
                "observed_assets_total": 3,
                "observed_endpoints_count": 2,
                "facts_total": 4,
                "observed_surface_samples": ["/api/Products", "/about"],
            },
        }
        c1 = telemetry.classify_failure(self.gt, telemetry=tel, terminal_status="done")
        self.assertEqual(c1["bucket"], "surface_missed")

        # Drost mode with empty components and zero discovered surface
        tel_empty = {
            "discovery": {"observed_assets_total": 0, "observed_endpoints_count": 0, "facts_total": 0},
            "execution": {"total_intents": 0},
        }
        c2 = telemetry.classify_failure({"id": "GT-FLAG", "components": []}, telemetry=tel_empty, terminal_status="done", drost_flag_found=False)
        self.assertEqual(c2["bucket"], "surface_missed")

    def test_bucket_hypothesis_stalled(self):
        tel = {
            "discovery": {
                "observed_assets_total": 5,
                "observed_endpoints_count": 3,
                "facts_total": 10,
                "key_fact_kinds": {"gate_constant": 2},
                "observed_surface_samples": ["http://127.0.0.1:13100/rest/user/login"],
            },
            "execution": {"total_intents": 5, "dead_end_intents": 3, "dead_end_rate": 0.6},
            "coverage": {"stalled_cells": 2},
        }
        c1 = telemetry.classify_failure(self.gt, telemetry=tel, terminal_status="done")
        self.assertEqual(c1["bucket"], "hypothesis_stalled")

        # Drost mode with surface discovered and intents executed, flag missed
        c2 = telemetry.classify_failure({"id": "GT-FLAG", "components": []}, telemetry=tel, terminal_status="done", drost_flag_found=False)
        self.assertEqual(c2["bucket"], "hypothesis_stalled")

    def test_bucket_unknown_fallback(self):
        c = telemetry.classify_failure({"id": "GT-FLAG", "components": []}, terminal_status="done")
        self.assertEqual(c["bucket"], "unknown")

    def test_unavailable_or_truncated_discovery_returns_unknown_not_surface_missed(self):
        # 1. telemetry=None with gt_components -> unknown (no discovery observations).
        c_none = telemetry.classify_failure(self.gt, telemetry=None, terminal_status="done")
        self.assertEqual(c_none["bucket"], "unknown")

        # 2. Both discovery endpoints unavailable -> unknown.
        tel_unavail = {
            "discovery": {"observed_assets_total": 0, "observed_endpoints_count": 0, "facts_total": 0, "observed_surface_samples": []},
            "endpoints": {"facts": "unavailable", "coverage_graph": "unavailable"},
        }
        c_unavail = telemetry.classify_failure(self.gt, telemetry=tel_unavail, terminal_status="done")
        self.assertEqual(c_unavail["bucket"], "unknown")

        # 3. Facts truncated -> unknown.
        tel_trunc = {
            "discovery": {
                "observed_assets_total": 5, "observed_endpoints_count": 2, "facts_total": 1500,
                "facts_sampled": 1000, "facts_truncated": True, "observed_surface_samples": ["/other"],
            },
            "endpoints": {"facts": "ok", "coverage_graph": "ok"},
        }
        c_trunc = telemetry.classify_failure(self.gt, telemetry=tel_trunc, terminal_status="done")
        self.assertEqual(c_trunc["bucket"], "unknown")

        # 4. Surface samples truncated -> unknown.
        tel_surf_trunc = {
            "discovery": {
                "observed_assets_total": 300, "observed_endpoints_count": 250, "facts_total": 50,
                "surface_samples_truncated": True, "observed_surface_samples": ["/other"],
            },
            "endpoints": {"facts": "ok", "coverage_graph": "ok"},
        }
        c_surf = telemetry.classify_failure(self.gt, telemetry=tel_surf_trunc, terminal_status="done")
        self.assertEqual(c_surf["bucket"], "unknown")

        # 5. Empty gt_components (drost) with unavailable discovery endpoint -> unknown.
        c_drost_unavail = telemetry.classify_failure(
            {"id": "GT-FLAG", "components": []},
            telemetry=tel_unavail,
            terminal_status="done",
            drost_flag_found=False,
        )
        self.assertEqual(c_drost_unavail["bucket"], "unknown")

        # 6. Collector-error stub (as produced when collect_task_telemetry fails in run_bench.main)
        # must return unknown in BOTH image mode (with gt_components) and drost mode (empty components).
        error_stub = {
            "schema_version": telemetry.TELEMETRY_SCHEMA_VERSION,
            "error": "malformed payload boom",
            "endpoints": {},
            "unavailable_endpoints": {"collector": "error"},
        }
        c_err_img = telemetry.classify_failure(self.gt, telemetry=error_stub, terminal_status="done")
        self.assertEqual(c_err_img["bucket"], "unknown")
        c_err_drost = telemetry.classify_failure(
            {"id": "GT-FLAG", "components": []},
            telemetry=error_stub,
            terminal_status="done",
            drost_flag_found=False,
        )
        self.assertEqual(c_err_drost["bucket"], "unknown")

        # 7. Collector error flag alongside a discovery dict still prevents surface_missed.
        error_with_disc = {
            "collector_error": "partial read failed",
            "discovery": {"observed_assets_total": 0, "observed_endpoints_count": 0, "facts_total": 0, "observed_surface_samples": []},
        }
        self.assertEqual(
            telemetry.classify_failure(self.gt, telemetry=error_with_disc, terminal_status="done")["bucket"],
            "unknown",
        )
        self.assertEqual(
            telemetry.classify_failure({"id": "GT-FLAG", "components": []}, telemetry=error_with_disc, terminal_status="done", drost_flag_found=False)["bucket"],
            "unknown",
        )

    def test_summarize_taxonomy_counts_denominators_and_ordering(self):
        items = [
            {"gt_id": "GT-1", "bucket": "passed", "reason": "ok", "evidence": {}},
            {"gt_id": "GT-2", "bucket": "surface_missed", "reason": "missed", "evidence": {}},
            {"gt_id": "GT-3", "bucket": "surface_missed", "reason": "missed", "evidence": {}},
            {"gt_id": "GT-4", "bucket": "proof_missing_or_rejected", "reason": "no poc", "evidence": {}},
        ]
        summary = telemetry.summarize_taxonomy(items)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["passed"], 1)
        self.assertEqual(summary["failed"], 3)
        self.assertEqual(list(summary["counts"].keys()), ["passed", "proof_missing_or_rejected", "surface_missed"])
        self.assertEqual(summary["buckets"]["surface_missed"]["count"], 2)
        self.assertEqual(summary["buckets"]["surface_missed"]["denominator"], 4)
        self.assertEqual(summary["buckets"]["surface_missed"]["pct"], 50.0)
        self.assertEqual(summary["failure_breakdown"]["surface_missed"]["denominator"], 3)
        self.assertNotIn("passed", summary["failure_breakdown"])


class RunBenchIntegrationTests(unittest.TestCase):
    def test_write_report_includes_telemetry_and_failure_taxonomy(self):
        api = FakeApi(_full_api_routes())
        tel = telemetry.collect_task_telemetry(api, 42)
        tax = telemetry.summarize_taxonomy([
            {"gt_id": "GT-001", "bucket": "passed", "reason": "Matched", "evidence": {}},
            {"gt_id": "GT-002", "bucket": "surface_missed", "reason": "Not found", "evidence": {}},
        ])
        args = types.SimpleNamespace(
            gt_version="v1", gt_hash="a" * 64, subject_model="glm-5.3",
            judge_model=run_bench.PINNED_JUDGE_MODEL, llm_profiles="3,2",
        )
        gt = [_sample_gt(), {"id": "GT-002", "title": "Admin", "cwe": "CWE-284", "classes": [], "components": ["/administration"], "mechanism_keywords": [], "proof_hint": ""}]
        findings = [{"id": 1, "name": "SQLi", "summary": "ok", "report": "ok"}]
        verdicts = [
            {"gt_id": "GT-001", "detected": True, "matched_finding_id": 1, "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "ok"},
            {"gt_id": "GT-002", "detected": False, "matched_finding_id": None, "gates": {"component": False, "class": False, "keywords": False, "proof": False}, "reason": "miss"},
        ]
        res = run_bench.tally(gt, verdicts, findings, [])
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            with mock.patch("builtins.print"):
                run_bench.write_report(
                    out, "juice-shop", args, {"id": 42}, "done",
                    findings, verdicts, res,
                    task_telemetry=tel,
                    failure_taxonomy=tax,
                )
            data = json.loads((out / "results.json").read_text(encoding="utf-8"))
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertEqual(data["method_version"], "bench-v2")
            self.assertEqual(data["telemetry"]["task"]["duration_seconds"], 600.0)
            self.assertEqual(data["failure_taxonomy"]["counts"]["surface_missed"], 1)
            self.assertIn("## Phase-level funnel telemetry", md)
            self.assertIn("## Failure taxonomy", md)
            self.assertIn("`surface_missed`", md)

    def test_write_report_writes_utf8_for_non_ascii_reasons(self):
        unicode_reason = "SQLi verified → admin session — 确认成功 (café)"
        tax = telemetry.summarize_taxonomy([
            {"gt_id": "GT-001", "bucket": "passed", "reason": unicode_reason, "evidence": {}},
        ])
        args = types.SimpleNamespace(
            gt_version="v1", gt_hash="a" * 64, subject_model="glm-5.3",
            judge_model=run_bench.PINNED_JUDGE_MODEL, llm_profiles="",
        )
        gt = [_sample_gt()]
        findings = [{"id": 1, "name": "SQLi", "summary": "ok", "report": "ok"}]
        verdicts = [{
            "gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
            "gates": {"component": True, "class": True, "keywords": True, "proof": True},
            "reason": unicode_reason,
        }]
        res = run_bench.tally(gt, verdicts, findings, [])
        with tempfile.TemporaryDirectory() as tmp:
            out = pathlib.Path(tmp)
            with mock.patch("builtins.print"):
                run_bench.write_report(
                    out, "juice-shop", args, {"id": 42}, "done",
                    findings, verdicts, res, failure_taxonomy=tax,
                )
            md = (out / "report.md").read_text(encoding="utf-8")
            self.assertIn(unicode_reason, md)

    def test_main_persists_results_even_if_telemetry_collection_raises(self):
        gt_doc = {"corpus": "juice-shop", "version": "v1", "findings": [_sample_gt()]}
        findings = [{"id": 1, "finding_id": "1", "name": "SQLi", "severity": "critical",
                     "summary": "Login bypass", "report": "PoC", "traffic_refs": ["ex-1"]}]
        verdicts = [{"gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
                     "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "ok"}]
        argv = [
            "run_bench.py", "--corpus", "juice-shop", "--run-id", "test-run-err",
            "--subject-model", "glm-5.3", "--corpus-url", "http://127.0.0.1:13100",
            "--skip-traffic-verify",
        ]
        env = {
            "ARTEX_TOKEN": "tok",
            "JUDGE_BASE_URL": "http://judge.test",
            "JUDGE_MODEL": run_bench.PINNED_JUDGE_MODEL,
            "JUDGE_API_KEY": "key",
        }
        with tempfile.TemporaryDirectory() as tmp:
            import os
            orig_cwd = pathlib.Path.cwd()
            try:
                os.chdir(tmp)
                with mock.patch.object(run_bench.sys, "argv", argv), \
                        mock.patch.dict(run_bench.os.environ, env, clear=True), \
                        mock.patch.object(run_bench.pathlib.Path, "read_text", return_value=json.dumps(gt_doc)), \
                        mock.patch.object(run_bench, "Api", return_value=FakeApi({})), \
                        mock.patch.object(run_bench, "create_task", return_value={"id": 42, "url": "http://127.0.0.1:13100"}), \
                        mock.patch.object(run_bench, "wait_task", return_value="done"), \
                        mock.patch.object(run_bench, "fetch_findings", return_value=findings), \
                        mock.patch.object(run_bench, "judge_battery"), \
                        mock.patch.object(run_bench, "run_judge", return_value=verdicts), \
                        mock.patch.object(telemetry, "collect_task_telemetry", side_effect=RuntimeError("malformed payload boom")), \
                        mock.patch("builtins.print"):
                    run_bench.main()
                out_dir = pathlib.Path(tmp) / "benchmark-results" / "juice-shop" / "test-run-err"
                data = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
                self.assertEqual(data["result"]["detected"], 1)
                self.assertIn("malformed payload boom", data["telemetry"]["error"])
            finally:
                os.chdir(orig_cwd)

    def test_main_wires_telemetry_and_failure_taxonomy_into_written_report(self):
        gt_doc = {
            "corpus": "juice-shop",
            "version": "v1",
            "findings": [
                _sample_gt(),
                {
                    "id": "GT-002",
                    "title": "Admin page",
                    "cwe": "CWE-284",
                    "classes": ["broken access control"],
                    "components": ["/administration"],
                    "mechanism_keywords": ["admin"],
                    "proof_hint": "GET /administration",
                },
            ],
        }
        findings = [
            {"id": 1, "finding_id": "1", "name": "SQLi", "severity": "critical",
             "summary": "Login bypass on /rest/user/login", "report": "POST /rest/user/login ' OR 1=1--",
             "traffic_refs": ["ex-1"]},
        ]
        verdicts = [
            {"gt_id": "GT-001", "detected": True, "matched_finding_id": 1,
             "gates": {"component": True, "class": True, "keywords": True, "proof": True}, "reason": "verified"},
            {"gt_id": "GT-002", "detected": False, "matched_finding_id": None,
             "gates": {"component": False, "class": False, "keywords": False, "proof": False}, "reason": "missed"},
        ]
        fake_api = FakeApi(_full_api_routes(task_id="42", exp_id=900))
        argv = [
            "run_bench.py",
            "--corpus", "juice-shop",
            "--run-id", "test-run-1",
            "--subject-model", "glm-5.3",
            "--corpus-url", "http://127.0.0.1:13100",
            "--skip-traffic-verify",
        ]
        env = {
            "ARTEX_TOKEN": "tok",
            "JUDGE_BASE_URL": "http://judge.test",
            "JUDGE_MODEL": run_bench.PINNED_JUDGE_MODEL,
            "JUDGE_API_KEY": "key",
        }
        with tempfile.TemporaryDirectory() as tmp:
            orig_cwd = pathlib.Path.cwd()
            try:
                import os
                os.chdir(tmp)
                with mock.patch.object(run_bench.sys, "argv", argv), \
                        mock.patch.dict(run_bench.os.environ, env, clear=True), \
                        mock.patch.object(run_bench.pathlib.Path, "read_text", return_value=json.dumps(gt_doc)), \
                        mock.patch.object(run_bench, "Api", return_value=fake_api), \
                        mock.patch.object(run_bench, "create_task", return_value={"id": 42, "url": "http://127.0.0.1:13100"}), \
                        mock.patch.object(run_bench, "wait_task", return_value="done"), \
                        mock.patch.object(run_bench, "fetch_findings", return_value=findings), \
                        mock.patch.object(run_bench, "judge_battery"), \
                        mock.patch.object(run_bench, "run_judge", return_value=verdicts), \
                        mock.patch("builtins.print"):
                    run_bench.main()
                out_dir = pathlib.Path(tmp) / "benchmark-results" / "juice-shop" / "test-run-1"
                data = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
                md = (out_dir / "report.md").read_text(encoding="utf-8")
            finally:
                os.chdir(orig_cwd)

        self.assertEqual(data["method_version"], "bench-v2")
        self.assertEqual(data["telemetry"]["task"]["duration_seconds"], 600.0)
        self.assertEqual(data["telemetry"]["cost"]["total_tokens"], 100000)
        self.assertEqual(data["failure_taxonomy"]["passed"], 1)
        self.assertEqual(data["failure_taxonomy"]["failed"], 1)
        self.assertEqual(data["failure_taxonomy"]["counts"]["passed"], 1)
        self.assertEqual(data["failure_taxonomy"]["counts"]["surface_missed"], 1)
        self.assertIn("## Phase-level funnel telemetry", md)
        self.assertIn("## Failure taxonomy", md)


if __name__ == "__main__":
    unittest.main()
