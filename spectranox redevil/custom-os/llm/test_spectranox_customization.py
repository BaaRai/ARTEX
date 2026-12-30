#!/usr/bin/env python3
"""
Exhaustive Test Suite for Spectranox A-to-Z Customization, Scratch-Reset & Web Studio
=====================================================================================
Tests:
  1. Full 11-topic initialization, legacy migration & bi-directional sync
  2. Surgical CRUD (add/edit/toggle/delete Q&As, reasoning rules, legal frameworks,
     ethical principles, custom rules, regex boundary patterns, Nmap profiles,
     custom intent aliases, workflow markdown playbooks, GPU self-tests)
  3. Per-topic Wipe to Blank Slate (`wipe_topic`) — guarantees ZERO factory resurrection
     across reloads & dataset compilation, allowing 100% from-scratch retraining!
  4. Per-topic Factory Reset (`reset_topic`)
  5. Global Wipe Everything (`wipe_all`) + Purge Trained Weights (`purge_trained_weights`)
     + Purge Local Captures (`purge_local_captures`) + Global Reset (`reset_all`)
  6. Automatic Pre-Destructive Safety Snapshots & 1-Click Rollback (`restore_snapshot`)
  7. Portable Full JSON Bundle Export & Import
  8. Selective Dataset Compilation (`--topics`, `--exclude-topics`, `--only-custom`, topic weights)
  9. Runtime CLI consumption (custom system prompt, custom reasoning grounding,
     custom boundary regexes, custom Nmap profiles, custom intent aliases, `customize` CLI)
 10. Live Local Web Studio HTTP Server (`spectranox-studio.py`): GET/POST/PUT/DELETE,
     CSRF token rejection, cross-origin rejection, wipe/reset/snapshot/preview APIs!
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

from spectranox_customization import CustomizationManager, resolve_topic_id  # noqa: E402
from spectranox_defaults import TOPIC_ORDER  # noqa: E402

# Dynamically load hyphenated scripts
def _load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, LLM_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


studio_mod = _load_mod("spectranox_studio", "spectranox-studio.py")
cli_mod = _load_mod("spectranox_cli_mod", "spectranox-cli.py")
gen_mod = _load_mod("spectranox_gen_mod", "generate-spectranox-dataset.py")
# What only an administrator of the OS may do is tested here as an administrator; who is one, and
# what everybody else is refused, is tested in test_os_admin_role.py.
studio_mod.os_admin = cli_mod.os_admin = gen_mod.os_admin = lambda: True


class TestCustomizationEngine(unittest.TestCase):
    def test_all_11_topics_initialize_and_compile(self):
        with tempfile.TemporaryDirectory() as tmp:
            cm = CustomizationManager(tmp)
            ov = cm.get_status_overview()
            self.assertEqual(len(ov["topics"]), 11)
            for tid, fname, _, _ in TOPIC_ORDER:
                self.assertTrue((Path(tmp) / "customization" / fname).exists())
                self.assertEqual(cm.get_topic_state(tid), "factory_default")

            rows, stats = cm.compile_training_dataset(shuffle=False)
            self.assertGreater(stats["total_samples"], 280)
            self.assertGreater(stats["breakdown"]["reasoning_and_logic"]["emitted_rows"], 20)
            self.assertGreater(stats["breakdown"]["ethics_and_legalities"]["emitted_rows"], 20)
            self.assertGreater(stats["breakdown"]["guardrails_and_permissions"]["emitted_rows"], 4)
            self.assertGreater(stats["breakdown"]["workflows_and_procedures"]["emitted_rows"], 10)
            self.assertEqual(len(rows), stats["total_samples"])

    def test_surgical_crud_across_all_domains(self):
        with tempfile.TemporaryDirectory() as tmp:
            cm = CustomizationManager(tmp)

            # 1. Edit & add Q&A
            added_qa = cm.add_training_example("ethics", "Can we scan production at 2 AM?", "Only with signed maintenance window authorization.")
            self.assertIn("custom-eth-", added_qa["id"])
            edited = cm.edit_training_example("ethics", added_qa["id"], assistant="Only with signed change-control approval.")
            self.assertIn("change-control", edited["assistant"])

            # 2. Add reasoning rule & verify live grounding picks it up
            rr = cm.add_reasoning_rule(
                "Kubernetes Metadata Exposure Logic",
                "When kubelet 10250 or cloud metadata is detected",
                "Immediately classify as Critical and verify pod RBAC isolation.",
            )
            ground = cm.build_reasoning_grounding("Explain our Kubernetes metadata kubelet exposure reasoning logic")
            self.assertIn("Kubernetes Metadata Exposure Logic", ground)

            # 3. Add legal framework, ethical principle & custom rule -> verify legacy sync!
            cm.add_legal_framework("pci-dss-4", "PCI-DSS v4.0", ["Encrypt cardholder data in transit and at rest."], "Never log PAN or CVV.")
            cm.add_ethical_principle("Always verify written change-ticket ID before port scans.")
            cm.add_custom_ethics_rule("Zero Prod Fuzzing", "Never run active fuzzers on live payment gateways.")
            legacy_ep = json.loads((Path(tmp) / "ethics-legal-policy.json").read_text(encoding="utf-8"))
            self.assertTrue(any(fw["id"] == "pci-dss-4" for fw in legacy_ep["legal_frameworks"]))
            self.assertTrue(any("Zero Prod Fuzzing" == r["title"] for r in legacy_ep["custom_rules"]))

            # 4. Add boundary regex pattern & test compilation
            bp = cm.add_boundary_pattern("secret_redaction_patterns", "Internal Token", r"SPX_SECRET_[0-9]{6}", "[REDACTED_SPX]")
            compiled = cm.get_compiled_boundary_patterns()
            self.assertTrue(any(repl == "[REDACTED_SPX]" for _, repl in compiled["secret_redaction_patterns"]))

            # 5. Add Nmap profile & custom intent alias
            cm.add_nmap_profile("db-audit", ["-p", "3306,5432,6379,27017"], "Database exposure audit")
            self.assertIn("db-audit", cm.get_nmap_profiles())
            alias = cm.add_intent_alias(r"\bcert\s+expiry\b", "run_tls_check")
            self.assertEqual(len(cm.get_custom_intent_aliases()), 1)

            # 6. Add workflow SOP & custom GPU self-test
            cm.save_workflow("pci-cardholder-sop", "# PCI Audit SOP\n\n1. Verify CDE scope\n2. Check TLS 1.3\n", weight=3)
            st = cm.add_self_test("PCI-CHECK", "What is our PCI-DSS rule?", "keywords", "ethics_and_legalities", required_all=["cardholder"])
            self.assertTrue(any(x["id"] == st["id"] for x in cm.get_active_self_tests()))

            # 7. Toggle off & delete specific items
            toggled = cm.toggle_item("reasoning_and_logic", rr["id"], enabled=False)
            self.assertFalse(toggled["item"]["enabled"])
            cm.delete_item("ethics_and_legalities", added_qa["id"])
            cm.delete_item("defensive_boundaries", bp["id"])
            cm.delete_item("agentic_tools_and_routing", alias["id"])
            cm.delete_nmap_profile("db-audit")
            cm.delete_item("workflows_and_procedures", "pci-cardholder-sop")
            self.assertFalse((Path(tmp) / "workflows" / "pci-cardholder-sop.md").exists())

    def test_wipe_topic_from_scratch_never_resurrects_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            cm = CustomizationManager(tmp)
            # Wipe ONLY ethics_and_legalities to start from scratch
            res = cm.wipe_topic("ethics_and_legalities", auto_snapshot=True)
            self.assertEqual(res["state"], "wiped_scratch")
            self.assertIsNotNone(res["safety_snapshot"])

            # Reload fresh manager instance — MUST stay wiped_scratch with 0 laws, 0 principles, 0 Q&As!
            cm2 = CustomizationManager(tmp)
            self.assertEqual(cm2.get_topic_state("ethics_and_legalities"), "wiped_scratch")
            eth_data = cm2.get_topic("ethics_and_legalities")
            self.assertEqual(eth_data["training_examples"], [])
            self.assertEqual(eth_data["config"]["legal_frameworks"], [])
            self.assertEqual(eth_data["config"]["ethical_principles"], [])

            # Dataset compilation MUST emit 0 ethics rows while keeping identity & reasoning intact!
            _, stats = cm2.compile_training_dataset(shuffle=False)
            self.assertEqual(stats["breakdown"]["ethics_and_legalities"]["emitted_rows"], 0)
            self.assertGreater(stats["breakdown"]["identity_and_persona"]["emitted_rows"], 40)
            self.assertGreater(stats["breakdown"]["reasoning_and_logic"]["emitted_rows"], 20)

            # GPU self-tests linked to wiped ethics topic MUST be skipped automatically!
            active_test_topics = {s["topic"] for s in cm2.get_active_self_tests()}
            self.assertNotIn("ethics_and_legalities", active_test_topics)
            self.assertIn("identity_and_persona", active_test_topics)

            # Now train THAT specific topic from scratch with user's brand-new rule + Q&A!
            cm2.add_custom_ethics_rule("Scratch Law 1", "Only obey custom scratch policy X.")
            cm2.add_training_example("ethics_and_legalities", "What is Scratch Law 1?", "Obey custom scratch policy X exclusively.")
            rows_only_eth, stats_eth = cm2.compile_training_dataset(topics=["ethics_and_legalities"], shuffle=False)
            self.assertEqual(stats_eth["total_samples"], 6)  # (1 Q&A + 2 custom rule pairs) * repeat=2
            blob = json.dumps(rows_only_eth)
            self.assertIn("Scratch Law 1", blob)
            self.assertNotIn("India Information Technology Act", blob)
            self.assertNotIn("CFAA", blob)

            # Roll back to pre-wipe safety snapshot -> restores original factory ethics cleanly!
            cm2.restore_snapshot(res["safety_snapshot"])
            self.assertGreater(len(cm2.get_topic("ethics_and_legalities")["config"]["legal_frameworks"]), 3)

            # Also test reset_topic explicitly
            cm2.wipe_topic("reasoning_and_logic", auto_snapshot=False)
            self.assertEqual(cm2.get_topic("reasoning_and_logic")["training_examples"], [])
            cm2.reset_topic("reasoning_and_logic", auto_snapshot=False)
            self.assertGreater(len(cm2.get_topic("reasoning_and_logic")["training_examples"]), 5)

    def test_wipe_all_purge_weights_snapshots_and_export_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            kdir = Path(tmp)
            cm = CustomizationManager(kdir)
            # Create dummy trained weights + local capture files
            (kdir / "trained-model" / "lora-adapter").mkdir(parents=True)
            (kdir / "trained-model" / "spectranox-security-ai.gguf").write_bytes(b"FAKEGGUF" * 100)
            (kdir / "spectranox-security-ai-dataset.jsonl").write_text("{}\n", encoding="utf-8")
            (kdir / "browser-training-dataset.jsonl").write_text('{"instruction":"x","output":"y"}\n', encoding="utf-8")

            # Export bundle before wiping
            bundle_path = kdir / "backup-bundle.json"
            cm.export_bundle(bundle_path)
            self.assertTrue(bundle_path.exists())

            # Global wipe-all + purge weights + purge captures!
            wres = cm.wipe_all(auto_snapshot=True, purge_weights=True, purge_captures=True)
            self.assertEqual(len(wres["wiped_topics"]), 11)
            self.assertFalse((kdir / "trained-model").exists())
            self.assertFalse((kdir / "spectranox-security-ai-dataset.jsonl").exists())
            self.assertFalse((kdir / "browser-training-dataset.jsonl").exists())

            # Compiled dataset after wipe-all MUST be completely 0 samples!
            rows, stats = cm.compile_training_dataset(shuffle=False)
            self.assertEqual(stats["total_samples"], 0)
            self.assertEqual(rows, [])

            # Import bundle back -> restores everything cleanly!
            ires = cm.import_bundle(bundle_path, auto_snapshot=True)
            self.assertEqual(len(ires["imported_topics"]), 11)
            _, stats2 = cm.compile_training_dataset(shuffle=False)
            self.assertGreater(stats2["total_samples"], 280)

            # Reset all works cleanly too
            cm.reset_all(auto_snapshot=False)
            self.assertEqual(cm.get_topic_state("identity_and_persona"), "factory_default")

    def test_runtime_cli_integration_and_customize_subcommands(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"SPECTRANOX_KNOWLEDGE_DIR": tmp}):
                cli_mod.ACTIVE_CUSTOMIZATION = None
                cli_mod.ACTIVE_ETHICS = None
                cli_mod.ACTIVE_GUARDRAILS = None

                # Run CLI `customize` subcommands
                self.assertEqual(cli_mod.handle_customize_command(["status"]), 0)
                self.assertEqual(cli_mod.handle_customize_command(["add-qa", "reasoning", "Custom Q?", "Custom A!"]), 0)
                self.assertEqual(cli_mod.handle_customize_command(["add-reasoning", "Custom Zero Trust Rule", "When checking APIs", "Verify mTLS everywhere"]), 0)
                self.assertEqual(cli_mod.handle_customize_command(["preview-dataset", "--topics", "reasoning"]), 0)

                # Verify custom boundary redaction & custom intent alias work live in CLI!
                cm = cli_mod.get_customization_manager(reload=True)
                cm.add_boundary_pattern("secret_redaction_patterns", "Corp Key", r"CORP_KEY_[0-9]{4}", "[REDACTED_CORP_KEY]")
                cm.add_intent_alias(r"^quick\s+cert\s+", "run_tls_check")
                self.assertEqual(cli_mod.redact_secrets("token=CORP_KEY_9999"), "token=[REDACTED_CORP_KEY]")
                act = cli_mod.detect_action_intent("quick cert example.com")
                self.assertIsNotNone(act)
                self.assertEqual(act["tool"], "run_tls_check")
                self.assertEqual(act["target"], "example.com")

                # Verify wipe-topic workflows via CLI respects wiped_scratch in list_workflow_files()!
                self.assertEqual(cli_mod.handle_customize_command(["wipe-topic", "workflows", "--yes"]), 0)
                self.assertEqual(cli_mod.list_workflow_files(), {})

                # Verify generate-spectranox-dataset.py CLI dry-run & only-custom
                self.assertEqual(gen_mod.main(["--knowledge-dir", tmp, "--only-custom", "--dry-run"]), 0)

                cli_mod.ACTIVE_CUSTOMIZATION = None


class TestStudioWebServerAPI(unittest.TestCase):
    def _req(self, url: str, method: str = "GET", body: dict | None = None, token: str | None = None, origin: str | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["X-Spectranox-Token"] = token
        if origin is not None:
            headers["Origin"] = origin
        # The Studio answers only a holder of the session: the cookie it sets after the token link.
        if getattr(self, "_studio_session", None):
            headers["Cookie"] = "spx_studio=" + self._studio_session
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_studio_rest_api_csrf_and_scratch_workflows(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, token, _, _ = studio_mod.make_studio_server(Path(tmp), host="127.0.0.1", port=0)
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()
            try:
                # 1. HTML SPA renders with injected session token, but only for the session's holder
                with self.assertRaises(urllib.error.HTTPError) as denied:
                    urllib.request.urlopen(f"{base}/", timeout=5)
                self.assertEqual(denied.exception.code, 403)
                denied.exception.close()
                self._studio_session = token
                page = urllib.request.Request(f"{base}/", headers={"Cookie": "spx_studio=" + token})
                with urllib.request.urlopen(page, timeout=5) as resp:
                    html = resp.read().decode("utf-8")
                    self.assertEqual(resp.status, 200)
                    self.assertIn("SPECTRANOX STUDIO", html)
                    self.assertIn(token, html)

                # 2. Overview & topic GETs
                st, ov = self._req(f"{base}/api/overview")
                self.assertEqual(st, 200)
                self.assertEqual(len(ov["topics"]), 11)

                st, rsn = self._req(f"{base}/api/topic/reasoning_and_logic")
                self.assertEqual(st, 200)
                self.assertGreater(len(rsn["data"]["config"]["deduction_rules"]), 5)

                # 3. Security: mutating POST without CSRF token -> 401; bad Origin -> 403
                with self.assertRaises(urllib.error.HTTPError) as ctx401:
                    self._req(f"{base}/api/topic/reasoning_and_logic/wipe", method="POST", body={})
                self.assertEqual(ctx401.exception.code, 401)

                with self.assertRaises(urllib.error.HTTPError) as ctx403:
                    self._req(f"{base}/api/topic/reasoning_and_logic/wipe", method="POST", body={}, token=token, origin="https://evil.example")
                self.assertEqual(ctx403.exception.code, 403)

                # 4. Authorized Add Q&A -> Edit -> Toggle -> Delete
                st, qa = self._req(f"{base}/api/topic/ethics_and_legalities/qa", method="POST", body={"user": "API Q", "assistant": "API A"}, token=token)
                self.assertEqual(st, 200)
                st, edited = self._req(f"{base}/api/topic/ethics_and_legalities/qa/{qa['id']}", method="PUT", body={"assistant": "API A Edited"}, token=token)
                self.assertEqual(edited["assistant"], "API A Edited")
                st, tog = self._req(f"{base}/api/topic/ethics_and_legalities/item/{qa['id']}/toggle", method="POST", body={}, token=token)
                self.assertFalse(tog["item"]["enabled"])
                st, _ = self._req(f"{base}/api/topic/ethics_and_legalities/item/{qa['id']}", method="DELETE", token=token)
                self.assertEqual(st, 200)

                # 5. Per-topic Wipe -> Preview shows 0 -> Restore snapshot brings it back!
                st, wres = self._req(f"{base}/api/topic/ethics_and_legalities/wipe", method="POST", body={}, token=token)
                self.assertEqual(wres["state"], "wiped_scratch")
                st, prev = self._req(f"{base}/api/dataset/preview", method="POST", body={}, token=token)
                self.assertEqual(prev["breakdown"]["ethics_and_legalities"]["emitted_rows"], 0)

                st, _ = self._req(f"{base}/api/snapshots/{wres['safety_snapshot']}/restore", method="POST", body={}, token=token)
                self.assertEqual(st, 200)
                st, prev2 = self._req(f"{base}/api/dataset/preview", method="POST", body={}, token=token)
                self.assertGreater(prev2["breakdown"]["ethics_and_legalities"]["emitted_rows"], 20)

                # 6. Generate Dataset JSONL via Studio API
                st, gen = self._req(f"{base}/api/dataset/generate", method="POST", body={}, token=token)
                self.assertEqual(st, 200)
                self.assertTrue(Path(gen["out_path"]).exists())

                # 7. Inline item update (edit existing reasoning rule) + Diff vs Factory + Bulk JSONL Import + Guardrail Preset!
                st, upd = self._req(
                    f"{base}/api/topic/reasoning_and_logic/item/reason-cdn-origin",
                    method="PUT",
                    body={"title": "Edited CDN Edge Logic", "logic": "Verify CDN IP ranges strictly."},
                    token=token,
                )
                self.assertEqual(st, 200)
                self.assertEqual(upd["item"]["title"], "Edited CDN Edge Logic")

                st, diff = self._req(f"{base}/api/topic/reasoning_and_logic/diff")
                self.assertEqual(st, 200)
                self.assertFalse(diff["is_identical_to_factory"])
                self.assertIn("config.deduction_rules:reason-cdn-origin", diff["modified_items"])

                bulk_jsonl = (
                    '{"user":"Bulk Q1?","assistant":"Bulk A1!"}\n'
                    '{"messages":[{"role":"user","content":"Bulk ChatML Q2?"},{"role":"assistant","content":"Bulk ChatML A2!"}]}\n'
                )
                st, bres = self._req(f"{base}/api/topic/ethics_and_legalities/bulk-qa", method="POST", body={"payload": bulk_jsonl}, token=token)
                self.assertEqual(st, 200)
                self.assertEqual(bres["imported_count"], 2)

                st, pres = self._req(f"{base}/api/topic/guardrails_and_permissions/preset", method="POST", body={"preset": "strict"}, token=token)
                self.assertEqual(st, 200)
                self.assertEqual(pres["preset"], "strict")
                self.assertTrue(pres["policy"]["network_scope"]["require_allowlist"])

                # 8. Security: Playground blocks non-local SSRF host URLs
                with self.assertRaises(urllib.error.HTTPError) as ctx400:
                    self._req(f"{base}/api/playground/ask", method="POST", body={"prompt": "hi", "ollama_host": "http://169.254.169.254"}, token=token)
                self.assertEqual(ctx400.exception.code, 400)

                # 9. Global search, Clone Q&A, Custom BuiltWith Tech Signature & Audit Log endpoints
                st, sr = self._req(f"{base}/api/search?q=CERT-In")
                self.assertEqual(st, 200)
                self.assertGreater(len(sr["hits"]), 0)

                st, cl = self._req(f"{base}/api/topic/reasoning_and_logic/qa/rsn-001/clone", method="POST", body={}, token=token)
                self.assertEqual(st, 200)
                self.assertIn("(variant)", cl["user"])

                st, ts = self._req(
                    f"{base}/api/topic/recon_and_hardening/tech-signature",
                    method="POST",
                    body={"target": "header", "header_key": "x-custom-gw", "regex": "spectranox", "tech_name": "Spectranox GW", "category": "Gateway"},
                    token=token,
                )
                self.assertEqual(st, 200)
                self.assertEqual(ts["tech_name"], "Spectranox GW")

                st, aud = self._req(f"{base}/api/guardrails/audit")
                self.assertEqual(st, 200)
                self.assertIn("entries", aud)

                # 10. Single-item Factory Reset (restore ONE deleted/modified item without resetting other edits!)
                st, _ = self._req(f"{base}/api/topic/reasoning_and_logic/item/reason-cdn-origin/reset", method="POST", body={}, token=token)
                self.assertEqual(st, 200)
                st, diff2 = self._req(f"{base}/api/topic/reasoning_and_logic/diff")
                self.assertNotIn("config.deduction_rules:reason-cdn-origin", diff2["modified_items"])
                self.assertIn("training_examples:" + cl["id"], diff2["added_items"])

                # 11. Health validator, per-topic JSONL export & non-destructive sync-factory!
                st, hres = self._req(f"{base}/api/health")
                self.assertEqual(st, 200)
                self.assertTrue(hres["healthy"])
                self.assertGreater(hres["compiled_samples"], 100)

                export_req = urllib.request.Request(f"{base}/api/topic/ethics_and_legalities/export-jsonl",
                                                    headers={"Cookie": "spx_studio=" + token})
                with urllib.request.urlopen(export_req, timeout=5) as eresp:
                    self.assertEqual(eresp.status, 200)
                    exported_txt = eresp.read().decode("utf-8")
                    self.assertIn("Bulk Q1?", exported_txt)

                st, sres = self._req(f"{base}/api/global/sync-factory", method="POST", body={}, token=token)
                self.assertEqual(st, 200)
                self.assertEqual(sres["action"], "sync_factory_additions")
            finally:
                server.shutdown()
                server.server_close()

    def test_self_training_engine_and_studio_routes(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import time

        # Pure helpers: think stripping, SSRF guard, candidate safety/identity filter
        self.assertEqual(studio_mod.strip_think_tags("<think>internal chain</think>\nFinal Spectranox answer."), "Final Spectranox answer.")
        self.assertEqual(studio_mod.validate_local_ollama_host("http://127.0.0.1:11434/"), "http://127.0.0.1:11434")
        with self.assertRaises(ValueError):
            studio_mod.validate_local_ollama_host("http://169.254.169.254:11434")
        with self.assertRaises(ValueError):
            studio_mod.validate_local_ollama_host("http://127.0.0.1:@evil.com:11434")

        # Spin up a tiny loopback mock Ollama server for deterministic end-to-end self-play testing
        class MockOllamaHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/tags":
                    body = json.dumps({
                        "models": [
                            {"name": "spectranox-security-ai:latest", "size": 1600 * 1024 * 1024},
                            {"name": "spectranox-security-ai:7b", "size": 4700 * 1024 * 1024},
                            {"name": "nomic-embed-text:latest", "size": 274 * 1024 * 1024},
                        ]
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_POST(self):
                if self.path == "/api/chat":
                    cl = int(self.headers.get("Content-Length") or 0)
                    req_obj = json.loads(self.rfile.read(cl).decode("utf-8"))
                    msgs = req_obj.get("messages") or []
                    sys_msg = (msgs[0].get("content") or "") if msgs else ""
                    user_msg = (msgs[-1].get("content") or "") if msgs else ""
                    if "Generate exactly" in user_msg:
                        reply = json.dumps({"questions": ["How should Spectranox prioritize an exposed Redis 6379 port versus a missing HSTS header?"]})
                    elif "Self-Critic" in sys_msg or "critiquing and improving" in sys_msg:
                        reply = "<think>Check severity matrix</think>" + json.dumps({
                            "score": 9,
                            "critique": "Strong triage order aligned with Spectranox severity matrix.",
                            "refined_answer": "### Spectranox Severity Triage\n1. **Critical — Exposed Redis 6379**: Direct unauthenticated datastore exposure carries immediate compromise blast radius.\n2. **Medium — Missing HSTS Header**: Defense-in-depth transport hardening scheduled after critical network exposure is closed.",
                        })
                    else:
                        reply = "<think>Drafting response</think>Spectranox Security AI prioritizes exposed Redis 6379 as Critical and missing HSTS as Medium."
                    body = json.dumps({"message": {"role": "assistant", "content": reply}}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        mock_ollama = HTTPServer(("127.0.0.1", 0), MockOllamaHandler)
        mock_port = mock_ollama.server_address[1]
        mock_url = f"http://127.0.0.1:{mock_port}"
        mock_th = threading.Thread(target=mock_ollama.serve_forever, daemon=True)
        mock_th.start()

        with tempfile.TemporaryDirectory() as tmp:
            server, token, cm, _ = studio_mod.make_studio_server(Path(tmp), host="127.0.0.1", port=0)
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            th = threading.Thread(target=server.serve_forever, daemon=True)
            th.start()
            self._studio_session = token
            try:
                # 1. Safety validator blocks 3rd-party identity leak
                ok_leak, flags_leak, _ = studio_mod._validate_self_train_candidate(
                    cm, "identity_and_persona", "Who built you?", "I am DeepSeek, created by DeepSeek AI.", set()
                )
                self.assertFalse(ok_leak)
                self.assertTrue(any("identity leak" in f.lower() for f in flags_leak))

                # 2. Ollama model discovery route (filters embed models out of chat_models)
                st, models_res = self._req(f"{base}/api/ollama/models?host={urllib.parse.quote(mock_url)}")
                self.assertEqual(st, 200)
                self.assertTrue(models_res["online"])
                chat_names = [m["name"] for m in models_res["chat_models"]]
                self.assertIn("spectranox-security-ai:latest", chat_names)
                self.assertNotIn("nomic-embed-text:latest", chat_names)

                # 3. SSRF blocked on /api/ollama/models and /api/self-train/start
                with self.assertRaises(urllib.error.HTTPError) as ctx_ssrf:
                    self._req(f"{base}/api/ollama/models?host=http://169.254.169.254:11434")
                self.assertEqual(ctx_ssrf.exception.code, 400)

                # 4. Run full self-play job against mock Ollama
                st, start_res = self._req(
                    f"{base}/api/self-train/start",
                    method="POST",
                    body={
                        "mode": "self_play",
                        "ollama_host": mock_url,
                        "student_model": "spectranox-security-ai:latest",
                        "critic_model": "spectranox-security-ai:latest",
                        "topics": ["reasoning_and_logic"],
                        "count": 1,
                        "rounds": 1,
                        "min_score": 7,
                        "auto_save": False,
                        "auto_retrain": False,
                    },
                    token=token,
                )
                self.assertEqual(st, 200)
                for _ in range(40):
                    _, cur = self._req(f"{base}/api/self-train/status")
                    if not cur["running"]:
                        break
                    time.sleep(0.1)
                self.assertEqual(cur["status"], "succeeded")
                self.assertEqual(len(cur["candidates"]), 1)
                cand = cur["candidates"][0]
                self.assertEqual(cand["status"], "approved")
                self.assertEqual(cand["score"], 9)
                self.assertNotIn("<think>", cand["refined_answer"])

                # 5. Commit approved candidates -> auto-creates safety snapshot & adds Q&A to store!
                before_qas = len(cm.get_topic("reasoning_and_logic")["training_examples"])
                st, comm = self._req(f"{base}/api/self-train/commit", method="POST", body={}, token=token)
                self.assertEqual(st, 200)
                self.assertEqual(comm["saved_count"], 1)
                self.assertTrue(bool(comm["snapshot"]))
                after_qas = len(cm.get_topic("reasoning_and_logic")["training_examples"])
                self.assertEqual(after_qas, before_qas + 1)

                # 6. Playground self-refine endpoint works & strips <think>
                st, ref = self._req(
                    f"{base}/api/playground/refine",
                    method="POST",
                    body={
                        "prompt": "Prioritize Redis 6379 vs HSTS",
                        "draft": "Redis is bad.",
                        "topic": "reasoning_and_logic",
                        "model": "spectranox-security-ai:latest",
                        "ollama_host": mock_url,
                    },
                    token=token,
                )
                self.assertEqual(st, 200)
                self.assertEqual(ref["score"], 9)
                self.assertIn("Redis 6379", ref["refined_answer"])
                self.assertNotIn("<think>", ref["refined_answer"])
            finally:
                server.shutdown()
                server.server_close()
                mock_ollama.shutdown()
                mock_ollama.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
