#!/usr/bin/env python3
"""Unit tests for Spectranox Public-Source OSINT, Chain-of-Custody & Maltego .mtgx Engine."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spectranox_osint_evidence as oe


class TestPublicPolicyGate(unittest.TestCase):
    def test_allows_public_https_urls(self):
        for url in (
            "https://example.com",
            "https://api.fbi.gov/wanted/v1/list?title=test",
            "https://www.courtlistener.com/api/rest/v4/search/?q=test",
            "https://api.gleif.org/api/v1/lei-records",
        ):
            ok, reason = oe.validate_public_osint_url(url)
            self.assertTrue(ok, f"Expected allowed for {url}, got {reason}")

    def test_blocks_darkweb_leak_and_doxx_hosts(self):
        for bad in (
            "http://examplehiddenservice.onion/leaks",
            "http://site.i2p/records",
            "file:///etc/passwd",
            "https://breachforums.st/thread",
            "https://www.truepeoplesearch.com/results",
            "https://doxbin.org/upload/test",
        ):
            ok, _ = oe.validate_public_osint_url(bad)
            self.assertFalse(ok, f"Expected blocked for {bad}")

    def test_detects_auth_and_captcha_gates(self):
        self.assertIsNotNone(oe.detect_access_gate(401, ""))
        self.assertIsNotNone(oe.detect_access_gate(403, "cf-turnstile challenge"))
        self.assertIsNotNone(oe.detect_access_gate(429, "too many requests"))
        self.assertIsNotNone(oe.detect_access_gate(200, "Please verify you are human <div class='g-recaptcha'>"))
        self.assertIsNone(oe.detect_access_gate(200, "<html><body>Public record text</body></html>"))


class TestChainOfCustodyAndMaltegoExport(unittest.TestCase):
    def test_evidence_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            store = oe.OsintCaseStore(Path(td), "Case 2026-TEST", title="Public Evidence Demo")
            ev1 = store.record_evidence(
                "browser_tab",
                "https://example.com/",
                {"url": "https://example.com/", "host": "example.com", "title": "Example Domain"},
                summary="Captured example.com",
                markdown_body="# Example Domain\nPublic snapshot.\n",
            )
            ev2 = store.record_evidence(
                "fbi_wanted",
                "https://api.fbi.gov/wanted/v1/list?title=demo",
                {"ok": True, "source": "fbi_wanted", "records": [{"title": "Demo Notice", "url": "https://www.fbi.gov/wanted/demo"}]},
                summary="FBI public API check",
            )
            self.assertEqual(ev1["evidence_id"], "EVID-0001")
            self.assertEqual(ev2["evidence_id"], "EVID-0002")
            self.assertEqual(ev2["prev_chain_hash"], ev1["chain_hash"])

            # Verify valid chain
            ver_ok = store.verify_chain()
            self.assertTrue(ver_ok["ok"], ver_ok)
            self.assertEqual(ver_ok["evidence_count"], 2)

            # Ingest into graph & export .mtgx + HTML + report
            store.graph.ingest_browser_tab(
                {
                    "url": "https://example.com/",
                    "host": "example.com",
                    "title": "Example Domain",
                    "net_info": {
                        "ips": ["93.184.216.34"],
                        "ns": ["a.iana-servers.net"],
                        "whois": {"registrar": "RESERVED-Internet Assigned Numbers Authority"},
                        "tls": {"issuer": "DigiCert", "grade": "A+"},
                    },
                    "tech_profile": {"technologies": [{"name": "Edgecast", "category": "CDN"}]},
                    "page_content": {"visible_text": "Contact info@example.com for public info."},
                },
                ev1["evidence_id"],
            )
            store.graph.ingest_public_record(
                {"ok": True, "source": "fbi_wanted", "query": "demo", "records": [{"title": "Demo Notice", "url": "https://www.fbi.gov/wanted/demo"}]},
                ev2["evidence_id"],
            )
            exports = store.export_all()
            self.assertTrue(exports["mtgx"].is_file())
            self.assertTrue(exports["html_graph"].is_file())
            self.assertTrue(exports["report"].is_file())

            # Validate Maltego .mtgx archive XML structure
            with zipfile.ZipFile(exports["mtgx"], "r") as zf:
                self.assertIn("version.properties", zf.namelist())
                self.assertIn("Graphs/Graph1.graphml", zf.namelist())
                xml_root = ET.fromstring(zf.read("Graphs/Graph1.graphml"))
                nodes = xml_root.findall(".//{http://graphml.graphdrawing.org/xmlns}node")
                edges = xml_root.findall(".//{http://graphml.graphdrawing.org/xmlns}edge")
                self.assertGreaterEqual(len(nodes), 6)
                self.assertGreaterEqual(len(edges), 5)

            # Tamper with artifact and confirm verify_chain catches it!
            art_file = store.case_dir / ev1["json_file"]
            art_file.write_text(json.dumps({"tampered": True}), encoding="utf-8")
            ver_bad = store.verify_chain()
            self.assertFalse(ver_bad["ok"])
            self.assertTrue(any("SHA-256 mismatch" in i for i in ver_bad["issues"]))


if __name__ == "__main__":
    unittest.main()
