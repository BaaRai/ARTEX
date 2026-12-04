#!/usr/bin/env python3
"""Fixture tests for the Interactsh correlator; no network access is used."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("annotate_interactions.py")


class OASTAnnotationTests(unittest.TestCase):
    def test_worker_image_pins_and_copies_client_and_annotator(self) -> None:
        dockerfile = (SCRIPT.parents[3] / "Dockerfile.worker").read_text(encoding="utf-8")
        self.assertIn("interactsh-client_1.4.1_linux_${TARGETARCH}.zip", dockerfile)
        self.assertIn("1b7e2f1c2f61b36b8d3ce9857f0f338ad7dba47c32274465c77e868bcbc5eeeb", dockerfile)
        self.assertIn("53cb19b97fa39ffe152903f61ca0359a2a98b413e9d1d78250d604f0f4308579", dockerfile)
        self.assertIn("COPY --from=interactsh-build /out/interactsh-client /usr/local/bin/interactsh-client", dockerfile)
        self.assertIn("COPY skills/oast/scripts/annotate_interactions.py /usr/local/bin/artex-oast-annotate", dockerfile)

    def run_tool(self, events: object, mapping: object) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="artex-oast-") as directory:
            root = Path(directory)
            event_path = root / "events.jsonl"
            if isinstance(events, str):
                event_path.write_text(events, encoding="utf-8")
            else:
                event_path.write_text("\n".join(json.dumps(x) for x in events) + "\n", encoding="utf-8")
            mapping_path = root / "mapping.json"
            mapping_path.write_text(json.dumps(mapping), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(SCRIPT), "--events", str(event_path), "--mapping", str(mapping_path)],
                text=True,
                capture_output=True,
                check=False,
            )

    def test_correlates_known_id_and_redacts_raw_event_data(self) -> None:
        result = self.run_tool(
            [
                {
                    "protocol": "http",
                    "unique-id": "probe123",
                    "full-id": "probe123",
                    "timestamp": "2026-12-04T00:00:00Z",
                    "raw-request": "Authorization: Bearer do-not-print",
                    "raw-response": "password=do-not-print",
                    "remote-address": "203.0.113.9",
                }
            ],
            {"probes": [{"correlation_id": "probe123", "probe": "blind-ssrf", "request_ref": "req-17"}]},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)
        self.assertTrue(row["correlated"])
        self.assertEqual(row["request_ref"], "req-17")
        self.assertNotIn("raw-request", row)
        self.assertNotIn("raw-response", row)
        self.assertNotIn("remote-address", row)
        self.assertNotIn("do-not-print", result.stdout)

    def test_uncorrelated_event_is_not_guessed_from_address_or_time(self) -> None:
        result = self.run_tool(
            [{"protocol": "ftp", "unique-id": "", "full-id": "", "remote-address": "203.0.113.9"}],
            {"probes": [{"correlation_id": "probe123", "probe": "check"}]},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads(result.stdout)
        self.assertFalse(row["correlated"])
        self.assertNotIn("correlation_id", row)

    def test_mapping_rejects_unsafe_references(self) -> None:
        result = self.run_tool([], {"probes": [{"correlation_id": "probe123", "probe": "include secret text"}]})
        self.assertEqual(result.returncode, 2)
        self.assertIn("invalid probe", result.stderr)

    def test_event_limit_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="artex-oast-limit-") as directory:
            root = Path(directory)
            events = root / "events.jsonl"
            events.write_text("{}\n" * 10_001, encoding="utf-8")
            mapping = root / "mapping.json"
            mapping.write_text('{"probes":[]}', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), "--events", str(events), "--mapping", str(mapping)],
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("event limit exceeded", result.stderr)


if __name__ == "__main__":
    unittest.main()
