#!/usr/bin/env python3
"""Check the shipped ZAP plan safety bounds and image validation hooks."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PASSIVE = (ROOT / "skills/zap-dast/authorized-passive.yaml").read_text(encoding="utf-8")
ACTIVE = (ROOT / "skills/zap-dast/authorized-active-limited.yaml").read_text(encoding="utf-8")
DOCKERFILE = (ROOT / "Dockerfile.worker").read_text(encoding="utf-8")


class ZapPlanContractTests(unittest.TestCase):
    def test_passive_plan_is_authenticated_and_has_narrow_context(self) -> None:
        self.assertNotIn("type: activeScan", PASSIVE)
        self.assertNotIn("pollFrequency", PASSIVE)
        for text in ("method: form", "${ZAP_USERNAME}", "${ZAP_PASSWORD}", r"example\.test", "logout|signout"):
            self.assertIn(text, PASSIVE)
        self.assertIn("maxDepth: 4", PASSIVE)
        self.assertIn("maxChildren: 40", PASSIVE)
        self.assertIn("threadCount: 1", PASSIVE)

    def test_active_plan_only_enables_two_low_strength_rules_with_limits(self) -> None:
        self.assertNotIn("pollFrequency", ACTIVE)
        for text in ("type: activeScan", "id: 40012", "id: 40018", "defaultThreshold: Off", "defaultStrength: Low"):
            self.assertIn(text, ACTIVE)
        self.assertEqual(ACTIVE.count("        - id:"), 2)
        self.assertIn("maxScanDurationInMins: 5", ACTIVE)
        self.assertIn("maxRuleDurationInMins: 1", ACTIVE)
        self.assertIn("threadPerHost: 1", ACTIVE)
        self.assertIn("delayInMs: 250", ACTIVE)
        self.assertIn("maxAlertsPerRule: 5", ACTIVE)

    def test_worker_build_pins_zap_and_checks_both_plans(self) -> None:
        self.assertIn("ZAP_VERSION=2.17.1", DOCKERFILE)
        self.assertIn("ZAP_SHA256=422ef5424c291a6ed7154894e83df3f4e6fbad511465c0ceaf0fc47b0eb24a58", DOCKERFILE)
        self.assertIn("zap.sh -cmd -autocheck /opt/artex/authorized-passive.yaml", DOCKERFILE)
        self.assertIn("zap.sh -cmd -autocheck /opt/artex/authorized-active-limited.yaml", DOCKERFILE)
        self.assertIn("--require-hashes -r /tmp/requirements-prowler.lock", DOCKERFILE)
        self.assertIn("prowler aws --help >/dev/null", DOCKERFILE)


if __name__ == "__main__":
    unittest.main()
