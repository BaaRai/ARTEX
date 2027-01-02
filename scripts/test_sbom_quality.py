import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from sbom_quality import audit


SCRIPT = Path(__file__).with_name("sbom_quality.py")


class SBOMQualityTests(unittest.TestCase):
    def test_counts_nested_components_and_declared_license_forms(self):
        doc = {"bomFormat": "CycloneDX", "components": [
            {"name": "go-example", "version": "1.0", "purl": "pkg:golang/example.com/go-example@1.0",
             "licenses": [{"license": {"id": "MIT"}}], "components": [
                 {"name": "nested", "licenses": [{"license": {"name": "NOASSERTION"}}]},
             ]},
            {"name": "npm-example", "version": "2.0", "purl": "pkg:npm/npm-example@2.0",
             "licenses": [{"expression": "MIT OR Apache-2.0"}]},
            {"name": "custom", "version": "3.0", "purl": "invalid",
             "licenses": [{"license": {"name": "Custom license"}}]},
        ]}
        result = audit(doc)
        self.assertEqual(result["components"], 4)
        self.assertEqual(result["ecosystems"], ["golang", "npm"])
        self.assertEqual(result["missing_licenses"], [{"name": "nested"}])
        self.assertEqual(result["missing_versions"], [{"name": "nested"}])
        self.assertEqual(result["missing_purls"], [
            {"name": "custom", "version": "3.0", "purl": "invalid"}, {"name": "nested"},
        ])

    def test_requires_a_package_name_before_counting_an_ecosystem(self):
        malformed = ["pkg:npm/@1.0", "pkg:golang/@1.0", "pkg:npm/scope/", "pkg:npm/%20@1.0", "pkg:npm/foo@"]
        valid = ["pkg:npm/%40scope/example@1.0?repository_url=https%3A%2F%2Fexample.com",
                 "pkg:golang/example.com/module@v1.0#subdir"]
        doc = {"bomFormat": "CycloneDX", "components": [{"purl": purl} for purl in malformed]}
        result = audit(doc)
        self.assertEqual(result["ecosystems"], [])
        self.assertEqual(result["missing_purls"], [{"purl": purl} for purl in malformed])
        doc["components"].extend({"purl": purl} for purl in valid)
        self.assertEqual(audit(doc)["ecosystems"], ["golang", "npm"])

    def test_rejects_invalid_document(self):
        for doc in ({}, {"bomFormat": "CycloneDX", "components": [1]},
                    {"bomFormat": "CycloneDX", "components": [{"components": {}}]}):
            with self.assertRaises(ValueError):
                audit(doc)

    def test_complete_sbom_passes_and_reports_gaps(self):
        with tempfile.TemporaryDirectory() as temp:
            sbom = Path(temp) / "sbom.json"
            report = Path(temp) / "quality.json"
            sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "go-example", "purl": "pkg:golang/example", "version": "1.0"},
                {"name": "npm-example", "purl": "pkg:npm/example", "version": "2.0",
                 "licenses": [{"license": {"id": "MIT"}}]},
            ]}), encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(sbom), str(report)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Missing declared licences: 1", result.stdout)
            self.assertEqual(json.loads(report.read_text())["components"], 2)

    def test_requires_both_ecosystems_and_writes_diagnostics(self):
        with tempfile.TemporaryDirectory() as temp:
            sbom = Path(temp) / "sbom.json"
            report = Path(temp) / "quality.json"
            sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
                {"name": "example", "purl": "pkg:golang/example"},
            ]}), encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(sbom), str(report)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(report.read_text())["missing_versions"],
                             [{"name": "example", "purl": "pkg:golang/example"}])
            self.assertIn("must contain Go and npm", result.stderr)


if __name__ == "__main__":
    unittest.main()
