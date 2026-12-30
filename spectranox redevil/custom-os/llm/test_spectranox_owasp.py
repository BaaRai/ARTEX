import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import spectranox_owasp as reports
from test_spectranox_cli import cli


class TestReports(unittest.TestCase):
    def setUp(self):
        self.item = {key: "sample" for key in reports.FIELDS}
        self.item.update(category="API8", title="<script>secret</script>",
                         captured_at="2026-12-20T10:01:02+00:00")
        self.data = dict(domain="example.com", items=[self.item])

    def test_split_escape_and_redaction(self):
        result = reports.build(self.data, lambda s: s.replace("secret", "hidden"))
        self.assertEqual(len(result["web"]["categories"]), 10)
        self.assertEqual(len(result["api"]["categories"]), 10)
        self.assertTrue(all(row["status"] == "Not assessed" for row in result["web"]["categories"]))
        self.assertEqual(result["api"]["categories"][7]["status"], "Partial")
        html = reports.render(result["api"])
        self.assertIn("&lt;script&gt;hidden", html)
        self.assertNotIn("<script>", html)
        self.assertNotIn("secret", json.dumps(result))

    def test_invalid_evidence(self):
        for key, val in [("source", ""), ("observed", None), ("category", "API11"),
                         ("captured_at", "2026-01-01")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                reports.build(dict(self.data, items=[dict(self.item, **{key: val})]), str)

    def test_cli_offline_and_policy(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(Path, "home", return_value=Path(tmp)), \
             mock.patch.object(cli, "ACTIVE_GUARDRAILS", None), mock.patch.object(cli, "detect_ollama") as model, \
             mock.patch.object(cli, "get_customization_manager", return_value=None):
            source = Path(tmp) / "sample.json"
            source.write_text(json.dumps(self.data))
            gr = cli.GuardrailEngine(policy_path=Path(tmp) / "policy.json")
            gr.policy["privacy_and_persistence"]["save_scan_dossiers"] = False
            self.assertEqual(cli.export_owasp(str(source), gr, True), 1)
            gr.policy["privacy_and_persistence"]["save_scan_dossiers"] = True
            with mock.patch.object(gr, "authorize_action", return_value=(False, "declined")):
                self.assertEqual(cli.export_owasp(str(source), gr, False), 1)
            self.assertFalse(list(Path(tmp).rglob("*.html")))
            with mock.patch.object(cli, "GuardrailEngine", return_value=gr):
                self.assertEqual(cli.main(["owasp", "--yes", str(source)]), 0)
            self.assertEqual(len(list(Path(tmp).rglob("*.html"))), 2)
            model.assert_not_called()
