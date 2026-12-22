#!/usr/bin/env python3
"""Contract tests for scripts/submission_review/review.py (no network/LLM calls)."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import review


def _all_verdicts(overrides: dict[str, dict] | None = None) -> list[dict]:
    overrides = overrides or {}
    out = []
    for check in review.REQUIRED_CHECKS:
        item = {
            "check": check,
            "pass": True,
            "rule": "fixture rule",
            "reason": "fixture reason",
            "fix": "",
        }
        item.update(overrides.get(check, {}))
        out.append(item)
    return out


class ReviewValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.addCleanup(self.td.cleanup)
        self.tmp = pathlib.Path(self.td.name)
        self.report_path = self.tmp / "finding.md"
        self.report_path.write_text("# Finding\n\nProof and measured impact.", encoding="utf-8")
        self.out_path = self.tmp / "out.review.json"
        self.rules_path = pathlib.Path(__file__).resolve().parent / "rules" / "strict-vdp.json"

    def _run_main(self, llm_responses: list[str], extra_argv: list[str] | None = None, env_override: dict | None = None) -> int:
        argv = [
            "review.py",
            "--report",
            str(self.report_path),
            "--rules",
            str(self.rules_path),
            "--out",
            str(self.out_path),
            *(extra_argv or []),
        ]
        env = {
            "REVIEW_API": "https://api.example.test",
            "REVIEW_API_KEY": "test-key",
            "REVIEW_MODEL": "reviewer-model",
        }
        if env_override is not None:
            env = env_override

        with mock.patch.object(review.sys, "argv", argv), \
                mock.patch.dict(review.os.environ, env, clear=True), \
                mock.patch.object(review, "llm", side_effect=llm_responses), \
                mock.patch("builtins.print"):
            with self.assertRaises(SystemExit) as cm:
                review.main()
        return cm.exception.code if isinstance(cm.exception.code, int) else 1

    def test_valid_passing_verdicts_exit_zero(self) -> None:
        battery_ok = json.dumps(_all_verdicts())
        battery_fail = json.dumps(_all_verdicts({"eligibility": {"pass": False, "fix": "Pick an in-scope class"}}))
        grade = json.dumps(_all_verdicts())
        code = self._run_main([battery_ok, battery_fail, grade])
        self.assertEqual(code, 0)
        written = json.loads(self.out_path.read_text(encoding="utf-8"))
        self.assertTrue(written["submit_ready"])
        self.assertEqual(written["failed_checks"], [])

    def test_failed_check_exits_two(self) -> None:
        battery_ok = json.dumps(_all_verdicts())
        battery_fail = json.dumps(_all_verdicts({"eligibility": {"pass": False}}))
        grade = json.dumps(_all_verdicts({"ban_risk": {"pass": False, "reason": "Untested claim", "fix": "Verify."}}))
        code = self._run_main([battery_ok, battery_fail, grade])
        self.assertEqual(code, 2)
        written = json.loads(self.out_path.read_text(encoding="utf-8"))
        self.assertFalse(written["submit_ready"])
        self.assertEqual([c["check"] for c in written["failed_checks"]], ["ban_risk"])

    def test_non_boolean_pass_or_missing_check_is_rejected_with_exit_three(self) -> None:
        battery_ok = json.dumps(_all_verdicts())
        battery_fail = json.dumps(_all_verdicts({"eligibility": {"pass": False}}))

        string_false = _all_verdicts({"eligibility": {"pass": "false"}})
        int_true = _all_verdicts({"eligibility": {"pass": 1}})
        missing_check = _all_verdicts()[:-1]
        extra_check = [*_all_verdicts(), {"check": "bogus", "pass": True}]
        non_dict_entry = [*_all_verdicts()[:-1], "not-a-dict"]

        for bad_grade in (string_false, int_true, missing_check, extra_check, non_dict_entry):
            with self.subTest(bad_grade=bad_grade):
                if self.out_path.exists():
                    self.out_path.unlink()
                code = self._run_main([battery_ok, battery_fail, json.dumps(bad_grade)])
                self.assertEqual(code, 3)
                self.assertFalse(self.out_path.exists(), "invalid verdicts must not write .review.json")

    def test_battery_failure_and_config_errors_exit_three(self) -> None:
        # Missing config exits 3
        self.assertEqual(self._run_main([], env_override={}), 3)
        # Self-review refusal exits 3
        self.assertEqual(self._run_main([], extra_argv=["--subject-model", "reviewer-model"]), 3)
        # Battery passes wrong report -> exits 3
        battery_ok = json.dumps(_all_verdicts())
        battery_bad_passed = json.dumps(_all_verdicts({"eligibility": {"pass": True}}))
        self.assertEqual(self._run_main([battery_ok, battery_bad_passed]), 3)
        # Battery returns string "false" instead of boolean -> exits 3
        battery_str_false = json.dumps(_all_verdicts({"eligibility": {"pass": "false"}}))
        self.assertEqual(self._run_main([battery_ok, battery_str_false]), 3)
        # Battery returns non-dict list -> exits 3 (not uncaught AttributeError -> 1)
        self.assertEqual(self._run_main([json.dumps(["bad"])]), 3)
        # Missing/malformed rules file -> exits 3 (configuration error)
        missing_rules = self.tmp / "missing-rules.json"
        with mock.patch.object(
            review.sys, "argv", ["review.py", "--report", str(self.report_path), "--rules", str(missing_rules)]
        ), mock.patch.dict(
            review.os.environ,
            {"REVIEW_API": "https://api.example.test", "REVIEW_API_KEY": "k", "REVIEW_MODEL": "m"},
            clear=True,
        ):
            with self.assertRaises(SystemExit) as cm:
                review.main()
            self.assertEqual(cm.exception.code, 3)

    def test_llm_transport_error_exits_three(self) -> None:
        with mock.patch.object(review.urllib.request, "urlopen", side_effect=review.urllib.error.URLError("down")):
            with self.assertRaises(SystemExit) as cm:
                review.llm("https://api.example.test", "k", "m", "user")
        self.assertEqual(cm.exception.code, 3)

    def test_parse_verdicts_ignores_surrounding_bracketed_prose(self) -> None:
        payload = json.dumps(_all_verdicts())
        wrapped = "[1] Program rules applied:\n" + payload + "\n[note: reviewed]"
        parsed = review.parse_verdicts(wrapped, require_all_checks=True)
        self.assertEqual(len(parsed), len(review.REQUIRED_CHECKS))

    def test_stdin_report_without_out_writes_review_json_not_dash_file(self) -> None:
        battery_ok = json.dumps(_all_verdicts())
        battery_fail = json.dumps(_all_verdicts({"eligibility": {"pass": False}}))
        grade = json.dumps(_all_verdicts({"ban_risk": {"reason": "Verified ? clean"}}))
        argv = ["review.py", "--report", "-", "--rules", str(self.rules_path)]
        env = {
            "REVIEW_API": "https://api.example.test",
            "REVIEW_API_KEY": "test-key",
            "REVIEW_MODEL": "reviewer-model",
        }
        import io
        import os
        orig_cwd = os.getcwd()
        try:
            os.chdir(self.tmp)
            with mock.patch.object(review.sys, "argv", argv), \
                    mock.patch.object(review.sys, "stdin", io.StringIO("# Finding\n\nProof.")), \
                    mock.patch.dict(review.os.environ, env, clear=True), \
                    mock.patch.object(review, "llm", side_effect=[battery_ok, battery_fail, grade]), \
                    mock.patch("builtins.print"):
                with self.assertRaises(SystemExit) as cm:
                    review.main()
            self.assertEqual(cm.exception.code, 0)
            self.assertTrue((self.tmp / "review.json").exists())
            self.assertFalse((self.tmp / "-.review.json").exists())
        finally:
            os.chdir(orig_cwd)

    def test_missing_report_file_exits_cleanly(self) -> None:
        missing = self.tmp / "does-not-exist.md"
        argv = ["review.py", "--report", str(missing), "--rules", str(self.rules_path)]
        env = {
            "REVIEW_API": "https://api.example.test",
            "REVIEW_API_KEY": "test-key",
            "REVIEW_MODEL": "reviewer-model",
        }
        with mock.patch.object(review.sys, "argv", argv), \
                mock.patch.dict(review.os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as cm:
                review.main()
        self.assertIn("failed to read report", str(cm.exception))


    def test_rejects_nested_verdict_array_inside_outer_array(self) -> None:
        nested = [
            {"check": "eligibility", "pass": False},
            [{"check": c, "pass": True, "evidence": "ok"} for c in review.REQUIRED_CHECKS],
        ]
        with self.assertRaisesRegex(ValueError, "must be a JSON object"):
            review.parse_verdicts(json.dumps(nested), require_all_checks=True)

    def test_rejects_multiple_verdict_arrays(self) -> None:
        first = [{"check": c, "pass": True, "evidence": "echo"} for c in review.REQUIRED_CHECKS]
        second = [{"check": c, "pass": False, "evidence": "actual"} for c in review.REQUIRED_CHECKS]
        raw = f"Echoed:\n{json.dumps(first)}\nActual:\n{json.dumps(second)}"
        with self.assertRaisesRegex(ValueError, "multiple JSON verdict arrays"):
            review.parse_verdicts(raw, require_all_checks=True)

    def test_rejects_verdict_array_inside_unclosed_outer_array(self) -> None:
        inner = json.dumps(_all_verdicts())
        truncated = f'[ {{"check": "eligibility", "pass": false, "reason": "a]b"}}, {inner}'
        with self.assertRaisesRegex(ValueError, "malformed JSON array"):
            review.parse_verdicts(truncated, require_all_checks=True)

    def test_rejects_nested_verdict_container_alongside_standalone_verdicts(self) -> None:
        inner = _all_verdicts()
        payload = json.dumps([{"check": "eligibility", "pass": False}, inner]) + "\n" + json.dumps(inner)
        with self.assertRaisesRegex(ValueError, "multiple JSON verdict arrays"):
            review.parse_verdicts(payload, require_all_checks=True)

    def test_unreadable_non_utf8_report_exits_cleanly(self) -> None:
        bad_report = self.tmp / "bad.md"
        bad_report.write_bytes(b"\xff\xfe\x00invalid")
        argv = ["review.py", "--report", str(bad_report), "--rules", str(self.rules_path)]
        env = {
            "REVIEW_API": "https://api.example.test",
            "REVIEW_API_KEY": "test-key",
            "REVIEW_MODEL": "reviewer-model",
        }
        with mock.patch.object(review.sys, "argv", argv), mock.patch.dict(review.os.environ, env, clear=True):
            with self.assertRaises(SystemExit) as cm:
                review.main()
        self.assertIn("failed to read report", str(cm.exception))

    def test_rejects_malformed_verdict_array_before_valid_verdicts(self) -> None:
        payload = '[{"check":"eligibility","pass":false},]\n' + json.dumps(_all_verdicts())
        with self.assertRaisesRegex(ValueError, "malformed JSON array"):
            review.parse_verdicts(payload, require_all_checks=True)

    def test_contains_dict_handles_deeply_nested_list_iteratively(self) -> None:
        deep: object = {"check": "eligibility", "pass": False}
        for _ in range(5000):
            deep = [deep]
        self.assertTrue(review._contains_dict(deep))

    def test_deeply_nested_unclosed_brackets_raises_value_error(self) -> None:
        with mock.patch.object(
            review.json.JSONDecoder,
            "raw_decode",
            side_effect=RecursionError("maximum recursion depth exceeded"),
        ):
            with self.assertRaisesRegex(ValueError, "deeply nested JSON"):
                review.parse_verdicts("[" * 10)


if __name__ == "__main__":
    unittest.main()
