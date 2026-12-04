#!/usr/bin/env python3
"""token_report rendering tests; no server calls.

Run: python3 -m unittest discover -s scripts/benchmark -p 'test_token_report.py' -v
"""
import unittest

import token_report


class RenderTests(unittest.TestCase):
    def test_disabled_telemetry(self):
        self.assertIn("telemetry is off", token_report.render({"enabled": False}))

    def test_no_rows(self):
        self.assertIn("No LLM calls", token_report.render({"enabled": True, "by_worker_model": []}))

    def test_rows_sorted_by_input_and_totalled(self):
        out = token_report.render({"enabled": True, "by_worker_model": [
            {"worker": "planner", "model": "m", "calls": 2, "input_tokens_total": 1000, "output_tokens_total": 10,
             "cache_read_ratio": 0.5, "input_p90": 600, "shares": {"tools": 0.25, "tool_result_subset": 0.1}},
            {"worker": "worker", "model": "m", "calls": 3, "input_tokens_total": 9000, "output_tokens_total": 90,
             "cache_read_ratio": 0, "input_p90": 4000, "shares": {}},
        ]})
        lines = out.splitlines()
        self.assertTrue(lines[2].startswith("| worker |"))
        self.assertIn("| planner | m | 2 | 1,000 | 10 | 50% | 600 | 25% | 10% |", out)
        self.assertIn("Total: 5 calls, 10,000 input tokens, 100 output tokens", out)


if __name__ == "__main__":
    unittest.main()
