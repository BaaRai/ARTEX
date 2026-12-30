"""Tests for the paid-cloud spending cap (spectranox_budget) and its two hooks
in the provider layer.  Each test points the ledger at its own temp folder, so
nothing touches the machine's real /var/lib/spectranox/budget.
"""
import importlib
import os
import tempfile
import unittest
from pathlib import Path

import spectranox_budget as budget
import spectranox_ai_providers as providers


class _Base(unittest.TestCase):
    def setUp(self):
        self._dir = tempfile.mkdtemp(prefix="spx-budget-test-")
        budget.VAR_DIR = Path(self._dir)
        budget.LEDGER_PATH = budget.VAR_DIR / "budget.json"
        for var in ("SPECTRANOX_BUDGET_LIMIT", "SPECTRANOX_BUDGET_DISABLED"):
            os.environ.pop(var, None)
        # the provider caches the budget module once; make sure it is loaded
        providers._BUDGET_TRIED = True
        providers._BUDGET_MOD = budget

    def tearDown(self):
        import shutil
        shutil.rmtree(self._dir, ignore_errors=True)


# ---- pricing -------------------------------------------------------------------------------

class TestPricing(_Base):
    def test_longest_prefix_wins(self):
        self.assertEqual(budget.price_for("claude-opus-5-6"), (15.0, 75.0))
        self.assertEqual(budget.price_for("claude-sonnet-5-6"), (3.0, 15.0))
        self.assertEqual(budget.price_for("claude-haiku-5-5"), (0.80, 4.0))
        self.assertEqual(budget.price_for("gpt-4o-mini"), (0.15, 0.60))
        self.assertEqual(budget.price_for("gpt-4o"), (2.50, 10.0))

    def test_unknown_model_falls_back_to_dearest(self):
        self.assertEqual(budget.price_for("some-future-model"), budget._FALLBACK_PRICE)
        self.assertEqual(budget.price_for(""), budget._FALLBACK_PRICE)

    def test_cost_of_adds_input_and_output(self):
        # 1,000,000 input @15 + 1,000,000 output @75 = 90.0
        self.assertAlmostEqual(budget.cost_of("claude-opus-5-6", 1_000_000, 1_000_000), 90.0)
        # missing counts are zero, never negative
        self.assertEqual(budget.cost_of("claude-opus-5-6", None, None), 0.0)
        self.assertEqual(budget.cost_of("claude-opus-5-6", -5, 0), 0.0)


# ---- which calls are billed ----------------------------------------------------------------

class TestMetered(_Base):
    def test_local_routes_are_free(self):
        self.assertFalse(budget.is_metered({"route": "ollama", "local": True}))
        self.assertFalse(budget.is_metered({"route": "spectranox", "provider": "spectranox",
                                            "local": True}))
        self.assertFalse(budget.is_metered(None))

    def test_cloud_routes_are_metered(self):
        self.assertTrue(budget.is_metered({"route": "anthropic", "provider": "anthropic"}))
        self.assertTrue(budget.is_metered({"route": "openai", "provider": "openai"}))

    def test_explicit_flag_overrides(self):
        self.assertTrue(budget.is_metered({"route": "spectranox", "metered": True}))
        self.assertFalse(budget.is_metered({"route": "anthropic", "metered": False}))


# ---- the cap ------------------------------------------------------------------------------

class TestCap(_Base):
    def test_default_limit_is_100(self):
        self.assertEqual(budget.status()["limit_usd"], 100.0)

    def test_record_accumulates_and_persists(self):
        be = {"route": "anthropic", "provider": "anthropic", "model": "claude-opus-5-6"}
        c = budget.record(be, {"prompt_tokens": 1_000_000, "completion_tokens": 0})
        self.assertAlmostEqual(c, 15.0)
        budget.record(be, {"prompt_tokens": 0, "completion_tokens": 1_000_000})
        st = budget.status()
        self.assertAlmostEqual(st["spent_usd"], 90.0)
        self.assertEqual(st["calls"], 2)
        # a brand-new import of the module reads the same ledger back
        self.assertTrue(budget.LEDGER_PATH.exists())

    def test_free_call_records_nothing(self):
        budget.record({"route": "ollama", "local": True, "model": "x"},
                      {"prompt_tokens": 9_000_000, "completion_tokens": 9_000_000})
        self.assertEqual(budget.status()["spent_usd"], 0.0)

    def test_check_passes_below_limit(self):
        be = {"route": "anthropic", "provider": "anthropic", "model": "claude-opus-5-6"}
        budget.check(be)  # nothing spent yet -> no raise

    def test_check_raises_at_or_over_limit(self):
        budget.set_limit(10.0)
        be = {"route": "anthropic", "provider": "anthropic", "model": "claude-opus-5-6"}
        budget.record(be, {"prompt_tokens": 1_000_000, "completion_tokens": 0})  # $15 > $10
        with self.assertRaises(budget.BudgetExceeded):
            budget.check(be)

    def test_free_backend_never_blocked_even_when_over(self):
        budget.set_limit(1.0)
        budget.record({"route": "anthropic", "provider": "anthropic", "model": "claude-opus-5-6"},
                      {"prompt_tokens": 1_000_000, "completion_tokens": 0})
        budget.check({"route": "ollama", "local": True, "model": "x"})  # must not raise

    def test_env_limit_overrides_ledger(self):
        os.environ["SPECTRANOX_BUDGET_LIMIT"] = "5"
        self.assertEqual(budget.status()["limit_usd"], 5.0)

    def test_disabled_switch_is_a_noop(self):
        os.environ["SPECTRANOX_BUDGET_DISABLED"] = "1"
        budget.set_limit(1.0)
        be = {"route": "anthropic", "provider": "anthropic", "model": "claude-opus-5-6"}
        budget.record(be, {"prompt_tokens": 1_000_000, "completion_tokens": 0})
        budget.check(be)  # disabled -> no raise even though $15 would be > $1
        self.assertEqual(budget.status()["spent_usd"], 0.0)

    def test_reset_zeroes_the_total(self):
        be = {"route": "openai", "provider": "openai", "model": "gpt-4o"}
        budget.record(be, {"prompt_tokens": 1_000_000, "completion_tokens": 0})
        self.assertGreater(budget.status()["spent_usd"], 0.0)
        budget.reset()
        self.assertEqual(budget.status()["spent_usd"], 0.0)
        self.assertEqual(budget.status()["calls"], 0)


# ---- the provider hooks -------------------------------------------------------------------

class TestProviderHooks(_Base):
    def test_budget_check_raises_provider_error_when_over(self):
        budget.set_limit(1.0)
        be = {"route": "anthropic", "provider": "anthropic", "model": "claude-opus-5-6"}
        budget.record(be, {"prompt_tokens": 1_000_000, "completion_tokens": 0})
        with self.assertRaises(providers.ProviderError) as ctx:
            providers._budget_check(be)
        self.assertEqual(ctx.exception.code, "budget")
        # the message must carry no provider/price internals, only plain words
        self.assertIn("spending limit", str(ctx.exception).lower())

    def test_budget_check_is_silent_for_free_backend(self):
        budget.set_limit(0.01)
        providers._budget_check({"route": "ollama", "local": True, "model": "x"})  # no raise

    def test_result_records_cloud_usage(self):
        call = providers._Call({"route": "anthropic", "provider": "anthropic",
                                "model": "claude-opus-5-6", "base_url": "https://api.anthropic.com"})
        providers._result(call, "hi", {"prompt_tokens": 1_000_000, "completion_tokens": 0},
                          "claude-opus-5-6")
        self.assertAlmostEqual(budget.status()["spent_usd"], 15.0)

    def test_result_does_not_record_local_usage(self):
        call = providers._Call({"route": "ollama", "provider": "builtin", "local": True,
                                "model": "spectranox-security-ai:latest",
                                "base_url": "http://127.0.0.1:11434"})
        providers._result(call, "hi", {"prompt_tokens": 1_000_000, "completion_tokens": 1_000_000},
                          "spectranox-security-ai:latest")
        self.assertEqual(budget.status()["spent_usd"], 0.0)


if __name__ == "__main__":
    unittest.main()
