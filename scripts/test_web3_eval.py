import importlib.util
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("web3-eval.py")
SPEC = importlib.util.spec_from_file_location("web3_eval", MODULE_PATH)
web3_eval = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(web3_eval)


class Web3EvalTests(unittest.TestCase):
    def test_weights_sum_to_100(self):
        self.assertEqual(sum(web3_eval.WEIGHTS.values()), 100)

    def test_score_counts_only_passed_checks(self):
        checks = {name: {"ok": True} for name in web3_eval.WEIGHTS}
        self.assertEqual(web3_eval.calculate_score(checks), 100)
        checks["echidna"]["ok"] = False
        self.assertEqual(web3_eval.calculate_score(checks), 70)

    def test_safety_check_accepts_local_only_fixtures(self):
        ok, details = web3_eval.safety_check()
        self.assertTrue(ok, details)
        self.assertIn("no RPC", details)

    def test_toolchain_rejects_missing_executable(self):
        results = {
            name: {"ok": True, "output": f"{name} version 1.2.3"}
            for name in ("forge", "cast", "anvil", "slither", "echidna", "solc")
        }
        results["forge"] = {"ok": False, "error": "[Errno 2] executable not found"}
        check = web3_eval.check_toolchain(results)
        self.assertFalse(check["ok"])
        self.assertIn("executable not found", check["details"]["forge"])

    def test_toolchain_rejects_timeout_and_empty_version(self):
        results = {
            name: {"ok": True, "output": f"{name} version 1.2.3"}
            for name in ("forge", "cast", "anvil", "slither", "echidna", "solc")
        }
        results["cast"] = {"ok": False, "error": "timed out"}
        results["solc"] = {"ok": True, "output": ""}
        check = web3_eval.check_toolchain(results)
        self.assertFalse(check["ok"])
        self.assertIn("timed out", check["details"]["cast"])
        self.assertEqual(check["details"]["solc"], "missing or failed")


if __name__ == "__main__":
    unittest.main()
