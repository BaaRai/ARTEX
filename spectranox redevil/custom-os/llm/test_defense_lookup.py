"""Deterministic defensive lookup (spectranox-defense.py): match a plain-English query or an
ATT&CK/CAPEC id to the dataset and format authoritative defenses + tools. Fixture only, no network.
Side session gracious-ardinghelli. unittest style (Windows + Kali builder)."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load():
    spec = importlib.util.spec_from_file_location("spx_defense", os.path.join(_HERE, "spectranox-defense.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


D = _load()

DATASET = [
    {"source": "ATT&CK", "id": "T1003", "name": "OS Credential Dumping", "group": "credential-access",
     "summary": "Adversaries may dump credentials.", "defenses": ["Password Policies: use strong unique passwords."],
     "detection": "Monitor LSASS access.", "tools": ["hashid", "john"]},
    {"source": "CAPEC", "id": "CAPEC-66", "name": "SQL Injection", "group": "Standard",
     "summary": "Injecting SQL into a query.", "defenses": ["Use parameterized queries."],
     "detection": "", "tools": ["sqlmap"]},
    {"source": "CAPEC", "id": "CAPEC-598", "name": "DNS Spoofing", "group": "Detailed",
     "summary": "Forging DNS responses.", "defenses": ["Use DNSSEC."], "detection": "", "tools": ["dnsrecon"]},
]


class Lookup(unittest.TestCase):
    def test_by_attack_id(self):
        m = D.lookup_defense("how do I defend against T1003", DATASET, 1)
        self.assertEqual(m[0]["id"], "T1003")

    def test_by_capec_id(self):
        m = D.lookup_defense("CAPEC-66", DATASET, 1)
        self.assertEqual(m[0]["id"], "CAPEC-66")

    def test_by_name_keywords(self):
        self.assertEqual(D.lookup_defense("sql injection", DATASET, 1)[0]["id"], "CAPEC-66")
        self.assertEqual(D.lookup_defense("stop dns spoofing", DATASET, 1)[0]["id"], "CAPEC-598")
        self.assertEqual(D.lookup_defense("credential dumping", DATASET, 1)[0]["id"], "T1003")

    def test_no_match(self):
        self.assertEqual(D.lookup_defense("quarterly sales figures", DATASET, 3), [])

    def test_empty(self):
        self.assertEqual(D.lookup_defense("", DATASET), [])
        self.assertEqual(D.lookup_defense("T1003", []), [])


class Format(unittest.TestCase):
    def test_includes_defenses_and_tools(self):
        out = D.format_defense(D.lookup_defense("sql injection", DATASET, 1), "sql injection")
        self.assertIn("parameterized queries", out)
        self.assertIn("sqlmap", out)
        self.assertIn("CAPEC-66", out)

    def test_no_match_message(self):
        self.assertIn("No defensive guidance", D.format_defense([], "nonsense"))


class Answer(unittest.TestCase):
    def test_answer_without_dataset_is_graceful(self):
        # a path that does not exist -> clear 'not installed' message, never a traceback
        msg = D.answer("T1003", path=os.path.join(_HERE, "no-such-dataset-xyz.json"))
        self.assertIn("not installed", msg)


class RunSpectranoxToolHandler(unittest.TestCase):
    """The defensive lookup is reachable through the already-allowed run_spectranox_tool path,
    so the AI does not need a new gated command. Uses the real local dataset."""

    def setUp(self):
        spec = importlib.util.spec_from_file_location("spx_kt", os.path.join(_HERE, "spectranox_kali_tools.py"))
        self.kt = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.kt)

    def test_registered(self):
        self.assertIn("defense_lookup", self.kt._PY_TOOL_HANDLERS)
        self.assertIn("defense_lookup", self.kt.KALI_TOOL_CATALOG)

    def test_lookup_by_id_and_name(self):
        for q in ("T1003", "sql injection"):
            r = self.kt.run_kali_tool(name="defense_lookup", command=q)
            self.assertTrue(r.get("ok"), r)
            self.assertIn("How to defend", r.get("message", ""))

    def test_empty_prompts_for_input(self):
        r = self.kt.run_kali_tool(name="defense_lookup", command="")
        self.assertTrue(r.get("ok"))
        self.assertIn("defend against", r.get("message", ""))

    def test_discoverable_by_defensive_keyword(self):
        names = {d["name"] for d in self.kt.discover_kali_tools("defend against", 50)}
        self.assertIn("defense_lookup", names)


if __name__ == "__main__":
    unittest.main()
