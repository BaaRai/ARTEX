"""Builder for the defensive knowledge base (build-defense-knowledge.py): parse ATT&CK STIX and
CAPEC CSV from tiny fixtures (no network), map to catalog tools, keep authoritative defense text.
Side session gracious-ardinghelli. unittest style (runs on Windows and in the Kali builder)."""
import importlib.util
import json
import os
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load_builder():
    spec = importlib.util.spec_from_file_location("defbuild", os.path.join(_HERE, "build-defense-knowledge.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


B = _load_builder()

CATALOG = {
    "nmap": {"category": "network_discovery", "mode": "cli", "default_cmd": "nmap", "summary": "scan", "keywords": ["port scan"]},
    "john": {"category": "password_audit", "mode": "cli", "default_cmd": "john", "summary": "crack", "keywords": ["password cracking"]},
    "wireshark": {"category": "packet_capture", "mode": "gui", "default_cmd": "wireshark", "summary": "pcap", "keywords": ["sniff packets"]},
}
from collections import defaultdict
BY_CAT = defaultdict(list)
for _n, _m in CATALOG.items():
    BY_CAT[_m["category"]].append(_n)


def _write(text, suffix):
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


STIX = json.dumps({"type": "bundle", "objects": [
    {"type": "course-of-action", "id": "course-of-action--m1", "name": "Password Policies",
     "description": "Enforce strong unique passwords."},
    {"type": "attack-pattern", "id": "attack-pattern--a1", "name": "OS Credential Dumping",
     "description": "Adversaries may dump credentials. (Citation: Foo)",
     "x_mitre_detection": "Monitor for LSASS access.",
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}],
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1003"}]},
    {"type": "attack-pattern", "id": "attack-pattern--dead", "name": "Deprecated", "revoked": True,
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "relationship", "relationship_type": "mitigates",
     "source_ref": "course-of-action--m1", "target_ref": "attack-pattern--a1"},
]})

CAPEC = ("'ID,Name,Abstraction,Status,Description,Mitigations\n"
         "'66,'SQL Injection,'Standard,'Draft,'Injecting SQL into a query.,'Use parameterized queries.\n"
         "'999,'Old Pattern,'Standard,'Deprecated,'Should be skipped.,'n/a\n")


class AttackParsing(unittest.TestCase):
    def test_parses_active_technique_with_mitigation_and_tools(self):
        p = _write(STIX, ".json")
        try:
            rows = B.parse_attack(p, CATALOG, BY_CAT)
        finally:
            os.unlink(p)
        ids = {r["id"] for r in rows}
        self.assertIn("T1003", ids)
        self.assertNotIn("T9999", ids, "revoked technique must be skipped")
        t = next(r for r in rows if r["id"] == "T1003")
        self.assertEqual(t["group"], "credential-access")
        self.assertTrue(any("Password Policies" in d for d in t["defenses"]), t["defenses"])
        self.assertEqual(t["detection"], "Monitor for LSASS access.")
        self.assertNotIn("Citation", t["summary"])            # citation markers stripped
        # credential-access maps to DEFENSIVE/investigative tools (packet/forensics), and a
        # cracking tool (password_audit) is NOT the lead — it is excluded here entirely.
        self.assertEqual(t["tools"][0], "wireshark", t["tools"])
        self.assertNotIn("john", t["tools"], "cracking tool must not lead a defensive entry")


class CapecParsing(unittest.TestCase):
    def test_parses_apostrophe_csv_and_skips_deprecated(self):
        p = _write(CAPEC, ".csv")
        try:
            rows = B.parse_capec(p, CATALOG, BY_CAT)
        finally:
            os.unlink(p)
        ids = {r["id"] for r in rows}
        self.assertIn("CAPEC-66", ids)
        self.assertNotIn("CAPEC-999", ids, "deprecated pattern must be skipped")
        r = next(x for x in rows if x["id"] == "CAPEC-66")
        self.assertEqual(r["name"], "SQL Injection")          # apostrophe stripped
        self.assertTrue(any("parameterized" in d for d in r["defenses"]), r["defenses"])


class Cleaning(unittest.TestCase):
    def test_strips_markup_and_trims(self):
        self.assertEqual(B._clean("<b>Hi</b> (Citation: X)  there"), "Hi there")
        self.assertTrue(B._clean("x" * 500, 100).endswith("…"))


if __name__ == "__main__":
    unittest.main()
