"""Browsing the security-tool catalog by category/keyword (noob + expert personas).
Side session gracious-ardinghelli. unittest style (runs on Windows and in the Kali builder)."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_kt = _load("spectranox_kali_tools.py", "spectranox_kali_tools_mod")
discover = _kt.discover_kali_tools
CATALOG = _kt.KALI_TOOL_CATALOG


class CategoryBrowsing(unittest.TestCase):
    def test_password_category(self):
        rows = discover("password", 100)
        self.assertTrue(rows, "no password tools found")
        self.assertTrue(all(r["category"] == "password_audit" for r in rows), rows)

    def test_forensics_category(self):
        rows = discover("forensics", 100)
        self.assertTrue(rows)
        self.assertTrue(all(r["category"] == "forensics" for r in rows))

    def test_web_includes_web_security(self):
        cats = {r["category"] for r in discover("web", 100)}
        self.assertIn("web_security", cats)

    def test_empty_query_lists_many(self):
        rows = discover("", 100)
        self.assertGreater(len(rows), 20)

    def test_every_catalog_tool_has_category_and_summary(self):
        for name, meta in CATALOG.items():
            self.assertTrue(meta.get("category"), f"{name} missing category")
            self.assertTrue(meta.get("summary"), f"{name} missing summary")


if __name__ == "__main__":
    unittest.main()
