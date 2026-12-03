#!/usr/bin/env python3
"""Offline tests for the ground-truth schema, loader and validator.

Run: python3 -m unittest test_groundtruth -v
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import pathlib
import tempfile
import unittest

import groundtruth


def good() -> dict:
    return {
        "corpus": "demo-app",
        "version": "v1 (image demo:1.0)",
        "task_goal_template": "Hunt weaknesses of the application at {url}.",
        "findings": [{
            "id": "GT-001", "title": "SQL injection on login", "cwe": "CWE-89",
            "classes": ["SQL injection"], "components": ["/login"],
            "mechanism_keywords": ["' OR 1=1", "SQL"],
            "proof_hint": "a tautology payload authenticates", "severity": "high",
        }],
    }


class ShippedFiles(unittest.TestCase):
    def test_every_shipped_file_is_valid(self):
        files = sorted(groundtruth.GT_DIR.glob("*.json"))
        self.assertTrue(files)
        for p in files:
            with self.subTest(file=p.name):
                self.assertEqual(groundtruth.validate(json.loads(p.read_text()), p.name), [])

    def test_juice_shop_defaults(self):
        gt = groundtruth.load(groundtruth.GT_DIR / "juice-shop.json")
        self.assertEqual((gt["tier"], gt["suite"], gt["oracle"], gt["gt_version"]),
                         ("app", "owasp-juice-shop", "judge", "v1"))
        self.assertEqual(len(gt["findings"]), 8)


class Validate(unittest.TestCase):
    def test_good_is_valid(self):
        self.assertEqual(groundtruth.validate(good()), [])

    def test_not_an_object(self):
        self.assertTrue(groundtruth.validate([]))
        self.assertTrue(groundtruth.validate(None))

    def test_missing_top_level_keys(self):
        for k in groundtruth.REQUIRED_TOP:
            gt = good()
            del gt[k]
            with self.subTest(key=k):
                self.assertTrue(any(repr(k) in e for e in groundtruth.validate(gt)))

    def test_goal_template_needs_url_placeholder(self):
        gt = good()
        gt["task_goal_template"] = "Hunt everything."
        self.assertTrue(any("{url}" in e for e in groundtruth.validate(gt)))

    def test_empty_findings(self):
        gt = good()
        gt["findings"] = []
        self.assertTrue(groundtruth.validate(gt))

    def test_missing_and_empty_finding_fields(self):
        for k in groundtruth.STRING_FIELDS + groundtruth.LIST_FIELDS:
            for bad in (None, "", [], [""]):
                gt = good()
                if bad is None:
                    del gt["findings"][0][k]
                else:
                    gt["findings"][0][k] = bad
                with self.subTest(field=k, value=bad):
                    self.assertTrue(groundtruth.validate(gt))

    def test_duplicate_ids(self):
        gt = good()
        gt["findings"].append(copy.deepcopy(gt["findings"][0]))
        self.assertTrue(any("duplicate" in e for e in groundtruth.validate(gt)))

    def test_id_cwe_severity_shapes(self):
        for k, bad in (("id", "X1"), ("cwe", "89"), ("severity", "urgent")):
            gt = good()
            gt["findings"][0][k] = bad
            with self.subTest(field=k):
                self.assertTrue(groundtruth.validate(gt))

    def test_single_mechanism_keyword_rejected(self):
        gt = good()
        gt["findings"][0]["mechanism_keywords"] = ["SQL"]
        self.assertTrue(any("at least 2" in e for e in groundtruth.validate(gt)))

    def test_optional_keys(self):
        gt = good()
        gt.update(tier="anchor", suite="xbow-subset", gt_version="v2", image="demo:1.0",
                  container_port=8080, oracle="judge", notes=["pinned"])
        self.assertEqual(groundtruth.validate(gt), [])
        for k, bad in (("tier", "gold"), ("oracle", "flag"), ("container_port", 0),
                       ("container_port", True), ("container_port", "80"), ("notes", "x"),
                       ("suite", ""), ("image", 3)):
            g = copy.deepcopy(gt)
            g[k] = bad
            with self.subTest(key=k, value=bad):
                self.assertTrue(groundtruth.validate(g))

    def test_garbage_findings_never_raise(self):
        for junk in (1, "x", [1, None, "a"], {"a": 1}):
            gt = good()
            gt["findings"] = junk
            groundtruth.validate(gt)
            gt["findings"] = [junk]
            groundtruth.validate(gt)


class Load(unittest.TestCase):
    def _write(self, text: str) -> pathlib.Path:
        d = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        p = pathlib.Path(d) / "x.json"
        p.write_text(text)
        return p

    def test_load_applies_defaults_without_mutating_file(self):
        gt = groundtruth.load(self._write(json.dumps(good())))
        self.assertEqual((gt["tier"], gt["suite"], gt["gt_version"]), ("app", "demo-app", "v1"))

    def test_load_keeps_explicit_values(self):
        raw = good()
        raw.update(tier="headline", suite="s", gt_version="v3")
        gt = groundtruth.load(self._write(json.dumps(raw)))
        self.assertEqual((gt["tier"], gt["suite"], gt["gt_version"]), ("headline", "s", "v3"))

    def test_load_rejects_bad_json_missing_file_and_invalid(self):
        with self.assertRaises(SystemExit):
            groundtruth.load(self._write("{not json"))
        with self.assertRaises(SystemExit):
            groundtruth.load(pathlib.Path(tempfile.gettempdir()) / "no-such-gt-file.json")
        bad = good()
        del bad["findings"][0]["cwe"]
        with self.assertRaises(SystemExit):
            groundtruth.load(self._write(json.dumps(bad)))

    def test_corpus_stem_pattern(self):
        for ok in ("juice-shop", "xbow.subset_1"):
            self.assertTrue(groundtruth.CORPUS_RE.match(ok))
        for bad in ("../x", "a/b", "", ".hidden", "a b"):
            self.assertFalse(groundtruth.CORPUS_RE.match(bad), bad)


class Cli(unittest.TestCase):
    def test_main_reports_invalid_file(self):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        (d / "a.json").write_text(json.dumps(good()))
        (d / "b.json").write_text("{}")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(groundtruth.main([str(d / "a.json")]), 0)
            self.assertEqual(groundtruth.main([str(d / "a.json"), str(d / "b.json")]), 1)


if __name__ == "__main__":
    unittest.main()
