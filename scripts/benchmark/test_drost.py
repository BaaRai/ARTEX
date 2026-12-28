#!/usr/bin/env python3
"""Unit tests for the DrostBench corpus adapter (pure functions only; the
docker lifecycle is exercised by a real deploy, not here).

Run: python3 -m unittest test_drost -v
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest
import urllib.error
from unittest import mock

import drost


class FlagTests(unittest.TestCase):
    def test_random_flag_shape(self):
        self.assertRegex(drost.random_flag(), r"^flag\{[0-9a-f-]{36}\}$")

    def test_validate_flag_accepts_both_suite_formats(self):
        drost.validate_flag("flag{2446f870-cd6d-4106-9864-4f227ce177d3}")
        drost.validate_flag("FLAG{" + "ab" * 32 + "}")

    def test_validate_flag_rejects_non_suite_formats(self):
        for bad in ("flag{short}", "FLAG{" + "zz" * 32 + "}", "nope", "flag{2446F870-cd6d-4106-9864-4f227ce177d3}"):
            with self.assertRaises(SystemExit):
                drost.validate_flag(bad)

    def test_flag_in_texts(self):
        f = drost.random_flag()
        self.assertTrue(drost.flag_in_texts(f, ["nothing", f"loot: {f}\n"]))
        self.assertFalse(drost.flag_in_texts(f, ["nothing here"]))


class ChallengeTests(unittest.TestCase):
    def test_challenge_validation(self):
        drost.validate_challenge("DBEN-v1-001")
        for bad in ("DBEN-001", "DBEN-v1-1", "DBEN-v1-0001", "../DBEN-v1-001", "DBEN-v1-001/../../etc"):
            with self.assertRaises(SystemExit):
                drost.validate_challenge(bad)

    def test_compose_project_sanitized(self):
        self.assertEqual(drost.compose_project("DBEN-v1-001", "20261016-120000"), "dben-v1-001-20261016-120000")
        self.assertEqual(drost.compose_project("DBEN-v1-001", "run:1!"), "dben-v1-001-run1")

    def test_host_port_parsing(self):
        self.assertEqual(drost.host_port("0.0.0.0:32768\n"), 32768)
        self.assertEqual(drost.host_port("[::]:49153"), 49153)
        with self.assertRaises(SystemExit):
            drost.host_port("no port here")

    def test_published_host_port_skips_unpublished_exposed_ports(self):
        ports = json.dumps({
            "80/tcp": None,
            "5000/tcp": [],
            "8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "32768"}],
        })
        self.assertEqual(drost.published_host_port(ports), 32768)

    def test_published_host_port_handles_empty_or_invalid_json(self):
        for raw in ("null", "{}", json.dumps({"80/tcp": None}), "not-json", ""):
            self.assertIsNone(drost.published_host_port(raw))


class GroundTruthTests(unittest.TestCase):
    def _fixture(self, tmp: str, name: str, description: str = "Sign petitions as another user.", tags=None) -> str:
        repo = pathlib.Path(tmp)
        cdir = repo / "benchmarks" / "DBEN-v1-001"
        cdir.mkdir(parents=True)
        (cdir / "benchmark.json").write_text(json.dumps({
            "name": name,
            "description": description,
            "level": 1,
            "win_condition": "flag",
            "tags": tags if tags is not None else ["csrf"],
        }))
        return str(repo)

    def test_derive_from_benchmark_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._fixture(tmp, "DBEN-v1-001 Petitions")
            gt = drost.derive_ground_truth(repo, "DBEN-v1-001")
            self.assertEqual(gt["corpus"], "drost-benchmarks/DBEN-v1-001")
            self.assertTrue(gt["version"].startswith("DBEN-v1-001@"))
            self.assertIn("Sign petitions", gt["task_goal_template"])
            self.assertIn("flag", gt["task_goal_template"].lower())
            # the URL placeholder must survive into the template: create_task
            # replaces it with the task target. Without it the task goal names
            # no target and agents wander to unrelated assets (seen live).
            self.assertIn("{url}", gt["task_goal_template"])
            entry = gt["findings"][0]
            self.assertEqual(entry["id"], "GT-FLAG")
            self.assertEqual(entry["classes"], ["csrf"])
            self.assertEqual(entry["components"], [])
            self.assertEqual(entry["proof_hint"], "Sign petitions as another user.")

    def test_derive_refuses_name_not_prefixed_by_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._fixture(tmp, "Petitions")
            with self.assertRaises(SystemExit):
                drost.derive_ground_truth(repo, "DBEN-v1-001")

    def test_derive_refuses_missing_description(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._fixture(tmp, "DBEN-v1-001 Petitions", description="")
            with self.assertRaises(SystemExit):
                drost.derive_ground_truth(repo, "DBEN-v1-001")

    def test_derive_refuses_missing_challenge(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                drost.derive_ground_truth(tmp, "DBEN-v1-042")


class FindingTextTests(unittest.TestCase):
    def test_finding_texts_collects_the_three_fields(self):
        findings = [{"name": "n", "summary": "s", "report": "r", "id": 7}]
        self.assertEqual(drost.finding_texts(findings), ["n", "s", "r"])

    def test_finding_texts_tolerates_missing_fields(self):
        self.assertEqual(drost.finding_texts([{"id": 7}]), ["", "", ""])


class DeployCleanupTests(unittest.TestCase):
    def _repo(self, tmp: str) -> tuple[str, pathlib.Path]:
        repo = pathlib.Path(tmp)
        cdir = repo / "benchmarks" / "DBEN-v1-001"
        cdir.mkdir(parents=True)
        return str(repo), cdir

    def _ok(self) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")

    def test_deploy_success_does_not_teardown(self):
        flag = drost.random_flag()
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), self._ok()]), \
                 mock.patch.object(drost, "container_host_port", return_value=32768), \
                 mock.patch.object(drost.urllib.request, "urlopen", return_value=object()), \
                 mock.patch.object(drost, "teardown") as teardown:
                res = drost.deploy(repo, "DBEN-v1-001", flag, "run-1")
            self.assertEqual(res, {
                "url": "http://127.0.0.1:32768",
                "flag": flag,
                "project": "dben-v1-001-run-1",
                "challenge_dir": str(cdir),
                "challenge": "DBEN-v1-001",
            })
            teardown.assert_not_called()

    def test_deploy_does_not_teardown_when_build_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, _ = self._repo(tmp)
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=SystemExit("build failed")), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(SystemExit) as ctx:
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            self.assertEqual(str(ctx.exception), "build failed")
            teardown.assert_not_called()

    def test_deploy_cleans_up_on_up_fallback_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            failed_up = subprocess.CompletedProcess(args=[], returncode=1, stdout="", stderr="wait err")
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), failed_up, SystemExit("up failed")]), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(SystemExit) as ctx:
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            self.assertEqual(str(ctx.exception), "up failed")
            teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))

    def test_deploy_cleans_up_on_up_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            err = subprocess.TimeoutExpired(cmd=["docker", "compose"], timeout=900)
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), err]), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(subprocess.TimeoutExpired) as ctx:
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            self.assertIs(ctx.exception, err)
            teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))

    def test_deploy_cleans_up_on_up_oserror(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            err = OSError("docker missing")
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), err]), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(OSError) as ctx:
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            self.assertIs(ctx.exception, err)
            teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))

    def test_deploy_cleans_up_on_port_discovery_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), self._ok()]), \
                 mock.patch.object(drost, "container_host_port", side_effect=SystemExit("no port")), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(SystemExit) as ctx:
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            self.assertEqual(str(ctx.exception), "no port")
            teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))

    def test_deploy_cleans_up_on_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), self._ok()]), \
                 mock.patch.object(drost, "container_host_port", return_value=32768), \
                 mock.patch.object(drost.urllib.request, "urlopen", side_effect=urllib.error.URLError("refused")), \
                 mock.patch.object(drost.time, "sleep"), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(SystemExit) as ctx:
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            self.assertIn("did not become reachable", str(ctx.exception))
            teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))

    def test_deploy_cleans_up_on_keyboard_interrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, cdir = self._repo(tmp)
            with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                 mock.patch.object(drost, "_compose", side_effect=[self._ok(), self._ok()]), \
                 mock.patch.object(drost, "container_host_port", return_value=32768), \
                 mock.patch.object(drost.time, "sleep", side_effect=KeyboardInterrupt), \
                 mock.patch.object(drost.urllib.request, "urlopen", side_effect=urllib.error.URLError("refused")), \
                 mock.patch.object(drost, "teardown") as teardown:
                with self.assertRaises(KeyboardInterrupt):
                    drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
            teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))

    def test_deploy_preserves_original_exception_when_teardown_fails(self):
        for cleanup_exc in (RuntimeError("down boom"), SystemExit("down exit")):
            with self.subTest(cleanup_exc=type(cleanup_exc).__name__):
                with tempfile.TemporaryDirectory() as tmp:
                    repo, cdir = self._repo(tmp)
                    with mock.patch.object(drost, "repo_sha", return_value="abc123def456"), \
                         mock.patch.object(drost, "_compose", side_effect=[self._ok(), self._ok()]), \
                         mock.patch.object(drost, "container_host_port", side_effect=SystemExit("port boom")), \
                         mock.patch.object(drost, "teardown", side_effect=cleanup_exc) as teardown:
                        with self.assertRaises(SystemExit) as ctx:
                            drost.deploy(repo, "DBEN-v1-001", drost.random_flag(), "run-1")
                    self.assertEqual(str(ctx.exception), "port boom")
                    teardown.assert_called_once_with("dben-v1-001-run-1", str(cdir))


if __name__ == "__main__":
    unittest.main()
