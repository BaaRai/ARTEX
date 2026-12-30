#!/usr/bin/env python3
"""Live truth-delta runner tests with mocked API, Docker and clock."""
from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import compare_runs
import juice_shop_runner as runner
import juice_shop_truth as truth

A = "loginAdminChallenge"
B = "dbSchemaChallenge"
URL = "http://127.0.0.1:3000"


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds if seconds > 0 else 0.001


class FakeApi:
    def __init__(self, statuses=("done",), pause_error=None, task_id=17, timeline=None,
                 status_after_pause="paused", pause_error_then_status=None,
                 fail_status_get=False, scope_error=None, task_post_error=None):
        self.statuses = list(statuses)
        self.pause_error = pause_error
        self.pause_error_then_status = pause_error_then_status
        self.task_id = task_id
        self.calls = []
        self.timeline = timeline if timeline is not None else []
        self.status_index = 0
        self.paused = False
        self.status_after_pause = status_after_pause
        self.fail_status_get = fail_status_get
        self.scope_error = scope_error
        self.task_post_error = task_post_error
        self.scope_body = None
        self.tasks = []

    def _next_status(self):
        if self.status_index < len(self.statuses):
            status = self.statuses[self.status_index]
            self.status_index += 1
            return status
        return self.statuses[-1]

    def get(self, path):
        self.calls.append(("GET", path, None))
        self.timeline.append(f"GET {path}")
        if path == f"/api/tasks/{self.task_id}":
            if self.fail_status_get:
                self.fail_status_get = False
                raise runner.RunnerError("task status unavailable")
            status = self.status_after_pause if self.paused else self._next_status()
            return {"id": self.task_id, "status": status}
        if path.startswith("/api/tasks?"):
            return {"tasks": self.tasks}
        if path.startswith("/api/exploration/findings"):
            return {"findings": []}
        raise AssertionError(f"unexpected GET {path}")

    def post(self, path, body):
        self.calls.append(("POST", path, body))
        self.timeline.append(f"POST {path}")
        if path == "/api/companies":
            return {"id": 1, "scope_invalid": 0}
        if path == "/api/tasks":
            self.tasks = [{"id": self.task_id, "name": body.get("name")}]
            if self.task_post_error is not None:
                raise self.task_post_error
            return {"id": self.task_id, "status": "created"}
        if path == f"/api/tasks/{self.task_id}/scope":
            if self.scope_error is not None:
                raise self.scope_error
            self.scope_body = body
            response = {"id": 1, "task_id": self.task_id, "kind": body.get("kind"),
                        "port": body.get("port"), "approved_by_operator": True}
            if body.get("kind") == "ip":
                address = runner.ipaddress.ip_address(body.get("value"))
                address = getattr(address, "ipv4_mapped", None) or address
                response["net"] = f"{address}/{address.max_prefixlen}"
            else:
                response["domain"] = body.get("value")
            return response
        if path == f"/api/tasks/{self.task_id}/control":
            if self.pause_error is not None:
                if self.pause_error_then_status is not None:
                    self.paused = True
                    self.status_after_pause = self.pause_error_then_status
                raise self.pause_error
            self.paused = True
            return {"id": str(self.task_id), "paused": True, "status": "paused"}
        raise AssertionError(f"unexpected POST {path}")


class Snapshotter:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def __call__(self, url, keys):
        self.calls.append((url, list(keys)))
        if not self.responses:
            raise AssertionError("unexpected snapshot call")
        value = self.responses.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value


def state(a=False, b=False):
    return {A: a, B: b}


def make_args(tmp, *extra, keys=f"{A},{B}", timeout=10, force=9, stop_timeout=1):
    argv = [
        "--subject-model", "model-a",
        "--llm-profiles", "1,2",
        "--corpus-url", URL,
        "--run-id", "run-1",
        "--output-root", str(tmp),
        "--task-timeout", str(timeout),
        "--force-settle-sec", str(force),
        "--poll-interval", "1",
        "--stop-poll-interval", "1",
        "--stop-confirm-timeout", str(stop_timeout),
    ]
    if keys is not None:
        argv += ["--challenge-keys", keys]
    argv += list(extra)
    return runner.parse_args(argv)


def default_telemetry(api, task_id, **kwargs):
    return {
        "schema_version": "bench-telemetry-v1",
        "task": {"duration_seconds": 1.0},
        "cost": {"total_tokens": 10},
        "discovery": {"notes": "private sample"},
    }


def execute_with(tmp, api, snapshots, *, args=None, clock=None, **kwargs):
    clock = clock or FakeClock()
    args = args or make_args(tmp)
    kwargs.setdefault("ensure_ready_fn", lambda url: True)
    kwargs.setdefault("snapshot_fn", snapshots)
    kwargs.setdefault("fetch_findings_fn", lambda api, tid: [])
    kwargs.setdefault("telemetry_fn", default_telemetry)
    return runner.execute(
        args, api, clock=clock.time, sleep=clock.sleep, **kwargs
    )


class LiveRunnerTests(unittest.TestCase):
    def test_completed_run_writes_outputs_and_compares(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            snaps = Snapshotter(state(False, False), state(True, False))
            run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 0)
            self.assertTrue(run["result"]["valid"])
            self.assertEqual(run["result"]["detected"], 1)
            self.assertEqual(run["result"]["ground_truth_total"], 2)
            self.assertEqual(run["result"]["pass_rate"], 0.5)
            self.assertEqual(run["record"]["status"], "completed")
            self.assertEqual(run["task_status"], "done")
            self.assertEqual(run["task_id"], 17)
            self.assertEqual(snaps.calls, [(URL, [A, B]), (URL, [A, B])])
            results_text = (out_dir / "results.json").read_text(encoding="utf-8")
            self.assertNotIn("private sample", results_text)
            report_text = (out_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("1/2 newly solved", report_text)
            self.assertIn("from live run", report_text)
            loaded = json.loads(results_text)
            self.assertTrue(loaded["live"])
            self.assertEqual(loaded["telemetry"]["cost"]["total_tokens"], 10)
            self.assertEqual(loaded["subject_model"], "model-a")
            self.assertEqual(loaded["llm_profiles"], "1,2")
            diff = compare_runs.compare({"run": loaded}, {"run": loaded})
            self.assertEqual(diff["mode"], truth.MODE)
            self.assertEqual(diff["detection"]["baseline"]["count"], 1)
            self.assertIsNone(diff["precision"])

    def test_forced_settlement_captures_truth_before_pause(self):
        with tempfile.TemporaryDirectory() as tmp:
            timeline = []
            api = FakeApi(("running",), timeline=timeline)
            snaps = Snapshotter(state(False, False), state(True, False))

            def timed_snapshot(url, keys):
                timeline.append("snapshot")
                return snaps(url, keys)

            run, _out, code = execute_with(
                tmp, api, timed_snapshot, clock=FakeClock()
            )
            self.assertEqual(code, 0)
            record = run["record"]
            self.assertEqual(record["status"], "settled")
            self.assertLessEqual(record["after"]["elapsed_sec"], 9)
            self.assertGreater(record["after"]["elapsed_sec"], 0)
            self.assertGreater(record["stop_requested_sec"], 9)
            self.assertGreaterEqual(record["stop_confirmed_sec"], record["stop_requested_sec"])
            self.assertLess(record["stop_confirmed_sec"], 10)
            self.assertEqual(run["result"]["score_status"], "final")
            post_path = "/api/tasks/17/control"
            post_index = timeline.index(f"POST {post_path}")
            self.assertEqual(timeline[post_index - 1], "snapshot")
            self.assertEqual(json.loads((Path(tmp) / truth.CORPUS / "run-1" / "results.json")
                                        .read_text(encoding="utf-8"))["record"]["status"], "settled")

    def test_stop_confirmation_failure_is_invalid_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("running",), status_after_pause="running")
            snaps = Snapshotter(state(False, False), state(True, False))
            run, out_dir, code = execute_with(tmp, api, snaps, clock=FakeClock())
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertEqual(run["record"]["status"], "timeout")
            self.assertIsNone(run["record"]["stop_confirmed_sec"])
            self.assertIsNone(run["result"]["detected"])
            self.assertTrue(any("stop" in e for e in run["errors"]))
            self.assertIn("score invalid", (out_dir / "report.md").read_text(encoding="utf-8"))

    def test_after_snapshot_failure_still_stops_and_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("running",))
            snaps = Snapshotter(state(False, False), runner.TruthSnapshotError("truth unavailable"))
            run, _out, code = execute_with(tmp, api, snaps, clock=FakeClock())
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["result"]["detected"])
            self.assertTrue(any("after snapshot failed" in e for e in run["errors"]))
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)
            self.assertEqual(run["record"]["status"], "timeout")
            self.assertIsNotNone(run["record"]["stop_confirmed_sec"])

    def test_before_snapshot_failure_writes_invalid_without_creating_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            snaps = Snapshotter(runner.TruthSnapshotError("truth unreachable"))
            run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["result"]["detected"])
            self.assertEqual(api.calls, [])
            self.assertTrue(any("before snapshot failed" in e for e in run["errors"]))
            self.assertTrue((out_dir / "results.json").is_file())
            self.assertIn("score invalid", (out_dir / "report.md").read_text(encoding="utf-8"))

    def test_pre_solved_exclusion_and_regression_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            snaps = Snapshotter(state(True, False), state(True, True))
            run, _out, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 0)
            self.assertEqual(run["result"]["detected"], 1)
            self.assertEqual(run["result"]["ground_truth_total"], 1)
            self.assertEqual(run["result"]["entries"][0]["state"], "pre_solved")

            api2 = FakeApi(("done",))
            snaps2 = Snapshotter(state(False, True), state(False, False))
            run2, _out2, code2 = execute_with(
                tmp, api2, snaps2, args=make_args(tmp, "--run-id", "run-2")
            )
            self.assertEqual(code2, 2)
            self.assertFalse(run2["result"]["valid"])
            self.assertIn("regressed", run2["result"]["error"])

    def test_terminal_failure_and_early_pause_are_invalid(self):
        cases = [
            (("failed",), "failed"),
            (("paused",), "failed"),
        ]
        for index, (statuses, expected_record_status) in enumerate(cases):
            with self.subTest(statuses=statuses), tempfile.TemporaryDirectory() as tmp:
                args = make_args(tmp, "--run-id", f"run-{index}")
                api = FakeApi(statuses)
                snaps = Snapshotter(state(False, False), state(True, False))
                run, _out, code = execute_with(tmp, api, snaps, args=args)
                self.assertEqual(code, 2)
                self.assertFalse(run["result"]["valid"])
                self.assertEqual(run["record"]["status"], expected_record_status)
                self.assertFalse(any(c[1].endswith("/control") for c in api.calls))

    def test_task_creation_goal_scope_and_target_rewrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = make_args(
                tmp, "--target-host", "172.17.0.1", "--goal", "Authorized custom benchmark goal"
            )
            api = FakeApi(("done",))
            snaps = Snapshotter(state(False, False), state(True, False))
            run, _out, code = execute_with(tmp, api, snaps, args=args)
            self.assertEqual(code, 0)
            company = next(c for c in api.calls if c[0] == "POST" and c[1] == "/api/companies")
            self.assertEqual(company[2]["scope"], [])
            task = next(c for c in api.calls if c[0] == "POST" and c[1] == "/api/tasks")
            self.assertEqual(task[2]["goal"], "Authorized custom benchmark goal")
            self.assertEqual(task[2]["timeout_seconds"], 10)
            self.assertEqual(task[2]["llm_profile_ids"], [1, 2])
            self.assertEqual(api.scope_body["kind"], "ip")
            self.assertEqual(api.scope_body["value"], "172.17.0.1")
            self.assertEqual(api.scope_body["port"], 3000)
            self.assertEqual(api.scope_body["reason"], "authorized benchmark target")
            self.assertEqual(run["task_info"]["url"], "http://172.17.0.1:3000")
            self.assertEqual(snaps.calls[0][0], URL)

    def test_default_goal_and_goal_file(self):
        _version, _digest, _keys, rows = runner.suite_rows()
        text = runner.default_goal("http://juice.local:3000", rows[:2])
        self.assertIn("Login Admin", text)
        self.assertIn("User Credentials", text)
        self.assertIn("Test only this exact target endpoint", text)
        self.assertIn("Zero confirmed findings is a valid outcome", text)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "goal.txt"
            path.write_text("  operator supplied goal  \n", encoding="utf-8")
            args = runner.parse_args(["--subject-model", "m", "--run-id", "g1",
                                      "--goal-file", str(path)])
            self.assertEqual(runner.build_goal(args, "http://x", rows), "operator supplied goal")
            args_both = runner.parse_args(["--subject-model", "m", "--run-id", "g2",
                                           "--goal", "a", "--goal-file", str(path)])
            with self.assertRaises(runner.RunnerError):
                runner.build_goal(args_both, "http://x", rows)
            empty = Path(tmp) / "empty.txt"
            empty.write_text("   \n", encoding="utf-8")
            args_empty = runner.parse_args(["--subject-model", "m", "--run-id", "g3",
                                            "--goal-file", str(empty)])
            with self.assertRaises(runner.RunnerError):
                runner.build_goal(args_empty, "http://x", rows)

    def test_task_telemetry_and_findings_are_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            snaps = Snapshotter(state(False, False), state(True, False))
            seen = {}

            def telemetry_fn(api_arg, tid, **kwargs):
                seen.update(kwargs)
                return {"task": {"duration_seconds": 12.5}, "cost": {"total_tokens": 99},
                        "discovery": {"facts_total": 3, "notes": "secret note"}}

            findings = [{"id": 1, "summary": "finding", "report": "private"}]
            run, out_dir, code = execute_with(
                tmp, api, snaps,
                fetch_findings_fn=lambda api_arg, tid: findings,
                telemetry_fn=telemetry_fn,
            )
            self.assertEqual(code, 0)
            self.assertEqual(seen["findings"], findings)
            self.assertEqual(seen["duration_seconds_fallback"], run["record"]["after"]["elapsed_sec"])
            self.assertEqual(run["telemetry"]["task"]["duration_seconds"], 12.5)
            self.assertEqual(run["telemetry"]["cost"]["total_tokens"], 99)
            self.assertEqual(run["telemetry"]["discovery"], {"facts_total": 3})
            self.assertNotIn("secret note", (out_dir / "results.json").read_text(encoding="utf-8"))

    def test_readiness_failure_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            snaps = Snapshotter()
            def fail_ready(url):
                raise runner.RunnerError("challenge API unreachable")
            run, out_dir, code = execute_with(tmp, api, snaps, ensure_ready_fn=fail_ready)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertTrue(any("readiness failed" in e for e in run["errors"]))
            self.assertEqual(api.calls, [])
            self.assertEqual(snaps.calls, [])
            self.assertTrue((out_dir / "report.md").is_file())

    def test_late_after_snapshot_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = FakeApi(("running",))
            calls = 0

            def snapshot(url, keys):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return state(False, False)
                clock.now += 9.0  # read starts at the boundary lead and finishes at 17s
                return state(True, False)

            args = make_args(tmp, timeout=100, force=10, stop_timeout=30)
            run, out_dir, code = execute_with(
                tmp, api, snapshot, args=args, clock=clock
            )
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["result"]["detected"])
            self.assertEqual(run["record"]["after"]["elapsed_sec"], 17.0)
            self.assertGreater(run["record"]["after"]["elapsed_sec"], 10)
            self.assertTrue(any("after snapshot completed after" in e for e in run["errors"]))
            self.assertEqual(run["record"]["status"], "timeout")
            self.assertIn("score invalid", (out_dir / "report.md").read_text(encoding="utf-8"))

    def test_natural_completion_records_snapshot_finish_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = FakeApi(("done",))
            calls = 0

            def snapshot(url, keys):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return state(False, False)
                clock.now += 5.0
                return state(True, False)

            run, _out, code = execute_with(tmp, api, snapshot, clock=clock)
            self.assertEqual(code, 0)
            self.assertEqual(run["record"]["status"], "completed")
            self.assertEqual(run["record"]["after"]["elapsed_sec"], 5.0)
            self.assertTrue(run["result"]["valid"])
            self.assertEqual(run["result"]["detected"], 1)

    def test_late_completion_snapshot_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = FakeApi(("done",))
            calls = 0

            def snapshot(url, keys):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return state(False, False)
                clock.now += 12.0  # beyond the 9s boundary
                return state(True, False)

            run, _out, code = execute_with(tmp, api, snapshot, clock=clock)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["result"]["detected"])
            self.assertEqual(run["record"]["after"]["elapsed_sec"], 12.0)
            self.assertTrue(any("after snapshot completed after" in e for e in run["errors"]))

    def test_pause_error_409_then_paused_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(
                ("running",),
                pause_error=SystemExit("HTTP 409 cleanup failed"),
                pause_error_then_status="paused",
            )
            snaps = Snapshotter(state(False, False), state(True, False))
            run, _out, code = execute_with(tmp, api, snaps, clock=FakeClock())
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["result"]["detected"])
            self.assertEqual(run["record"]["status"], "timeout")
            self.assertIsNone(run["record"]["stop_confirmed_sec"])
            self.assertTrue(any("pause request failed" in e for e in run["errors"]))
            self.assertTrue(any("pause request failed" in e or "pause cleanup failed" in e
                                for e in run["errors"]))

    def test_terminal_failure_after_pause_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("running",), status_after_pause="failed")
            snaps = Snapshotter(state(False, False), state(True, False))
            run, _out, code = execute_with(tmp, api, snaps, clock=FakeClock())
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["record"]["stop_confirmed_sec"])
            self.assertEqual(run["record"]["status"], "timeout")
            self.assertTrue(any("terminal failure state" in e for e in run["errors"]))

    def test_stop_confirmation_after_stop_timeout_is_invalid(self):
        class SlowPauseApi(FakeApi):
            def __init__(self, clock):
                super().__init__(("running",))
                self.clock = clock

            def get(self, path):
                if path == f"/api/tasks/{self.task_id}" and self.paused:
                    self.calls.append(("GET", path, None))
                    self.timeline.append(f"GET {path}")
                    self.clock.now += 10.0
                    return {"id": self.task_id, "status": "paused"}
                return super().get(path)

        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = SlowPauseApi(clock)
            snaps = Snapshotter(state(False, False), state(True, False))
            args = make_args(tmp, timeout=100, force=10, stop_timeout=5)
            run, _out, code = execute_with(
                tmp, api, snaps, args=args, clock=clock
            )
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIsNone(run["record"]["stop_confirmed_sec"])
            self.assertTrue(any("stop-confirmation-timeout" in e or
                                "--stop-confirm-timeout" in e for e in run["errors"]))

    def test_status_error_pauses_task_and_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("running",), fail_status_get=True)
            snaps = Snapshotter(state(False, False))
            run, _out, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIn("task status", run["errors"][0])
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)

    def test_keyboard_interrupt_pauses_task_in_finally(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("running",))
            calls = 0

            def snapshot(url, keys):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return state(False, False)
                raise KeyboardInterrupt()

            with self.assertRaises(KeyboardInterrupt):
                execute_with(tmp, api, snapshot, clock=FakeClock())
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)

    def test_snapshot_identity_mismatch_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            snaps = Snapshotter(
                {"solved": state(False, False), "instance_id": "truth-A"},
                {"solved": state(True, False), "instance_id": "truth-B"},
            )
            run, _out, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertIn("changed instance", run["result"]["error"])
            self.assertEqual(run["record"]["before"]["instance_id"], "truth-A")
            self.assertEqual(run["record"]["after"]["instance_id"], "truth-B")

    def test_redaction_and_raw_response_errors(self):
        secret = "SECRET-RAW-CHALLENGE-VALUE"
        payload = json.dumps({"data": [
            {"key": secret, "solved": True}, {"key": secret, "solved": False},
        ]}).encode()
        # Build a local opener here to keep this test self-contained.
        class Resp:
            status = 200
            def read(self, limit=-1): return payload
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def geturl(self): return URL + "/api/Challenges"

        def opener(url, timeout=30):
            return Resp()

        with self.assertRaises(runner.TruthSnapshotError) as ctx:
            runner.fetch_truth_observation(URL, [A], opener=opener)
        self.assertNotIn(secret, str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",))
            # before snapshot triggers the response-derived duplicate-key error
            snaps = lambda url, keys: runner.fetch_truth_observation(url, [A], opener=opener)
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            all_text = ((out_dir / "results.json").read_text(encoding="utf-8")
                        + (out_dir / "report.md").read_text(encoding="utf-8") + stdout.getvalue())
            self.assertNotIn(secret, all_text)

            secret_url = "http://user:secretpass@127.0.0.1:3000/SECRET-PATH/value?token=TOPSECRET#frag"
            args = make_args(tmp, "--run-id", "redact", "--corpus-url", secret_url,
                             "--goal", "Authorized benchmark goal")
            api2 = FakeApi(("done",))
            snaps2 = Snapshotter(state(False, False), state(True, False))
            stdout2 = io.StringIO()
            with redirect_stdout(stdout2):
                run2, out2, code2 = execute_with(
                    tmp, api2, snaps2, args=args, ensure_ready_fn=lambda url: True
                )
            self.assertEqual(code2, 0)
            self.assertEqual(run2["task_info"]["url"], "http://127.0.0.1:3000")
            self.assertEqual(snaps2.calls[0][0], secret_url)
            text2 = ((out2 / "results.json").read_text(encoding="utf-8")
                     + (out2 / "report.md").read_text(encoding="utf-8") + stdout2.getvalue())
            self.assertNotIn("secretpass", text2)
            self.assertNotIn("TOPSECRET", text2)
            self.assertNotIn("SECRET-PATH", text2)

    def test_existing_output_directory_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / truth.CORPUS / "run-1"
            out_dir.mkdir(parents=True)
            sentinel = out_dir / "results.json"
            sentinel.write_text("sentinel", encoding="utf-8")
            api = FakeApi(("done",))
            snaps = Snapshotter()
            with self.assertRaises(runner.RunnerError):
                execute_with(tmp, api, snaps)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "sentinel")
            self.assertEqual(api.calls, [])
            self.assertEqual(snaps.calls, [])

    def test_large_snapshot_lead_waits_for_real_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = FakeApi(("running",))
            control_times = []
            original_post = api.post

            def recording_post(path, body):
                if path.endswith("/control"):
                    control_times.append(clock.now)
                return original_post(path, body)

            api.post = recording_post
            snaps = Snapshotter(state(False, False), state(True, False))
            args = make_args(
                tmp, "--snapshot-lead-sec", "1000", "--poll-interval", "1000",
                timeout=2000, force=1500, stop_timeout=30,
            )
            run, _out, code = execute_with(
                tmp, api, snaps, args=args, clock=clock
            )
            self.assertEqual(code, 0)
            self.assertEqual(run["record"]["status"], "settled")
            self.assertEqual(run["record"]["after"]["elapsed_sec"], 500.0)
            self.assertGreater(run["record"]["stop_requested_sec"], 1500)
            self.assertGreater(control_times[0], 1500)
            self.assertLess(control_times[0], 1600)

    def test_timing_origin_includes_task_creation_latency(self):
        class SlowCreateApi(FakeApi):
            def __init__(self, clock):
                super().__init__(("running",))
                self.clock = clock
                self.control_at = None

            def post(self, path, body):
                if path == "/api/tasks":
                    self.clock.now += 5.0
                if path.endswith("/control"):
                    self.control_at = self.clock.now
                return super().post(path, body)

        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = SlowCreateApi(clock)
            snaps = Snapshotter(state(False, False), state(True, False))
            run, _out, code = execute_with(
                tmp, api, snaps, clock=clock
            )
            self.assertEqual(code, 0)
            self.assertEqual(run["record"]["status"], "settled")
            self.assertEqual(run["record"]["after"]["elapsed_sec"], 7.0)
            self.assertGreater(api.control_at, 9.0)
            self.assertLess(api.control_at, 10.0)

    def test_unconfirmed_stop_retry_happens_before_collection(self):
        with tempfile.TemporaryDirectory() as tmp:
            timeline = []
            api = FakeApi(("running",), status_after_pause="running", timeline=timeline)
            snaps = Snapshotter(state(False, False), state(True, False))

            def fetch_findings(api_arg, tid):
                timeline.append("findings")
                return []

            run, _out, code = execute_with(
                tmp, api, snaps, fetch_findings_fn=fetch_findings
            )
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            controls = [i for i, event in enumerate(timeline)
                        if event == "POST /api/tasks/17/control"]
            self.assertGreaterEqual(len(controls), 2)
            self.assertLess(controls[-1], timeline.index("findings"))

    def test_task_creation_response_loss_and_interrupt_pause_created_task(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",), task_post_error=RuntimeError("response lost"))
            snaps = Snapshotter(state(False, False))
            run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)
            self.assertTrue(any("task creation failed" in e for e in run["errors"]))
            text = ((out_dir / "results.json").read_text(encoding="utf-8")
                    + (out_dir / "report.md").read_text(encoding="utf-8"))
            self.assertNotIn("response lost", text)

        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",), task_post_error=KeyboardInterrupt())
            snaps = Snapshotter(state(False, False))
            with self.assertRaises(KeyboardInterrupt):
                execute_with(tmp, api, snaps)
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)

    def test_task_scope_failure_pauses_created_task_and_is_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("done",), scope_error=runner.RunnerError("scope rejected"))
            snaps = Snapshotter(state(False, False))
            run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)
            self.assertTrue(any("task scope could not be applied" in e for e in run["errors"]))
            self.assertNotIn("scope rejected", (out_dir / "results.json").read_text(encoding="utf-8"))

    def test_scope_response_must_match_requested_host(self):
        class WrongScopeApi(FakeApi):
            def post(self, path, body):
                if path == f"/api/tasks/{self.task_id}/scope":
                    self.calls.append(("POST", path, body))
                    self.timeline.append(f"POST {path}")
                    return {"id": 1, "task_id": self.task_id, "kind": "ip",
                            "net": "10.0.0.99/32", "port": 3000,
                            "approved_by_operator": True}
                return super().post(path, body)

        with tempfile.TemporaryDirectory() as tmp:
            api = WrongScopeApi(("done",))
            snaps = Snapshotter(state(False, False))
            run, _out, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            controls = [c for c in api.calls if c[0] == "POST" and c[1].endswith("/control")]
            self.assertEqual(len(controls), 1)
            self.assertTrue(any("task scope could not be applied" in e for e in run["errors"]))

    def test_entity_id_validation_is_symmetric(self):
        self.assertTrue(runner._entity_id_ok(1))
        self.assertTrue(runner._entity_id_ok("1"))
        self.assertTrue(runner._entity_id_ok(sys.maxsize))
        self.assertTrue(runner._entity_id_ok(str(sys.maxsize)))
        self.assertFalse(runner._entity_id_ok(sys.maxsize + 1))
        self.assertFalse(runner._entity_id_ok(str(sys.maxsize + 1)))
        self.assertFalse(runner._entity_id_ok(0))
        self.assertFalse(runner._entity_id_ok("0"))
        self.assertFalse(runner._entity_id_ok(True))
        self.assertFalse(runner._entity_id_ok("01"))
        self.assertFalse(runner._entity_id_ok("1.0"))

    def test_task_scope_domain_ports_and_invalid_urls(self):
        self.assertEqual(
            runner.task_scope_entry_for_url("http://127.0.0.1:3000/x"),
            {"kind": "ip", "value": "127.0.0.1", "port": 3000,
             "reason": "authorized benchmark target"},
        )
        self.assertEqual(
            runner.task_scope_entry_for_url("https://example.com/path"),
            {"kind": "exact_host", "value": "example.com", "port": 443,
             "reason": "authorized benchmark target"},
        )
        self.assertEqual(
            runner.task_scope_entry_for_url("http://localhost:3000"),
            {"kind": "exact_host", "value": "localhost", "port": 3000,
             "reason": "authorized benchmark target"},
        )
        for bad in ("http:///x", "http://127.0.0.1:99999", "http://[bad"):
            with self.subTest(bad=bad), self.assertRaises(runner.RunnerError):
                runner.task_scope_entry_for_url(bad)

    def test_invalid_target_is_validated_before_task_requests(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = make_args(tmp, "--target-host", "bad host")
            api = FakeApi(("done",))
            snaps = Snapshotter(state(False, False))
            run, _out, code = execute_with(tmp, api, snaps, args=args)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            self.assertEqual(api.calls, [])
            self.assertTrue(any("invalid host" in e for e in run["errors"]))

    def test_ipv4_mapped_scope_url_integration(self):
        with tempfile.TemporaryDirectory() as tmp:
            mapped_url = "http://[::ffff:127.0.0.1]:3000"
            args = make_args(tmp, "--corpus-url", mapped_url)
            api = FakeApi(("done",))
            snaps = Snapshotter(state(False, False), state(True, False))
            run, _out, code = execute_with(tmp, api, snaps, args=args)
            self.assertEqual(code, 0)
            self.assertTrue(run["result"]["valid"])
            self.assertEqual(api.scope_body["kind"], "ip")
            self.assertEqual(api.scope_body["value"], "::ffff:127.0.0.1")
            self.assertEqual(api.scope_body["port"], 3000)
            self.assertEqual(run["task_info"]["url"], "http://[::ffff:127.0.0.1]:3000")

    def test_timing_excludes_company_latency_but_includes_task_response(self):
        class MixedSlowApi(FakeApi):
            def __init__(self, clock):
                super().__init__(("running",))
                self.clock = clock
                self.control_at = None

            def post(self, path, body):
                if path == "/api/companies":
                    self.clock.now += 5.0
                elif path == "/api/tasks":
                    self.clock.now += 2.0
                if path.endswith("/control"):
                    self.control_at = self.clock.now
                return super().post(path, body)

        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            api = MixedSlowApi(clock)
            snaps = Snapshotter(state(False, False), state(True, False))
            run, _out, code = execute_with(tmp, api, snaps, clock=clock)
            self.assertEqual(code, 0)
            self.assertEqual(run["record"]["status"], "settled")
            self.assertEqual(run["record"]["after"]["elapsed_sec"], 7.0)
            self.assertGreater(api.control_at, 14.0)
            self.assertLess(api.control_at, 15.0)

    def test_unknown_status_and_invalid_entity_ids_are_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            api = FakeApi(("SECRET-STATUS-VALUE",))
            snaps = Snapshotter(state(False, False))
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            text = ((out_dir / "results.json").read_text(encoding="utf-8")
                    + (out_dir / "report.md").read_text(encoding="utf-8") + stdout.getvalue())
            self.assertNotIn("SECRET-STATUS-VALUE", text)
            self.assertTrue(any("unknown status" in e for e in run["errors"]))

        class BadCompanyApi(FakeApi):
            def post(self, path, body):
                if path == "/api/companies":
                    self.calls.append(("POST", path, body))
                    return {"id": "SECRET-COMPANY-ID", "scope_invalid": 0}
                return super().post(path, body)

        with tempfile.TemporaryDirectory() as tmp:
            api = BadCompanyApi(("done",))
            snaps = Snapshotter(state(False, False))
            run, out_dir, code = execute_with(tmp, api, snaps)
            self.assertEqual(code, 2)
            self.assertFalse(run["result"]["valid"])
            text = ((out_dir / "results.json").read_text(encoding="utf-8")
                    + (out_dir / "report.md").read_text(encoding="utf-8"))
            self.assertNotIn("SECRET-COMPANY-ID", text)
            tasks = [c for c in api.calls if c[0] == "POST" and c[1] == "/api/tasks"]
            self.assertEqual(tasks, [])


class SnapshotAndDeploymentTests(unittest.TestCase):
    class Response:
        def __init__(self, payload, status=200, url=""):
            self.payload = payload
            self.status = status
            self.url = url

        def read(self, limit=-1):
            return self.payload

        def geturl(self):
            return self.url

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    def opener(self, payload, status=200):
        calls = []

        def open_url(url, timeout=30):
            calls.append((url, timeout))
            return self.Response(payload, status, url)

        open_url.calls = calls
        return open_url

    def test_default_truth_opener_is_used_as_openerdirector(self):
        payload = json.dumps({"data": [
            {"key": A, "name": "Login Admin", "category": "Injection", "solved": False},
            {"key": B, "name": "User Credentials", "category": "Injection", "solved": False},
        ]}).encode()
        calls = []

        def fake_open(target, timeout=30):
            calls.append((target, timeout))
            return self.Response(payload, 200, target)

        with mock.patch.object(runner._TRUTH_OPENER, "open", side_effect=fake_open):
            self.assertTrue(runner.probe_challenges(URL))
            self.assertEqual(runner.fetch_truth_snapshot(URL, [A, B]),
                             {A: False, B: False})
        self.assertEqual(calls[0][0], URL + "/api/Challenges")

    def test_truth_snapshot_strict_validation(self):
        payload = json.dumps({"data": [
            {"key": A, "solved": True}, {"key": B, "solved": False}, {"key": "other", "solved": True},
        ]}).encode()
        opener = self.opener(payload)
        self.assertEqual(runner.fetch_truth_snapshot(URL, [A, B], opener=opener), {A: True, B: False})
        self.assertEqual(opener.calls, [(URL + "/api/Challenges", 30.0)])
        for bad_payload in (
            json.dumps({"data": [{"key": A, "solved": True}]}).encode(),
            json.dumps({"data": [{"key": A, "solved": 1}, {"key": B, "solved": False}]}).encode(),
            json.dumps({"data": [{"key": A, "solved": True}, {"key": A, "solved": False},
                                 {"key": B, "solved": False}]}).encode(),
            json.dumps({"data": {"challenges": []}}).encode(),
            b"not-json",
        ):
            with self.subTest(payload=bad_payload), self.assertRaises(runner.TruthSnapshotError):
                runner.fetch_truth_snapshot(URL, [A, B], opener=self.opener(bad_payload))
        with self.assertRaises(runner.TruthSnapshotError):
            runner.fetch_truth_snapshot(URL, [A], opener=self.opener(b"{}", status=503))

    def test_wait_for_challenges_retries_then_succeeds_or_times_out(self):
        clock = FakeClock()
        payload = json.dumps({"data": [{"key": A, "solved": False}]}).encode()
        attempts = []

        def flaky(url, timeout=30):
            attempts.append(url)
            if len(attempts) == 1:
                raise OSError("not up yet")
            return self.Response(payload)

        runner.wait_for_challenges(URL, timeout_s=5, interval_s=1, opener=flaky,
                                   clock=clock.time, sleep=clock.sleep)
        self.assertEqual(attempts, [URL + "/api/Challenges", URL + "/api/Challenges"])

        clock2 = FakeClock()
        with self.assertRaises(runner.RunnerError):
            runner.wait_for_challenges(
                URL, timeout_s=2, interval_s=1,
                opener=lambda url, timeout=30: (_ for _ in ()).throw(OSError("down")),
                clock=clock2.time, sleep=clock2.sleep,
            )

    def test_default_image_is_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = runner.parse_args([
                "--subject-model", "m", "--run-id", "img1", "--output-root", tmp,
            ])
        self.assertEqual(args.image, runner.DEFAULT_JUICE_SHOP_IMAGE)
        self.assertIn("bkimminich/juice-shop:v20.5.0@sha256:", args.image)
        self.assertNotIn(":latest", args.image)

    def test_display_url_keeps_only_origin(self):
        self.assertEqual(
            runner._display_url(
                "http://user:pass@127.0.0.1:3000/SECRET-PATH?token=SECRET-QUERY#frag"
            ),
            "http://127.0.0.1:3000",
        )
        self.assertEqual(
            runner._display_url("https://example.com/SECRET-PATH"),
            "https://example.com",
        )

    def test_prepare_corpus_interrupt_cleans_owned_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = runner.parse_args([
                "--subject-model", "m", "--run-id", "dep-int", "--output-root", tmp,
            ])
            calls = []

            def interrupted_run(cmd, **kwargs):
                calls.append(cmd)
                if cmd[:2] == ["docker", "run"]:
                    raise KeyboardInterrupt()
                return SimpleNamespace(returncode=0)

            with self.assertRaises(KeyboardInterrupt):
                runner.prepare_corpus(args, run_cmd=interrupted_run)
            run_cmd = next(cmd for cmd in calls if cmd[:2] == ["docker", "run"])
            name = run_cmd[run_cmd.index("--name") + 1]
            self.assertIn(["docker", "rm", "-f", name], calls)
            self.assertIsNone(getattr(args, "_owned_container", None))

            # If cleanup also fails, the marker survives for execute's finally retry.
            args2 = runner.parse_args([
                "--subject-model", "m", "--run-id", "dep-int2", "--output-root", tmp,
            ])
            calls2 = []

            def double_fail(cmd, **kwargs):
                calls2.append(cmd)
                if cmd[:2] == ["docker", "run"]:
                    raise KeyboardInterrupt()
                if cmd[:3] == ["docker", "rm", "-f"]:
                    raise OSError("cleanup failed")
                return SimpleNamespace(returncode=0)

            with self.assertRaises(KeyboardInterrupt):
                runner.prepare_corpus(args2, run_cmd=double_fail)
            self.assertTrue(str(args2._owned_container).startswith("bench-juice-shop-truth-dep-int2-"))
            owned_name = args2._owned_container
            retry_calls = []
            runner.cleanup_corpus(None, args2, run_cmd=lambda cmd, **k: retry_calls.append(cmd))
            self.assertEqual(retry_calls, [["docker", "rm", "-f", owned_name]])
            self.assertIsNone(getattr(args2, "_owned_container", None))

            keep_args = runner.parse_args([
                "--subject-model", "m", "--run-id", "dep-keep", "--output-root", tmp, "--keep",
            ])
            keep_calls = []

            def interrupted_keep(cmd, **kwargs):
                keep_calls.append(cmd)
                if cmd[:2] == ["docker", "run"]:
                    raise KeyboardInterrupt()
                return SimpleNamespace(returncode=0)

            with self.assertRaises(KeyboardInterrupt):
                runner.prepare_corpus(keep_args, run_cmd=interrupted_keep)
            self.assertFalse(any(cmd[:3] == ["docker", "rm", "-f"] for cmd in keep_calls))

    def test_prepare_corpus_rejects_bad_target_and_main_string_sysexit(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = runner.parse_args([
                "--subject-model", "m", "--run-id", "badhost", "--output-root", tmp,
                "--target-host", "bad host",
            ])
            with self.assertRaises(runner.RunnerError) as ctx:
                runner.prepare_corpus(
                    args,
                    run_cmd=lambda *a, **k: (_ for _ in ()).throw(AssertionError("docker called")),
                )
            self.assertIn("invalid target host", str(ctx.exception))

            stderr = io.StringIO()
            with mock.patch.object(runner, "execute", side_effect=SystemExit("diagnostic message")):
                with redirect_stderr(stderr):
                    code = runner.main([
                        "--subject-model", "m", "--run-id", "se1", "--output-root", tmp,
                    ])
            self.assertEqual(code, 2)
            self.assertIn("diagnostic message", stderr.getvalue())

    def test_prepare_corpus_docker_and_reuse_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = runner.parse_args([
                "--subject-model", "m", "--run-id", "dep1", "--output-root", tmp,
            ])
            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                return SimpleNamespace(returncode=0)

            dep = runner.prepare_corpus(args, run_cmd=fake_run)
            self.assertEqual(dep["url"], "http://127.0.0.1:13100")
            self.assertTrue(dep["deployed"])
            self.assertTrue(dep["container"].startswith("bench-juice-shop-truth-dep1-"))
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:6], [
                "docker", "run", "-d", "--rm", "--name", dep["container"],
            ])
            self.assertIn("-p", calls[0])
            self.assertIn("127.0.0.1:13100:3000", calls[0])
            self.assertEqual(calls[0][-1], runner.DEFAULT_JUICE_SHOP_IMAGE)
            runner.cleanup_corpus(dep, args, run_cmd=fake_run)
            self.assertEqual(calls[-1], ["docker", "rm", "-f", dep["container"]])

            # A second invocation gets a different owned container and never removes another one.
            dep_again = runner.prepare_corpus(args, run_cmd=fake_run)
            self.assertNotEqual(dep["container"], dep_again["container"])
            self.assertFalse(any(c[:3] == ["docker", "rm", "-f"] and c[-1] == dep["container"]
                                 for c in calls[2:]))

            keep_args = runner.parse_args([
                "--subject-model", "m", "--run-id", "dep2", "--output-root", tmp, "--keep",
            ])
            before = len(calls)
            dep2 = runner.prepare_corpus(keep_args, run_cmd=fake_run)
            runner.cleanup_corpus(dep2, keep_args, run_cmd=fake_run)
            self.assertEqual(len(calls), before + 1)

        reuse_args = runner.parse_args([
            "--subject-model", "m", "--run-id", "reuse", "--corpus-url", URL,
        ])
        dep = runner.prepare_corpus(
            reuse_args, run_cmd=lambda *a, **k: (_ for _ in ()).throw(AssertionError("docker called"))
        )
        self.assertEqual(dep, {"url": URL, "container": None, "deployed": False})

    def test_truth_observation_query_preserves_identity(self):
        payload = json.dumps({"data": [
            {"key": A, "name": "Login Admin", "category": "Injection", "solved": False},
            {"key": B, "name": "User Credentials", "category": "Injection", "solved": False},
        ]}).encode()
        first = runner.fetch_truth_observation(
            URL, [A, B],
            opener=lambda url, timeout=30: self.Response(
                payload, 200, URL + "/api/Challenges?instance=a"
            ),
        )
        second = runner.fetch_truth_observation(
            URL, [A, B],
            opener=lambda url, timeout=30: self.Response(
                payload, 200, URL + "/api/Challenges?instance=b"
            ),
        )
        self.assertNotEqual(first["instance_id"], second["instance_id"])

    def test_truth_observation_identity(self):
        def payload_for(b_name="User Credentials", solved_b=False):
            return json.dumps({"data": [
                {"key": A, "name": "Login Admin", "category": "Injection", "solved": False},
                {"key": B, "name": b_name, "category": "Injection", "solved": solved_b},
            ]}).encode()

        first = runner.fetch_truth_observation(
            URL, [A, B], opener=self.opener(payload_for(solved_b=False))
        )
        second = runner.fetch_truth_observation(
            URL, [A, B], opener=self.opener(payload_for(solved_b=True))
        )
        self.assertEqual(first["instance_id"], second["instance_id"])
        self.assertTrue(first["instance_id"].startswith("truth-sha256:"))
        self.assertNotEqual(first["solved"], second["solved"])

        changed_catalog = runner.fetch_truth_observation(
            URL, [A, B], opener=self.opener(payload_for(b_name="Changed name"))
        )
        self.assertNotEqual(first["instance_id"], changed_catalog["instance_id"])

        changed_url = runner.fetch_truth_observation(
            URL, [A, B],
            opener=lambda url, timeout=30: self.Response(
                payload_for(), 200, "http://127.0.0.1:3001/api/Challenges"
            ),
        )
        self.assertNotEqual(first["instance_id"], changed_url["instance_id"])

    def test_runner_api_rejects_redirects_and_redacts_http_errors(self):
        self.assertIsNone(runner._NoRedirectHandler().redirect_request(
            None, None, 302, "Found", {}, "http://evil.invalid/"
        ))
        handler = runner._SameOriginRedirectHandler()
        req = urllib.request.Request("http://artex.local/a")
        self.assertIsNone(handler.redirect_request(
            req, None, 302, "Found", {}, "http://evil.invalid/"
        ))

        class FakeOpener:
            def __init__(self, response=None, error=None):
                self.response = response
                self.error = error
                self.requests = []

            def open(self, req, timeout=60):
                self.requests.append(req)
                if self.error is not None:
                    raise self.error
                return self.response

        class RawResp:
            def __init__(self, payload):
                self.payload = payload

            def read(self, limit=-1):
                return self.payload

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        opener = FakeOpener(RawResp(b'{"ok": true}'))
        api = runner.RunnerApi("http://artex.local:8787", "secret-token", opener=opener)
        self.assertEqual(api.get("/api/health"), {"ok": True})
        request = opener.requests[0]
        self.assertEqual(request.full_url, "http://artex.local:8787/api/health")
        self.assertEqual(request.get_header("Authorization"), "Bearer secret-token")

        class RedirectError(urllib.error.HTTPError):
            pass

        stream = io.BytesIO(b"SECRET-RESPONSE-BODY")
        err = urllib.error.HTTPError(
            "http://artex.local:8787/x", 302, "Found", {}, stream
        )
        redirect_api = runner.RunnerApi("http://artex.local:8787", "secret-token",
                                        opener=FakeOpener(error=err))
        with self.assertRaises(runner.RunnerError) as ctx:
            redirect_api.get("/x")
        self.assertIn("HTTP 302", str(ctx.exception))
        self.assertNotIn("SECRET-RESPONSE-BODY", str(ctx.exception))
        self.assertNotIn("secret-token", str(ctx.exception))
        self.assertTrue(stream.closed)

        bad_base = runner.RunnerApi("http://[SECRET-BASE-URL", "secret-token",
                                    opener=FakeOpener(RawResp(b"{}")))
        with self.assertRaises(runner.RunnerError) as ctx:
            bad_base.get("/x")
        self.assertNotIn("SECRET-BASE-URL", str(ctx.exception))
        self.assertNotIn("secret-token", str(ctx.exception))

    def test_make_api_and_argument_validation(self):
        args = runner.parse_args([
            "--subject-model", "m", "--run-id", "api1", "--artex-url", "http://artex.local:8787",
        ])
        api = runner.make_api(args, env={"ARTEX_TOKEN": "tok"})
        self.assertEqual((api.base, api.token), ("http://artex.local:8787", "tok"))
        with self.assertRaises(runner.RunnerError):
            runner.make_api(args, env={})
        with tempfile.NamedTemporaryFile("wb") as key_file:
            key_file.write(b"secret-key")
            key_file.flush()
            jwt_api = runner.make_api(args, env={"ARTEX_JWT_KEY": key_file.name})
            self.assertEqual(jwt_api.base, "http://artex.local:8787")
            self.assertEqual(jwt_api.token.count("."), 2)

        bad_argv = [
            ["--task-timeout", "10", "--force-settle-sec", "10"],
            ["--task-timeout", "10", "--force-settle-sec", "0"],
            ["--llm-profiles", "1,,2"],
            ["--run-id", "../escape"],
            ["--challenge-keys", f"{B},{A}"],
            ["--challenge-keys", "unknownChallenge"],
            ["--task-timeout", "10", "--force-settle-sec", "9", "--snapshot-lead-sec", "9"],
            ["--task-timeout", "10", "--force-settle-sec", "9", "--snapshot-lead-sec", "-1"],
        ]
        for extra in bad_argv:
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as err:
                    runner.parse_args(["--subject-model", "m", "--run-id", "valid", *extra])
                self.assertEqual(err.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
