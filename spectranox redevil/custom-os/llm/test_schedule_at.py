#!/usr/bin/env python3
"""
Tests for the one-shot timed scheduler (`schedule_automation` action "at").

Covers the pure, cross-platform pieces so they run anywhere:
  1. parse_schedule_time: plain-English and absolute times -> a single run time.
  2. build_oneshot_job: the self-removing script + the two tagged crontab lines.
  3. schedule_automation_action("at", ...): routing, time echo, and the off-OS guard.
  4. The CLI action aliasing that turns an AI "at"/"when" call into action "at".
"""

from __future__ import annotations

import importlib.util
import sys
import unittest
from datetime import datetime
from pathlib import Path

LLM_DIR = Path(__file__).resolve().parent
if str(LLM_DIR) not in sys.path:
    sys.path.insert(0, str(LLM_DIR))

import spectranox_os_actions as osa  # noqa: E402

CLI_SPEC = importlib.util.spec_from_file_location("spectranox_cli_sched_test", LLM_DIR / "spectranox-cli.py")
assert CLI_SPEC and CLI_SPEC.loader
cli = importlib.util.module_from_spec(CLI_SPEC)
CLI_SPEC.loader.exec_module(cli)

# Tuesday 24 Dec 2026, 14:00 local — a fixed "now" so time math is deterministic.
NOW = datetime(2026, 12, 24, 14, 0, 0)


class TestParseScheduleTime(unittest.TestCase):
    def _cron(self, text):
        r = osa.parse_schedule_time(text, now=NOW)
        self.assertTrue(r["ok"], f"{text!r} -> {r}")
        return r

    def test_clock_time_today_when_still_ahead(self):
        r = self._cron("5pm today")
        self.assertEqual(r["cron"], "0 17 24 12 *")
        self.assertEqual(r["seconds_until"], 3 * 3600)

    def test_bare_clock_time_still_ahead_is_today(self):
        self.assertEqual(self._cron("5pm")["cron"], "0 17 24 12 *")
        self.assertEqual(self._cron("17:00")["cron"], "0 17 24 12 *")
        self.assertEqual(self._cron("5:30 pm")["cron"], "30 17 24 12 *")

    def test_bare_clock_time_already_past_rolls_to_tomorrow(self):
        # 9am already gone at 14:00 -> next day.
        self.assertEqual(self._cron("9am")["cron"], "0 9 25 12 *")

    def test_explicit_today_in_the_past_is_refused(self):
        r = osa.parse_schedule_time("9am today", now=NOW)
        self.assertFalse(r["ok"])
        self.assertIn("passed", r["error"].lower())

    def test_tomorrow_with_time(self):
        self.assertEqual(self._cron("tomorrow 9am")["cron"], "0 9 25 12 *")
        self.assertEqual(self._cron("tomorrow at 6:15pm")["cron"], "15 18 25 12 *")

    def test_relative_in_units(self):
        self.assertEqual(self._cron("in 2 hours")["seconds_until"], 7200)
        self.assertEqual(self._cron("in 30 min")["seconds_until"], 1800)
        # Cron is minute-granular, so a sub-minute delay rounds UP to the next whole
        # minute (120s), never down — a job must not fire before the asked moment.
        self.assertEqual(self._cron("in 90 seconds")["seconds_until"], 120)
        self.assertEqual(self._cron("2h")["seconds_until"], 7200)

    def test_iso_absolute(self):
        self.assertEqual(self._cron("2026-12-24 17:30")["cron"], "30 17 24 12 *")
        self.assertEqual(self._cron("2026-12-25T06:00")["cron"], "0 6 25 12 *")

    def test_iso_in_the_past_refused(self):
        self.assertFalse(osa.parse_schedule_time("2020-01-01 09:00", now=NOW)["ok"])

    def test_noon_and_tonight(self):
        self.assertEqual(self._cron("tonight")["cron"], "0 20 24 12 *")
        # noon already past at 14:00 -> tomorrow noon
        self.assertEqual(self._cron("noon")["cron"], "0 12 25 12 *")

    def test_leading_filler_words(self):
        self.assertEqual(self._cron("at 5pm today")["cron"], "0 17 24 12 *")

    def test_empty_and_garbage(self):
        self.assertFalse(osa.parse_schedule_time("", now=NOW)["ok"])
        self.assertFalse(osa.parse_schedule_time("sometime soonish", now=NOW)["ok"])

    def test_imminent_time_bumps_to_next_minute(self):
        # Asking for "now" should never produce a cron in the past.
        r = osa.parse_schedule_time("in 1 second", now=NOW)
        self.assertTrue(r["ok"])
        self.assertGreaterEqual(r["seconds_until"], 1)


class TestBuildOneshotJob(unittest.TestCase):
    def test_self_removing_script_and_lines(self):
        job = osa.build_oneshot_job(
            "scan_example", "spectranox scan example.com",
            "Your scan of example.com is ready.", "0 17 24 12 *", "/home/spectranox/.spectranox/scheduled")
        self.assertEqual(job["script_path"], "/home/spectranox/.spectranox/scheduled/scan_example.sh")
        # The command runs, the user is told, and the job deletes itself from crontab + disk.
        self.assertIn("spectranox scan example.com", job["script"])
        self.assertIn("notify-send", job["script"])
        self.assertIn("crontab -", job["script"])
        self.assertIn("rm -f", job["script"])
        self.assertIn("SPECTRANOX_ONCE:scan_example", job["script"])
        # Crontab lines: a name tag `list` can see, then the dated one-shot entry.
        self.assertEqual(job["tag_line"], "# SPECTRANOX_AUTO:scan_example")
        self.assertTrue(job["entry_line"].startswith("0 17 24 12 * /bin/bash "))
        self.assertIn("# SPECTRANOX_ONCE:scan_example", job["entry_line"])

    def test_single_command_output_is_saved(self):
        job = osa.build_oneshot_job("s", "spectranox scan x.com", "done", "0 8 1 1 *", "/tmp/s")
        self.assertEqual(len(job["result_files"]), 1)
        self.assertIn("01-spectranox.log", job["result_files"][0])
        self.assertIn(job["result_files"][0], job["script"])

    def test_multiple_tools_run_in_order_each_result_saved(self):
        # "run nmap, zap and burp at 5pm" -> one job, three tools, three result files.
        cmds = [
            "nmap -sV -oN ~/nmap.txt example.com",
            "zaproxy -cmd -quickurl http://example.com -quickout ~/zap.html",
            "java -jar burp.jar --headless --scan http://example.com",
        ]
        job = osa.build_oneshot_job("vuln_sweep", cmds, "3 tools done", "0 17 24 12 *", "/home/spectranox/.spectranox/scheduled")
        self.assertEqual(job["commands"], cmds)
        self.assertEqual(len(job["result_files"]), 3)
        # Each tool's output goes to its own numbered log, in order.
        self.assertIn("01-nmap.log", job["result_files"][0])
        self.assertIn("02-zaproxy.log", job["result_files"][1])
        self.assertIn("03-java.log", job["result_files"][2])
        # Every command appears in the script, and each is redirected to its own log.
        for c in cmds:
            self.assertIn(c, job["script"])
        for f in job["result_files"]:
            self.assertIn(f, job["script"])
        # Still one self-removing job with the shared tag + dated entry.
        self.assertEqual(job["tag_line"], "# SPECTRANOX_AUTO:vuln_sweep")
        self.assertIn("# SPECTRANOX_ONCE:vuln_sweep", job["entry_line"])

    def test_command_with_quotes_does_not_break_summary_line(self):
        # A tool command that itself contains single quotes must not break the summary
        # header/footer lines (they are shlex-quoted, run verbatim only inside `{ ... ; }`).
        tricky = "sh -c 'echo found; exit 7'"
        job = osa.build_oneshot_job("t", [tricky], "done", "0 8 1 1 *", "/tmp/s")
        # The command runs verbatim...
        self.assertIn("{ " + tricky + " ; }", job["script"])
        # ...and the header is a single safely-quoted printf argument, not raw inline quotes.
        self.assertIn("printf '%s\\n' ", job["script"])
        self.assertNotIn(f"echo '=== [1] sh: {tricky}'", job["script"])

    def test_list_tag_prefix_matches_recurring_jobs(self):
        # One-shots use the same `# SPECTRANOX_AUTO:` tag as add_cron, so `list` shows both.
        job = osa.build_oneshot_job("j", "true", "done", "0 8 1 1 *", "/tmp/s")
        self.assertTrue(job["tag_line"].startswith("# SPECTRANOX_AUTO:"))


class TestScheduleAutomationAtAction(unittest.TestCase):
    def test_at_echoes_resolved_time_even_off_os(self):
        # Off Spectranox OS (e.g. this dev PC) there is no crontab, but the action still
        # resolves and reports WHEN it would run, and says it only runs on the OS.
        res = osa.schedule_automation_action("at", at="tomorrow at 5pm", command="spectranox scan example.com")
        self.assertIn("when_human", res)
        self.assertIn("cron", res)
        self.assertEqual(res["cron"], osa.parse_schedule_time("tomorrow at 5pm")["cron"])

    def test_at_rejects_unparseable_time(self):
        res = osa.schedule_automation_action("at", at="whenever", command="true")
        self.assertFalse(res["ok"])
        self.assertIn("understood", res["error"].lower())

    def test_at_needs_a_time(self):
        res = osa.schedule_automation_action("at", command="true")
        self.assertFalse(res["ok"])

    def test_at_accepts_a_tool_batch(self):
        res = osa.schedule_automation_action(
            "at", at="tomorrow at 5pm",
            commands=["nmap -sV example.com", "zaproxy -cmd -quickurl http://example.com"])
        # Off-OS it still resolves the time and echoes the batch it would run.
        self.assertEqual(res["cron"], osa.parse_schedule_time("tomorrow at 5pm")["cron"])
        self.assertEqual(len(res["commands"]), 2)


class TestCliAtAliasing(unittest.TestCase):
    def test_time_words_route_to_at(self):
        # The model may emit action "at"/"run_at"/"once"/"defer", or an ambiguous "schedule"
        # with a plain-English time; all must become the one-shot "at" action, not cron.
        for action in ("at", "run_at", "once", "schedule", "defer"):
            tc = cli._normalize_tool_call({
                "tool": "schedule_automation", "action": action,
                "at": "5pm today", "command": "spectranox scan example.com"})
            self.assertEqual(tc["action"], "at", f"action={action!r} -> {tc}")

    def test_when_field_without_action_routes_to_at(self):
        tc = cli._normalize_tool_call({
            "tool": "schedule_automation", "when": "tomorrow 9am", "command": "spectranox scan x.com"})
        self.assertEqual(tc["action"], "at")

    def test_five_field_schedule_stays_recurring(self):
        tc = cli._normalize_tool_call({
            "tool": "schedule_automation", "action": "schedule",
            "schedule": "0 8 * * *", "command": "spectranox scan x.com"})
        self.assertEqual(tc["action"], "add_cron")

    def test_delay_only_stays_remind(self):
        tc = cli._normalize_tool_call({
            "tool": "schedule_automation", "delay_seconds": 300, "message": "stretch"})
        self.assertEqual(tc["action"], "remind")


if __name__ == "__main__":
    unittest.main()
