"""No lab, model or network required. Every URL below is synthetic."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from test_spectranox_cli import cli


class StudentPrivacy(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.gr = cli.GuardrailEngine(Path(tmp) / "policy.json")
        self.gr.policy["tools"]["browser_open_and_study"]["mode"] = "allow"
        self.gr.policy["tools"]["open_app"]["mode"] = "allow"
        self.gr.policy["network_scope"]["ask_on_private_ips"] = False
        self.audit = self.enterContext(mock.patch.object(self.gr, "log_audit"))
        self.enterContext(mock.patch.object(cli, "ACTIVE_GUARDRAILS", self.gr))
        self.enterContext(mock.patch.object(cli, "GuardrailEngine", return_value=self.gr))
        self.enterContext(mock.patch.object(cli, "_student_redevil", return_value=Path("spectranox-redevil")))
        for name in ("detect_ollama", "stream_ollama_chat", "execute_targeted_action",
                     "get_customization_manager", "read_local_path", "find_rag_script"):
            self.enterContext(mock.patch.object(cli, name, side_effect=AssertionError(name)))
        self.output = self.enterContext(mock.patch("builtins.print"))
        self.launch = self.enterContext(mock.patch.object(cli.subprocess, "run"))
        self.launch.return_value = subprocess.CompletedProcess([], 0, b"--student-stdin")

    def test_url_only_on_stdin(self):
        url = "http://127.0.0.1:8901/course/example"
        with mock.patch("builtins.input", return_value=url), mock.patch.dict(
                os.environ, {"SPECTRANOX_PRIVATE": "test", "HTTP_PROXY": "test"}):
            self.assertEqual(cli.main(["student"]), 0)
        self.assertEqual(self.launch.call_count, 2)
        probe, run = self.launch.call_args_list
        self.assertEqual(probe.args[0][-1], "--help")
        self.assertEqual(run.args[0], ["spectranox-redevil", "--student-stdin"])
        self.assertEqual(run.kwargs["input"], url.encode())
        self.assertEqual(run.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(run.kwargs["stderr"], subprocess.DEVNULL)
        self.assertFalse(Path(run.kwargs["cwd"]).exists())
        self.assertNotIn("SPECTRANOX_PRIVATE", run.kwargs["env"])
        self.assertNotIn("HTTP_PROXY", run.kwargs["env"])
        self.assertNotIn("/course/", str(self.audit.call_args_list))
        self.assertNotIn("/course/", str(self.output.call_args_list))

    def test_reject_bad_input_without_fallback(self):
        for url in ("", "file:///fixture", "http://localhost:0", "http://localhost:99999",
                    "http://localhost.evil", "http://user@localhost", "http://localhost/?q=private",
                    "http://localhost/#private", "http://localhost\\path", "https://example.org/",
                    "http://169.254.169.254", "http://127.1", "http://localhost/\nextra"):
            with self.subTest(url=url), mock.patch("builtins.input", return_value=url):
                self.assertEqual(cli.run_student_session(self.gr), 1)
        self.launch.assert_not_called()
        self.audit.assert_not_called()

    def test_old_build_never_receives_url(self):
        self.launch.return_value = subprocess.CompletedProcess([], 0, b"ordinary browser")
        with mock.patch("builtins.input", return_value="https://192.168.1.10:8443/path"):
            self.assertEqual(cli.main(["ask", "open my ctf lab"]), 1)
        self.launch.assert_called_once()
        self.assertNotIn("input", self.launch.call_args.kwargs)

    def test_policy_blocks_even_when_auto_yes(self):
        with mock.patch("builtins.input", return_value="http://[::1]/"):
            self.gr.policy["network_scope"]["block_private_ips"] = True
            self.assertEqual(cli.main(["--yes", "student"]), 1)
            self.gr.policy["network_scope"]["block_private_ips"] = False
            self.gr.policy["tools"]["open_app"]["mode"] = "deny"
            self.assertEqual(cli.main(["--yes", "student"]), 1)
            self.assertEqual(cli.main(["--no-browser", "student"]), 1)
        self.launch.assert_not_called()

    def test_no_chat_or_model_history(self):
        history = [{"role": "user", "content": "prior"}]
        with mock.patch("builtins.input", return_value="http://localhost:8080/"):
            self.assertIs(cli.run_agentic_turn("/student", history, "fixture", "fixture"), history)
        self.assertEqual(self.launch.call_count, 2)
        self.assertEqual(len(history), 1)
        self.launch.reset_mock()
        self.audit.reset_mock()
        for text in ("CTF project private-example", "/student private-example",
                     "capture the flag private-example"):
            self.assertIs(cli.run_agentic_turn(text, history, "fixture", "fixture"), history)
            self.assertFalse(self.gr.check_user_prompt(text)[0])
            self.assertEqual(cli.main(["ask", text]), 1)
        self.audit.assert_not_called()
        self.launch.assert_not_called()
        self.assertNotIn("private-example", str(self.output.call_args_list))
        self.assertEqual(len(history), 1)
