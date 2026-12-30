import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import desktop_planner as desktop
from desktop_corpus import key, read, COUNTS
from test_spectranox_cli import cli


class DatasetTests(unittest.TestCase):
    def test_distinct_and_disjoint(self):
        from collections import Counter
        root = Path(__file__).parent
        training = list(read(root / "desktop_4000.jsonl"))
        testing = [r for f in ("desktop_eval.jsonl","desktop_challenge.jsonl","desktop_blind.jsonl")
                   for r in read(root / f)]
        self.assertEqual(len(training), 4000)
        self.assertEqual(Counter(desktop.validate(r["plan"])["action"] for r in training), COUNTS)
        self.assertEqual(len({key(r["request"]) for r in training+testing}), len(training+testing))

    def test_demos_are_validated_and_bounded(self):
        examples = desktop.load_examples(Path(__file__).with_name("desktop_4000.jsonl"))
        self.assertLessEqual(len(desktop.nearest(examples, "please open calculator")), 3)
        with self.assertRaises(ValueError):
            desktop.validate({"action":"run", "value":"anything"})
        with self.assertRaises(ValueError):
            desktop.validate({"action":"other", "value":"", "command":"no"})
        with self.assertRaises(ValueError):
            desktop.validate({"action":"visit", "value":"\n"})


class PlannerTests(unittest.TestCase):
    def test_video_target_is_a_regular_youtube_watch_page(self):
        self.assertEqual(desktop.video_id("https://www.youtube.com/watch?v=abcdefghijk&list=abc"),
                         "abcdefghijk")
        for url in ("https://example.org/watch?v=abcdefghijk",
                    "http://www.youtube.com/watch?v=abcdefghijk",
                    "https://www.youtube.com/watch?v=not-valid",
                    "https://www.youtube.com/redirect?v=abcdefghijk"):
            self.assertIsNone(desktop.video_id(url))
        self.assertTrue(desktop.matches_title("Neeve song", "Neeve - Telugu Musical Dance Video"))
        self.assertFalse(desktop.matches_title("Neeve song", "Unrelated song"))

    def test_no_player_on_decline(self):
        player = Mock()
        desktop.execute(dict(action="play",value="song name"),"play song name",
                        self.gr,lambda _:False,player)
        player.play.assert_not_called()
        self.popen.assert_not_called()

    def test_player_receives_exact_approved_query(self):
        player = Mock()
        player.play.return_value = "Playback unconfirmed"
        result = desktop.execute(dict(action="play",value="two & three"),"play two & three",
                                 self.gr,lambda _: True,player)
        self.assertEqual(result, "Playback unconfirmed")
        player.play.assert_called_once_with("/usr/bin/firefox-esr",
            "https://www.youtube.com/results?search_query=two+%26+three","two & three", self.gr)
        self.popen.assert_not_called()

    def setUp(self):
        temp = self.enterContext(tempfile.TemporaryDirectory())
        self.gr = cli.GuardrailEngine(policy_path=Path(temp) / "guard.json")
        self.gr.policy["tools"]["open_app"]["ai_initiated_mode"] = "ask"
        self.gr.policy["tools"]["browser_open_and_study"]["ai_initiated_mode"] = "ask"
        self.enterContext(patch.object(self.gr, "log_audit"))
        self.output = self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.popen = self.enterContext(patch.object(desktop.subprocess, "Popen"))
        self.popen.return_value.wait.return_value = 0
        # These tests check the ordinary search fallback without starting a driver.
        self.enterContext(patch.object(desktop.MusicWindow, "play", return_value=None))
        # Simulate the guest desktop on both Windows and Linux.
        self.os = self.enterContext(patch.object(desktop, "os"))
        self.os.name = "posix"
        self.os.geteuid.return_value = 1000
        self.os.access.return_value = True
        self.confirm = Mock(return_value=True)

    def execute(self, a, v, request="open youtube"):
        return desktop.execute(dict(action=a,value=v), request, self.gr, self.confirm)

    def test_decline(self):
        self.confirm.return_value = False
        self.execute("visit", "youtube.com")
        self.confirm.assert_called_once()
        self.popen.assert_not_called()

    def test_policy_blocks_site(self):
        self.gr.policy["browser"]["allow_open_urls"] = False
        self.assertIn("Not allowed.", self.execute("visit","youtube.com"))
        self.confirm.assert_not_called()
        self.popen.assert_not_called()

    def test_blocked_binary(self):
        self.gr.policy["applications"]["blocked_apps"] = ["firefox-esr"]
        self.assertIn("Not allowed.", self.execute("visit","youtube.com"))
        self.popen.assert_not_called()

    def test_no_execution_for_missing_unsupported_or_unknown(self):
        for a,v in [("other",""),("clarify",""),("open_app","arbitrary"),("open_app","/bin/sh")]:
            self.execute(a,v)
        self.popen.assert_not_called()
        self.confirm.assert_not_called()

    def test_no_launch_as_root(self):
        self.os.geteuid.return_value = 0
        self.execute("open_app","calculator")
        self.popen.assert_not_called()

    def test_reject_unrelated_domain_and_paths(self):
        for v in ("example.com","youtube.com/path","file:///tmp/sample","127.0.0.1","youtube.com:80"):
            with self.assertRaises(ValueError):
                self.execute("visit",v)
        self.popen.assert_not_called()

    def test_exact_binary_and_url(self):
        self.execute("visit","youtube.com")
        self.confirm.assert_called_once()
        self.assertEqual(self.popen.call_args.args[0], ["/usr/bin/firefox-esr","--new-tab","https://youtube.com/"])

    def test_permissive_policy_still_asks(self):
        self.gr.policy["tools"]["open_app"]["ai_initiated_mode"] = "allow"
        self.confirm.return_value = False
        self.execute("open_app","calculator","calculator")
        self.confirm.assert_called_once()
        self.popen.assert_not_called()

    def test_music_search(self):
        msg = self.execute("play","rock & roll","play rock & roll on youtube")
        self.assertIn("Select a result",msg)
        self.assertEqual(self.popen.call_args.args[0][-1],
                         "https://www.youtube.com/results?search_query=rock+%26+roll")

    def test_failure(self):
        self.popen.return_value.wait.return_value = 3
        # A program that ends at once: a plain sentence, without its exit code.
        said = self.execute("open_app","calculator","start calculator")
        self.assertEqual(said, desktop.MSG_NOT_OPENED)
        self.assertNotIn("3", said)

    def test_preview_uses_planner_without_old_router(self):
        with patch.object(cli, "detect_ollama",return_value=("http://localhost", [desktop.MODEL], "1")), \
             patch.object(cli,"detect_action_intent",side_effect=AssertionError), \
             patch.object(cli,"get_guardrails",return_value=self.gr), \
             patch("builtins.input",side_effect=["open youtube","/exit"]), \
             patch("urllib.request.urlopen") as call:
            call.return_value.__enter__.return_value.read.return_value = json.dumps(
                {"message":{"content":'{"action":"visit","value":"youtube.com"}'}})
            self.assertEqual(cli.run_desktop_session(preview=True),0)
            self.assertEqual(json.loads(call.call_args.args[0].data)["model"], desktop.MODEL)
            self.assertIn("youtube.com",self.output.getvalue())
        self.popen.assert_not_called()

    def conversation(self, lines, answers, preview=False):
        with patch("builtins.input", side_effect=[*lines, "/exit"]) as read, \
             patch.object(desktop, "predict", side_effect=answers) as model:
            desktop.session(None, self.gr, lambda _: ("http://localhost", [desktop.MODEL], "1"),
                            cli._ai_unavailable, cli._ai_request_error, preview=preview)
        return [c.args[1] for c in model.call_args_list], [c.args[0] for c in read.call_args_list]

    def test_song_reply_keeps_user_spelling_and_requires_approval(self):
        requests, prompts = self.conversation(
            ["open youtube and play songs", "neeve song", "y", "another request"],
            [dict(action="clarify", value=""), dict(action="play", value="neeve"),
             dict(action="other", value="")])
        self.assertEqual(requests[1], "open youtube and play songs: neeve song")
        self.assertEqual(requests[2], "another request")
        self.assertEqual(prompts[1], "details> ")
        self.assertIn("Approve", prompts[2])
        self.popen.assert_called_once()
        self.assertEqual(self.popen.call_args.args[0][-1],
                         "https://www.youtube.com/results?search_query=neeve+song")

    def test_decline_and_cancel_clear_pending_request(self):
        requests, _ = self.conversation(
            ["play music", "blue train", "n", "open the app", "/cancel", "hello"],
            [dict(action="clarify", value=""), dict(action="play", value="blue train"),
             dict(action="clarify", value=""), dict(action="other", value="")])
        self.assertEqual(requests, ["play music", "play music: blue train", "open the app", "hello"])
        self.popen.assert_not_called()

    def test_preview_keeps_context_across_status(self):
        requests, _ = self.conversation(["open the website", "/status", "wikipedia"],
            [dict(action="clarify", value=""), dict(action="visit", value="wikipedia.org")], True)
        self.assertEqual(requests[-1], "open the website: wikipedia")
        self.popen.assert_not_called()

    def test_unresolved_followup_clears_question(self):
        _, prompts = self.conversation(["play music", "whatever"], [dict(action="clarify", value="")]*3)
        self.assertEqual(prompts, ["desktop> ", "details> ", "desktop> "])
        self.popen.assert_not_called()

    def test_followup_can_replace_request(self):
        self.conversation(["play music", "open calculator", "y"],
            [dict(action="clarify", value=""), dict(action="clarify", value=""),
             dict(action="open_app", value="calculator")])
        self.assertEqual(self.popen.call_args.args[0], ["/usr/bin/galculator"])

    def test_blocked_followup_never_reaches_model(self):
        with patch.object(self.gr, "check_user_prompt", side_effect=[(True, ""), (False, "policy")]):
            requests, _ = self.conversation(["play a song", "blocked"], [dict(action="clarify",value="")])
        self.assertEqual(requests, ["play a song"])
        self.popen.assert_not_called()

    def test_offline_stops_first(self):
        with patch("builtins.input",side_effect=["open youtube","/exit"]), \
             patch.object(desktop,"predict") as predict:
            desktop.session(None,self.gr,lambda host: (None, [], ""),cli._ai_unavailable,cli._ai_request_error)
            predict.assert_not_called()
            self.assertIn(cli.MSG_AI_NOT_ANSWERING, self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
