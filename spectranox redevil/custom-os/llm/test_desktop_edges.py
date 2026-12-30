"""Offline regressions for planner failures and simulated browser state changes."""
import io
import json
import sys
import unittest
from unittest.mock import Mock, patch, PropertyMock

import desktop_planner as desktop


class BoundaryTests(unittest.TestCase):
    def test_unusable_responses_do_not_crash_the_session(self):
        good = '{"action":"open_app","value":"browser"}'
        bad = ['null', '[]', '{}', '{"message":null}', '{"message":{}}',
               '{"message":{"content":false}}', '[', ' '*65537, '['*3000 + ']'*3000,
               json.dumps({"message":{"content":good},"done":False}),
               json.dumps({"message":{"content":good},"error":"partial"}),
               json.dumps({"message":{"content":'{"action":"other","action":"open_app","value":"browser"}'}})]
        for raw in bad:
            with self.subTest(sample=raw[:60]), patch("urllib.request.urlopen",return_value=io.BytesIO(raw.encode())):
                with self.assertRaisesRegex(ValueError, "Nothing ran"):
                    desktop.predict("http://localhost", "open browser")

    def test_recovery_after_error_and_unavailable_model(self):
        guard = Mock()
        guard.check_user_prompt.return_value = (True, "")
        detect = Mock(side_effect=[("http://host", [desktop.MODEL], ""),
                                   ("http://host", [], ""),
                                   ("http://host", [desktop.MODEL], "")])
        with patch("builtins.input", side_effect=["play music","try again","/status","open calculator",
                                                 "open file manager","/exit"]), \
             patch.object(desktop, "predict", side_effect=[OSError(), ValueError("invalid plan"),
                                                          dict(action="open_app",value="file manager")]), \
             patch("sys.stdout", new_callable=io.StringIO) as buf, patch.object(desktop, "execute") as launch:
            desktop.session(None, guard, detect, str, lambda exc:"AI is offline",preview=True)
        # A missing model and a failed request are said in plain sentences; the text of the
        # exception ("invalid plan") is not shown (docs/ERROR-MESSAGES.md).
        for fragment in ("AI is offline", desktop.MSG_NO_MODEL, desktop.MSG_NOT_DONE, "file manager"):
            self.assertIn(fragment,buf.getvalue())
        self.assertNotIn("invalid plan", buf.getvalue())
        self.assertNotIn(desktop.MODEL, buf.getvalue())
        launch.assert_not_called()

    def test_description_is_not_an_instruction(self):
        with patch.object(desktop,"predict") as model:
            for text in ("he said 'open calculator'", "please translate “open the calendar” into Hindi",
                         "don't launch Firefox", "I was browsing earlier", "pause playback"):
                self.assertEqual(desktop.resolve_request("",text,None,[])["action"],"other")
            model.assert_not_called()

    def test_cancellation_is_not_a_substring(self):
        for text in ("cancel that request", "No, wait. Cancel!", "please forget it", "call it off",
                     "abbrechen", "रहने दो", "annule", "nahi, ab cancel karo"):
            self.assertTrue(desktop.cancelled(text,True),text)
        for text in ("play never mind", "search for cancel a booking", "Don't Stop Me Now", "stop motion movie"):
            self.assertFalse(desktop.cancelled(text,True),text)

    def test_quoted_target_is_not_translated(self):
        with patch.object(desktop,"predict",return_value=dict(action="search",value="cafe")):
            plan = desktop.resolve_request("", 'search for «Café — 東京?»',None,[])
            self.assertEqual(plan,dict(action="search",value="Café — 東京?"))
            plan = desktop.resolve_request("", 'search for "moon" or "sun"',None,[])
            self.assertEqual(plan["action"],"clarify")

    def test_invalid_request_cannot_be_hidden_by_localization(self):
        with patch.object(desktop,"predict") as model:
            for text in ("x"*361+" baja do", "youtube lo a\nb pettu", " ", "\0"):
                with self.assertRaises(ValueError):
                    desktop.resolve_request("",text,None,[])
            model.assert_not_called()

    def test_explicit_address_beats_brand(self):
        for text in ("go to notyoutube.com", "open youtube.com.example.org",
                     "open https://youtube.com/other", "browse youtube.com@other.org",
                     "open youtube.com and example.org", "open myyoutube"):
            with self.assertRaises(ValueError,msg=text):
                desktop.target_url("visit","youtube.com",text)
        for text in ("open www.youtube.com", "open youtbe", "यूट्यूब खोलो"):
            self.assertEqual(desktop.target_url("visit","youtube.com",text),"https://youtube.com/")

    def test_generic_and_multilingual_titles(self):
        for query,title in [("The Song","The weather today"), ("!!!","Top hits"), ("गाने","गाना"),
                            ("blue train", "blue sky")]:
            self.assertFalse(desktop.matches_title(query,title))
        for query,title in [("The Song", "The Song — Official"), ("Cafe\u0301", "Café lyrics"),
                            ("लग जा गले", "आज लग जा गले")]:
            self.assertTrue(desktop.matches_title(query,title))

    def test_preserve_explicit_subdomain_without_changing_unrelated_hosts(self):
        with patch.object(desktop, "predict", return_value=dict(action="visit", value="example.org")):
            for typed in ("docs.example.org", "sub.news.example.org"):
                text = f"open https://{typed}/"
                plan = desktop.resolve_request("", text, None, [])
                self.assertEqual(plan["value"], typed)
                self.assertEqual(desktop.target_url("visit", typed, text), f"https://{typed}/")
            for text in ("open anotherexample.org", "open example.org.page.com", "go to example.org/path"):
                plan = desktop.resolve_request("", text, None, [])
                with self.assertRaises(ValueError):
                    desktop.target_url("visit",plan["value"],text)

    def test_editor_alias_and_reported_speech(self):
        with patch.object(desktop,"predict",return_value=dict(action="open_app",value="editor")) as model:
            self.assertEqual(desktop.resolve_request("","open my editor",None,[])["value"], "text editor")
            self.assertEqual(desktop.resolve_request("","My teacher asked me to open the editor",None,[])["action"],"other")
            model.assert_called_once()

    def test_cpu_mode_keeps_the_same_tag(self):
        data = json.dumps({"message":{"content":json.dumps(dict(action="open_app",value="browser"))}})
        with patch.dict(desktop.os.environ,{"SPECTRANOX_DESKTOP_CPU":"1"}), \
             patch("urllib.request.urlopen",return_value=io.BytesIO(data.encode())) as call:
            desktop.predict("http://host", "open browser")
            sent = json.loads(call.call_args.args[0].data)
            self.assertEqual(sent["model"],desktop.MODEL)
            self.assertEqual(sent["options"]["num_gpu"],0)


class PlaybackTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(sys.modules,{"selenium.common.exceptions":Mock(
            StaleElementReferenceException=type("Stale",(Exception,),{}))}))
        self.enterContext(patch.object(desktop.time,"sleep"))
        self.enterContext(patch.object(desktop.time,"monotonic",side_effect=range(100)))
        self.player = desktop.MusicWindow()
        self.player.driver = self.driver = Mock()
        self.player.selected = "abcdefghijk"
        self.url = self.driver.current_url = "https://www.youtube.com/watch?v=abcdefghijk"
        self.movie, self.video, self.button = Mock(), Mock(), Mock()
        self.driver.find_elements.return_value = [self.movie]
        self.movie.find_elements.side_effect = lambda _,s: [self.video] if s.startswith("video") else [self.button]
        self.movie.get_attribute.return_value = ""

    def test_changed_video_stops_verification(self):
        type(self.driver).current_url = PropertyMock(side_effect=[self.url, self.url.replace("abc","xyz")])
        self.video.get_property.side_effect = lambda k: False if k=="paused" else 2.0
        self.assertIn("changed",self.player._verify("Blue"))
        self.button.click.assert_not_called()

    def test_paused_after_autoplay_is_not_restarted(self):
        self.video.get_property.side_effect = lambda k: (self.movie.get_attribute.call_count > 1 if k=="paused" else 2)
        self.assertIn("couldn't verify",self.player._verify("Blue"))
        self.button.click.assert_not_called()

    def test_ad_progress_is_not_reported_as_song(self):
        self.movie.get_attribute.return_value = "ad-showing"
        self.video.get_property.side_effect = lambda k: False if k=="paused" else self.movie.get_attribute.call_count
        self.assertIn("showing an ad",self.player._verify("Blue"))

    def test_only_actual_progress_is_playing(self):
        times = iter([None, 1, 1, 1.25])
        self.video.get_property.side_effect = lambda k: False if k=="paused" else next(times)
        self.assertEqual(self.player._verify("Blue"),"Playing Blue")

    def test_changed_search_cannot_trigger_selection(self):
        self.driver.current_url = "https://www.youtube.com/results?search_query=something+else"
        self.assertIn("redirected",self.player._choose("Blue", Mock()))
        self.driver.get.assert_not_called()


if __name__ == "__main__":
    unittest.main()
