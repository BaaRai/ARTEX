"""Tests for the offline voice layer.  The audio engines are faked, so these
run with no microphone, no speech model and no sound card.  One optional test
renders real speech to a WAV file when espeak-ng happens to be installed.
"""
import shutil
import tempfile
import threading
import unittest

import spectranox_voice as voice


# ---- fakes --------------------------------------------------------------------------------

class FakeSpeaker:
    def __init__(self, can_speak=True):
        self.said = []
        self._can = can_speak

    def say(self, text):
        self.said.append(text)
        return self._can


class FakeRecognizer:
    """Returns queued phrases in order; '' when the queue is empty."""
    def __init__(self, phrases):
        self._phrases = list(phrases)
        self.calls = 0

    def transcribe_once(self, timeout=None):
        self.calls += 1
        return self._phrases.pop(0) if self._phrases else ""


def make_turn(ai_text="Done.", record=None):
    def turn_fn(user_text, history, ollama_url, model, confirm_fn=None, emit=None):
        if record is not None:
            record.append({"user_text": user_text, "confirm_fn": confirm_fn})
        return list(history) + [
            {"role": "user", "content": user_text},
            {"role": "assistant", "content": '{"tool":"x"}'},   # a tool call, must be skipped
            {"role": "assistant", "content": ai_text},
        ]
    return turn_fn


def detect_ok():
    return ("http://127.0.0.1:11434", "spectranox-security-ai:latest")


# ---- pure helpers -------------------------------------------------------------------------

class TestHelpers(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(voice.normalize("  Open, Firefox!! "), "open firefox")

    def test_strip_wake_prefix(self):
        self.assertEqual(voice.strip_wake("hey spectranox open firefox"), (True, "open firefox"))
        self.assertEqual(voice.strip_wake("spectranox set volume to 50"), (True, "set volume to 50"))

    def test_strip_wake_bare_and_absent(self):
        self.assertEqual(voice.strip_wake("spectranox"), (True, ""))
        self.assertEqual(voice.strip_wake("open firefox"), (False, ""))

    def test_strip_wake_midphrase(self):
        self.assertEqual(voice.strip_wake("computer hey spectranox what time is it"),
                         (True, "what time is it"))

    def test_affirmative_negative(self):
        self.assertTrue(voice.is_affirmative("yes"))
        self.assertTrue(voice.is_affirmative("go ahead please"))
        self.assertFalse(voice.is_affirmative("no thanks"))
        self.assertTrue(voice.is_negative("cancel"))
        self.assertFalse(voice.is_negative("yes"))

    def test_shape_for_speech_trims_to_sentence(self):
        long = ("This is the first sentence. " * 40).strip()
        out = voice.shape_for_speech(long, limit=100)
        self.assertLessEqual(len(out), 101)
        self.assertTrue(out.endswith(".") or out.endswith("..."))

    def test_extract_ai_text_skips_json_toolcalls(self):
        hist = [{"role": "user", "content": "hi"},
                {"role": "assistant", "content": '{"tool":"run_nmap"}'},
                {"role": "assistant", "content": "The scan found two open ports."}]
        self.assertEqual(voice.extract_ai_text(hist), "The scan found two open ports.")
        self.assertEqual(voice.extract_ai_text("nope"), "")


# ---- the assistant ------------------------------------------------------------------------

class TestAssistant(unittest.TestCase):
    def _assistant(self, phrases, ai_text="Done.", record=None, speaker=None):
        return voice.VoiceAssistant(
            recognizer=FakeRecognizer(phrases),
            speaker=speaker or FakeSpeaker(),
            turn_fn=make_turn(ai_text, record),
            detect_fn=detect_ok,
        )

    def test_handle_command_runs_and_speaks(self):
        sp = FakeSpeaker()
        a = self._assistant([], ai_text="Volume set to fifty percent.", speaker=sp)
        reply = a.handle_command("set volume to 50")
        self.assertTrue(reply.ran)
        self.assertEqual(reply.answer, "Volume set to fifty percent.")
        self.assertTrue(reply.spoken)
        self.assertIn("Volume set to fifty percent.", sp.said)

    def test_handle_command_keeps_history(self):
        a = self._assistant([], ai_text="First.")
        a.handle_command("one")
        self.assertTrue(len(a.history) >= 3)
        a.turn_fn = make_turn("Second.")
        a.handle_command("two")
        # history grew across turns (context kept)
        self.assertGreaterEqual(len(a.history), 6)

    def test_empty_command_does_nothing(self):
        sp = FakeSpeaker()
        a = self._assistant([], speaker=sp)
        reply = a.handle_command("   ")
        self.assertFalse(reply.ran)
        self.assertEqual(sp.said, [])

    def test_turn_failure_is_one_plain_sentence(self):
        sp = FakeSpeaker()

        def boom(**kw):
            raise RuntimeError("engine blew up with /var/lib/spectranox in the message")
        a = voice.VoiceAssistant(FakeRecognizer([]), sp, boom, detect_ok)
        reply = a.handle_command("do a thing")
        self.assertFalse(reply.ran)
        self.assertEqual(len(sp.said), 1)
        self.assertNotIn("/var/lib", sp.said[0])
        self.assertNotIn("RuntimeError", sp.said[0])

    # -- spoken confirmation of a risky action ---------------------------------------------
    def test_voice_confirm_yes(self):
        a = self._assistant(["yes"])
        self.assertTrue(a.voice_confirm("run_nmap", {}, "Run an nmap scan?"))

    def test_voice_confirm_no(self):
        sp = FakeSpeaker()
        a = voice.VoiceAssistant(FakeRecognizer(["no"]), sp, make_turn(), detect_ok)
        self.assertFalse(a.voice_confirm("run_nmap", {}, "Run an nmap scan?"))
        self.assertIn("Cancelled.", sp.said)

    def test_voice_confirm_unclear_then_cancel(self):
        # unclear answer -> re-ask once -> still unclear -> cancel (never fire on a guess)
        a = self._assistant(["maybe", "hmm"])
        self.assertFalse(a.voice_confirm("delete_everything", {}, "Are you sure?"))

    def test_confirm_fn_is_passed_to_engine(self):
        record = []
        a = self._assistant([], record=record)
        a.handle_command("scan something")
        self.assertEqual(record[-1]["confirm_fn"], a.voice_confirm)

    # -- listening with and without the wake word ------------------------------------------
    def test_listen_once_requires_wake(self):
        # without the wake word, a command is ignored in wake mode
        a = self._assistant(["open firefox"])
        self.assertIsNone(a.listen_once(require_wake=True))

    def test_listen_once_wake_with_command(self):
        a = self._assistant(["spectranox open firefox"], ai_text="Opening Firefox.")
        reply = a.listen_once(require_wake=True)
        self.assertIsNotNone(reply)
        self.assertEqual(reply.answer, "Opening Firefox.")

    def test_listen_once_wake_then_next_phrase(self):
        # bare wake word -> assistant asks -> next phrase is the command
        a = self._assistant(["hey spectranox", "what is my ip"], ai_text="Your IP is shown.")
        reply = a.listen_once(require_wake=True)
        self.assertIsNotNone(reply)
        self.assertEqual(reply.heard, "what is my ip")

    def test_listen_once_no_wake_mode(self):
        a = self._assistant(["set volume to 30"], ai_text="Volume set.")
        reply = a.listen_once(require_wake=False)
        self.assertIsNotNone(reply)
        self.assertEqual(reply.heard, "set volume to 30")

    def test_run_forever_stops_on_event(self):
        a = self._assistant(["spectranox hello"] * 3)
        stop = threading.Event()
        states = []
        a.on_state = lambda s: (states.append(s), stop.set())  # stop after first state change
        a.run_forever(stop=stop, require_wake=True)
        self.assertTrue(stop.is_set())


# ---- engines ------------------------------------------------------------------------------

class TestEngines(unittest.TestCase):
    def test_print_speaker_is_a_safe_fallback(self):
        out = []
        sp = voice.PrintSpeaker(writer=out.append)
        self.assertFalse(sp.say("hello"))      # nothing is actually heard
        self.assertEqual(out, ["hello"])

    def test_capabilities_shape(self):
        caps = voice.capabilities()
        for key in ("speak", "speak_ready", "listen", "listen_ready", "ready"):
            self.assertIn(key, caps)

    @unittest.skipUnless(shutil.which("espeak-ng") or shutil.which("espeak"),
                         "espeak not installed")
    def test_espeak_renders_real_audio(self):
        sp = voice.EspeakSpeaker()
        self.assertTrue(sp.available)
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=True) as f:
            ok = sp.to_wav("Spectranox voice test.", f.name)
            self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
