"""Basic OS-ops routing: everyday volume / mute / brightness and article-stripped app launches
reach the right tool deterministically, without depending on the on-device model guessing.

Side-session (gracious-ardinghelli): added for the AI-automation benign-scope pass. unittest
style so it runs with `python -m unittest test_volume_brightness_route` on Windows and in the
Kali builder alike (no pytest needed)."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_cli = _load("spectranox-cli.py", "spectranox_cli_mod")
_osa = _load("spectranox_os_actions.py", "spectranox_os_actions_mod")
detect = _cli.detect_action_intent
configure_system = _osa.configure_system


class VolumeRouting(unittest.TestCase):
    def _vol(self, text, value):
        r = detect(text)
        self.assertIsNotNone(r, f"{text!r} did not route")
        self.assertEqual(r.get("tool"), "configure_system", text)
        self.assertEqual(r.get("setting"), "volume", text)
        self.assertEqual(r.get("value"), value, text)

    def test_relative_up(self):
        for t in ("turn the volume up", "volume up", "make it louder", "crank up the volume",
                  "please raise the volume", "boost the volume"):
            self._vol(t, "up")

    def test_relative_down(self):
        for t in ("turn the volume down", "lower the volume", "make it quieter",
                  "volume down", "please reduce the volume"):
            self._vol(t, "down")

    def test_absolute_still_works(self):
        self._vol("set volume to 50", "50")

    def test_question_is_not_executed(self):
        self.assertIsNone(detect("how do I turn the volume up"))


class MuteRouting(unittest.TestCase):
    def _mute(self, text, value):
        r = detect(text)
        self.assertIsNotNone(r, f"{text!r} did not route")
        self.assertEqual((r.get("tool"), r.get("setting"), r.get("value")),
                         ("configure_system", "mute", value), text)

    def test_mute_on(self):
        for t in ("mute", "mute it", "mute the sound", "silence the audio",
                  "turn off the sound", "turn the volume off"):
            self._mute(t, "on")

    def test_mute_off(self):
        for t in ("unmute", "unmute audio", "turn on the sound", "turn the sound back on"):
            self._mute(t, "off")


class BrightnessRouting(unittest.TestCase):
    def _br(self, text, value):
        r = detect(text)
        self.assertIsNotNone(r, f"{text!r} did not route")
        self.assertEqual((r.get("tool"), r.get("setting"), r.get("value")),
                         ("configure_system", "brightness", value), text)

    def test_brighter(self):
        for t in ("make the screen brighter", "brightness up", "brighten the screen",
                  "it's too dark, make it brighter"):
            self._br(t, "+10")

    def test_dimmer(self):
        for t in ("dim the screen", "make the screen dimmer", "dim the display",
                  "lower the brightness", "it's too bright, make it darker"):
            self._br(t, "-10")

    def test_absolute_still_works(self):
        self._br("set brightness to 70%", "70")


class AppLaunchArticleStrip(unittest.TestCase):
    def test_article_stripped(self):
        self.assertEqual(detect("launch the terminal"), {"tool": "open_app", "app": "terminal"})
        self.assertEqual(detect("open a calculator"), {"tool": "open_app", "app": "calculator"})

    def test_plain_app_unchanged(self):
        self.assertEqual(detect("open firefox"), {"tool": "open_app", "app": "firefox"})


class BrightnessToolAcceptsKeywords(unittest.TestCase):
    """The brightness tool turns spoken directions into a +/-10% step (mirrors volume), so a
    model that emits value:'up'/'brighter' is applied, not rejected as not-a-number. We assert
    only that the value passes validation (no 'Expected brightness percentage' error); the real
    hardware change needs a booted OS with brightnessctl/xrandr."""

    _FORMAT_ERR = "Expected brightness percentage"

    def _passes_validation(self, value):
        res = configure_system("brightness", value)
        # On Windows the whole setting is gated off before validation; skip there.
        if res.get("platform") == "windows":
            self.skipTest("brightness is a Linux-only setting")
        self.assertNotIn(self._FORMAT_ERR, str(res.get("error", "")),
                         f"value {value!r} was wrongly rejected as not-a-number: {res}")

    def test_keywords_pass(self):
        for v in ("up", "down", "brighter", "dimmer", "+10", "-10", "70"):
            self._passes_validation(v)

    def test_garbage_still_rejected(self):
        res = configure_system("brightness", "auto")
        if res.get("platform") == "windows":
            self.skipTest("brightness is a Linux-only setting")
        self.assertIn(self._FORMAT_ERR, str(res.get("error", "")))


if __name__ == "__main__":
    unittest.main()
