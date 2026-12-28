"""New benign desktop_control actions: open a settings page, lock, suspend, power menu.

The panel->program resolver is pure (program lookup injected) so it is tested without a desktop;
the action branches are checked for a clean dict (never a crash, no internals leaked). Actual
window launch needs a booted Spectranox OS desktop. Side session gracious-ardinghelli, 2026-12-27.
unittest style so it runs on Windows and in the Kali builder alike."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(path, name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_osa = _load("spectranox_os_actions.py", "spectranox_os_actions_mod")
resolve = _osa.resolve_settings_program
desktop_control = _osa.desktop_control_action


class SettingsResolver(unittest.TestCase):
    def test_known_panel_prefers_its_program(self):
        installed = {"xfce4-display-settings", "xfce4-settings-manager", "nm-connection-editor"}
        which = lambda p: p if p in installed else None
        self.assertEqual(resolve("display", which), "xfce4-display-settings")
        self.assertEqual(resolve("screen", which), "xfce4-display-settings")
        self.assertEqual(resolve("network", which), "nm-connection-editor")
        self.assertEqual(resolve("wi-fi", which), "nm-connection-editor")  # punctuation ignored

    def test_falls_back_to_general_manager(self):
        installed = {"xfce4-settings-manager"}  # the specific dialog is NOT installed
        which = lambda p: p if p in installed else None
        self.assertEqual(resolve("sound", which), "xfce4-settings-manager")
        self.assertEqual(resolve("bluetooth", which), "xfce4-settings-manager")
        self.assertEqual(resolve("totally-unknown-panel", which), "xfce4-settings-manager")
        self.assertEqual(resolve("", which), "xfce4-settings-manager")

    def test_nothing_installed_returns_empty(self):
        self.assertEqual(resolve("display", lambda p: None), "")


class NewActionsReturnCleanDicts(unittest.TestCase):
    """Each new action returns a dict with ok set and never raises or leaks internals."""

    def _check(self, action, **kw):
        res = desktop_control(action, **kw)
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)
        err = str(res.get("error", ""))
        for leak in ("Traceback", "/home/", "Exception", ".py", "0x"):
            self.assertNotIn(leak, err, f"{action} leaked internals: {err}")
        return res

    def test_open_settings(self):
        res = self._check("open_settings", target="network")
        if os.name != "nt" and res["ok"]:
            self.assertEqual(res.get("action"), "open_settings")

    def test_lock_screen(self):
        self._check("lock_screen")

    def test_suspend(self):
        self._check("suspend")

    def test_power_menu(self):
        self._check("power_menu")

    def test_unknown_action_still_rejected(self):
        res = desktop_control("do_something_impossible")
        self.assertFalse(res["ok"])


class ConfigureSystemPowerIntent(unittest.TestCase):
    """A 'power'/'shutdown'/'logout' setting routed to configure_system (a common weak-model
    mis-route) is handled by opening the power dialog, not rejected as an unknown setting."""

    def test_power_is_not_unknown_setting(self):
        res = _osa.configure_system("power", "off")
        if res.get("platform") == "windows":
            self.skipTest("power dialog is a Linux desktop action")
        self.assertNotIn("is not a system setting", str(res.get("error", "")))
        self.assertEqual(res.get("action"), "power_menu")


class BluetoothSetting(unittest.TestCase):
    """Bluetooth is a known configure_system setting (via rfkill), not an 'unknown setting'."""

    def _check(self, value):
        res = _osa.configure_system("bluetooth", value)
        if res.get("platform") == "windows":
            self.skipTest("bluetooth is a Linux-only setting")
        self.assertNotIn("is not a system setting", str(res.get("error", "")))
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)

    def test_status_on_off(self):
        for v in ("status", "on", "off", ""):
            self._check(v)

    def test_bad_value_rejected_clearly(self):
        res = _osa.configure_system("bluetooth", "sideways")
        if res.get("platform") == "windows":
            self.skipTest("bluetooth is a Linux-only setting")
        # either rfkill missing, or a clear 'say on/off/status' — never an unknown-setting error
        self.assertNotIn("is not a system setting", str(res.get("error", "")))


class MicMuteSetting(unittest.TestCase):
    """Microphone mute is a known configure_system setting (via pactl/wpctl), not 'unknown'."""

    def _check(self, value):
        res = _osa.configure_system("mic_mute", value)
        if res.get("platform") == "windows":
            self.skipTest("mic_mute is a Linux-only setting")
        self.assertNotIn("is not a system setting", str(res.get("error", "")))
        self.assertIn("ok", res)

    def test_on_off_toggle(self):
        for v in ("on", "off", "toggle", "unmute", ""):
            self._check(v)

    def test_aliases(self):
        for name in ("microphone", "mic"):
            res = _osa.configure_system(name, "on")
            if res.get("platform") == "windows":
                self.skipTest("Linux-only")
            self.assertNotIn("is not a system setting", str(res.get("error", "")))


class KeepAwakeSetting(unittest.TestCase):
    def test_known_setting(self):
        for name in ("keep_awake", "caffeine", "presentation_mode"):
            res = _osa.configure_system(name, "on")
            if res.get("platform") == "windows":
                self.skipTest("Linux-only setting")
            self.assertNotIn("is not a system setting", str(res.get("error", "")))
            self.assertIn("ok", res)


class DoNotDisturbSetting(unittest.TestCase):
    def test_known_setting(self):
        for name in ("do_not_disturb", "dnd", "notifications"):
            res = _osa.configure_system(name, "on")
            if res.get("platform") == "windows":
                self.skipTest("Linux-only setting")
            self.assertNotIn("is not a system setting", str(res.get("error", "")))
            self.assertIn("ok", res)


class WorkspaceActions(unittest.TestCase):
    """switch_workspace / show_desktop need a display; here we only check clean dicts / no leak
    (in a headless env they return a clear 'not installed' / 'no desktop' message)."""

    def _no_leak(self, res):
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)
        for leak in ("Traceback", "Exception", "0x"):
            self.assertNotIn(leak, str(res.get("error", "")))

    def test_switch_workspace(self):
        self._no_leak(desktop_control("switch_workspace", target="2"))

    def test_show_desktop(self):
        self._no_leak(desktop_control("show_desktop"))


class OpenFolderAndBattery(unittest.TestCase):
    def _no_leak(self, res):
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)
        for leak in ("Traceback", "Exception", "0x"):
            self.assertNotIn(leak, str(res.get("error", "")))

    def test_open_folder_home(self):
        res = desktop_control("open_folder", path="~")
        self._no_leak(res)
        if os.name != "nt" and res["ok"]:
            self.assertEqual(res.get("action"), "open_folder")

    def test_open_folder_missing_path(self):
        res = desktop_control("open_folder", path="~/this-folder-does-not-exist-xyz")
        if os.name == "nt":
            self.skipTest("Linux desktop action")
        self.assertFalse(res["ok"])

    def test_battery(self):
        res = desktop_control("battery")
        self._no_leak(res)
        if os.name != "nt":
            self.assertTrue(res["ok"])
            self.assertIn("present", res)


if __name__ == "__main__":
    unittest.main()
