"""Owner opt-in deterministic OS routing (_fast_os_action). It returns a benign single OS op for a
command, or None; recon/scan and open-ended questions are left to the normal agentic path. The gate
in run_agentic_turn reads ai_behavior.fast_os_routing (default off), so the LLM-first design and the
planner path are unchanged unless the owner turns it on. Side session gracious-ardinghelli."""
import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load():
    spec = importlib.util.spec_from_file_location("spx_cli", os.path.join(_HERE, "spectranox-cli.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


M = _load()


class FastOsAction(unittest.TestCase):
    def test_benign_ops_route(self):
        cases = {
            "set my wallpaper to a mountain": "set_wallpaper",
            "turn the volume up": "configure_system",
            "make the screen brighter": "configure_system",
            "switch to dark mode": "customize_desktop",
            "open firefox": "open_app",
            "mute the sound": "configure_system",
        }
        for cmd, tool in cases.items():
            act = M._fast_os_action(cmd)
            self.assertIsNotNone(act, cmd)
            self.assertEqual(act["tool"], tool, cmd)

    def test_recon_and_scan_are_not_fast_routed(self):
        # these must keep going through the normal authorized/guardrailed path, not the fast lane
        for cmd in ("scan example.com", "run nmap on scanme.nmap.org", "check whois for example.com"):
            self.assertIsNone(M._fast_os_action(cmd), cmd)

    def test_questions_are_not_routed(self):
        for cmd in ("how do I turn the volume up", "what is nmap"):
            self.assertIsNone(M._fast_os_action(cmd), cmd)

    def test_fast_tools_are_benign_only(self):
        # the fast lane never includes an offensive/recon tool
        for t in M._FAST_OS_TOOLS:
            self.assertNotIn("run_", t)
            self.assertNotIn("scan", t)


if __name__ == "__main__":
    unittest.main()
