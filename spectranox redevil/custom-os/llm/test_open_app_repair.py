"""route_named_tool repair: a bare 'open/launch <app>' that the model sent to the browser
(e.g. 'open firefox' -> the Firefox website) is redirected to open_app, while real websites and
URLs stay in the browser. Side session gracious-ardinghelli. unittest (Windows + Kali builder)."""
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
KNOWN = {"web_browser", "open_app", "run_nmap"}


def _route(url, user_text, action="open_url"):
    return M.route_named_tool({"tool": "web_browser", "action": action, "url": url}, user_text, KNOWN)


class OpenAppRepair(unittest.TestCase):
    def test_app_name_redirects_to_open_app(self):
        for ut, app in (("open firefox", "firefox"), ("launch vlc", "vlc"),
                        ("start gimp", "gimp"), ("open the thunar", "thunar")):
            r = _route("https://example.org/x", ut)
            self.assertEqual(r.get("tool"), "open_app", ut)
            self.assertEqual(r.get("app"), app, ut)

    def test_web_services_stay_in_browser(self):
        for ut in ("open youtube", "open github", "open google", "open reddit"):
            self.assertEqual(_route("https://youtube.com", ut).get("tool"), "web_browser", ut)

    def test_domain_stays_in_browser(self):
        self.assertEqual(_route("https://example.com", "open example.com").get("tool"), "web_browser")

    def test_play_youtube_untouched(self):
        r = M.route_named_tool({"tool": "web_browser", "action": "play_youtube", "query": "lofi"},
                               "play lofi on youtube", KNOWN)
        self.assertEqual(r.get("tool"), "web_browser")

    def test_multiword_not_touched(self):
        # multi-word targets are not treated as a single app name here
        self.assertEqual(_route("x", "open the network settings").get("tool"), "web_browser")


if __name__ == "__main__":
    unittest.main()
