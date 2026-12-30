#!/usr/bin/env python3
"""The banners of the website on the license screen (docs/ADMIN-ROLE-AND-AUDIENCE.md, section 2):
on the license page, also before a license is activated, and above the cards of the plans page.

One run of the real screen for each screen size, with a stand-in website; the helpers are those of
test_activation_plans.py. SPECTRANOX_TEST_SHOTS=<folder> keeps pictures."""

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import test_activation_plans as ap                      # noqa: E402

GO_EDITION = {"label": "Get Security Edition", "target": "edition", "edition": "security"}


def banner(n, title="Year end offer", text="Security Edition costs less until 31 December.", style="offer",
           places=("licence", "plans"), button=None, **over):
    return dict({"id": f"b-{n:012x}", "title": title, "text": text, "style": style, "places": list(places), "ends": None,
                 "scope": "all", "button": button}, **over)


LONG = banner(1, "The longest title that a banner of this website may have now", ("Every word of a long banner stays "
              "readable, whatever the size of the screen is, and nothing of it is cut away or drawn over the page. ") [:140],
              "warning", button={"label": "Get Security Edition now", "target": "edition", "edition": "security"})
WIDE = banner(2, "W" * 60, "W" * 140, "info", button={"label": "W" * 24, "target": "edition", "edition": "security"})
STAGES = {
    "none": [],
    "three": [banner(1, button=GO_EDITION),
              banner(2, "New class dates", "The next classes start on 12 January.", "info",
                     button={"label": "Read more", "target": "notices"}),
              banner(3, "Prices change soon", "New prices start on 1 January.", "warning",
                     button={"label": "See the plans", "target": "plans"})],
    "info": [banner(2, "New class dates", "The next classes start on 12 January.", "info", places=("plans",))],
    "hidden": [banner(4, button={"label": "Get it", "target": "edition", "edition": "gone"})],
    "long": [LONG], "wide": [WIDE],
    "rubbish": [None, 7, "x" * 5000, {"id": "b-1"}, banner(5, title="<b>Bold</b>"), banner(6, text="x" * 9000),
                banner(7, style="blink"), banner(8, places=["boot"]), {"id": [], "places": {}},
                banner(9, "Kept", "Its button is not one of the three.", "info",
                       button={"label": "Go", "target": "https://evil.example.com", "url": "https://evil.example.com"})],
    "no_plans": [banner(1, button=GO_EDITION)],
    "with_offer": [banner(2, "New class dates", "The next classes start on 12 January.", "info", places=("plans",))],
}


class Website:
    def __init__(self):
        owner = self
        self.stage, self.seen = "none", []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/__stage/"):
                    owner.stage = self.path.rsplit("/", 1)[1]
                    return self.answer(b"ok")
                owner.seen.append(self.path)
                plans = ap.offer_editions("offer") if owner.stage == "with_offer" else ap.editions()
                data = {"success": True, "enabled": owner.stage != "no_plans", "editions": plans, "notices": [],
                        "banners": STAGES[owner.stage], "today": "2026-12-27"}
                return self.answer(json.dumps(data).encode())

            def answer(self, body):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


DRIVER = ap.DRIVER.split("# ---- 1. no license", 1)[0] + r"""
def banner_state(win):
    item = win._banner_now()
    got = {"page": win.page, "item": item, "button": win.hits["banner"].get_visible(), "plans_button": buttons(win),
           "cards": len(win.plan_cards), "strip": win._plans_offer()}
    if item:
        where = win._banner_layout(ruler, item)
        got.update(box=list(where["box"]), fits=where["fits"], size=where["size"], text_top=where["text_top"],
                   tall=where["tall"], room=where["room"], at=list(where["button"] or []),
                   ellipsis=any(row[0].is_ellipsized() for row in where["rows"]),
                   ink=max(row[0].get_extents()[1].width / 1024.0 for row in where["rows"]),
                   hit=list(win.hits["banner"].rect[:4]), page_width=win._page_width(), tops=[b[1] for b in win._plan_boxes()],
                   bottoms=[b[1] + b[3] for b in win._plan_boxes()],
                   edge=colour(painted(win), (where["box"][0] + where["box"][2] / 2) * win.s, where["box"][1] * win.s + 1))
    return got


def fresh(name, page="license"):
    stage(name)
    win = open_screen()
    if name not in ("none", "info", "with_offer"):
        pump(lambda: win.banners["license"], limit=10.0)
    else:
        pump(limit=1.0)
    if page == "plans":
        open_plans(win)
    return win


win = fresh("none")
results["none"] = {"licence": banner_state(win), "asked": win.banners_asked}
open_plans(win)
results["none"]["plans"] = banner_state(win)
close(win)

win = fresh("three")
results["turns"] = []
for n in range(4):
    results["turns"].append(banner_state(win))
    if n < 3:
        picture(f"banner-licence-{n + 1}")
    win._banner_next()
win.banner_turn["license"] = 2                          # "See the plans"
win._apply_page()
win.hits["banner"].clicked()
loaded(win)
results["see_plans"] = banner_state(win)
picture("banner-plans-1")
win._banner_next()
picture("banner-plans-2")
win.banner_turn["plans"] = 0                            # "Get Security Edition", on the page of the plans
win._apply_page()
win.hits["banner"].clicked()
results["edition_from_plans"] = {"page": win.page, "id": win.plan_choice["id"], "url": win.plan_choice["url"]}
close(win)

win = fresh("three")                                    # the same from the license page: no plans are loaded yet
results["cards_before"] = len(win.plan_cards)
win.hits["banner"].clicked()
pump(lambda: win.page == "plan_go", limit=10.0)
results["edition_from_licence"] = {"page": win.page, "id": (win.plan_choice or {}).get("id"),
                                   "url": (win.plan_choice or {}).get("url")}
win.show_page("license")
win.hits["banner"].grab_focus()                         # nobody presses a button that has just changed
turn = win.banner_turn["license"]
win._banner_next()
results["held"] = win.banner_turn["license"] == turn
win.entry.grab_focus()
win._banner_next()
results["moves"] = win.banner_turn["license"] == turn + 1
win.key_again = True
win._apply_page()
results["key_again"] = banner_state(win)
close(win)

win = fresh("hidden")                                   # a plan that is not on the website
win.hits["banner"].clicked()
loaded(win)
pump(limit=0.5)
results["hidden"] = {"page": win.page, "waiting": win.plan_pending, "choice": win.plan_choice}
close(win)

for name in ("long", "wide", "rubbish", "no_plans"):
    win = fresh(name)
    results[name] = {"licence": banner_state(win), "count": len(win.banners["license"])}
    picture("banner-licence-" + name)
    open_plans(win)
    results[name]["plans"] = banner_state(win)
    picture("banner-plans-" + name)
    if name == "no_plans":
        results[name]["missing"] = missing(win)
    close(win)

win = fresh("with_offer", "plans")
results["with_offer"] = [banner_state(win)]
picture("banner-plans-beside-offer")
win._banner_next()
results["with_offer"].append(banner_state(win))
x, y, w, _h = win._plan_boxes()[1]                       # the line under the price: below "Save ... Ends ...", not through it
paint = painted(win)
strength = [colour(paint, (x + w - 40.0) * win.s, (y + top) * win.s)[2] for top in (dy / 4.0 for dy in range(480, 760))]
results["line_under_price"] = 120.0 + strength.index(max(strength)) / 4.0
results["line_expected"] = (26.0 if w >= 330.0 else 16.0) + 110.0 + mod.PLAN_OFFER_ROW
picture("banner-plans-beside-offer-2")
close(win)

json.dump(results, open(result_file, "w"))
"""


class TheParts(unittest.TestCase):
    """What the screen takes from a banner, without a screen."""

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("spectranox_activation_banner_parts", str(ap.SCREEN))
        cls.mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(cls.mod)
        except Exception as exc:
            raise unittest.SkipTest(f"no GTK here: {type(exc).__name__}")

    def test_buttons_that_lead_nowhere_here_are_left_out(self):
        for button, place, label in ((GO_EDITION, "license", "Get Security Edition"), (GO_EDITION, "plans", "Get Security Edition"),
                                     ({"label": "x", "target": "plans"}, "license", "x"),
                                     ({"label": "x", "target": "plans"}, "plans", ""),
                                     ({"label": "x", "target": "notices"}, "license", ""),
                                     ({"label": "x", "target": "edition"}, "plans", ""),
                                     ({"label": "x", "target": "https://evil.in"}, "license", ""),
                                     ({"label": 5, "target": ["plans"]}, "license", ""), ("plans", "license", "")):
            got = self.mod.site_banners([banner(1, button=button)], place)
            self.assertEqual((len(got), got[0]["label"]), (1, label), (button, place))

    def test_anything_else_is_no_banner(self):
        for odd in (None, 7, "text", {}, [None], [7], [[]], [{}], [{"style": []}], [banner(1, title=None)],
                    [banner(1, style="blink")], [banner(1, text="  ")]):
            self.assertEqual(self.mod.site_banners(odd, "license"), [])

    def test_an_offer_for_a_group_keeps_its_scope(self):
        offer = {"label": "Class offer", "price_text": "\u20b94,999", "was_text": "\u20b97,499", "save_text": "Save \u20b92,500",
                 "ends_text": "", "banner": "Class offer: x.", "save_paise": 5, "scope": "group"}
        card = {"price_text": "\u20b97,499", "offer": offer}
        self.assertEqual(self.mod.plan_offer(card)["scope"], "group")
        for odd in ("world", None, ["user"]):
            card["offer"] = dict(offer, scope=odd)
            self.assertEqual(self.mod.plan_offer(card)["scope"], "all")


@unittest.skipUnless(ap.shutil.which("Xvfb"), "no in-memory display (Xvfb) on this machine")
class BannersOnTheLicenseScreen(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.server = Website()
        cls.addClassCleanup(cls.server.stop)
        shots = os.environ.get("SPECTRANOX_TEST_SHOTS", "")
        cls.runs = []
        for size in os.environ.get("SPECTRANOX_TEST_SIZES", "1366x768,1920x1080,1024x768").split(","):
            with mock.patch.object(ap, "DRIVER", DRIVER):
                shown, _proc, log = ap.run_screen(cls.tmp, cls.server, size, shots)
            if "skip" in shown:
                raise unittest.SkipTest("the screen cannot run here: " + shown["skip"])
            cls.runs.append((size, shown, log))

    def each(self):
        return [shown for _size, shown, _log in self.runs]

    def test_without_a_banner_nothing_is_there(self):
        for shown in self.each():
            self.assertEqual(shown["none"]["asked"], 1)                    # asked by itself, before any license
            for page in ("licence", "plans"):
                self.assertIsNone(shown["none"][page]["item"])
                self.assertFalse(shown["none"][page]["button"])

    def test_the_banners_take_turns_on_the_license_page(self):
        for shown in self.each():
            self.assertEqual([t["item"]["title"] for t in shown["turns"]],
                             ["Year end offer", "New class dates", "Prices change soon", "Year end offer"])
            self.assertEqual([t["button"] for t in shown["turns"]], [True, False, True, True])    # no notices here
            self.assertTrue(shown["held"] and shown["moves"])

    def test_a_banner_is_whole_and_covers_nothing(self):
        for shown in self.each():
            for name in ("long", "wide", "rubbish", "no_plans"):
                for page in ("licence", "plans"):
                    got = shown[name][page]
                    x, y, w, h = got["box"]
                    self.assertTrue(got["fits"], (name, page, got["size"]))
                    self.assertFalse(got["ellipsis"])
                    self.assertLessEqual(got["ink"], got["room"] + 1.0)
                    self.assertGreaterEqual(got["text_top"], y)
                    self.assertLessEqual(got["text_top"] + got["tall"], y + h)
                    self.assertLessEqual(x + w, got["page_width"])
                    if name in ("long", "no_plans"):
                        self.assertGreaterEqual(got["size"], 13.0, (name, page))
                    if page == "licence":                                  # between the name of the OS and the heading
                        self.assertGreaterEqual(y, 137.0)
                        self.assertLessEqual(y + h, 242.0)
                    elif got["tops"]:                                      # above the badge on a card's edge
                        self.assertLessEqual(y + h + 16.0, min(got["tops"]))
                        self.assertLessEqual(max(got["bottoms"]), 808.5)
                    if got["at"]:
                        self.assertEqual([round(v) for v in got["hit"]], [round(v) for v in got["at"]])
                        self.assertLessEqual(got["at"][0] + got["at"][2], x + w)

    def test_see_the_plans_shows_the_plans(self):
        for shown in self.each():
            got = shown["see_plans"]
            self.assertEqual((got["page"], got["cards"], got["item"]["title"]), ("plans", 3, "Year end offer"))
            self.assertEqual(got["strip"], "")

    def test_the_button_of_a_plan_opens_it_as_its_card_does(self):
        for shown in self.each():
            want = {"page": "plan_go", "id": "security", "url": shown["edition_from_plans"]["url"]}
            self.assertTrue(want["url"].endswith("/portal/security-os/buy/security"), want["url"])
            self.assertEqual(shown["edition_from_plans"], want)
            self.assertEqual(shown["cards_before"], 0)
            self.assertEqual(shown["edition_from_licence"], want)

    def test_a_plan_that_is_hidden_leaves_the_person_with_the_plans(self):
        for shown in self.each():
            self.assertEqual(shown["hidden"], {"page": "plans", "waiting": "", "choice": None})

    def test_rubbish_breaks_nothing_and_what_is_good_stays(self):
        for shown in self.each():
            got = shown["rubbish"]
            self.assertEqual((got["count"], got["licence"]["item"]["title"], got["licence"]["button"]), (1, "Kept", False))
            self.assertEqual(got["plans"]["cards"], 3)

    def test_a_banner_stands_there_also_when_there_are_no_plans(self):
        for shown in self.each():
            got = shown["no_plans"]
            self.assertEqual((got["plans"]["cards"], got["plans"]["item"]["title"]), (0, "Year end offer"))
            self.assertGreater(got["missing"]["text_bottom"], got["plans"]["box"][1] + got["plans"]["box"][3])

    def test_the_sentence_of_an_offer_takes_its_turn_with_other_news(self):
        for shown in self.each():
            first, second = shown["with_offer"]
            self.assertEqual((first["item"]["title"], first["strip"]), ("New class dates", ""))
            self.assertIn("New Year offer: Security Edition for \u20b94,999.", second["item"]["title"])
            self.assertEqual(first["tops"], second["tops"])                # the cards do not jump
            self.assertAlmostEqual(shown["line_under_price"], shown["line_expected"], delta=2.0)

    def test_no_banner_where_the_key_is_only_asked_once_more(self):
        for shown in self.each():
            self.assertIsNone(shown["key_again"]["item"])
            self.assertFalse(shown["key_again"]["button"])


if __name__ == "__main__":
    unittest.main()
