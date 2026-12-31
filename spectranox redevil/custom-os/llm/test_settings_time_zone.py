#!/usr/bin/env python3
"""Tests for the Date and time page of Spectranox Settings: the list of time zones, the words
shown, the change itself (with a stand-in for the system's clock command), the rule that lets
the person at the screen make it, and that the image build installs and checks that rule.
GTK is never imported."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
LB = os.path.join(HERE, "..", "live-build")
APP_PATH = os.environ.get("SPECTRANOX_SETTINGS_APP_FILE") or \
    os.path.join(LB, "home-ui", "spectranox-settings.py")


def _load():
    spec = importlib.util.spec_from_file_location("spectranox_settings_time", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load()


def _read(*parts):
    with open(os.path.join(LB, *parts), "r", encoding="utf-8") as fh:
        return fh.read()


ZONES = ("# comment\n"
         "IN\t+2232+08822\tAsia/Kolkata\n"
         "AE,OM,RE\t+2518+05518\tAsia/Dubai\tRussia; Caucasus\n"
         "US\t+404251-0740023\tAmerica/New_York\tEastern (most areas)\n"
         "AR\t-3436-05827\tAmerica/Argentina/Buenos_Aires\tBuenos Aires\n"
         "XX\t+0000+00000\tNowhere/At_All\n"
         "IN\t+0000+00000\t../../etc/passwd\n")
COUNTRIES = ("# comment\nIN\tIndia\nAE\tUnited Arab Emirates\nOM\tOman\nRE\tRéunion\n"
             "US\tUnited States\nAR\tArgentina\nXX\tNowhere\n")
WINTER = datetime(2026, 12, 31, 3, 52, tzinfo=timezone.utc)
SUMMER = datetime(2026, 7, 1, 12, 0, tzinfo=timezone.utc)


def _have_zones():
    return bool(app.zone_offset_text("Asia/Kolkata", WINTER))


@unittest.skipUnless(_have_zones(), "this computer has no table of time zones")
class TheList(unittest.TestCase):
    def setUp(self):
        self.rows = app.zone_rows(ZONES, COUNTRIES, WINTER)

    def test_world_time_is_first_and_the_rest_is_sorted_by_country(self):
        labels = [r["label"] for r in self.rows]
        self.assertEqual(labels[0], "World time (UTC)")
        self.assertEqual(labels[1:], sorted(labels[1:], key=str.casefold))
        self.assertIn("India: Kolkata (UTC+5:30)", labels)
        self.assertIn("Argentina: Buenos Aires (UTC-3)", labels)

    def test_a_zone_shared_by_countries_is_listed_under_each(self):
        labels = [r["label"] for r in self.rows]
        # the zone's own country is named plainly, another country with the same clock says "time"
        self.assertIn("United Arab Emirates: Dubai (UTC+4)", labels)
        self.assertIn("Oman: Dubai time (UTC+4)", labels)
        self.assertEqual([r["main"] for r in self.rows if r["zone"] == "Asia/Dubai"].count(True), 1)
        self.assertEqual({r["zone"] for r in self.rows if "Dubai" in r["label"]}, {"Asia/Dubai"})

    def test_a_zone_the_system_cannot_use_and_a_path_are_left_out(self):
        zones = {r["zone"] for r in self.rows}
        self.assertNotIn("Nowhere/At_All", zones)
        self.assertFalse([z for z in zones if ".." in z or z.startswith("/")])

    def test_the_distance_from_utc_follows_the_season(self):
        self.assertEqual(app.zone_offset_text("America/New_York", WINTER), "UTC-5")
        self.assertEqual(app.zone_offset_text("America/New_York", SUMMER), "UTC-4")
        self.assertEqual(app.zone_offset_text("Etc/UTC", WINTER), "UTC")
        self.assertEqual(app.zone_offset_text("No/Such_Place", WINTER), "")

    def test_typing_finds_by_country_city_or_both(self):
        def found(text):
            return [r["label"] for r in self.rows if app.zone_matches(r, text)]
        self.assertEqual(found("india"), ["India: Kolkata (UTC+5:30)"])
        self.assertEqual(found("BUENOS aires"), ["Argentina: Buenos Aires (UTC-3)"])
        self.assertEqual(found("oman dubai"), ["Oman: Dubai time (UTC+4)"])
        self.assertEqual(found("utc"), ["World time (UTC)"])
        self.assertEqual(len(found("")), len(self.rows))
        self.assertEqual(found("atlantis"), [])

    def test_the_best_fit_for_what_was_typed_comes_first(self):
        # seen on a real start: "india" listed British Indian Ocean Territory above India
        rows = app.zone_rows("IO\t-0720+07225\tIndian/Chagos\nIN\t+2232+08822\tAsia/Kolkata\n"
                             "US\t+394606-0860929\tAmerica/Indiana/Indianapolis\n",
                             "IO\tBritish Indian Ocean Territory\nIN\tIndia\nUS\tUnited States\n", WINTER)
        fit = [r for r in rows if app.zone_matches(r, "india")]
        order = sorted(range(len(fit)), key=lambda i: (app.zone_rank(fit[i], "india"), i))
        self.assertEqual(fit[order[0]]["label"], "India: Kolkata (UTC+5:30)")
        self.assertEqual(len(fit), 3)
        self.assertEqual({app.zone_rank(r, "") for r in rows}, {0})          # nothing typed: the list's own order
        self.assertEqual(app.zone_rank(fit[0], "kolk"), 2)
        self.assertEqual(app.zone_rank(rows[2], "kolk"), 1)

    def test_the_zone_in_use_is_named_after_its_own_country(self):
        # seen on a real start: Japan's zone was shown as "Australia: Tokyo"
        rows = app.zone_rows("JP,AU\t+353916+1394441\tAsia/Tokyo\n", "AU\tAustralia\nJP\tJapan\n", WINTER)
        self.assertEqual([r["label"] for r in rows[1:]], ["Australia: Tokyo time (UTC+9)", "Japan: Tokyo (UTC+9)"])
        self.assertEqual(app.zone_label("Asia/Tokyo", rows, WINTER), "Japan: Tokyo (UTC+9)")

    def test_the_words_for_the_zone_in_use(self):
        self.assertEqual(app.zone_label("Asia/Kolkata", self.rows, WINTER), "India: Kolkata (UTC+5:30)")
        for utc in ("UTC", "Etc/UTC", ""):
            self.assertEqual(app.zone_label(utc, self.rows, WINTER), "World time (UTC)")
        # an older name the list does not hold is still said in plain words
        self.assertEqual(app.zone_label("Asia/Calcutta", self.rows, WINTER), "Calcutta (UTC+5:30)")

    def test_the_clock_text_is_in_the_chosen_zone(self):
        v = app.time_view("Asia/Kolkata", self.rows, WINTER)
        self.assertEqual(v, {"now": "09:22, Thursday 31 December 2026", "zone": "India: Kolkata (UTC+5:30)"})
        self.assertEqual(app.clock_text("Etc/UTC", WINTER), "03:52, Thursday 31 December 2026")

    def test_the_real_table_of_this_computer_gives_a_full_list(self):
        zt, ct = app.read_zone_tables()
        if not zt or not ct:
            self.skipTest("no zone tables here")
        rows = app.zone_rows(zt, ct, WINTER)
        self.assertGreater(len(rows), 300)
        self.assertTrue(app.zone_known("Asia/Kolkata", rows))
        for r in rows:
            self.assertRegex(r["zone"], app.ZONE_NAME_RE)
            self.assertNotIn("_", r["label"])


class TheZoneInUse(unittest.TestCase):
    def test_reads_where_the_clock_file_points(self):
        if os.name == "nt":
            self.skipTest("needs links")
        with tempfile.TemporaryDirectory() as tmp:
            zdir = os.path.join(tmp, "usr/share/zoneinfo/Asia")
            os.makedirs(zdir)
            os.makedirs(os.path.join(tmp, "etc"))
            open(os.path.join(zdir, "Kolkata"), "w").close()
            os.symlink(os.path.join(zdir, "Kolkata"), os.path.join(tmp, "etc/localtime"))
            self.assertEqual(app.current_zone(tmp, os.path.join(tmp, "usr/share/zoneinfo")), "Asia/Kolkata")

    def test_falls_back_to_the_name_file_then_to_world_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "etc"))
            zdir = os.path.join(tmp, "zones")
            os.makedirs(zdir)
            self.assertEqual(app.current_zone(tmp, zdir), "UTC")
            with open(os.path.join(tmp, "etc/timezone"), "w") as fh:
                fh.write("Europe/Paris\n")
            self.assertEqual(app.current_zone(tmp, zdir), "Europe/Paris")
            with open(os.path.join(tmp, "etc/timezone"), "w") as fh:
                fh.write("../../etc/shadow\n")
            self.assertEqual(app.current_zone(tmp, zdir), "UTC")


class _Done:
    def __init__(self, code, err=b""):
        self.returncode, self.stderr, self.stdout = code, err, b""


class TheChange(unittest.TestCase):
    ROWS = [{"zone": "Etc/UTC", "label": "World time (UTC)", "find": "utc"},
            {"zone": "Asia/Kolkata", "label": "India: Kolkata (UTC+5:30)", "find": "india kolkata"}]

    def test_runs_the_clock_command_without_a_password_question_and_checks_the_result(self):
        seen = []

        def run(cmd, **kw):
            seen.append((cmd, kw))
            return _Done(0)
        ok, detail = app.change_zone("Asia/Kolkata", self.ROWS, run=run, read=lambda: "Asia/Kolkata")
        self.assertEqual((ok, detail), (True, ""))
        cmd, kw = seen[0]
        self.assertEqual(cmd, ["timedatectl", "--no-ask-password", "set-timezone", "Asia/Kolkata"])
        self.assertNotIn("shell", kw)
        self.assertEqual(kw["stdin"], subprocess.DEVNULL)
        self.assertTrue(kw["timeout"])

    def test_a_name_that_is_not_in_the_list_never_reaches_the_command(self):
        ran = []
        for bad in ("Europe/Paris", "../../etc/passwd", "Asia/Kolkata; reboot", "", None, "-h"):
            ok, _detail = app.change_zone(bad, self.ROWS, run=lambda *a, **k: ran.append(a) or _Done(0))
            self.assertFalse(ok, bad)
        self.assertEqual(ran, [])

    def test_a_refusal_a_missing_command_and_an_unchanged_clock_are_failures(self):
        ok, detail = app.change_zone("Asia/Kolkata", self.ROWS, run=lambda *a, **k: _Done(1, b"Access denied"),
                                     read=lambda: "UTC")
        self.assertFalse(ok)
        self.assertIn("Access denied", detail)

        def gone(*a, **k):
            raise FileNotFoundError("timedatectl")
        self.assertFalse(app.change_zone("Asia/Kolkata", self.ROWS, run=gone)[0])
        self.assertFalse(app.change_zone("Asia/Kolkata", self.ROWS, run=lambda *a, **k: _Done(0),
                                         read=lambda: "UTC")[0])

    def test_the_sentence_of_a_failure_shows_no_internals(self):
        for text in (app.TIME_FAILED, app.TIME_NO_LIST, app.TIME_LIVE_NOTE, app.TIME_PAGE_DESC):
            self.assertFalse(app.looks_internal(text), text)
            for word in ("timedatectl", "polkit", "/etc", "zoneinfo", "Kali"):
                self.assertNotIn(word, text)

    def test_started_without_install_is_told_from_the_start_line(self):
        self.assertTrue(app.started_without_install("BOOT_IMAGE=/live/vmlinuz boot=live quiet"))
        self.assertFalse(app.started_without_install("boot=live persistence persistence-encryption=luks"))
        self.assertFalse(app.started_without_install("root=UUID=1234 ro quiet"))


class ThePage(unittest.TestCase):
    def test_the_page_is_in_the_side_list_with_a_drawn_icon(self):
        self.assertIn("time", app.PAGE_IDS)
        self.assertEqual(dict((p[0], p[1]) for p in app.PAGES)["time"], "Date and time")
        self.assertIn(dict((p[0], p[2]) for p in app.PAGES)["time"], app.DRAWN_ICONS)
        self.assertEqual(app.PAGE_GROUP["time"], app.PAGE_GROUP["about"])
        self.assertEqual(app.parse_args(["--page", "time"]).page, "time")

    def test_the_page_does_not_wait_for_the_settings_service(self):
        src = _read("home-ui", "spectranox-settings.py")
        body = src.split("    def _build_time(self, col):", 1)[1].split("    def _build_about(self, col):", 1)[0]
        self.assertIn("write=False", body)
        self.assertNotIn("self.write(", body)
        self.assertIn("self.backend._detail(\"time_zone\", detail)", body)       # the detail goes to root's log
        self.assertNotIn("set(\"error\", detail", body)

    def test_the_desktop_clock_follows_a_change(self):
        shell = _read("home-ui", "spectranox-shell.py")
        tick = shell.split("    def tick(self):", 1)[1][:400]
        self.assertIn("time.tzset()", tick)
        self.assertLess(tick.index("time.tzset()"), tick.index("time.localtime()"))


class TheRule(unittest.TestCase):
    def test_the_rule_allows_the_time_zone_only_and_only_at_the_screen(self):
        rule = _read("security", "polkit", "49-spectranox-timezone.rules")
        code = "\n".join(l for l in rule.splitlines() if not l.strip().startswith("//"))
        self.assertEqual(code.count("action.id =="), 1)
        self.assertIn('action.id == "org.freedesktop.timedate1.set-timezone"', code)
        self.assertIn("subject.local && subject.active", code)
        self.assertEqual(code.count("polkit.Result.YES"), 1)
        for other in ("set-time\"", "set-ntp", "set-local-rtc", "indexOf", "isInGroup", "org.freedesktop.policykit"):
            self.assertNotIn(other, code)

    def test_the_build_installs_the_rule_and_the_image_check_asks_for_it(self):
        control = _read("scripts", "apply-control.sh")
        self.assertIn('"${ROOT}/etc/polkit-1/rules.d/49-spectranox-timezone.rules"', control)
        self.assertIn('INSTALLED+=("${ROOT}/etc/polkit-1/rules.d/49-spectranox-timezone.rules")', control)
        checks = _read("scripts", "image-checks.sh")
        self.assertIn("etc/polkit-1/rules.d/49-spectranox-timezone.rules\n", checks)
        # the system's own folder for such rules keeps its owner and rights
        self.assertNotIn('install -d "${ROOT}/etc/polkit-1/rules.d"', control)

    def test_the_older_name_file_is_kept_in_step_with_the_clock(self):
        control = _read("scripts", "apply-control.sh")
        checks = _read("scripts", "image-checks.sh")
        for rel in ("usr/local/lib/spectranox/timezone-name", "etc/systemd/system/spectranox-timezone-name.path",
                    "etc/systemd/system/spectranox-timezone-name.service"):
            self.assertIn(rel + "\n", checks)
        # the folder is watched: a watch on the link itself did not see the swap on a real start
        self.assertIn("PathChanged=/etc\n", control)
        self.assertNotIn("PathChanged=/etc/localtime", control)
        self.assertIn('ln -sf ../spectranox-timezone-name.path "$SYSD/multi-user.target.wants/', control)
        helper = control.split('cat > "$LIB/timezone-name" <<\'EOF\'\n', 1)[1].split("\nEOF\n", 1)[0]
        self.assertIn("[ -f /etc/timezone ] || exit 0", helper)                # never makes the file itself
        agree = helper.split('= "$zone" ]; then', 1)[1].split("\nfi\n", 1)[0]
        self.assertIn("exit 0", agree)                                          # nothing written when they agree
        self.assertIn("chmod 0644 /etc/timezone", agree)                        # but every program may read it
        self.assertIn('chmod 0644 "$tmp"', helper)
        self.assertIn('ln -sf ../spectranox-timezone-name.service "$SYSD/multi-user.target.wants/', control)   # once a start
        if os.name != "nt":
            with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as fh:
                fh.write(helper + "\n")
            try:
                self.assertEqual(subprocess.run(["sh", "-n", fh.name]).returncode, 0)
            finally:
                os.unlink(fh.name)


if __name__ == "__main__":
    unittest.main()
