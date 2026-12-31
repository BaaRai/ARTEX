#!/usr/bin/env python3
"""Tests for the Spectranox Settings app (live-build/home-ui/spectranox-settings.py).

They cover the parts that need no display: formatting, the view models the pages
show, the deterministic demo backend in every scenario, the read-only fallback of
the live backend (with a stand-in hub), the arguments and the style sheet. The
module is loaded by path; GTK is never imported.
"""
import copy
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
# A scratch copy can be tested by naming it here.
APP_PATH = os.environ.get("SPECTRANOX_SETTINGS_APP_FILE") or \
    os.path.join(HERE, "..", "live-build", "home-ui", "spectranox-settings.py")


def _load():
    spec = importlib.util.spec_from_file_location("spectranox_settings_app", APP_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


app = _load()
NOW = 1_800_000_000.0          # a fixed clock for the demo and the relative times


def row(**over):
    base = {"id": "4b", "label": "4B", "params_b": 4, "state": "available", "allowed": True, "lock_reason": "",
            "fit": "cpu", "speed": "usable", "fit_reason": "Runs on the processor: needs 4.4 GB of memory, "
                                                          "5.6 GB is available for AI",
            "disk_ok": True, "installed": False, "installed_version": None, "model_id": "spectranox-4b",
            "available": True, "version": "1.2.0", "update_available": False, "size_mb": 2500, "active": False,
            "recommended": False, "cloud": True}
    base.update(over)
    return base


def ent(**over):
    base = {"licensed": True, "status": "active", "status_reason": "", "edition": "student",
            "edition_label": "Free Edition", "edition_rank": 1, "max_tier": "4b", "max_params_b": 4.0,
            "features": dict(app.EDITION_FEATURES), "credits": {"balance": 0, "updated": None},
            "expires": "2027-06-30", "plan": None, "max_devices": 1, "device_blocked": False,
            "kill": {"cloud": False, "downloads": False, "byo": False}, "min_version_ok": True,
            "update_channel": "stable", "diagnostics": "errors", "diagnostics_locked": False}
    base.update(over)
    return base


class ModuleLoading(unittest.TestCase):
    def test_the_module_loads_without_importing_gtk(self):
        self.assertNotIn("gi.repository.Gtk", sys.modules)
        self.assertIsNone(app.Gtk)

    def test_page_ids_and_scenarios_match_the_contract(self):
        # Owner changes 2+3 and 8: Plans, Credits, Remote control and Feedback each have their own
        # page now (llm/test_settings_plans.py, llm/test_settings_excel_changes.py).
        # The Cover page stands beside the Emergency protocols (llm/test_settings_cover_and_remote.py).
        self.assertEqual(app.PAGE_IDS, ("ai", "remote", "license", "plans", "credits", "updates",
                                        "notices", "targets", "privacy", "feedback",
                                        "cover", "protocols", "time", "about"))
        self.assertEqual(app.PAGE_GROUP["remote"], app.PAGE_GROUP["ai"])
        self.assertEqual(app.PAGE_GROUP["cover"], app.PAGE_GROUP["protocols"])
        self.assertEqual(app.PAGE_GROUP["plans"], app.PAGE_GROUP["license"])
        self.assertEqual(app.PAGE_GROUP["credits"], app.PAGE_GROUP["license"])
        self.assertEqual(app.PAGE_ALIASES, {})
        self.assertEqual(app.SCENARIOS, ("student", "security", "enterprise", "unlicensed", "suspended",
                                         "expired", "downloading", "nodaemon"))
        self.assertEqual(app.APP_ID, "in.spectranox.Settings")


class ProtocolState(unittest.TestCase):
    """The Emergency protocols page's live state (armed / locked / carried / normal).
    The flags cannot be read without really being in those states, so the three paths
    are redirected to a temp dir and SPECTRANOX_PROTO_STATE can force a value."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        d = self._tmp.name
        self._patch = mock.patch.multiple(
            app,
            PROTO_ARMED=os.path.join(d, "armed"),
            PROTO_LOCKED=os.path.join(d, "locked"),
            PROTO_CARRIED=os.path.join(d, "carried"))
        self._patch.start()
        os.environ.pop("SPECTRANOX_PROTO_STATE", None)

    def tearDown(self):
        self._patch.stop()
        self._tmp.cleanup()
        os.environ.pop("SPECTRANOX_PROTO_STATE", None)

    def test_normal_when_no_flag_exists(self):
        self.assertEqual(app._protocol_state(), "normal")

    def test_env_override_forces_each_state(self):
        for state in ("armed", "locked", "carried", "normal"):
            os.environ["SPECTRANOX_PROTO_STATE"] = state
            self.assertEqual(app._protocol_state(), state)
        os.environ["SPECTRANOX_PROTO_STATE"] = "garbage"   # unknown value is ignored
        self.assertEqual(app._protocol_state(), "normal")

    def test_flag_files_decide_with_armed_winning(self):
        open(app.PROTO_CARRIED, "w").close()
        self.assertEqual(app._protocol_state(), "carried")
        open(app.PROTO_LOCKED, "w").close()
        self.assertEqual(app._protocol_state(), "locked")   # locked beats carried
        open(app.PROTO_ARMED, "w").close()
        self.assertEqual(app._protocol_state(), "armed")    # armed beats all


class Formatting(unittest.TestCase):
    def test_sizes_in_megabytes_read_as_mb_gb_and_tb(self):
        self.assertEqual(app.fmt_mb(850), "850 MB")
        self.assertEqual(app.fmt_mb(2500), "2.4 GB")
        self.assertEqual(app.fmt_mb(8192), "8 GB")
        self.assertEqual(app.fmt_mb(217088), "212 GB")
        self.assertEqual(app.fmt_mb(1468006), "1.4 TB")
        self.assertEqual(app.fmt_mb(None), "")

    def test_bytes_and_speeds_are_short_and_plain(self):
        self.assertEqual(app.fmt_bytes(1), "1 byte")
        self.assertEqual(app.fmt_bytes(512), "512 bytes")
        self.assertEqual(app.fmt_bytes(12 * 1024), "12 KB")
        self.assertEqual(app.fmt_bytes(340 * 1024 ** 2), "340 MB")
        self.assertEqual(app.fmt_bytes(int(1.2 * 1024 ** 3)), "1.2 GB")
        self.assertEqual(app.fmt_speed(int(8.4 * 1024 ** 2)), "8.4 MB/s")
        self.assertEqual(app.fmt_speed(25 * 1024 ** 2), "25 MB/s")
        self.assertEqual(app.fmt_speed(300 * 1024), "300 KB/s")
        self.assertEqual(app.fmt_speed(0), "")

    def test_download_progress_uses_one_unit_for_both_numbers(self):
        total = 2500 * 1024 ** 2
        self.assertEqual(app.fmt_progress(int(total * 0.37), total), "0.9 GB of 2.4 GB")
        self.assertEqual(app.fmt_progress(100 * 1024 ** 2, 400 * 1024 ** 2), "100 MB of 400 MB")

    def test_relative_times_cover_past_future_and_unknown(self):
        self.assertEqual(app.relative_time(NOW - 10, NOW), "just now")
        self.assertEqual(app.relative_time(NOW - 60, NOW), "1 minute ago")
        self.assertEqual(app.relative_time(NOW - 300, NOW), "5 minutes ago")
        self.assertEqual(app.relative_time(NOW - 2 * 3600, NOW), "2 hours ago")
        self.assertEqual(app.relative_time(NOW - 30 * 3600, NOW), "yesterday")
        self.assertEqual(app.relative_time(NOW - 5 * 86400, NOW), "5 days ago")
        self.assertEqual(app.relative_time(NOW + 3 * 86400, NOW), "in 3 days")
        self.assertTrue(app.relative_time(NOW - 90 * 86400, NOW).startswith("on "))
        self.assertEqual(app.relative_time(None, NOW), "never")
        self.assertEqual(app.relative_time("not a time", NOW), "never")

    def test_iso_times_and_plain_dates_are_understood(self):
        self.assertEqual(app.parse_time("2027-06-30"), app.parse_time("2027-06-30T00:00:00Z"))
        self.assertEqual(app.fmt_date("2027-06-30"), "30 Jun 2027")
        self.assertEqual(app.iso_time(app.parse_time("2026-12-22T10:00:00Z")), "2026-12-22T10:00:00Z")

    def test_device_id_is_grouped_in_fours_like_the_license_screen(self):
        self.assertEqual(app.group_id("3f9a6c21d07e4b58a1c2e9f4"), "3f9a-6c21-d07e-4b58-a1c2-e9f4")

    def test_processor_names_are_shortened(self):
        self.assertEqual(app.short_cpu("Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz"), "Intel Core i5-8250U")
        self.assertEqual(app.short_cpu("AMD Ryzen 9 7950X 16-Core Processor"), "AMD Ryzen 9 7950X")

    def test_versions_compare_by_number(self):
        self.assertTrue(app.version_newer("1.10.0", "1.9.3"))
        self.assertFalse(app.version_newer("1.3.2", "1.3.2"))
        self.assertFalse(app.version_newer("", "1.0"))


class Tiles(unittest.TestCase):
    def test_an_active_tile_says_installed_with_its_version_and_carries_the_in_use_badge(self):
        v = app.tile_view(row(state="active", installed=True, installed_version="1.2.0", active=True), ent(),
                          app.EDITIONS, app.TIERS)
        self.assertEqual(v["status"], "Installed, version 1.2.0")
        self.assertEqual(v["badge"], {"text": "In use", "kind": "blue"})
        self.assertEqual(v["where"]["text"], "On this device")

    def test_an_update_tile_shows_the_amber_update_badge(self):
        v = app.tile_view(row(state="update", installed=True, installed_version="1.1.0"), ent(), app.EDITIONS,
                          app.TIERS)
        self.assertEqual(v["badge"]["text"], "Update available")
        self.assertEqual(v["badge"]["kind"], "warn")

    def test_an_available_tile_offers_the_download_size(self):
        v = app.tile_view(row(), ent(), app.EDITIONS, app.TIERS)
        self.assertEqual(v["status"], "Download, 2.4 GB")
        self.assertIsNone(v["badge"])
        self.assertFalse(v["dim"])

    def test_an_available_tile_without_disk_space_says_so(self):
        v = app.tile_view(row(disk_ok=False), ent(), app.EDITIONS, app.TIERS)
        self.assertEqual(v["badge"]["text"], "Not enough disk space")

    def test_a_too_large_tile_points_to_the_cloud_only_when_the_cloud_is_allowed(self):
        v = app.tile_view(row(state="too_large", fit="no"), ent(), app.EDITIONS, app.TIERS)
        self.assertEqual(v["status"], "Needs more memory than this device has")
        self.assertEqual(v["note"], "Runs in Spectranox Cloud")
        self.assertEqual(v["where"], {"text": "Cloud", "icon": "cloud"})
        no_cloud = ent(features=dict(app.EDITION_FEATURES, **{"ai.cloud": False}))
        v = app.tile_view(row(state="too_large", fit="no"), no_cloud, app.EDITIONS, app.TIERS)
        self.assertEqual(v["note"], "")
        self.assertIsNone(v["where"])

    def test_a_locked_tile_names_the_edition_that_includes_it_and_is_dimmed(self):
        v = app.tile_view(row(id="8b", label="8B", state="locked", allowed=False), ent(), app.EDITIONS, app.TIERS)
        self.assertEqual(v["status"], "Security Edition needed")
        self.assertTrue(v["dim"] and v["lock"])
        v = app.tile_view(row(id="48b", label="48B", state="locked", allowed=False), ent(), app.EDITIONS, app.TIERS)
        self.assertEqual(v["status"], "Ultimate Security Edition needed")

    def test_an_unreleased_tile_says_not_released_yet_and_is_dimmed(self):
        v = app.tile_view(row(id="92b", state="unreleased", model_id=None, available=False), ent(), app.EDITIONS,
                          app.TIERS)
        self.assertEqual(v["status"], "Not released yet")
        self.assertTrue(v["dim"])
        self.assertIsNone(v["where"])

    def test_a_recommended_tile_and_a_selected_tile_are_marked(self):
        v = app.tile_view(row(recommended=True), ent(), app.EDITIONS, app.TIERS, selected="4b")
        self.assertTrue(v["recommended"])
        self.assertTrue(v["selected"])

    def test_a_tile_with_a_running_download_shows_the_percentage(self):
        jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "downloading", "done_bytes": 37,
                 "total_bytes": 100, "speed_bps": 1}]
        self.assertEqual(app.tile_view(row(), ent(), app.EDITIONS, app.TIERS, jobs)["status"], "Downloading, 37%")

    def test_the_default_tile_prefers_a_running_download_then_the_model_in_use_then_the_recommendation(self):
        tiers = [row(id="1.5b", active=True, model_id="m1"), row(id="2b", model_id="m2"),
                 row(id="4b", recommended=True, model_id="m4")]
        self.assertEqual(app.default_tier(tiers), "1.5b")
        self.assertEqual(app.default_tier(tiers, [{"model_id": "m2", "stage": "queued"}]), "2b")
        self.assertEqual(app.default_tier(tiers, (), wanted="4b"), "4b")
        tiers[0]["active"] = False
        self.assertEqual(app.default_tier(tiers), "4b")


class DetailStrip(unittest.TestCase):
    def test_an_available_model_offers_a_download_with_its_size(self):
        d = app.detail_view(row(), ent())
        self.assertEqual([a["id"] for a in d["actions"]], ["download"])
        self.assertEqual(d["actions"][0]["label"], "Download (2.4 GB)")
        self.assertTrue(d["actions"][0]["enabled"])
        self.assertIn("needs 4.4 GB", d["lines"][0][0])

    def test_downloads_switched_off_by_the_vendor_disable_the_download(self):
        d = app.detail_view(row(), ent(kill={"cloud": False, "downloads": True, "byo": False}))
        self.assertFalse(d["actions"][0]["enabled"])
        self.assertIn("Model downloads are switched off for this license.", [t for t, _k in d["lines"]])

    def test_a_suspended_license_explains_why_downloads_are_off(self):
        feats = {k: (False if k.startswith("ai.") or k == "models.download" else v)
                 for k, v in app.EDITION_FEATURES.items()}
        d = app.detail_view(row(), ent(status="suspended", features=feats))
        self.assertIn("Model downloads are switched off: this license is suspended.", [t for t, _k in d["lines"]])

    def test_without_the_daemon_write_actions_are_disabled_but_still_listed(self):
        d = app.detail_view(row(), ent(), writable=False)
        self.assertEqual(d["actions"][0]["id"], "download")
        self.assertFalse(d["actions"][0]["enabled"])

    def test_an_installed_model_can_be_used_or_removed(self):
        d = app.detail_view(row(state="installed", installed=True, installed_version="1.2.0"), ent())
        self.assertEqual([a["id"] for a in d["actions"]], ["use", "remove"])

    def test_an_update_offers_the_update_first(self):
        d = app.detail_view(row(state="update", installed=True, installed_version="1.1.0"), ent())
        self.assertEqual([a["id"] for a in d["actions"]], ["download", "use", "remove"])
        self.assertEqual(d["actions"][0]["label"], "Update (2.4 GB)")

    def test_the_model_in_use_has_no_action_and_says_so(self):
        d = app.detail_view(row(state="active", active=True, installed=True), ent())
        self.assertEqual(d["actions"], [])
        self.assertIn(("Spectranox AI uses this model now.", "good"), d["lines"])

    def test_a_locked_model_offers_the_upgrade_only_when_there_is_an_address(self):
        locked = row(id="8b", label="8B", state="locked", allowed=False,
                     lock_reason="Your Free Edition includes models up to 4B.")
        d = app.detail_view(locked, ent(), {"upgrade_url": "https://example.com/up"})
        self.assertEqual(d["actions"][0]["id"], "upgrade")
        self.assertTrue(d["actions"][0]["enabled"])
        self.assertFalse(d["actions"][0]["write"])
        d = app.detail_view(locked, ent(), {})
        self.assertFalse(d["actions"][0]["enabled"])

    def test_a_running_download_shows_bytes_speed_and_cancel(self):
        total = 2500 * 1024 ** 2
        jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "downloading", "done_bytes": int(total * 0.37),
                 "total_bytes": total, "speed_bps": int(8.4 * 1024 ** 2)}]
        d = app.detail_view(row(), ent(), jobs=jobs)
        self.assertEqual(d["progress"]["text"], "0.9 GB of 2.4 GB, 8.4 MB/s")
        self.assertAlmostEqual(d["progress"]["fraction"], 0.37, places=2)
        self.assertEqual([a["id"] for a in d["actions"]], ["cancel"])
        self.assertTrue(d["actions"][0]["enabled"])

    def test_installing_can_no_longer_be_cancelled(self):
        jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "installing", "done_bytes": 1, "total_bytes": 1}]
        d = app.detail_view(row(), ent(), jobs=jobs)
        self.assertEqual(d["progress"]["text"], "Installing")
        self.assertFalse(d["actions"][0]["enabled"])

    def test_a_failed_download_is_reported_in_red(self):
        # The line is chosen by the code of the job; the text in "error" is never shown.
        jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "failed", "code": "damaged",
                 "error": "the checksum did not match"}]
        d = app.detail_view(row(), ent(), jobs=jobs)
        self.assertIn(("The last download failed: the file arrived damaged. Press Download to try again.",
                       "error"), d["lines"])
        jobs = [{"id": "j1", "model_id": "spectranox-4b", "stage": "failed", "error": "the checksum did not match"}]
        d = app.detail_view(row(), ent(), jobs=jobs)
        self.assertIn(("The last download did not finish. Press Download to try again.", "error"), d["lines"])

    def test_an_unreleased_size_says_it_is_not_released(self):
        d = app.detail_view(row(id="92b", label="92B", state="unreleased", model_id=None), ent())
        self.assertEqual(d["lines"], [("Spectranox has not released a 92B model yet.", "info")])


class Hardware(unittest.TestCase):
    def test_an_nvidia_card_on_nouveau_is_not_claimed_as_ready(self):
        hw = app._demo_hardware("student")
        v = app.hardware_view(hw, {"tier": "4b", "why": "4B is the largest allowed model"})
        self.assertEqual(v["cells"][0]["value"], "NVIDIA GeForce MX150")
        self.assertEqual(v["cells"][0]["note"], "Not used for AI")
        self.assertIn("driver is not installed", v["gpu_note"])
        self.assertEqual(v["storage"], "Models are kept on disk, 212 GB free")
        self.assertEqual(v["recommendation"], "Recommended: 4B is the largest allowed model.")

    def test_an_accelerated_card_says_it_runs_ai_with_its_memory(self):
        v = app.hardware_view(app._demo_hardware("security"))
        self.assertEqual(v["cells"][0]["value"], "NVIDIA GeForce RTX 4090, 24 GB")
        self.assertEqual(v["cells"][0]["note"], "Runs AI")
        self.assertEqual(v["gpu_note"], "")

    def test_a_live_session_says_models_are_lost_at_shutdown(self):
        v = app.hardware_view(app._demo_hardware("vm"))
        self.assertEqual(v["storage"], "This is a live session: models are kept in memory and are lost at shutdown")
        self.assertIn("virtual machine", v["cells"][2]["note"])

    def test_no_graphics_card_and_no_data_read_honestly(self):
        v = app.hardware_view({})
        self.assertEqual(v["cells"][0]["value"], "No graphics card")
        self.assertEqual(v["cells"][1]["value"], "Unknown")
        self.assertEqual(v["cells"][2]["value"], "Unknown processor")
        self.assertEqual(v["recommendation"], "")


class LicensePage(unittest.TestCase):
    def snap(self, status="active", **lic):
        base = {"present": True, "key_hash": "7c41d2a9e0b35f86c1d4a7e29b30f5c8", "status": status, "credits": None,
                "cloud_linked": False}
        base.update(lic)
        return {"ent": ent(status=status, status_reason="payment is overdue" if status == "suspended" else ""),
                "state": {"license": base}, "device_id": "3f9a6c21d07e4b58a1c2e9f4", "secrets": {}}

    def test_status_pills_follow_the_license_status(self):
        for status, pill in (("active", ("Active", "good")), ("suspended", ("Suspended", "warn")),
                             ("revoked", ("Revoked", "error")), ("expired", ("Expired", "error")),
                             ("unlicensed", ("Not activated", "neutral"))):
            v = app.license_view(self.snap(status))
            self.assertEqual((v["pill"]["text"], v["pill"]["kind"]), pill, status)

    def test_a_blocked_device_overrides_the_pill(self):
        s = self.snap()
        s["ent"]["device_blocked"] = True
        self.assertEqual(app.license_view(s)["pill"]["text"], "Device blocked")

    def test_rows_show_that_a_license_is_activated_and_the_grouped_device_id(self):
        rows = dict(app.license_view(self.snap())["rows"])
        self.assertEqual(rows["License"], "Activated on this device")      # no piece of the key's hash
        # The service keeps the key's fingerprint from everyone but root: an active license is still one.
        self.assertEqual(dict(app.license_view(self.snap(key_hash=""))["rows"])["License"], "Activated on this device")
        none = app.license_view(self.snap("unlicensed", key_hash="", present=False))
        self.assertEqual(dict(none["rows"])["License"], "No license activated")
        self.assertEqual(rows["Device ID"], "3f9a-6c21-d07e-4b58-a1c2-e9f4")
        self.assertEqual(rows["Expires"], "30 Jun 2027")
        self.assertEqual(rows["Devices allowed"], "1")
        self.assertEqual(rows["Plan"], "Not set")

    def test_a_suspended_license_shows_its_reason(self):
        rows = dict(app.license_view(self.snap("suspended"))["rows"])
        self.assertEqual(rows["Reason"], "Payment is overdue.")

    def test_credits_are_never_invented(self):
        self.assertEqual(app.license_view(self.snap())["credits"]["text"], "No credits")
        s = self.snap(credits=1250)
        s["ent"]["credits"] = {"balance": 1250, "updated": NOW - 300}
        c = app.license_view(s, now=NOW)["credits"]
        self.assertEqual((c["text"], c["unit"], c["sub"]), ("1,250", "credits", "Updated 5 minutes ago"))
        self.assertFalse(c["low"])

    def test_the_view_has_no_button_to_a_plans_page(self):
        """The plans stand on the License page itself, under these details."""
        for status in ("active", "suspended", "unlicensed", "expired", "revoked"):
            self.assertEqual(set(app.license_view(self.snap(status))),
                             {"edition", "pill", "rows", "credits", "cloud", "status"}, status)

    def test_the_cloud_card_follows_the_link_and_the_license(self):
        self.assertFalse(app.license_view(self.snap())["cloud"]["linked"])
        self.assertTrue(app.license_view(self.snap(cloud_linked=True))["cloud"]["linked"])
        s = self.snap()
        s["ent"]["features"]["ai.cloud"] = False
        self.assertEqual(app.license_view(s)["cloud"]["text"], "Not available")


class NoticesTargetsUpdates(unittest.TestCase):
    def test_notice_links_are_shown_only_when_the_hub_trusts_them(self):
        items = [{"id": "a", "title": "T", "body": "B", "severity": "warning", "created": NOW - 7200,
                  "url": "https://spectranox.in/x", "url_ok": True, "url_label": "Open", "read": False},
                 {"id": "b", "title": "T2", "body": "", "severity": "odd", "created": None,
                  "url": "https://evil.example/", "url_ok": False, "read": True}]
        v = app.notices_view(items, NOW)
        self.assertEqual(v[0]["link"], {"label": "Open", "url": "https://spectranox.in/x"})
        self.assertEqual(v[0]["date"], "2 hours ago")
        self.assertTrue(v[0]["unread"])
        self.assertIsNone(v[1]["link"])
        self.assertEqual(v[1]["severity"], "info")
        self.assertFalse(v[1]["unread"])
        self.assertEqual(app.unread_of(items), 1)

    def test_policy_sentences_match_the_three_modes(self):
        self.assertEqual(app.policy_view({"mode": "open"})["sentence"], "Spectranox tools may reach any target.")
        self.assertEqual(app.policy_view({"mode": "blocklist", "block": ["x.com"]})["sentence"],
                         "Spectranox tools may reach any target except the blocked ones below.")
        v = app.policy_view({"mode": "allowlist", "allow": ["a.com"], "allow_private": True})
        self.assertEqual(v["sentence"], "Spectranox tools may reach only the targets listed below (plus your own "
                                        "lab network).")
        self.assertTrue(v["private_line"])
        v = app.policy_view({"mode": "allowlist", "allow_private": False, "invalid": ["bad rule"]})
        self.assertEqual(v["sentence"], "Spectranox tools may reach only the targets listed below.")
        self.assertEqual(v["invalid"], "1 rule from Spectranox could not be read and is ignored.")

    def test_a_target_check_reads_green_when_allowed_and_red_with_the_reason_when_blocked(self):
        # The window's own words: the target, the verdict, and the rule of the license that blocks it.
        self.assertEqual(app.check_result_view([{"target": "a.com", "allowed": True, "reason": "listed"}]),
                         ("a.com is allowed.", "good"))
        self.assertEqual(app.check_result_view([{"target": "b.com", "allowed": False, "reason": "not listed"}],
                                               {"mode": "allowlist"}),
                         ("b.com is blocked: it is not one of the targets your license permits.", "error"))
        self.assertEqual(app.check_result_view([{"target": "c.org", "allowed": False, "rule": "*.org",
                                                 "reason": "c.org is blocked by your license policy"}]),
                         ("c.org is blocked by a rule of your license (*.org).", "error"))

    def test_an_offered_release_reads_ready_to_install(self):
        snap = {"ent": ent(), "os_version": "1.3.2",
                "state": {"releases": {"stable": {"version": "1.4.0", "notes": "Notes", "mandatory": False}},
                          "sync": {"last_ok": NOW - 600}}}
        v = app.update_view(snap, now=NOW)
        self.assertEqual(v["line"], "Spectranox Security OS 1.4.0 is ready to install.")
        self.assertTrue(v["available"])
        self.assertEqual(v["install_label"], "Install now")
        self.assertEqual(v["checked"], "10 minutes ago")

    def test_a_mandatory_update_or_an_unsupported_version_is_marked_required(self):
        snap = {"ent": ent(), "os_version": "1.3.2",
                "state": {"releases": {"stable": {"version": "1.4.0", "mandatory": True}}}}
        self.assertEqual(app.update_view(snap)["install_label"], "Required update")
        snap = {"ent": ent(min_version_ok=False), "os_version": "1.3.2", "state": {}}
        v = app.update_view(snap)
        self.assertEqual(v["kind"], "warn")
        self.assertTrue(v["required"])

    def test_a_check_that_finds_nothing_says_up_to_date(self):
        snap = {"ent": ent(), "os_version": "1.3.2", "state": {}}
        check = {"available": False, "latest": "1.3.2", "meta": {}, "checked": True, "code": "up_to_date",
                 "reason": "Spectranox Security OS is up to date."}
        v = app.update_view(snap, check)
        self.assertEqual((v["line"], v["kind"]), ("Spectranox Security OS is up to date.", "good"))
        failed = {"available": False, "latest": None, "meta": None, "checked": False, "code": "offline",
                  "reason": "Could not check for updates. Check the internet connection and try again."}
        v = app.update_view(snap, failed)
        self.assertEqual((v["line"], v["kind"]),
                         ("Could not check for updates. Check the internet connection and try again.", "error"))
        self.assertEqual(app.update_view(snap, {"available": False, "latest": None, "code": "not_set_up"})["kind"],
                         "info")

    def test_model_updates_are_listed(self):
        snap = {"ent": ent(), "os_version": "1", "state": {},
                "tiers": [row(state="update", update_available=True, installed_version="1.1.0")]}
        self.assertEqual(app.update_view(snap)["models"][0]["text"], "4B model: version 1.2.0 is available")


class ProvidersAndFooter(unittest.TestCase):
    def test_the_footer_names_what_the_assistant_uses_or_the_error_and_its_fix(self):
        self.assertEqual(app.footer_view({"ok": True, "label": "Spectranox Cloud, 24B model"}),
                         ("Spectranox AI now uses: Spectranox Cloud, 24B model", "info"))
        # A problem is told in the window's own words, chosen by the code of the answer.
        self.assertEqual(app.footer_view({"ok": False, "code": "key", "provider": "openai",
                                          "error": "anything", "fix": "anything"},
                                         {"settings": {"mode": "online", "online": {"provider": "openai"}}}),
                         ("No API key is saved for OpenAI. Paste your key under Online provider and press Save "
                          "key.", "error"))
        self.assertIn("chosen automatically", app.footer_view({"ok": True, "default_route": True})[0])

    def test_a_stored_key_is_shown_only_by_its_last_four_characters(self):
        self.assertEqual(app.key_hint_text({"set": True, "hint": "\u2026abcd"}), "Saved, ends in abcd")
        self.assertEqual(app.key_hint_text({"set": False, "hint": ""}), "")
        demo = app.DemoBackend("security", now=NOW)
        secret = "sk-live-0123456789abcdefWXYZ"
        status = demo.call("secrets.set", {"provider": "anthropic", "api_key": secret})
        self.assertNotIn(secret, json.dumps(status))
        self.assertNotIn(secret, json.dumps(demo.snapshot()))
        self.assertEqual(app.key_hint_text(status["anthropic"]), "Saved, ends in WXYZ")

    def test_provider_rows_explain_why_a_provider_cannot_be_chosen(self):
        rows = {r["id"]: r for r in app.provider_rows(app.DemoBackend("student", now=NOW).snapshot())}
        self.assertEqual(rows["spectranox"]["sub"], "Not connected to this device")
        self.assertEqual(rows["openai"]["sub"], "No API key saved")
        rows = {r["id"]: r for r in app.provider_rows(app.DemoBackend("security", now=NOW).snapshot())}
        self.assertEqual(rows["spectranox"]["sub"], "1,250 credits left")
        self.assertEqual(rows["openai"]["sub"], "API key saved, ends in k9Qe")
        rows = {r["id"]: r for r in app.provider_rows(app.DemoBackend("suspended", now=NOW).snapshot())}
        self.assertFalse(any(r["enabled"] for r in rows.values()))
        self.assertEqual(rows["openai"]["sub"], "Switched off: this license is suspended")

    def test_connection_test_results_read_as_one_plain_line(self):
        self.assertEqual(app.test_result_view({"ok": True, "latency_ms": 412, "models": 12, "detail": "x"}),
                         ("Connected in 412 ms; 12 models available.", "good"))
        self.assertEqual(app.test_result_view({"ok": False, "latency_ms": 5, "detail": "The key was refused.",
                                               "code": "auth"}, None, "openai"),
                         ("The provider did not accept the API key. Check the key and save it again.", "error"))
        self.assertEqual(app.test_result_view({"ok": False, "code": "key", "error": "No key", "fix": "Save one"},
                                              None, "anthropic"),
                         ("No API key is saved for Claude (Anthropic). Paste your key under Online provider "
                          "and press Save key.", "error"))
        warn = app.test_result_view({"ok": True, "latency_ms": 9, "models": 2,
                                     "detail": "Connected. The selected model x is not on that server."})
        self.assertEqual(warn, ("Connected in 9 ms; 2 models available. The chosen model is not on that server.",
                                "warn"))

    def test_model_lists_accept_names_or_records(self):
        self.assertEqual(app.models_list(["a", {"id": "b", "label": "B"}, {}, 3]), [("a", "a"), ("b", "B")])

    def test_diagnostics_locked_by_the_issuer_show_the_vendor_level(self):
        snap = app.DemoBackend("student", now=NOW).snapshot()
        v = app.diagnostics_view(snap)
        self.assertTrue(v["locked"])
        self.assertEqual(v["level"], "errors")
        self.assertEqual(v["lock_text"], "Your license issuer requires this setting.")
        self.assertIn("reported", v["violations"])
        snap = app.DemoBackend("enterprise", now=NOW).snapshot()
        snap["settings"]["diagnostics"] = "off"
        self.assertEqual(app.diagnostics_view(snap)["level"], "off")
        self.assertIn("not reported", app.diagnostics_view(snap)["violations"])

    def test_the_integrity_line_is_plain_and_never_shows_a_raw_error(self):
        # Owner change 5: a percentage, never a count of files (a number helps an attacker).
        self.assertEqual(app.integrity_view({"ok": True, "checked": 1874}),
                         ("good", "Verified: all files match the vendor signature (100%)"))
        # a few files wrong, out of a known total: the rounded share that match, held below 100%
        self.assertEqual(app.integrity_view({"ok": False, "checked": 1874, "mismatches": ["a"], "missing": []})[1],
                         "Verified: 99% of files match the vendor signature")
        self.assertEqual(app.integrity_view({"ok": False, "checked": 4, "mismatches": ["a"], "missing": ["b"]})[1],
                         "Verified: 50% of files match the vendor signature")
        # no raw count of files appears anywhere
        for res in ({"ok": True, "checked": 1874},
                    {"ok": False, "checked": 1874, "mismatches": ["a"], "missing": []},
                    {"ok": False, "checked": 4, "mismatches": ["a"], "missing": ["b"]}):
            self.assertNotIn(str(res["checked"]), app.integrity_view(res)[1])
        # bad files but no count to work the share out: plainly said, still no number
        self.assertEqual(app.integrity_view({"ok": False, "mismatches": ["a"], "missing": ["b", "c"]})[1],
                         "Not verified: some files do not match the vendor signature")
        kind, text = app.integrity_view({"ok": False, "reason": "manifest unreadable: [Errno 2] No such file"})
        self.assertEqual(kind, "warn")
        self.assertNotIn("Errno", text)
        self.assertEqual(app.integrity_view(None)[0], "error")

    def test_error_messages_are_the_windows_own_sentences(self):
        self.assertIn("could not be reached", app.error_message(app.BackendError("unavailable", "x")))
        # The text that comes with a failure is never shown: a code the window does not know
        # gets the fixed sentence.
        self.assertEqual(app.error_message(app.BackendError("other", "something failed")), app.MSG_TRY_AGAIN)


class DemoScenarios(unittest.TestCase):
    KEYS = ("daemon", "writable", "state", "ent", "settings", "secrets", "describe", "hardware", "recommend",
            "tiers", "jobs", "notices", "unread", "policy", "endpoints", "os_version", "device_id")

    def test_every_scenario_gives_a_complete_snapshot_with_nine_tiers(self):
        for sc in app.SCENARIOS:
            snap = app.DemoBackend(sc, now=NOW).snapshot()
            for key in self.KEYS:
                self.assertIn(key, snap, f"{sc}: {key}")
            self.assertEqual([r["id"] for r in snap["tiers"]], [t["id"] for t in app.TIERS], sc)
            json.dumps(snap)

    def test_the_demo_is_deterministic(self):
        for sc in app.SCENARIOS:
            a = app.DemoBackend(sc, now=NOW).snapshot()
            b = app.DemoBackend(sc, now=NOW).snapshot()
            self.assertEqual(a, b, sc)

    def test_an_unknown_scenario_is_refused(self):
        with self.assertRaises(ValueError):
            app.DemoBackend("nope")

    def test_student_has_15b_in_use_2b_and_4b_available_and_the_rest_locked(self):
        snap = app.DemoBackend("student", now=NOW).snapshot()
        states = {r["id"]: r["state"] for r in snap["tiers"]}
        self.assertEqual(states["1.5b"], "active")
        self.assertEqual((states["2b"], states["4b"]), ("available", "available"))
        self.assertTrue(all(states[t] in ("locked", "unreleased") for t in ("8b", "16b", "24b", "48b", "72b", "92b")))
        self.assertEqual(snap["ent"]["edition_label"], "Free Edition")
        self.assertEqual(snap["unread"], 2)
        self.assertEqual(snap["policy"]["mode"], "allowlist")
        self.assertEqual(len(snap["policy"]["allow"]), 3)
        gpu = snap["hardware"]["gpus"][0]
        self.assertEqual((gpu["vendor"], gpu["driver"], gpu["accelerated"]), ("nvidia", "nouveau", False))
        self.assertTrue(snap["describe"]["ok"])

    def test_security_is_online_with_a_linked_cloud_and_1250_credits_on_a_24_gb_card(self):
        snap = app.DemoBackend("security", now=NOW).snapshot()
        self.assertEqual(snap["settings"]["mode"], "online")
        self.assertEqual(snap["settings"]["online"]["provider"], "spectranox")
        self.assertTrue(snap["secrets"]["spectranox"]["linked"])
        self.assertEqual(snap["state"]["license"]["credits"], 1250)
        self.assertEqual(snap["hardware"]["accelerated_vram_mb"], 24564)
        self.assertEqual(snap["describe"]["label"], "Spectranox Cloud, 24B model")
        states = {r["id"]: r["state"] for r in snap["tiers"]}
        self.assertEqual(states["48b"], "locked")
        self.assertNotIn("active", states.values())

    def test_enterprise_has_a_48_gb_card_and_unlocks_every_size(self):
        snap = app.DemoBackend("enterprise", now=NOW).snapshot()
        self.assertEqual(snap["hardware"]["accelerated_vram_mb"], 49140)
        self.assertNotIn("locked", {r["state"] for r in snap["tiers"]})
        self.assertEqual({r["id"]: r["state"] for r in snap["tiers"]}["92b"], "unreleased")

    def test_unlicensed_keeps_the_ai_working_without_a_license(self):
        snap = app.DemoBackend("unlicensed", now=NOW).snapshot()
        self.assertEqual(snap["ent"]["status"], "unlicensed")
        self.assertFalse(snap["ent"]["licensed"])
        self.assertTrue(snap["describe"]["ok"])
        self.assertEqual(app.license_view(snap)["pill"]["text"], "Not activated")
        self.assertIn("too_large", {r["state"] for r in snap["tiers"]})

    def test_suspended_switches_the_ai_off_and_says_why(self):
        snap = app.DemoBackend("suspended", now=NOW).snapshot()
        self.assertFalse(snap["describe"]["ok"])
        self.assertEqual(snap["describe"]["code"], "license")
        self.assertFalse(snap["ent"]["features"]["ai.offline"])
        self.assertEqual(app.license_view(snap)["pill"]["text"], "Suspended")
        self.assertEqual(app.footer_view(snap["describe"])[1], "error")

    def test_downloading_shows_4b_at_37_percent(self):
        snap = app.DemoBackend("downloading", now=NOW).snapshot()
        job = snap["jobs"][0]
        self.assertEqual(job["model_id"], "spectranox-4b")
        self.assertEqual(int(app.job_fraction(job) * 100), 37)
        self.assertEqual(app.default_tier(snap["tiers"], snap["jobs"]), "4b")
        self.assertNotIn("frozen", job)

    def test_nodaemon_is_read_only_but_can_still_check_a_target(self):
        demo = app.DemoBackend("nodaemon", now=NOW)
        snap = demo.snapshot()
        self.assertFalse(snap["daemon"])
        self.assertFalse(snap["writable"])
        self.assertTrue(snap["secrets"].get("unknown"))
        for op, args in (("settings.set", {"settings": {"mode": "online"}}), ("models.download", {"id": "x"}),
                         ("feedback.send", {"text": "hi", "category": "general"})):
            with self.assertRaises(app.BackendError) as cm:
                demo.call(op, args)
            self.assertEqual(cm.exception.code, "unavailable")
        res = demo.call("policy.check", {"targets": ["client-site.example.com", "other.example.org"]})
        self.assertEqual([r["allowed"] for r in res], [True, False])


class DemoOperations(unittest.TestCase):
    def setUp(self):
        self.demo = app.DemoBackend("student", now=NOW)

    def test_switching_to_online_changes_what_the_assistant_uses(self):
        reply = self.demo.call("settings.set", {"settings": {"mode": "online"}})
        self.assertEqual(reply["settings"]["mode"], "online")
        self.assertFalse(reply["describe"]["ok"])
        self.assertEqual(reply["describe"]["code"], "cloud_link")
        with self.assertRaises(app.BackendError):
            self.demo.call("settings.set", {"settings": {"nonsense": 1}})

    def test_a_download_runs_through_every_stage_and_installs_the_model(self):
        job = self.demo.call("models.download", {"id": "spectranox-2b"})["job"]
        self.assertEqual(self.demo.call("models.download", {"id": "spectranox-2b"})["job"], job)
        stages = []
        for _ in range(12):
            self.demo.tick()
            stages.append(self.demo.jobs()[0]["stage"])
        self.assertEqual(stages[0], "downloading")
        self.assertIn("verifying", stages)
        self.assertIn("installing", stages)
        self.assertEqual(stages[-1], "done")
        states = {r["id"]: r["state"] for r in self.demo.snapshot()["tiers"]}
        self.assertEqual(states["2b"], "installed")

    def test_a_download_can_be_cancelled_before_it_installs(self):
        job = self.demo.call("models.download", {"id": "spectranox-4b"})["job"]
        self.demo.tick()
        self.assertEqual(self.demo.call("models.cancel", {"job": job}), {"cancelled": True})
        self.assertEqual(self.demo.jobs()[0]["stage"], "cancelled")
        self.assertFalse(self.demo.tick())

    def test_using_and_removing_a_model(self):
        self.demo.installed["2b"] = "1.2.0"
        reply = self.demo.call("models.use", {"id": "spectranox-2b"})
        self.assertEqual(reply["settings"]["offline"]["tier"], "2b")
        self.assertEqual({r["id"]: r["state"] for r in self.demo.snapshot()["tiers"]}["2b"], "active")
        self.demo.call("models.remove", {"id": "spectranox-2b"})
        self.assertEqual({r["id"]: r["state"] for r in self.demo.snapshot()["tiers"]}["2b"], "available")

    def test_acknowledging_notices_lowers_the_unread_count(self):
        self.assertEqual(self.demo.call("notices.ack", {"id": "lab-week"}), {"unread": 1})
        self.assertEqual(self.demo.snapshot()["unread"], 1)

    def test_linking_the_cloud_needs_a_well_formed_key(self):
        self.assertFalse(self.demo.call("cloud.link", {"license_key": "nope"})["ok"])
        self.assertTrue(self.demo.call("cloud.link", {"license_key": "ABCDE-12345-ABCDE-12345-ABCDE"})["ok"])
        self.assertTrue(self.demo.snapshot()["secrets"]["spectranox"]["linked"])

    def test_the_demo_never_activates_a_license(self):
        res = self.demo.call("license.activate", {"license_key": "ABCDE-12345-ABCDE-12345-ABCDE"})
        self.assertFalse(res["ok"])

    def test_update_check_and_feedback_answer(self):
        check = self.demo.call("update.check")
        self.assertTrue(check["available"])
        self.assertEqual(check["latest"], "1.4.0")
        self.assertEqual(self.demo.call("feedback.send", {"text": "Great", "category": "idea", "rating": 5,
                                                          "include_diagnostics": False, "contact": ""}),
                         {"queued": True})
        with self.assertRaises(app.BackendError):
            self.demo.call("feedback.send", {"text": "  ", "category": "idea"})

    def test_connection_tests_are_deterministic(self):
        res = self.demo.call("ai.test", {"settings": {"mode": "online", "online": {"provider": "openai"}}})
        self.assertEqual(res["code"], "key")
        res = app.DemoBackend("security", now=NOW).call("ai.test", {})
        self.assertEqual(app.test_result_view(res), ("Connected in 412 ms; 4 models available.", "good"))

    def test_an_unknown_operation_is_refused(self):
        with self.assertRaises(app.BackendError) as cm:
            self.demo.call("no.such.op")
        self.assertEqual(cm.exception.code, "unknown_op")


class FakeHub:
    """A stand-in for spectranox_control with the daemon stopped."""

    class ControlUnavailable(Exception):
        pass

    class ControlError(Exception):
        def __init__(self, code="error", message=""):
            super().__init__(message)
            self.code, self.message = code, message

    def __init__(self, root, mode="down"):
        self.root = root
        self.mode = mode
        self.MODELS_STATE_DIR = os.path.join(root, "models")
        self.STATE_PATH = os.path.join(root, "state.json")
        self.AI_SETTINGS_PATH = os.path.join(root, "ai.json")
        self.STATUS_PATH = os.path.join(root, "status.json")
        self.SOCKET_PATH = os.path.join(root, "control.sock")
        self.calls = []

    def call(self, op, args=None, timeout=15.0):
        self.calls.append(op)
        if self.mode == "down":
            raise self.ControlUnavailable("the control service is not running")
        if self.mode == "denied":
            raise self.ControlError("denied", "not allowed")
        if op == "settings.get":
            return {"settings": copy.deepcopy(app.DEFAULT_SETTINGS), "secrets": {}, "describe": {"ok": True}}
        if op == "state":
            return {"license": {"status": "active"}, "entitlements": ent(), "policy": {"effective": {"mode": "open"}}}
        if op == "notices.list":
            return [{"id": "n", "title": "t", "read": False}]
        return [] if op in ("tiers", "models.jobs") else {}

    def load_state(self):
        return {"license": {"status": "active", "key_hash": "ab" * 16}, "entitlements": ent(),
                "policy": {"effective": {"mode": "blocklist", "block": ["x.example"]}}}

    def notices(self, state):
        return [{"id": "n1", "title": "Hello", "read": False}]

    def endpoints(self, state):
        return {"buy_url": "https://example.com/buy"}

    def vendor_config(self, state):
        return {}

    def scope_policy(self, state):
        return state["policy"]["effective"]


class FakeSettings:
    def load_settings(self):
        s = copy.deepcopy(app.DEFAULT_SETTINGS)
        s["mode"] = "online"
        return s

    def describe(self, settings):
        return {"ok": True, "label": "From the settings file"}

    def recommendation(self, hw=None, state=None):
        return {"tier": "2b", "why": "fits"}

    def tiers_view(self, hw=None, state=None):
        return [row(id="2b", label="2B")]


class FakeHardware:
    def detect(self):
        return {"ram_mb": 8192}


class LiveFallback(unittest.TestCase):
    def test_a_stopped_daemon_gives_a_read_only_snapshot_from_the_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            hub = FakeHub(tmp)
            jobs = os.path.join(hub.MODELS_STATE_DIR, "jobs")
            os.makedirs(jobs)
            with open(os.path.join(jobs, "j1.json"), "w", encoding="utf-8") as fh:
                json.dump({"id": "j1", "model_id": "spectranox-2b", "stage": "downloading", "started": "2026"}, fh)
            backend = app.LiveBackend(mods={"spectranox_control": hub, "spectranox_ai_settings": FakeSettings(),
                                            "spectranox_hardware": FakeHardware(), "spectranox_guard": None,
                                            "spectranox_policy": None})
            snap = backend.snapshot()
            self.assertFalse(snap["daemon"])
            self.assertFalse(snap["writable"])
            self.assertEqual(snap["settings"]["mode"], "online")
            self.assertEqual(snap["describe"]["label"], "From the settings file")
            self.assertEqual(snap["secrets"], {"unknown": True})
            self.assertEqual(snap["tiers"][0]["id"], "2b")
            self.assertEqual(snap["jobs"][0]["id"], "j1")
            self.assertEqual(snap["policy"]["mode"], "blocklist")
            self.assertEqual(snap["unread"], 1)
            self.assertEqual(snap["endpoints"]["buy_url"], "https://example.com/buy")
            with self.assertRaises(app.BackendError) as cm:
                backend.call("settings.set", {"settings": {"mode": "offline"}})
            self.assertEqual(cm.exception.code, "unavailable")
            self.assertEqual(backend.watch_paths()["jobs"], jobs)

    def test_a_running_daemon_is_used_for_reads_and_marks_the_snapshot_writable(self):
        with tempfile.TemporaryDirectory() as tmp:
            hub = FakeHub(tmp, mode="up")
            backend = app.LiveBackend(mods={"spectranox_control": hub, "spectranox_guard": None})
            snap = backend.snapshot()
            self.assertTrue(snap["daemon"] and snap["writable"])
            self.assertEqual(snap["unread"], 1)
            self.assertIn("settings.get", hub.calls)
            self.assertIn("hardware", hub.calls)

    def test_daemon_errors_keep_their_code(self):
        with tempfile.TemporaryDirectory() as tmp:
            backend = app.LiveBackend(mods={"spectranox_control": FakeHub(tmp, mode="denied")})
            with self.assertRaises(app.BackendError) as cm:
                backend.call("settings.reset", {})
            self.assertEqual(cm.exception.code, "denied")

    def test_without_the_control_module_the_app_still_gets_a_snapshot(self):
        backend = app.LiveBackend(mods={"spectranox_control": None})
        snap = backend.snapshot()
        self.assertFalse(snap["writable"])
        self.assertTrue(snap["problems"])


class ArgumentsAndStyle(unittest.TestCase):
    def test_arguments_of_the_contract_are_parsed(self):
        o = app.parse_args(["--page", "license", "--demo", "student", "--size", "1366x768", "--quit-after", "6",
                            "--select-tier", "4b"])
        self.assertEqual((o.page, o.demo, o.size, o.quit_after, o.select_tier),
                         ("license", "student", (1366, 768), 6.0, "4b"))

    def test_the_plans_can_be_asked_for(self):
        """Plans is a page of its own now (owner change 8): "--page plans" opens it directly."""
        self.assertEqual(app.parse_args(["--page", "plans", "--demo", "enterprise"]).page, "plans")
        self.assertIn("plans", app.PAGE_IDS)
        self.assertEqual(app.parse_args(["--page", "license", "--demo", "expired"]).demo, "expired")

    def test_bad_arguments_are_refused(self):
        with mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                app.parse_args(["--page", "nope"])
            with self.assertRaises(SystemExit):
                app.parse_args(["--size", "big"])

    def test_every_css_rule_is_scoped_under_the_window_class(self):
        css = app.settings_css(1.0)
        selectors = []
        for block in css.split("}"):
            if "{" in block:
                selectors += [s.strip() for s in block.split("{")[0].split(",") if s.strip()]
        self.assertTrue(selectors)
        for sel in selectors:
            self.assertTrue(sel.startswith(".spx-settings"), sel)
        # The only shadow is the one around the window itself, as every window on a desktop has;
        # nothing inside the window casts one.
        shadows = [block.split("{")[0].strip() for block in css.split("}") if "box-shadow: 0" in block]
        self.assertEqual(shadows, [".spx-settings decoration"])
        self.assertIn('Inter, "Noto Sans", sans-serif', css)

    def test_css_sizes_follow_the_scale(self):
        self.assertIn("font-size: 26px", app.settings_css(1.0))
        self.assertIn("font-size: 52px", app.settings_css(2.0))

    def test_the_css_uses_only_the_contract_colours(self):
        css = app.settings_css(1.0)
        # "#020716" is the sidebar: a shade lighter than the page ("#00020e"), as the sidebar of a
        # real settings window is a different shade from its content pane.
        allowed = {"#00020e", "#020716", "#11264f", "#010818", "#1b3a7a", "#013cfd", "#144fff", "#002edb",
                   "#19f1f2", "#ffffff", "#9eb3c7", "#ff7385", "#4deb9e", "#ffc857", "#06102a", "#1d5eff",
                   "#1d8fff",       # the blue of the SPECTRANOX wordmark: the plan to move up to (Plans page)
                   # The chat screen of the Remote control page has the colours of the chat page of the
                   # service (spectranox-chat.py), so the chat looks the same in both places.
                   app.CHAT_BG, app.CHAT_PANEL, app.CHAT_CARD, app.CHAT_LINE, app.CHAT_BLUE, app.CHAT_BLUE_HOVER,
                   app.CHAT_BLUE_INK, app.CHAT_TEXT_INK, app.CHAT_RED, app.CHAT_GREEN}
        chat_page = open(os.path.join(HERE, "spectranox-chat.py"), encoding="utf-8").read()
        for name in [n for n in dir(app) if n.startswith("CHAT_") and str(getattr(app, n)).startswith("#")]:
            self.assertIn(getattr(app, name), chat_page, name)
        import re
        for colour in re.findall(r"#[0-9a-fA-F]{6}\b", css):
            self.assertIn(colour.lower(), allowed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
