#!/usr/bin/env python3
"""The number of computers of a plan on the laptop (docs/COMPUTER-LIMIT.md).

The website (POST /api/os-device.php) and the license database are stand-ins on this computer;
nothing here reaches the real ones. Checked: what is asked and with which proof, that nothing is
saved or queued before the website said yes, every "no", every kind of "no answer" (it changes
nothing), start without a key, the regular re-check, the license screen and Settings.

Pictures: SPECTRANOX_TEST_SHOTS=<folder> saves them."""
from __future__ import annotations

import hashlib
import hmac
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from plain_text_checks import assert_plain  # noqa: E402

UI = _HERE.parent / "live-build" / "home-ui"
KEY = "ABCDE-23456-FGHJK-LMNPQ-RSTUV"
PROOF = hmac.new(KEY.encode(), b"spectranox-account-v1", hashlib.sha256).hexdigest()
NO = {"limit": "device_limit", "removed": "device_removed", "blocked": "device_blocked", "revoked": "revoked",
      "expired": "expired"}
WEB_PAGE = b"<!doctype html><title>404 Not Found</title>nginx at /var/www/html"


class Site:
    """A stand-in website: answers with self.reply (status, body) and keeps what it was asked."""

    def __init__(self):
        self.reply, self.wait, self.asked, self.headers, self.when_asked = (200, {"ok": True}), 0.0, [], {}, None
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def do_GET(self):
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                site.asked.append((self.path, body))
                if site.when_asked:
                    site.when_asked()
                time.sleep(site.wait)
                status, answer = site.reply
                raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                try:
                    self.send_response(status)
                    for name, value in site.headers.items():
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                except OSError:
                    pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PARTS = ("spectranox_guard", "spectranox_control", "spectranox_account", "spectranox_website")


class Case(unittest.TestCase):
    """Fresh copies of the real parts, each with its own folders, and the two stand-ins."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.site = Site()
        self.addCleanup(self.site.stop)
        env = {"SPECTRANOX_PLANS_API": self.site.url + "/api/security-os.php?editions=1", "no_proxy": "*",
               "NO_PROXY": "*", "SPECTRANOX_DETAIL_LOG_DIR": str(self.tmp / "detail")}
        for name in ("GUARD_ETC", "GUARD_VAR", "GUARD_RUN", "CONTROL_ETC", "CONTROL_VAR", "CONTROL_RUN",
                     "ACCOUNT_VAR", "ACCOUNT_RUN", "WEBSITE_VAR"):
            env["SPECTRANOX_" + name] = str(self.tmp / name.lower())
        self.enterContext(mock.patch.dict(os.environ, env))
        self.enterContext(mock.patch.dict(sys.modules))
        for name in PARTS:
            sys.modules.pop(name, None)
        self.g = sys.modules["spectranox_guard"] = load("spectranox_guard", _HERE / "spectranox_guard.py")
        self.enterContext(mock.patch.object(self.g, "_raw_machine_source", return_value="dmi:limit"))
        self.enterContext(mock.patch.object(self.g, "PROVISIONED_KEY_FILES", (str(self.tmp / "license.key"),)))
        self.kh = self.g.license_key_hash(KEY)
        rtdb = load("mock_rtdb_for_the_limit", _HERE.parent / "live-build" / "scripts" / "mock-rtdb.py")
        self.db, url = rtdb.start(0, {"spectranox": {"licenses": {self.kh: {"issued": True}}}})
        self.addCleanup(self.db.stop)
        self.cfg = dict(self.g.DEFAULT_CONFIG, firebase_db_url=url, network_timeout_sec=3, update_url="",
                        site_url="")
        self.row = f"spectranox/activations/{self.kh}/{self.g.machine_id()}"
        self.binding = f"spectranox/machines/{self.g.machine_id()}"

    def say(self, reason, **more):
        self.site.reply = (200, {"ok": False, "reason": reason, **more})

    def activate(self):
        return self.g.activate_license(KEY, self.cfg)

    def queued(self):
        return [json.loads(p.read_text()).get("_put") for p in self.g.OUTBOX_DIR.glob("*.json")]

    @property
    def token(self):
        return self.tmp / "account_var" / "token"


class TypingAKey(Case):
    def test_the_place_is_asked_for_first_with_the_proof_and_never_the_key(self):
        before = []
        self.site.when_asked = lambda: before.append((self.g.LICENSE_STATE_PATH.exists(), self.queued(),
                                                      self.db.read(self.row)))
        self.assertTrue(self.activate()["ok"])
        self.assertEqual(self.site.asked, [("/api/os-device.php", {
            "action": "take", "key_hash": self.kh, "machine": self.g.machine_id(), "token": PROOF,
            "version": self.g.os_version(self.cfg)})])
        self.assertEqual(before, [(False, [], None)])
        self.assertTrue(self.g.is_activated(self.cfg))
        self.assertEqual(self.token.read_text().strip(), PROOF)       # kept, for the re-check
        self.assertEqual(self.token.stat().st_mode & 0o777, 0o600)

    def test_a_yes_leaves_the_row_to_the_website_and_sends_the_binding(self):
        self.activate()
        self.assertIsNone(self.db.read(self.row))                     # the website writes it
        self.assertEqual(self.db.read(self.binding)["key_hash"], self.kh)

    def test_every_no_activates_nothing_and_writes_no_row(self):
        for reason, code in NO.items():
            with self.subTest(reason=reason):
                self.say(reason, limit=1, others=["machine-of-somebody"], message="<b>raw</b>")
                res = self.activate()
                self.assertEqual((res["ok"], res["code"]), (False, code))
                assert_plain(res["reason"], sentence=True)
                self.assertNotIn("raw", json.dumps(res))
                self.assertNotIn("somebody", json.dumps(res))
                self.assertIsNone(self.g.load_license_state())
                self.assertFalse(self.g.is_activated(self.cfg))
                self.assertEqual(self.queued(), [])
                self.g.flush_outbox(self.cfg)
                self.assertIsNone(self.db.read(self.row))
                self.assertIsNone(self.db.read(self.binding))
                self.assertFalse(self.token.exists())

    def test_the_sentence_names_the_number_only_when_it_is_one(self):
        for limit, said in ((1, "1 computer, the most"), (3, "3 computers, the most"), (None, "as many computers as"),
                            (0, "as many computers as"), (True, "as many computers as"),
                            ("<b>2</b>", "as many computers as"), (10 ** 9, "as many computers as")):
            self.say("limit", limit=limit)
            self.assertEqual(self.activate()["reason"], f"This key is already used on {said} your plan allows.")

    def test_no_answer_activates_as_before(self):
        for name, reply in (("no page yet", (404, WEB_PAGE)), ("fault", (500, WEB_PAGE)), ("page", (200, WEB_PAGE)),
                            ("empty", (200, b"")), ("list", (200, [1])), ("other", (200, {"ok": "yes"})),
                            ("strange reason", (200, {"ok": False, "reason": "tuesday"})),
                            ("odd reason", (200, {"ok": False, "reason": ["limit"]})),
                            ("no reason", (200, {"ok": False})), ("deep", (200, b"[" * 15000)),
                            ("huge", (200, b'{"ok":false,"reason":"limit"' + b" " * 20000 + b"}")),
                            ("wrong proof", (403, {"error": {"code": "proof_failed", "message": "x"}})),
                            ("a 429 of something on the way", (429, WEB_PAGE)),
                            ("another 429", (429, {"error": "throttled"}))):
            with self.subTest(name):
                self.g.LICENSE_STATE_PATH.unlink(missing_ok=True)
                self.site.reply = reply
                self.assertTrue(self.activate()["ok"])
        self.assertIsNotNone(self.db.read(self.row))                  # then the laptop writes the row, as today

    def test_asking_too_often_does_not_get_a_refused_computer_in(self):
        self.site.reply = (429, {"error": {"code": "throttled", "message": "<b>raw</b>"}})
        for typed in (True, False):
            res = self.g.activate_license(KEY, self.cfg, typed=typed)
            self.assertEqual((res["ok"], res["code"], res["reason"]),
                             (False, "throttled", "Too many tries. Wait 5 minutes and try again."))
            self.assertIsNone(self.g.load_license_state())
            self.assertEqual(self.queued(), [])
        self.site.reply = (200, {"ok": True})
        self.activate()
        self.site.reply = (429, {"error": {"code": "throttled"}})      # a computer that is on stays on
        self.assertEqual(self.g.recheck_license(self.cfg)["status"], "active")
        self.g.LICENSE_STATE_PATH.unlink()
        self.assertEqual(self.g.restore_activation(self.cfg)["code"], "restored")

    def test_a_key_that_nobody_typed_does_not_undo_a_removal(self):
        self.say("removed")
        res = self.g.activate_license(KEY, self.cfg, typed=False)
        self.assertEqual((res["ok"], res["code"]), (False, "device_removed"))
        self.assertEqual([b["action"] for _p, b in self.site.asked], ["check"])
        self.assertEqual(self.site.asked[0][1]["token"], PROOF)
        self.assertIsNone(self.g.load_license_state())
        self.site.asked.clear()
        self.site.reply = (200, {"ok": True, "place": False})          # a new computer: there is room, so it takes it
        self.site.when_asked = lambda: setattr(self.site, "reply", (200, {"ok": True})) \
            if self.site.asked[-1][1]["action"] == "take" else None
        self.assertTrue(self.g.activate_license(KEY, self.cfg, typed=False)["ok"])
        self.assertEqual([b["action"] for _p, b in self.site.asked], ["check", "take"])
        self.assertIsNone(self.db.read(self.row))                      # the website wrote it
        self.site.reply, self.site.when_asked = (404, WEB_PAGE), None
        self.assertTrue(self.g.activate_license(KEY, self.cfg, typed=False)["ok"])
        self.assertNotIn("place_open", self.g.load_license_state())    # nobody typed: only "check" later

    def test_the_sentence_for_blocked_fits_a_paused_license_and_account_too(self):
        self.say("blocked")
        self.assertEqual(self.activate()["reason"],
                         "This license cannot be used on this computer right now. Contact support.")

    def test_a_website_that_is_down_or_hangs_does_not_hold_the_screen(self):
        self.site.wait = 5.0
        with mock.patch.object(self.g, "PLACE_WAIT", 0.5):
            began = time.monotonic()
            self.assertTrue(self.activate()["ok"])
            self.assertLess(time.monotonic() - began, 3.0)
        self.site.stop()
        self.g.LICENSE_STATE_PATH.unlink()
        self.assertTrue(self.activate()["ok"])
        self.assertLessEqual(self.g.PLACE_WAIT, 10.0)

    def test_the_proof_does_not_follow_a_redirect(self):
        other = Site()
        self.addCleanup(other.stop)
        self.site.reply, self.site.headers = (307, b""), {"Location": other.url + "/api/os-device.php"}
        self.assertTrue(self.activate()["ok"])
        self.assertEqual(other.asked, [])

    def test_the_license_check_still_comes_first(self):
        self.db.write(f"spectranox/licenses/{self.kh}", {"issued": True, "revoked": True})
        self.assertEqual(self.activate()["code"], "revoked")
        self.assertEqual(self.site.asked, [])

    def test_a_no_takes_back_a_row_that_was_still_waiting(self):
        self.site.reply = (404, WEB_PAGE)
        with mock.patch.object(self.g, "_firebase_put", side_effect=OSError("down")):
            self.assertTrue(self.activate()["ok"])
        self.assertIn(self.row, self.queued())
        self.say("limit", limit=1)
        self.assertEqual(self.activate()["code"], "device_limit")
        self.assertFalse({self.row, self.binding} & set(self.queued()))
        self.g.flush_outbox(self.cfg)
        self.assertIsNone(self.db.read(self.row))

    def test_the_proof_is_not_in_the_detail_log(self):
        with mock.patch.object(self.g, "_is_root", return_value=True):
            for reply in ((500, {"token": PROOF}), (200, PROOF.encode())):
                self.site.reply = reply
                self.activate()
        log = "".join(p.read_text() for p in (self.tmp / "detail").glob("*")) if (self.tmp / "detail").exists() else ""
        self.assertNotIn(PROOF, log)
        self.assertNotIn(KEY, log)

    def test_a_test_never_asks_the_real_website(self):
        with mock.patch.dict(os.environ):
            del os.environ["SPECTRANOX_PLANS_API"]
            self.assertEqual(self.g._place_site(self.cfg), "")
            with mock.patch.object(self.g, "_SOURCE_TREE", False):    # installed, but the database is a stand-in
                self.assertEqual(self.g._place_site(self.cfg), "")
                live = dict(self.cfg, firebase_db_url="https://db.invalid")
                self.assertEqual(self.g._place_site(live), "https://spectranox.in")


class AtStart(Case):
    def known(self):
        self.db.write(self.binding, {"key_hash": self.kh, "activated": "2026-01-01T00:00:00Z"})

    def test_without_a_proof_a_known_computer_is_restored_and_nobody_is_asked(self):
        self.known()
        self.say("removed")
        self.assertEqual(self.g.restore_activation(self.cfg)["code"], "restored")
        self.assertEqual(self.site.asked, [])

    def test_with_a_proof_it_is_only_checked_and_a_no_counts(self):
        self.known()
        self.token.parent.mkdir()
        self.token.write_text(PROOF + "\n")
        for reason, code in NO.items():
            self.say(reason, limit=2)
            res = self.g.restore_activation(self.cfg)
            self.assertEqual((res["ok"], res["code"]), (False, code))
            self.assertIsNone(self.g.load_license_state())
        self.assertEqual({b["action"] for _p, b in self.site.asked}, {"check"})
        self.site.reply = (404, WEB_PAGE)
        self.assertEqual(self.g.restore_activation(self.cfg)["code"], "restored")

    def test_a_key_that_came_with_the_computer_gives_the_proof(self):
        self.known()
        (self.tmp / "license.key").write_text(KEY)
        self.say("removed")
        self.assertEqual(self.g.restore_activation(self.cfg)["code"], "device_removed")
        self.assertEqual(self.site.asked[0][1]["token"], PROOF)


class TheRegularCheck(Case):
    def test_removed_or_over_the_limit_ends_the_activation_until_the_key_is_typed(self):
        for reason in ("removed", "limit"):
            with self.subTest(reason=reason):
                self.site.reply = (200, {"ok": True})
                self.activate()
                self.say(reason, limit=2)
                res = self.g.recheck_license(self.cfg)
                self.assertEqual((res["status"], res["changed"], res["code"]), ("revoked", True, NO[reason]))
                self.assertEqual(self.site.asked[-1][1]["action"], "check")
                st = self.g.license_status(self.cfg)
                self.assertEqual((st["activated"], st["code"], st["reason"]), (False, NO[reason], res["reason"]))
                assert_plain(st["reason"], sentence=True)
                self.assertFalse(self.g.is_os_admin(self.cfg))
                self.assertTrue(self.g.activation_required(self.cfg))
                again = self.g.restore_activation(self.cfg)            # a restart does not bring it back
                self.assertEqual((again["ok"], again["code"], again["reason"]), (False, NO[reason], res["reason"]))
                self.assertIsNone(self.db.read("spectranox/events/license_revoked"))
                self.site.reply = (200, {"ok": True})
                self.assertTrue(self.activate()["ok"])
                self.assertEqual(self.g.license_status(self.cfg)["code"], "active")

    def test_no_answer_and_the_other_noes_change_nothing(self):
        self.activate()
        for reply in ((404, WEB_PAGE), (503, b""), (200, WEB_PAGE), (200, {"ok": False, "reason": "blocked"}),
                      (200, {"ok": False, "reason": "revoked"}), (200, {"ok": True})):
            self.site.reply = reply
            res = self.g.recheck_license(self.cfg)
            self.assertEqual((res["checked"], res["status"], res["changed"]), (True, "active", False))
        self.site.stop()
        self.assertEqual(self.g.recheck_license(self.cfg)["status"], "active")

    def test_an_activation_without_an_answer_is_asked_again(self):
        self.site.reply = (404, WEB_PAGE)
        self.activate()
        self.say("limit", limit=1)
        self.assertEqual(self.g.recheck_license(self.cfg)["code"], "device_limit")

    def test_a_computer_the_website_does_not_know_yet_takes_its_place(self):
        self.site.reply = (404, WEB_PAGE)
        self.activate()
        state = self.g.load_license_state()
        self.assertTrue(state.pop("place_open"))                       # as an older copy of the OS left it
        self.g._save_license_state(state)
        self.site.asked.clear()
        self.site.reply = (200, {"ok": True, "place": False})
        self.assertEqual(self.g.recheck_license(self.cfg)["status"], "active")
        self.assertEqual([b["action"] for _p, b in self.site.asked], ["check", "take"])
        self.site.asked.clear()
        self.site.when_asked = lambda: self.say("limit", limit=1) if self.site.asked[-1][1]["action"] == "take" else None
        self.assertEqual(self.g.recheck_license(self.cfg)["code"], "device_limit")     # the last place went meanwhile

    def test_a_key_typed_without_an_answer_is_asked_for_once_more_as_typed(self):
        self.site.reply = (500, WEB_PAGE)
        self.activate()
        state = self.g.load_license_state()
        state["activated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 100))
        self.g._save_license_state(state)
        self.site.asked.clear()
        self.assertEqual(self.g.recheck_license(self.cfg)["status"], "active")          # still no answer: again later
        self.assertTrue(self.g.load_license_state()["place_open"])
        self.site.reply = (200, {"ok": True})
        self.assertEqual(self.g.recheck_license(self.cfg)["status"], "active")
        self.assertEqual(self.g.recheck_license(self.cfg)["status"], "active")
        self.assertEqual([b["action"] for _p, b in self.site.asked], ["take", "take", "check"])
        self.assertTrue(all(100 <= b["typed_ago"] <= 105 for _p, b in self.site.asked[:2]))
        self.assertNotIn("typed_ago", self.site.asked[2][1])
        self.assertNotIn("place_open", self.g.load_license_state())

    def test_a_clock_that_was_set_back_asks_the_ordinary_question(self):
        self.site.reply = (500, WEB_PAGE)
        self.activate()
        for odd in ("2099-01-01T00:00:00Z", "yesterday", None):
            state = dict(self.g.load_license_state(), activated=odd)
            self.g._save_license_state(state)
            self.site.asked.clear()
            self.g.recheck_license(self.cfg)
            self.assertEqual([b["action"] for _p, b in self.site.asked], ["check"])

    def test_a_revoked_license_is_told_as_that(self):
        self.activate()
        self.db.write(f"spectranox/licenses/{self.kh}", {"issued": True, "revoked": True})
        self.say("removed")
        self.assertEqual(self.g.recheck_license(self.cfg)["code"], "revoked_by_vendor")


class TheControlService(Case):
    def test_the_code_is_passed_on_only_while_there_is_no_place(self):
        daemon = load("control_daemon_for_the_limit", _HERE / "spectranox-control.py")
        ask = next(v._with_admin for v in vars(daemon).values() if hasattr(v, "_with_admin"))
        with mock.patch.object(daemon, "guard", self.g):
            self.assertNotIn("license_code", ask({"license_code": "device_limit"}))
            self.activate()
            self.assertNotIn("license_code", ask({}))
            self.say("limit", limit=1)
            self.g.recheck_license(self.cfg)
            self.assertEqual(ask({})["license_code"], "device_limit")


class TheWords(Case):
    """A paying customer without a place is never told that the license was revoked."""

    def setUp(self):
        super().setUp()
        self.hub = sys.modules["spectranox_control"] = load("spectranox_control", _HERE / "spectranox_control.py")
        self.enterContext(mock.patch.object(self.hub, "guard", self.g))
        self.activate()

    def ent(self, reason):
        self.site.reply = (200, {"ok": True})
        self.activate()
        self.say(reason, limit=3)
        self.g.recheck_license(self.cfg)
        self.hub.rebuild_state()
        return self.hub.entitlements()

    def test_every_place_that_names_the_state(self):
        ai = load("ai_settings_for_the_limit", _HERE / "spectranox_ai_settings.py")
        control = load("control_cli_for_the_limit", _HERE / "spectranox-control.py")
        aicli = load("ai_cli_for_the_limit", _HERE / "spectranox-ai.py")
        guard = load("guard_cli_for_the_limit", _HERE / "spectranox-guard.py")
        self.assertEqual(aicli.PLACE_WORDS, control._PLACE_WORDS)
        for reason, said, notice, button in (("limit", "3 computers", "sys-license-limit", "Upgrade"),
                                             ("removed", "was removed", "sys-license-removed", "Manage my computers")):
            with self.subTest(reason):
                ent, code = self.ent(reason), NO[reason]
                self.assertEqual((ent["status"], ent["license_code"]), ("revoked", code))
                got = [n for n in self.hub.notices() if n["id"].startswith("sys-license")]
                self.assertEqual([n["id"] for n in got], [notice])
                self.assertIn(said, got[0]["body"])
                self.assertEqual(got[0]["url_label"], button)
                self.assertTrue(got[0]["url_ok"], got[0]["url"])
                problem = ai._license_problem(ent, self.hub.load_state())
                lines = [got[0]["title"], got[0]["body"], problem["error"], problem["fix"], control._license_line(ent),
                         "License: " + aicli.PLACE_WORDS[code],
                         guard._license_line(self.g.license_status(self.cfg), self.g.load_license_state())]
                for text in lines:
                    self.assertNotRegex(text.lower(), "revoked|withdrawn|no longer valid|new license|taken back")
                    self.assertNotIn(self.kh, text)
                self.assertIn("/portal/security-os#computers", problem["fix"])


class ComputersWithoutANumber(Case):
    """A live system gets a new /etc/machine-id at every start (docs/COMPUTER-LIMIT.md)."""

    def setUp(self):
        super().setUp()
        self.real = load("the_guard_for_numbers", _HERE / "spectranox_guard.py")
        self.sys = self.tmp / "sys"
        self.live = self.enterContext(mock.patch.object(self.real, "is_live_boot", return_value=True))
        self.enterContext(mock.patch.object(self.real, "SYS_DIR", self.sys))
        self.enterContext(mock.patch.object(self.real, "HARDWARE_WAIT", 0.0))
        self.enterContext(mock.patch.object(self.real, "_dmi", return_value="to be filled by o.e.m."))
        self.mid = self.enterContext(mock.patch.object(self.real, "_system_source", return_value="mid:one"))
        self.enterContext(mock.patch.object(self.real, "MACHINE_ID_CACHE", self.tmp / "no" / "id"))

    def part(self, folder, name, where, **files):
        entry = self.sys / "devices" / where / name
        (entry / "device").mkdir(parents=True)
        for path, text in files.items():
            (entry / path.replace("__", "/")).write_text(text + "\n")
        (self.sys / folder).mkdir(parents=True, exist_ok=True)
        (self.sys / folder / name).symlink_to(entry)
        return entry

    def card(self, name="spxtest0", where="pci0/0", address="3c:7c:3f:11:22:33", kind="0"):
        return self.part("class/net", name, where, address=address, addr_assign_type=kind)

    def source(self):
        return self.real._raw_machine_source()

    def test_the_disk_then_the_network_card_then_the_system(self):
        self.assertEqual(self.source(), "mid:one")
        self.card()
        self.assertEqual(self.source(), "net:3c:7c:3f:11:22:33")
        self.part("block", "nvme0n1", "pci0/1", removable="0", device__serial="S4EVNX0R123456 ")
        self.assertEqual(self.source(), "disk:s4evnx0r123456")
        self.mid.return_value = "mid:two"                       # the next start
        self.assertEqual(self.source(), "disk:s4evnx0r123456")

    def test_what_moves_between_computers_or_is_the_same_on_many_does_not_count(self):
        self.part("block", "sda", "pci0/usb1/1-1", removable="0", device__wwid="naa.5000c500a1b2c3d4")
        self.part("block", "sdb", "pci0/2", removable="1", device__wwid="naa.5000c500a1b2c3d5")
        self.part("block", "sdc", "pci0/3", removable="0", device__wwid="t10.ATA     QEMU HARDDISK    QM00001")
        self.part("block", "vda", "pci0/4", removable="0", serial="QM00002")
        self.part("block", "sdd", "pci0/5", removable="0", device__serial="0000000000000000")
        self.part("block", "mmcblk0", "pci0/6", removable="0", device__type="SD", device__serial="0x1234abcd")
        self.part("block", "loop0", "virtual/block", removable="0", serial="abcdef123456")
        self.card("spxusb0", "pci0/usb2/2-1")
        self.card("spxveth0", "virtual/net")
        self.card("spxmade0", "pci0/7", "52:54:00:12:34:56")
        self.card("spxrand0", "pci0/8", kind="3")
        self.assertEqual(self.source(), "mid:one")

    def test_a_card_with_a_cable_goes_before_wifi(self):
        wifi = self.card("spxwlan0", "pci0/0", "3c:7c:3f:00:00:01")
        (wifi / "phy80211").mkdir()
        self.card("spxeth0", "pci0/9", "3c:7c:3f:00:00:02")
        self.assertEqual(self.source(), "net:3c:7c:3f:00:00:02")

    def test_an_installed_or_kept_system_keeps_its_number(self):
        self.card()
        self.live.return_value = False
        self.assertEqual(self.source(), "mid:one")
        self.live.return_value = True
        old = self.real._derived_id("mid:one")
        with mock.patch.object(self.real, "load_license_state", return_value={"key_hash": "a" * 32, "machine": old}):
            self.assertEqual(self.source(), "mid:one")
        with mock.patch.object(self.real, "_dmi", return_value="4c4c4544-0042"):
            self.assertTrue(self.source().startswith("dmi:"))

    def test_the_website_is_told_only_when_the_number_changes_at_every_start(self):
        account = mock.Mock(password_lasts=mock.Mock(return_value=False))
        with mock.patch.object(self.real, "_part", return_value=account):
            self.assertTrue(self.real.machine_id_changes())
            account.password_lasts.return_value = True          # it keeps its data
            self.assertFalse(self.real.machine_id_changes())
            account.password_lasts.return_value = False
            self.card()
            self.assertFalse(self.real.machine_id_changes())
        self.live.return_value = False
        self.assertFalse(self.real.machine_id_changes())
        with mock.patch.object(self.g, "machine_id_changes", return_value=True):
            self.activate()
        self.assertIs(self.site.asked[-1][1]["changing"], True)


SCREEN_DRIVER = r'''
import importlib.util, json, os, subprocess, sys, time
real = os.path.isfile
os.path.isfile = lambda p: False if str(p).startswith("/usr/local/lib/spectranox/") else real(p)
spec = importlib.util.spec_from_file_location("screen_under_test", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
from gi.repository import Gtk
guard, out, shots = mod.guard, {}, os.environ.get("SHOTS", "")
s = Gtk.Settings.get_default()
s.set_property("gtk-theme-name", "Adwaita")
s.set_property("gtk-application-prefer-dark-theme", True)
guard.have_network = lambda *_a, **_k: True
guard._raw_machine_source = lambda: "dmi:limit"
guard.PROVISIONED_KEY_FILES = ()

def pump(until=lambda: False, limit=15.0):
    end = time.time() + limit
    while time.time() < end:
        while Gtk.events_pending():
            Gtk.main_iteration_do(False)
        if until():
            return True
        time.sleep(0.01)
    return False

def look(win, name):
    pump(limit=0.5)
    if shots:
        subprocess.run(["import", "-window", "root", os.path.join(shots, f"{name}-{win.W}x{win.H}.png")], timeout=60)
    out[name] = {"page": win.page, "status": list(win.status), "seen": sorted(n for n, b in win.hits.items() if b.get_visible()),
                 "address": (win.plan_choice or {}).get("url"), "qr": bool(win.plan_qr), "ended": win.license_ended}

def start():
    win = mod.Screen("activate")
    win.show_all()
    win._apply_page()
    pump(lambda: win.auto_done and not win.busy)
    return win

win = start()
look(win, "limit-0-first-start")
win.entry.set_text(os.environ["KEY"])
win.hits["verify"].clicked()
frames, began = 0, time.time()
def counted():
    global frames
    frames += 1
    return not win.busy
pump(counted)
out["frames"], out["took"] = frames, time.time() - began
look(win, "limit-1-refused")
win.hits["place_upgrade"].clicked()
look(win, "limit-2-upgrade")
win.go_back()
out["back"] = win.page
win.hits["place_manage"].clicked()
look(win, "limit-3-manage")
win.hits["plan_key"].clicked()
look(win, "limit-4-key-again")
win.finished = True
win.destroy()
for code in ("device_limit", "device_removed"):
    guard._save_license_state({"key_hash": "a" * 32, "machine": guard.machine_id(), "revoked": True,
                               "revoked_code": code, "device_limit": 3, "activated": "2026-12-20T10:00:00Z"})
    win = start()
    look(win, "limit-5-start-" + code)
    win.finished = True
    win.destroy()
json.dump(out, open(sys.argv[2], "w"))
'''

SETTINGS_DRIVER = r'''
import importlib.util, json, os, subprocess, sys
spec = importlib.util.spec_from_file_location("settings_under_test", sys.argv[1])
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)
app._import_gtk()
Gtk, GLib = app.Gtk, app.GLib
what, held, first = sys.argv[2], {}, app.SettingsWindow.__init__
def init(self, *a, **k):
    first(self, *a, **k)
    held["w"] = self
app.SettingsWindow.__init__ = init
app.DemoBackend._op_license_activate = lambda self, args: {"ok": False, "code": "device_limit", "limit": 1}
if what != "typed":
    real = app.DemoBackend.snapshot
    said = {"device_limit": app.device_limit_sentence(3),
            "device_removed": "This computer was removed from your license. Type your license key to use it again."}[what]
    def snapshot(self):
        snap = real(self)
        lic = snap["state"]["license"]
        lic.update(status="revoked", reason=said)
        snap["ent"].update(status="revoked", status_reason=said, license_code=what)
        return snap
    app.DemoBackend.snapshot = snapshot
def go():
    w = held["w"]
    if what == "typed":
        w.ask_key = lambda _t, _x, _b, on_key: on_key("ABCDE-23456-FGHJK-LMNPQ-RSTUV")
        w._activate_key()
    GLib.timeout_add(1200, probe)
    return False
def walk(w, out):
    if isinstance(w, Gtk.Label) and w.get_mapped():
        out["labels"].append(w.get_text())
    if isinstance(w, Gtk.Button) and w.get_mapped() and w.get_label():
        out["buttons"].append(w.get_label())
        out["all"].append(w)
    if isinstance(w, Gtk.Container):
        w.foreach(walk, out)
def probe():
    out = {"labels": [], "buttons": [], "all": []}
    walk(held["w"].win, out)
    buttons = out.pop("all")
    print("PROBE " + json.dumps(out), flush=True)
    if os.environ.get("SHOTS"):
        subprocess.run(["import", "-window", "root", os.path.join(os.environ["SHOTS"], f"settings-{sys.argv[3]}-{what}.png")], timeout=30)
    for b in buttons:
        if b.get_label() == "Manage my computers":
            b.clicked()
            break
    return False
GLib.timeout_add(1800, go)
sys.exit(app.main(["spectranox-settings", "--page", sys.argv[3], "--demo", "security", "--quit-after", "6", "--size", "1180x740"]))
'''


@unittest.skipUnless(shutil.which("Xvfb") and importlib.util.find_spec("gi"), "no in-memory display here")
class TheScreens(Case):
    def run_on_a_display(self, driver, *args, size="1672x941"):
        (self.tmp / "driver.py").write_text(driver, encoding="utf-8")
        (self.tmp / "guard_etc").mkdir(exist_ok=True)
        (self.tmp / "guard_etc" / "guard.json").write_text(json.dumps(self.cfg))
        read_fd, write_fd = os.pipe()
        xvfb = subprocess.Popen(["Xvfb", "-displayfd", str(write_fd), "-screen", "0", size + "x24", "-nolisten", "tcp"],
                                pass_fds=(write_fd,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(write_fd)
        try:
            with os.fdopen(read_fd) as fh:
                number = fh.readline().strip()
            env = dict(os.environ, DISPLAY=":" + number, NO_AT_BRIDGE="1", PYTHONDONTWRITEBYTECODE="1", KEY=KEY,
                       SHOTS=os.environ.get("SPECTRANOX_TEST_SHOTS", ""))
            done = subprocess.run([sys.executable, str(self.tmp / "driver.py"), *map(str, args)], env=env,
                                  capture_output=True, text=True, timeout=110)
        finally:
            xvfb.terminate()
            xvfb.wait(10)
        self.assertNotIn("Traceback", done.stderr, done.stderr[-3000:])
        return done

    def test_the_license_screen(self):
        for size in ("1672x941", "1366x768", "1280x1024"):
            with self.subTest(size=size):
                self.site.wait = 1.0
                self.say("limit", limit=1)
                shutil.rmtree(self.tmp / "guard_var", ignore_errors=True)
                done = self.run_on_a_display(SCREEN_DRIVER, UI / "spectranox-activation.py", self.tmp / "out.json",
                                             size=size)
                self.assertTrue((self.tmp / "out.json").is_file(), done.stderr[-3000:])
                out = json.loads((self.tmp / "out.json").read_text())
                (self.tmp / "out.json").unlink()
                place = {"place_upgrade", "place_manage"}
                self.assertIn("plans", out["limit-0-first-start"]["seen"])
                self.assertFalse(place & set(out["limit-0-first-start"]["seen"]))
                self.assertGreater(out["frames"], 40)                 # it went on painting while the website thought
                got = out["limit-1-refused"]
                self.assertEqual(got["status"], ["This key is already used on 1 computer, the most your plan allows.",
                                                 "error"])
                self.assertTrue(place <= set(got["seen"]))
                self.assertNotIn("plans", got["seen"])
                self.assertEqual(out["limit-2-upgrade"]["address"], "https://spectranox.in/securityos/license")
                self.assertEqual(out["limit-3-manage"]["address"], "https://spectranox.in/portal/security-os#computers")
                for name in ("limit-2-upgrade", "limit-3-manage"):
                    self.assertEqual((out[name]["page"], out[name]["qr"]), ("plan_go", True))
                self.assertEqual((out["back"], out["limit-4-key-again"]["page"]), ("license", "license"))
                for code, words in (("device_limit", "3 computers"), ("device_removed", "was removed")):
                    got = out["limit-5-start-" + code]
                    self.assertIn(words, got["status"][0])
                    self.assertTrue(place <= set(got["seen"]))
                    self.assertFalse(got["ended"])

    def test_settings(self):
        for what, page, words in (("typed", "license", "1 computer, the most"), ("device_limit", "license", "3 computers"),
                                  ("device_removed", "license", "was removed"), ("device_limit", "plans", "Your plan is")):
            with self.subTest(what=what, page=page):
                done = self.run_on_a_display(SETTINGS_DRIVER, UI / "spectranox-settings.py", what, page)
                probe = [x for x in done.stdout.splitlines() if x.startswith("PROBE ")]
                self.assertTrue(probe, done.stderr[-3000:])
                seen = json.loads(probe[0][6:])
                self.assertTrue(any(words in x for x in seen["labels"]), seen["labels"])
                if page == "license":
                    self.assertIn("Upgrade", seen["buttons"])
                    self.assertIn("OPEN https://spectranox.in/portal/security-os#computers", done.stdout)
                else:
                    self.assertNotIn("Renew", seen["buttons"])


class SettingsWords(unittest.TestCase):
    def test_each_code_has_its_plain_sentence(self):
        app = load("settings_words_for_the_limit", UI / "spectranox-settings.py")
        self.assertEqual(app.activation_view({"ok": False, "code": "device_limit", "limit": 1})[1],
                         "This key is already used on 1 computer, the most your plan allows.")
        for limit in (None, True, 0, "<b>", 3):
            assert_plain(app.activation_view({"ok": False, "code": "device_limit", "limit": limit})[1], sentence=True)
        for code in ("device_removed", "device_blocked"):
            said = app.activation_view({"ok": False, "code": code, "reason": "Traceback /etc/x"})[1]
            self.assertNotEqual(said, app.MSG_NOT_ACTIVATED)
            assert_plain(said, sentence=True)
        for code in app.PLACE_CODES:
            snap = {"ent": {"status": "revoked", "license_code": code}, "state": {"license": {"present": True}}}
            for text in app.ai_problem("license", snap):
                assert_plain(text, sentence=True)
                self.assertNotIn("revoked", text)
            self.assertEqual(dict(app.license_view(snap)["rows"])["License"], "Not active on this device")
            self.assertNotIn("revoked", app.license_off(snap["ent"]))
        self.assertEqual(app.place_code({"status": "active", "license_code": "device_limit"}), "")
        self.assertEqual(app.place_code({"status": "revoked", "license_code": "<b>"}), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
