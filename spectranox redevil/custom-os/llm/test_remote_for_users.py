#!/usr/bin/env python3
"""Remote control and the conversation page for an ordinary desktop user.

The conversation store (/var/lib/spectranox/chat, 0700 root) and the proof of the license (0600
root) stay root only. A user's programs go through the root control service: remote.status,
remote.set and chat.list / chat.create / chat.read / chat.append / chat.state / chat.answer.
These tests use the service's own harness (test_spectranox_control_daemon: temp folders, an
injected command runner, fake peer credentials). No network, no model, no systemctl, no real
program is started.

    python3 -m unittest test_remote_for_users
"""
import configparser
import http.client
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import test_spectranox_control_daemon as base

HERE = os.path.dirname(os.path.abspath(__file__))
hub, dmod, guard = base.hub, base.dmod, base.guard
chat = base._load("spectranox_chat")
remote = base._load("spectranox_remote")
page = base._load("spectranox_chat_page", os.path.join(HERE, "spectranox-chat.py"))
plain = base._load("plain_text_checks")

UNIT_FILE = os.path.join(HERE, "..", "live-build", "security", "units", "spectranox-remote-link.service")
ALICE, BOB = 1000, 1001
START = list(dmod.REMOTE_START_CMD)
STOP = list(dmod.REMOTE_STOP_CMD)


def wait(pred, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(0.02)
    return bool(pred())


def turn_plain(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
    if emit:
        emit({"t": "tool", "name": "inspect_system", "args": {"focus": "all"}, "text": "cpu 3%"})
    return list(history) + [{"role": "user", "content": user_text},
                            {"role": "assistant", "content": "Here is what I found."}]


def turn_with_ask(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
    allowed = confirm_fn("nmap_scan", {"host": "example.com"}, "scans a target") if confirm_fn else False
    reply = "Scan done." if allowed else "I did not run the scan."
    return list(history) + [{"role": "user", "content": user_text},
                            {"role": "assistant", "content": reply}]


class Case(base.ServerCase):
    """The service in its sandbox, with the store, the setting and the account files in it."""

    def setUp(self):
        super().setUp()
        d = self.d
        self.patch(chat, "CHAT_DIR", Path(d("chat")))
        self.patch(chat, "SESSIONS_DIR", Path(d("chat", "sessions")))
        self.patch(remote, "LINK_STATE", Path(d("chat", "link.json")))
        self.patch(remote, "SYSTEM_STATE", Path(d("run", "remote-link.json")))
        self.details = []
        self.patch(remote, "_detail", lambda code, detail="": self.details.append((code, detail)))
        env = mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": d("xdg")})
        env.start()
        self.addCleanup(env.stop)
        os.makedirs(d("xdg"), exist_ok=True)
        # the laptop holds the proof of its license and is registered to an account
        self.acct = dmod._optional("spectranox_account")
        self.assertIsNotNone(self.acct, "the account part must load")
        self.set_account(token=True, registered=True)
        self.features = {}
        # a Security license: remote control and the AI Chat page are for the paid plans
        self.license = {"licensed": True, "status": "active", "edition": "security",
                        "edition_label": "Security Edition", "edition_rank": 2}
        self.patch(hub, "entitlements", lambda state=None: dict(self.license, features=dict(self.features)))
        self.uid = ALICE
        self.patch(dmod, "peer_credentials", lambda conn: (4242, self.uid, self.uid))

    def set_account(self, token=True, **state):
        os.makedirs(self.d("account"), exist_ok=True)
        if token:
            Path(self.acct.TOKEN_PATH).write_text("c" * 64 + "\n", encoding="ascii")
        else:
            Path(self.acct.TOKEN_PATH).unlink(missing_ok=True)
        Path(self.acct.STATE_PATH).write_text(json.dumps(state), encoding="utf-8")

    def as_user(self, uid):
        self.uid = uid
        return self

    def saved(self):
        try:
            return json.loads(Path(remote.LINK_STATE).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def systemctl(self):
        return [a for a in self.runner.argvs() if a and a[0] == "systemctl"]

    def refused(self, op, args=None):
        with self.assertRaises(hub.ControlError) as cm:
            self.call(op, args)
        plain.assert_plain(cm.exception.message, sentence=True, where=op)
        return cm.exception.code

    def user_store(self):
        return chat.ServiceStore(lambda op, args: self.call(op, args))

    def folder(self, uid):
        return Path(self.d("chat", "users", str(uid)))


# --------------------------------------------------------------------------- #
# remote.status and remote.set
# --------------------------------------------------------------------------- #

class RemoteOps(Case):
    def test_a_user_reads_the_status_and_turns_it_on_and_off(self):
        st = self.call("remote.status")
        self.assertEqual(st, {"on": False, "online": False, "account": False, "code": "off",
                              "reason": "Remote control is off."})
        self.assertEqual(self.systemctl(), [])               # reading starts nothing

        got = self.call("remote.set", {"on": True})
        self.assertEqual(got, {"ok": True, "code": "connecting",
                               "reason": "Remote control is on. It is connecting."})
        self.assertEqual(self.systemctl(), [START])
        self.assertIs(self.saved()["on"], True)
        self.assertEqual(self.saved()["owner"], ALICE)
        st = self.call("remote.status")
        self.assertEqual((st["on"], st["online"], st["code"]), (True, False, "connecting"))

        got = self.call("remote.set", {"on": False})
        self.assertEqual(got, {"ok": True, "code": "off", "reason": "Remote control is off."})
        self.assertEqual(self.systemctl(), [START, STOP])
        self.assertIs(self.saved()["on"], False)
        self.assertIs(self.call("remote.status")["on"], False)

    def test_the_setting_and_the_store_stay_root_only(self):
        self.call("remote.set", {"on": True})
        self.call("chat.create", {})
        self.assertEqual(stat.S_IMODE(os.stat(remote.LINK_STATE).st_mode), 0o600)
        for folder in (Path(self.d("chat")), self.folder(ALICE), self.folder(ALICE) / "sessions"):
            self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o700, folder)

    def test_the_status_never_carries_an_account_or_an_id(self):
        self.call("remote.set", {"on": True})
        remote.update_saved_state({"uid": "firebase-user-1", "account": True})
        st = self.call("remote.status")
        self.assertEqual(sorted(st), ["account", "code", "on", "online", "reason"])
        self.assertIs(st["account"], True)
        self.assertNotIn("firebase-user-1", json.dumps(st))
        self.assertNotIn(str(ALICE), json.dumps(st))

    def test_turning_on_without_the_license_feature_is_refused_in_plain_words(self):
        self.features["remote"] = False
        got = self.call("remote.set", {"on": True})
        self.assertEqual(got, {"ok": False, "code": "license",
                               "reason": "Your license does not include remote control."})
        plain.assert_plain(got["reason"], sentence=True)
        self.assertEqual(self.systemctl(), [])
        self.assertIsNot(self.saved().get("on"), True)
        self.assertIs(self.call("remote.status")["on"], False)

    def test_turning_on_without_an_account_is_refused_in_plain_words(self):
        for why, setup in (("no proof of the license", lambda: self.set_account(token=False, registered=True)),
                           ("not registered", lambda: self.set_account(token=True, registered=False)),
                           ("nothing known", lambda: self.set_account(token=True))):
            setup()
            got = self.call("remote.set", {"on": True})
            self.assertEqual(got, {"ok": False, "code": "account",
                                   "reason": "You are not signed in to an account."}, why)
            plain.assert_plain(got["reason"], sentence=True)
            self.assertEqual(self.systemctl(), [], why)
            self.assertIsNot(self.saved().get("on"), True, why)

    def test_an_account_made_on_the_website_or_a_sign_in_before_counts_as_linked(self):
        self.set_account(token=True, registered=False, ask=False)     # accounts are made on the website
        self.assertIs(self.call("remote.set", {"on": True})["ok"], True)
        self.call("remote.set", {"on": False})
        self.set_account(token=True)
        remote.update_saved_state({"account": True})                  # it signed in before
        self.assertIs(self.call("remote.set", {"on": True})["ok"], True)

    def test_a_missing_account_part_refuses(self):
        with mock.patch.object(remote, "_sibling", side_effect=ImportError("x")):
            self.assertIs(remote.account_linked(), False)

    def test_turning_off_is_never_refused(self):
        self.call("remote.set", {"on": True})
        self.features["remote"] = False
        self.set_account(token=False)
        self.assertEqual(self.call("remote.set", {"on": False})["code"], "off")
        self.assertIs(self.saved()["on"], False)

    def test_a_service_that_does_not_start_leaves_it_off_and_says_so(self):
        self.runner.results[tuple(START)] = (5, "", "Unit not found")
        got = self.call("remote.set", {"on": True})
        self.assertEqual(got["ok"], False)
        self.assertEqual(got["code"], "not_started")
        plain.assert_plain(got["reason"], sentence=True)
        self.assertNotIn("Unit", got["reason"])
        self.assertIs(self.saved()["on"], False)
        self.assertIs(self.call("remote.status")["on"], False)

    def test_another_user_cannot_take_over_but_may_turn_it_off(self):
        self.call("remote.set", {"on": True})
        got = self.as_user(BOB).call("remote.set", {"on": True})
        self.assertEqual(got, {"ok": False, "code": "no_access",
                               "reason": "Remote control cannot be used from this user account."})
        self.assertEqual(self.saved()["owner"], ALICE)
        self.assertEqual(self.systemctl(), [START])
        self.assertIs(self.call("remote.status")["on"], True)        # everyone may know it is on
        self.assertIs(self.call("remote.set", {"on": False})["ok"], True)
        self.assertIs(self.saved()["on"], False)
        # off now: the next person who turns it on is the one it belongs to
        self.assertIs(self.call("remote.set", {"on": True})["ok"], True)
        self.assertEqual(self.saved()["owner"], BOB)

    def test_the_owner_asking_again_starts_the_service_again_and_stays_the_owner(self):
        self.call("remote.set", {"on": True})
        self.call("remote.set", {"on": True})                        # the login entry after a restart
        self.assertEqual(self.systemctl(), [START, START])
        self.assertEqual(self.saved()["owner"], ALICE)

    def test_a_caller_cannot_name_a_user(self):
        for op, args in (("remote.set", {"on": True, "uid": BOB}), ("remote.set", {"on": True, "owner": 0}),
                         ("remote.status", {"uid": 0}), ("chat.list", {"uid": ALICE}),
                         ("chat.create", {"title": "x", "user": ALICE}),
                         ("chat.read", {"sid": "0" * 16, "uid": ALICE})):
            self.assertEqual(self.as_user(BOB).refused(op, args), "bad_args", op)
        self.assertEqual(self.saved(), {})
        self.assertEqual(self.systemctl(), [])

    def test_on_must_be_yes_or_no(self):
        for bad in ({}, {"on": 1}, {"on": "true"}, {"on": None}):
            self.assertEqual(self.refused("remote.set", bad), "bad_args")
        self.assertEqual(self.systemctl(), [])

    def test_a_system_account_is_denied(self):
        for op in ("remote.status", "remote.set", "chat.list"):
            self.assertEqual(self.as_user(33).refused(op, {"on": True} if op == "remote.set" else {}), "denied")
        self.assertEqual(self.saved(), {})

    def test_each_user_has_a_budget_per_minute(self):
        for _ in range(dmod.USER_RATES["remote.set"]):
            self.call("remote.set", {"on": False})
        self.assertEqual(self.refused("remote.set", {"on": False}), "rate")
        self.assertEqual(self.as_user(BOB).call("remote.set", {"on": False})["code"], "off")   # an own budget
        self.as_user(ALICE)
        for _ in range(dmod.USER_RATES["remote.status"]):
            self.call("remote.status")
        self.assertEqual(self.refused("remote.status"), "rate")
        self.clock.t += dmod.USER_RATE_WINDOW + 1
        self.assertIs(self.call("remote.status")["on"], False)
        self.assertEqual(self.call("remote.set", {"on": False})["code"], "off")


# --------------------------------------------------------------------------- #
# The library as a user's program calls it
# --------------------------------------------------------------------------- #

class LibraryAsUser(Case):
    def setUp(self):
        super().setUp()
        self.patch(remote, "is_root", lambda: False)
        self.patch(remote, "_service_call", lambda op, args: self.call(op, args))

    def test_on_off_and_status_go_through_the_service(self):
        self.assertIs(remote.remote_is_on(), False)
        self.assertEqual(remote.remote_set_on(True), {"ok": True, "code": "connecting",
                                                      "reason": "Remote control is on. It is connecting."})
        self.assertEqual(self.systemctl(), [START])
        self.assertIs(remote.remote_is_on(), True)
        st = remote.remote_status()
        self.assertEqual(sorted(st), ["account", "code", "on", "online", "reason"])
        self.assertEqual((st["on"], st["code"]), (True, "connecting"))
        self.assertEqual(remote.remote_set_on(False), {"ok": True, "code": "off", "reason": "Remote control is off."})
        self.assertIs(remote.remote_is_on(), False)

    def test_a_user_never_writes_the_setting_or_starts_a_program_itself(self):
        started = []
        with mock.patch.object(remote, "update_saved_state", side_effect=AssertionError("direct write")) as direct, \
                mock.patch.object(remote, "_service_call", lambda op, args: {"ok": True, "code": "connecting"}):
            got = remote.remote_set_on(True, start_program=lambda: started.append(1) or True)
        self.assertIs(got["ok"], True)
        self.assertEqual(started, [])
        direct.assert_not_called()

    def test_refusals_arrive_as_the_fixed_sentences(self):
        self.features["remote"] = False
        self.assertEqual(remote.remote_set_on(True), {"ok": False, "code": "license",
                                                      "reason": "Your license does not include remote control."})
        self.features.clear()
        self.set_account(token=False)
        self.assertEqual(remote.remote_set_on(True), {"ok": False, "code": "account",
                                                      "reason": "You are not signed in to an account."})

    def test_a_service_that_is_not_there_is_one_calm_sentence(self):
        self.daemon.server.stop()
        got = remote.remote_set_on(True)
        self.assertEqual(got, {"ok": False, "code": "not_ready",
                               "reason": "Spectranox is not ready yet. Try again in a moment."})
        st = remote.remote_status()
        self.assertEqual((st["on"], st["online"], st["code"]), (False, False, "not_ready"))
        self.assertIs(remote.remote_is_on(), False)
        for text in (got["reason"], st["reason"]):
            plain.assert_plain(text, sentence=True)
        self.assertTrue(self.details)                        # the fault itself is for root only
        self.assertNotIn("sock", got["reason"])

    def test_without_the_service_the_file_for_everyone_decides(self):
        self.daemon.server.stop()
        Path(remote.SYSTEM_STATE).write_text(json.dumps({"on": True, "online": True, "updated": int(time.time())}))
        self.assertIs(remote.remote_is_on(), True)
        st = remote.remote_status()
        self.assertEqual((st["on"], st["online"], st["code"], st["reason"]),
                         (True, True, "on", "Remote control is on and connected."))

    def test_too_many_requests_is_a_plain_sentence(self):
        for _ in range(dmod.USER_RATES["remote.set"]):
            remote.remote_set_on(False)
        got = remote.remote_set_on(False)
        self.assertEqual((got["ok"], got["code"]), (False, "rate"))
        plain.assert_plain(got["reason"], sentence=True)

    def test_a_strange_answer_of_the_service_is_never_shown(self):
        with mock.patch.object(remote, "_service_call",
                               lambda op, args: {"ok": True, "code": "/var/lib/x", "reason": "Traceback"}):
            got = remote.remote_set_on(True)
        self.assertEqual(got, {"ok": False, "code": "not_ready",
                               "reason": "Spectranox is not ready yet. Try again in a moment."})
        with mock.patch.object(remote, "_service_call",
                               lambda op, args: {"on": True, "online": True, "code": "zzz", "reason": "Traceback",
                                                 "uid": "u1"}):
            st = remote.remote_status()
        self.assertEqual(st, {"on": True, "online": True, "account": False, "code": "connecting",
                              "reason": "Remote control is on. It is connecting."})

    def test_every_sentence_is_plain(self):
        for code, text in remote._SENTENCES.items():
            plain.assert_plain(text, sentence=True, where=code)
        for text in (dmod.MSG_USER_RATE, dmod.MSG_NO_CONVERSATION, page.NOT_READY, chat.MSG_NOT_READY):
            plain.assert_plain(text, sentence=True)


class RootDirect(Case):
    """Root keeps doing it directly (a root session, the terminal with sudo)."""

    def test_root_turns_on_directly_with_the_same_refusals(self):
        started = []
        self.set_account(token=False)
        self.assertEqual(remote.remote_set_on(True, start_program=lambda: started.append(1) or True)["code"], "account")
        self.assertEqual(started, [])
        self.set_account(token=True, registered=True)
        got = remote.remote_set_on(True, start_program=lambda: started.append(1) or True)
        self.assertEqual((got["ok"], got["code"]), (True, "connecting"))
        self.assertEqual(started, [1])
        self.assertEqual(self.saved().get("owner"), 0)
        self.assertEqual(remote.link_owner(), 0)
        self.assertEqual(self.systemctl(), [])               # root did not go through the service
        self.assertIs(remote.remote_status()["on"], True)

    def test_root_does_not_take_a_users_remote_control_away(self):
        self.call("remote.set", {"on": True})
        remote.remote_set_on(True, start_program=lambda: True)
        self.assertEqual(remote.link_owner(), ALICE)

    def test_the_link_program_is_the_root_service_where_the_system_has_it(self):
        with mock.patch.object(remote, "_unit_installed", lambda: True), \
                mock.patch.object(remote, "_start_unit", return_value=True) as unit, \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("started on its own")):
            self.assertIs(remote._start_link_program(), True)
        unit.assert_called_once_with()

    def test_the_unit_is_started_without_waiting_and_by_name(self):
        with mock.patch.object(subprocess, "run", return_value=types.SimpleNamespace(returncode=0)) as run:
            self.assertIs(remote._start_unit(), True)
        self.assertEqual(run.call_args.args[0], ["systemctl", "--no-block", "start", "spectranox-remote-link.service"])
        with mock.patch.object(subprocess, "run", return_value=types.SimpleNamespace(returncode=5)):
            self.assertIs(remote._start_unit(), False)
        with mock.patch.object(subprocess, "run", side_effect=OSError("no systemctl")):
            self.assertIs(remote._start_unit(), False)

    def test_without_systemd_the_program_is_started_on_its_own_as_before(self):
        self.assertIs(remote._unit_installed(), False)       # the builder runs no systemd
        with mock.patch.object(remote, "_start_unit", side_effect=AssertionError("systemctl")), \
                mock.patch.object(subprocess, "Popen") as popen:
            self.assertIs(remote._start_link_program(), True)
        self.assertEqual(popen.call_args.args[0][-1], "--link")


# --------------------------------------------------------------------------- #
# The state file for the desktop
# --------------------------------------------------------------------------- #

class StateFiles(Case):
    def test_root_writes_the_file_for_everyone_and_the_one_of_its_session(self):
        self.assertTrue(remote.write_public_state(True, True))
        system = Path(remote.SYSTEM_STATE)
        session = Path(self.d("xdg", "spectranox", "remote-link.json"))
        for path, mode in ((system, 0o644), (session, 0o600)):
            d = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(sorted(d), ["on", "online", "updated"], path)
            self.assertEqual((d["on"], d["online"]), (True, True))
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), mode, path)
        self.assertEqual(remote.public_state_path(), session)
        remote.clear_public_state()
        self.assertFalse(system.exists())
        self.assertFalse(session.exists())

    def test_the_file_for_everyone_is_0644_under_the_services_umask(self):
        old = os.umask(0o077)
        try:
            remote.write_public_state(True, False)
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(remote.SYSTEM_STATE).st_mode), 0o644)

    def test_the_root_service_has_no_session_folder_and_still_writes_it(self):
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": ""}), \
                mock.patch.object(remote, "public_state_path", lambda: None):
            self.assertTrue(remote.write_public_state(True, True))
            self.assertEqual(remote.read_public_state()["on"], True)
            remote.clear_public_state()
            self.assertEqual(remote.read_public_state(), {"on": False, "online": False, "updated": 0})

    def test_a_user_reads_the_file_for_everyone_and_never_writes_it(self):
        remote.write_public_state(True, True)
        os.unlink(self.d("xdg", "spectranox", "remote-link.json"))
        before = Path(remote.SYSTEM_STATE).read_bytes()
        with mock.patch.object(remote, "is_root", lambda: False):
            self.assertEqual(remote.read_public_state()["on"], True)
            remote.write_public_state(False, False)          # lands in the user's own session folder only
            remote.clear_public_state()
        self.assertEqual(Path(remote.SYSTEM_STATE).read_bytes(), before)

    def test_the_folder_of_the_service_keeps_its_mode(self):
        os.chmod(self.d("run"), 0o755)
        remote.write_public_state(True, True)
        self.assertEqual(stat.S_IMODE(os.stat(self.d("run")).st_mode), 0o755)


# --------------------------------------------------------------------------- #
# The conversations of each user
# --------------------------------------------------------------------------- #

class ChatOps(Case):
    def test_a_user_makes_reads_and_adds_to_an_own_conversation(self):
        sid = self.call("chat.create", {"title": "First"})["sid"]
        self.assertRegex(sid, r"^[0-9a-f]{16}$")
        item = self.call("chat.append", {"sid": sid, "item": {"t": "user", "text": "hello"}})["item"]
        self.assertEqual((item["n"], item["t"], item["text"], item["from"]), (1, "user", "hello", "device"))
        self.call("chat.append", {"sid": sid, "item": {"t": "ai", "text": "hi"}})
        self.assertEqual(self.call("chat.state", {"sid": sid, "state": "working"}), {"state": "working"})
        got = self.call("chat.read", {"sid": sid})
        self.assertEqual([i["t"] for i in got["items"]], ["user", "ai"])
        self.assertEqual((got["meta"]["sid"], got["meta"]["state"], got["more"]), (sid, "working", False))
        self.assertEqual([i["n"] for i in self.call("chat.read", {"sid": sid, "after": 1})["items"]], [2])
        self.assertEqual([s["sid"] for s in self.call("chat.list")["sessions"]], [sid])
        # kept in the folder of that user, root only
        d = self.folder(ALICE) / "sessions" / sid
        self.assertTrue((d / "items.jsonl").is_file())
        self.assertEqual(stat.S_IMODE(os.stat(d / "items.jsonl").st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(d).st_mode), 0o700)
        self.assertFalse((Path(self.d("chat")) / "sessions" / sid).exists())     # not in root's own

    def test_a_second_user_cannot_see_or_change_the_first_users_conversations(self):
        sid = self.call("chat.create", {})["sid"]
        self.call("chat.append", {"sid": sid, "item": {"t": "user", "text": "private words"}})
        self.call("chat.append", {"sid": sid, "item": {"t": "ask", "ask": "ab12cd34", "name": "nmap_scan",
                                                       "args": "{}", "why": "scans"}})
        self.as_user(BOB)
        self.assertEqual(self.call("chat.list"), {"sessions": []})
        self.assertEqual(self.call("chat.read", {"sid": sid}), {"meta": {}, "items": [], "more": False})
        self.assertEqual(self.refused("chat.append", {"sid": sid, "item": {"t": "user", "text": "x"}}),
                         "no_conversation")
        self.assertEqual(self.refused("chat.state", {"sid": sid, "state": "idle"}), "no_conversation")
        self.assertEqual(self.call("chat.answer", {"sid": sid, "ask": "ab12cd34", "allow": True}), {"ok": False})
        self.assertFalse(self.folder(BOB).exists() and any((self.folder(BOB) / "sessions").glob("*")))
        self.as_user(ALICE)
        got = self.call("chat.read", {"sid": sid})
        self.assertEqual([i["t"] for i in got["items"]], ["user", "ask"])       # untouched, unanswered
        # root's own conversations are apart from both
        self.assertEqual(self.as_user(0).call("chat.list"), {"sessions": []})

    def test_the_folder_comes_from_the_socket_never_from_the_request(self):
        seen = []
        real = chat.user_root
        self.patch(chat, "user_root", lambda uid: seen.append(uid) or real(uid))
        self.as_user(BOB).call("chat.create", {})
        self.assertEqual(seen, [BOB])
        for bad in (-1, True, "1000", None, 1.5):
            with self.assertRaises(ValueError):
                real(bad)
        self.assertEqual(real(0), Path(self.d("chat")))
        self.assertEqual(real(ALICE), Path(self.d("chat", "users", "1000")))

    def test_a_conversation_name_cannot_leave_the_folder(self):
        for sid in ("../" * 5 + "x", "..", "0" * 15, "0" * 17, "G" * 16, "", 5, None):
            for op, more in (("chat.read", {}), ("chat.state", {"state": "idle"}),
                             ("chat.append", {"item": {"t": "ai", "text": "x"}}),
                             ("chat.answer", {"ask": "ab12cd34", "allow": True})):
                self.assertEqual(self.refused(op, {"sid": sid, **more}), "bad_args", (op, sid))

    def test_only_what_a_users_program_writes_is_taken(self):
        sid = self.call("chat.create", {})["sid"]
        for item in ({"t": "answer", "ask": "ab12cd34", "allow": True}, {"t": "meta"}, {"text": "x"}, "x", None,
                     {"t": "user", "text": 5}, {"t": "ask", "ask": "not-an-id", "name": "n", "args": "{}", "why": "w"}):
            self.assertEqual(self.refused("chat.append", {"sid": sid, "item": item}), "bad_args", item)
        self.assertEqual(self.call("chat.read", {"sid": sid})["items"], [])
        # a user's program cannot mark its own words as coming from the website
        item = self.call("chat.append", {"sid": sid, "item": {"t": "user", "text": "x", "from": "remote"}})["item"]
        self.assertEqual(item["from"], "device")
        for bad in ("done", "", 5):
            self.assertEqual(self.refused("chat.state", {"sid": sid, "state": bad}), "bad_args")
        for bad in (-1, "1", True, 1 << 63):
            self.assertEqual(self.refused("chat.read", {"sid": sid, "after": bad}), "bad_args")

    def test_what_is_kept_is_cleaned_and_cut_by_the_service(self):
        sid = self.call("chat.create", {})["sid"]
        item = self.call("chat.append", {"sid": sid, "item": {"t": "ai", "text": "password: hunter2secret " + "x" * 9000}})["item"]
        self.assertNotIn("hunter2secret", item["text"])
        self.assertLessEqual(len(item["text"]), chat.TEXT_MAX)

    def test_a_long_conversation_is_read_in_parts(self):
        sid = self.call("chat.create", {})["sid"]
        direct = chat.ChatStore(chat.user_root(ALICE))
        for i in range(chat.READ_MAX + 50):
            direct.add_note(sid, f"line {i}")
        first = self.call("chat.read", {"sid": sid})
        self.assertEqual((len(first["items"]), first["more"]), (chat.READ_MAX, True))
        every = self.user_store().items(sid)
        self.assertEqual([i["n"] for i in every], list(range(1, chat.READ_MAX + 51)))
        self.assertEqual([i["n"] for i in self.user_store().items(sid, chat.READ_MAX + 48)],
                         [chat.READ_MAX + 49, chat.READ_MAX + 50])

    def test_changes_have_a_budget_per_user(self):
        sid = self.call("chat.create", {})["sid"]
        with mock.patch.dict(dmod.USER_RATES, {"chat.write": 3, "chat.read": 2}):
            self.daemon._user_rates.clear()
            for _ in range(3):
                self.call("chat.append", {"sid": sid, "item": {"t": "note", "text": "x"}})
            self.assertEqual(self.refused("chat.append", {"sid": sid, "item": {"t": "note", "text": "x"}}), "rate")
            self.assertEqual(self.refused("chat.create", {}), "rate")
            self.assertEqual(self.refused("chat.state", {"sid": sid, "state": "idle"}), "rate")
            self.assertEqual(self.refused("chat.answer", {"sid": sid, "ask": "ab12cd34", "allow": True}), "rate")
            self.call("chat.list")
            self.call("chat.read", {"sid": sid})
            self.assertEqual(self.refused("chat.read", {"sid": sid}), "rate")
            self.assertEqual(self.refused("chat.list"), "rate")
            self.assertEqual(self.as_user(BOB).call("chat.list"), {"sessions": []})
        self.assertEqual(len(self.as_user(ALICE).call("chat.read", {"sid": sid})["items"]), 3)

    def test_two_programs_never_give_two_items_the_same_number(self):
        sid = self.call("chat.create", {})["sid"]
        code = ("import sys, importlib.util\n"
                "spec = importlib.util.spec_from_file_location('spectranox_chat', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                "s = m.ChatStore(sys.argv[2])\n"
                "for i in range(150): s.add_note(sys.argv[3], 'other %d' % i)\n")
        other = subprocess.Popen([sys.executable, "-c", code, os.path.join(HERE, "spectranox_chat.py"),
                                  str(self.folder(ALICE)), sid])
        mine = chat.ChatStore(self.folder(ALICE))
        for i in range(150):
            mine.add_note(sid, f"mine {i}")
        self.assertEqual(other.wait(60), 0)
        numbers = [i["n"] for i in mine.items(sid)]
        self.assertEqual(numbers, list(range(1, 301)))


# --------------------------------------------------------------------------- #
# The conversation page of an ordinary user
# --------------------------------------------------------------------------- #

class PageAsUser(Case):
    def parts(self, uid=ALICE, turn=turn_plain):
        stub = types.SimpleNamespace(
            is_root=lambda: False,
            remote_status=lambda: remote.remote_status(call=lambda op, args: self.as_user(uid).call(op, args)),
            remote_set_on=lambda on: remote.remote_set_on(on, call=lambda op, args: self.as_user(uid).call(op, args)),
            remote_is_on=lambda: False, link_owner=lambda: 0,
            build_link=mock.Mock(side_effect=AssertionError("a user's page never builds the link")))
        self.patch(remote, "is_root", lambda: False)
        with mock.patch.object(chat, "ChatStore", side_effect=AssertionError("a user's page never opens the store")):
            store, runner, link, _remote, carries = page.build_page_parts(
                remote=stub, call=lambda op, args: self.as_user(uid).call(op, args))
        runner._turn_fn = turn
        runner._detect_fn = lambda: (None, None)
        return store, runner, link, carries

    def test_the_page_works_through_the_service_and_does_not_carry_the_link(self):
        store, runner, link, carries = self.parts()
        self.assertIsInstance(store, chat.ServiceStore)
        self.assertIsInstance(link, page.ServiceLink)
        self.assertIs(carries, False)
        sid = store.create()
        self.assertEqual(runner.say(sid, "what is running?"), {"ok": True})
        self.assertTrue(wait(lambda: not runner.busy(sid)))
        self.assertEqual([i["t"] for i in store.items(sid)], ["user", "tool", "ai"])
        self.assertEqual(store.meta(sid)["state"], "idle")
        self.assertEqual(store.meta(sid)["title"], "what is running?")
        self.assertTrue((self.folder(ALICE) / "sessions" / sid / "items.jsonl").is_file())
        # the other user's page shows nothing of it
        other, other_runner, _link, _c = self.parts(BOB)
        self.assertEqual(other.list_sessions(), [])
        self.assertIs(other.exists(sid), False)
        self.assertEqual(other.items(sid), [])
        self.assertEqual(other_runner.say(sid, "let me in"), {"ok": False, "why": "no_session"})

    def test_the_checkbox_of_the_page_turns_remote_control_on_and_off(self):
        _store, _runner, link, _c = self.parts()
        self.assertEqual(link.status()["reason"], "Remote control is off.")
        got = link.set_on(True)
        self.assertEqual((got["on"], got["reason"]), (True, "Remote control is on. It is connecting."))
        self.assertEqual(self.systemctl(), [START])
        self.assertIs(link.set_on(False)["on"], False)
        self.features["remote"] = False
        got = link.set_on(True)
        self.assertEqual((got["on"], got["why"], got["reason"]),
                         (False, "license", "Your license does not include remote control."))

    def test_the_web_page_of_a_user_end_to_end(self):
        store, runner, link, _c = self.parts()
        httpd, url = page.make_chat_server(store, runner, port=0, link=link)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        token = url.split("token=")[1]
        host, port = httpd.server_address[0], httpd.server_address[1]

        def ask(method, path, body=None):
            conn = http.client.HTTPConnection(host, port, timeout=10)
            try:
                conn.request(method, path, body=json.dumps(body) if body is not None else None,
                             headers={"X-Spectranox-Token": token, "Content-Type": "application/json"})
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()

        code, made = ask("POST", "/api/sessions", {})
        self.assertEqual(code, 200)
        sid = made["sid"]
        self.assertEqual(ask("POST", f"/api/sessions/{sid}/say", {"text": "hello"}), (200, {"ok": True}))
        self.assertTrue(wait(lambda: [i["t"] for i in ask("GET", f"/api/sessions/{sid}")[1]["items"]]
                             == ["user", "tool", "ai"]))
        self.assertEqual([s["sid"] for s in ask("GET", "/api/sessions")[1]["sessions"]], [sid])
        self.assertEqual(ask("GET", "/api/link")[1]["reason"], "Remote control is off.")
        self.assertEqual(ask("POST", "/api/link", {"on": True})[1]["reason"],
                         "Remote control is on. It is connecting.")
        # the service goes away: one plain sentence, never a dropped connection or a trace
        self.daemon.server.stop()
        code, got = ask("POST", "/api/sessions", {})
        self.assertEqual((code, got), (503, {"error": "unavailable", "message": page.NOT_READY}))
        self.assertEqual(ask("GET", "/api/sessions"), (200, {"sessions": []}))
        self.assertEqual(ask("GET", "/api/link")[1]["reason"], "Spectranox is not ready yet. Try again in a moment.")

    def test_a_step_is_not_started_when_the_service_does_not_take_it(self):
        store, runner, _link, _c = self.parts()
        sid = store.create()
        with mock.patch.dict(dmod.USER_RATES, {"chat.write": 0}):
            self.assertEqual(runner.say(sid, "hello"), {"ok": False, "why": "unavailable"})
        self.assertIs(runner.busy(sid), False)                # the conversation is not left locked
        self.assertEqual(runner.say(sid, "hello"), {"ok": True})
        self.assertTrue(wait(lambda: not runner.busy(sid)))

    def test_the_page_text_shows_the_fixed_sentence(self):
        # Owner redesign: the remote-control toggle moved to the Settings Remote control page, so
        # the conversation page no longer carries it. The page now reads the link state from the
        # service and shows a plain, fixed connection line (never raw service text).
        self.assertIn('api("GET","/api/link")', page._PAGE)
        self.assertIn("Not connected", page._PAGE)


class PageAsRoot(Case):
    def test_root_opens_the_store_directly_and_carries_its_own_link(self):
        link = mock.Mock()
        link.is_on.return_value = False
        stub = types.SimpleNamespace(is_root=lambda: True, link_owner=lambda: 0, remote_is_on=lambda: False,
                                     build_link=mock.Mock(return_value=link))
        store, _runner, got, _remote, carries = page.build_page_parts(
            remote=stub, call=mock.Mock(side_effect=AssertionError("root does not ask the service")))
        self.assertIsInstance(store, chat.ChatStore)
        self.assertEqual(store.root, Path(self.d("chat")))
        self.assertIs(got, link)
        self.assertIs(carries, True)
        self.assertIs(link.wants_turn, True)

    def test_root_leaves_a_users_remote_control_to_the_service(self):
        stub = types.SimpleNamespace(is_root=lambda: True, link_owner=lambda: ALICE, remote_is_on=lambda: True,
                                     build_link=mock.Mock(side_effect=AssertionError("not root's link")))
        _store, _runner, link, _remote, carries = page.build_page_parts(remote=stub)
        self.assertIsInstance(link, page.ServiceLink)
        self.assertIs(carries, False)

    def test_the_open_page_does_not_take_up_a_link_that_another_user_turned_on(self):
        link = mock.Mock()
        link.is_on.return_value = True
        link.active.return_value = False
        link.allowed.return_value = True
        stop = threading.Event()
        owner = [ALICE]
        t = threading.Thread(target=page.follow_setting, args=(link, stop, 0.02),
                             kwargs={"mine": lambda: owner[0] == 0}, daemon=True)
        t.start()
        time.sleep(0.2)
        link.start.assert_not_called()
        owner[0] = 0
        self.assertTrue(wait(lambda: link.start.called))
        link.active.return_value = True
        owner[0] = ALICE
        self.assertTrue(wait(lambda: link.stop.called))
        stop.set()
        t.join(2)


# --------------------------------------------------------------------------- #
# Allow / Deny between the page and the program that runs the step
# --------------------------------------------------------------------------- #

class AllowDeny(Case):
    """The root service runs a step the website asked for, in the conversations of the user who
    turned remote control on. The question must reach the person at the laptop: the open page
    (a program of that user) answers through the service."""

    def setUp(self):
        super().setUp()
        self.patch(page, "ANSWER_POLL", 0.03)
        # the root service: the store of the user, opened directly
        self.link_store = chat.ChatStore(chat.user_root(ALICE))
        self.link_runner = page.ChatRunner(self.link_store, turn_fn=turn_with_ask, detect_fn=lambda: (None, None))
        # the open page of that user: everything through the control service
        self.page_store = self.user_store()
        self.page_runner = page.ChatRunner(self.page_store, turn_fn=turn_with_ask, detect_fn=lambda: (None, None))
        self.sid = self.link_store.create()

    def waiting_ask(self, store=None):
        store = store or self.page_store
        found = []
        self.assertTrue(wait(lambda: found.extend(i for i in store.items(self.sid) if i["t"] == "ask") or found))
        return found[0]["ask"]

    def kinds(self):
        return [i["t"] for i in self.link_store.items(self.sid)]

    def test_allow_on_the_page_reaches_a_step_the_service_runs(self):
        self.assertEqual(self.link_runner.say(self.sid, "scan example.com", origin="remote"), {"ok": True})
        ask = self.waiting_ask()                              # the user's page sees the question
        self.assertTrue(wait(lambda: self.page_store.meta(self.sid)["state"] == "waiting"))   # set just after the question
        self.assertEqual(self.page_runner.answer(self.sid, ask, True), {"ok": True})
        self.assertTrue(wait(lambda: not self.link_runner.busy(self.sid)))
        items = self.link_store.items(self.sid)
        self.assertEqual([i["t"] for i in items], ["user", "ask", "answer", "ai"])
        self.assertEqual((items[2]["allow"], items[2]["from"]), (True, "device"))
        self.assertEqual(items[3]["text"], "Scan done.")
        self.assertEqual(items[0]["from"], "remote")

    def test_deny_on_the_page_stops_the_step(self):
        self.link_runner.say(self.sid, "scan example.com", origin="remote")
        ask = self.waiting_ask()
        self.assertEqual(self.page_runner.answer(self.sid, ask, False), {"ok": True})
        self.assertTrue(wait(lambda: not self.link_runner.busy(self.sid)))
        self.assertEqual(self.link_store.items(self.sid)[-1]["text"], "I did not run the scan.")

    def test_the_first_answer_wins(self):
        self.link_runner.say(self.sid, "scan example.com", origin="remote")
        ask = self.waiting_ask()
        self.assertEqual(self.page_runner.answer(self.sid, ask, False), {"ok": True})
        self.assertEqual(self.page_runner.answer(self.sid, ask, True), {"ok": False, "why": "no_such_ask"})
        self.assertEqual(self.link_runner.answer(self.sid, ask, True, origin="remote"),
                         {"ok": False, "why": "no_such_ask"})
        self.assertTrue(wait(lambda: not self.link_runner.busy(self.sid)))
        self.assertEqual(self.kinds().count("answer"), 1)
        self.assertEqual(self.link_store.items(self.sid)[-1]["text"], "I did not run the scan.")

    def test_another_user_cannot_answer_it(self):
        self.link_runner.say(self.sid, "scan example.com", origin="remote")
        ask = self.waiting_ask()
        bob = page.ChatRunner(chat.ServiceStore(lambda op, args: self.as_user(BOB).call(op, args)))
        self.assertEqual(bob.answer(self.sid, ask, True), {"ok": False, "why": "no_such_ask"})
        self.as_user(ALICE)
        time.sleep(0.2)
        self.assertIs(self.link_runner.busy(self.sid), True)         # still waiting for its person
        self.assertNotIn("answer", self.kinds())
        self.page_runner.answer(self.sid, ask, False)
        self.assertTrue(wait(lambda: not self.link_runner.busy(self.sid)))

    def test_no_answer_in_time_is_a_denial_as_before(self):
        self.patch(page, "APPROVAL_WAIT", 0.3)
        self.link_runner.say(self.sid, "scan example.com", origin="remote")
        self.assertTrue(wait(lambda: not self.link_runner.busy(self.sid)))
        items = self.link_store.items(self.sid)
        self.assertEqual([i["t"] for i in items], ["user", "ask", "answer", "note", "ai"])
        self.assertIs(items[2]["allow"], False)
        self.assertEqual(items[3]["text"], "No answer in time, so the step was not run.")
        self.assertEqual(items[4]["text"], "I did not run the scan.")
        self.assertEqual(self.page_runner.answer(self.sid, items[1]["ask"], True), {"ok": False, "why": "no_such_ask"})

    def test_the_wait_is_ten_minutes(self):
        self.assertEqual(page.APPROVAL_WAIT, 600)

    def test_the_website_can_answer_a_question_the_users_page_asked(self):
        self.assertEqual(self.page_runner.say(self.sid, "scan example.com"), {"ok": True})
        ask = self.waiting_ask(self.link_store)
        self.assertEqual(self.link_runner.answer(self.sid, ask, True, origin="remote"), {"ok": True})
        self.assertTrue(wait(lambda: not self.page_runner.busy(self.sid)))
        items = self.link_store.items(self.sid)
        self.assertEqual([i["t"] for i in items], ["user", "ask", "answer", "ai"])
        self.assertEqual((items[2]["allow"], items[2]["from"]), (True, "remote"))
        self.assertEqual(items[3]["text"], "Scan done.")

    def test_two_programs_never_run_a_step_in_one_conversation_at_once(self):
        self.link_runner.say(self.sid, "scan example.com", origin="remote")
        ask = self.waiting_ask()
        self.assertEqual(self.page_runner.say(self.sid, "and another thing"), {"ok": False, "why": "busy"})
        self.page_runner.answer(self.sid, ask, False)
        self.assertTrue(wait(lambda: not self.link_runner.busy(self.sid)))
        self.assertEqual(self.page_runner.say(self.sid, "and another thing"), {"ok": True})
        ask2 = [i["ask"] for i in self.link_store.items(self.sid) if i["t"] == "ask"]
        self.assertTrue(wait(lambda: len([i for i in self.link_store.items(self.sid) if i["t"] == "ask"]) == 2))
        ask2 = [i["ask"] for i in self.link_store.items(self.sid) if i["t"] == "ask"][-1]
        self.page_runner.answer(self.sid, ask2, False)
        self.assertTrue(wait(lambda: not self.page_runner.busy(self.sid)))

    def test_a_step_that_ended_badly_long_ago_does_not_lock_the_conversation(self):
        self.link_store.set_state(self.sid, "working")
        self.assertIs(self.page_runner._busy_elsewhere(self.sid), True)
        meta = self.link_store.meta(self.sid)
        meta["updated"] = int(time.time()) - page.TURN_GUARD - 5
        self.link_store._write_meta(self.sid, meta)
        self.assertIs(self.page_runner._busy_elsewhere(self.sid), False)

    def test_an_answer_needs_a_waiting_question(self):
        direct = self.link_store
        self.assertIs(direct.post_answer(self.sid, "ab12cd34", True), False)       # never asked
        direct.add_ask(self.sid, "ab12cd34", "nmap_scan", {}, "scans")
        self.assertIs(direct.post_answer(self.sid, "ab12cd35", True), False)       # another question
        self.assertIs(direct.post_answer(self.sid, "not-an-id", True), False)
        self.assertIs(direct.post_answer("0" * 16, "ab12cd34", True), False)
        self.assertIs(direct.post_answer(self.sid, "ab12cd34", True), True)
        self.assertIs(direct.post_answer(self.sid, "ab12cd34", False), False)      # has its answer
        self.assertEqual(self.kinds(), ["ask", "answer"])


# --------------------------------------------------------------------------- #
# "spectranox-chat --link"
# --------------------------------------------------------------------------- #

class LinkProgram(Case):
    def test_started_by_a_user_it_opens_nothing_and_asks_the_service(self):
        asked = []
        self.patch(remote, "is_root", lambda: False)
        self.patch(remote, "remote_is_on", lambda: True)
        self.patch(remote, "remote_set_on", lambda on: asked.append(on) or {"ok": True})
        self.patch(remote, "build_link", mock.Mock(side_effect=AssertionError("no link in a user's program")))
        with mock.patch.object(chat, "ChatStore", side_effect=AssertionError("no store in a user's program")):
            self.assertEqual(page.run_link(threading.Event()), 0)
        self.assertEqual(asked, [True])

    def test_started_by_a_user_while_off_it_asks_for_nothing(self):
        asked = []
        self.patch(remote, "is_root", lambda: False)
        self.patch(remote, "remote_is_on", lambda: False)
        self.patch(remote, "remote_set_on", lambda on: asked.append(on) or {"ok": True})
        self.assertEqual(page.run_link(threading.Event()), 0)
        self.assertEqual(asked, [])

    def test_the_login_entry_of_the_owner_brings_the_service_back_after_a_restart(self):
        self.call("remote.set", {"on": True})
        self.patch(remote, "is_root", lambda: False)
        self.patch(remote, "_service_call", lambda op, args: self.call(op, args))
        self.assertEqual(page.run_link(threading.Event()), 0)
        self.assertEqual(self.systemctl(), [START, START])
        # another user's login does not start it, and changes nothing
        self.as_user(BOB)
        self.assertEqual(page.run_link(threading.Event()), 0)
        self.assertEqual(self.systemctl(), [START, START])
        self.assertEqual(self.saved()["owner"], ALICE)

    def test_as_root_it_ends_at_once_while_off(self):
        self.patch(remote, "build_link", mock.Mock(side_effect=AssertionError("nothing is built while off")))
        with mock.patch.object(chat, "ChatStore", side_effect=AssertionError("no store while off")):
            self.assertEqual(page.run_link(threading.Event()), 0)

    def test_as_root_it_carries_the_conversations_of_the_person_who_turned_it_on(self):
        self.call("remote.set", {"on": True})
        built = []
        self.patch(remote, "build_link", lambda store, runner: built.append(store) or mock.Mock())
        self.patch(remote, "run_headless", lambda link, stop, busy=None: "stopped")
        self.assertEqual(page.run_link(threading.Event()), 0)
        self.assertEqual([s.root for s in built], [self.folder(ALICE)])

    def test_stopped_right_after_it_was_turned_off_it_still_tells_the_account(self):
        calls = []
        answers = iter([True, False, False])
        link = types.SimpleNamespace(
            is_on=lambda: next(answers), allowed=lambda: True, start=lambda: calls.append("start"),
            carrying=lambda: True, turn_wanted=lambda: False,
            _mark_off=lambda: calls.append("mark_off"), close=lambda: calls.append("close"))
        stop = threading.Event()
        stop.set()                                            # the service was told to stop
        self.assertEqual(remote.run_headless(link, stop), "off")
        self.assertEqual(calls, ["start", "mark_off", "close"])

    def test_stopped_while_on_it_says_nothing_to_the_account(self):
        calls = []
        link = types.SimpleNamespace(
            is_on=lambda: True, allowed=lambda: True, start=lambda: calls.append("start"),
            carrying=lambda: True, turn_wanted=lambda: False,
            _mark_off=lambda: calls.append("mark_off"), close=lambda: calls.append("close"))
        stop = threading.Event()
        stop.set()
        self.assertEqual(remote.run_headless(link, stop), "stopped")
        self.assertEqual(calls, ["start", "close"])


# --------------------------------------------------------------------------- #
# The unit file
# --------------------------------------------------------------------------- #

class UnitFile(unittest.TestCase):
    def setUp(self):
        with open(UNIT_FILE, "rb") as fh:
            self.raw = fh.read()
        self.text = self.raw.decode("utf-8")
        self.unit = configparser.RawConfigParser(strict=True, interpolation=None)
        self.unit.optionxform = str
        self.unit.read_string(self.text)

    def test_it_has_unix_line_ends_and_the_agreed_name(self):
        self.assertNotIn(b"\r", self.raw)
        self.assertEqual(os.path.basename(UNIT_FILE), remote.UNIT_NAME)
        self.assertEqual(dmod.REMOTE_UNIT, remote.UNIT_NAME)

    def test_it_runs_the_link_and_starts_again_only_after_a_fault_and_later_each_time(self):
        s = self.unit["Service"]
        self.assertEqual(s["ExecStart"], "/usr/local/bin/spectranox-chat --link")
        self.assertEqual(s["Restart"], "on-failure")
        self.assertGreaterEqual(int(s["RestartSec"]), 30)
        self.assertGreaterEqual(int(s["RestartSteps"]), 1)
        self.assertGreater(int(s["RestartMaxDelaySec"]), int(s["RestartSec"]))
        self.assertLessEqual(int(s["RestartMaxDelaySec"]), 300)
        self.assertGreaterEqual(int(s["TimeoutStopSec"]), remote.NET_TIMEOUT + 5)   # time to say "off" to the account
        u = self.unit["Unit"]
        self.assertGreaterEqual(int(u["StartLimitIntervalSec"]), 60)
        self.assertGreaterEqual(int(u["StartLimitBurst"]), 1)
        self.assertNotIn("User", s)                           # root: the store and the proof are root only

    def test_it_is_not_enabled_by_default(self):
        self.assertEqual(self.unit.sections(), ["Unit", "Service"])
        self.assertNotIn("WantedBy", self.text.replace("# ", ""))

    def test_it_has_the_hardening_lines(self):
        s = self.unit["Service"]
        self.assertEqual(s["UMask"], "0077")
        for key in ("LockPersonality", "RestrictRealtime", "ProtectClock", "ProtectHostname",
                    "ProtectControlGroups"):
            self.assertEqual(s[key], "yes", key)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd-analyze (the builder has it)")
    def test_systemd_accepts_it(self):
        with tempfile.TemporaryDirectory(prefix="spx-unit-", dir="/var/tmp") as root:
            os.makedirs(os.path.join(root, "usr/local/bin"))
            os.makedirs(os.path.join(root, "etc/systemd/system"))
            prog = os.path.join(root, "usr/local/bin/spectranox-chat")
            with open(prog, "w", encoding="ascii") as fh:
                fh.write("#!/bin/sh\n")
            os.chmod(prog, 0o755)
            unit = os.path.join(root, "etc/systemd/system", remote.UNIT_NAME)
            with open(unit, "wb") as fh:
                fh.write(self.raw)
            os.chmod(unit, 0o644)
            res = subprocess.run(["systemd-analyze", "verify", f"--root={root}", unit],
                                 capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual((res.returncode, res.stdout.strip(), res.stderr.strip()), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
