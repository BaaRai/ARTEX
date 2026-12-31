#!/usr/bin/env python3
"""Remote control and the AI Chat page are for the paid plans (Security and Ultimate).

The owner's rule (2026-12-24): a person on the Free plan sees the chat and the remote control
options, switched off, with an upgrade screen. One function decides
(spectranox_remote.remote_included); every screen, the terminal command and the root service ask
it, and the root service is the gate: it refuses remote.set on, chat.create and chat.append for
a license that does not include them.

No network, no model, no systemctl, no real program is started: the plans are handed in, the
program that would open Settings is a stand-in, and the service runs in its own sandbox
(the harness of test_spectranox_control_daemon).

    python3 -m unittest test_remote_paid_only
"""
import ast
import http.client
import importlib.util
import json
import os
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

import test_spectranox_control_daemon as base
import test_remote_for_users as users

HERE = os.path.dirname(os.path.abspath(__file__))
hub, dmod = base.hub, base.dmod
chat = base._load("spectranox_chat")
remote = base._load("spectranox_remote")
page = base._load("spectranox_chat_page", os.path.join(HERE, "spectranox-chat.py"))
plain = base._load("plain_text_checks")
ALICE = users.ALICE

PAID = "Remote control and the AI Chat page come with Security Edition and Ultimate Security Edition."
ENDED = "Your license is not active right now, so remote control and the AI Chat page cannot be used."
LICENSE = "Your license does not include remote control."
SWITCHED = "Remote control is switched off for this license. Contact support."
SETTINGS = ["/usr/local/bin/spectranox-settings", "--page", "plans"]


def ent(edition="security", status="active", licensed=None, **features):
    """What spectranox_control.entitlements() answers for a license of this edition."""
    label, rank = {"student": ("Free Edition", 1), "security": ("Security Edition", 2),
                   "enterprise": ("Ultimate Security Edition", 3)}[edition]
    return {"licensed": (status == "active") if licensed is None else licensed, "status": status,
            "edition": edition, "edition_label": label, "edition_rank": rank, "features": dict(features)}


FREE = ent("student")
SECURITY = ent("security")
ULTIMATE = ent("enterprise")
NO_LICENSE = ent("student", status="unlicensed")


def real_entitlements(**license_fields):
    """The entitlements the real control library works out for a license (None fields: no license)."""
    state = hub._default_state()
    if license_fields:
        state["license"] = dict(state["license"], **license_fields)
    return hub._compute_entitlements(state)


# --------------------------------------------------------------------------- #
# 1. The one decision
# --------------------------------------------------------------------------- #

class TheOneDecision(unittest.TestCase):
    def test_the_free_plan_does_not_have_it(self):
        self.assertEqual(remote.remote_included(FREE),
                         {"included": False, "edition_label": "Free Edition", "code": "plan", "reason": PAID})

    def test_a_computer_with_no_license_does_not_have_it(self):
        self.assertEqual(remote.remote_included(NO_LICENSE),
                         {"included": False, "edition_label": "Free Edition", "code": "plan", "reason": PAID})
        # ... also when a switch for everybody says yes: there is no license it could belong to
        self.assertIs(remote.remote_included(dict(NO_LICENSE, features={"remote": True}))["included"], False)

    def test_security_and_ultimate_have_it(self):
        self.assertEqual(remote.remote_included(SECURITY),
                         {"included": True, "edition_label": "Security Edition", "code": "", "reason": ""})
        self.assertEqual(remote.remote_included(ULTIMATE),
                         {"included": True, "edition_label": "Ultimate Security Edition", "code": "", "reason": ""})
        self.assertEqual(remote.PAID_MIN_RANK, 2)

    def test_the_vendors_switch_wins_over_the_default(self):
        yes_for_free = remote.remote_included(ent("student", remote=True))
        self.assertEqual((yes_for_free["included"], yes_for_free["code"], yes_for_free["reason"]), (True, "", ""))
        no_for_security = remote.remote_included(ent("security", remote=False))
        self.assertEqual(no_for_security, {"included": False, "edition_label": "Security Edition",
                                           "code": "license", "reason": SWITCHED})
        self.assertEqual(remote.MSG_SWITCHED_OFF, SWITCHED)
        plain.assert_plain(SWITCHED, sentence=True)
        self.assertIs(remote.remote_included(ent("enterprise", remote=False))["included"], False)
        # a Free plan whose switch says no is still a matter of the plan
        self.assertEqual(remote.remote_included(ent("student", remote=False))["code"], "plan")

    def test_only_a_plain_yes_turns_it_on(self):
        for value in (1, "yes", "true", 0, "", [], 2.0):
            self.assertIs(remote.remote_included(ent("student", remote=value))["included"], False, value)
            self.assertIs(remote.remote_included(ent("security", remote=value))["included"], False, value)
        # a switch that says nothing leaves the default
        self.assertIs(remote.remote_included(ent("security", remote=None))["included"], True)
        self.assertIs(remote.remote_included(ent("student", remote=None))["included"], False)

    def test_a_license_that_ended_has_nothing_until_it_is_usable_again(self):
        for status in ("expired", "suspended", "revoked", "stale"):
            for edition in ("security", "enterprise"):
                got = remote.remote_included(ent(edition, status=status))
                self.assertEqual((got["included"], got["code"], got["reason"]), (False, "ended", ENDED),
                                 (status, edition))
                # ... whatever a switch says
                self.assertIs(remote.remote_included(ent(edition, status=status, remote=True))["included"], False)
        blocked = remote.remote_included(ent("security", licensed=False))      # this computer was blocked
        self.assertEqual((blocked["included"], blocked["code"]), (False, "ended"))

    def test_what_cannot_be_read_is_not_included(self):
        for answer in ({}, [], "security", 7, {"licensed": True}, {"licensed": True, "edition_rank": "2"},
                       {"licensed": True, "edition_rank": True}, {"licensed": True, "edition_rank": None},
                       {"licensed": "yes", "edition_rank": 3}, {"licensed": 1, "status": "active", "edition_rank": 3}):
            got = remote.remote_included(answer)
            self.assertIs(got["included"], False, answer)
            self.assertIn(got["reason"], (PAID, ENDED), answer)
        broken = types.SimpleNamespace(entitlements=mock.Mock(side_effect=OSError(13, "Permission denied", "/x")))
        with mock.patch.object(remote, "_sibling", return_value=broken):
            self.assertEqual(remote.remote_included(), {"included": False, "edition_label": "", "code": "plan",
                                                        "reason": PAID})
        with mock.patch.object(remote, "_sibling", side_effect=ImportError("spectranox_control")):
            self.assertIs(remote.remote_included()["included"], False)

    def test_it_reads_the_license_of_this_computer_when_nothing_is_handed_in(self):
        for answer, want in ((FREE, False), (SECURITY, True), (ULTIMATE, True), (NO_LICENSE, False)):
            control = types.SimpleNamespace(entitlements=lambda a=answer: a)
            with mock.patch.object(remote, "_sibling", return_value=control):
                self.assertIs(remote.remote_included()["included"], want, answer)
                self.assertIs(remote.feature_allowed(), want, answer)

    def test_with_the_entitlements_the_control_library_really_works_out(self):
        cases = (({}, False, "plan"),                                           # no license
                 ({"status": "active", "edition": "student"}, False, "plan"),
                 ({"status": "active", "edition": "security"}, True, ""),
                 ({"status": "active", "edition": "enterprise"}, True, ""),
                 ({"status": "active", "edition": "student", "features": {"remote": True}}, True, ""),
                 ({"status": "active", "edition": "security", "features": {"remote": False}}, False, "license"),
                 ({"status": "expired", "edition": "security"}, False, "ended"),
                 ({"status": "revoked", "edition": "enterprise"}, False, "ended"),
                 ({"status": "active", "edition": "security", "device_blocked": True}, False, "ended"))
        for fields, included, code in cases:
            got = remote.remote_included(real_entitlements(**fields))
            self.assertEqual((got["included"], got["code"]), (included, code), fields)
        self.assertEqual(remote.remote_included(real_entitlements(status="active", edition="student"))
                         ["edition_label"], "Free Edition")

    def test_the_sentences_are_plain(self):
        self.assertEqual((remote.MSG_PAID, remote.MSG_ENDED, remote.MSG_LICENSE), (PAID, ENDED, LICENSE))
        self.assertEqual(remote.MSG_NOT_IN_PLAN, "Remote control is not part of this plan.")
        self.assertEqual(remote.MSG_SEE_PLANS, "To see the plans, type: spectranox-settings --page plans")
        for text in (remote.MSG_PAID, remote.MSG_ENDED, remote.MSG_LICENSE, remote.MSG_NOT_IN_PLAN):
            plain.assert_plain(text, sentence=True, where=text)
        plain.assert_plain(remote.MSG_SEE_PLANS, where="see plans")
        self.assertEqual(remote.reason_sentence("ended"), ENDED)

    def test_it_is_the_only_place_that_looks_at_the_edition(self):
        """Every other function of the library asks remote_included(); none reads the features
        or the rank of the license itself."""
        src = Path(remote.__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        readers = [fn.name for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
                   and any(isinstance(n, ast.Constant) and n.value in ("edition_rank", "features")
                           for n in ast.walk(fn))]
        self.assertEqual(readers, ["remote_included"])
        for name in ("feature_allowed", "turn_on_refusal", "local_status"):
            body = src.split(f"def {name}(", 1)[1].split("\ndef ", 1)[0]
            self.assertIn("remote_included()", body, name)


class WhatFollowsTheDecision(unittest.TestCase):
    """Turning on, the status and the link's own check, for each kind of license."""

    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        tmp = Path(self._tmp.name)
        self.answer = FREE
        for name, value in (("LINK_STATE", tmp / "chat" / "link.json"),
                            ("SYSTEM_STATE", tmp / "run" / "remote-link.json"),
                            ("remote_included", lambda entitlements=None: self._decide()),
                            ("account_linked", lambda: True), ("_detail", lambda *a, **k: None),
                            ("public_state_path", lambda: None), ("is_root", lambda: True)):
            patcher = mock.patch.object(remote, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.started = []
        self._real = remote_included_real

    def _decide(self):
        return self._real(self.answer)

    def start(self):
        self.started.append(1)
        return True

    def test_turning_on_is_refused_and_nothing_is_kept_or_started(self):
        for answer, code, sentence in ((FREE, "license", LICENSE), (NO_LICENSE, "license", LICENSE),
                                       (ent("security", remote=False), "license", LICENSE),
                                       (ent("security", status="expired"), "ended", ENDED)):
            self.answer = answer
            self.assertEqual(remote.turn_on_refusal(), code)
            want = {"ok": False, "code": code, "reason": sentence}
            self.assertEqual(remote.remote_set_on(True, start_program=self.start), want, answer)
            self.assertEqual(remote.service_set_on(True, ALICE, start=self.start, stop=self.start), want, answer)
            self.assertEqual(self.started, [])
            self.assertFalse(remote.LINK_STATE.exists())
            self.assertIs(remote.feature_allowed(), False)

    def test_a_paid_license_turns_it_on_as_before(self):
        for answer in (SECURITY, ULTIMATE, ent("student", remote=True)):
            self.answer = answer
            self.assertEqual(remote.turn_on_refusal(), "")
            got = remote.service_set_on(True, ALICE, start=self.start, stop=lambda: True)
            self.assertEqual((got["ok"], got["code"]), (True, "connecting"), answer)
            self.assertEqual(remote.service_set_on(False, ALICE, start=self.start, stop=lambda: True)["code"], "off")
        self.assertEqual(len(self.started), 3)

    def test_the_status_says_it_for_each_license(self):
        for answer, code, sentence in ((FREE, "license", LICENSE), (NO_LICENSE, "license", LICENSE),
                                       (ent("enterprise", status="suspended"), "ended", ENDED),
                                       (SECURITY, "off", "Remote control is off.")):
            self.answer = answer
            got = remote.local_status()
            self.assertEqual((got["on"], got["online"], got["code"], got["reason"]), (False, False, code, sentence))

    def test_a_license_that_stops_including_it_while_it_is_on(self):
        self.answer = SECURITY
        remote.service_set_on(True, ALICE, start=self.start, stop=lambda: True)
        self.assertEqual(remote.local_status()["code"], "connecting")
        self.answer = FREE                                              # the plan was changed
        got = remote.local_status()
        self.assertEqual((got["on"], got["code"]), (False, "license"))
        self.assertIs(remote._saved_state()["on"], False)               # saved as off, not left on
        self.answer = ent("security", status="expired")
        self.assertEqual(remote.local_status()["code"], "ended")
        # the plan comes back: remote control does not come back by itself
        self.answer = SECURITY
        got = remote.local_status()
        self.assertEqual((got["on"], got["code"]), (False, "off"))
        self.assertEqual(len(self.started), 1)
        # turning it off is never refused
        self.assertEqual(remote.service_set_on(False, ALICE, start=self.start, stop=lambda: True),
                         {"ok": True, "code": "off", "reason": "Remote control is off."})

    def on_then(self, answer):
        self.answer = SECURITY
        remote.update_saved_state({"on": False})
        self.assertTrue(remote.service_set_on(True, ALICE, start=self.start, stop=lambda: True)["ok"])
        self.assertIs(remote._saved_state()["on"], True)
        self.answer = answer

    def test_each_way_of_losing_it_saves_the_setting_as_off(self):
        for answer, code in ((FREE, "plan"), (NO_LICENSE, "plan"), (ent("security", remote=False), "license"),
                             (ent("enterprise", status="suspended"), "ended"),
                             (ent("security", status="expired"), "ended")):
            self.on_then(answer)
            self.assertEqual(remote.plan_lost(), code, answer)
            self.assertEqual(remote.settle_setting(), code, answer)
            saved = remote._saved_state()
            self.assertEqual((saved["on"], saved["owner"]), (False, ALICE), answer)   # only on/off changed
            self.assertEqual(remote.settle_setting(), "", answer)        # already off: nothing to do
        self.on_then(SECURITY)
        self.assertEqual((remote.plan_lost(), remote.settle_setting()), ("", ""))
        self.assertIs(remote._saved_state()["on"], True)                 # an included plan stays on

    def test_a_license_that_cannot_be_read_right_now_switches_nothing_off(self):
        self.on_then(FREE)
        for unreadable in (None, "x", []):
            with mock.patch.object(remote, "_read_entitlements", lambda value=unreadable: value):
                self.assertEqual((remote.plan_lost(), remote.settle_setting()), ("", ""), unreadable)
                self.assertIs(remote.local_status()["on"], True)
        self.assertIs(remote._saved_state()["on"], True)
        boom = types.SimpleNamespace(entitlements=mock.Mock(side_effect=OSError("x")))
        with mock.patch.object(remote, "_sibling", lambda name: boom):
            self.assertIsNone(remote._read_entitlements())
        # a setting that cannot be written: said to root's log, never raised
        with mock.patch.object(remote, "_save_setting", lambda on: False):
            self.assertEqual(remote.settle_setting(), "")
        with mock.patch.object(remote, "_saved_state", side_effect=OSError("x")):
            self.assertEqual(remote.settle_setting(), "")

    def real_link(self):
        return remote.RemoteLink(mock.Mock(), mock.Mock(), token_getter=dict, ids=lambda: ("a", "b", "c"),
                                 enabled_check=remote.feature_allowed)

    def test_the_link_that_finds_the_plan_gone_saves_the_setting_as_off(self):
        # found at its start: the program that carries the link ends by itself and saves "off"
        self.on_then(FREE)
        self.assertEqual(remote.run_headless(self.real_link(), threading.Event()), "license")
        self.assertIs(remote._saved_state()["on"], False)
        self.answer = SECURITY                                           # after an upgrade it stays off
        self.assertEqual(remote.run_headless(self.real_link(), threading.Event()), "off")
        # found while it runs (its check every so often)
        self.on_then(SECURITY)
        calls = []
        link = self.real_link()
        link.start = lambda: calls.append("start")
        link.close = lambda: calls.append("close")
        link.turn_wanted = lambda: False
        checks = iter([True])
        link.allowed = lambda: next(checks, False)
        self.answer = ent("security", status="expired")
        self.assertEqual(remote.run_headless(link, threading.Event(), poll=0.01, check_every=0.0), "license")
        self.assertEqual(calls, ["start", "close"])
        self.assertIs(remote._saved_state()["on"], False)

    def test_a_link_of_another_kind_or_one_that_fails_does_not_stop_the_ending(self):
        self.on_then(FREE)
        calls = []
        plain_link = types.SimpleNamespace(is_on=lambda: True, allowed=lambda: False,
                                           close=lambda: calls.append("close"))
        self.assertEqual(remote.run_headless(plain_link, threading.Event()), "license")
        failing = types.SimpleNamespace(is_on=lambda: True, allowed=lambda: False,
                                        setting_off_if_plan_lost=mock.Mock(side_effect=OSError("x")))
        self.assertEqual(remote.run_headless(failing, threading.Event()), "license")
        self.assertEqual(failing.setting_off_if_plan_lost.call_count, 1)


remote_included_real = remote.remote_included


class ThePlansOfAnUpgradeScreen(unittest.TestCase):
    PLANS = {"ok": True, "code": "ok", "plans": [
        {"id": "student", "label": "Free Edition", "rank": 1, "free": True, "price_text": "Free", "per_text": ""},
        {"id": "security", "label": "Security Edition", "rank": 2, "free": False,
         "price_text": "Rs 499", "per_text": "per month"},
        {"id": "enterprise", "label": "Ultimate Security Edition", "rank": 3, "free": False,
         "price_text": "Price on request", "per_text": ""}]}

    def test_the_paid_plans_with_their_prices(self):
        self.assertEqual(remote.paid_plans(self.PLANS),
                         [{"label": "Security Edition", "price": "Rs 499 per month"},
                          {"label": "Ultimate Security Edition", "price": "Price on request"}])

    def test_without_prices_the_two_names_stand_alone(self):
        names = [{"label": "Security Edition", "price": ""}, {"label": "Ultimate Security Edition", "price": ""}]
        for fetched in (None, {}, {"ok": False, "code": "offline", "plans": self.PLANS["plans"]},
                        {"ok": True, "plans": []}, {"ok": True, "plans": "x"}, "nonsense",
                        {"ok": True, "plans": [self.PLANS["plans"][0], None, {"rank": "2", "label": "x"}]}):
            self.assertEqual(remote.paid_plans(fetched), names, fetched)
        self.assertEqual(remote.PAID_PLAN_LABELS, ("Security Edition", "Ultimate Security Edition"))
        for label in remote.PAID_PLAN_LABELS:
            self.assertIn(label, PAID)                                  # the names the one line gives

    def test_the_real_plans_library_gives_these_fields(self):
        plans = base._load("spectranox_plans")
        rows = plans.read_plans([{"id": "security", "label": "Security Edition", "rank": 2, "price_paise": 49900,
                                  "months": 1, "for_sale": True},
                                 {"id": "student", "label": "Free Edition", "rank": 1, "free": True}])
        got = remote.paid_plans({"ok": True, "plans": rows})
        self.assertEqual([p["label"] for p in got], ["Security Edition"])
        self.assertEqual(got[0]["price"], (rows[1]["price_text"] + " " + rows[1]["per_text"]).strip())
        self.assertTrue(got[0]["price"])

    def test_the_command_that_opens_the_plans_is_a_fixed_list(self):
        self.assertEqual(remote.PLANS_COMMAND, ("spectranox-settings", "--page", "plans"))
        with mock.patch("shutil.which", return_value="/usr/local/bin/spectranox-settings"):
            self.assertEqual(remote.plans_command(), SETTINGS)
        with mock.patch("shutil.which", return_value=None), mock.patch.object(remote.os, "access", return_value=False):
            self.assertIsNone(remote.plans_command())
        with mock.patch("shutil.which", return_value=None), \
                mock.patch.object(remote.os, "access", side_effect=lambda p, _m: p == "/usr/bin/spectranox-settings"):
            self.assertEqual(remote.plans_command(), ["/usr/bin/spectranox-settings", "--page", "plans"])
        # Settings has "plans" as a page of its own now, so "--page plans" opens it directly.
        settings = (Path(HERE) / ".." / "live-build" / "home-ui" / "spectranox-settings.py").read_text(encoding="utf-8")
        self.assertIn('("plans", "Plans", "plans")', settings)      # a page of its own in PAGES
        self.assertIn('ap.add_argument("--page", choices=PAGE_IDS + tuple(PAGE_ALIASES)', settings)


# --------------------------------------------------------------------------- #
# 2. The root service is the gate
# --------------------------------------------------------------------------- #

class TheServiceIsTheGate(users.Case):
    def set_plan(self, answer):
        self.license = {k: v for k, v in answer.items() if k != "features"}
        self.features.clear()
        self.features.update(answer["features"])

    def refusal(self, op, args=None):
        with self.assertRaises(hub.ControlError) as cm:
            self.call(op, args)
        plain.assert_plain(cm.exception.message, sentence=True, where=op)
        return cm.exception.code, cm.exception.message

    def test_a_free_license_cannot_turn_remote_control_on(self):
        for answer in (FREE, NO_LICENSE):
            self.set_plan(answer)
            self.assertEqual(self.call("remote.set", {"on": True}), {"ok": False, "code": "license", "reason": LICENSE})
            self.assertEqual(self.systemctl(), [])
            self.assertEqual(self.saved(), {})
            st = self.call("remote.status")
            self.assertEqual((st["on"], st["code"], st["reason"]), (False, "license", LICENSE))
        self.assertEqual(self.call("remote.set", {"on": False})["code"], "off")      # off is never refused

    def test_a_free_license_cannot_make_or_add_to_a_conversation(self):
        for answer in (FREE, NO_LICENSE):
            self.set_plan(answer)
            self.assertEqual(self.refusal("chat.create", {}), ("license", PAID))
            self.assertEqual(self.refusal("chat.create", {"title": "hello"}), ("license", PAID))
            self.assertEqual(self.refusal("chat.append", {"sid": "0123456789abcdef",
                                                          "item": {"t": "user", "text": "hello"}}), ("license", PAID))
            self.assertEqual(self.call("chat.list"), {"sessions": []})
        self.assertFalse((self.folder(ALICE) / "sessions").exists())    # nothing was created or stored
        self.assertEqual(list(Path(self.d("chat")).rglob("items.jsonl")), [])

    def test_the_users_store_says_one_plain_sentence_and_keeps_nothing(self):
        self.set_plan(FREE)
        store = self.user_store()
        with self.assertRaises(chat.StoreUnavailable) as cm:
            store.create("hello")
        plain.assert_plain(str(cm.exception), sentence=True)
        self.assertEqual(store.list_sessions(), [])

    def test_a_license_that_ended_is_refused_with_its_own_sentence(self):
        self.set_plan(ent("security", status="expired"))
        self.assertEqual(self.refusal("chat.create", {}), ("license", ENDED))
        self.assertEqual(self.call("remote.set", {"on": True}), {"ok": False, "code": "ended", "reason": ENDED})
        self.set_plan(ent("security", remote=False))
        self.assertEqual(self.refusal("chat.create", {}), ("license", SWITCHED))

    def test_the_paid_plans_work_as_before(self):
        for answer in (SECURITY, ULTIMATE, ent("student", remote=True)):
            self.set_plan(answer)
            sid = self.call("chat.create", {})["sid"]
            item = self.call("chat.append", {"sid": sid, "item": {"t": "user", "text": "hello"}})["item"]
            self.assertEqual(item["text"], "hello")
            self.assertTrue(self.call("remote.set", {"on": True})["ok"])
            self.assertTrue(self.call("remote.set", {"on": False})["ok"])

    def test_a_plan_that_was_given_up_keeps_what_is_there_and_takes_nothing_new(self):
        sid = self.call("chat.create", {})["sid"]
        self.call("chat.append", {"sid": sid, "item": {"t": "user", "text": "before"}})
        self.set_plan(FREE)
        self.assertEqual(self.refusal("chat.append", {"sid": sid, "item": {"t": "user", "text": "after"}}),
                         ("license", PAID))
        self.assertEqual([i["text"] for i in self.call("chat.read", {"sid": sid})["items"]], ["before"])
        self.assertEqual(len(self.call("chat.list")["sessions"]), 1)

    def test_the_gate_is_asked_before_the_store_is_touched(self):
        src = Path(dmod.__file__).read_text(encoding="utf-8")
        for op in ("op_chat_create", "op_chat_append"):
            body = src.split(f"    def {op}(self, args, ctx):", 1)[1].split("\n    def ", 1)[0]
            self.assertIn("self._chat_included()", body, op)
            self.assertLess(body.index("self._chat_included()"), body.index("self._chat_store(ctx)"), op)
        gate = src.split("    def _chat_included(self):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn("self._chat_refusal()", gate)
        gate = src.split("    def _chat_refusal(self):", 1)[1].split("\n    def ", 1)[0]
        self.assertIn("self.remote.remote_included()", gate)             # the one function of the library
        self.assertEqual(dmod.MSG_CHAT_NOT_INCLUDED, (PAID, SWITCHED, ENDED))
        # chat.state: asked before anything is written; chat.answer: before the answer is posted
        body = src.split("    def op_chat_state(self, args, ctx):", 1)[1].split("\n    def ", 1)[0]
        self.assertLess(body.index("self._chat_included()"), body.index("store.set_state("))
        body = src.split("    def op_chat_answer(self, args, ctx):", 1)[1].split("\n    def ", 1)[0]
        self.assertLess(body.index("self._chat_refusal()"), body.index("store.post_answer("))

    # -- a plan that is lost while remote control is on (the saved setting must not stay on) -- #

    def lose_plan_while_on(self, answer):
        self.set_plan(SECURITY)
        self.assertTrue(self.call("remote.set", {"on": True})["ok"])
        self.assertIs(self.saved()["on"], True)
        self.set_plan(answer)

    def test_a_lost_plan_is_saved_as_off_by_the_status(self):
        for answer, code, sentence in ((FREE, "license", LICENSE), (ent("security", remote=False), "license", LICENSE),
                                       (ent("security", status="expired"), "ended", ENDED)):
            self.lose_plan_while_on(answer)
            starts = self.systemctl().count(users.START)
            self.assertEqual(self.call("remote.status"),
                             {"on": False, "online": False, "account": False, "code": code, "reason": sentence})
            saved = self.saved()
            self.assertEqual((saved["on"], saved["owner"]), (False, ALICE), answer)
            # the plan is bought again: nothing starts by itself, at the next login either
            self.set_plan(SECURITY)
            self.assertEqual(self.call("remote.status")["code"], "off")
            self.patch(remote, "is_root", lambda: False)
            self.patch(remote, "_service_call", lambda op, args: self.call(op, args))
            self.assertEqual(page.run_link(threading.Event()), 0)
            self.assertEqual(self.systemctl().count(users.START), starts, answer)
            self.assertIs(self.saved()["on"], False)

    def test_a_refused_conversation_request_also_saves_it_as_off(self):
        for op, args in (("chat.create", {}), ("chat.state", {"sid": "0123456789abcdef", "state": "idle"}),
                         ("chat.answer", {"sid": "0123456789abcdef", "ask": "deadbeef", "allow": True})):
            self.lose_plan_while_on(FREE)
            self.assertEqual(self.refusal(op, args), ("license", PAID), op)
            self.assertIs(self.saved()["on"], False, op)

    def test_a_license_that_cannot_be_read_leaves_the_setting_alone(self):
        self.lose_plan_while_on(SECURITY)
        self.patch(hub, "entitlements", mock.Mock(side_effect=OSError("the state cannot be read")))
        st = self.call("remote.status")
        self.assertEqual((st["on"], st["code"]), (True, "license"))
        self.assertIs(self.saved()["on"], True)

    def test_off_still_works_for_everyone(self):
        for answer in (FREE, NO_LICENSE, ent("security", remote=False), ent("security", status="expired")):
            self.lose_plan_while_on(answer)
            self.assertEqual(self.call("remote.set", {"on": False}),
                             {"ok": True, "code": "off", "reason": "Remote control is off."})
            self.assertIs(self.saved()["on"], False)
            self.assertEqual(self.systemctl()[-1], users.STOP)

    # -- chat.state and chat.answer for a plan without the feature -- #

    def kept_conversation(self):
        """A conversation from the time of a paid plan, with one question still waiting."""
        self.set_plan(SECURITY)
        sid = self.call("chat.create", {})["sid"]
        self.call("chat.append", {"sid": sid, "item": {"t": "user", "text": "scan it"}})
        self.call("chat.append", {"sid": sid, "item": {"t": "ask", "ask": "deadbeef", "name": "nmap",
                                                       "args": "{}", "why": "A scan."}})
        self.call("chat.state", {"sid": sid, "state": "waiting"})
        return sid

    def files(self):
        return {str(p): p.read_bytes() for p in Path(self.d("chat")).rglob("*") if p.is_file()}

    def test_the_state_of_a_conversation_is_refused_and_nothing_is_written(self):
        sid = self.kept_conversation()
        for answer, sentence in ((FREE, PAID), (NO_LICENSE, PAID), (ent("security", remote=False), SWITCHED),
                                 (ent("security", status="expired"), ENDED)):
            self.set_plan(answer)
            before = self.files()
            for state in ("working", "idle", "waiting"):
                self.assertEqual(self.refusal("chat.state", {"sid": sid, "state": state}), ("license", sentence))
            self.assertEqual(self.refusal("chat.state", {"sid": "0123456789abcdef", "state": "idle"}),
                             ("license", sentence))
            self.assertEqual(self.files(), before, answer)
            self.assertEqual(self.call("chat.read", {"sid": sid})["meta"]["state"], "waiting")
        self.set_plan(SECURITY)                                          # with the plan it works as before
        self.assertEqual(self.call("chat.state", {"sid": sid, "state": "idle"}), {"state": "idle"})

    def test_an_answer_to_a_new_question_is_refused_and_nothing_is_written(self):
        sid = self.kept_conversation()
        for answer, sentence in ((FREE, PAID), (ent("security", remote=False), SWITCHED),
                                 (ent("security", status="expired"), ENDED)):
            self.set_plan(answer)
            before = self.files()
            for args in ({"sid": sid, "ask": "00000000", "allow": True},          # no such question
                         {"sid": sid, "ask": "00000000", "allow": False},
                         {"sid": "0123456789abcdef", "ask": "deadbeef", "allow": True}):   # no such conversation
                self.assertEqual(self.refusal("chat.answer", args), ("license", sentence), args)
            self.assertEqual(self.files(), before, answer)

    def test_a_step_that_is_already_waiting_can_still_be_denied(self):
        for allow in (False, True):
            sid = self.kept_conversation()
            self.set_plan(FREE)
            self.assertEqual(self.call("chat.answer", {"sid": sid, "ask": "deadbeef", "allow": allow}), {"ok": True})
            items = self.call("chat.read", {"sid": sid})["items"]
            self.assertEqual([(i["t"], i.get("allow")) for i in items][-1], ("answer", allow))
            # it has its answer now: a second one is a new request, refused, and nothing is added
            before = self.files()
            self.assertEqual(self.refusal("chat.answer", {"sid": sid, "ask": "deadbeef", "allow": True}),
                             ("license", PAID))
            self.assertEqual(self.files(), before)
            # another person's waiting question is not theirs to answer
            self.as_user(users.BOB)
            self.assertEqual(self.refusal("chat.answer", {"sid": sid, "ask": "deadbeef", "allow": True}),
                             ("license", PAID))
            self.as_user(ALICE)

    def test_with_the_plan_an_answer_works_as_before(self):
        sid = self.kept_conversation()
        self.assertEqual(self.call("chat.answer", {"sid": sid, "ask": "00000000", "allow": True}), {"ok": False})
        self.assertEqual(self.call("chat.answer", {"sid": sid, "ask": "deadbeef", "allow": True}), {"ok": True})
        self.assertEqual(self.call("chat.answer", {"sid": sid, "ask": "deadbeef", "allow": False}), {"ok": False})

    def test_an_answer_that_cannot_be_read_is_a_refusal_with_a_fixed_sentence(self):
        for answer in (None, {}, {"included": "yes"}, {"included": False, "reason": "Traceback in /usr/lib/x.py"}):
            with mock.patch.object(remote, "remote_included", return_value=answer):
                self.assertEqual(self.refusal("chat.create", {}), ("license", PAID), answer)


# --------------------------------------------------------------------------- #
# 3. The conversation page
# --------------------------------------------------------------------------- #

def stub_remote(answer, command=SETTINGS):
    return types.SimpleNamespace(remote_included=lambda: remote_included_real(answer),
                                 paid_plans=remote.paid_plans, plans_command=lambda: command)


class Link:
    def __init__(self):
        self.sets = []

    def status(self):
        return {"on": False, "account": True, "online": False}

    def set_on(self, on):
        self.sets.append(on)
        return {"on": bool(on), "account": True, "online": False}


class PageCase(unittest.TestCase):
    def setUp(self):
        import tempfile
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = chat.ChatStore(Path(self._tmp.name) / "chat")
        self.turns = []
        self.runner = page.ChatRunner(self.store, turn_fn=self.turn, detect_fn=lambda: (None, None))
        self.link = Link()
        self.fetched = []
        self.started = []

    def turn(self, user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
        self.turns.append(user_text)
        return list(history) + [{"role": "assistant", "content": "ok"}]

    def fetch(self):
        self.fetched.append(1)
        return ThePlansOfAnUpgradeScreen.PLANS

    def gate(self, answer, command=SETTINGS, fetch=None, **kw):
        return page.PlanGate(stub_remote(answer, command), fetch=fetch or self.fetch,
                             address=lambda: "https://spectranox.in/plans",
                             start=lambda cmd: self.started.append(cmd), **kw)

    def serve(self, gate):
        httpd, url = page.make_chat_server(self.store, self.runner, port=0, link=self.link, plan=gate)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.token = url.split("token=")[1]
        self.addr = httpd.server_address[:2]

    def ask(self, method, path, body=None):
        conn = http.client.HTTPConnection(*self.addr, timeout=10)
        try:
            conn.request(method, path, body=json.dumps(body) if body is not None else None,
                         headers={"X-Spectranox-Token": self.token, "Content-Type": "application/json"})
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def html(self):
        conn = http.client.HTTPConnection(*self.addr, timeout=10)
        try:
            conn.request("GET", "/", headers={"Cookie": f"{page.SESSION_COOKIE}={self.token}"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            return resp.read().decode("utf-8")
        finally:
            conn.close()

    def plans_ready(self, want=True):
        return users.wait(lambda: any(p["price"] for p in self.ask("GET", "/api/plan")[1]["plans"]) is want)


class ThePageOfAPlanWithoutIt(PageCase):
    def test_the_page_opens_with_the_layout_switched_off_and_the_upgrade_banner(self):
        self.serve(self.gate(FREE))
        html = self.html()
        self.assertIn('<body class="locked">', html)
        self.assertIn("LOCKED=true", html)
        # the chat layout is there: the list, the messages, the composer
        for piece in ('<aside id="side">', '<div id="list"></div>', '<div id="log">', '<div id="bar">'):
            self.assertIn(piece, html)
        # ... and the composer is switched off
        for control in ('<button id="newbtn" disabled>', 'id="in" rows="1"',
                        ' disabled></textarea>', '<button id="send" disabled>', '<div id="dock" class="off">'):
            self.assertIn(control, html)
        # the upgrade banner: the owner's marketing wording and the Upgrade Now button
        self.assertIn("Upgrade to use Spectranox AI", html)
        self.assertIn("Use our exclusive AI models trained to do the job", html)
        self.assertIn('<button class="ub" id="upBtn">Upgrade Now</button>', html)
        self.assertNotIn("__", html.split("<script>", 1)[0])             # no placeholder left on the page body

    def test_a_license_it_was_switched_off_for_gets_no_upgrade_panel(self):
        """Security or Ultimate with remote control switched off by the vendor: the plan has it
        already, so the page says so and shows no plans and no button to upgrade."""
        gate = self.gate(ent("security", remote=False))
        self.assertEqual(gate.info(), {"included": False, "code": "license", "reason": SWITCHED,
                                       "heading": "Switched off for this license", "upgrade": False,
                                       "plans": [], "address": ""})
        plain.assert_plain(page.SWITCHED_OFF_HEADING)
        self.assertEqual(page.SWITCHED_OFF_LINE, remote.MSG_SWITCHED_OFF)
        self.serve(gate)
        html = self.html()
        # the Upgrade Now button is hidden (the plan has it; there is nothing to buy), and the
        # page JS fills the banner with the reason the vendor switched it off.
        self.assertIn('<button class="ub" id="upBtn" hidden>', html)
        self.assertNotIn("__", html.split("<script>", 1)[0])
        script = html.split("<script>", 1)[1]
        self.assertIn("if(d.upgrade===false){", script)
        self.assertIn('up.querySelector(".us").textContent=d.reason', script)
        got = self.ask("GET", "/api/plan")[1]
        self.assertEqual((got["upgrade"], got["plans"], got["address"], got["heading"]),
                         (False, [], "", "Switched off for this license"))
        # the page stays locked, and its hidden button opens nothing and asks the website nothing
        self.assertEqual(self.ask("POST", "/api/sessions", {}),
                         (403, {"ok": False, "error": "license", "message": SWITCHED}))
        self.assertEqual(self.ask("POST", "/api/plan/open", {})[1]["ok"], False)
        time.sleep(0.1)
        self.assertEqual((self.fetched, self.started), ([], []))
        # a plan without it and a license that ended keep the panel with its button
        for answer in (FREE, ent("security", status="expired")):
            info = self.gate(answer).info()
            self.assertIs(info["upgrade"], True, answer)
            self.assertTrue(info["plans"], answer)
        # nothing of the locked page is hidden in its markup; the one hidden part is the line that says
        # where the AI runs, which the page shows by itself once it knows (it is not the upgrade panel)
        body = page._page_html("t", locked=True).split("<script>", 1)[0].split("</style>", 1)[1]
        self.assertNotIn(" hidden", body.replace('<div id="routeBar" hidden>', '<div id="routeBar">'))

    def test_a_page_that_finds_the_plan_gone_asks_for_the_state_so_it_is_saved_as_off(self):
        asked = []
        stub = stub_remote(FREE)
        stub.remote_status = lambda: asked.append(1) or {"on": False}
        gate = page.PlanGate(stub, fetch=self.fetch, address=lambda: "", start=lambda cmd: None, keep=0.0)
        self.assertIs(gate.info()["included"], False)
        self.assertEqual(asked, [1])
        stub.remote_status = mock.Mock(side_effect=OSError("x"))          # a fault there changes nothing
        self.assertIs(gate.info()["included"], False)
        asked.clear()
        paid = stub_remote(SECURITY)
        paid.remote_status = lambda: asked.append(1) or {"on": False}
        self.assertIs(page.PlanGate(paid, fetch=self.fetch).info()["included"], True)
        self.assertEqual(asked, [])                                      # an included plan asks nothing more

    def test_for_a_paid_plan_nothing_changes(self):
        self.serve(self.gate(SECURITY))
        html = self.html()
        self.assertIn('<body class="">', html)
        self.assertIn("LOCKED=false", html)
        self.assertNotIn(" disabled>", html)
        self.assertIn('<div id="dock">', html)                           # the composer is not switched off
        self.assertEqual(self.ask("GET", "/api/plan")[1],
                         {"included": True, "code": "", "reason": "", "heading": "", "plans": [], "address": ""})
        code, made = self.ask("POST", "/api/sessions", {})
        self.assertEqual(code, 200)
        self.assertEqual(self.ask("POST", f"/api/sessions/{made['sid']}/say", {"text": "hello"}), (200, {"ok": True}))
        self.assertTrue(users.wait(lambda: not self.runner.busy(made["sid"])))
        self.assertEqual(self.ask("POST", "/api/link", {"on": True})[1]["on"], True)
        self.assertEqual((self.turns, self.link.sets), (["hello"], [True]))
        # nothing is asked of the website about plans, and the upgrade button starts nothing
        self.assertEqual(self.ask("POST", "/api/plan/open", {})[1]["ok"], False)
        self.assertEqual((self.fetched, self.started), ([], []))

    def test_no_message_no_conversation_and_no_remote_control(self):
        old = self.store.create("from before")
        self.serve(self.gate(FREE))
        refused = (403, {"ok": False, "error": "license", "message": PAID})
        self.assertEqual(self.ask("POST", "/api/sessions", {}), refused)
        self.assertEqual(self.ask("POST", "/api/sessions", {"title": "x"}), refused)
        self.assertEqual(self.ask("POST", f"/api/sessions/{old}/say", {"text": "hello"}), refused)
        self.assertEqual(self.ask("POST", f"/api/sessions/{old}/answer", {"ask": "ab12cd34", "allow": True}), refused)
        self.assertEqual(self.ask("POST", "/api/link", {"on": True}), refused)
        self.assertEqual(self.ask("GET", "/api/sessions"), refused)
        self.assertEqual(self.ask("GET", f"/api/sessions/{old}"), refused)
        self.assertEqual(self.ask("GET", f"/api/sessions/{old}/events"), refused)
        self.assertEqual(self.ask("GET", "/api/link"), refused)
        time.sleep(0.2)
        self.assertEqual([s["sid"] for s in self.store.list_sessions()], [old])     # nothing new
        self.assertEqual(self.store.items(old), [])                                  # nothing stored
        self.assertEqual((self.turns, self.link.sets), ([], []))                     # nothing run, nothing sent
        self.assertFalse(self.runner.any_busy())
        plain.assert_plain(refused[1]["message"], sentence=True)

    def test_a_license_that_ended_says_so_on_the_panel(self):
        self.serve(self.gate(ent("security", status="expired")))
        html = self.html()
        self.assertIn('<body class="locked">', html)
        # not called a paid feature: the plan has it, the license has to be made usable again. The
        # page JS replaces the marketing wording with the real reason for any code but "plan".
        script = html.split("<script>", 1)[1]
        self.assertIn('if(d.code && d.code!=="plan"){', script)
        info = self.ask("GET", "/api/plan")[1]
        self.assertEqual((info["included"], info["code"], info["reason"], info["heading"]),
                         (False, "ended", ENDED, "Your license is not active"))
        plain.assert_plain(page.ENDED_HEADING, where="heading")
        self.assertEqual(self.ask("POST", "/api/sessions", {}), (403, {"ok": False, "error": "license",
                                                                       "message": ENDED}))

    def test_the_plan_names_and_then_their_prices(self):
        release = threading.Event()

        def slow():
            self.fetched.append(1)
            release.wait(10)
            return ThePlansOfAnUpgradeScreen.PLANS
        self.serve(self.gate(FREE, fetch=slow))
        began = time.monotonic()
        code, info = self.ask("GET", "/api/plan")
        self.assertLess(time.monotonic() - began, 2.0)                   # the page never waits for the website
        self.assertEqual(code, 200)
        self.assertEqual((info["included"], info["code"], info["reason"], info["heading"]),
                         (False, "plan", PAID, "A paid feature"))
        self.assertEqual(info["plans"], [{"label": "Security Edition", "price": ""},
                                         {"label": "Ultimate Security Edition", "price": ""}])
        release.set()
        self.assertTrue(self.plans_ready())
        info = self.ask("GET", "/api/plan")[1]
        self.assertEqual(info["plans"], [{"label": "Security Edition", "price": "Rs 499 per month"},
                                         {"label": "Ultimate Security Edition", "price": "Price on request"}])
        self.assertEqual(info["address"], "https://spectranox.in/plans")
        for _ in range(5):
            self.ask("GET", "/api/plan")
        self.assertEqual(len(self.fetched), 1)                           # asked once, not on every look

    def test_without_the_website_the_panel_still_shows(self):
        for answer in (None, {"ok": False, "code": "offline", "plans": []}, RuntimeError("no network")):
            def fetch(a=answer):
                self.fetched.append(1)
                if isinstance(a, Exception):
                    raise a
                return a
            gate = page.PlanGate(stub_remote(FREE), fetch=fetch, address=lambda: "")
            info = gate.info()
            self.assertTrue(users.wait(lambda: not gate._asking))
            info = gate.info()
            self.assertEqual(info["plans"], [{"label": "Security Edition", "price": ""},
                                             {"label": "Ultimate Security Edition", "price": ""}], answer)
            self.assertEqual(info["address"], "")
        # an address that is not a plain https one is not shown
        for site in ("http://spectranox.in/plans", "javascript:alert(1)", "https://x/" + "a" * 300, None):
            gate = page.PlanGate(stub_remote(FREE), fetch=lambda: None, address=lambda s=site: s)
            gate.info()
            self.assertTrue(users.wait(lambda: not gate._asking))
            self.assertEqual(gate.info()["address"], "", site)

    def test_see_plans_and_upgrade_opens_the_license_page_of_settings(self):
        self.serve(self.gate(FREE))
        self.assertEqual(self.ask("POST", "/api/plan/open", {}),
                         (200, {"ok": True, "message": "Settings is opening on the License page."}))
        self.assertEqual(self.started, [SETTINGS])                       # the fixed list, nothing from the request
        self.ask("POST", "/api/plan/open", {"page": "about", "cmd": ["sh", "-c", "id"]})
        self.assertEqual(self.started, [SETTINGS, SETTINGS])
        body = Path(page.__file__).read_text(encoding="utf-8").split("    def open_plans(self)", 1)[1] \
            .split("\n# ----", 1)[0]
        self.assertIn("cmd = self._remote.plans_command()", body)
        self.assertNotIn("shell", body.split('"""', 2)[2])

    def test_settings_that_is_not_there_or_does_not_start_is_said_plainly(self):
        self.serve(self.gate(FREE, command=None))
        want = (200, {"ok": False, "message": "Settings could not be opened. Open Settings from the home screen "
                                              "and choose License."})
        self.assertEqual(self.ask("POST", "/api/plan/open", {}), want)
        details = []
        gate = page.PlanGate(stub_remote(FREE), start=mock.Mock(side_effect=FileNotFoundError(2, "No such file",
                                                                                          SETTINGS[0])))
        with mock.patch.object(page, "_link_detail", lambda code, detail: details.append((code, detail))):
            self.assertIs(gate.open_plans(), False)
        self.assertEqual(details, [("no_start", "Settings could not be started: FileNotFoundError")])
        for text in (page.PLANS_OPENING, page.PLANS_NOT_OPENED):
            plain.assert_plain(text, sentence=True, where=text)

    def test_the_texts_of_the_panel(self):
        self.assertEqual((page.PAID_HEADING, page.PAID_LINE, page.PAID_BUTTON),
                         ("A paid feature", PAID, "See plans and upgrade"))
        self.assertEqual(page.PAID_LINE, remote.MSG_PAID)
        self.assertEqual(page.PAID_PLAN_LABELS, remote.PAID_PLAN_LABELS)
        for text in (page.PAID_HEADING, page.PAID_BUTTON):
            plain.assert_plain(text, where=text)
        plain.assert_plain(page.PAID_LINE, sentence=True)
        script = page._PAGE.split("<script>", 1)[1]
        # a locked page asks for nothing but the plan; an open one keeps its own questions
        self.assertIn("if(LOCKED){loadPlan();setInterval(loadPlan,5000);}", script)
        self.assertIn("else{refresh();loadLink();", script)
        # what the website names is put on the page as text, never as markup
        show = script.split("function showPlan(d){", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("innerHTML", show)
        self.assertIn("textContent=", show)
        self.assertIn("esc(s.title", script)                 # conversation titles are escaped
        self.assertIn("esc(it.text)", script)                # message text is escaped


class TheGateOfThePage(PageCase):
    def test_without_an_answer_the_page_stays_locked(self):
        broken = types.SimpleNamespace(remote_included=mock.Mock(side_effect=OSError("x")),
                                       paid_plans=mock.Mock(side_effect=OSError("x")),
                                       plans_command=mock.Mock(side_effect=OSError("x")))
        junk = types.SimpleNamespace(remote_included=lambda: {"included": "yes"}, paid_plans=lambda f: "x",
                                     plans_command=lambda: None)
        for lib in (None, broken, junk, types.SimpleNamespace()):
            gate = page.PlanGate(lib, fetch=lambda: None, address=lambda: "")
            info = gate.info()
            self.assertEqual((info["included"], info["code"], info["reason"]), (False, "plan", PAID), lib)
            self.assertEqual([p["label"] for p in info["plans"]], list(page.PAID_PLAN_LABELS), lib)
            self.assertIs(gate.included(), False)
            self.assertIs(gate.open_plans(), False)

    def test_the_plan_is_asked_again_after_a_few_seconds(self):
        now = [100.0]
        answer = [FREE]
        lib = types.SimpleNamespace(remote_included=lambda: remote_included_real(answer[0]),
                                    paid_plans=remote.paid_plans, plans_command=lambda: None)
        gate = page.PlanGate(lib, fetch=lambda: None, address=lambda: "", clock=lambda: now[0])
        self.assertIs(gate.included(), False)
        answer[0] = SECURITY                                             # the person bought a plan
        now[0] += page.PLAN_KEEP - 0.1
        self.assertIs(gate.included(), False)
        now[0] += 0.2
        self.assertIs(gate.included(), True)
        answer[0] = FREE
        now[0] += page.PLAN_KEEP
        self.assertIs(gate.included(), False)                            # ... and it is locked again when it ends
        self.assertLessEqual(page.PLAN_KEEP, 10)

    def test_a_server_without_a_gate_is_the_one_of_the_tests_only(self):
        """The program itself always hands the gate in; and for an ordinary user the root
        service refuses whatever a page lets through."""
        made = {}

        class Httpd:
            def serve_forever(self):
                return None

        def make(store, runner, **kw):
            made.update(kw)
            return Httpd(), "http://127.0.0.1:1/?token=x"
        lib = stub_remote(FREE)
        with mock.patch.object(page, "build_page_parts", return_value=(self.store, self.runner, None, lib, False)), \
                mock.patch.object(page, "make_chat_server", make), mock.patch("builtins.print"):
            self.assertEqual(page.main([]), 0)
        self.assertIsInstance(made["plan"], page.PlanGate)
        self.assertIs(made["plan"]._remote, lib)
        self.assertIs(made["plan"].included(), False)

    def test_the_library_could_not_be_loaded_the_page_is_locked(self):
        made = {}

        class Httpd:
            def serve_forever(self):
                return None

        def make(store, runner, **kw):
            made.update(kw)
            return Httpd(), "http://127.0.0.1:1/?token=x"
        with mock.patch.object(page, "build_page_parts", return_value=(self.store, self.runner, None, None, False)), \
                mock.patch.object(page, "make_chat_server", make), mock.patch("builtins.print"):
            page.main([])
        with mock.patch.object(page, "_load", side_effect=ImportError("x")):
            self.assertIs(made["plan"].included(), False)


class ThePageOfAUserAndTheService(users.Case):
    """An ordinary user's page on a Free license, against the real service: the page is locked,
    and the service refuses even a page that would let a request through."""

    def parts(self):
        stub = types.SimpleNamespace(
            is_root=lambda: False, remote_is_on=lambda: False, link_owner=lambda: 0,
            remote_status=lambda: remote.remote_status(call=lambda op, args: self.call(op, args)),
            remote_set_on=lambda on: remote.remote_set_on(on, call=lambda op, args: self.call(op, args)),
            remote_included=remote.remote_included, paid_plans=remote.paid_plans, plans_command=lambda: None,
            build_link=mock.Mock(side_effect=AssertionError("a user's page never builds the link")))
        self.patch(remote, "is_root", lambda: False)
        store, runner, link, _remote, _carries = page.build_page_parts(
            remote=stub, call=lambda op, args: self.call(op, args))
        runner._turn_fn = lambda **kw: self.fail("a step was run")
        return stub, store, runner, link

    def serve(self, store, runner, link, plan):
        httpd, url = page.make_chat_server(store, runner, port=0, link=link, plan=plan)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        token = url.split("token=")[1]

        def ask(method, path, body=None):
            conn = http.client.HTTPConnection(*httpd.server_address[:2], timeout=10)
            try:
                conn.request(method, path, body=json.dumps(body) if body is not None else None,
                             headers={"X-Spectranox-Token": token, "Content-Type": "application/json"})
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()
        return ask

    def test_the_locked_page_of_a_free_user(self):
        self.license = {k: v for k, v in FREE.items() if k != "features"}
        stub, store, runner, link = self.parts()
        ask = self.serve(store, runner, link, page.PlanGate(stub, fetch=lambda: None, address=lambda: ""))
        self.assertEqual(ask("GET", "/api/plan")[1]["included"], False)
        self.assertEqual(ask("POST", "/api/sessions", {})[0], 403)
        self.assertEqual(ask("POST", "/api/link", {"on": True})[0], 403)
        self.assertEqual(self.systemctl(), [])
        self.assertFalse((self.folder(ALICE) / "sessions").exists())

    def test_the_locked_page_of_a_user_whose_plan_was_lost_while_it_was_on(self):
        """The page shows remote control off; opening it makes that true: the root service
        saves the setting as off, so it is not left on behind a switched-off checkbox."""
        self.assertTrue(self.call("remote.set", {"on": True})["ok"])
        self.assertIs(self.saved()["on"], True)
        self.license = {k: v for k, v in FREE.items() if k != "features"}
        stub, store, runner, link = self.parts()
        ask = self.serve(store, runner, link, page.PlanGate(stub, fetch=lambda: None, address=lambda: ""))
        self.assertEqual(ask("GET", "/api/plan")[1]["included"], False)
        self.assertIs(self.saved()["on"], False)
        self.assertIs(self.call("remote.status")["on"], False)

    def test_the_service_refuses_what_a_page_without_the_gate_lets_through(self):
        self.license = {k: v for k, v in FREE.items() if k != "features"}
        _stub, store, runner, link = self.parts()
        ask = self.serve(store, runner, link, None)
        code, got = ask("POST", "/api/sessions", {})
        self.assertEqual(code, 503)
        plain.assert_plain(got["message"], sentence=True)
        got = ask("POST", "/api/link", {"on": True})[1]
        self.assertEqual((got["on"], got["why"], got["reason"]), (False, "license", LICENSE))
        self.assertEqual(self.systemctl(), [])
        self.assertFalse((self.folder(ALICE) / "sessions").exists())


# --------------------------------------------------------------------------- #
# 4. The terminal command
# --------------------------------------------------------------------------- #

_CLI = None


def cli_module():
    global _CLI
    if _CLI is None:
        spec = importlib.util.spec_from_file_location("spectranox_cli_paid_test", os.path.join(HERE, "spectranox-cli.py"))
        _CLI = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(_CLI)
    return _CLI


class TheTerminalCommand(unittest.TestCase):
    def run_cmd(self, sub, lib):
        cli = cli_module()
        said = []
        with mock.patch.object(cli, "_load_sibling", return_value=lib), \
                mock.patch.object(cli, "log_err", lambda tag, msg: said.append(("err", msg))), \
                mock.patch.object(cli, "log_info", lambda tag, msg: said.append(("info", msg))), \
                mock.patch.object(cli, "log_ok", lambda tag, msg: said.append(("ok", msg))):
            code = cli.handle_remote_command(types.SimpleNamespace(remote_cmd=sub))
        for _kind, msg in said:
            plain.assert_plain(msg, where=msg)
        return code, said

    def lib(self, set_answer=None, status=None):
        return types.SimpleNamespace(
            MSG_SEE_PLANS=remote.MSG_SEE_PLANS, MSG_NOT_IN_PLAN=remote.MSG_NOT_IN_PLAN,
            remote_set_on=lambda on: set_answer, remote_status=lambda: status, remote_is_on=lambda: False)

    def test_on_for_a_plan_without_it(self):
        code, said = self.run_cmd("on", self.lib({"ok": False, "code": "license", "reason": LICENSE}))
        self.assertEqual(code, 1)                                        # a refusal, as the command gives it
        self.assertEqual(said, [("err", LICENSE),
                                ("info", "To see the plans, type: spectranox-settings --page plans")])

    def test_status_for_a_plan_without_it(self):
        code, said = self.run_cmd("status", self.lib(status={"on": False, "online": False, "account": False,
                                                             "code": "license", "reason": LICENSE}))
        self.assertEqual(code, 0)
        self.assertEqual(said, [("info", "Remote control is not part of this plan."),
                                ("info", "To see the plans, type: spectranox-settings --page plans")])

    def switched_off_lib(self, **kw):
        lib = self.lib({"ok": False, "code": "license", "reason": LICENSE},
                       {"on": False, "online": False, "account": False, "code": "license", "reason": LICENSE})
        lib.MSG_SWITCHED_OFF = remote.MSG_SWITCHED_OFF
        lib.remote_included = lambda: remote_included_real(ent("security", remote=False))
        for key, value in kw.items():
            setattr(lib, key, value)
        return lib

    def test_a_license_it_was_switched_off_for_is_told_so_with_no_hint_to_upgrade(self):
        code, said = self.run_cmd("status", self.switched_off_lib())
        self.assertEqual((code, said), (0, [("info", SWITCHED)]))
        code, said = self.run_cmd("on", self.switched_off_lib())
        self.assertEqual((code, said), (1, [("err", SWITCHED)]))
        for edition in ("security", "enterprise"):
            lib = self.switched_off_lib(remote_included=lambda e=edition: remote_included_real(ent(e, remote=False)))
            for sub in ("status", "on"):
                text = " ".join(msg for _kind, msg in self.run_cmd(sub, lib)[1])
                for word in ("plan", "upgrade", "Edition", "spectranox-settings"):
                    self.assertNotIn(word, text, (edition, sub))
        # "off" is as it always was
        lib = self.switched_off_lib(remote_set_on=lambda on: {"ok": True, "code": "off", "reason": "Remote control is off."})
        self.assertEqual(self.run_cmd("off", lib), (0, [("ok", "Remote control is off.")]))
        cli = cli_module()
        self.assertEqual(cli._REMOTE_SWITCHED_OFF, remote.MSG_SWITCHED_OFF)
        del lib.MSG_SWITCHED_OFF                                         # an older library: the command's own
        self.assertEqual(self.run_cmd("status", lib)[1], [("info", SWITCHED)])

    def test_the_hint_to_upgrade_is_only_for_a_plan_without_it(self):
        want = [("info", "Remote control is not part of this plan."),
                ("info", "To see the plans, type: spectranox-settings --page plans")]
        for answer in (FREE, NO_LICENSE, ent("student", remote=False)):
            lib = self.switched_off_lib(remote_included=lambda a=answer: remote_included_real(a))
            self.assertEqual(self.run_cmd("status", lib), (0, want), answer)
            self.assertEqual(self.run_cmd("on", lib), (1, [("err", LICENSE), want[1]]), answer)
        # the decision cannot be asked or read: worded as for a plan, never a fault on screen
        for broken in (mock.Mock(side_effect=OSError("x")), lambda: None, lambda: {"code": 7}):
            lib = self.switched_off_lib(remote_included=broken)
            self.assertEqual(self.run_cmd("status", lib), (0, want))

    def test_with_the_real_library_on_a_license_it_was_switched_off_for(self):
        import tempfile
        off = ent("security", remote=False)
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "chat" / "link.json"
            with mock.patch.object(remote, "LINK_STATE", state), \
                    mock.patch.object(remote, "SYSTEM_STATE", Path(tmp) / "run" / "remote-link.json"), \
                    mock.patch.object(remote, "public_state_path", lambda: None), \
                    mock.patch.object(remote, "is_root", lambda: True), \
                    mock.patch.object(remote, "account_linked", lambda: True), \
                    mock.patch.object(remote, "_detail", lambda *a, **k: None), \
                    mock.patch.object(remote, "_start_link_program", side_effect=AssertionError("started")), \
                    mock.patch.object(remote, "remote_included", lambda entitlements=None: remote_included_real(off)):
                self.assertEqual(self.run_cmd("status", remote), (0, [("info", SWITCHED)]))
                self.assertEqual(self.run_cmd("on", remote), (1, [("err", SWITCHED)]))
                self.assertFalse(state.exists())

    def test_a_license_that_ended_gets_its_own_sentence(self):
        code, said = self.run_cmd("on", self.lib({"ok": False, "code": "ended", "reason": ENDED}))
        self.assertEqual((code, said), (1, [("err", ENDED)]))
        code, said = self.run_cmd("status", self.lib(status={"on": False, "online": False, "code": "ended",
                                                             "reason": ENDED}))
        self.assertEqual((code, said), (0, [("info", ENDED)]))

    def test_a_paid_plan_and_other_refusals_get_no_line_about_plans(self):
        code, said = self.run_cmd("on", self.lib({"ok": True, "code": "connecting",
                                                  "reason": "Remote control is on. It is connecting."}))
        self.assertEqual((code, said), (0, [("ok", "Remote control is on. It is connecting.")]))
        code, said = self.run_cmd("on", self.lib({"ok": False, "code": "account",
                                                  "reason": "You are not signed in to an account."}))
        self.assertEqual((code, said), (1, [("err", "You are not signed in to an account.")]))
        code, said = self.run_cmd("status", self.lib(status={"on": False, "online": False, "code": "off",
                                                             "reason": "Remote control is off."}))
        self.assertEqual((code, said), (0, [("info", "Remote control is off.")]))
        code, said = self.run_cmd("off", self.lib({"ok": True, "code": "off", "reason": "Remote control is off."}))
        self.assertEqual((code, said), (0, [("ok", "Remote control is off.")]))

    def test_an_older_library_without_the_two_sentences(self):
        cli = cli_module()
        self.assertEqual((cli._REMOTE_NOT_IN_PLAN, cli._REMOTE_SEE_PLANS),
                         (remote.MSG_NOT_IN_PLAN, remote.MSG_SEE_PLANS))
        lib = types.SimpleNamespace(remote_set_on=lambda on: {"ok": False, "code": "license", "reason": LICENSE},
                                    remote_status=lambda: {"on": False, "code": "license", "reason": LICENSE})
        self.assertEqual(self.run_cmd("on", lib)[1][1], ("info", remote.MSG_SEE_PLANS))
        self.assertEqual(self.run_cmd("status", lib)[1][0], ("info", remote.MSG_NOT_IN_PLAN))

    def test_with_the_real_library_on_a_free_license(self):
        """Root at the terminal: the library itself refuses, keeps nothing and starts nothing."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "chat" / "link.json"
            with mock.patch.object(remote, "LINK_STATE", state), \
                    mock.patch.object(remote, "SYSTEM_STATE", Path(tmp) / "run" / "remote-link.json"), \
                    mock.patch.object(remote, "public_state_path", lambda: None), \
                    mock.patch.object(remote, "is_root", lambda: True), \
                    mock.patch.object(remote, "account_linked", lambda: True), \
                    mock.patch.object(remote, "_detail", lambda *a, **k: None), \
                    mock.patch.object(remote, "_start_link_program", side_effect=AssertionError("started")), \
                    mock.patch.object(remote, "remote_included", lambda entitlements=None: remote_included_real(FREE)):
                code, said = self.run_cmd("on", remote)
                self.assertEqual((code, said), (1, [("err", LICENSE), ("info", remote.MSG_SEE_PLANS)]))
                code, said = self.run_cmd("status", remote)
                self.assertEqual((code, said), (0, [("info", remote.MSG_NOT_IN_PLAN), ("info", remote.MSG_SEE_PLANS)]))
                self.assertFalse(state.exists())

    def test_the_help_line_names_the_plans(self):
        src = Path(HERE, "spectranox-cli.py").read_text(encoding="utf-8")
        self.assertIn('rsub.add_parser("on", help="Let the website control this computer\'s AI '
                      '(comes with Security Edition and Ultimate Security Edition)")', src)


# --------------------------------------------------------------------------- #
# 5. The launcher of the home screen is as it was
# --------------------------------------------------------------------------- #

class TheLauncher(unittest.TestCase):
    def test_it_still_opens_the_page_which_shows_the_panel(self):
        root = Path(HERE) / ".." / "live-build"
        found = [p for p in root.rglob("*.desktop") if "spectranox-chat" in p.read_text(encoding="utf-8", errors="replace")]
        if not found:
            self.skipTest("the launcher file is not in this tree")
        self.assertTrue(any("spectranox-chat --open" in p.read_text(encoding="utf-8", errors="replace") for p in found))


if __name__ == "__main__":
    unittest.main()
