"""Tests for remote control as a working part of the OS: the link with no window
("spectranox-chat --link"), the state file other programs read, the small interface for
Settings / the top bar / the terminal, the login entry, and the calm waiting when the website
is not there. No network, no model, no real program is started: a database stand-in is used.

    python3 -m unittest test_remote_link_state
"""
import importlib.util
import json
import os
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, filename=None):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, filename or name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


chat = _load("spectranox_chat")
remote = _load("spectranox_remote")
page = _load("spectranox_chat_page", "spectranox-chat.py")
plain = _load("plain_text_checks")

MACHINE = "b" * 24


class FakeDb:
    """An in-memory stand-in for the account database. `down` makes every call fail the way a
    website that is not there does; the calls are counted."""

    def __init__(self):
        self.tree = {}
        self.lock = threading.RLock()
        self.down = False
        self.calls = 0
        self.streams = 0
        self.stream_ends_at_once = False

    def _hit(self):
        self.calls += 1
        if self.down:
            raise OSError("no answer")

    def _set(self, path, value):
        parts = [p for p in path.strip("/").split("/") if p]
        node = self.tree
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = value

    def _get(self, path):
        node = self.tree
        for p in [p for p in path.strip("/").split("/") if p]:
            if not isinstance(node, dict) or p not in node:
                return None
            node = node[p]
        return node

    def put(self, path, value):
        with self.lock:
            self._hit()
            self._set(path, value)

    def patch(self, path, value):
        with self.lock:
            self._hit()
            cur = self._get(path)
            if isinstance(cur, dict) and isinstance(value, dict):
                cur.update(value)
            else:
                self._set(path, value)

    def get(self, path):
        with self.lock:
            self._hit()
            v = self._get(path)
            return dict(v) if isinstance(v, dict) else v

    def stream(self, path, on_item, stop, idle_timeout=90.0):
        self.streams += 1
        if self.stream_ends_at_once:
            return
        seen = set()
        while not stop.is_set():
            with self.lock:
                node = self._get(path)
                items = sorted(node.items()) if isinstance(node, dict) else []
            for cid, msg in items:
                if cid not in seen:
                    seen.add(cid)
                    on_item(cid, msg)
            stop.wait(0.03)


class StubRunner:
    def __init__(self, store):
        self.store = store
        self.calls = []
        self.is_busy = False

    def say(self, sid, text, origin="device"):
        self.calls.append(("say", sid, text, origin))
        return {"ok": True}

    def answer(self, sid, ask, allow, origin="device"):
        self.calls.append(("answer", sid, ask, allow, origin))
        return {"ok": True}

    def stop(self, sid):
        self.calls.append(("stop", sid))
        return {"ok": True}

    def busy(self, sid):
        return self.is_busy

    def any_busy(self):
        return self.is_busy


def _wait(fn, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.02)
    return False


def _cid():
    return f"{int(time.time() * 1000):013d}-{os.urandom(4).hex()}"


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._saved = {"LINK_STATE": remote.LINK_STATE, "LOCK_POLL": remote.LOCK_POLL,
                       "SYSTEM_STATE": remote.SYSTEM_STATE,
                       "XDG": os.environ.get("XDG_RUNTIME_DIR"), "mods": {}}
        remote.LINK_STATE = self.tmp / "chat" / "link.json"
        # the file for every user (/run/spectranox/remote-link.json on a real system)
        remote.SYSTEM_STATE = self.tmp / "sysrun" / "remote-link.json"
        remote.LOCK_POLL = 0.05
        os.environ["XDG_RUNTIME_DIR"] = str(self.tmp / "run")
        (self.tmp / "run").mkdir()
        self.state_file = self.tmp / "run" / "spectranox" / "remote-link.json"
        # stand-ins for the machine's own modules
        self.features = {}
        self.details = []
        control = types.ModuleType("spectranox_control")
        # a Security license: remote control is for the paid plans
        self.license = {"licensed": True, "status": "active", "edition": "security",
                        "edition_label": "Security Edition", "edition_rank": 2}
        control.entitlements = lambda: dict(self.license, features=dict(self.features))
        control.endpoints = lambda state=None: {}
        guard = types.ModuleType("spectranox_guard")
        guard.detail_log = lambda part, code, detail="", origin="": self.details.append((part, code, detail)) or True
        # the laptop holds the proof of its license and is registered to an account
        self.account = {"token": "c" * 64, "state": {"registered": True}}
        account = types.ModuleType("spectranox_account")
        account.stored_token = lambda: self.account["token"]
        account.local_state = lambda: dict(self.account["state"])
        for name, mod in (("spectranox_control", control), ("spectranox_guard", guard),
                          ("spectranox_account", account)):
            self._saved["mods"][name] = sys.modules.get(name)
            sys.modules[name] = mod
        self.store = chat.ChatStore(self.tmp / "chat")
        self.db = FakeDb()
        self.links = []
        self.token_calls = 0
        self.token = {"ok": True, "uid": "u1", "id_token": "tok", "db": "http://db", "expires": 3600}

    def tearDown(self):
        for link in self.links:
            link.close()
        remote.LINK_STATE = self._saved["LINK_STATE"]
        remote.SYSTEM_STATE = self._saved["SYSTEM_STATE"]
        remote.LOCK_POLL = self._saved["LOCK_POLL"]
        if self._saved["XDG"] is None:
            os.environ.pop("XDG_RUNTIME_DIR", None)
        else:
            os.environ["XDG_RUNTIME_DIR"] = self._saved["XDG"]
        for name, mod in self._saved["mods"].items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
        self._tmp.cleanup()

    def _token(self):
        self.token_calls += 1
        return self.token

    def link(self, runner=None, enabled=None, detail=None):
        link = remote.RemoteLink(self.store, runner or StubRunner(self.store), token_getter=self._token,
                                 ids=lambda: ("a" * 32, MACHINE, "Lab laptop"),
                                 client_factory=lambda url, gt: self.db,
                                 enabled_check=enabled, detail=detail)
        self.links.append(link)
        return link

    def state(self):
        return json.loads(self.state_file.read_text(encoding="utf-8"))


# --------------------------------------------------------------------------- #
# The state file for other programs
# --------------------------------------------------------------------------- #

class StateFile(Base):
    def test_path_is_in_the_session_folder(self):
        self.assertEqual(remote.public_state_path(), self.state_file)

    def test_shape_and_mode(self):
        self.assertTrue(remote.write_public_state(True, True))
        d = self.state()
        self.assertEqual(sorted(d), ["on", "online", "updated"])
        self.assertIs(d["on"], True)
        self.assertIs(d["online"], True)
        self.assertLessEqual(abs(d["updated"] - int(time.time())), 5)
        self.assertEqual(stat.S_IMODE(os.stat(self.state_file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.state_file.parent).st_mode), 0o700)

    def test_off_is_never_online(self):
        remote.write_public_state(False, True)
        self.assertEqual((self.state()["on"], self.state()["online"]), (False, False))

    def test_missing_or_broken_is_off(self):
        self.assertEqual(remote.read_public_state(), {"on": False, "online": False, "updated": 0})
        self.state_file.parent.mkdir(parents=True)
        self.state_file.write_text("{not json", encoding="utf-8")
        self.assertEqual(remote.read_public_state(), {"on": False, "online": False, "updated": 0})
        self.state_file.write_text('{"on": "yes", "online": 1, "updated": "x"}', encoding="utf-8")
        self.assertEqual(remote.read_public_state(), {"on": False, "online": False, "updated": 0})

    def test_clear_takes_it_away(self):
        remote.write_public_state(True, False)
        remote.clear_public_state()
        self.assertFalse(self.state_file.exists())
        remote.clear_public_state()                      # twice is fine

    def test_link_writes_on_and_online(self):
        link = self.link()
        self.assertFalse(self.state_file.exists())       # off: nothing written
        link.set_on(True)
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["online"] is True))
        self.assertIs(self.state()["on"], True)

    def test_online_change_is_written(self):
        link = self.link()
        link.set_on(True)
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["online"] is True))
        self.db.down = True                               # the website stops answering
        self.store.create()                               # something to send, so the link notices
        self.assertTrue(_wait(lambda: self.state()["online"] is False))
        self.assertIs(self.state()["on"], True)

    def test_turning_off_writes_off(self):
        link = self.link()
        link.set_on(True)
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["online"] is True))
        link.set_on(False)
        self.assertEqual((self.state()["on"], self.state()["online"]), (False, False))

    def test_file_is_gone_when_the_program_ends(self):
        link = self.link()
        link.set_on(True)
        self.assertTrue(_wait(self.state_file.exists))
        link.close()
        self.assertFalse(self.state_file.exists())

    def test_a_program_that_does_not_carry_the_link_writes_nothing(self):
        link = self.link()
        link._online = True                               # not started: not the carrier
        self.assertFalse(self.state_file.exists())
        link.close()
        self.assertFalse(self.state_file.exists())


# --------------------------------------------------------------------------- #
# One program carries the link
# --------------------------------------------------------------------------- #

class OneCarrier(Base):
    def test_second_program_waits_and_a_message_runs_once(self):
        r1, r2 = StubRunner(self.store), StubRunner(self.store)
        a, b = self.link(r1), self.link(r2)
        sid = self.store.create()
        a.set_on(True)
        b.start()
        self.assertTrue(a.carrying())
        self.assertFalse(b.carrying())
        self.assertTrue(b.active())
        self.db.put(f"spectranox/remote/u1/inbox/{MACHINE}/{_cid()}",
                    {"k": "say", "ts": int(time.time()), "sid": sid, "text": "once"})
        self.assertTrue(_wait(lambda: r1.calls))
        time.sleep(0.3)
        self.assertEqual(len([c for c in r1.calls + r2.calls if c[0] == "say"]), 1)

    def test_waiting_program_carries_on_when_the_first_stops(self):
        a, b = self.link(), self.link()
        a.set_on(True)
        b.start()
        a.stop()
        self.assertTrue(_wait(b.carrying))
        self.assertFalse(a.carrying())

    def test_status_of_the_waiting_program_shows_the_carrier(self):
        a, b = self.link(), self.link()
        a.set_on(True)
        b.start()
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["online"] is True))
        st = b.status()
        self.assertEqual((st["on"], st["online"]), (True, True))
        # a state file nobody refreshed for a long time is not "connected"
        d = self.state()
        d["updated"] = int(time.time()) - remote.ONLINE_WINDOW - 60
        self.state_file.write_text(json.dumps(d), encoding="utf-8")
        self.assertIs(b.status()["online"], False)

    def test_page_asks_for_the_link_and_headless_hands_it_over(self):
        headless, page_link = self.link(), self.link()
        remote.update_saved_state({"on": True})
        stop = threading.Event()
        ended = []
        t = threading.Thread(target=lambda: ended.append(remote.run_headless(headless, stop, poll=0.05)))
        t.start()
        self.assertTrue(_wait(headless.carrying))
        self.assertFalse(headless.turn_wanted())
        page_link.wants_turn = True
        page_link.start()
        t.join(4)
        self.assertEqual(ended, ["turn"])
        self.assertTrue(_wait(page_link.carrying))
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["on"] is True))
        self.assertFalse((self.tmp / "chat" / "link.turn").exists())   # the request is used up

    def test_no_hand_over_in_the_middle_of_a_step(self):
        runner = StubRunner(self.store)
        runner.is_busy = True
        headless, page_link = self.link(runner), self.link()
        remote.update_saved_state({"on": True})
        stop = threading.Event()
        ended = []
        t = threading.Thread(target=lambda: ended.append(
            remote.run_headless(headless, stop, poll=0.05, busy=runner.any_busy)))
        t.start()
        self.assertTrue(_wait(headless.carrying))
        page_link.start(take_over=True)
        time.sleep(0.4)
        self.assertEqual(ended, [])                       # still carrying: a step is running
        self.assertTrue(headless.carrying())
        runner.is_busy = False
        t.join(4)
        self.assertEqual(ended, ["turn"])

    def test_plain_start_does_not_ask_for_the_link(self):
        a, b = self.link(), self.link()
        a.set_on(True)
        b.start()
        time.sleep(0.2)
        self.assertFalse(a.turn_wanted())

    def test_an_old_request_does_not_count(self):
        a = self.link()
        (self.tmp / "chat").mkdir(parents=True, exist_ok=True)
        turn = self.tmp / "chat" / "link.turn"
        turn.write_text(json.dumps({"by": "someone", "ts": int(time.time())}), encoding="utf-8")
        self.assertTrue(a.turn_wanted())
        turn.write_text(json.dumps({"by": "someone", "ts": int(time.time()) - 600}), encoding="utf-8")
        self.assertFalse(a.turn_wanted())
        turn.write_text(json.dumps({"by": a._me, "ts": int(time.time())}), encoding="utf-8")
        self.assertFalse(a.turn_wanted())                 # its own request


# --------------------------------------------------------------------------- #
# The link with no window
# --------------------------------------------------------------------------- #

class Headless(Base):
    def test_off_means_nothing_is_started_or_sent(self):
        link = self.link()
        self.assertEqual(remote.run_headless(link, threading.Event(), poll=0.05), "off")
        self.assertEqual(self.token_calls, 0)
        self.assertEqual(self.db.calls, 0)
        self.assertFalse(link.active())
        self.assertFalse(self.state_file.exists())

    def test_license_without_remote_control_starts_nothing(self):
        remote.update_saved_state({"on": True})           # turned on earlier, license changed since
        link = self.link(enabled=lambda: False)
        self.assertEqual(remote.run_headless(link, threading.Event(), poll=0.05), "license")
        self.assertEqual(self.token_calls, 0)
        self.assertEqual(self.db.calls, 0)

    def test_license_taken_away_while_running_ends_it(self):
        remote.update_saved_state({"on": True})
        allowed = [True]
        link = self.link(enabled=lambda: allowed[0])
        ended = []
        t = threading.Thread(target=lambda: ended.append(
            remote.run_headless(link, threading.Event(), poll=0.05, check_every=0.1)))
        t.start()
        self.assertTrue(_wait(link.carrying))
        allowed[0] = False
        t.join(4)
        self.assertEqual(ended, ["license"])
        self.assertFalse(link.carrying())

    def test_carries_the_link_and_ends_when_turned_off(self):
        remote.update_saved_state({"on": True})
        runner = StubRunner(self.store)
        link = self.link(runner)
        sid = self.store.create()
        stop = threading.Event()
        ended = []
        t = threading.Thread(target=lambda: ended.append(remote.run_headless(link, stop, poll=0.05)))
        t.start()
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["online"] is True))
        self.db.put(f"spectranox/remote/u1/inbox/{MACHINE}/{_cid()}",
                    {"k": "say", "ts": int(time.time()), "sid": sid, "text": "hello"})
        self.assertTrue(_wait(lambda: runner.calls))
        self.assertEqual(runner.calls[0][3], "remote")    # recorded as a message from the website
        answer = remote.remote_set_on(False)              # Settings turns it off
        self.assertEqual((answer["ok"], answer["code"]), (True, "off"))
        t.join(4)
        self.assertEqual(ended, ["off"])
        self.assertIs(self.db.tree["spectranox"]["remote"]["u1"]["devices"][MACHINE]["on"], False)
        self.assertFalse(self.state_file.exists())
        self.assertFalse(link.carrying())

    def test_stop_ends_it_and_takes_the_state_file_away(self):
        remote.update_saved_state({"on": True})
        link = self.link()
        stop = threading.Event()
        ended = []
        t = threading.Thread(target=lambda: ended.append(remote.run_headless(link, stop, poll=0.05)))
        t.start()
        self.assertTrue(_wait(self.state_file.exists))
        stop.set()
        t.join(4)
        self.assertEqual(ended, ["stopped"])
        self.assertFalse(self.state_file.exists())
        self.assertIs(remote.remote_is_on(), True)        # the setting stays for the next login


class ChatProgram(Base):
    """spectranox-chat --link, and the page beside it."""

    def setUp(self):
        super().setUp()
        self._build = remote.build_link
        self.built = []

        def build(store, runner):
            link = remote.RemoteLink(store, runner, token_getter=self._token,
                                     ids=lambda: ("a" * 32, MACHINE, "Lab laptop"),
                                     client_factory=lambda url, gt: self.db,
                                     enabled_check=remote.feature_allowed)
            self.built.append(link)
            self.links.append(link)
            return link
        remote.build_link = build
        self._env = os.environ.get("SPECTRANOX_CHAT_VAR")
        self._chat_dir = chat.CHAT_DIR
        chat.CHAT_DIR = self.tmp / "chat"

    def tearDown(self):
        remote.build_link = self._build
        chat.CHAT_DIR = self._chat_dir
        super().tearDown()

    def test_link_mode_ends_at_once_while_off(self):
        self.assertEqual(page.main(["--link"]), 0)
        self.assertEqual(self.built, [])                  # no link was even built
        self.assertEqual(self.token_calls, 0)
        self.assertFalse(self.state_file.exists())

    def test_link_mode_carries_the_link_while_on(self):
        remote.update_saved_state({"on": True})
        stop = threading.Event()
        out = []
        t = threading.Thread(target=lambda: out.append(page.run_link(stop)))
        t.start()
        self.assertTrue(_wait(lambda: self.state_file.exists() and self.state()["online"] is True))
        self.assertEqual(len(self.built), 1)
        self.assertIsInstance(self.built[0].runner, page.ChatRunner)   # the same engine as the page
        stop.set()
        t.join(4)
        self.assertEqual(out, [0])
        self.assertFalse(self.state_file.exists())

    def test_link_mode_never_shows_a_fault(self):
        remote.update_saved_state({"on": True})

        def boom(store, runner):
            raise RuntimeError("/var/lib/secret path 10.0.0.1")
        remote.build_link = boom
        import contextlib
        import io
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            self.assertEqual(page.main(["--link"]), 0)
        self.assertEqual(out.getvalue() + err.getvalue(), "")
        self.assertEqual(self.details, [("remote", "no_start", "RuntimeError")])

    def test_any_busy(self):
        gate = threading.Event()

        def turn(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
            gate.wait(3)
            return history + [{"role": "assistant", "content": "done"}]
        runner = page.ChatRunner(self.store, turn_fn=turn, detect_fn=lambda: (None, None))
        self.assertIs(runner.any_busy(), False)
        sid = self.store.create()
        runner.say(sid, "go")
        self.assertIs(runner.any_busy(), True)
        gate.set()
        self.assertTrue(_wait(lambda: runner.any_busy() is False))

    def test_page_follows_the_setting(self):
        link = self.link()
        link.wants_turn = True
        stop = threading.Event()
        t = threading.Thread(target=page.follow_setting, args=(link, stop, 0.05), daemon=True)
        t.start()
        try:
            time.sleep(0.2)
            self.assertFalse(link.active())               # off: the page starts nothing
            self.assertEqual(self.token_calls, 0)
            remote.remote_set_on(True, start_program=lambda: True)     # turned on in Settings
            self.assertTrue(_wait(link.carrying))
            remote.remote_set_on(False)
            self.assertTrue(_wait(lambda: not link.active() and not link.carrying()))
        finally:
            stop.set()
            t.join(2)

    def test_page_does_not_start_the_link_without_the_license(self):
        self.features["remote"] = False
        remote.update_saved_state({"on": True})
        link = self.link(enabled=remote.feature_allowed)
        stop = threading.Event()
        t = threading.Thread(target=page.follow_setting, args=(link, stop, 0.05), daemon=True)
        t.start()
        time.sleep(0.3)
        stop.set()
        t.join(2)
        self.assertFalse(link.active())
        self.assertEqual(self.token_calls, 0)

    def test_closing_the_page_hands_the_link_back_only_when_on(self):
        started = []
        link = self.link(enabled=remote.feature_allowed)
        self.assertIs(page.hand_back(link, remote, start_program=lambda: started.append(1) or True), False)
        self.assertEqual(started, [])                     # off: no program is started
        link.set_on(True)
        self.assertTrue(_wait(self.state_file.exists))
        self.assertIs(page.hand_back(link, remote, start_program=lambda: started.append(1) or True), True)
        self.assertEqual(started, [1])
        self.assertFalse(link.carrying())                 # the page let go of the link first
        self.assertFalse(self.state_file.exists())
        self.features["remote"] = False                   # license no longer includes it
        self.assertIs(page.hand_back(link, remote, start_program=lambda: started.append(1) or True), False)
        self.assertEqual(started, [1])


# --------------------------------------------------------------------------- #
# The small interface: remote_is_on / remote_set_on / remote_status
# --------------------------------------------------------------------------- #

class Interface(Base):
    def test_off_by_default(self):
        self.assertIs(remote.remote_is_on(), False)
        st = remote.remote_status()
        self.assertEqual(st, {"on": False, "online": False, "account": False, "code": "off",
                              "reason": "Remote control is off."})
        self.assertFalse(self.state_file.exists())

    def test_turning_on_keeps_the_setting_and_starts_the_link_program(self):
        started = []
        answer = remote.remote_set_on(True, start_program=lambda: started.append(1) or True)
        self.assertEqual(answer, {"ok": True, "code": "connecting",
                                  "reason": "Remote control is on. It is connecting."})
        self.assertEqual(started, [1])
        self.assertIs(remote.remote_is_on(), True)
        self.assertEqual(stat.S_IMODE(os.stat(remote.LINK_STATE).st_mode), 0o600)

    def test_no_second_program_when_one_carries_the_link(self):
        link = self.link()
        link.set_on(True)
        started = []
        answer = remote.remote_set_on(True, start_program=lambda: started.append(1) or True)
        self.assertIs(answer["ok"], True)
        self.assertEqual(started, [])

    def test_license_without_remote_control_refuses(self):
        self.features["remote"] = False
        started = []
        answer = remote.remote_set_on(True, start_program=lambda: started.append(1) or True)
        self.assertEqual(answer, {"ok": False, "code": "license",
                                  "reason": "Your license does not include remote control."})
        self.assertEqual(started, [])
        self.assertIs(remote.remote_is_on(), False)
        self.assertEqual(remote.remote_status()["reason"], "Your license does not include remote control.")

    def test_turning_off(self):
        remote.remote_set_on(True, start_program=lambda: True)
        answer = remote.remote_set_on(False)
        self.assertEqual(answer, {"ok": True, "code": "off", "reason": "Remote control is off."})
        self.assertIs(remote.remote_is_on(), False)

    def test_a_program_that_never_carried_the_link_does_not_sign_in_to_turn_it_off(self):
        remote.update_saved_state({"on": True})
        link = self.link()
        st = link.set_on(False)
        self.assertIs(st["on"], False)
        self.assertEqual((self.token_calls, self.db.calls), (0, 0))

    def test_turning_off_keeps_what_the_link_remembers(self):
        remote.update_saved_state({"on": True, "done": {"x": 1}, "account": True, "why": "unreachable"})
        remote.remote_set_on(False)
        d = json.loads(remote.LINK_STATE.read_text(encoding="utf-8"))
        self.assertEqual((d["on"], d["done"], d["account"], d["why"]), (False, {"x": 1}, True, ""))

    def test_setting_that_cannot_be_written_is_said_plainly(self):
        (self.tmp / "blocked").write_text("a file where the folder should be", encoding="utf-8")
        remote.LINK_STATE = self.tmp / "blocked" / "chat" / "link.json"
        started = []
        answer = remote.remote_set_on(True, start_program=lambda: started.append(1) or True)
        self.assertEqual(answer, {"ok": False, "code": "no_access",
                                  "reason": "Remote control cannot be used from this user account."})
        self.assertEqual(started, [])
        self.assertEqual(self.details[-1][:2], ("remote", "no_access"))

    def test_status_connected(self):
        link = self.link()
        link.set_on(True)
        self.assertTrue(_wait(lambda: remote.remote_status()["online"]))
        st = remote.remote_status()
        self.assertEqual(st, {"on": True, "online": True, "account": True, "code": "on",
                              "reason": "Remote control is on and connected."})

    def test_status_sentences_for_each_reason(self):
        cases = {"proof_failed": ("account", "You are not signed in to an account."),
                 "not_activated": ("account", "You are not signed in to an account."),
                 "off": ("license", "Your license does not include remote control."),
                 "unavailable": ("unreachable", "The website cannot be reached right now."),
                 "some_new_code <b>": ("unreachable", "The website cannot be reached right now.")}
        for why, (code, sentence) in cases.items():
            self.token = {"ok": False, "reason": why}
            link = self.link()
            link.set_on(True)
            self.assertTrue(_wait(lambda: remote.remote_status()["code"] == code), why)
            st = remote.remote_status()
            self.assertEqual((st["on"], st["online"], st["reason"]), (True, False, sentence))
            self.assertNotIn(why, json.dumps(st))          # the service's own word is never shown
            link.set_on(False)
            link.close()

    def test_status_while_connecting(self):
        remote.update_saved_state({"on": True})
        st = remote.remote_status()
        self.assertEqual((st["code"], st["reason"]), ("connecting", "Remote control is on. It is connecting."))

    def test_stale_state_file_is_not_connected(self):
        remote.update_saved_state({"on": True})
        remote.write_public_state(True, True)
        self.assertIs(remote.remote_status()["online"], True)
        d = self.state()
        d["updated"] = int(time.time()) - remote.ONLINE_WINDOW - 60
        self.state_file.write_text(json.dumps(d), encoding="utf-8")
        self.assertIs(remote.remote_status()["online"], False)

    def test_status_asks_nobody(self):
        remote.update_saved_state({"on": True})
        remote.remote_status()
        remote.remote_is_on()
        self.assertEqual((self.token_calls, self.db.calls), (0, 0))

    def test_every_sentence_is_plain(self):
        for code, sentence in remote._SENTENCES.items():
            plain.assert_plain(sentence, sentence=True, where=code)
        self.assertEqual(remote.reason_sentence("anything else"), remote.MSG_UNREACHABLE)
        self.assertEqual(remote.MSG_NO_ACCOUNT, "You are not signed in to an account.")
        self.assertEqual(remote.MSG_LICENSE, "Your license does not include remote control.")
        self.assertEqual(remote.MSG_UNREACHABLE, "The website cannot be reached right now.")

    def test_refusal_detail_goes_to_the_detail_log_only(self):
        seen = []
        self.token = {"ok": False, "reason": "proof_failed"}
        link = self.link(detail=lambda code, detail: seen.append((code, detail)))
        link.set_on(True)
        self.assertTrue(_wait(lambda: seen))
        self.assertEqual(seen[0][0], "account")
        self.assertIn("proof_failed", seen[0][1])

    def test_build_link_sends_details_to_the_guard_log(self):
        remote._detail("account", "x")
        self.assertEqual(self.details, [("remote", "account", "x")])


class LoginEntry(unittest.TestCase):
    def test_entry(self):
        text = remote.autostart_entry()
        lines = text.splitlines()
        self.assertEqual(lines[0], "[Desktop Entry]")
        self.assertIn("Type=Application", lines)
        self.assertIn("Exec=/usr/local/bin/spectranox-chat --link", lines)
        self.assertIn("NoDisplay=true", lines)
        self.assertIn("Terminal=false", lines)
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\r", text)
        self.assertEqual(remote.AUTOSTART_NAME, "spectranox-remote-link.desktop")
        for line in lines:
            if line.startswith(("Name=", "Comment=")):
                plain.assert_plain(line.split("=", 1)[1], where=line)

    def test_the_command_takes_link(self):
        import argparse  # noqa: F401  (the program's own parser is used below)
        src = Path(_HERE, "spectranox-chat.py").read_text(encoding="utf-8")
        self.assertIn('"--link"', src)


# --------------------------------------------------------------------------- #
# Calm waiting when the website is not there
# --------------------------------------------------------------------------- #

class CalmWaiting(Base):
    def test_wait_grows_to_five_minutes_and_no_more(self):
        link = self.link()
        waits = []
        for _ in range(8):
            link._note_net_fail()
            waits.append(link._net_backoff)
        self.assertEqual(waits, [30.0, 60.0, 120.0, 240.0, 300.0, 300.0, 300.0, 300.0])
        self.assertEqual(link._wait_time(1.0), 300.0)
        link._note_net_ok()
        self.assertEqual(link._wait_time(1.0), 1.0)
        self.assertLessEqual(remote.NET_BACKOFF_MAX, 300.0)
        self.assertLessEqual(remote.SIGNIN_BACKOFF_MAX, 300.0)

    def test_database_that_does_not_answer_is_not_hammered(self):
        self.db.down = True
        link = self.link()
        link.set_on(True)
        time.sleep(0.8)
        # one try by each of the two loops, then a long wait (it was one try a second before)
        self.assertLessEqual(self.db.calls, 3)
        self.assertGreaterEqual(link._net_backoff, 30.0)
        self.assertIs(link.status()["online"], False)
        self.assertEqual(remote.remote_status()["reason"], "The website cannot be reached right now.")

    def test_sign_in_that_gets_no_answer_is_not_hammered(self):
        self.token = {"ok": False, "reason": "unavailable"}
        link = self.link()
        link.set_on(True)
        time.sleep(0.8)
        self.assertLessEqual(self.token_calls, 2)
        self.assertEqual(self.db.calls, 0)

    def test_stream_that_ends_at_once_is_not_asked_again_at_once(self):
        self.db.stream_ends_at_once = True
        link = self.link()
        link.set_on(True)
        self.assertTrue(_wait(lambda: self.db.streams >= 1))
        time.sleep(2.6)                                   # it was asked again every two seconds
        self.assertEqual(self.db.streams, 1)

    def test_turning_off_does_not_wait_for_the_long_wait(self):
        self.db.down = True
        link = self.link()
        link.set_on(True)
        time.sleep(0.3)
        began = time.time()
        link.set_on(False)
        self.assertLess(time.time() - began, 2.0)
        self.assertTrue(_wait(lambda: not any(t.is_alive() for t in link._threads), 3.0))

    def test_it_connects_again_by_itself(self):
        self.db.down = True
        link = self.link()
        link.set_on(True)
        self.assertTrue(_wait(lambda: link._net_backoff >= 30.0))
        self.db.down = False
        link._net_backoff = 0.05                          # the test does not wait 30 seconds
        link.start()                                      # (a new start has the same loops)
        self.assertTrue(_wait(lambda: remote.remote_status()["online"]))
        self.assertEqual(link._net_backoff, 0.0)


class SavedState(Base):
    def test_two_programs_never_write_over_each_other(self):
        import fcntl
        (self.tmp / "chat").mkdir(parents=True, exist_ok=True)
        remote.update_saved_state({"on": True})
        held = open(self.tmp / "chat" / "link.save", "a+")
        fcntl.flock(held.fileno(), fcntl.LOCK_EX)        # "another program" is in the middle of a save
        done = []
        t = threading.Thread(target=lambda: done.append(remote.update_saved_state({"pushed": {"s": 3}})))
        t.start()
        time.sleep(0.3)
        self.assertEqual(done, [])                        # it waits its turn
        held.close()
        t.join(3)
        self.assertEqual(done, [True])
        d = json.loads(remote.LINK_STATE.read_text(encoding="utf-8"))
        self.assertEqual((d["on"], d["pushed"]), (True, {"s": 3}))

    def test_the_link_saves_through_the_same_door(self):
        link = self.link()
        remote.update_saved_state({"on": False, "why": ""})
        link._save_state(pushed={"s": 1})
        d = json.loads(remote.LINK_STATE.read_text(encoding="utf-8"))
        self.assertEqual((d["on"], d["pushed"]), (False, {"s": 1}))
        calls = []
        real = remote.update_saved_state
        remote.update_saved_state = lambda fields: calls.append(fields) or True
        try:
            link._save_state(done={})
        finally:
            remote.update_saved_state = real
        self.assertEqual(calls, [{"done": {}}])


if __name__ == "__main__":
    unittest.main()
