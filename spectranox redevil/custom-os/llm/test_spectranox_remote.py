"""Tests for the account link (spectranox_remote.RemoteLink) with a fake in-memory database."""
import importlib.util
import os
import sys
import threading
import time

import pytest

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


class FakeDb:
    """An in-memory stand-in for the Realtime Database client."""

    def __init__(self):
        self.tree = {}
        self.lock = threading.RLock()
        self._listeners = []

    def _set(self, path, value):
        parts = [p for p in path.strip("/").split("/") if p]
        node = self.tree
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        node[parts[-1]] = value

    def _get(self, path):
        parts = [p for p in path.strip("/").split("/") if p]
        node = self.tree
        for p in parts:
            if not isinstance(node, dict) or p not in node:
                return None
            node = node[p]
        return node

    def put(self, path, value):
        with self.lock:
            self._set(path, value)

    def patch(self, path, value):
        with self.lock:
            cur = self._get(path)
            if isinstance(cur, dict) and isinstance(value, dict):
                cur.update(value)
            else:
                self._set(path, value)

    def get(self, path):
        with self.lock:
            v = self._get(path)
            return dict(v) if isinstance(v, dict) else v

    def stream(self, path, on_item, stop, idle_timeout=90.0):
        seen = set()
        while not stop.is_set():
            with self.lock:
                node = self._get(path)
                items = sorted(node.items()) if isinstance(node, dict) else []
            for cid, msg in items:
                if cid not in seen:
                    seen.add(cid)
                    on_item(cid, msg)
            stop.wait(0.05)


class StubRunner:
    def __init__(self, store):
        self.store = store
        self.calls = []

    def say(self, sid, text, origin="device"):
        self.calls.append(("say", sid, text, origin))
        self.store.add_user(sid, text, origin=origin)
        self.store.add_ai(sid, "ok")
        return {"ok": True}

    def answer(self, sid, ask, allow, origin="device"):
        self.calls.append(("answer", sid, ask, allow, origin))
        return {"ok": True}

    def stop(self, sid):
        self.calls.append(("stop", sid))
        return {"ok": True}

    def busy(self, sid):
        return False


@pytest.fixture()
def wire(tmp_path, monkeypatch):
    monkeypatch.setenv("SPECTRANOX_CHAT_VAR", str(tmp_path / "chat"))
    # point the link-state path at the temp dir too
    remote.LINK_STATE = tmp_path / "chat" / "link.json"
    monkeypatch.setattr(remote, "SYSTEM_STATE", tmp_path / "sysrun" / "remote-link.json")
    store = chat.ChatStore(tmp_path / "chat")
    runner = StubRunner(store)
    db = FakeDb()
    token = {"ok": True, "uid": "u1", "id_token": "tok", "db": "http://db", "expires": 3600}
    link = remote.RemoteLink(
        store, runner,
        token_getter=lambda: token,
        ids=lambda: ("a" * 32, "b" * 24, "Lab laptop"),
        client_factory=lambda db_url, gt: db,
    )
    return store, runner, db, link


def _cid(ts_ms=None):
    ts = ts_ms if ts_ms is not None else int(time.time() * 1000)
    return f"{ts:013d}-{os.urandom(4).hex()}"


def _wait(fn, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.03)
    return False


def test_off_by_default(wire):
    store, runner, db, link = wire
    assert link.is_on() is False
    st = link.status()
    assert st["on"] is False


def test_turning_on_pushes_conversations(wire):
    store, runner, db, link = wire
    sid = store.create("talk")
    store.add_user(sid, "hello")
    store.add_ai(sid, "hi there")
    link.set_on(True)
    try:
        base = f"spectranox/remote/u1/sessions/bbbbbbbbbbbbbbbbbbbbbbbb/{sid}"
        assert _wait(lambda: db.get(base + "/items/2") is not None)
        assert db.get(base + "/items/1")["text"] == "hello"
        assert db.get(base + "/items/2")["text"] == "hi there"
        assert db.get(base + "/meta")["title"] == "talk"
        dev = db.get("spectranox/remote/u1/devices/bbbbbbbbbbbbbbbbbbbbbbbb")
        assert dev["on"] is True and dev["name"] == "Lab laptop"
    finally:
        link.stop()


def test_inbox_say_is_run(wire):
    store, runner, db, link = wire
    sid = store.create()
    link.set_on(True)
    try:
        cid = _cid()
        db.put(f"spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}",
               {"k": "say", "ts": int(time.time()), "sid": sid, "text": "scan it"})
        assert _wait(lambda: any(c[0] == "say" and c[3] == "remote" for c in runner.calls))
        assert _wait(lambda: db.get(f"spectranox/remote/u1/done/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}") is not None)
        assert db.get(f"spectranox/remote/u1/done/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}")["ok"] is True
    finally:
        link.stop()


def test_inbox_answer_and_stop(wire):
    store, runner, db, link = wire
    sid = store.create()
    link.set_on(True)
    try:
        c1 = _cid()
        db.put(f"spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/{c1}",
               {"k": "answer", "ts": int(time.time()), "sid": sid, "ask": "abcd1234", "allow": True})
        c2 = _cid()
        db.put(f"spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/{c2}",
               {"k": "stop", "ts": int(time.time()), "sid": sid})
        assert _wait(lambda: any(c[0] == "answer" for c in runner.calls))
        assert _wait(lambda: any(c[0] == "stop" for c in runner.calls))
    finally:
        link.stop()


def test_old_message_rejected(wire):
    store, runner, db, link = wire
    link.set_on(True)
    try:
        cid = _cid()
        db.put(f"spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}",
               {"k": "say", "ts": int(time.time()) - 9999, "sid": "new", "text": "stale"})
        assert _wait(lambda: db.get(f"spectranox/remote/u1/done/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}") is not None)
        done = db.get(f"spectranox/remote/u1/done/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}")
        assert done["ok"] is False and "old" in done["why"]
        assert not any(c[0] == "say" for c in runner.calls)
    finally:
        link.stop()


def test_message_handled_once(wire):
    store, runner, db, link = wire
    sid = store.create()
    link.set_on(True)
    try:
        cid = _cid()
        db.put(f"spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}",
               {"k": "say", "ts": int(time.time()), "sid": sid, "text": "once"})
        assert _wait(lambda: any(c[0] == "say" for c in runner.calls))
        time.sleep(0.3)   # let the loop spin several more times
        assert sum(1 for c in runner.calls if c[0] == "say") == 1
    finally:
        link.stop()


def test_bad_cid_ignored(wire):
    store, runner, db, link = wire
    link.set_on(True)
    try:
        db.put("spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/not-a-cid",
               {"k": "say", "ts": int(time.time()), "sid": "new", "text": "x"})
        time.sleep(0.3)
        assert not any(c[0] == "say" for c in runner.calls)
    finally:
        link.stop()


def test_turning_off_marks_device(wire):
    store, runner, db, link = wire
    link.set_on(True)
    assert _wait(lambda: db.get("spectranox/remote/u1/devices/bbbbbbbbbbbbbbbbbbbbbbbb") is not None)
    link.set_on(False)
    assert link.is_on() is False
    dev = db.get("spectranox/remote/u1/devices/bbbbbbbbbbbbbbbbbbbbbbbb")
    assert dev["on"] is False


def test_vendor_disabled_blocks_on(wire):
    store, runner, db, link = wire
    link._enabled_check = lambda: False
    st = link.set_on(True)
    assert st["on"] is False and link.is_on() is False


def test_build_link_wires_without_crashing(tmp_path, monkeypatch):
    # Fault 1: _sibling() used sys.modules but sys was never imported, so build_link crashed.
    import types
    monkeypatch.setenv("SPECTRANOX_CHAT_VAR", str(tmp_path / "chat"))
    g = types.ModuleType("spectranox_guard")
    g.license_key_hash = lambda k: "a" * 32
    g.stored_license_key = lambda: "KEY"
    g.load_license = lambda: {"key_hash": "a" * 32}
    g.machine_id = lambda: "b" * 24
    g.os_version = lambda: "1.0.0"
    a = types.ModuleType("spectranox_account")
    a._ids = lambda: ("a" * 32, "b" * 24)
    a._post = lambda path, body: {"ok": False, "reason": "unavailable"}
    a.stored_token = lambda: "f" * 64
    c = types.ModuleType("spectranox_control")
    c.endpoints = lambda state=None: {}
    c.entitlements = lambda: {"features": {}, "licensed": True, "status": "active", "edition": "security",
                              "edition_label": "Security Edition", "edition_rank": 2}
    for name, mod in (("spectranox_guard", g), ("spectranox_account", a), ("spectranox_control", c)):
        monkeypatch.setitem(sys.modules, name, mod)
    store = chat.ChatStore(tmp_path / "chat")
    link = remote.build_link(store, StubRunner(store))     # must not raise
    assert isinstance(link, remote.RemoteLink)
    ans = link._token_getter()                             # falls back to the account path (no endpoints.remote)
    assert ans.get("ok") is False and ans.get("reason") == "unavailable"


def _mk_link(store, runner, db):
    tok = {"ok": True, "uid": "u1", "id_token": "t", "db": "http://db", "expires": 3600}
    return remote.RemoteLink(store, runner, token_getter=lambda: tok,
                             ids=lambda: ("a" * 32, "b" * 24, "Lab"),
                             client_factory=lambda u, gt: db)


def test_restart_does_not_rerun_a_message(tmp_path, monkeypatch):
    # Fault 3: _done was in memory only, so a restart re-ran a recent inbox message.
    monkeypatch.setenv("SPECTRANOX_CHAT_VAR", str(tmp_path / "chat"))
    remote.LINK_STATE = tmp_path / "chat" / "link.json"
    monkeypatch.setattr(remote, "SYSTEM_STATE", tmp_path / "sysrun" / "remote-link.json")
    store = chat.ChatStore(tmp_path / "chat")
    db = FakeDb()
    m = "b" * 24
    sid = store.create()
    r1 = StubRunner(store)
    link1 = _mk_link(store, r1, db)
    link1.set_on(True)
    try:
        cid = _cid()
        db.put(f"spectranox/remote/u1/inbox/{m}/{cid}",
               {"k": "say", "ts": int(time.time()), "sid": sid, "text": "once"})
        assert _wait(lambda: any(c[0] == "say" for c in r1.calls))
    finally:
        link1.stop()
    # a fresh process: same link.json + same database (inbox entry and done marker still present)
    r2 = StubRunner(store)
    link2 = _mk_link(store, r2, db)
    link2.set_on(True)
    try:
        time.sleep(0.4)
        assert not any(c[0] == "say" for c in r2.calls)   # not run a second time
    finally:
        link2.stop()


def test_off_then_on_runs_again(wire):
    # Fault 2: after off then on, threads must actually run again (not early-return with _stop set).
    store, runner, db, link = wire
    sid = store.create()
    link.set_on(True)
    link.set_on(False)
    link.set_on(True)
    try:
        cid = _cid()
        db.put(f"spectranox/remote/u1/inbox/bbbbbbbbbbbbbbbbbbbbbbbb/{cid}",
               {"k": "say", "ts": int(time.time()), "sid": sid, "text": "after restart"})
        assert _wait(lambda: any(c[0] == "say" for c in runner.calls))
        assert link.is_on() is True
    finally:
        link.stop()
