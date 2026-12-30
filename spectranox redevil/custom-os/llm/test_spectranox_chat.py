"""Tests for the local conversation store (spectranox_chat.ChatStore)."""
import importlib.util
import json
import os
import sys
import threading
from pathlib import Path

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load():
    name = "spectranox_chat"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


chat = _load()


@pytest.fixture()
def store(tmp_path):
    return chat.ChatStore(tmp_path / "chat")


def test_create_and_list(store):
    sid = store.create("First talk")
    assert chat._SID_RE.match(sid)
    assert store.exists(sid)
    rows = store.list_sessions()
    assert len(rows) == 1 and rows[0]["sid"] == sid
    assert rows[0]["state"] == "idle"


def test_bad_sid_rejected(store):
    with pytest.raises(ValueError):
        store.create(sid="NOTHEX")
    assert not store.exists("../etc/passwd")
    # a bad id must read as empty, never walk outside the store
    assert store.items("../../x") == []
    assert store.meta("../../x") == {}


def test_items_roundtrip_and_numbering(store):
    sid = store.create()
    a = store.add_user(sid, "scan example.com")
    b = store.add_ai(sid, "I will run a port scan.")
    c = store.add_tool(sid, "nmap_scan", {"host": "example.com"}, "80/tcp open")
    assert [a["n"], b["n"], c["n"]] == [1, 2, 3]
    all_items = store.items(sid)
    assert len(all_items) == 3
    assert all_items[0]["t"] == "user" and all_items[0]["from"] == "device"
    assert all_items[2]["name"] == "nmap_scan"
    # after= filters
    assert [i["n"] for i in store.items(sid, after=2)] == [3]


def test_title_taken_from_first_user_line(store):
    sid = store.create()
    assert store.meta(sid)["title"] == "New conversation"
    store.add_note(sid, "warming up")           # a note must not become the title
    assert store.meta(sid)["title"] == "New conversation"
    store.add_user(sid, "check my disk space please")
    assert store.meta(sid)["title"].startswith("check my disk space")


def test_ask_and_answer(store):
    sid = store.create()
    ask_id = store.new_ask_id()
    assert chat._ASK_RE.match(ask_id)
    store.add_ask(sid, ask_id, "nmap_scan", {"host": "x"}, "scans a target")
    store.add_answer(sid, ask_id, True, origin="remote")
    items = store.items(sid)
    assert items[0]["t"] == "ask" and items[0]["ask"] == ask_id
    assert items[1]["t"] == "answer" and items[1]["allow"] is True and items[1]["from"] == "remote"
    with pytest.raises(ValueError):
        store.add_ask(sid, "zz", "t", {}, "")


def test_state_changes(store):
    sid = store.create()
    store.set_state(sid, "working")
    assert store.meta(sid)["state"] == "working"
    store.set_state(sid, "waiting")
    assert store.meta(sid)["state"] == "waiting"
    with pytest.raises(ValueError):
        store.set_state(sid, "bogus")


def test_secret_redaction_safety_net(store):
    sid = store.create()
    it = store.add_ai(sid, "your api_key=SUPERSECRET123 and token: abcdef123456")
    assert "SUPERSECRET123" not in it["text"]
    assert "[hidden]" in it["text"]
    hexkey = "a" * 64
    it2 = store.add_tool(sid, "x", {}, f"leaked {hexkey} here")
    assert hexkey not in it2["text"]
    bearer = "spx1." + "b" * 32 + "." + "c" * 64
    it3 = store.add_note(sid, f"auth {bearer}")
    assert bearer not in it3["text"]


def test_long_text_is_cut(store):
    sid = store.create()
    it = store.add_ai(sid, "x" * 20000)
    assert len(it["text"]) <= chat.TEXT_MAX
    assert it["text"].endswith(chat.CUT_NOTE)


def test_delete(store):
    sid = store.create()
    store.add_user(sid, "hi")
    store.delete(sid)
    assert not store.exists(sid)
    assert store.list_sessions() == []


def test_append_to_missing_conversation(store):
    with pytest.raises(ValueError):
        store.add_user("0123456789abcdef", "hi")   # valid shape, not created


def test_items_jsonl_is_valid_json_lines(store):
    sid = store.create()
    store.add_user(sid, "line one\nline two")
    store.add_ai(sid, "reply")
    path = store.sessions / sid / "items.jsonl"
    lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(lines) == 2
    for l in lines:
        json.loads(l)                              # each line parses on its own


def test_concurrent_appends_keep_every_line(store):
    sid = store.create()

    def worker(k):
        for i in range(20):
            store.add_note(sid, f"{k}-{i}")

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    items = store.items(sid)
    assert len(items) == 100
    assert sorted(i["n"] for i in items) == list(range(1, 101))


def test_dir_is_private(store):
    sid = store.create()
    if os.name == "posix":
        mode = (store.root.stat().st_mode & 0o777)
        assert mode == 0o700
