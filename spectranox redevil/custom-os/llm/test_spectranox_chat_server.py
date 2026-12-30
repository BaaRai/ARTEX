"""Tests for the conversation runner and its local web server (spectranox-chat.py)."""
import importlib.util
import json
import os
import sys
import threading
import time
import urllib.request
import urllib.error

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
page = _load("spectranox_chat_page", "spectranox-chat.py")


def _wait_idle(runner, sid, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if not runner.busy(sid):
            return True
        time.sleep(0.02)
    return False


def _wait_for(store, sid, kind, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        for it in store.items(sid):
            if it.get("t") == kind:
                return it
        time.sleep(0.02)
    return None


# -- turn stubs -- #

def turn_plain(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
    if emit:
        emit({"t": "tool", "name": "inspect_system", "args": {"focus": "all"}, "text": "cpu 3%"})
    return list(history) + [{"role": "user", "content": user_text},
                            {"role": "assistant", "content": "Here is what I found."}]


def turn_with_ask(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
    allowed = confirm_fn("nmap_scan", {"host": "example.com"}, "scans a target") if confirm_fn else False
    if emit:
        emit({"t": "note", "text": "scan allowed" if allowed else "scan denied"})
    reply = "Scan done." if allowed else "I did not run the scan."
    return list(history) + [{"role": "user", "content": user_text},
                            {"role": "assistant", "content": reply}]


def turn_boom(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
    raise RuntimeError("secret path /var/lib/spectranox/x failed")


# -- runner -- #

@pytest.fixture()
def store(tmp_path):
    return chat.ChatStore(tmp_path / "chat")


def test_runner_plain_turn(store):
    runner = page.ChatRunner(store, turn_fn=turn_plain, detect_fn=lambda: (None, None))
    sid = store.create()
    assert runner.say(sid, "check system")["ok"]
    assert _wait_idle(runner, sid)
    kinds = [i["t"] for i in store.items(sid)]
    assert kinds == ["user", "tool", "ai"]
    assert store.items(sid)[-1]["text"] == "Here is what I found."
    assert store.meta(sid)["state"] == "idle"


def test_runner_busy_rejects_second(store):
    gate = threading.Event()

    def slow(user_text, history, ollama_url, model, confirm_fn=None, emit=None, **kw):
        gate.wait(2)
        return list(history) + [{"role": "assistant", "content": "done"}]

    runner = page.ChatRunner(store, turn_fn=slow, detect_fn=lambda: (None, None))
    sid = store.create()
    assert runner.say(sid, "one")["ok"]
    assert runner.say(sid, "two")["why"] == "busy"
    gate.set()
    assert _wait_idle(runner, sid)


def test_runner_ask_allow(store):
    runner = page.ChatRunner(store, turn_fn=turn_with_ask, detect_fn=lambda: (None, None))
    sid = store.create()
    runner.say(sid, "scan it")
    ask = _wait_for(store, sid, "ask")
    assert ask and store.meta(sid)["state"] == "waiting"
    assert runner.answer(sid, ask["ask"], True)["ok"]
    assert _wait_idle(runner, sid)
    texts = [i.get("text") for i in store.items(sid) if i["t"] in ("note", "ai")]
    assert "scan allowed" in texts
    assert store.items(sid)[-1]["text"] == "Scan done."


def test_runner_ask_deny(store):
    runner = page.ChatRunner(store, turn_fn=turn_with_ask, detect_fn=lambda: (None, None))
    sid = store.create()
    runner.say(sid, "scan it")
    ask = _wait_for(store, sid, "ask")
    runner.answer(sid, ask["ask"], False)
    assert _wait_idle(runner, sid)
    assert store.items(sid)[-1]["text"] == "I did not run the scan."


def test_runner_stop_denies_pending(store):
    runner = page.ChatRunner(store, turn_fn=turn_with_ask, detect_fn=lambda: (None, None))
    sid = store.create()
    runner.say(sid, "scan it")
    _wait_for(store, sid, "ask")
    runner.stop(sid)
    assert _wait_idle(runner, sid)
    assert store.items(sid)[-1]["text"] == "I did not run the scan."


def test_runner_engine_failure_is_plain(store):
    runner = page.ChatRunner(store, turn_fn=turn_boom, detect_fn=lambda: (None, None))
    sid = store.create()
    runner.say(sid, "do a thing")
    assert _wait_idle(runner, sid)
    last = store.items(sid)[-1]
    assert last["t"] == "ai"
    assert last["text"] == page.TROUBLE
    assert "/var/lib" not in last["text"] and "secret" not in last["text"]
    assert store.meta(sid)["state"] == "idle"


def test_answer_unknown_ask(store):
    runner = page.ChatRunner(store, turn_fn=turn_plain, detect_fn=lambda: (None, None))
    sid = store.create()
    assert runner.answer(sid, "deadbeef", True)["why"] == "no_such_ask"


# -- server -- #

@pytest.fixture()
def server(store):
    runner = page.ChatRunner(store, turn_fn=turn_plain, detect_fn=lambda: (None, None))
    httpd, url = page.make_chat_server(store, runner, host="127.0.0.1", port=0)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    token = url.split("token=")[1]
    base = url.split("/?")[0]
    yield base, token, store, runner
    httpd.shutdown()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _req(base, path, token=None, method="GET", body=None, host=None, origin=None, cookie=None,
         follow=True):
    url = base + path
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(url, data=data, method=method)
    if token:
        r.add_header("X-Spectranox-Token", token)
    if body is not None:
        r.add_header("Content-Type", "application/json")
    if host:
        r.add_header("Host", host)
    if origin:
        r.add_header("Origin", origin)
    if cookie:
        r.add_header("Cookie", cookie)
    opener = urllib.request.urlopen if follow else urllib.request.build_opener(_NoRedirect()).open
    try:
        with opener(r, timeout=5) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_page_requires_token(server):
    base, token, _, _ = server
    code, _ = _req(base, "/")
    assert code == 403
    # with token it redirects and sets the cookie, then the cookie opens the page
    code, _ = _req(base, "/?token=" + token, follow=False)
    assert code == 303
    code, out = _req(base, "/", cookie=page.SESSION_COOKIE + "=" + token)
    assert code == 200 and "Spectranox AI" in out and 'class="nm">SPECTRA' in out


def test_api_requires_token(server):
    base, token, _, _ = server
    code, _ = _req(base, "/api/sessions")
    assert code == 401
    code, out = _req(base, "/api/sessions", token=token)
    assert code == 200 and "sessions" in out


def test_bad_host_blocked(server):
    base, token, _, _ = server
    code, _ = _req(base, "/api/sessions", token=token, host="evil.com")
    assert code == 403


def test_cross_origin_post_blocked(server):
    base, token, _, _ = server
    code, _ = _req(base, "/api/sessions", token=token, method="POST", body={}, origin="http://evil.com")
    assert code == 403


def test_create_and_say_over_http(server):
    base, token, store, runner = server
    code, out = _req(base, "/api/sessions", token=token, method="POST", body={})
    sid = json.loads(out)["sid"]
    code, out = _req(base, "/api/sessions/" + sid + "/say", token=token, method="POST", body={"text": "hi"})
    assert code == 200 and json.loads(out)["ok"]
    assert _wait_idle(runner, sid)
    code, out = _req(base, "/api/sessions/" + sid, token=token)
    items = json.loads(out)["items"]
    assert [i["t"] for i in items] == ["user", "tool", "ai"]


def test_link_stub(server):
    base, token, _, _ = server
    code, out = _req(base, "/api/link", token=token)
    assert code == 200 and json.loads(out)["on"] is False
