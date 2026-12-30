"""The Tor tools route through run_kali_tool to the spectranox_tor_identity engine (engine faked)."""
import importlib.util
import os
import sys
import types

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _fake_tor():
    calls = []
    fake = types.ModuleType("spectranox_tor_identity")
    fake.run_action = lambda action, every_seconds=None: (calls.append((action, every_seconds))
                                                          or {"ok": True, "message": f"{action}:{every_seconds}"})
    sys.modules["spectranox_tor_identity"] = fake
    return calls


kt = _load("spectranox_kali_tools")


def test_new_identity_calls_engine():
    calls = _fake_tor()
    res = kt.run_kali_tool(name="tor_new_identity")
    assert res["ok"] is True and calls == [("new", None)]
    assert "new" in res["message"]


def test_rotation_start_parses_seconds():
    calls = _fake_tor()
    kt.run_kali_tool(name="tor_identity_rotation", command="start 5")
    assert calls == [("start", 5)]


def test_rotation_start_default_when_no_number():
    calls = _fake_tor()
    kt.run_kali_tool(name="tor_identity_rotation", command="rotate")
    assert calls == [("start", 30)]


def test_rotation_stop_and_status():
    calls = _fake_tor()
    kt.run_kali_tool(name="tor_identity_rotation", command="stop")
    kt.run_kali_tool(name="tor_identity_rotation", command="status")
    assert calls == [("stop", None), ("status", None)]


def test_dry_run_does_not_call_engine():
    calls = _fake_tor()
    res = kt.run_kali_tool(name="tor_new_identity", dry_run=True)
    assert res["dry_run"] is True and calls == []


def test_catalog_keywords_discoverable():
    names = {t["tool"] if "tool" in t else t.get("name") for t in kt.discover_kali_tools("new identity", 50)}
    assert "tor_new_identity" in names
    names2 = {t.get("tool") or t.get("name") for t in kt.discover_kali_tools("stop changing my identity", 50)}
    assert "tor_identity_rotation" in names2


def test_engine_missing_is_plain_message():
    sys.modules.pop("spectranox_tor_identity", None)
    orig = kt._load_sibling
    kt._load_sibling = lambda n: (_ for _ in ()).throw(ImportError("nope"))
    try:
        res = kt.run_kali_tool(name="tor_new_identity")
    finally:
        kt._load_sibling = orig
    assert res["ok"] is False
    assert "/" not in res["error"] and "ImportError" not in res["error"] and "nope" not in res["error"]
