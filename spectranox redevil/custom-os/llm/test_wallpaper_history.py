"""A normal 'wallpaper of X' is remembered, so a later 'new wallpaper of X' picks a different image.

Regression for the bug the VM check caught: history was recorded only on avoid_previous runs, so the
first normal apply was never noted and the next "new one" re-fetched the identical image.
"""
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


o = _load("spectranox_os_actions")

CANDS = [
    {"url": "https://img/one.jpg", "source": "test", "title": "one"},
    {"url": "https://img/two.jpg", "source": "test", "title": "two"},
]


def _wire(monkeypatch, tmp_path):
    monkeypatch.setattr(o, "_wallpaper_history_path", lambda: tmp_path / "wp-history.json")
    monkeypatch.setattr(o, "search_internet_images", lambda *a, **k: list(CANDS))

    def fake_dl(url, dest, **k):
        name = url.rsplit("/", 1)[-1]
        return {"path": f"/d/{name}", "url": url, "width": 1920, "height": 1080, "size_bytes": 1000}

    monkeypatch.setattr(o, "download_verified_image", fake_dl)
    monkeypatch.setattr(o, "apply_wallpaper_file", lambda p, *a, **k: {"ok": True, "path": str(p)})


def _run(q, avoid=False):
    return o.set_wallpaper_workflow(query=q, source="internet", avoid_previous=avoid,
                                    wallpaper_dir="/tmp/wp", allow_internet=True, max_download_mb=20)


def test_normal_then_new_gives_a_different_image(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path)
    r1 = _run("modi")                 # normal request
    r2 = _run("modi", avoid=True)     # "new / latest one"
    assert r1["path"] == "/d/one.jpg"
    assert r2["path"] == "/d/two.jpg"          # skipped the one already shown
    assert r1["path"] != r2["path"]


def test_first_normal_apply_is_remembered(monkeypatch, tmp_path):
    _wire(monkeypatch, tmp_path)
    _run("modi")
    hist = o._load_wallpaper_history().get(o._normalize_wallpaper_query("modi"), [])
    assert "/d/one.jpg" in hist and "https://img/one.jpg" in hist
