"""detect_action_intent routes new/latest wallpaper requests with avoid_previous and a clean query."""
import importlib.util
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("spectranox_cli_mod", os.path.join(_HERE, "spectranox-cli.py"))
_cli = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cli)
detect = _cli.detect_action_intent


def test_plain_wallpaper_is_not_fresh():
    r = detect("set wallpaper of narendra modi")
    assert r and r["tool"] == "set_wallpaper"
    assert r["query"] == "narendra modi"
    assert r.get("avoid_previous") is False


def test_new_wallpaper_is_fresh_and_clean():
    r = detect("new wallpaper of narendra modi")
    assert r["tool"] == "set_wallpaper"
    assert r["query"] == "narendra modi"
    assert r["avoid_previous"] is True


def test_latest_verbless_triggers_and_is_fresh():
    r = detect("latest modi wallpaper")
    assert r and r["tool"] == "set_wallpaper"
    assert r["query"] == "modi"
    assert r["avoid_previous"] is True


def test_different_is_fresh():
    r = detect("apply a different wallpaper of nature")
    assert r["tool"] == "set_wallpaper"
    assert r["query"] == "nature"
    assert r["avoid_previous"] is True


def test_change_to_topic_not_fresh():
    r = detect("change my desktop wallpaper to cyberpunk city")
    assert r["tool"] == "set_wallpaper"
    assert r["query"] == "cyberpunk city"
    assert r.get("avoid_previous") is False


def test_reset_still_works():
    r = detect("reset wallpaper to default")
    assert r["tool"] == "set_wallpaper" and r.get("reset") is True
