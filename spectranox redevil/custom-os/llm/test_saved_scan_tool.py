"""read_saved_scan returns a real saved report by host, and refuses to pass off another site's scan."""
import importlib.util
import os
import sys
import tempfile
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


kt = _load("spectranox_kali_tools")


def _scans(tmp, files):
    d = Path(tmp) / "docs" / "scans"
    d.mkdir(parents=True, exist_ok=True)
    for fname, body in files.items():
        (d / fname).write_text(body, encoding="utf-8")
    kt._saved_scans_dir = lambda: d
    return d


def test_host_parsing():
    assert kt._host_from_command("read-saved-scan --host instagram.com") == "instagram.com"
    assert kt._host_from_command("read-saved-scan --host https://instagram.com/stuff") == "instagram.com"
    assert kt._host_from_command("skillsuprise.com") == "skillsuprise.com"
    assert kt._host_from_command("") == ""


def test_unscanned_site_is_not_answered_from_another(tmp_path):
    _scans(tmp_path, {"skillsuprise.com-20261224-101010.md": "# Scan of skillsuprise.com\nport 443 open\n"})
    res = kt.run_kali_tool(name="read_saved_scan", command="read-saved-scan --host instagram.com")
    assert res["ok"] is True and res["saved"] is False and res["host"] == "instagram.com"
    assert "no saved scan for instagram.com" in res["message"].lower()
    assert "skillsuprise.com" in res["message"]          # tells the truth about what DOES exist
    assert "port 443" not in res["message"]               # never leaks the other site's findings


def test_known_site_returns_newest_real_report(tmp_path):
    _scans(tmp_path, {
        "skillsuprise.com-20261223-090000.md": "# OLD scan\n",
        "skillsuprise.com-20261224-101010.md": "# NEW scan of skillsuprise.com\nSQLi suspected\n",
    })
    res = kt.run_kali_tool(name="read_saved_scan", command="read-saved-scan --host skillsuprise.com")
    assert res["saved"] is True
    assert res["report_file"] == "skillsuprise.com-20261224-101010.md"
    assert "SQLi suspected" in res["message"] and "OLD scan" not in res["message"]


def test_no_host_lists_available(tmp_path):
    _scans(tmp_path, {"skillsuprise.com-20261224-101010.md": "x"})
    res = kt.run_kali_tool(name="read_saved_scan", command="")
    assert res["ok"] is True and "skillsuprise.com" in res["message"]


def test_empty_store_is_honest(tmp_path):
    _scans(tmp_path, {})
    res = kt.run_kali_tool(name="read_saved_scan", command="read-saved-scan --host anything.com")
    assert res["saved"] is False and "no scans have been saved yet" in res["message"].lower()


def test_discoverable_by_keyword():
    names = {t.get("tool") or t.get("name") for t in kt.discover_kali_tools("do you have a saved scan", 50)}
    assert "read_saved_scan" in names
