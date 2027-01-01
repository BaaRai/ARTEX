"""Tests for the tool collections engine (spectranox_arsenal.py). No network, no root."""
import io
import json
import os
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spectranox_arsenal as A  # noqa: E402

TOOLS = {
    "collections": {"malware": {"title": "Malware analysis"}, "privacy": {"title": "Privacy"}},
    "tools": {
        "alpha": {"desc": "Looks inside office files", "in": ["malware"], "route": "pip", "pip": "alpha==1.0",
                  "commands": {"alpha": "alpha"}},
        "beta-scan": {"desc": "Network scanner", "in": ["malware", "privacy"], "route": "apt", "apt": "beta-scan"},
        "gamma": {"desc": "Part of the system", "in": ["privacy"], "route": "base"},
        "delta": {"desc": "Needs another system", "in": ["privacy"], "route": "none", "why": "it needs another system"},
        "wipe": {"desc": "Memory wipe at shutdown", "in": ["privacy"], "route": "feature", "spectranox": "spectranox-harden"},
        "script-tool": {"desc": "A single script", "in": ["malware"], "route": "script",
                        "url": "https://example.invalid/x.py", "sha256": "0" * 64, "entry": "x.py",
                        "interpreter": "python3", "commands": {"script-tool": "x.py"}},
    },
}


@pytest.fixture()
def arsenal(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    (data / "tools.json").write_text(json.dumps(TOOLS), encoding="utf-8")
    monkeypatch.setattr(A, "DATA_DIRS", [data])
    monkeypatch.setattr(A, "TOOLS_ROOT", tmp_path / "tools")
    monkeypatch.setattr(A, "STATE_FILE", tmp_path / "state" / "fetched.json")
    monkeypatch.setenv("SPECTRANOX_TOOLS_ROOT", str(tmp_path / "tools"))
    monkeypatch.setattr(A, "_detail", lambda *a, **k: None)
    monkeypatch.setattr(A, "_package_installed", lambda package: False)
    A._CACHE.clear()
    yield A
    A._CACHE.clear()


def test_the_list_loads_and_names_are_valid(arsenal):
    assert set(arsenal.tools()) == set(TOOLS["tools"])
    assert all(arsenal.NAME_RE.fullmatch(name) for name in arsenal.tools())


def test_where_says_the_state_of_each_route(arsenal):
    t = arsenal.tools()
    assert arsenal.where("alpha", t["alpha"], {}) == "fetch"
    assert arsenal.where("alpha", t["alpha"], {"alpha": {}}) == "here"
    assert arsenal.where("beta-scan", t["beta-scan"], {}) == "package"
    assert arsenal.where("gamma", t["gamma"], {}) == "here"
    assert arsenal.where("delta", t["delta"], {}) == "no"
    assert arsenal.where("wipe", t["wipe"], {}) == "feature"


def test_an_installed_package_counts_as_here(arsenal, monkeypatch):
    monkeypatch.setattr(arsenal, "_package_installed", lambda package: package == "beta-scan")
    assert arsenal.where("beta-scan", arsenal.tools()["beta-scan"], {}) == "here"


def test_search_puts_name_matches_first(arsenal):
    names = [name for name, _ in arsenal.search("scan")]
    assert names[0] == "beta-scan"
    assert [name for name, _ in arsenal.search("office")] == ["alpha"]
    assert arsenal.search("") == []


def test_missing_list_is_one_plain_sentence(arsenal, monkeypatch, tmp_path):
    monkeypatch.setattr(arsenal, "DATA_DIRS", [tmp_path / "nowhere"])
    arsenal._CACHE.clear()
    with pytest.raises(arsenal.ArsenalError) as fault:
        arsenal.tools()
    assert str(fault.value) == arsenal.MSG_LIST_MISSING


def test_damaged_list_is_one_plain_sentence(arsenal, tmp_path):
    (tmp_path / "data" / "tools.json").write_text("{not json", encoding="utf-8")
    arsenal._CACHE.clear()
    with pytest.raises(arsenal.ArsenalError) as fault:
        arsenal.tools()
    assert str(fault.value) == arsenal.MSG_LIST_DAMAGED


def test_a_recipe_path_cannot_leave_the_tool_folder(arsenal, tmp_path):
    base = tmp_path / "tools" / "x"
    base.mkdir(parents=True)
    assert arsenal._inside(base, "bin/run") == (base / "bin/run").resolve()
    for trick in ("../other", "/etc/passwd", "a/../../b"):
        with pytest.raises(arsenal.ArsenalError):
            arsenal._inside(base, trick)


def test_download_refuses_plain_http_and_missing_hash(arsenal, tmp_path):
    with pytest.raises(arsenal.ArsenalError):
        arsenal._download("http://example.invalid/x", tmp_path / "x", "0" * 64)
    with pytest.raises(arsenal.ArsenalError):
        arsenal._download("file:///etc/passwd", tmp_path / "x", "0" * 64)
    with pytest.raises(arsenal.ArsenalError):
        arsenal._download("https://example.invalid/x", tmp_path / "x", "")
    assert not (tmp_path / "x").exists()


def test_a_download_with_the_wrong_hash_is_thrown_away(arsenal, tmp_path, monkeypatch):
    class Reply(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(arsenal.urllib.request, "urlopen", lambda *a, **k: Reply(b"not the checked file"))
    with pytest.raises(arsenal.ArsenalError) as fault:
        arsenal._download("https://example.invalid/x", tmp_path / "x", "0" * 64)
    assert str(fault.value) == arsenal.MSG_WRONG_FILE
    assert not (tmp_path / "x").exists()


def test_a_download_with_the_right_hash_is_kept(arsenal, tmp_path, monkeypatch):
    import hashlib
    body = b"print('hello')\n"

    class Reply(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(arsenal.urllib.request, "urlopen", lambda *a, **k: Reply(body))
    arsenal._download("https://example.invalid/x.py", tmp_path / "x.py", hashlib.sha256(body).hexdigest())
    assert (tmp_path / "x.py").read_bytes() == body


def test_an_archive_that_writes_outside_is_refused(arsenal, tmp_path):
    tool = tmp_path / "tools" / "t"
    tool.mkdir(parents=True)
    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as bundle:
        bundle.writestr("../../escaped.txt", "x")
    with pytest.raises(arsenal.ArsenalError):
        arsenal._unpack(bad_zip, tool, "zip")
    bad_tar = tmp_path / "bad.tar"
    with tarfile.open(bad_tar, "w") as bundle:
        info = tarfile.TarInfo("link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc"
        bundle.addfile(info)
    with pytest.raises(arsenal.ArsenalError):
        arsenal._unpack(bad_tar, tool, "tar")
    assert not (tmp_path / "escaped.txt").exists()


def test_a_good_archive_is_unpacked_and_removed(arsenal, tmp_path):
    tool = tmp_path / "tools" / "t"
    tool.mkdir(parents=True)
    good = tool / ".download.zip"
    with zipfile.ZipFile(good, "w") as bundle:
        bundle.writestr("pkg/run.sh", "#!/bin/sh\necho hi\n")
    arsenal._unpack(good, tool, "zip")
    assert (tool / "pkg/run.sh").is_file() and not good.exists()


def test_starter_is_a_small_shell_file_and_refuses_odd_names(arsenal, tmp_path):
    tool = tmp_path / "tools" / "t"
    tool.mkdir(parents=True)
    path = arsenal._starter("my-tool", tool / "x.py", "python3", tool)
    text = path.read_text()
    assert text.startswith("#!/bin/sh\n") and f'exec python3 "{tool / "x.py"}" "$@"' in text
    if os.name != "nt":
        assert os.access(path, os.X_OK)
    for odd in ("../x", "a b", "a;b", ""):
        with pytest.raises(arsenal.ArsenalError):
            arsenal._starter(odd, tool / "x.py", "", tool)


def test_install_of_an_unknown_tool_says_so(arsenal, monkeypatch):
    monkeypatch.setitem(sys.modules, "spectranox_blackarch", None)
    worked, sentence = arsenal.install_one("no-such-tool")
    assert not worked and sentence == arsenal.MSG_NOT_KNOWN


def test_install_of_a_system_part_and_of_an_impossible_tool(arsenal):
    assert arsenal.install_one("gamma")[0] is True
    assert arsenal.install_one("wipe") == (True, "already part of Spectranox: spectranox-harden")
    assert arsenal.install_one("delta") == (False, "it needs another system")


def test_a_failed_fetch_leaves_nothing_behind(arsenal, tmp_path, monkeypatch):
    def fail(step, command, **kw):
        raise arsenal.ArsenalError("The step did not work.")
    monkeypatch.setattr(arsenal, "_must", fail)
    worked, sentence = arsenal.install_one("alpha")
    assert not worked and sentence == "The step did not work."
    assert not (tmp_path / "tools" / "alpha").exists()
    assert arsenal.state() == {}


def test_a_fetch_that_works_is_remembered_and_can_be_removed(arsenal, tmp_path, monkeypatch):
    calls = []

    def fake(step, command, **kw):
        calls.append(command)
        if command[1:3] == ["-m", "venv"]:
            (Path(command[3]) / "bin").mkdir(parents=True)
            (Path(command[3]) / "bin" / "alpha").write_text("#!/bin/sh\n")
    monkeypatch.setattr(arsenal, "_must", fake)
    worked, sentence = arsenal.install_one("alpha")
    assert worked and "alpha" in sentence
    assert calls[1][-1] == "alpha==1.0"                      # the fixed version, nothing else
    assert arsenal.state()["alpha"]["commands"] == ["alpha"]
    assert (tmp_path / "tools" / "bin" / "alpha").is_file()
    assert arsenal.where("alpha", arsenal.tools()["alpha"]) == "here"
    assert arsenal.remove_one("alpha") == (True, "removed")
    assert not (tmp_path / "tools" / "alpha").exists() and not (tmp_path / "tools" / "bin" / "alpha").exists()
    assert arsenal.state() == {}


def test_a_tool_that_does_not_start_is_taken_away(arsenal, tmp_path, monkeypatch):
    def fake(step, command, **kw):
        if command[1:3] == ["-m", "venv"]:
            (Path(command[3]) / "bin").mkdir(parents=True)
    monkeypatch.setattr(arsenal, "_must", fake)
    monkeypatch.setattr(arsenal, "_check", lambda record, folder=None: False)
    worked, sentence = arsenal.install_one("alpha")
    assert not worked and "did not start" in sentence
    assert not (tmp_path / "tools" / "alpha").exists() and arsenal.state() == {}


def test_progress_is_said_for_each_tool(arsenal, monkeypatch):
    monkeypatch.setattr(arsenal, "install_one", lambda name, _depth=0: (name != "b", "done" if name != "b" else "no"))
    lines = []
    assert arsenal.install_many(["a", "b", "c", "d"], lines.append) == 1
    assert lines[0].startswith("[1/4   25%] a") and lines[-2].startswith("[4/4  100%] d")
    assert any("NOT DONE" in line for line in lines)


def test_command_lists_collections_and_tools(arsenal, capsys):
    assert arsenal._main(["collections"]) == 0
    out = capsys.readouterr().out
    assert "malware" in out and "Malware analysis" in out
    assert arsenal._main(["list", "privacy"]) == 0
    out = capsys.readouterr().out
    assert "delta" in out and "cannot run here" in out and "part of Spectranox" in out
    assert arsenal._main(["list", "nope"]) == 1
    assert arsenal._main(["info", "wipe"]) == 0
    assert "spectranox-harden" in capsys.readouterr().out
    assert arsenal._main(["info", "nope"]) == 1
    assert arsenal._main(["search", "zzzz"]) == 1


def test_changing_things_needs_root(arsenal, capsys, monkeypatch):
    monkeypatch.setattr(arsenal.os, "geteuid", lambda: 1000, raising=False)
    assert arsenal._main(["install", "alpha"]) == 1
    assert capsys.readouterr().err.strip() == arsenal.MSG_NEEDS_ROOT
    assert arsenal._main(["remove", "alpha"]) == 1


def test_odd_tool_names_are_refused_before_anything_runs(arsenal, capsys, monkeypatch):
    monkeypatch.setattr(arsenal.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(arsenal, "install_one", lambda name, _depth=0: pytest.fail("must not run"))
    assert arsenal._main(["install", "../../etc"]) == 1
    assert "not a tool name" in capsys.readouterr().err


def test_no_message_shows_a_path_or_an_error_name(arsenal):
    for name in dir(arsenal):
        if name.startswith("MSG_"):
            text = getattr(arsenal, name)
            assert "/" not in text.replace("spectranox-arsenal search WORD", "") and "Error" not in text and "Traceback" not in text


@pytest.mark.skipif(os.name == "nt", reason="file rights of Linux")
def test_what_root_fetches_can_be_read_and_started_by_every_user(arsenal, tmp_path, monkeypatch):
    """Seen on a real start of run 42: under root's strict file rights a fetched tool was unreadable."""
    def fake(step, command, **kw):
        if command[1:3] == ["-m", "venv"]:
            (Path(command[3]) / "bin").mkdir(parents=True)
            script = Path(command[3]) / "bin" / "alpha"
            script.write_text("#!/bin/sh\n")
            script.chmod(0o700)
            (Path(command[3]) / "lib.py").write_text("x = 1\n")
            (Path(command[3]) / "lib.py").chmod(0o600)
    monkeypatch.setattr(arsenal, "_must", fake)
    old = os.umask(0o077)
    try:
        assert arsenal.install_one("alpha")[0]
    finally:
        os.umask(old)
    tool = tmp_path / "tools" / "alpha"
    assert (tool.stat().st_mode & 0o777) == 0o755
    assert (tool / "venv" / "bin" / "alpha").stat().st_mode & 0o777 == 0o755
    assert (tool / "venv" / "lib.py").stat().st_mode & 0o777 == 0o644
    assert arsenal.STATE_FILE.stat().st_mode & 0o777 == 0o644
    assert arsenal.STATE_FILE.parent.stat().st_mode & 0o777 == 0o755


def test_a_tool_can_be_asked_for_by_its_package_or_command(arsenal):
    assert arsenal.find_name("beta-scan") == "beta-scan"
    assert arsenal.find_name("x-unknown") == "x-unknown"
    arsenal.tools()["alpha"]["commands"] = {"alpha-cli": "alpha"}
    assert arsenal.find_name("alpha-cli") == "alpha"
    arsenal.tools()["gamma"]["apt"] = "gamma-pkg"
    assert arsenal.find_name("gamma-pkg") == "gamma"


def test_the_package_system_is_asked_once_for_the_whole_overview(arsenal, monkeypatch):
    """Seen on a real start of run 42: one question per tool made the overview take 177 seconds."""
    monkeypatch.undo()
    calls = []

    class Done:
        returncode = 0
        stdout = "ii  beta-scan\nrc  gone\nhi  held-one\nun  never\n"

    def fake_run(command, **kw):
        calls.append(command)
        return Done()
    monkeypatch.setattr(A.subprocess, "run", fake_run)
    A._forget_installed()
    assert A._package_installed("beta-scan") and A._package_installed("held-one")
    assert not A._package_installed("gone") and not A._package_installed("never")
    for _ in range(500):
        A._package_installed("beta-scan")
    assert len(calls) == 1
    A._forget_installed()
    A._package_installed("beta-scan")
    assert len(calls) == 2
    A._forget_installed()
