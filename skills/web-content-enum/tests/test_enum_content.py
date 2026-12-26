import json

import pytest


def test_missing_tool_exits_3(mod, tmp_path, monkeypatch):
    monkeypatch.setattr(mod.shutil, "which", lambda _n: None)
    with pytest.raises(SystemExit) as exc:
        mod.main(["--target", "http://h", "--out", str(tmp_path)])
    assert exc.value.code == 3


def test_split_separates_protected(mod):
    routes, protected = mod.split_routes([
        {"url": "http://h/a", "status": 200, "length": 10},
        {"url": "http://h/admin", "status": 401, "length": 0},
        {"url": "http://h/x", "status": 403, "length": 0},
        {"url": "http://h/b", "status": 302, "length": 5},
    ])
    assert [r["url"] for r in routes] == ["http://h/a", "http://h/b"]
    assert [p["url"] for p in protected] == ["http://h/admin", "http://h/x"]


def test_url_template_keeps_query(mod):
    assert mod.build_url_template("http://h/app/?x=1") == "http://h/app/FUZZ?x=1"


def test_bad_scheme_exits_2(mod, tmp_path):
    with pytest.raises(SystemExit) as exc:
        mod.main(["--target", "ftp://h", "--out", str(tmp_path)])
    assert exc.value.code == 2


def test_soft404_applies_fs_and_ffuf_failure_exits_4(mod, tmp_path, monkeypatch):
    wl = tmp_path / "w.txt"
    wl.write_text("a\n")
    out = tmp_path / "out"
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(mod, "soft404_probe", lambda *a, **k: {"status": 200, "size": 4242})

    seen = []

    def fake_run(cmd, timeout, log):
        seen.append(cmd)
        log.append({"cmd": cmd, "status": "failed" if cmd[0] == "ffuf" else "ok"})
        return cmd[0] != "ffuf", ""

    monkeypatch.setattr(mod, "run", fake_run)

    with pytest.raises(SystemExit) as exc:
        mod.main(["--target", "http://h", "--out", str(out), "--wordlist", str(wl)])
    assert exc.value.code == 4

    ffuf_cmd = next(c for c in seen if c[0] == "ffuf")
    assert "-fs" in ffuf_cmd
    assert "4242" in ffuf_cmd
    body = json.loads((out / "evidence.json").read_text())
    assert body["ffuf_ok"] is False
    assert body["nuclei_ok"] is True
    assert "ffuf_ok: False" in (out / "evidence.txt").read_text()


def test_no_soft404_skips_probe(mod, tmp_path, monkeypatch):
    wl = tmp_path / "w.txt"
    wl.write_text("a\n")
    out = tmp_path / "out"
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    called = []
    monkeypatch.setattr(mod, "soft404_probe", lambda *a, **k: called.append(1) or {"status": 200, "size": 1})
    seen = []

    def fake_run(cmd, timeout, log):
        seen.append(cmd)
        return True, ""

    monkeypatch.setattr(mod, "run", fake_run)
    mod.main(["--target", "http://h", "--out", str(out), "--wordlist", str(wl), "--no-soft404"])

    assert called == []
    assert "-fs" not in next(c for c in seen if c[0] == "ffuf")


def test_soft401_is_recorded(mod, tmp_path, monkeypatch):
    wl = tmp_path / "w.txt"
    wl.write_text("a\n")
    out = tmp_path / "out"
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(mod, "soft404_probe", lambda *a, **k: {"status": 401, "size": 12})
    monkeypatch.setattr(mod, "run", lambda c, t, lg: (True, ""))

    mod.main(["--target", "http://h", "--out", str(out), "--wordlist", str(wl)])

    body = json.loads((out / "evidence.json").read_text())
    assert body["soft_401"] is True


def test_force_required_on_existing_evidence(mod, tmp_path, monkeypatch, capsys):
    wl = tmp_path / "w.txt"
    wl.write_text("a\n")
    out = tmp_path / "out"
    out.mkdir()
    (out / "evidence.json").write_text("{}")
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(mod, "soft404_probe", lambda *a, **k: None)
    monkeypatch.setattr(mod, "run", lambda c, t, lg: (True, ""))

    mod.main(["--target", "http://h", "--out", str(out), "--wordlist", str(wl)])
    assert "use --force" in capsys.readouterr().out
