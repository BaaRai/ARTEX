import json
import subprocess

import pytest


def test_strip_param_returns_original(mod):
    url, original = mod.strip_param("http://h/p?id=42&b=2", "id")
    assert original == "42"
    assert "id=" not in url
    assert "b=2" in url


def test_render_body_replaces_and_appends(mod):
    assert mod.render_body("id=1&x=2", "id", "'") == "id=%27&x=2"
    assert mod.render_body("x=2", "id", "'") == "x=2&id=%27"
    assert mod.render_body("", "id", "'") == "id=%27"


def test_post_puts_param_only_in_body(mod, monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, "corpo\n200 0.01", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    mod.probe("http://h/p", "POST", "id", "'", None, [], 10)
    cmd = captured["cmd"]
    assert "--data-binary" in cmd
    assert cmd[cmd.index("--data-binary") + 1] == "id=%27"
    assert cmd[-1] == "http://h/p"


def test_get_puts_param_only_in_query(mod, monkeypatch):
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return subprocess.CompletedProcess(cmd, 0, "corpo\n200 0.01", "")

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    mod.probe("http://h/p?x=1", "GET", "id", "7", None, [], 10)
    assert captured["cmd"][-1] == "http://h/p?x=1&id=7"
    assert "--data-binary" not in captured["cmd"]


def test_baseline_uses_original_value(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda _n: "/usr/bin/sqlmap")
    calls = []

    def fake_probe(base_url, method, param, value, *rest):
        calls.append(value)
        return {"status": 200, "length": 100, "body": "", "elapsed": 0.1, "timeout": False}

    monkeypatch.setattr(mod, "probe", fake_probe)
    mod.main(["--target", "http://h/p?id=42", "--param", "id",
              "--out", str(tmp_path), "--baseline-reps", "2"])
    assert set(calls[:2]) == {"42"}


def test_sqlmap_timeout_still_writes_evidence(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda _n: "/usr/bin/sqlmap")
    monkeypatch.setattr(
        mod, "probe",
        lambda *a, **k: {"status": 200, "length": 100, "body": "SQLSTATE[HY000]: General error",
                         "elapsed": 0.1, "timeout": False},
    )

    captured = {}

    def boom(cmd, **kwargs):
        captured["cmd"] = cmd
        raise subprocess.TimeoutExpired(cmd="sqlmap", timeout=1)

    monkeypatch.setattr(mod.subprocess, "run", boom)
    mod.main(["--target", "http://h/p?id=1", "--param", "id", "--out", str(tmp_path)])

    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["confirmed"] is True
    assert body["sqlmap_rc"] == "timeout"
    assert captured["cmd"][captured["cmd"].index("-p") + 1] == "id"
    assert "--param" not in captured["cmd"]
    assert (tmp_path / "evidence.txt").exists()


def test_unstable_baseline_exits_2_without_sqlmap(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda _n: "/usr/bin/sqlmap")
    state = {"n": 0}

    def fake_probe(*a, **k):
        state["n"] += 1
        return {"status": 200, "length": 100 + state["n"], "body": "",
                "elapsed": 0.1, "timeout": False}

    monkeypatch.setattr(mod, "probe", fake_probe)
    with pytest.raises(SystemExit) as exc:
        mod.main(["--target", "http://h/p?id=1", "--param", "id", "--out", str(tmp_path)])
    assert exc.value.code == 2
    assert not (tmp_path / "evidence.json").exists()


def test_no_signal_does_not_run_sqlmap(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda _n: "/usr/bin/sqlmap")
    monkeypatch.setattr(
        mod, "probe",
        lambda *a, **k: {"status": 200, "length": 100, "body": "ok",
                         "elapsed": 0.1, "timeout": False},
    )
    mod.main(["--target", "http://h/p?id=1", "--param", "id", "--out", str(tmp_path)])
    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["confirmed"] is False
    assert body["sqlmap_ran"] is False


def test_data_requires_post(mod, tmp_path):
    with pytest.raises(SystemExit) as exc:
        mod.main(["--target", "http://h/p", "--param", "id", "--data", "id=1",
                  "--out", str(tmp_path)])
    assert exc.value.code == 2
