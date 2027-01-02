import json

import pytest


def test_signing_regex_variants(mod):
    assert mod.signing_disabled("SMB  10.0.0.5  (signing:False)")
    assert mod.signing_disabled("SMB Signing: Disabled")
    assert not mod.signing_disabled("(signing:True)")


def test_signing_enabled_output_does_not_trigger_unsupported_fallback(
    mod, monkeypatch, tmp_path
):
    cmds = []
    monkeypatch.setattr(
        mod,
        "run",
        lambda cmd, outdir, timeout, log: cmds.append(cmd) or "(signing:True)",
    )

    disabled, output = mod.detect_signing("nxc", "dc", [], tmp_path, 10, [])

    assert disabled is False
    assert "signing:True" in output
    assert len(cmds) == 1


def test_secretsdump_uses_positional_target_and_just_dc_user(
    mod, monkeypatch, tmp_path
):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    cmds = []

    def fake_run(cmd, outdir, timeout, log):
        cmds.append(cmd)
        return "Share  READ" if "--shares" in cmd else "(signing:True)"

    monkeypatch.setattr(mod, "run", fake_run)
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "s3nha",
            "--out",
            str(tmp_path),
        ]
    )

    sd = next(c for c in cmds if c[0].endswith("impacket-secretsdump"))
    assert "-target" not in sd
    assert sd[-1] == "corp.local/bob:s3nha@10.0.0.5"
    assert "-just-dc-user" in sd
    assert "-target-ip" not in sd


def test_secretsdump_uses_pip_console_script(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(
        mod.shutil,
        "which",
        lambda name: (
            "/usr/bin/nxc"
            if name == "nxc"
            else "/usr/local/bin/secretsdump.py"
            if name == "secretsdump.py"
            else None
        ),
    )
    cmds = []
    monkeypatch.setattr(
        mod, "run", lambda cmd, outdir, timeout, log: cmds.append(cmd) or ""
    )

    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "safe",
            "--out",
            str(tmp_path),
        ]
    )

    sd = next(c for c in cmds if c[0].endswith("secretsdump.py"))
    assert sd[-1] == "corp.local/bob:safe@10.0.0.5"


@pytest.mark.parametrize(
    ("output", "status", "expected"),
    [
        ("[*] Dumping Domain Credentials\n", "ok", True),
        ("[*] Dumping Domain Credentials\n[-] DRSUAPI failed\n", "ok", False),
        ("", "timeout", False),
    ],
)
def test_secretsdump_status_is_explicit(
    mod, monkeypatch, tmp_path, output, status, expected
):
    monkeypatch.setattr(mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(cmd, outdir, timeout, log):
        if "-just-dc-user" in cmd:
            log.append({"status": status, "rc": 0})
            return output
        log.append({"status": "ok", "rc": 0})
        return "(signing:True)"

    monkeypatch.setattr(mod, "run", fake_run)
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "safe",
            "--out",
            str(tmp_path),
        ]
    )

    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["secretsdump_ran"] is True
    assert body["secretsdump_ok"] is expected


def test_target_ip_added_for_hostname(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(mod, "resolve", lambda _h: "10.0.0.5")
    cmds = []
    monkeypatch.setattr(
        mod, "run", lambda c, o, t, lg: cmds.append(c) or "(signing:True)"
    )
    mod.main(
        [
            "--target",
            "dc.corp.local",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "x",
            "--out",
            str(tmp_path),
        ]
    )
    sd = next(c for c in cmds if c[0].endswith("impacket-secretsdump"))
    assert sd[sd.index("-target-ip") + 1] == "10.0.0.5"
    assert sd[-1] == "corp.local/bob:x@dc.corp.local"


def test_relay_candidate_survives_null_session(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")

    def fake_run(cmd, outdir, timeout, log):
        return (
            "Share  READ  Public"
            if "--shares" in cmd
            else "SMB  10.0.0.5  (signing:False)"
        )

    monkeypatch.setattr(mod, "run", fake_run)
    mod.main(["--target", "10.0.0.5", "--domain", "corp.local", "--out", str(tmp_path)])

    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["relay_candidate"] is True
    assert body["stopped_at"].startswith("shares")
    assert "relay_candidate: True" in (tmp_path / "evidence.txt").read_text()


def test_no_share_no_relay(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(
        mod, "run", lambda c, o, t, lg: "" if "--shares" in c else "(signing:False)"
    )
    mod.main(["--target", "10.0.0.5", "--domain", "corp.local", "--out", str(tmp_path)])
    assert (
        json.loads((tmp_path / "evidence.json").read_text())["relay_candidate"] is False
    )


def test_username_without_secret_is_not_usable_credentials(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(mod, "run", lambda c, o, t, lg: "SMB (signing:False)")

    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--out",
            str(tmp_path),
        ]
    )

    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["has_creds"] is False
    assert body["secretsdump_ran"] is False
    assert body["stopped_at"].startswith("shares")


def test_unsafe_password_flagged(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    cmds = []
    monkeypatch.setattr(
        mod, "run", lambda c, o, t, lg: cmds.append(c) or "(signing:True)"
    )
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "a@b:c",
            "--out",
            str(tmp_path),
        ]
    )
    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["sd_target_unsafe"] is True
    assert body["secretsdump_ran"] is False
    assert "secretsdump_skip" in body
    assert not any(c[0].endswith("secretsdump") for c in cmds)


def test_bloodhound_skipped_without_creds(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    monkeypatch.setattr(mod, "run", lambda c, o, t, lg: "(signing:True)")
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--bloodhound",
            "--out",
            str(tmp_path),
        ]
    )
    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["bloodhound_ran"] is False
    assert "sem credencial" in body["bloodhound_skip"]


def test_bloodhound_skipped_without_binary(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(
        mod.shutil, "which", lambda n: "/usr/bin/nxc" if n == "nxc" else None
    )
    monkeypatch.setattr(mod, "run", lambda c, o, t, lg: "(signing:True)")
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "x",
            "--bloodhound",
            "--out",
            str(tmp_path),
        ]
    )
    assert (
        json.loads((tmp_path / "evidence.json").read_text())["bloodhound_skip"]
        == "bloodhound-python ausente"
    )


def test_bloodhound_runs_with_creds(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    cmds = []

    def fake_run(cmd, outdir, timeout, log, cwd=None):
        cmds.append(cmd)
        if cmd[0] == "bloodhound-python":
            (cwd / "x.zip").write_text("zip")
            return "done"
        return "(signing:True)"

    monkeypatch.setattr(mod, "run", fake_run)
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "x",
            "--bloodhound",
            "--dns-server",
            "10.0.0.53",
            "--out",
            str(tmp_path),
        ]
    )
    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["bloodhound_ran"] is True
    assert body["bloodhound_files"] == ["x.zip"]
    command = next(cmd for cmd in cmds if cmd[0] == "bloodhound-python")
    assert command[command.index("-ns") + 1] == "10.0.0.53"


def test_no_secretsdump_flag(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda n: f"/usr/bin/{n}")
    cmds = []
    monkeypatch.setattr(
        mod, "run", lambda c, o, t, lg: cmds.append(c) or "(signing:True)"
    )
    mod.main(
        [
            "--target",
            "10.0.0.5",
            "--domain",
            "corp.local",
            "--user",
            "bob",
            "--password",
            "x",
            "--no-secretsdump",
            "--out",
            str(tmp_path),
        ]
    )
    assert not any(c[0] == "impacket-secretsdump" for c in cmds)
    body = json.loads((tmp_path / "evidence.json").read_text())
    assert body["secretsdump_skip"] == "--no-secretsdump"
    assert body["secretsdump_ok"] is None


def test_missing_smb_tool_exits_3(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod.shutil, "which", lambda _n: None)
    with pytest.raises(SystemExit) as exc:
        mod.main(
            ["--target", "10.0.0.5", "--domain", "corp.local", "--out", str(tmp_path)]
        )
    assert exc.value.code == 3
