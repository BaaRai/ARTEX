"""Validação ponta a ponta contra host membro de domínio."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path("/skills")
DC = "172.28.0.10"
MEMBER = "172.28.0.22"
DOMAIN = "CORP.LOCAL"
ADMIN_PASS = "LabPassw0rd!"
SVC_PASS = "SvcLab#2026"

pytestmark = pytest.mark.lab


def run_skill(script, *args, timeout=900):
    cmd = [sys.executable, str(ROOT / "skills" / script), *args]
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False
    )


def evidence(out):
    return json.loads((Path(out) / "evidence.json").read_text())


def test_member_host_is_relay_candidate(tmp_path):
    out = tmp_path / "member"
    proc = run_skill(
        "smb-ad-enum/scripts/enum_ad.py",
        "--target",
        MEMBER,
        "--domain",
        DOMAIN,
        "--user",
        "Administrator",
        "--password",
        ADMIN_PASS,
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["smb_signing_disabled"] is True
    assert body["relay_candidate"] is True
    assert "financeiro" in body["shares_raw"].lower()


def test_member_null_session_no_share_is_not_relay(tmp_path):
    out = tmp_path / "member-anon"
    proc = run_skill(
        "smb-ad-enum/scripts/enum_ad.py",
        "--target",
        MEMBER,
        "--domain",
        DOMAIN,
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["smb_signing_disabled"] is True
    assert body["relay_candidate"] is False
    assert body["stopped_at"].startswith("shares")


def test_domain_admin_dcsync_and_bloodhound(tmp_path):
    out = tmp_path / "svc"
    proc = run_skill(
        "smb-ad-enum/scripts/enum_ad.py",
        "--target",
        DC,
        "--domain",
        DOMAIN,
        "--user",
        "svc.lab",
        "--password",
        SVC_PASS,
        "--bloodhound",
        "--dns-server",
        "172.28.0.53",
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["secretsdump_ran"] is True
    assert isinstance(body["secretsdump_ok"], bool)
    assert body["bloodhound_ran"] is True
    assert any(f.endswith(".zip") for f in body["bloodhound_files"])


def test_no_secretsdump_keeps_bloodhound(tmp_path):
    out = tmp_path / "quiet"
    proc = run_skill(
        "smb-ad-enum/scripts/enum_ad.py",
        "--target",
        DC,
        "--domain",
        DOMAIN,
        "--user",
        "svc.lab",
        "--password",
        SVC_PASS,
        "--no-secretsdump",
        "--bloodhound",
        "--dns-server",
        "172.28.0.53",
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["secretsdump_ran"] is False
    assert body["secretsdump_ok"] is None
    assert body["secretsdump_skip"] == "--no-secretsdump"
    assert body["bloodhound_ran"] is True
