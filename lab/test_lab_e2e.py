"""Validação ponta a ponta dos três scripts contra o laboratório base."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path("/skills")
WEB = "http://web:5000"
SMB = "172.28.0.21"
DC = "172.28.0.10"
DC_PASS = "LabPassw0rd!"

pytestmark = pytest.mark.lab


def run_skill(script, *args, timeout=600):
    cmd = [sys.executable, str(ROOT / "skills" / script), *args]
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False
    )


def evidence(out):
    return json.loads((Path(out) / "evidence.json").read_text())


def test_enum_content_separates_soft404_and_protected(tmp_path):
    out = tmp_path / "enum"
    proc = run_skill(
        "web-content-enum/scripts/enum_content.py",
        "--target",
        WEB,
        "--out",
        str(out),
        "--wordlist",
        "/opt/wordlists/common.txt",
    )
    assert proc.returncode in (0, 4), proc.stderr
    body = evidence(out)
    assert body["soft404"]["status"] == 200
    assert body["soft404"]["size"] > 0
    assert any(r["url"].endswith("/api/item") for r in body["routes"])
    assert any(
        p["url"].endswith("/admin") and p["status"] == 401
        for p in body["protected_routes"]
    )
    assert any(
        p["url"].endswith("/private") and p["status"] == 403
        for p in body["protected_routes"]
    )


def test_validate_sqli_confirms_and_runs_sqlmap(tmp_path):
    out = tmp_path / "sqli"
    proc = run_skill(
        "sqli-discovery/scripts/validate_sqli.py",
        "--target",
        f"{WEB}/api/item?id=1",
        "--param",
        "id",
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["baseline"]["value"] == "1"
    assert body["confirmed"] is True
    assert body["confirmation"]["strong"] >= 1
    assert body["sqlmap_ran"] is True
    assert body["sqlmap_rc"] == 0


def test_validate_sqli_post_puts_param_in_body(tmp_path):
    out = tmp_path / "sqli-post"
    proc = run_skill(
        "sqli-discovery/scripts/validate_sqli.py",
        "--target",
        f"{WEB}/api/item",
        "--param",
        "id",
        "--method",
        "POST",
        "--data",
        "id=1",
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    assert evidence(out)["confirmed"] is True


def test_enum_ad_dc_full_chain(tmp_path):
    out = tmp_path / "dc"
    proc = run_skill(
        "smb-ad-enum/scripts/enum_ad.py",
        "--target",
        DC,
        "--domain",
        "CORP.LOCAL",
        "--user",
        "Administrator",
        "--password",
        DC_PASS,
        "--bloodhound",
        "--dns-server",
        "172.28.0.53",
        "--out",
        str(out),
        timeout=900,
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["has_creds"] is True
    assert body["secretsdump_ran"] is True
    assert "Dumping Domain Credentials" in body["secretsdump_tail"]
    assert isinstance(body["secretsdump_ok"], bool)
    assert body["bloodhound_ran"] is True
    assert body["bloodhound_files"]


def test_enum_ad_null_session_relay(tmp_path):
    out = tmp_path / "smb"
    proc = run_skill(
        "smb-ad-enum/scripts/enum_ad.py",
        "--target",
        SMB,
        "--domain",
        "WORKGROUP",
        "--out",
        str(out),
    )
    assert proc.returncode == 0, proc.stderr
    body = evidence(out)
    assert body["smb_signing_disabled"] is True
    assert body["relay_candidate"] is True
    assert body["stopped_at"].startswith("shares")
    assert body["secretsdump_ran"] is False
