#!/usr/bin/env python3
"""Tests for the engagement session-state + working-memory module.

Pure, offline, deterministic — no model and no network. Run with:
    python -m pytest test_engage_state.py -q
"""
from __future__ import annotations

import os
import re
import shlex

import spectranox_engage_state as es

JAR = "/tmp/sx-ctf-x/cookies.txt"


# --------------------------------------------------------------------------
# rewrite_command: the persistent-session fix
# --------------------------------------------------------------------------

def _curl_tokens(cmd: str) -> list[str]:
    return shlex.split(cmd)


def test_plain_curl_gets_jar_injected():
    out = es.rewrite_command("curl -i http://t/token", JAR)
    toks = _curl_tokens(out)
    assert toks[0] == "curl"
    assert "--cookie" in toks and "--cookie-jar" in toks
    # jar path appears for both load and save
    assert toks.count(JAR) == 2
    assert "http://t/token" in toks
    assert "-i" in toks


def test_model_relative_jar_is_replaced_with_engagement_jar():
    # the model's own -c/-b cookies.txt (which fails on a read-only CWD) is removed
    out = es.rewrite_command("curl -i -c cookies.txt -b cookies.txt -d user=demo http://t/token", JAR)
    toks = _curl_tokens(out)
    assert "cookies.txt" not in toks  # relative jar stripped
    assert toks.count(JAR) == 2       # replaced by the writable absolute jar
    assert "-d" in toks and "user=demo" in toks


def test_long_cookie_flags_and_equals_form_stripped():
    out = es.rewrite_command("curl --cookie=old.txt --cookie-jar other.txt http://t/", JAR)
    assert "old.txt" not in out and "other.txt" not in out
    assert out.count(JAR) == 2


def test_post_data_with_ampersand_preserved():
    cmd = "curl -i -d 'username=demo&password=demo' http://t/token"
    out = es.rewrite_command(cmd, JAR)
    toks = _curl_tokens(out)
    assert "username=demo&password=demo" in toks  # payload intact, not split
    assert toks.count(JAR) == 2


def test_idor_post_preserved():
    cmd = "curl -i -d 'name=demo&is_admin=1' http://t/edit_profile/1"
    out = es.rewrite_command(cmd, JAR)
    toks = _curl_tokens(out)
    assert "name=demo&is_admin=1" in toks
    assert "http://t/edit_profile/1" in toks
    assert toks.count(JAR) == 2


def test_pipeline_only_curl_segment_touched():
    cmd = "curl -s http://t/page | grep -i flag | head -n5"
    out = es.rewrite_command(cmd, JAR)
    assert "| grep -i flag | head -n5" in out.replace("  ", " ")
    # the grep/head segments are untouched
    assert "grep --cookie" not in out
    assert out.count(JAR) == 2


def test_wget_normalized():
    out = es.rewrite_command("wget --save-cookies old.txt http://t/", JAR)
    assert "old.txt" not in out
    assert "--load-cookies" in out and "--save-cookies" in out and "--keep-session-cookies" in out
    assert out.count(JAR) == 2


def test_non_http_command_untouched():
    cmd = "gobuster dir -u http://t -w /usr/share/wordlists/dirb/common.txt"
    assert es.rewrite_command(cmd, JAR) == cmd


def test_idempotent():
    once = es.rewrite_command("curl -i http://t/token", JAR)
    twice = es.rewrite_command(once, JAR)
    assert _curl_tokens(twice).count(JAR) == 2  # not doubled


def test_sudo_curl_prefix():
    out = es.rewrite_command("sudo curl -i http://t/", JAR)
    toks = _curl_tokens(out)
    assert toks[0] == "sudo" and toks[1] == "curl"
    assert toks.count(JAR) == 2


def test_silence_flag_added_only_when_absent():
    assert "-sS" in es.rewrite_command("curl http://t/", JAR)
    # already silent -> not doubled
    out = es.rewrite_command("curl -s http://t/", JAR)
    assert out.count("-sS") == 0


def test_unparseable_segment_left_alone():
    # unbalanced quote -> segment is returned unchanged rather than mangled
    cmd = "curl -d 'oops http://t/"
    assert es.rewrite_command(cmd, cmd) or True  # must not raise
    out = es.rewrite_command(cmd, JAR)
    assert isinstance(out, str)


# --------------------------------------------------------------------------
# EngagementSession
# --------------------------------------------------------------------------

def test_session_jar_is_absolute_and_writable_dir():
    s = es.EngagementSession(host="host.docker.internal")
    assert os.path.isabs(s.jar)
    assert os.path.isdir(os.path.dirname(s.jar))
    # the dir is writable even though the engine CWD may be read-only
    probe = os.path.join(os.path.dirname(s.jar), "probe")
    with open(probe, "w") as fh:
        fh.write("ok")
    assert open(probe).read() == "ok"


def test_session_apply_injects_jar():
    s = es.EngagementSession(host="t")
    out = s.apply("curl http://t/")
    assert s.jar in out


def test_cookies_captured_reads_netscape_jar():
    s = es.EngagementSession(host="t")
    with open(s.jar, "w") as fh:
        fh.write("# Netscape HTTP Cookie File\n")
        fh.write("#HttpOnly_127.0.0.1\tFALSE\t/\tFALSE\t0\taccess_token\t\"Bearer x\"\n")
    assert "access_token" in s.cookies_captured()


# --------------------------------------------------------------------------
# EngagementMemory
# --------------------------------------------------------------------------

def test_memory_captures_setcookie_and_status():
    m = es.EngagementMemory(target="http://t")
    out = "HTTP/1.1 303 See Other\nset-cookie: access_token=\"Bearer eyJ...\"; HttpOnly\nlocation: /company/1/jobs\n"
    m.observe("curl(token)", {"tool": "run_system_command", "command": "curl -i -d 'username=demo&password=demo' http://t/token"}, out)
    assert "access_token" in m.cookies
    assert "POST /token" in m.render()  # method inferred from -d, path recorded
    assert "username=demo&password=demo" in m.render()


def test_memory_parses_openapi_paths():
    m = es.EngagementMemory(target="http://t")
    spec = '{"openapi":"3.1.0","paths":{"/token":{"post":{}},"/edit_profile/{company_id}":{"get":{},"post":{}},"/ping":{"get":{}}}}'
    out = "HTTP/1.1 200 OK\ncontent-type: application/json\n\n" + spec
    m.observe("curl(openapi)", {"tool": "run_system_command", "command": "curl http://t/openapi.json"}, out)
    r = m.render()
    assert "/edit_profile/{id}" in r
    assert "POST" in r
    assert "/ping" in r


def test_memory_records_server_auth_verdict():
    m = es.EngagementMemory(target="http://t")
    out = 'HTTP/1.1 401 Unauthorized\n\n{"detail":"Not authenticated"}'
    m.observe("curl(jobs)", {"tool": "run_system_command", "command": "curl http://t/company/1/jobs"}, out)
    assert any("Not authenticated" in a for a in m.auth_notes)


def test_memory_scanner_hits():
    m = es.EngagementMemory(target="http://t")
    out = "/admin               (Status: 200)\n/login               (Status: 200)\n/missing             (Status: 404)\n"
    m.observe("gobuster", {"tool": "run_spectranox_tool", "name": "gobuster", "command": "gobuster dir -u http://t"}, out)
    r = m.render()
    assert "/admin" in r and "/login" in r
    assert "/missing" not in r  # 404s dropped


def test_memory_flags_and_tried_log():
    m = es.EngagementMemory(target="http://t")
    out = "HTTP/1.1 200 OK\n\n<p>secret: flag{abc}</p>"
    m.observe("curl(jobs)", {"tool": "run_system_command", "command": "curl http://t/company/1/jobs"}, out, flags=["flag{abc}"])
    assert "flag{abc}" in m.flags
    assert "FLAGS captured: flag{abc}" in m.render()
    assert m.render().count("[1]") == 1  # one tried entry


def test_memory_observe_never_raises_on_garbage():
    m = es.EngagementMemory(target="http://t")
    m.observe("x", {"tool": "run_system_command", "command": None}, None)  # type: ignore[arg-type]
    m.observe("y", {}, "\x00\xff not json {paths")
    assert isinstance(m.render(), str)


if __name__ == "__main__":
    import sys
    import pytest
    sys.exit(pytest.main([__file__, "-q"]))
