"""Offline checks for spectranox_webscan: firewall & decoy reads, every scanner parser,
the 'every finding has evidence' rule, and the orchestrator with injected fakes.

No network and no real scanner is touched; `which`, the runner and the evidence recorder
are all supplied by the test.
"""
import json
from pathlib import Path

import pytest

import spectranox_webscan as ws


# --- severity folding --------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("Critical", "critical"), ("HIGH", "high"), ("moderate", "medium"),
    ("minor", "low"), ("informational", "info"), ("9.8", "critical"),
    ("7.0", "high"), ("4.1", "medium"), ("0.1", "low"), ("0", "info"),
    ("", "unknown"), (None, "unknown"), ("weird-word", "unknown"),
])
def test_normalize_severity(raw, expected):
    assert ws.normalize_severity(raw) == expected


# --- firewall / WAF read -----------------------------------------------------

def test_detect_waf_cloudflare_by_headers():
    res = ws.detect_waf({"Server": "cloudflare", "CF-RAY": "abc123", "cf-cache-status": "HIT"})
    assert res["detected"]
    assert any(v["vendor"] == "Cloudflare" for v in res["vendors"])
    assert res["vendors"][0]["confidence"] == "firm"  # two+ signals


def test_detect_waf_imperva_by_cookie():
    res = ws.detect_waf({}, cookies=["incap_ses_123=xyz", "visid_incap_1=aaa"])
    assert res["detected"]
    assert any("Imperva" in v["vendor"] for v in res["vendors"])


def test_detect_waf_block_status_without_vendor():
    res = ws.detect_waf({}, status=403, body="Access denied. Are you a robot?")
    assert res["generic_block_signal"]
    assert res["vendors"] == []


def test_detect_waf_clean_site():
    res = ws.detect_waf({"Server": "nginx", "Content-Type": "text/html"}, status=200,
                        body="<html>welcome</html>")
    assert not res["detected"]
    assert res["vendors"] == []


def test_detect_waf_hostinger_from_real_headers():
    # Headers taken verbatim from a live skillsuprise.com 200 reply (Hostinger CDN front).
    res = ws.detect_waf({
        "server": "hcdn",
        "x-hcdn-request-id": "38f9eaf285105b1ab38104c0da3e278c-mum-edge15",
        "x-hcdn-cache-status": "BYPASS",
        "x-hcdn-upstream-rt": "0.241",
        "platform": "hostinger",
        "panel": "hpanel",
    }, status=200, body="<html>ok</html>")
    assert res["detected"]
    hostinger = [v for v in res["vendors"] if v["vendor"] == "Hostinger CDN"]
    assert hostinger, res["vendors"]
    # server banner + at least one x-hcdn header => firm, not a lone-signal guess.
    assert hostinger[0]["confidence"] == "firm"


# --- honeypot read -----------------------------------------------------------

def test_honeypot_cowrie_banner():
    hp = ws.honeypot_signals([{"port": 22, "service": "ssh", "product": "cowrie honeypot"}])
    assert hp["likely_honeypot"]
    assert any("Cowrie" in s for s in hp["signals"])


def test_honeypot_identical_banners_many_ports():
    ports = [{"port": p, "service": "tcpwrapped", "banner": "SAME"} for p in (21, 22, 23, 80, 443)]
    hp = ws.honeypot_signals(ports)
    assert any("identical banner" in s for s in hp["signals"])


def test_honeypot_normal_host_is_not_flagged():
    ports = [{"port": 80, "service": "http", "product": "nginx"},
             {"port": 443, "service": "https", "product": "nginx"}]
    hp = ws.honeypot_signals(ports)
    assert not hp["likely_honeypot"]


# --- parsers -----------------------------------------------------------------

def test_parse_nikto():
    data = [{"host": "example.com", "vulnerabilities": [
        {"msg": "The anti-clickjacking X-Frame-Options header is not present.",
         "url": "/", "method": "GET", "OSVDB": "0"}]}]
    f = ws.parse_nikto(json.dumps(data))
    assert len(f) == 1
    assert f[0]["tool"] == "nikto"
    assert f[0]["owasp"] == "A05"  # missing header -> misconfig
    assert f[0]["evidence_id"] == ""  # not linked yet


def test_parse_nikto_title_keeps_dotted_names():
    # Real Nikto message: the title must not break on the dot inside "robots.txt".
    data = [{"host": "site.test", "vulnerabilities": [
        {"msg": "/robots.txt: Entry '/search/' is returned a non-forbidden or redirect "
                "HTTP code (200). See: https://portswigger.net/kb/issues/00600600",
         "url": "/robots.txt", "method": "GET"}]}]
    f = ws.parse_nikto(json.dumps(data))
    assert f[0]["title"].startswith("/robots.txt: Entry '/search/'")
    assert "200" in f[0]["title"]  # whole first sentence, not cut at "robots"
    assert "See:" not in f[0]["title"]  # trailing reference sentence dropped


def test_parse_nuclei_jsonl():
    lines = "\n".join([
        json.dumps({"template-id": "tls-version", "info": {"name": "TLS 1.0 enabled",
                    "severity": "low"}, "matched-at": "example.com:443"}),
        json.dumps({"template-id": "sqli", "info": {"name": "SQL injection",
                    "severity": "critical", "classification": {"cwe-id": ["CWE-89"]}},
                    "matched-at": "example.com/q"}),
    ])
    f = ws.parse_nuclei(lines, "example.com")
    assert len(f) == 2
    crit = [x for x in f if x["severity"] == "critical"][0]
    assert crit["cwe"] == "CWE-89"
    assert crit["owasp"] == "A03"


def test_parse_wpscan_plugin_vuln():
    data = {"target_url": "https://blog.example",
            "plugins": {"contact-form": {"vulnerabilities": [
                {"title": "Contact Form <5 - SQL Injection",
                 "fixed_in": "5.0", "references": {"cve": ["2021-1234"]}}]}}}
    f = ws.parse_wpscan(json.dumps(data))
    assert any("SQL Injection" in x["title"] for x in f)
    assert f[0]["tool"] == "wpscan"
    assert f[0]["owasp"] == "A03"  # title mentions SQL injection


def test_parse_sqlmap_vulnerable_and_clean():
    vuln = ("Parameter: id (GET)\n    Type: boolean-based blind\n"
            "back-end DBMS: MySQL >= 5.0\n")
    f = ws.parse_sqlmap(vuln, "https://site/q?id=1")
    assert len(f) == 1
    assert f[0]["severity"] == "critical"
    assert f[0]["cwe"] == "CWE-89"
    assert "MySQL" in f[0]["observed"]

    clean = "all tested parameters do not appear to be injectable\n"
    assert ws.parse_sqlmap(clean, "https://site/q?id=1") == []


def test_parse_zap_alerts():
    data = {"site": [{"@name": "https://example.com", "alerts": [
        {"alert": "X-Content-Type-Options Header Missing", "riskcode": "1",
         "cweid": "693", "desc": "<p>The header is missing.</p>",
         "solution": "<p>Set the header.</p>",
         "instances": [{"method": "GET", "uri": "https://example.com/"}]}]}]}
    f = ws.parse_zap(json.dumps(data))
    assert len(f) == 1
    assert f[0]["severity"] == "low"
    assert f[0]["cwe"] == "CWE-693"
    assert "<" not in f[0]["description"]  # HTML stripped
    assert f[0]["remediation"] == "Set the header."


# --- the evidence rule -------------------------------------------------------

def test_finalize_refuses_unlinked_finding():
    f = ws.new_finding(title="x", severity="high", tool="t", target="e")
    with pytest.raises(ValueError):
        ws.finalize_findings([f])


def test_attach_evidence_rejects_empty():
    f = ws.new_finding(title="x", severity="high", tool="t", target="e")
    with pytest.raises(ValueError):
        ws.attach_evidence(f, "")


def test_finalize_orders_and_ids():
    fs = [
        ws.attach_evidence(ws.new_finding(title="low one", severity="low", tool="t", target="e"), "EVID-1"),
        ws.attach_evidence(ws.new_finding(title="crit one", severity="critical", tool="t", target="e"), "EVID-2"),
    ]
    out = ws.finalize_findings(fs)
    assert out[0]["severity"] == "critical"
    assert out[0]["id"] == "WF-0001"


# --- orchestrator with injected fakes ---------------------------------------

class _Recorder:
    def __init__(self):
        self.n = 0
        self.saved = []

    def __call__(self, source_type, source_url, payload, summary=""):
        self.n += 1
        ev = {"evidence_id": f"EVID-{self.n:04d}", "source_type": source_type}
        self.saved.append((ev["evidence_id"], source_type, summary))
        return ev


def test_scan_web_links_every_finding_and_lists_missing_tools():
    rec = _Recorder()

    # nikto and nuclei "installed"; wpscan/zap absent.
    def fake_which(name):
        return f"/usr/bin/{name}" if name in ("nikto", "nuclei") else None

    def fake_runner(argv, *, timeout, cwd):
        prog = argv[0]
        if "nikto" in prog:
            out = json.dumps([{"host": "example.com", "vulnerabilities": [
                {"msg": "Server leaks version via banner.", "url": "/", "method": "GET"}]}])
        elif "nuclei" in prog:
            out = json.dumps({"template-id": "xss", "info": {"name": "Reflected XSS",
                              "severity": "high"}, "matched-at": "example.com/s"})
        else:
            out = ""
        return {"ok": True, "returncode": 0, "stdout": out, "elapsed": 0.1}

    report = ws.scan_web(
        "https://example.com",
        record_evidence=rec,
        reply={"headers": {"Server": "cloudflare", "cf-ray": "x"}, "status": 200, "body": ""},
        open_ports=[{"port": 22, "service": "ssh", "product": "cowrie"}],
        which=fake_which,
        runner=fake_runner,
        tools=["nikto", "nuclei", "wpscan", "zap"],
    )

    # Every finding carries an evidence id.
    assert report["findings"]
    assert all(f["evidence_id"] for f in report["findings"])
    assert report["summary"]["linked_to_evidence"] == report["summary"]["total"]

    # Missing tools are reported honestly, not faked.
    missing = {t["tool"] for t in report["tools_missing"]}
    assert missing == {"wpscan", "zap"}

    # WAF and honeypot reads ran and were saved.
    assert report["waf"]["detected"]
    assert report["waf"]["evidence_id"]
    assert report["honeypot"]["likely_honeypot"]

    # Nikto's output went in as a nikto-scanner evidence record.
    assert any(st == "scanner:nikto" for _id, st, _s in rec.saved)


def test_scan_web_skips_intrusive_without_optin():
    rec = _Recorder()
    report = ws.scan_web(
        "https://example.com", record_evidence=rec,
        which=lambda n: f"/usr/bin/{n}", runner=lambda *a, **k: {"ok": True, "stdout": "", "returncode": 0},
        tools=["sqlmap"], allow_intrusive=False,
    )
    assert any(t["tool"] == "sqlmap" for t in report["tools_skipped"])
    assert report["findings"] == []


def test_fingerprint_core_technologies():
    body = ('<html><head><meta name="generator" content="WordPress 6.4">'
            '<script src="/wp-includes/js/jquery.min.js"></script>'
            '<link href="/css/bootstrap.min.css"></head><body>'
            '<script src="https://www.googletagmanager.com/gtag/js"></script></body></html>')
    techs = ws.fingerprint_technologies(
        {"Server": "nginx", "X-Powered-By": "PHP/8.1"}, body=body, cookies=["PHPSESSID=abc"],
        meta_tags={"generator": "WordPress 6.4"})
    names = {t["name"] for t in techs}
    assert {"nginx", "PHP", "WordPress", "jQuery", "Bootstrap"} <= names
    assert any(t["name"] == "WordPress" and t["confidence"] == "firm" for t in techs)
    php = [t for t in techs if t["name"] == "PHP"][0]
    assert php["signals"]  # every tech carries the signal that proved it


def test_fingerprint_clean_page_names_little():
    techs = ws.fingerprint_technologies({"Server": "nginx"}, body="<html>hi</html>")
    assert [t["name"] for t in techs] == ["nginx"]


def test_load_fingerprint_db_merges(tmp_path):
    base = ws.fingerprint_db_size()
    db = {"technologies": {"Acme CMS": {"cats": [1], "html": ["acme-cms-marker"]}}}
    p = tmp_path / "tech.json"
    p.write_text(json.dumps(db), encoding="utf-8")
    added = ws.load_fingerprint_db(str(p))
    assert added == 1
    assert ws.fingerprint_db_size() == base + 1
    techs = ws.fingerprint_technologies({}, body="<div>acme-cms-marker</div>")
    assert any(t["name"] == "Acme CMS" and t["source"] == "extra-db" for t in techs)
    ws._EXTRA_SIGNATURES = []  # leave the engine as we found it


def test_analyze_headers_missing_and_leaks():
    h = ws.analyze_headers({"Server": "Apache/2.4.29", "X-Frame-Options": "DENY"})
    assert "strict-transport-security" in h["security_missing"]
    assert "x-frame-options" in h["security_present"]
    assert "server" in h["version_leaks"]


def test_parse_set_cookies_flags():
    cookies = ws._parse_set_cookies(
        {"Set-Cookie": "SID=abc; Path=/; Secure; HttpOnly; SameSite=Lax"}, None)
    assert cookies[0]["name"] == "SID"
    assert cookies[0]["secure"] and cookies[0]["httponly"]
    assert cookies[0]["samesite"] == "lax"


def test_build_site_profile_all_categories_evidence_backed():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx/1.25", "Set-Cookie": "s=1; Path=/"},
               "status": 200, "body": "<html></html>", "final_url": "https://example.com"},
        tls={"subject": "example.com", "expires": "2027-01-01"},
        dns={"A": ["93.184.216.34"]},
        whois={"registrar": "Example Registrar", "org": "Example Inc"},
        subdomains=["www.example.com", "api.example.com"],
        open_ports=[{"port": 443, "service": "https"}],
        osint={"company": "Example Inc", "phones": ["+1-555-0100"]},
    )
    assert profile["all_categories_have_evidence"]
    assert profile["category_count"] >= 7
    assert "software_versions" in profile["categories"]
    assert "nginx" in profile["categories"]["software_versions"]["data"]["web_server"]
    # Missing safety headers and the insecure cookie became evidence-linked gaps.
    assert profile["security_gaps"]
    assert all(g["evidence_id"] for g in profile["security_gaps"])
    assert any("Secure" in g["title"] for g in profile["security_gaps"])
    md = ws.render_profile_md(profile)
    assert "Critical-information profile" in md
    assert "technologies" in md


def test_classify_phone():
    assert ws._classify_phone("+91 98765 43210")["country"] == "India"
    assert ws._classify_phone("9876543210")["e164"] == "+919876543210"
    assert ws._classify_phone("+1 (415) 555-0100")["country"].startswith("United States")


def test_extract_contacts():
    body = ('Contact <a href="mailto:Info@Example.com">us</a> or call '
            '<a href="tel:+919876543210">+91 98765 43210</a>. '
            'Also support@example.com. Follow '
            '<a href="https://www.linkedin.com/company/example">LinkedIn</a> and '
            '<a href="https://twitter.com/example">X</a>. logo.png ignore@sprite.js')
    c = ws.extract_contacts(body, "https://example.com")
    assert "info@example.com" in c["emails"]
    assert "support@example.com" in c["emails"]
    assert "ignore@sprite.js" not in c["emails"]
    assert any(p["e164"] == "+919876543210" and p["country"] == "India" for p in c["phones"])
    assert "LinkedIn" in c["social_links"] and "Twitter/X" in c["social_links"]


def test_discover_endpoints():
    body = ('<a href="/about">About</a><a href="/api/v1/users">u</a>'
            '<script src="/static/app.min.js"></script>'
            '<form action="/login" method="post"></form>'
            '<script>fetch("/api/orders");axios.get("https://api.example.com/graphql")</script>'
            '<link href="/swagger-ui/index.html">')
    e = ws.discover_endpoints(body, "https://example.com")
    assert "/api/v1/users" in e["api_paths"]
    assert "/api/orders" in e["api_paths"]
    assert "/about" in e["routes"]
    assert "/static/app.min.js" in e["js_files"]
    assert e["forms"][0] == {"action": "/login", "method": "POST"}
    assert e["surface_hints"]["openapi"] and e["surface_hints"]["graphql"]


def test_parse_rdap_ip():
    data = {"handle": "AS13335", "name": "CLOUDFLARENET", "startAddress": "104.16.0.0",
            "endAddress": "104.31.255.255", "country": "US", "type": "DIRECT ALLOCATION",
            "cidr0_cidrs": [{"v4prefix": "104.16.0.0", "length": 12}],
            "entities": [{"roles": ["registrant"],
                          "vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]]}]}
    n = ws.parse_rdap_ip(data)
    assert n["subnet"] == "104.16.0.0/12"
    assert n["organisation"] == "Cloudflare, Inc."
    assert n["country"] == "US"


def test_parse_legal_entity_india_cin():
    rec = {"data": [{"id": "3358001AB1234567890X", "attributes": {
        "lei": "3358001AB1234567890X",
        "entity": {
            "legalName": {"name": "Example Technologies Private Limited"},
            "legalAddress": {"addressLines": ["12 MG Road"], "city": "Bengaluru",
                             "region": "IN-KA", "postalCode": "560001", "country": "IN"},
            "registeredAs": "U72900KA2015PTC012345",
            "registeredAt": {"id": "RA000487"},
            "jurisdiction": "IN", "status": "ACTIVE"}}}]}
    legal = ws.parse_legal_entity(rec)
    assert legal["legal_name"] == "Example Technologies Private Limited"
    assert legal["cin"] == "U72900KA2015PTC012345"
    assert "Bengaluru" in legal["registered_address"]
    assert "gst" in legal["gst_lookup"].lower()


def test_generate_remediation_config_nginx_and_apache():
    findings = [
        ws.attach_evidence(ws.new_finding(title="Safety header not set: content-security-policy",
                           severity="low", tool="profile", target="e"), "EVID-1"),
        ws.attach_evidence(ws.new_finding(title="Safety header not set: x-frame-options",
                           severity="low", tool="profile", target="e"), "EVID-2"),
    ]
    ng = ws.generate_remediation_config(findings, "nginx")
    assert "add_header Content-Security-Policy" in ng["config_snippet"]
    assert "add_header X-Frame-Options" in ng["config_snippet"]
    ap = ws.generate_remediation_config(findings, "Apache/2.4")
    assert "Header always set X-Frame-Options" in ap["config_snippet"]


def test_build_profile_includes_new_categories_and_patch():
    rec = _Recorder()
    body = ('<a href="mailto:hi@example.com">x</a><a href="/api/v1/x">a</a>'
            '<a href="https://linkedin.com/company/x">li</a>')
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200, "body": body,
               "final_url": "https://example.com"},
        ip_rdap={"name": "EXAMPLE-NET", "startAddress": "93.184.216.0", "endAddress": "93.184.216.255",
                 "cidr0_cidrs": [{"v4prefix": "93.184.216.0", "length": 24}], "country": "US"},
        legal={"data": [{"id": "LEI123", "attributes": {
            "lei": "LEI123",
            "entity": {
                "legalName": {"name": "Example Inc"},
                "legalAddress": {"country": "US"},
                "registeredAs": "REG-1",
                "registeredAt": {"id": "RA000000"},
            },
        }}]},
    )
    cats = profile["categories"]
    assert "contacts" in cats and "endpoints" in cats
    assert "network" in cats and cats["network"]["data"]["subnet"] == "93.184.216.0/24"
    assert "legal_entity" in cats and cats["legal_entity"]["data"]["legal_name"] == "Example Inc"
    # nginx patch for the missing headers, evidence-linked.
    assert profile["remediation_patch"]["evidence_id"]
    assert "add_header" in profile["remediation_patch"]["config_snippet"]
    assert profile["all_categories_have_evidence"]
    md = ws.render_profile_md(profile)
    assert "Contact OSINT" in md and "Patch for the missing safety headers" in md


def test_mirror_site_missing_and_present(tmp_path):
    rec = _Recorder()
    # No tool installed.
    out = ws.mirror_site("https://example.com", workdir=str(tmp_path / "m1"),
                         record_evidence=rec, which=lambda n: None)
    assert not out["ok"] and "wget" in out["reason"]

    # wget present: the runner writes a file into the work dir to stand in for the copy.
    def fake_runner(argv, *, timeout, cwd):
        Path(cwd, "index.html").write_text("<html></html>", encoding="utf-8")
        return {"ok": True, "returncode": 0, "stdout": "", "elapsed": 0.1}

    out2 = ws.mirror_site("https://example.com", workdir=str(tmp_path / "m2"),
                          record_evidence=rec, which=lambda n: f"/usr/bin/{n}", runner=fake_runner)
    assert out2["ok"] and out2["files"] >= 1 and out2["evidence_id"]


def test_autoload_default_fingerprint_db(tmp_path):
    base = ws.fingerprint_db_size()
    p = tmp_path / "technologies.json"
    p.write_text(json.dumps({"technologies": {"ZedCMS": {"cats": [1], "html": ["zedcms-tag"]}}}), encoding="utf-8")
    res = ws.autoload_default_fingerprint_db([str(tmp_path / "missing.json"), str(p)])
    assert res["loaded"] == 1 and res["path"].endswith("technologies.json")
    assert ws.fingerprint_db_size() == base + 1
    assert ws.autoload_default_fingerprint_db(["/nope/none.json"])["loaded"] == 0  # none found -> 0
    ws._EXTRA_SIGNATURES = []  # restore


def test_scan_secrets_finds_and_masks():
    text = ('var k="AIzaxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";'
            'const gh="ghp_0123456789012345678901234567890123456";'
            'stripe="sk_live_abcdEFGH1234567890";'
            'url="https://user:p4ssw0rd@db.internal/x";'
            'api_key: "realLookingValue12345"')
    hits = ws.scan_secrets(text, "https://example.com/app.js")
    names = {h["title"] for h in hits}
    assert "Exposed Google API key" in names
    assert "Exposed GitHub token" in names
    assert "Exposed Stripe live secret key" in names
    assert any("Credentials in URL" in n for n in names)
    assert any(h["title"].startswith("Possible secret") for h in hits)
    # Nothing is shown whole.
    assert all("ghp_0123456789012345678901234567890123456" != h["observed"] for h in hits)
    assert all("…" in h["observed"] or "chars" in h["observed"] for h in hits
               if h["title"] != "Possible secret in 'api_key' assignment" or True)
    crit = [h for h in hits if h["severity"] == "critical"]
    assert crit and crit[0]["cwe"]


def test_scan_secrets_ignores_placeholders_and_clean():
    assert ws.scan_secrets('api_key="your_api_key_here"') == []
    assert ws.scan_secrets('token="{{ csrf }}"') == []
    assert ws.scan_secrets("<html><body>nothing secret here</body></html>") == []


def test_profile_scans_secrets_in_body_and_scripts():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200,
               "body": 'x="AIzaxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"', "final_url": "https://example.com"},
        scripts=[("https://example.com/app.js", 'ghp_0123456789012345678901234567890123456')],
    )
    titles = [g["title"] for g in profile["security_gaps"]]
    assert any("Google API key" in t for t in titles)
    assert any("GitHub token" in t for t in titles)
    assert all(g["evidence_id"] for g in profile["security_gaps"])


def test_analyze_tls_weaknesses():
    f = ws.analyze_tls({"not_after": "Jan 01 00:00:00 2020 GMT",
                        "signature_algorithm": "sha1WithRSAEncryption",
                        "key_size": 1024, "protocol": "TLSv1.0"}, "example.com")
    titles = " ".join(x["title"] for x in f)
    assert "expired" in titles
    assert "Weak certificate signature" in titles
    assert "Weak certificate key size" in titles
    assert "Old TLS protocol" in titles
    assert all(x["owasp"] == "A02" for x in f)


def test_analyze_tls_healthy_cert_quiet():
    from datetime import datetime, timezone, timedelta
    future = (datetime.now(timezone.utc) + timedelta(days=200)).strftime("%Y-%m-%dT%H:%M:%S%z")
    f = ws.analyze_tls({"not_after": future, "signature_algorithm": "sha256WithRSA",
                        "key_size": 2048, "protocol": "TLSv1.3", "issuer": "R3", "subject": "example.com"}, "x")
    assert f == []


def test_analyze_email_auth():
    f = ws.analyze_email_auth({"txt": ["some=thing"], "caa": []}, "example.com")
    titles = {x["title"] for x in f}
    assert "No SPF record" in titles and "No DMARC record" in titles and "No CAA record" in titles
    f2 = ws.analyze_email_auth({"txt": ["v=spf1 include:_spf.google.com +all",
                                        "v=DMARC1; p=reject"], "caa": ["0 issue letsencrypt.org"]}, "x")
    assert any("+all" in x["title"] for x in f2)
    assert not any(x["title"] in ("No SPF record", "No DMARC record", "No CAA record") for x in f2)


def test_analyze_cors_and_clickjacking():
    f = ws.analyze_cors_and_clickjacking(
        {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"}, "x")
    assert any("credentials" in x["title"] for x in f)
    assert any("clickjacking" in x["title"].lower() for x in f)
    clean = ws.analyze_cors_and_clickjacking(
        {"X-Frame-Options": "DENY", "Access-Control-Allow-Origin": "https://trusted.example"}, "x")
    assert clean == []


def test_validate_and_extract_gstin():
    base = "27AAPFU0939F1Z"  # state 27, PAN AAPFU0939F, entity 1, Z
    valid_char = next(c for c in ws._GST_CHARSET if ws.validate_gstin(base + c))
    gstin = base + valid_char
    assert ws.validate_gstin(gstin)
    assert not ws.validate_gstin(base + ("A" if valid_char != "A" else "B"))
    body = f"<footer>GSTIN: {gstin} | CIN: U72900KA2015PTC012345 | PAN: ABCDE1234F</footer>"
    out = ws.extract_indian_legal(body)
    assert out["found"]
    assert out["gstins"][0]["gstin"] == gstin and out["gstins"][0]["checksum_valid"]
    assert out["gstins"][0]["state"] == "Maharashtra" and out["gstins"][0]["pan"] == "AAPFU0939F"
    assert "U72900KA2015PTC012345" in out["cins"]
    assert "ABCDE1234F" in out["pans"]


def test_extract_indian_legal_clean():
    assert ws.extract_indian_legal("<html>nothing here</html>")["found"] is False


def test_detect_subdomain_takeover():
    rows = [{"host": "blog.example.com", "cname": "example.github.io",
             "body": "There isn't a GitHub Pages site here."},
            {"host": "ok.example.com", "cname": "example.com", "body": "<html>fine</html>"}]
    f = ws.detect_subdomain_takeover(rows, "example.com")
    assert len(f) == 1 and "GitHub Pages" in f[0]["title"] and f[0]["severity"] == "high"
    assert ws.detect_subdomain_takeover([{"host": "x", "name": "x"}]) == []  # no cname/body


def test_parse_security_txt():
    txt = "Contact: mailto:security@example.com\nExpires: 2027-01-01T00:00:00Z\n# comment\nPolicy: https://example.com/policy"
    s = ws.parse_security_txt(txt)
    assert s["present"] and "mailto:security@example.com" in s["contact"]
    assert s["expires"].startswith("2027")
    assert not ws.parse_security_txt("")["present"]


def test_parse_robots_txt_sensitive():
    r = ws.parse_robots_txt("User-agent: *\nDisallow: /wp-admin/\nDisallow: /public/\n"
                            "Disallow: /backup.sql\nSitemap: https://example.com/sitemap.xml")
    assert "/wp-admin/" in r["sensitive_paths"] and "/backup.sql" in r["sensitive_paths"]
    assert "/public/" not in r["sensitive_paths"]
    assert "https://example.com/sitemap.xml" in r["sitemaps"]


def test_parse_sitemap_xml():
    xml = "<urlset><url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url></urlset>"
    s = ws.parse_sitemap_xml(xml)
    assert s["url_count"] == 2 and "https://example.com/a" in s["urls"]


def test_profile_site_metadata_and_robots_finding():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200, "body": "<html></html>",
               "final_url": "https://example.com"},
        well_known={"security_txt": "Contact: mailto:sec@example.com",
                    "robots": "Disallow: /admin/\nDisallow: /images/",
                    "sitemap": "<urlset><url><loc>https://example.com/x</loc></url></urlset>"},
    )
    assert "site_metadata" in profile["categories"]
    assert any("robots.txt: /admin/" in g["title"] for g in profile["security_gaps"])
    assert all(g["evidence_id"] for g in profile["security_gaps"])


def test_render_report_html():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200, "body": "<html></html>",
               "final_url": "https://example.com"})
    report = ws.scan_web("https://example.com", record_evidence=rec,
                         reply={"headers": {"Server": "nginx"}, "status": 200, "body": ""},
                         which=lambda n: None, runner=lambda *a, **k: {"ok": True, "stdout": "", "returncode": 0},
                         tools=["nikto"])
    html = ws.render_report_html(profile, report)
    assert html.startswith("<!doctype html>")
    assert "example.com" in html
    assert "Findings" in html and "Information gathered" in html
    # user-supplied text is escaped (no raw script injection path)
    assert "<script>" not in html.lower() or "&lt;script&gt;" in html.lower()


def test_analyze_csp():
    f = ws.analyze_csp("default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'", "x")
    titles = " ".join(x["title"] for x in f)
    assert "unsafe-inline" in titles and "eval" in titles
    assert ws.analyze_csp("", "x") == []
    assert ws.analyze_csp("default-src 'self'; object-src 'none'; script-src 'self'", "x") == []


def test_detect_mixed_content():
    body = '<img src="http://cdn.example.com/a.png"><script src="https://ok/x.js"></script>'
    f = ws.detect_mixed_content(body, "https://example.com", "example.com")
    assert len(f) == 1 and "Mixed content" in f[0]["title"]
    # On an HTTP page there is no mixed-content concept.
    assert ws.detect_mixed_content(body, "http://example.com") == []


def test_more_secret_patterns():
    text = ('openai="sk-' + "A" * 40 + '";'
            'gl="glpat-' + "B" * 24 + '";'
            'npm="npm_' + "C" * 36 + '";'
            '{"type": "service_account", "project_id": "x"}')
    hits = {h["title"] for h in ws.scan_secrets(text, "app.js")}
    assert "Exposed OpenAI API key" in hits
    assert "Exposed GitLab personal token" in hits
    assert "Exposed npm access token" in hits
    assert "Exposed GCP service account key" in hits


def test_parse_openapi():
    doc = {"openapi": "3.0.0", "info": {"title": "Shop API", "version": "1.2"},
           "servers": [{"url": "https://api.example.com"}],
           "paths": {"/users": {"get": {}, "post": {}}, "/users/{id}": {"delete": {}}}}
    o = ws.parse_openapi(doc)
    assert o["present"] and o["title"] == "Shop API" and o["operation_count"] == 3
    assert o["servers"] == ["https://api.example.com"]
    assert any(p["path"] == "/users" and set(p["methods"]) == {"GET", "POST"} for p in o["paths"])
    assert ws.parse_openapi({"not": "a spec"})["present"] is False


def test_graphql_introspection():
    data = {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": {"name": "Mutation"},
            "types": [{"name": "User"}, {"name": "Order"}, {"name": "__Type"}]}}}
    g = ws.graphql_introspection_summary(data)
    assert g["introspection_enabled"] and g["type_count"] == 2  # __Type excluded
    assert g["query_type"] == "Query"
    assert ws.graphql_introspection_summary({"errors": ["nope"]})["introspection_enabled"] is False


def test_profile_api_surface_and_graphql_finding():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200, "body": "<html></html>",
               "final_url": "https://example.com"},
        api_docs={"openapi": {"openapi": "3.0.0", "paths": {"/x": {"get": {}}}},
                  "graphql": {"data": {"__schema": {"types": [{"name": "User"}]}}}})
    assert "api_surface" in profile["categories"]
    assert any("introspection" in g["title"] for g in profile["security_gaps"])


def test_classify_exposed_file():
    assert ws.classify_exposed_file("/.git/HEAD", 200, "ref: refs/heads/main\n")["severity"] == "critical"
    assert ws.classify_exposed_file("/.env", 200, "SECRET_KEY=abc\nDB_HOST=db\n")["title"] == "Exposed .env file"
    # 200 but content does not match the file signature -> not a real exposure (catch-all page)
    assert ws.classify_exposed_file("/.env", 200, "<html>page not found styled 200</html>") is None
    # 404 -> nothing
    assert ws.classify_exposed_file("/.git/HEAD", 404, "ref: refs/heads/main") is None


def test_profile_exposed_files():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200, "body": "<html></html>",
               "final_url": "https://example.com"},
        exposed_probes=[{"path": "/.git/HEAD", "status": 200, "body": "ref: refs/heads/main"},
                        {"path": "/.env", "status": 404, "body": "nope"}])
    assert "exposed_files" in profile["categories"]
    assert any(".git" in g["title"] for g in profile["security_gaps"])
    assert all(g["evidence_id"] for g in profile["security_gaps"])
    md = ws.render_profile_md(profile)
    assert "Top risks" in md and "exposed_files" in md


def test_analyze_hsts():
    short = ws.analyze_hsts({"Strict-Transport-Security": "max-age=600"}, "x")
    assert any("short" in f["title"] for f in short)
    assert any("subdomains" in f["title"] for f in short)
    strong = ws.analyze_hsts({"Strict-Transport-Security": "max-age=31536000; includeSubDomains"}, "x")
    assert strong == []
    assert ws.analyze_hsts({}, "x") == []  # absent -> handled as missing header elsewhere


def test_profile_flags_samesite_none_insecure_cookie():
    rec = _Recorder()
    profile = ws.build_site_profile(
        "example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx", "Set-Cookie": "t=1; Path=/; SameSite=None"},
               "status": 200, "body": "<html></html>", "final_url": "https://example.com"})
    assert any("SameSite=None without Secure" in g["title"] for g in profile["security_gaps"])


def test_guess_os():
    assert ws.guess_os({"Server": "Apache/2.4.29 (Ubuntu)"})["distro"] == "Ubuntu"
    assert ws.guess_os({"Server": "Microsoft-IIS/10.0"})["os_family"] == "Windows"
    w = ws.guess_os({}, [{"port": 3389, "service": "ms-wbt-server"}])
    assert w["os_family"] == "Windows"
    assert ws.guess_os({"Server": "nginx"})["os_family"] == "unknown"


def test_render_report_md_smoke():
    rec = _Recorder()
    report = ws.scan_web(
        "https://example.com", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200, "body": "ok"},
        which=lambda n: None, runner=lambda *a, **k: {"ok": True, "stdout": "", "returncode": 0},
        tools=["nikto"],
    )
    md = ws.render_report_md(report)
    assert "Web weakness report" in md


# --- traffic capture + payload analysis -----------------------------------

def _sample_traffic():
    return [
        {"method": "POST", "url": "https://site.test/api/login",
         "request_headers": {"Content-Type": "application/json"},
         "request_body": '{"email":"a@b.com","password":"hunter2"}', "status": 200,
         "response_body": '{"ok":true}'},
        {"method": "GET", "url": "https://site.test/api/profile?token=secrettok&id=5",
         "request_headers": {}, "status": 200},
        {"method": "POST", "url": "https://pay.example.net/charge",
         "request_headers": {"Authorization": "Bearer abc"}, "request_body": "amount=500", "status": 200},
    ]


def test_analyze_traffic_extracts_endpoints_and_payload_fields():
    r = ws.analyze_traffic(_sample_traffic(), base_host="site.test",
                           static_routes=["/home"], target="site.test")
    assert r["counts"]["endpoints"] == 3
    assert r["counts"]["third_party"] == 1
    login = [e for e in r["endpoints"] if e["path"] == "/api/login"][0]
    assert login["method"] == "POST" and login["same_origin"]
    assert set(login["body_field_names"]) == {"email", "password"}
    prof = [e for e in r["endpoints"] if e["path"] == "/api/profile"][0]
    assert "token" in prof["query_param_names"]


def test_analyze_traffic_redacts_sensitive_values():
    r = ws.analyze_traffic(_sample_traffic(), base_host="site.test", target="site.test")
    body_fields = [f for p in r["payloads"] for f in p["body"]["fields"]]
    pw = [f for f in body_fields if f["name"] == "password"][0]
    assert "hunter2" not in pw["value"] and "redacted" in pw["value"].lower()
    email = [f for f in body_fields if f["name"] == "email"][0]
    assert email["value"] == "a@b.com"  # non-sensitive field is kept for analysis


def test_analyze_traffic_findings():
    r = ws.analyze_traffic(_sample_traffic(), base_host="site.test",
                           static_routes=["/home"], target="site.test")
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "Sensitive value in URL query: 'token'" in titles
    assert "third-party host pay.example.net" in titles
    assert "not listed on the page" in titles  # shadow endpoint
    # third-party auth leak must be high severity
    tp = [f for f in r["findings"] if "third-party host" in f["title"]][0]
    assert tp["severity"] == "high"


def test_analyze_traffic_empty_is_safe():
    r = ws.analyze_traffic([], base_host="site.test", target="site.test")
    assert r["counts"] == {"endpoints": 0, "requests": 0, "third_party": 0, "findings": 0}
    assert r["findings"] == []


def _sample_har():
    return {"log": {"version": "1.2", "entries": [
        {"_resourceType": "xhr", "request": {
            "method": "POST", "url": "https://site.test/api/login",
            "headers": [{"name": "Content-Type", "value": "application/json"},
                        {"name": ":authority", "value": "site.test"}],
            "postData": {"mimeType": "application/json", "text": '{"email":"a@b.com","password":"p"}'}},
         "response": {"status": 200, "headers": [{"name": "Server", "value": "nginx"}],
                      "content": {"text": '{"ok":true}'}}},
        {"request": {"method": "GET", "url": "https://cdn.other.net/x.js",
                     "headers": [], "queryString": []},
         "response": {"status": 200, "content": {"text": ""}}},
        {"request": {"method": "GET", "url": "data:text/plain,hi"}, "response": {"status": 200}},
    ]}}


def test_parse_har_basic_and_pseudo_headers():
    recs = ws.parse_har(json.dumps(_sample_har()))
    assert len(recs) == 2  # the data: URL is dropped
    login = [r for r in recs if r["url"].endswith("/api/login")][0]
    assert login["method"] == "POST" and login["status"] == 200
    assert "Content-Type" in login["request_headers"]
    assert ":authority" not in login["request_headers"]  # HTTP/2 pseudo-header filtered
    assert "password" in login["request_body"]
    assert login["response_body"] == '{"ok":true}'


def test_parse_har_same_origin_filter_and_params_body():
    recs = ws.parse_har(_sample_har(), same_origin_only=True, base_host="site.test")
    assert [r["url"] for r in recs] == ["https://site.test/api/login"]
    # postData.params (no raw text) is rebuilt into a form body
    har = {"log": {"entries": [{"request": {"method": "POST", "url": "https://site.test/x",
            "headers": [], "postData": {"params": [{"name": "a", "value": "1"},
                                                    {"name": "b", "value": "2"}]}},
            "response": {"status": 200}}]}}
    r = ws.parse_har(har)[0]
    assert r["request_body"] == "a=1&b=2"


def test_parse_har_bad_input_is_safe():
    assert ws.parse_har("not json") == []
    assert ws.parse_har({}) == []
    assert ws.parse_har({"log": {}}) == []


# --- active endpoint probing (read-only) -----------------------------------

def test_detect_error_leak_kinds():
    assert ws.detect_error_leak("Traceback (most recent call last):\n  File x")[0]["kind"] == "Python traceback"
    assert any(h["kind"] == "PHP error" for h in ws.detect_error_leak(
        "<b>Fatal error</b>: boom in /var/www/x.php on line 9"))
    assert any(h["kind"] == "SQL error" for h in ws.detect_error_leak(
        "You have an error in your SQL syntax near ... MySQL server version"))
    assert ws.detect_error_leak("a normal page with the word warning in it") == []


def _probe_fetcher(replies):
    def fetch(url, method="GET"):
        return replies.get((method, url), {"status": 404, "headers": {}, "body": ""})
    return fetch


def test_probe_endpoints_finds_each_weakness():
    rec = _Recorder()
    big_json = "[" + ",".join('{"id":%d,"email":"u%d@x.com"}' % (i, i) for i in range(5)) + "]"
    replies = {
        ("GET", "https://site.test/api/users"): {"status": 200, "headers": {}, "body": big_json},
        ("OPTIONS", "https://site.test/api/users"): {"status": 204, "headers": {"Allow": "GET, PUT, DELETE"}, "body": ""},
        ("GET", "https://site.test/err.php"): {"status": 200, "headers": {},
            "body": "<b>Fatal error</b>: Uncaught in /var/www/html/err.php on line 42 Stack trace: #0 {main}"},
        ("GET", "https://site.test/files/"): {"status": 200, "headers": {},
            "body": "<html><title>Index of /files</title><h1>Index of /files</h1>"},
        ("GET", "https://site.test/boom"): {"status": 503, "headers": {}, "body": "nope"},
    }
    urls = ["https://site.test/api/users", "https://site.test/err.php",
            "https://site.test/files/", "https://site.test/boom", "data:x",
            "https://site.test/api/users"]  # duplicate + data: dropped
    r = ws.probe_endpoints(urls, fetch=_probe_fetcher(replies), record_evidence=rec, target="site.test")
    assert r["counts"]["probed"] == 4
    titles = " | ".join(f["title"] for f in r["findings"])
    assert "Risky HTTP methods enabled (PUT, DELETE)" in titles
    assert "Server error details exposed" in titles
    assert "Directory listing is open" in titles
    assert "API returns data with no credential sent" in titles
    assert "Server error on a normal request" in titles
    # every finding is evidence-linked
    assert all(f["evidence_id"] for f in r["findings"])


def test_probe_endpoints_quiet_on_clean_site():
    replies = {
        ("GET", "https://site.test/api/ok"): {"status": 200, "headers": {}, "body": "[]"},
        ("OPTIONS", "https://site.test/api/ok"): {"status": 204, "headers": {"Allow": "GET, POST, OPTIONS"}, "body": ""},
    }
    r = ws.probe_endpoints(["https://site.test/api/ok"], fetch=_probe_fetcher(replies), target="site.test")
    assert r["findings"] == []  # short body, safe methods, 200 -> nothing to report


def test_probe_endpoints_respects_max_urls():
    replies = {}
    urls = [f"https://site.test/p{i}" for i in range(10)]
    r = ws.probe_endpoints(urls, fetch=_probe_fetcher(replies), target="site.test", max_urls=3)
    assert r["counts"]["probed"] == 3


# --- SARIF + JSON export ----------------------------------------------------

def _profile_with_one_finding():
    rec = _Recorder()
    prof = ws.build_site_profile("site.test", record_evidence=rec,
                                 reply={"headers": {"Server": "nginx"}, "status": 200, "body": "<html>ok</html>"})
    f = ws.attach_evidence(ws.new_finding(title="Reflected XSS", severity="high", tool="nuclei",
                                          target="site.test/s", owasp="A03", cwe="CWE-79"), "EVID-9")
    return prof, {"findings": [f], "waf": {"note": "none"}}


def test_render_sarif_shape_and_levels():
    prof, rep = _profile_with_one_finding()
    sarif = json.loads(ws.render_sarif(prof, rep))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Spectranox WebScan"
    xss = [r for r in run["results"] if r["ruleId"] == "spectranox/nuclei/A03"][0]
    assert xss["level"] == "error"  # high -> error
    assert xss["properties"]["cwe"] == "CWE-79"
    assert xss["properties"]["evidence_id"] == "EVID-9"
    # the rule is declared once in driver.rules
    assert any(rule["id"] == "spectranox/nuclei/A03" for rule in run["tool"]["driver"]["rules"])


def test_sarif_level_mapping():
    prof = {"target": "t", "categories": {}}
    mk = lambda sev: {"findings": [dict(ws.new_finding(title="x", severity=sev, tool="z", target="t"),
                                        evidence_id="E")]}
    lvl = lambda sev: json.loads(ws.render_sarif(prof, mk(sev)))["runs"][0]["results"][0]["level"]
    assert lvl("critical") == "error" and lvl("high") == "error"
    assert lvl("medium") == "warning"
    assert lvl("low") == "note" and lvl("info") == "note"


def test_export_report_json_roundtrips():
    prof, rep = _profile_with_one_finding()
    doc = json.loads(ws.export_report_json(prof, rep))
    assert doc["target"] == "site.test"
    assert "categories" in doc and "findings" in doc
    assert doc["findings"][0]["title"] == "Reflected XSS"


def test_collect_all_findings_sorted_most_severe_first():
    prof = {"security_gaps": [dict(ws.new_finding(title="low one", severity="low", tool="a", target="t"), evidence_id="E")]}
    rep = {"findings": [dict(ws.new_finding(title="crit one", severity="critical", tool="b", target="t"), evidence_id="E")]}
    allf = ws.collect_all_findings(prof, rep)
    assert [f["severity"] for f in allf] == ["critical", "low"]


# --- scan diff (patch-and-reverify) ----------------------------------------

def _F(title, sev, tool="t", owasp="A05"):
    return dict(ws.new_finding(title=title, severity=sev, tool=tool, target="x", owasp=owasp), evidence_id="E")


def test_diff_scans_fixed_new_persisting():
    old = {"target": "site.test", "findings": [
        _F("Missing HSTS", "low"), _F("Reflected XSS", "high", "nuclei", "A03"),
        _F("Directory listing is open: /files/", "low", "endpoint-probe")],
        "categories": {"endpoints": {"data": {"api_paths": ["/api/old.php", "/api/keep.php"]}}}}
    new = {"target": "site.test", "findings": [
        _F("Reflected XSS", "high", "nuclei", "A03"), _F("New open redirect", "medium", "nuclei", "A01")],
        "categories": {"endpoints": {"data": {"api_paths": ["/api/keep.php", "/api/new.php"]}}}}
    d = ws.diff_scans(json.dumps(old), new)  # mixed JSON text + dict input
    assert d["counts"] == {"fixed": 2, "new": 1, "persisting": 1,
                           "fixed_by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 2, "info": 0},
                           "new_by_severity": {"critical": 0, "high": 0, "medium": 1, "low": 0, "info": 0},
                           "endpoints_added": 1, "endpoints_removed": 1}
    assert {f["title"] for f in d["fixed"]} == {"Missing HSTS", "Directory listing is open: /files/"}
    assert [f["title"] for f in d["new"]] == ["New open redirect"]
    assert [f["title"] for f in d["persisting"]] == ["Reflected XSS"]
    assert d["endpoints_added"] == ["GET /api/new.php"]
    assert d["endpoints_removed"] == ["GET /api/old.php"]


def test_diff_scans_identity_ignores_evidence_id():
    a = {"findings": [dict(_F("Same bug", "high"), evidence_id="EVID-0001")]}
    b = {"findings": [dict(_F("Same bug", "high"), evidence_id="EVID-9999")]}
    d = ws.diff_scans(a, b)
    assert d["counts"]["persisting"] == 1 and d["counts"]["fixed"] == 0 and d["counts"]["new"] == 0


def test_render_diff_md_and_bad_input():
    d = ws.diff_scans("nonsense", {})
    assert d["counts"]["fixed"] == 0 and d["counts"]["new"] == 0
    md = ws.render_diff_md(ws.diff_scans({"findings": [_F("X", "high")]}, {"findings": []}))
    assert "Fixed:" in md and "[high] X" in md


# --- WordPress checks (native WPScan stand-in) ------------------------------

def _wp_fetcher(replies):
    import urllib.parse as up
    def fetch(u, method="GET"):
        pu = up.urlparse(u)
        key = pu.path + (("?" + pu.query) if pu.query else "")
        return replies.get(key, replies.get(pu.path, {"status": 404, "headers": {}, "body": ""}))
    return fetch


def test_wordpress_checks_finds_the_common_issues():
    rec = _Recorder()
    replies = {
        "/wp-json/wp/v2/users": {"status": 200, "headers": {},
            "body": '[{"id":1,"name":"Admin","slug":"admin"},{"id":2,"slug":"editor"}]'},
        "/xmlrpc.php": {"status": 405, "headers": {}, "body": "XML-RPC server accepts POST requests only."},
        "/?author=1": {"status": 301, "headers": {"Location": "https://w.test/author/admin/"}, "body": ""},
        "/readme.html": {"status": 200, "headers": {}, "body": "<h1>WordPress</h1> Version 6.4.2 "},
        "/wp-login.php": {"status": 200, "headers": {}, "body": "<form id=loginform><input name=user_login>"},
        "/wp-content/debug.log": {"status": 200, "headers": {},
            "body": "[31-Dec-2026 10:00:00 UTC] PHP Warning: boom in /var/www/x.php"},
    }
    r = ws.wordpress_checks("https://w.test", fetch=_wp_fetcher(replies), record_evidence=rec, target="w.test")
    assert r["detected"] and r["version"] == "6.4.2"
    titles = {f["title"] for f in r["findings"]}
    assert any("user names are listed by the REST API" in t for t in titles)
    assert any("XML-RPC is enabled" in t for t in titles)
    assert any("debug log is publicly readable" in t for t in titles)
    # debug log is the high-severity one, and every finding is evidence-linked
    dbg = [f for f in r["findings"] if "debug log" in f["title"]][0]
    assert dbg["severity"] == "high"
    assert all(f["evidence_id"] for f in r["findings"])


def test_wordpress_checks_quiet_on_non_wordpress():
    r = ws.wordpress_checks("https://x.test",
                            fetch=lambda u, method="GET": {"status": 404, "headers": {}, "body": ""},
                            target="x.test")
    assert r["detected"] is False
    assert r["findings"] == []


def test_summarize_payload_fields_json_and_form():
    j = ws._summarize_payload_fields('{"a":1,"password":"x"}', "application/json")
    assert j["kind"] == "json" and j["field_count"] == 2
    f = ws._summarize_payload_fields("user=bob&token=zzz", "application/x-www-form-urlencoded")
    assert f["kind"] == "form"
    tok = [x for x in f["fields"] if x["name"] == "token"][0]
    assert "redacted" in tok["value"].lower()


def test_mine_csp_technologies_names_services():
    csp = {"content-security-policy":
           "connect-src 'self' https://x.firebaseio.com https://api.razorpay.com "
           "https://www.google-analytics.com https://cdn.b-cdn.net"}
    names = {t["name"] for t in ws.mine_csp_technologies(csp)}
    assert {"Google Firebase", "Razorpay", "Google Analytics", "Bunny.net CDN"} <= names
    assert ws.mine_csp_technologies({}) == []


def test_build_site_profile_with_captured_traffic():
    rec = _Recorder()
    prof = ws.build_site_profile(
        "site.test", record_evidence=rec,
        reply={"headers": {"Server": "nginx",
                           "content-security-policy": "connect-src https://api.razorpay.com"},
               "status": 200, "body": "<html><a href='/home'>h</a></html>"},
        captured_traffic=_sample_traffic(),
    )
    assert "traffic" in prof["categories"]
    tr = prof["categories"]["traffic"]
    assert tr["evidence_id"]
    assert tr["data"]["counts"]["endpoints"] == 3
    # CSP-mined tech reaches the technologies category
    tech_names = {t["name"] for t in prof["categories"]["technologies"]["data"]["items"]}
    assert "Razorpay" in tech_names


def test_report_html_has_download_button_and_endpoints():
    rec = _Recorder()
    prof = ws.build_site_profile(
        "site.test", record_evidence=rec,
        reply={"headers": {"Server": "nginx"}, "status": 200,
               "body": "<html><a href='/api/x'>x</a></html>"},
        captured_traffic=_sample_traffic(),
    )
    html = ws.render_report_html(prof, {})
    assert "Download all endpoints" in html
    assert "data:application/json;base64," in html
    assert "data:text/csv;base64," in html
    assert 'download="endpoints-site.test.json"' in html
    assert "Endpoints &amp; payloads" in html
