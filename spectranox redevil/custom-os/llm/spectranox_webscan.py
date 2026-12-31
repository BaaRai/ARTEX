"""Spectranox Web Weakness Scanner.

Finds the weaknesses and critical facts of a target web site and ties every finding to a
piece of saved evidence. It does three things:

  1. Reads a site's own reply (headers, cookies, body, open ports) to decide whether a
     web firewall / WAF or a CDN sits in front of it, and whether the host looks like a
     decoy (honeypot).
  2. Runs the web scanners that ship with the system when they are installed -- Nikto,
     Nuclei, WPScan, OWASP ZAP (baseline) and, only when asked for, sqlmap -- and turns
     their output into one common kind of finding.
  3. Writes a fix for each finding in plain words.

The detection and reading logic uses only the Python standard library and never touches
the network, so it can be checked on its own. Running the outside scanners is kept behind
a look-up of the program on disk: a scanner that is not installed gives back a clear
"not available" note and never an invented finding. The caller passes in how to find a
program (`which`), how to run it (`runner`) and how to save evidence (`record_evidence`),
so the whole engine can be exercised without any of those really happening.

Nothing here decides whether a scan is allowed; the command layer checks scope and the
rules of engagement before it calls in.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

SEVERITY_ORDER: dict[str, int] = {
    "critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "unknown": 0,
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def said(sentence: str) -> ValueError:
    """A ValueError whose text was written for a person to read as it is."""
    exc = ValueError(sentence)
    exc.plain_text = sentence  # type: ignore[attr-defined]
    return exc


def severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(str(sev or "").strip().lower(), 0)


def normalize_severity(raw: Any) -> str:
    """Fold the many words and numbers scanners use into one small set."""
    if raw is None:
        return "unknown"
    s = str(raw).strip().lower()
    if not s:
        return "unknown"
    if s in SEVERITY_ORDER:
        return s
    # Numeric CVSS-like scores.
    try:
        score = float(s)
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
        return "info"
    except ValueError:
        pass
    aliases = {
        "crit": "critical", "severe": "critical", "emergency": "critical",
        "important": "high", "error": "high", "major": "high",
        "moderate": "medium", "warning": "medium", "warn": "medium", "med": "medium",
        "minor": "low", "note": "low",
        "informational": "info", "information": "info", "notice": "info", "ok": "info",
    }
    return aliases.get(s, "unknown")


# ---------------------------------------------------------------------------
# The common finding
# ---------------------------------------------------------------------------

def new_finding(
    *,
    title: str,
    severity: str,
    tool: str,
    target: str,
    description: str = "",
    observed: str = "",
    owasp: str = "",
    cwe: str = "",
    remediation: str = "",
    confidence: str = "firm",
    references: Sequence[str] | None = None,
    raw_excerpt: str = "",
) -> dict[str, Any]:
    """Build one finding. `evidence_id` starts empty and MUST be filled by
    `attach_evidence` before the finding is reported, so no finding can stand without a
    saved record behind it."""
    sev = normalize_severity(severity)
    owasp_code = owasp or map_owasp(title, description)
    return {
        "id": "",
        "title": title.strip() or "(untitled finding)",
        "severity": sev,
        "severity_rank": severity_rank(sev),
        "tool": tool,
        "target": target,
        "description": description.strip(),
        "observed": observed.strip(),
        "owasp": owasp_code,
        "cwe": cwe,
        "confidence": confidence,
        "remediation": (remediation or remediation_for(owasp_code, title)).strip(),
        "references": list(references or []),
        "raw_excerpt": raw_excerpt[:1200],
        "evidence_id": "",
        "captured_at": utc_now(),
    }


def attach_evidence(finding: dict[str, Any], evidence_id: str) -> dict[str, Any]:
    if not evidence_id:
        raise said("A finding cannot be saved without a piece of evidence behind it.")
    finding["evidence_id"] = evidence_id
    return finding


def finding_is_linked(finding: dict[str, Any]) -> bool:
    return bool(finding.get("evidence_id"))


def finalize_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Give each finding a short id and sort worst-first. Refuses any finding that was
    never tied to evidence, so the 'every finding has evidence' rule holds by code."""
    orphan = [f.get("title", "?") for f in findings if not finding_is_linked(f)]
    if orphan:
        raise said(
            "Some findings have no evidence behind them and were not reported: "
            + ", ".join(orphan[:5])
        )
    ordered = sorted(
        findings,
        key=lambda f: (-int(f.get("severity_rank", 0)), f.get("tool", ""), f.get("title", "")),
    )
    for i, f in enumerate(ordered, 1):
        f["id"] = f"WF-{i:04d}"
    return ordered


# ---------------------------------------------------------------------------
# OWASP mapping and fix guidance
# ---------------------------------------------------------------------------

_OWASP_HINTS: list[tuple[str, str]] = [
    (r"sql\s*inject|sqli|union\s+select|error-based|blind\s+sql", "A03"),
    (r"xss|cross[- ]site script|reflected|dom-based", "A03"),
    (r"command inject|os command|rce|remote code", "A03"),
    (r"ldap inject|xpath inject|template inject|ssti", "A03"),
    (r"traversal|lfi|local file|path disclosure|arbitrary file read", "A01"),
    (r"idor|object reference|broken access|forced browsing|authoriz", "A01"),
    (r"missing .*header|header not set|clickjack|x-frame|hsts|content security|csp|cors", "A05"),
    (r"default (page|file|account|credential)|directory listing|debug mode|misconfigur|open .*port|exposed .*panel", "A05"),
    (r"tls|ssl|certificate|weak cipher|sweet32|heartbleed|poodle|beast|expired cert", "A02"),
    (r"password|login|session|cookie .*secure|session fixation|brute", "A07"),
    (r"outdated|vulnerable version|known cve|end of life|eol|component", "A06"),
    (r"deseriali|integrity|unsigned|supply chain", "A08"),
    (r"log|audit|monitor", "A09"),
    (r"ssrf|server side request", "A10"),
]


def map_owasp(title: str, description: str = "") -> str:
    text = f"{title} {description}".lower()
    for pattern, code in _OWASP_HINTS:
        if re.search(pattern, text):
            return code
    return ""


_REMEDIATION: dict[str, str] = {
    "A01": "Check who is allowed to reach each page and each record on the server, not in the browser. "
           "Make every request prove it has the right to the exact item it names.",
    "A02": "Turn off old TLS versions and weak ciphers, serve the whole site over HTTPS, and renew the "
           "certificate before it runs out. Mark cookies Secure.",
    "A03": "Never build a query or a command by joining text. Use parameters the database or shell fills "
           "in, and clean or escape anything the visitor typed before it reaches the page.",
    "A05": "Set the missing safety response headers, hide version banners, turn off directory listing and "
           "debug pages, remove sample files, and close the ports the service does not need.",
    "A06": "Update the server, framework and plugins to a supported version, and remove parts that are no "
           "longer maintained.",
    "A07": "Lock accounts after repeated wrong passwords, require strong passwords, give each session a "
           "fresh id at login, and mark the session cookie HttpOnly and Secure.",
    "A08": "Only load code and updates that are signed, and check the signature before you trust them.",
    "A09": "Record security events and watch them, so an attack is noticed while it is happening.",
    "A10": "Do not let the server fetch a web address a visitor chose. Keep an allow-list of the hosts it "
           "may reach.",
}


def remediation_for(owasp_code: str, title: str = "") -> str:
    fix = _REMEDIATION.get((owasp_code or "").upper().split(":")[0])
    if fix:
        return fix
    return ("Confirm the finding by hand, decide the risk for this site, and apply the vendor's fix or "
            "configuration change, then test again.")


# ---------------------------------------------------------------------------
# WAF / web-firewall / CDN detection (offline, from a reply the caller already has)
# ---------------------------------------------------------------------------

# Each row: vendor, header names to watch, value patterns, cookie patterns, body patterns.
_WAF_SIGNATURES: list[dict[str, Any]] = [
    {"vendor": "Cloudflare", "kind": "WAF/CDN",
     "headers": ["cf-ray", "cf-cache-status", "cf-request-id"],
     "server": [r"cloudflare"], "cookies": [r"__cf_bm", r"cf_clearance"],
     "body": [r"attention required! \| cloudflare", r"cloudflare ray id"]},
    {"vendor": "Akamai", "kind": "WAF/CDN",
     "headers": ["x-akamai-transformed", "akamai-grn", "x-akamai-request-id"],
     "server": [r"akamaighost"], "cookies": [r"ak_bmsc", r"akavpau"],
     "body": [r"reference #\d+\.\w+", r"access denied.*akamai"]},
    {"vendor": "AWS CloudFront / WAF", "kind": "WAF/CDN",
     "headers": ["x-amz-cf-id", "x-amz-cf-pop", "x-amzn-requestid", "x-amzn-waf-action"],
     "server": [r"cloudfront", r"awselb", r"amazon"], "cookies": [r"awsalb"],
     "body": [r"request blocked.*aws", r"generated by cloudfront"]},
    {"vendor": "Imperva / Incapsula", "kind": "WAF",
     "headers": ["x-iinfo", "x-cdn"], "server": [r"incapsula"],
     "cookies": [r"incap_ses", r"visid_incap", r"nlbi_"],
     "body": [r"incapsula incident id", r"powered by imperva"]},
    {"vendor": "F5 BIG-IP ASM", "kind": "WAF",
     "headers": ["x-waf-event", "x-cnection"], "server": [r"big-?ip", r"bigipserver"],
     "cookies": [r"bigipserver", r"ts[0-9a-f]{8}", r"f5_"],
     "body": [r"the requested url was rejected", r"support id is"]},
    {"vendor": "Sucuri CloudProxy", "kind": "WAF/CDN",
     "headers": ["x-sucuri-id", "x-sucuri-cache"], "server": [r"sucuri"],
     "cookies": [], "body": [r"access denied.*sucuri", r"sucuri website firewall"]},
    {"vendor": "ModSecurity", "kind": "WAF",
     "headers": ["x-mod-security", "mod_security"], "server": [r"mod_security", r"modsecurity"],
     "cookies": [], "body": [r"mod_security", r"not acceptable.*your browser sent a request"]},
    {"vendor": "Barracuda", "kind": "WAF",
     "headers": ["barra_counter_session"], "server": [r"barracuda"],
     "cookies": [r"barra_counter_session", r"bni__"], "body": [r"barracuda", r"you are being blocked"]},
    {"vendor": "Fortinet FortiWeb", "kind": "WAF",
     "headers": [], "server": [r"fortiweb"], "cookies": [r"fortiwafsid", r"cookiesession1"],
     "body": [r"web page blocked", r"fortiweb"]},
    {"vendor": "Citrix NetScaler", "kind": "WAF/LB",
     "headers": [], "server": [r"netscaler"], "cookies": [r"ns_af", r"citrix_ns_id", r"nsc_"],
     "body": [r"netscaler", r"your request has been blocked"]},
    {"vendor": "DDoS-Guard", "kind": "WAF/CDN",
     "headers": [], "server": [r"ddos-guard"], "cookies": [r"__ddg"],
     "body": [r"ddos-guard"]},
    {"vendor": "StackPath / Highwinds", "kind": "WAF/CDN",
     "headers": ["x-hw", "x-sp-url"], "server": [r"stackpath", r"highwinds"],
     "cookies": [], "body": [r"stackpath", r"this website is using a security service"]},
    {"vendor": "Wordfence", "kind": "WAF (WordPress)",
     "headers": [], "server": [], "cookies": [r"wfvt_", r"wordfence_verifiedhuman"],
     "body": [r"generated by wordfence", r"your access to this site has been limited"]},
    {"vendor": "Azure Front Door / WAF", "kind": "WAF/CDN",
     "headers": ["x-azure-ref", "x-fd-healthprobe"], "server": [r"microsoft-azure"],
     "cookies": [], "body": [r"the request is blocked", r"x-azure-ref"]},
    {"vendor": "Hostinger CDN", "kind": "WAF/CDN",
     "headers": ["x-hcdn-request-id", "x-hcdn-cache-status", "x-hcdn-upstream-rt"],
     "server": [r"\bhcdn\b", r"hostinger"], "cookies": [],
     "body": [r"checking your browser before accessing", r"/hcdn-cgi/"]},
]


def detect_waf(
    headers: dict[str, str] | None,
    status: int = 0,
    body: str = "",
    cookies: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Decide, from a reply the caller already has, whether a web firewall or CDN is in front
    of the site. Header names are matched without case. Returns the vendors seen and the exact
    signals that gave them away, so the result can be shown as its own evidence."""
    low_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    header_blob = " ".join(f"{k}: {v}" for k, v in low_headers.items()).lower()
    server_val = low_headers.get("server", "") + " " + low_headers.get("x-powered-by", "")
    cookie_blob = " ".join(cookies or []).lower()
    # A reply with no explicit cookie list still carries Set-Cookie in the headers.
    cookie_blob += " " + low_headers.get("set-cookie", "").lower()
    body_low = (body or "").lower()

    vendors: list[dict[str, Any]] = []
    for sig in _WAF_SIGNATURES:
        signals: list[str] = []
        for h in sig["headers"]:
            if h.lower() in low_headers:
                signals.append(f"response header '{h}'")
        for pat in sig.get("server", []):
            if re.search(pat, server_val):
                signals.append(f"server banner matches '{pat}'")
        for pat in sig.get("cookies", []):
            if re.search(pat, cookie_blob):
                signals.append(f"cookie matches '{pat}'")
        for pat in sig.get("body", []):
            if re.search(pat, body_low):
                signals.append(f"block-page text matches '{pat}'")
        if signals:
            vendors.append({
                "vendor": sig["vendor"],
                "kind": sig["kind"],
                "signals": signals,
                "confidence": "firm" if len(signals) >= 2 else "tentative",
            })

    blocking_status = status in (401, 403, 406, 409, 419, 429, 503)
    generic_block = bool(re.search(r"request (blocked|rejected|denied)|access denied|forbidden|"
                                   r"security service|are you a robot|captcha", body_low)) or blocking_status
    detected = bool(vendors) or (generic_block and not low_headers)
    return {
        "detected": detected,
        "vendors": vendors,
        "generic_block_signal": generic_block,
        "status_observed": status,
        "note": ("A firewall vendor was named by the reply." if vendors else
                 "A block-style reply was seen but no vendor named." if generic_block else
                 "No web firewall was seen in this reply; one may still sit in front of other paths."),
    }


# ---------------------------------------------------------------------------
# Honeypot heuristics (offline, from recon the caller already has)
# ---------------------------------------------------------------------------

_HONEYPOT_BANNERS: list[tuple[str, str]] = [
    (r"cowrie", "Cowrie SSH/Telnet honeypot"),
    (r"kippo", "Kippo SSH honeypot"),
    (r"ssh-2\.0-openssh_5\.1p1 debian-5", "Kippo default SSH banner"),
    (r"dionaea", "Dionaea malware honeypot"),
    (r"nepenthes", "Nepenthes honeypot"),
    (r"glastopf", "Glastopf web honeypot"),
    (r"conpot|siemens.*s7|modbus.*slave 255", "Conpot ICS/SCADA honeypot"),
    (r"honeyd", "Honeyd honeypot"),
    (r"amun", "Amun honeypot"),
    (r"artillery", "Artillery honeypot"),
    (r"this is a honeypot|honeypot|decoy system", "Self-declared decoy"),
]


def honeypot_signals(
    open_ports: Sequence[dict[str, Any]] | None,
    technologies: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Weigh signs that a host is a decoy rather than a real server. Each open port is a dict
    with at least 'port' and optionally 'service' and 'banner'/'product'. This is a judgement
    of likelihood, never a certainty, and it says so."""
    ports = list(open_ports or [])
    signals: list[str] = []
    score = 0

    banners = []
    for p in ports:
        text = " ".join(str(p.get(k, "")) for k in ("service", "product", "banner", "version", "extrainfo")).lower()
        banners.append(text)
        for pat, name in _HONEYPOT_BANNERS:
            if re.search(pat, text):
                signals.append(f"port {p.get('port', '?')} banner looks like {name}")
                score += 4

    open_count = len(ports)
    if open_count >= 15:
        signals.append(f"{open_count} ports answer as open, far more than a normal server shows")
        score += 2
    if open_count >= 25:
        score += 2

    # Many ports returning the exact same banner is a classic emulation tell.
    nonempty = [b for b in banners if b.strip()]
    if len(nonempty) >= 4 and len(set(nonempty)) == 1:
        signals.append("several different ports return the identical banner, which real services rarely do")
        score += 3

    # Services that almost never coexist on one honest box.
    services = {str(p.get("service", "")).lower() for p in ports}
    odd_mix = {"mssql", "oracle", "vnc", "rdp", "mysql", "postgresql", "telnet", "smtp"} & services
    if len(odd_mix) >= 5:
        signals.append("a very unusual mix of heavy services sits on one host: " + ", ".join(sorted(odd_mix)))
        score += 2

    likely = score >= 4
    return {
        "likely_honeypot": likely,
        "score": score,
        "signals": signals,
        "note": ("Several decoy-style signs were seen; treat findings from this host with care and "
                 "confirm by hand." if likely else
                 "Nothing clearly points to a decoy, but a quiet honeypot can still look normal."),
    }


# ---------------------------------------------------------------------------
# Parsers: each scanner's own output -> a list of common findings
# (No evidence id yet; the orchestrator attaches it after saving the raw output.)
# ---------------------------------------------------------------------------

def _as_json(raw: Any) -> Any:
    if isinstance(raw, (dict, list)):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def parse_nikto(raw: Any, target: str = "") -> list[dict[str, Any]]:
    """Nikto -Format json. Each vulnerability becomes one finding."""
    data = _as_json(raw)
    findings: list[dict[str, Any]] = []
    hosts = data if isinstance(data, list) else [data] if isinstance(data, dict) else []
    for host in hosts:
        if not isinstance(host, dict):
            continue
        tgt = target or host.get("host") or host.get("ip") or ""
        for v in host.get("vulnerabilities", []) or []:
            if not isinstance(v, dict):
                continue
            msg = str(v.get("msg") or v.get("message") or "").strip()
            osvdb = str(v.get("OSVDB") or v.get("id") or "")
            refs = [str(v["references"])] if v.get("references") else []
            # First sentence for the title, but do not break on the dot inside names like
            # "robots.txt" or a version "2.6.1": split only on a period followed by whitespace.
            first_sentence = re.split(r"\.\s+", msg)[0].strip()
            findings.append(new_finding(
                title=(first_sentence[:120] or "Nikto finding"),
                severity="medium",
                tool="nikto",
                target=tgt,
                description=msg,
                observed=f"{v.get('method', 'GET')} {v.get('url', '')}".strip(),
                references=refs,
                raw_excerpt=json.dumps(v)[:1200],
                confidence="tentative",
            ))
    return findings


def parse_nuclei(raw: Any, target: str = "") -> list[dict[str, Any]]:
    """Nuclei -jsonl: one JSON object per line."""
    findings: list[dict[str, Any]] = []
    lines: list[Any]
    if isinstance(raw, list):
        lines = raw
    else:
        lines = []
        for ln in str(raw or "").splitlines():
            ln = ln.strip()
            if not ln:
                continue
            obj = _as_json(ln)
            if obj is not None:
                lines.append(obj)
    for obj in lines:
        if not isinstance(obj, dict):
            continue
        info = obj.get("info", {}) if isinstance(obj.get("info"), dict) else {}
        name = str(info.get("name") or obj.get("template-id") or "Nuclei match")
        sev = info.get("severity") or "info"
        matched = obj.get("matched-at") or obj.get("host") or target
        classification = info.get("classification", {}) if isinstance(info.get("classification"), dict) else {}
        cwe = ""
        if classification.get("cwe-id"):
            cwe = ", ".join(classification["cwe-id"]) if isinstance(classification["cwe-id"], list) else str(classification["cwe-id"])
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        findings.append(new_finding(
            title=name[:120],
            severity=sev,
            tool="nuclei",
            target=target or str(obj.get("host") or ""),
            description=str(info.get("description") or ""),
            observed=f"matched at {matched}",
            cwe=cwe,
            references=[str(r) for r in refs][:5],
            raw_excerpt=json.dumps(obj)[:1200],
        ))
    return findings


def parse_wpscan(raw: Any, target: str = "") -> list[dict[str, Any]]:
    """WPScan --format json. Reads version and plugin vulnerabilities."""
    data = _as_json(raw)
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    tgt = target or data.get("target_url") or ""

    def _emit(section_name: str, node: dict[str, Any]) -> None:
        for vuln in node.get("vulnerabilities", []) or []:
            if not isinstance(vuln, dict):
                continue
            refs = []
            r = vuln.get("references", {}) if isinstance(vuln.get("references"), dict) else {}
            for key in ("url", "cve", "wpvulndb"):
                vals = r.get(key)
                if isinstance(vals, list):
                    refs.extend(str(x) for x in vals)
            v_title = str(vuln.get("title") or f"{section_name} vulnerability")
            findings.append(new_finding(
                title=v_title[:120],
                severity="high",
                tool="wpscan",
                target=tgt,
                description=f"WordPress {section_name}: {vuln.get('title', '')}",
                observed=f"fixed in {vuln.get('fixed_in') or 'unknown version'}",
                owasp=(map_owasp(v_title) or "A06"),
                references=refs[:5],
                raw_excerpt=json.dumps(vuln)[:1200],
            ))

    ver = data.get("version")
    if isinstance(ver, dict):
        _emit("core", ver)
    for group in ("plugins", "themes"):
        node = data.get(group, {})
        if isinstance(node, dict):
            for _name, item in node.items():
                if isinstance(item, dict):
                    _emit(group[:-1], item)
    # Interesting findings (users enumerated, config backups, etc.)
    for item in data.get("interesting_findings", []) or []:
        if not isinstance(item, dict):
            continue
        to_s = str(item.get("to_s") or item.get("type") or "")
        findings.append(new_finding(
            title=("WordPress note: " + to_s)[:120],
            severity="info",
            tool="wpscan",
            target=tgt,
            description=to_s,
            observed=str(item.get("url") or ""),
            owasp="A05",
            raw_excerpt=json.dumps(item)[:1200],
        ))
    return findings


_SQLMAP_HIT = re.compile(
    r"parameter '([^']+)'.*?(?:is vulnerable|might be injectable)|"
    r"the back-end DBMS is (\w+)|Parameter: ([^\s]+) \(",
    re.IGNORECASE | re.DOTALL,
)


def parse_sqlmap(raw: Any, target: str = "") -> list[dict[str, Any]]:
    """sqlmap writes plain text. Report a finding only when it states a parameter is
    injectable, never on a 'not injectable' run."""
    text = raw if isinstance(raw, str) else json.dumps(raw)
    findings: list[dict[str, Any]] = []
    params: set[str] = set()
    for m in re.finditer(r"Parameter:\s*([^\s]+)\s*\(", text):
        params.add(m.group(1))
    for m in re.finditer(r"parameter '([^']+)' is vulnerable", text, re.IGNORECASE):
        params.add(m.group(1))
    dbms_m = re.search(r"back-end DBMS:\s*([^\n]+)", text) or re.search(r"the back-end DBMS is ([^\n.]+)", text)
    dbms = dbms_m.group(1).strip() if dbms_m else ""
    for param in sorted(params):
        findings.append(new_finding(
            title=f"SQL injection in parameter '{param}'",
            severity="critical",
            tool="sqlmap",
            target=target,
            description=("sqlmap reports that this parameter accepts injected SQL"
                         + (f"; the database engine looks like {dbms}." if dbms else ".")),
            observed=f"parameter: {param}" + (f", DBMS: {dbms}" if dbms else ""),
            owasp="A03",
            cwe="CWE-89",
            raw_excerpt=text[:1200],
        ))
    return findings


def parse_zap(raw: Any, target: str = "") -> list[dict[str, Any]]:
    """OWASP ZAP baseline JSON report (-J). Walks sites -> alerts."""
    data = _as_json(raw)
    findings: list[dict[str, Any]] = []
    if not isinstance(data, dict):
        return findings
    _risk = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    for site in data.get("site", []) or []:
        if not isinstance(site, dict):
            continue
        tgt = target or site.get("@name") or ""
        for alert in site.get("alerts", []) or []:
            if not isinstance(alert, dict):
                continue
            sev = _risk.get(str(alert.get("riskcode", "")), normalize_severity(alert.get("riskdesc", "")))
            instances = alert.get("instances", []) or []
            observed = ""
            if instances and isinstance(instances[0], dict):
                observed = f"{instances[0].get('method', 'GET')} {instances[0].get('uri', '')}".strip()
            refs = []
            if alert.get("reference"):
                refs = [r for r in re.split(r"<p>|</p>|\n", str(alert["reference"])) if r.strip()]
            findings.append(new_finding(
                title=str(alert.get("alert") or alert.get("name") or "ZAP alert")[:120],
                severity=sev,
                tool="zap",
                target=tgt,
                description=re.sub(r"<[^>]+>", " ", str(alert.get("desc") or "")).strip(),
                observed=observed,
                cwe=("CWE-" + str(alert["cweid"])) if alert.get("cweid") not in (None, "", "-1") else "",
                remediation=re.sub(r"<[^>]+>", " ", str(alert.get("solution") or "")).strip(),
                references=refs[:5],
                raw_excerpt=json.dumps(alert)[:1200],
            ))
    return findings


# ---------------------------------------------------------------------------
# Technology fingerprinting (data-driven; offline)
# ---------------------------------------------------------------------------
#
# Each row names one technology and the hard signals that prove it, so a match can be shown
# with the exact thing that gave it away. The engine is data-driven: a much larger
# Wappalyzer-style database can be merged with load_fingerprint_db(), which lifts coverage
# into the thousands. The built-in set below is the always-present, reviewed core.

_TECH_SIGNATURES: list[dict[str, Any]] = [
    # --- Web servers ---
    {"name": "nginx", "cat": "Web server", "server": [r"nginx"]},
    {"name": "Apache httpd", "cat": "Web server", "server": [r"apache"]},
    {"name": "Microsoft IIS", "cat": "Web server", "server": [r"microsoft-iis"], "headers": ["x-aspnet-version"]},
    {"name": "LiteSpeed", "cat": "Web server", "server": [r"litespeed"]},
    {"name": "OpenResty", "cat": "Web server", "server": [r"openresty"]},
    {"name": "Caddy", "cat": "Web server", "server": [r"caddy"]},
    {"name": "Tomcat", "cat": "App server", "server": [r"apache-coyote"], "body": [r"apache tomcat"]},
    {"name": "Jetty", "cat": "App server", "server": [r"jetty"]},
    {"name": "Gunicorn", "cat": "App server", "server": [r"gunicorn"]},
    {"name": "Kestrel", "cat": "App server", "server": [r"kestrel"]},
    # --- Languages / runtimes ---
    {"name": "PHP", "cat": "Language", "headers": ["x-powered-by"], "server": [r"php/"],
     "value": {"x-powered-by": r"php"}, "cookies": [r"phpsessid"]},
    {"name": "ASP.NET", "cat": "Language", "headers": ["x-aspnet-version", "x-aspnetmvc-version"],
     "value": {"x-powered-by": r"asp\.net"}, "cookies": [r"asp\.net_sessionid"]},
    {"name": "Java", "cat": "Language", "cookies": [r"jsessionid"]},
    {"name": "Node.js (Express)", "cat": "Framework", "value": {"x-powered-by": r"express"}},
    {"name": "Ruby on Rails", "cat": "Framework", "cookies": [r"_rails", r"_session_id"],
     "value": {"x-powered-by": r"phusion passenger"}},
    {"name": "Python", "cat": "Language", "value": {"x-powered-by": r"python"}, "server": [r"werkzeug", r"uvicorn"]},
    {"name": "Django", "cat": "Framework", "cookies": [r"csrftoken", r"django"], "body": [r"__admin_media_prefix__"]},
    {"name": "Flask", "cat": "Framework", "server": [r"werkzeug"], "cookies": [r"session=.*\."]},
    {"name": "Laravel", "cat": "Framework", "cookies": [r"laravel_session", r"xsrf-token"]},
    {"name": "Next.js", "cat": "Framework", "headers": ["x-nextjs-cache"], "body": [r"/_next/static", r"__next_data__"]},
    {"name": "Nuxt.js", "cat": "Framework", "body": [r"__nuxt__", r"/_nuxt/"]},
    {"name": "React", "cat": "JS framework", "body": [r"data-reactroot", r"react(?:-dom)?(?:\.min)?\.js", r"__react"]},
    {"name": "Vue.js", "cat": "JS framework", "body": [r"vue(?:\.min)?\.js", r"data-v-[0-9a-f]{8}", r"__vue__"]},
    {"name": "Angular", "cat": "JS framework", "body": [r"ng-version", r"angular(?:\.min)?\.js", r"ng-app"]},
    {"name": "Svelte", "cat": "JS framework", "body": [r"svelte-[0-9a-z]+"]},
    {"name": "jQuery", "cat": "JS library", "body": [r"jquery(?:[-.][0-9.]+)?(?:\.min)?\.js", r"jquery(?:\.min)?\.js"]},
    {"name": "Bootstrap", "cat": "UI framework", "body": [r"bootstrap(?:\.min)?\.(?:css|js)", r"class=\"[^\"]*\bcol-(?:xs|sm|md|lg)-"]},
    {"name": "Tailwind CSS", "cat": "UI framework", "body": [r"tailwind", r"class=\"[^\"]*\b(?:flex|grid|px-\d|py-\d|text-(?:sm|lg|xl))\b"]},
    {"name": "Font Awesome", "cat": "Icons", "body": [r"font-?awesome", r"fa-[a-z-]+"]},
    # --- CMS / ecommerce ---
    {"name": "WordPress", "cat": "CMS", "body": [r"/wp-content/", r"/wp-includes/", r"wp-json"],
     "headers": ["x-wp-total"], "meta": {"generator": r"wordpress"}},
    {"name": "Drupal", "cat": "CMS", "headers": ["x-drupal-cache", "x-generator"], "body": [r"/sites/default/files", r"drupal\.settings"],
     "meta": {"generator": r"drupal"}},
    {"name": "Joomla", "cat": "CMS", "body": [r"/media/jui/", r"option=com_"], "meta": {"generator": r"joomla"}},
    {"name": "Magento", "cat": "Ecommerce", "cookies": [r"mage-", r"x-magento"], "body": [r"/static/version\d+", r"mage/cookies"]},
    {"name": "Shopify", "cat": "Ecommerce", "server": [r"cloudflare"], "body": [r"cdn\.shopify\.com", r"shopify\.theme"],
     "headers": ["x-shopify-stage", "x-shopid"]},
    {"name": "WooCommerce", "cat": "Ecommerce", "body": [r"/plugins/woocommerce/", r"woocommerce"], "cookies": [r"woocommerce_"]},
    {"name": "PrestaShop", "cat": "Ecommerce", "cookies": [r"prestashop"], "body": [r"prestashop"]},
    {"name": "Ghost", "cat": "CMS", "meta": {"generator": r"ghost"}, "body": [r"/ghost/"]},
    {"name": "Wix", "cat": "Site builder", "body": [r"wix\.com", r"wixstatic\.com", r"X-Wix-"]},
    {"name": "Squarespace", "cat": "Site builder", "body": [r"squarespace", r"static1\.squarespace\.com"]},
    {"name": "HubSpot CMS", "cat": "CMS", "body": [r"hs-scripts\.com", r"hubspot"]},
    # --- CDNs / infra ---
    {"name": "Cloudflare", "cat": "CDN/WAF", "server": [r"cloudflare"], "headers": ["cf-ray"]},
    {"name": "Akamai", "cat": "CDN", "server": [r"akamaighost"], "headers": ["x-akamai-transformed"]},
    {"name": "Amazon CloudFront", "cat": "CDN", "server": [r"cloudfront"], "headers": ["x-amz-cf-id"]},
    {"name": "Fastly", "cat": "CDN", "headers": ["x-served-by", "x-fastly-request-id"], "value": {"x-served-by": r"cache-"}},
    {"name": "Varnish", "cat": "Cache", "headers": ["x-varnish", "via"], "value": {"via": r"varnish"}},
    {"name": "Amazon S3", "cat": "Hosting", "server": [r"amazons3"], "headers": ["x-amz-request-id"]},
    {"name": "Google Cloud", "cat": "Hosting", "server": [r"gse", r"google frontend"]},
    {"name": "Vercel", "cat": "Hosting", "server": [r"vercel"], "headers": ["x-vercel-id"]},
    {"name": "Netlify", "cat": "Hosting", "server": [r"netlify"], "headers": ["x-nf-request-id"]},
    {"name": "GitHub Pages", "cat": "Hosting", "server": [r"github\.com"], "headers": ["x-github-request-id"]},
    # --- Analytics / marketing ---
    {"name": "Google Analytics", "cat": "Analytics", "body": [r"google-analytics\.com/analytics\.js", r"gtag\('config'", r"googletagmanager\.com/gtag", r"ga\('create'"]},
    {"name": "Google Tag Manager", "cat": "Tag manager", "body": [r"googletagmanager\.com/gtm\.js", r"gtm-[a-z0-9]+"]},
    {"name": "Facebook Pixel", "cat": "Analytics", "body": [r"connect\.facebook\.net/.*/fbevents\.js", r"fbq\('init'"]},
    {"name": "Hotjar", "cat": "Analytics", "body": [r"static\.hotjar\.com", r"hjid"]},
    {"name": "Segment", "cat": "Analytics", "body": [r"cdn\.segment\.com/analytics\.js"]},
    {"name": "Matomo", "cat": "Analytics", "body": [r"matomo\.js", r"piwik\.js"]},
    # --- Security headers / auth ---
    {"name": "reCAPTCHA", "cat": "CAPTCHA", "body": [r"google\.com/recaptcha", r"grecaptcha"]},
    {"name": "hCaptcha", "cat": "CAPTCHA", "body": [r"hcaptcha\.com"]},
    {"name": "Cloudflare Turnstile", "cat": "CAPTCHA", "body": [r"challenges\.cloudflare\.com/turnstile"]},
    {"name": "Auth0", "cat": "Auth", "body": [r"cdn\.auth0\.com", r"auth0\.com/js"]},
    {"name": "Okta", "cat": "Auth", "body": [r"okta\.com", r"oktacdn\.com"]},
    # --- Misc frontend ---
    {"name": "Cloudflare Rocket Loader", "cat": "Optimisation", "body": [r"cloudflare\.com/.*rocket-loader"]},
    {"name": "Webpack", "cat": "Build tool", "body": [r"webpackjsonp", r"__webpack_require__"]},
    {"name": "Google Fonts", "cat": "Fonts", "body": [r"fonts\.googleapis\.com", r"fonts\.gstatic\.com"]},
    {"name": "Lodash", "cat": "JS library", "body": [r"lodash(?:\.min)?\.js"]},
    {"name": "Moment.js", "cat": "JS library", "body": [r"moment(?:\.min)?\.js"]},
    {"name": "Modernizr", "cat": "JS library", "body": [r"modernizr(?:\.min)?\.js"]},
    # --- More CMS / platforms ---
    {"name": "TYPO3", "cat": "CMS", "body": [r"/typo3conf/", r"/typo3temp/"], "meta": {"generator": r"typo3"}},
    {"name": "Umbraco", "cat": "CMS", "body": [r"/umbraco/", r"umbraco\.js"], "cookies": [r"umb_"]},
    {"name": "Sitecore", "cat": "CMS", "body": [r"/sitecore/", r"sc_mode"], "cookies": [r"sc_analytics"]},
    {"name": "Contentful", "cat": "Headless CMS", "body": [r"ctfassets\.net", r"cdn\.contentful\.com"]},
    {"name": "Strapi", "cat": "Headless CMS", "body": [r"/uploads/.*strapi", r"strapi"]},
    {"name": "Craft CMS", "cat": "CMS", "cookies": [r"craftsessionid"], "body": [r"/cpresources/"]},
    {"name": "BigCommerce", "cat": "Ecommerce", "body": [r"cdn\d*\.bigcommerce\.com", r"bigcommerce"]},
    {"name": "OpenCart", "cat": "Ecommerce", "body": [r"index\.php\?route=", r"catalog/view/theme"]},
    {"name": "Salesforce Commerce", "cat": "Ecommerce", "body": [r"demandware\.(?:static|edgesuite)", r"/on/demandware\.store/"]},
    # --- More frameworks / build ---
    {"name": "Symfony", "cat": "Framework", "headers": ["x-debug-token"], "cookies": [r"symfony"], "body": [r"/bundles/", r"sf-toolbar"]},
    {"name": "CodeIgniter", "cat": "Framework", "cookies": [r"ci_session", r"ci_csrf_token"]},
    {"name": "Spring", "cat": "Framework", "cookies": [r"jsessionid"], "headers": ["x-application-context"]},
    {"name": "ASP.NET Core", "cat": "Framework", "headers": ["x-aspnet-core"], "cookies": [r"\.aspnetcore"]},
    {"name": "Gatsby", "cat": "Framework", "body": [r"/page-data/", r"___gatsby", r"gatsby-"]},
    {"name": "Remix", "cat": "Framework", "body": [r"__remixcontext", r"/build/_shared/"]},
    {"name": "Astro", "cat": "Framework", "body": [r"astro-island", r"astro-root", r"data-astro-"]},
    {"name": "Ember.js", "cat": "JS framework", "body": [r"ember(?:\.min)?\.js", r"ember-application", r"id=\"ember\d"]},
    {"name": "Alpine.js", "cat": "JS framework", "body": [r"alpinejs", r"\bx-data\b"]},
    {"name": "htmx", "cat": "JS library", "body": [r"htmx(?:\.min)?\.js", r"\bhx-(?:get|post|target)\b"]},
    {"name": "Preact", "cat": "JS framework", "body": [r"preact(?:\.min)?\.js"]},
    # --- Analytics / monitoring / support ---
    {"name": "Mixpanel", "cat": "Analytics", "body": [r"cdn\.mxpnl\.com", r"mixpanel"]},
    {"name": "Amplitude", "cat": "Analytics", "body": [r"cdn\.amplitude\.com", r"amplitude\.getInstance"]},
    {"name": "Plausible", "cat": "Analytics", "body": [r"plausible\.io/js"]},
    {"name": "Fathom", "cat": "Analytics", "body": [r"cdn\.usefathom\.com"]},
    {"name": "New Relic", "cat": "Monitoring", "body": [r"js-agent\.newrelic\.com", r"nr-data\.net", r"newrelic"]},
    {"name": "Sentry", "cat": "Monitoring", "body": [r"sentry-cdn\.com", r"@sentry/browser", r"sentry\.io"]},
    {"name": "LogRocket", "cat": "Monitoring", "body": [r"cdn\.logrocket\.io", r"logrocket"]},
    {"name": "FullStory", "cat": "Analytics", "body": [r"fullstory\.com/s/fs\.js", r"\bFS\.identify\b"]},
    {"name": "Intercom", "cat": "Support", "body": [r"widget\.intercom\.io", r"intercomcdn\.com"]},
    {"name": "Zendesk", "cat": "Support", "body": [r"static\.zdassets\.com", r"zendesk"]},
    {"name": "Crisp", "cat": "Support", "body": [r"client\.crisp\.chat"]},
    {"name": "Drift", "cat": "Support", "body": [r"js\.driftt\.com", r"drift\.load"]},
    {"name": "OneTrust", "cat": "Consent", "body": [r"cdn\.cookielaw\.org", r"onetrust"]},
    {"name": "Cookiebot", "cat": "Consent", "body": [r"consent\.cookiebot\.com"]},
    # --- Payments ---
    {"name": "Stripe", "cat": "Payments", "body": [r"js\.stripe\.com", r"\bStripe\(" ]},
    {"name": "PayPal", "cat": "Payments", "body": [r"paypalobjects\.com", r"paypal\.com/sdk/js"]},
    {"name": "Razorpay", "cat": "Payments", "body": [r"checkout\.razorpay\.com", r"razorpay"]},
    {"name": "Braintree", "cat": "Payments", "body": [r"js\.braintreegateway\.com"]},
    # --- JS libraries / maps / media ---
    {"name": "D3.js", "cat": "JS library", "body": [r"d3(?:\.v\d+)?(?:\.min)?\.js", r"d3js\.org"]},
    {"name": "Chart.js", "cat": "JS library", "body": [r"chart(?:\.min)?\.js", r"chart\.js"]},
    {"name": "Highcharts", "cat": "JS library", "body": [r"highcharts(?:\.min)?\.js"]},
    {"name": "Three.js", "cat": "JS library", "body": [r"three(?:\.min)?\.js", r"three\.module\.js"]},
    {"name": "GSAP", "cat": "JS library", "body": [r"gsap(?:\.min)?\.js", r"TweenMax"]},
    {"name": "Swiper", "cat": "JS library", "body": [r"swiper(?:-bundle)?(?:\.min)?\.(?:js|css)"]},
    {"name": "Leaflet", "cat": "Maps", "body": [r"leaflet(?:\.min)?\.(?:js|css)", r"unpkg\.com/leaflet"]},
    {"name": "Mapbox", "cat": "Maps", "body": [r"api\.mapbox\.com", r"mapbox-gl(?:\.min)?\.js"]},
    {"name": "Google Maps", "cat": "Maps", "body": [r"maps\.googleapis\.com/maps/api"]},
    {"name": "Vimeo", "cat": "Video", "body": [r"player\.vimeo\.com", r"vimeocdn\.com"]},
    {"name": "Wistia", "cat": "Video", "body": [r"fast\.wistia\.(?:com|net)"]},
    # --- Search / infra ---
    {"name": "Algolia", "cat": "Search", "body": [r"algolia(?:net)?\.com", r"algoliasearch"]},
    {"name": "WP Engine", "cat": "Hosting", "headers": ["x-wpe-loopback-upstream"], "cookies": [r"wpengine"]},
    {"name": "Kinsta", "cat": "Hosting", "headers": ["x-kinsta-cache"], "server": [r"kinsta"]},
    {"name": "Cloudflare Workers", "cat": "Edge", "server": [r"cloudflare-workers"]},
    # --- Marketing ---
    {"name": "Mailchimp", "cat": "Marketing", "body": [r"chimpstatic\.com", r"list-manage\.com", r"mc\.us\d+\.list-manage"]},
    {"name": "Klaviyo", "cat": "Marketing", "body": [r"static\.klaviyo\.com", r"klaviyo"]},
    {"name": "Marketo", "cat": "Marketing", "body": [r"munchkin\.marketo\.net", r"//app-\w+\.marketo\.com"]},
    {"name": "Adobe Fonts (Typekit)", "cat": "Fonts", "body": [r"use\.typekit\.net", r"typekit"]},
]

# A place to merge a bigger external fingerprint database at runtime.
_EXTRA_SIGNATURES: list[dict[str, Any]] = []


def load_fingerprint_db(path: str | Path) -> int:
    """Merge a Wappalyzer-style technologies JSON (name -> {headers,cookies,html,meta,...})
    so coverage grows from the built-in core into the thousands. Returns how many were added.
    Unreadable or odd files are ignored rather than stopping a scan."""
    global _EXTRA_SIGNATURES
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return 0
    techs = data.get("technologies", data) if isinstance(data, dict) else {}
    added: list[dict[str, Any]] = []

    def _as_list(v: Any) -> list[str]:
        if isinstance(v, list):
            return [str(x) for x in v]
        if isinstance(v, dict):
            return [str(k) for k in v]
        if v is None:
            return []
        return [str(v)]

    for name, spec in (techs.items() if isinstance(techs, dict) else []):
        if not isinstance(spec, dict):
            continue
        cats = spec.get("cats") or []
        body_pats = _as_list(spec.get("html")) + _as_list(spec.get("scriptSrc")) + _as_list(spec.get("script"))
        header_names = list(spec["headers"].keys()) if isinstance(spec.get("headers"), dict) else []
        cookie_pats = list(spec["cookies"].keys()) if isinstance(spec.get("cookies"), dict) else []
        meta = {}
        if isinstance(spec.get("meta"), dict) and "generator" in spec["meta"]:
            meta["generator"] = str(spec["meta"]["generator"]) or r"."
        row = {"name": str(name), "cat": f"cat:{cats[0]}" if cats else "Technology",
               "body": [p for p in body_pats if p], "headers": header_names,
               "cookies": [c for c in cookie_pats if c], "meta": meta, "_ext": True}
        if row["body"] or row["headers"] or row["cookies"] or row["meta"]:
            added.append(row)
    _EXTRA_SIGNATURES = added
    return len(added)


def fingerprint_technologies(
    headers: dict[str, str] | None,
    body: str = "",
    cookies: Iterable[str] | None = None,
    meta_tags: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Name the technologies a page shows, each with the exact signal that proved it.
    Reads only a reply the caller already has: no extra request, so it is reliable to
    re-run and to save as evidence."""
    low_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server_val = (low_headers.get("server", "") + " " + low_headers.get("x-powered-by", "")).lower()
    cookie_blob = (" ".join(cookies or []) + " " + low_headers.get("set-cookie", "")).lower()
    body_low = (body or "").lower()
    metas = {str(k).lower(): str(v).lower() for k, v in (meta_tags or {}).items()}

    out: list[dict[str, Any]] = []
    for sig in (_TECH_SIGNATURES + _EXTRA_SIGNATURES):
        signals: list[str] = []
        for h in sig.get("headers", []):
            if h.lower() in low_headers:
                signals.append(f"header '{h}'")
        for h, pat in (sig.get("value") or {}).items():
            if re.search(pat, low_headers.get(h.lower(), "")):
                signals.append(f"header '{h}' says '{pat}'")
        for pat in sig.get("server", []):
            if re.search(pat, server_val):
                signals.append(f"server banner '{pat}'")
        for pat in sig.get("cookies", []):
            if re.search(pat, cookie_blob):
                signals.append(f"cookie '{pat}'")
        for pat in sig.get("body", []):
            if re.search(pat, body_low):
                signals.append(f"page body '{pat}'")
        for mkey, pat in (sig.get("meta") or {}).items():
            if re.search(pat, metas.get(mkey, "")):
                signals.append(f"meta {mkey} '{pat}'")
        if signals:
            out.append({
                "name": sig["name"],
                "category": sig["cat"],
                "signals": signals[:4],
                "confidence": "firm" if len(signals) >= 2 else "tentative",
                "source": "extra-db" if sig.get("_ext") else "core",
            })
    # One technology can match twice across core + extra db; keep the richest.
    best: dict[str, dict[str, Any]] = {}
    for t in out:
        prev = best.get(t["name"])
        if prev is None or len(t["signals"]) > len(prev["signals"]):
            best[t["name"]] = t
    return sorted(best.values(), key=lambda t: (t["category"], t["name"]))


def fingerprint_db_size() -> int:
    """How many technologies the engine can currently name."""
    return len(_TECH_SIGNATURES) + len(_EXTRA_SIGNATURES)


# ---------------------------------------------------------------------------
# Tool specifications and the orchestrator
# ---------------------------------------------------------------------------

def _argv_nikto(path: str, target: str, outfile: str, workdir: str) -> list[str]:
    return [path, "-h", target, "-Format", "json", "-output", outfile,
            "-maxtime", "120s", "-ask", "no", "-nointeractive"]


def _argv_nuclei(path: str, target: str, outfile: str, workdir: str) -> list[str]:
    return [path, "-u", target, "-jsonl", "-silent", "-no-color",
            "-severity", "low,medium,high,critical", "-timeout", "10",
            "-retries", "1", "-rate-limit", "50"]


def _argv_wpscan(path: str, target: str, outfile: str, workdir: str) -> list[str]:
    return [path, "--url", target, "--format", "json", "--no-banner",
            "--random-user-agent", "--request-timeout", "20", "--disable-tls-checks"]


def _argv_zap(path: str, target: str, outfile: str, workdir: str) -> list[str]:
    return [path, "-t", target, "-J", outfile, "-I", "-m", "2"]


def _argv_sqlmap(path: str, target: str, outfile: str, workdir: str) -> list[str]:
    return [path, "-u", target, "--batch", "--level", "1", "--risk", "1",
            "--crawl", "1", "--timeout", "15", "--retries", "1",
            "--output-dir", workdir, "--flush-session", "--disable-coloring"]


TOOL_SPECS: dict[str, dict[str, Any]] = {
    "nikto": {"bins": ["nikto", "nikto.pl"], "argv": _argv_nikto, "output": "file",
              "ext": "json", "parse": parse_nikto, "intrusive": False,
              "about": "web server misconfiguration & known-file scanner"},
    "nuclei": {"bins": ["nuclei"], "argv": _argv_nuclei, "output": "stdout",
               "ext": "jsonl", "parse": parse_nuclei, "intrusive": False,
               "about": "template-based vulnerability scanner"},
    "wpscan": {"bins": ["wpscan"], "argv": _argv_wpscan, "output": "stdout",
               "ext": "json", "parse": parse_wpscan, "intrusive": False,
               "about": "WordPress core/plugin/theme vulnerability scanner"},
    "zap": {"bins": ["zap-baseline.py", "zap-baseline", "zap.sh"], "argv": _argv_zap,
            "output": "file", "ext": "json", "parse": parse_zap, "intrusive": False,
            "about": "OWASP ZAP passive baseline scan"},
    "sqlmap": {"bins": ["sqlmap", "sqlmap.py"], "argv": _argv_sqlmap, "output": "stdout",
               "ext": "txt", "parse": parse_sqlmap, "intrusive": True,
               "about": "SQL injection finder (active; opt-in only)"},
}

DEFAULT_TOOLS: tuple[str, ...] = ("nikto", "nuclei", "wpscan", "zap")


def _default_runner(argv: Sequence[str], *, timeout: float, cwd: str) -> dict[str, Any]:
    """Run one program and bring back its text. Never raises for a tool's own non-zero exit;
    a crash of the launch itself is turned into a plain note."""
    t0 = time.time()
    try:
        proc = subprocess.run(
            list(argv), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=timeout, check=False,
        )
        return {"ok": True, "returncode": proc.returncode, "stdout": proc.stdout or "",
                "elapsed": round(time.time() - t0, 2)}
    except subprocess.TimeoutExpired as exc:
        return {"ok": True, "returncode": None, "timed_out": True,
                "stdout": (exc.output or "") if isinstance(exc.output, str) else "",
                "elapsed": round(time.time() - t0, 2)}
    except (OSError, ValueError):
        return {"ok": False, "returncode": None, "stdout": "", "elapsed": round(time.time() - t0, 2)}


def tool_path(spec: dict[str, Any], which: Callable[[str], str | None]) -> str | None:
    for b in spec["bins"]:
        p = which(b)
        if p:
            return p
    return None


def scan_web(
    target: str,
    *,
    record_evidence: Callable[..., dict[str, Any]],
    tools: Sequence[str] | None = None,
    reply: dict[str, Any] | None = None,
    open_ports: Sequence[dict[str, Any]] | None = None,
    technologies: Sequence[dict[str, Any]] | None = None,
    workdir: str | Path | None = None,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., dict[str, Any]] | None = None,
    logger: Callable[[str, str], None] | None = None,
    per_tool_timeout: float = 240.0,
    allow_intrusive: bool = False,
) -> dict[str, Any]:
    """Run the web weakness scan and return one report in which every finding carries an
    `evidence_id`.

    `record_evidence(source_type, source_url, payload, summary=...)` must return a dict with
    an `evidence_id`; it is how each raw output and each judgement is saved and tied to the
    finding. `reply` carries a reply the caller already fetched (headers/status/body/cookies)
    so the firewall read needs no fresh request. `open_ports` feeds the honeypot read.

    Nothing is invented: a scanner that is not installed is listed under `tools_missing`, and
    a judgement with no backing is not turned into a finding.
    """
    runner = runner or _default_runner
    log = logger or (lambda cat, msg: None)
    tools = list(tools or DEFAULT_TOOLS)
    workdir = Path(workdir or ".")
    workdir.mkdir(parents=True, exist_ok=True)

    report: dict[str, Any] = {
        "target": target,
        "started_at": utc_now(),
        "tools_run": [],
        "tools_missing": [],
        "tools_skipped": [],
        "findings": [],
        "waf": None,
        "honeypot": None,
        "errors": [],
    }
    collected: list[dict[str, Any]] = []

    # 1) Firewall / WAF read from the reply the caller already has.
    if reply is not None:
        waf = detect_waf(
            headers=reply.get("headers"), status=int(reply.get("status") or 0),
            body=str(reply.get("body") or ""), cookies=reply.get("cookies"),
        )
        ev = record_evidence("waf_detection", target, waf,
                             summary=f"Web firewall read for {target}")
        waf["evidence_id"] = ev.get("evidence_id", "")
        report["waf"] = waf
        log("WAF", waf["note"])
        if waf["detected"]:
            vendors = ", ".join(v["vendor"] for v in waf["vendors"]) or "an unnamed service"
            collected.append(attach_evidence(new_finding(
                title=f"Web firewall / CDN in front of the site: {vendors}",
                severity="info", tool="waf-detect", target=target,
                description=("A web firewall or content network answers for this site. Scans may be "
                             "filtered or rate-limited, and findings should be confirmed from inside."),
                observed="; ".join(s for v in waf["vendors"] for s in v["signals"][:2]),
                owasp="A05", confidence="firm",
            ), ev.get("evidence_id", "")))

    # 2) Honeypot read from recon the caller already has.
    if open_ports is not None:
        hp = honeypot_signals(open_ports, technologies)
        ev = record_evidence("honeypot_heuristics", target, hp,
                             summary=f"Decoy-host read for {target}")
        hp["evidence_id"] = ev.get("evidence_id", "")
        report["honeypot"] = hp
        log("HONEYPOT", hp["note"])
        if hp["likely_honeypot"]:
            collected.append(attach_evidence(new_finding(
                title="This host shows signs of being a decoy (honeypot)",
                severity="info", tool="honeypot-detect", target=target,
                description=hp["note"], observed="; ".join(hp["signals"][:4]),
                confidence="tentative",
            ), ev.get("evidence_id", "")))

    # 3) Outside scanners, one at a time, only when installed.
    for name in tools:
        spec = TOOL_SPECS.get(name)
        if spec is None:
            report["tools_skipped"].append({"tool": name, "why": "not a known scanner"})
            continue
        if spec["intrusive"] and not allow_intrusive:
            report["tools_skipped"].append({"tool": name, "why": "active scanner; needs explicit opt-in"})
            log("SCAN", f"{name} was skipped; it is an active scanner and was not asked for.")
            continue
        path = tool_path(spec, which)
        if not path:
            report["tools_missing"].append({"tool": name, "about": spec["about"]})
            log("SCAN", f"{name} is not installed; it was skipped.")
            continue

        outfile = str(workdir / f"{name}.{spec['ext']}")
        argv = spec["argv"](path, target, outfile, str(workdir))
        log("SCAN", f"Running {name} ({spec['about']})...")
        result = runner(argv, timeout=per_tool_timeout, cwd=str(workdir))
        if not result.get("ok"):
            report["errors"].append({"tool": name, "why": "the scanner could not be started"})
            log("SCAN", f"{name} could not be started.")
            continue

        if spec["output"] == "file":
            try:
                raw = Path(outfile).read_text(encoding="utf-8", errors="replace")
            except OSError:
                raw = result.get("stdout", "")
        else:
            raw = result.get("stdout", "")

        ev = record_evidence(
            f"scanner:{name}", target, {"command": argv, "output": raw[:200000],
                                        "returncode": result.get("returncode"),
                                        "timed_out": result.get("timed_out", False)},
            summary=f"{name} output for {target}",
        )
        ev_id = ev.get("evidence_id", "")
        try:
            parsed = spec["parse"](raw, target)
        except Exception:  # a parser must never sink the whole scan
            parsed = []
            report["errors"].append({"tool": name, "why": "the scanner's output could not be read"})
        for f in parsed:
            collected.append(attach_evidence(f, ev_id))
        report["tools_run"].append({
            "tool": name, "findings": len(parsed), "evidence_id": ev_id,
            "timed_out": result.get("timed_out", False), "elapsed": result.get("elapsed"),
        })
        log("SCAN", f"{name} added {len(parsed)} finding(s).")

    report["findings"] = finalize_findings(collected)
    report["summary"] = summarize(report["findings"])
    report["ended_at"] = utc_now()
    return report


def summarize(findings: Sequence[dict[str, Any]]) -> dict[str, Any]:
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info", "unknown")}
    for f in findings:
        counts[f.get("severity", "unknown")] = counts.get(f.get("severity", "unknown"), 0) + 1
    worst = "info"
    for level in ("critical", "high", "medium", "low"):
        if counts.get(level):
            worst = level
            break
    return {"total": len(findings), "by_severity": counts, "worst": worst,
            "linked_to_evidence": sum(1 for f in findings if finding_is_linked(f))}


# ---------------------------------------------------------------------------
# Plain-words report
# ---------------------------------------------------------------------------

def render_report_md(report: dict[str, Any]) -> str:
    s = report.get("summary", {})
    by = s.get("by_severity", {})
    lines = [
        f"# Web weakness report: {report.get('target', '')}",
        f"_Looked at {report.get('started_at', '')} UTC_",
        "",
        (f"**{s.get('total', 0)} findings** — "
         f"{by.get('critical', 0)} critical, {by.get('high', 0)} high, "
         f"{by.get('medium', 0)} medium, {by.get('low', 0)} low, {by.get('info', 0)} info. "
         f"Every finding is tied to saved evidence ({s.get('linked_to_evidence', 0)}/{s.get('total', 0)})."),
        "",
    ]
    waf = report.get("waf")
    if waf:
        lines.append(f"**Firewall:** {waf.get('note', '')}")
    hp = report.get("honeypot")
    if hp:
        lines.append(f"**Decoy check:** {hp.get('note', '')}")
    if report.get("tools_missing"):
        miss = ", ".join(t["tool"] for t in report["tools_missing"])
        lines.append(f"**Not installed, so skipped:** {miss}")
    lines.append("")
    lines.append("| ID | Severity | Finding | Tool | OWASP | Evidence |")
    lines.append("|----|----------|---------|------|-------|----------|")
    for f in report.get("findings", []):
        lines.append(
            f"| {f['id']} | {f['severity']} | {f['title']} | {f['tool']} | "
            f"{f.get('owasp', '') or '-'} | {f.get('evidence_id', '')} |"
        )
    lines.append("")
    for f in report.get("findings", []):
        lines += [
            f"## {f['id']} — {f['title']}  ({f['severity']})",
            f"- **Tool:** {f['tool']}  •  **Evidence:** {f.get('evidence_id', '')}",
            f"- **Where:** {f.get('observed', '') or '-'}",
            f"- **What it is:** {f.get('description', '') or '-'}",
            f"- **How to fix it:** {f.get('remediation', '')}",
            "",
        ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Critical-information site profile (every category tied to saved evidence)
# ---------------------------------------------------------------------------

# Safety response headers, each with what it does, in plain words.
SECURITY_HEADERS: dict[str, str] = {
    "strict-transport-security": "forces browsers to use HTTPS and not fall back to plain HTTP",
    "content-security-policy": "limits where scripts, styles and content may be loaded from",
    "x-frame-options": "stops the page being framed by another site (clickjacking)",
    "x-content-type-options": "stops the browser from guessing a file's type",
    "referrer-policy": "controls how much of the address is sent to other sites",
    "permissions-policy": "limits which browser features (camera, location) the page may use",
    "cross-origin-opener-policy": "isolates the page from other windows it opens",
    "cross-origin-resource-policy": "controls which sites may load this resource",
}


def _parse_set_cookies(headers: dict[str, str] | None, raw_cookies: Iterable[str] | None) -> list[dict[str, Any]]:
    """Read the cookies a reply set and whether each is marked safe."""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    blobs: list[str] = []
    if low.get("set-cookie"):
        blobs += re.split(r",(?=[^;]+?=)", low["set-cookie"])
    blobs += list(raw_cookies or [])
    out: list[dict[str, Any]] = []
    for c in blobs:
        c = c.strip()
        if not c or "=" not in c.split(";")[0]:
            continue
        name = c.split("=", 1)[0].strip()
        flags = c.lower()
        out.append({
            "name": name,
            "secure": "secure" in flags,
            "httponly": "httponly" in flags,
            "samesite": next((p.split("=", 1)[1].strip() for p in flags.split(";")
                              if p.strip().startswith("samesite=")), ""),
        })
    return out


def analyze_headers(headers: dict[str, str] | None) -> dict[str, Any]:
    """Split a reply's headers into what is present, which safety headers are set, which are
    missing, and which banners leak version detail."""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    present = {h: low[h] for h in SECURITY_HEADERS if h in low}
    missing = [h for h in SECURITY_HEADERS if h not in low]
    leaks = {h: low[h] for h in ("server", "x-powered-by", "x-aspnet-version", "x-generator")
             if h in low and re.search(r"[0-9]", low[h])}
    return {"all": low, "security_present": present, "security_missing": missing, "version_leaks": leaks}


def _parse_cert_date(value: Any) -> "datetime | None":
    from datetime import datetime as _dt
    if not value:
        return None
    s = str(value).strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT", "%Y-%m-%dT%H:%M:%S%z",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            d = _dt.strptime(s.replace("Z", "+0000") if fmt.endswith("%z") else s, fmt)
            return d
        except ValueError:
            continue
    return None


def analyze_tls(cert: dict[str, Any], target: str = "") -> list[dict[str, Any]]:
    """Read a certificate for the common transport weaknesses. Tolerant of the differing field
    names certificate readers use."""
    if not isinstance(cert, dict):
        return []
    from datetime import datetime, timezone
    out: list[dict[str, Any]] = []
    g = lambda *ks: next((cert[k] for k in ks if cert.get(k) not in (None, "")), "")  # noqa: E731
    not_after = _parse_cert_date(g("not_after", "notAfter", "expires", "valid_until"))
    now = datetime.now(timezone.utc)
    if not_after is not None:
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=timezone.utc)
        days = (not_after - now).days
        if days < 0:
            out.append(new_finding(title="TLS certificate has expired", severity="high", tool="tls",
                       target=target, owasp="A02", description=f"The certificate expired on {not_after.date()}.",
                       observed=str(g("not_after", "notAfter", "expires")),
                       remediation="Renew the certificate now; browsers will warn or block visitors until it is valid."))
        elif days <= 21:
            out.append(new_finding(title=f"TLS certificate expires soon ({days} days)", severity="low", tool="tls",
                       target=target, owasp="A02", description="Renew it before it lapses to avoid an outage or warning.",
                       observed=str(g("not_after", "notAfter", "expires"))))
    sig = str(g("signature_algorithm", "sig_alg", "signatureAlgorithm")).lower()
    if any(w in sig for w in ("sha1", "md5")):
        out.append(new_finding(title=f"Weak certificate signature ({sig})", severity="high", tool="tls",
                   target=target, owasp="A02", description="SHA-1 and MD5 signatures are broken; browsers distrust them.",
                   observed=sig, remediation="Reissue the certificate with a SHA-256 (or stronger) signature."))
    bits = g("key_size", "bits", "key_bits")
    try:
        if bits and int(bits) < 2048:
            out.append(new_finding(title=f"Weak certificate key size ({bits} bits)", severity="high", tool="tls",
                       target=target, owasp="A02", description="An RSA key under 2048 bits is too weak.",
                       observed=f"{bits} bits", remediation="Reissue with at least a 2048-bit RSA or a 256-bit EC key."))
    except (TypeError, ValueError):
        pass
    if g("self_signed") is True or str(g("issuer")) and str(g("issuer")) == str(g("subject")):
        out.append(new_finding(title="Self-signed certificate", severity="medium", tool="tls", target=target,
                   owasp="A02", description="A self-signed certificate is not trusted by browsers.",
                   observed=str(g("issuer")), remediation="Use a certificate from a trusted authority (e.g. Let's Encrypt)."))
    proto = str(g("protocol", "tls_version", "version")).lower().replace(" ", "")
    if any(w in proto for w in ("tlsv1.0", "tlsv1.1", "tls1.0", "tls1.1", "sslv3", "sslv2")):
        out.append(new_finding(title=f"Old TLS protocol offered ({proto})", severity="high", tool="tls", target=target,
                   owasp="A02", description="TLS 1.0/1.1 and SSL are outdated and weak.",
                   observed=proto, remediation="Offer only TLS 1.2 and TLS 1.3; turn off older protocols."))
    return out


_DANGEROUS_SPF_ALL = re.compile(r"[\s]\+all\b|~all missing", re.I)


def analyze_email_auth(dns: dict[str, Any], target: str = "") -> list[dict[str, Any]]:
    """Check the DNS records that stop others sending email as this domain (SPF, DMARC), and
    whether certificate issuance is restricted (CAA). Reads records the caller already gathered."""
    if not isinstance(dns, dict):
        return []
    low = {str(k).lower(): v for k, v in dns.items()}
    txt = low.get("txt") or low.get("TXT") or []
    if isinstance(txt, str):
        txt = [txt]
    txt_blob = " ".join(str(t) for t in txt)
    out: list[dict[str, Any]] = []
    has_spf = "v=spf1" in txt_blob.lower()
    dmarc = low.get("dmarc") or (low.get("_dmarc") or "")
    dmarc_blob = (str(dmarc) + " " + txt_blob).lower()
    has_dmarc = "v=dmarc1" in dmarc_blob
    caa = low.get("caa") or low.get("CAA") or []
    if not has_spf:
        out.append(new_finding(title="No SPF record", severity="medium", tool="email-auth", target=target,
                   owasp="A05", description="Without an SPF record, others can more easily send email that looks like it came from this domain.",
                   observed="no v=spf1 TXT record found",
                   remediation="Publish an SPF TXT record listing the servers allowed to send your mail, ending in -all."))
    elif re.search(r"v=spf1[^\"]*\s\+all", txt_blob, re.I):
        out.append(new_finding(title="SPF record allows any sender (+all)", severity="high", tool="email-auth",
                   target=target, owasp="A05", description="An SPF ending in +all lets anyone send mail as this domain.",
                   observed="+all in SPF", remediation="Change the SPF to end in -all (or ~all) and list only your real senders."))
    if not has_dmarc:
        out.append(new_finding(title="No DMARC record", severity="medium", tool="email-auth", target=target,
                   owasp="A05", description="Without DMARC, there is no policy telling receivers what to do with forged mail.",
                   observed="no v=DMARC1 record found",
                   remediation="Publish a _dmarc TXT record, starting at p=none to monitor, then move to p=quarantine or p=reject."))
    if not caa:
        out.append(new_finding(title="No CAA record", severity="info", tool="email-auth", target=target,
                   owasp="A05", description="A CAA record limits which authorities may issue certificates for this domain.",
                   observed="no CAA record found",
                   remediation="Add a CAA record naming the certificate authorities you use."))
    return out


def analyze_hsts(headers: dict[str, str] | None, target: str = "") -> list[dict[str, Any]]:
    """Check the HSTS header's strength when it is present (its absence is a missing-header finding)."""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    hsts = low.get("strict-transport-security")
    if not hsts:
        return []
    out: list[dict[str, Any]] = []
    m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
    age = int(m.group(1)) if m else 0
    if age < 15552000:  # ~180 days
        out.append(new_finding(title="HSTS max-age is short", severity="low", tool="hsts", target=target,
                   owasp="A02", description="A short HSTS max-age gives browsers only a brief window of forced HTTPS.",
                   observed=f"max-age={age}", remediation="Set max-age to at least 15552000 (180 days), ideally 31536000 (1 year)."))
    if "includesubdomains" not in hsts.lower():
        out.append(new_finding(title="HSTS does not cover subdomains", severity="low", tool="hsts", target=target,
                   owasp="A02", description="Without includeSubDomains, subdomains are not forced onto HTTPS.",
                   observed=hsts[:80], remediation="Add includeSubDomains to the HSTS header once every subdomain supports HTTPS."))
    return out


def analyze_cors_and_clickjacking(headers: dict[str, str] | None, target: str = "") -> list[dict[str, Any]]:
    """Read a reply's headers for an over-open CORS policy and for clickjacking exposure."""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    out: list[dict[str, Any]] = []
    acao = low.get("access-control-allow-origin", "")
    acac = low.get("access-control-allow-credentials", "").lower()
    if acao == "*" and acac == "true":
        out.append(new_finding(title="CORS allows any site with credentials", severity="high", tool="cors",
                   target=target, owasp="A05",
                   description="Allowing any origin together with credentials lets other sites read logged-in responses.",
                   observed="Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true",
                   remediation="Never send credentials with a wildcard origin; echo back only a checked allow-list of origins."))
    elif acao == "*":
        out.append(new_finding(title="CORS open to any site", severity="low", tool="cors", target=target,
                   owasp="A05", description="Any website can read this response. Fine for public data, risky for anything private.",
                   observed="Access-Control-Allow-Origin: *",
                   remediation="Restrict the allowed origins to the sites that actually need the data."))
    xfo = low.get("x-frame-options", "")
    csp = low.get("content-security-policy", "").lower()
    if not xfo and "frame-ancestors" not in csp:
        out.append(new_finding(title="Page can be framed (clickjacking)", severity="medium", tool="cors",
                   target=target, owasp="A05",
                   description="Neither X-Frame-Options nor a CSP frame-ancestors rule is set, so another site can frame this page and trick users.",
                   observed="no X-Frame-Options and no CSP frame-ancestors",
                   remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) or a CSP frame-ancestors 'self' rule."))
    return out


_OS_HINTS = [
    (r"\bubuntu\b", "Linux", "Ubuntu"), (r"\bdebian\b", "Linux", "Debian"),
    (r"\bcentos\b", "Linux", "CentOS"), (r"red ?hat|rhel", "Linux", "Red Hat"),
    (r"\bfedora\b", "Linux", "Fedora"), (r"\bamazon linux\b", "Linux", "Amazon Linux"),
    (r"\balpine\b", "Linux", "Alpine"), (r"\bsuse\b", "Linux", "SUSE"),
    (r"win(?:32|64|dows)|microsoft-iis|microsoft-httpapi", "Windows", "Windows"),
    (r"\bfreebsd\b", "Unix", "FreeBSD"), (r"\bopenbsd\b", "Unix", "OpenBSD"),
    (r"\bdarwin\b|mac ?os", "macOS", "macOS"), (r"\bunix\b", "Unix", ""),
]


def guess_os(headers: dict[str, str] | None, open_ports: Sequence[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Make a careful guess at the server OS from the banners and open ports it already shows.
    This is passive (no OS probe); it says 'unknown' rather than guess when nothing points clearly."""
    blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items()).lower()
    for p in (open_ports or []):
        blob += " " + " ".join(str(p.get(k, "")) for k in ("service", "product", "version", "extrainfo")).lower()
    signals: list[str] = []
    family, distro = "", ""
    for pat, fam, dist in _OS_HINTS:
        if re.search(pat, blob):
            family = family or fam
            distro = distro or dist
            signals.append(f"banner matches '{pat}'")
    services = {str(p.get("service", "")).lower() for p in (open_ports or [])}
    ports = {p.get("port") for p in (open_ports or [])}
    if not family and ({3389, 445, 135} & ports or {"ms-wbt-server", "microsoft-ds", "msrpc"} & services):
        family, signals = "Windows", signals + ["Windows-only ports open (RDP/SMB/RPC)"]
    return {"os_family": family or "unknown", "distro": distro,
            "signals": signals[:5], "confidence": "firm" if len(signals) >= 2 else "tentative" if signals else "none"}


def analyze_csp(csp: str, target: str = "") -> list[dict[str, Any]]:
    """Read a Content-Security-Policy for the settings that weaken it. Only runs when a CSP is
    present (a missing CSP is reported as a missing header elsewhere)."""
    if not csp or not csp.strip():
        return []
    low = csp.lower()
    directives: dict[str, str] = {}
    for part in low.split(";"):
        part = part.strip()
        if not part:
            continue
        name, _, val = part.partition(" ")
        directives[name.strip()] = val.strip()
    script_like = directives.get("script-src", directives.get("default-src", ""))
    out: list[dict[str, Any]] = []
    if "'unsafe-inline'" in script_like:
        out.append(new_finding(title="CSP allows inline scripts ('unsafe-inline')", severity="medium",
                   tool="csp", target=target, owasp="A05",
                   description="'unsafe-inline' lets injected inline scripts run, which defeats much of what a CSP is for.",
                   observed="script-src includes 'unsafe-inline'",
                   remediation="Remove 'unsafe-inline'; use nonces or hashes for the scripts you trust."))
    if "'unsafe-eval'" in script_like:
        out.append(new_finding(title="CSP allows eval ('unsafe-eval')", severity="medium", tool="csp",
                   target=target, owasp="A05", description="'unsafe-eval' allows string-to-code execution.",
                   observed="script-src includes 'unsafe-eval'", remediation="Remove 'unsafe-eval' and the code paths that need it."))
    if re.search(r"(?:^|\s)\*(?:\s|$)", script_like):
        out.append(new_finding(title="CSP script source allows any site (*)", severity="medium", tool="csp",
                   target=target, owasp="A05", description="A wildcard script source lets scripts load from anywhere.",
                   observed="script-src/default-src is *", remediation="List the exact hosts your scripts load from."))
    if "object-src" not in directives and "default-src" not in directives:
        out.append(new_finding(title="CSP does not restrict plugins (object-src)", severity="low", tool="csp",
                   target=target, owasp="A05", description="Without object-src 'none', old plugin content can still load.",
                   observed="no object-src directive", remediation="Add object-src 'none'."))
    return out


def detect_mixed_content(body: str, final_url: str = "", target: str = "") -> list[dict[str, Any]]:
    """On an HTTPS page, flag resources pulled over plain HTTP (mixed content), which browsers
    block or warn about and which can be tampered with in transit."""
    if not str(final_url).lower().startswith("https"):
        return []
    http_refs = re.findall(r'(?:src|href)\s*=\s*["\'](http://[^"\']+)["\']', body or "", re.I)
    http_refs = [u for u in http_refs if not u.startswith("http://localhost")]
    if not http_refs:
        return []
    uniq = sorted(set(http_refs))[:8]
    return [new_finding(title=f"Mixed content: {len(set(http_refs))} resource(s) loaded over plain HTTP",
            severity="medium", tool="mixed-content", target=target, owasp="A02",
            description="An HTTPS page pulls resources over HTTP; those can be read or changed on the way, and browsers may block them.",
            observed="; ".join(uniq),
            remediation="Serve every resource over HTTPS (change the URLs to https:// or use protocol-relative/secured hosts).")]


def build_site_profile(
    target: str,
    *,
    record_evidence: Callable[..., dict[str, Any]],
    reply: dict[str, Any] | None = None,
    tls: dict[str, Any] | None = None,
    dns: dict[str, Any] | None = None,
    whois: dict[str, Any] | None = None,
    subdomains: Sequence[Any] | None = None,
    open_ports: Sequence[dict[str, Any]] | None = None,
    osint: dict[str, Any] | None = None,
    network: dict[str, Any] | None = None,
    ip_rdap: Any = None,
    legal: Any = None,
    scripts: Sequence[tuple[str, str]] | None = None,
    well_known: dict[str, Any] | None = None,
    api_docs: dict[str, Any] | None = None,
    exposed_probes: Sequence[dict[str, Any]] | None = None,
    captured_traffic: Sequence[dict[str, Any]] | None = None,
    logger: Callable[[str, str], None] | None = None,
) -> dict[str, Any]:
    """Gather the critical information of a target into one profile in which EVERY category
    carries its own `evidence_id`. Reads data the caller already collected; it starts no
    requests of its own, so it is reliable to re-run and simple to check.

    The profile is rich on purpose: full headers, a security-header reading, cookie safety,
    the certificate, DNS, ownership and legal entity, subdomains, open services, firewall and
    decoy reads, and public-source OSINT. Security-relevant gaps become findings, each tied to
    the same evidence as the category they came from.
    """
    log = logger or (lambda cat, msg: None)
    profile: dict[str, Any] = {"target": target, "built_at": utc_now(), "categories": {}}
    sec_findings: list[dict[str, Any]] = []

    def _save(cat: str, payload: Any, summary: str) -> str:
        ev = record_evidence(f"profile:{cat}", target, payload, summary=summary)
        ev_id = ev.get("evidence_id", "")
        profile["categories"][cat] = {"evidence_id": ev_id, "data": payload}
        log("PROFILE", f"{cat}: saved as {ev_id}")
        return ev_id

    if reply is not None:
        headers = reply.get("headers") or {}
        hdr = analyze_headers(headers)
        hdr["status"] = reply.get("status")
        hdr["final_url"] = reply.get("final_url") or reply.get("url")
        hdr["title"] = reply.get("title")
        ev_id = _save("http_and_headers", hdr, f"HTTP reply and headers for {target}")
        for h in hdr["security_missing"]:
            sec_findings.append(attach_evidence(new_finding(
                title=f"Safety header not set: {h}", severity="low", tool="profile",
                target=target, owasp="A05",
                description=f"The '{h}' header is missing. It {SECURITY_HEADERS[h]}.",
                observed=f"HTTP {hdr.get('status')} from {hdr.get('final_url') or target}",
            ), ev_id))
        for name, val in hdr["version_leaks"].items():
            sec_findings.append(attach_evidence(new_finding(
                title=f"Version shown in '{name}' banner", severity="info", tool="profile",
                target=target, owasp="A05",
                description="A banner gives away the exact software version, which helps an attacker pick a known weakness.",
                observed=f"{name}: {val}",
            ), ev_id))
        # Cookies and their safety flags.
        cookies = _parse_set_cookies(headers, reply.get("cookies"))
        if cookies:
            c_ev = _save("cookies", cookies, f"Cookies set by {target}")
            for c in cookies:
                gaps = [n for n, ok in (("Secure", c["secure"]), ("HttpOnly", c["httponly"])) if not ok]
                if gaps:
                    sec_findings.append(attach_evidence(new_finding(
                        title=f"Cookie '{c['name']}' missing {' and '.join(gaps)}",
                        severity="low", tool="profile", target=target, owasp="A05",
                        description="A cookie without these flags can be read by scripts or sent over plain HTTP.",
                        observed=f"cookie {c['name']} (SameSite={c['samesite'] or 'not set'})",
                    ), c_ev))
                if c["samesite"] == "none" and not c["secure"]:
                    sec_findings.append(attach_evidence(new_finding(
                        title=f"Cookie '{c['name']}' is SameSite=None without Secure",
                        severity="medium", tool="profile", target=target, owasp="A05",
                        description="SameSite=None sends the cookie on cross-site requests; without Secure it also "
                                    "travels over plain HTTP, and browsers now reject this combination.",
                        observed=f"cookie {c['name']} SameSite=None, not Secure",
                        remediation="Add the Secure flag, or set a stricter SameSite (Lax/Strict).",
                    ), c_ev))
        # Technologies.
        for f in analyze_cors_and_clickjacking(headers, target):
            sec_findings.append(attach_evidence(f, ev_id))
        for f in analyze_hsts(headers, target):
            sec_findings.append(attach_evidence(f, ev_id))
        for f in analyze_csp({str(k).lower(): str(v) for k, v in headers.items()}.get("content-security-policy", ""), target):
            sec_findings.append(attach_evidence(f, ev_id))
        body_text = str(reply.get("body") or "")
        base = hdr.get("final_url") or target
        for f in detect_mixed_content(body_text, base, target):
            sec_findings.append(attach_evidence(f, ev_id))
        techs = fingerprint_technologies(headers, body=body_text,
                                         cookies=reply.get("cookies"), meta_tags=reply.get("meta"))
        # The site's own CSP lists the third-party services it uses (payments, analytics, auth,
        # CDNs) that a homepage body alone will miss. Merge them in, without duplicating by name.
        named = {t.get("name") for t in techs}
        for t in mine_csp_technologies(headers):
            if t["name"] not in named:
                techs.append(t)
                named.add(t["name"])
        _save("technologies", {"count": len(techs), "engine_can_name": fingerprint_db_size(),
                               "items": techs}, f"{len(techs)} technologies named on {target}")
        contacts = extract_contacts(body_text, base)
        if contacts["emails"] or contacts["phones"] or contacts["social_links"]:
            _save("contacts", contacts,
                  f"{len(contacts['emails'])} emails, {len(contacts['phones'])} phones on {target}")
        endpoints = discover_endpoints(body_text, base)
        if any(endpoints["counts"].values()):
            _save("endpoints", endpoints,
                  f"{endpoints['counts']['apis']} API paths, {endpoints['counts']['routes']} routes on {target}")
        # Live traffic: the real requests the site sends and the payloads in them, captured by a
        # browser. Each endpoint and payload is recorded; findings are drawn from the traffic.
        if captured_traffic:
            static_routes = list(endpoints.get("routes", [])) + list(endpoints.get("api_paths", []))
            traffic = analyze_traffic(captured_traffic, base_host=urllib.parse.urlparse(base).netloc or target,
                                      static_routes=static_routes, record_evidence=record_evidence, target=target)
            profile["categories"]["traffic"] = {"evidence_id": traffic["evidence_id"], "data": traffic}
            log("PROFILE", f"traffic: {traffic['counts']['endpoints']} endpoints, "
                           f"{traffic['counts']['requests']} requests, saved as {traffic['evidence_id']}")
            sec_findings.extend(traffic["findings"])
        # Secrets/keys left in the page (and any scripts the caller passes in).
        secret_hits = scan_secrets(body_text, base)
        for label, content in (scripts or []):
            secret_hits += scan_secrets(content, label)
        if secret_hits:
            sv_ev = record_evidence("secret_scan", target,
                                    {"count": len(secret_hits),
                                     "items": [{"title": f["title"], "severity": f["severity"],
                                                "observed": f["observed"]} for f in secret_hits]},
                                    summary=f"{len(secret_hits)} possible exposed secret(s) on {target}")
            for f in secret_hits:
                sec_findings.append(attach_evidence(f, sv_ev.get("evidence_id", "")))
        india = extract_indian_legal(body_text)
        if india["found"]:
            _save("india_legal_ids", india,
                  f"Indian legal ids on {target}: {len(india['gstins'])} GSTIN, {len(india['cins'])} CIN")

    network_data = network or (parse_rdap_ip(ip_rdap) if ip_rdap else None)
    legal_data = parse_legal_entity(legal) if legal else None
    if tls:
        tls_ev = _save("tls", tls, f"Certificate for {target}")
        for f in analyze_tls(tls, target):
            sec_findings.append(attach_evidence(f, tls_ev))
    if dns:
        dns_ev = _save("dns", dns, f"DNS records for {target}")
        for f in analyze_email_auth(dns, target):
            sec_findings.append(attach_evidence(f, dns_ev))
    for cat, payload, summ in (
        ("ownership", whois, f"Ownership and registry for {target}"),
        ("network", network_data, f"Network placement (ASN/subnet) for {target}"),
        ("legal_entity", legal_data, f"Registered legal entity for {target}"),
    ):
        if payload:
            _save(cat, payload, summ)

    if subdomains:
        subs = list(subdomains)
        subs_ev = _save("subdomains", {"count": len(subs), "items": subs}, f"{len(subs)} subdomains for {target}")
        for f in detect_subdomain_takeover([s for s in subs if isinstance(s, dict)], target):
            sec_findings.append(attach_evidence(f, subs_ev))
    if open_ports is not None:
        ports = list(open_ports)
        _save("open_services", {"count": len(ports), "items": ports},
              f"{len(ports)} open services on {target}")
    # Server / service versions gathered in one place ("what software, which version").
    sw: dict[str, Any] = {"web_server": "", "powered_by": "", "services": []}
    if reply is not None:
        rh = {str(k).lower(): str(v) for k, v in (reply.get("headers") or {}).items()}
        sw["web_server"] = rh.get("server", "")
        sw["powered_by"] = rh.get("x-powered-by", "")
    for p in (open_ports or []):
        ver = " ".join(str(p.get(k, "")) for k in ("product", "version", "extrainfo") if p.get(k)).strip()
        if p.get("service") or ver:
            sw["services"].append({"port": p.get("port"), "service": p.get("service", ""), "version": ver})
    sw["os_guess"] = guess_os((reply or {}).get("headers") if reply else None, open_ports)
    if sw["web_server"] or sw["powered_by"] or sw["services"] or sw["os_guess"]["os_family"] != "unknown":
        _save("software_versions", sw, f"Server/service versions and OS guess for {target}")
    if osint:
        _save("osint", osint, f"Public-source OSINT for {target}")
    if well_known:
        meta = {
            "security_txt": parse_security_txt(str(well_known.get("security_txt") or "")),
            "robots": parse_robots_txt(str(well_known.get("robots") or "")),
            "sitemap": parse_sitemap_xml(str(well_known.get("sitemap") or "")),
        }
        if meta["security_txt"]["present"] or meta["robots"]["present"] or meta["sitemap"]["present"]:
            meta_ev = _save("site_metadata", meta,
                            f"security.txt / robots / sitemap for {target}")
            for path in meta["robots"]["sensitive_paths"][:15]:
                sec_findings.append(attach_evidence(new_finding(
                    title=f"Sensitive path revealed in robots.txt: {path}", severity="info",
                    tool="robots", target=target, owasp="A05",
                    description="robots.txt lists a path it does not want indexed; this often points an attacker "
                                "straight at an admin or private area.",
                    observed=f"Disallow: {path}",
                    remediation="Do not rely on robots.txt to hide sensitive areas; protect them with authentication."),
                    meta_ev))
    if api_docs:
        oa = parse_openapi(api_docs.get("openapi"))
        gq = graphql_introspection_summary(api_docs.get("graphql"))
        if oa.get("present") or gq.get("introspection_enabled"):
            api_ev = _save("api_surface", {"openapi": oa, "graphql": gq},
                           f"API surface for {target}: {oa.get('operation_count', 0)} operations")
            if gq.get("introspection_enabled"):
                sec_findings.append(attach_evidence(new_finding(
                    title="GraphQL introspection is enabled", severity="medium", tool="graphql",
                    target=target, owasp="A05",
                    description="The GraphQL endpoint answers introspection, so anyone can read the whole schema "
                                "(every type and operation).",
                    observed=f"{gq.get('type_count', 0)} types exposed",
                    remediation="Turn introspection off in production, or require a login for it."), api_ev))
    if exposed_probes:
        ex_hits = []
        for pr in exposed_probes:
            f = classify_exposed_file(str(pr.get("path", "")), int(pr.get("status") or 0), str(pr.get("body") or ""))
            if f:
                ex_hits.append(f)
        if ex_hits:
            ex_ev = _save("exposed_files",
                          {"count": len(ex_hits), "items": [{"title": h["title"], "observed": h["observed"]} for h in ex_hits]},
                          f"{len(ex_hits)} exposed sensitive file(s) on {target}")
            for h in ex_hits:
                sec_findings.append(attach_evidence(h, ex_ev))

    profile["security_gaps"] = finalize_findings(sec_findings) if sec_findings else []
    # Turn the fixable gaps into a config the owner can paste in (the 'patch' step).
    if profile["security_gaps"]:
        server_type = "nginx"
        if reply is not None:
            srv = str((reply.get("headers") or {}).get("Server", "")).lower()
            server_type = "apache" if "apache" in srv else "caddy" if "caddy" in srv else "nginx"
        patch = generate_remediation_config(profile["security_gaps"], server_type)
        patch_ev = record_evidence("remediation_patch", target, patch,
                                   summary=f"Ready-to-apply {server_type} safety-header patch for {target}")
        patch["evidence_id"] = patch_ev.get("evidence_id", "")
        profile["remediation_patch"] = patch
    profile["category_count"] = len(profile["categories"])
    profile["all_categories_have_evidence"] = all(
        c.get("evidence_id") for c in profile["categories"].values())
    return profile


def render_profile_md(profile: dict[str, Any]) -> str:
    cats = profile.get("categories", {})
    lines = [
        f"# Critical-information profile: {profile.get('target', '')}",
        f"_Built {profile.get('built_at', '')} UTC_",
        "",
        f"**{profile.get('category_count', 0)} categories gathered**, "
        f"every one tied to saved evidence: {profile.get('all_categories_have_evidence')}.",
        "",
        "| Category | Evidence | Summary |",
        "|----------|----------|---------|",
    ]
    for name, node in cats.items():
        data = node.get("data", {})
        if name == "technologies":
            summ = f"{data.get('count', 0)} named (engine can name {data.get('engine_can_name', 0)})"
        elif name == "subdomains":
            summ = f"{data.get('count', 0)} subdomains"
        elif name == "open_services":
            summ = f"{data.get('count', 0)} open services"
        elif name == "http_and_headers":
            summ = f"HTTP {data.get('status')}, {len(data.get('security_missing', []))} safety headers missing"
        elif name == "cookies":
            summ = f"{len(data) if isinstance(data, list) else 0} cookies"
        elif name == "contacts":
            summ = f"{len(data.get('emails', []))} emails, {len(data.get('phones', []))} phones"
        elif name == "endpoints":
            c = data.get("counts", {})
            summ = f"{c.get('apis', 0)} API paths, {c.get('routes', 0)} routes, {c.get('forms', 0)} forms"
        elif name == "network":
            summ = f"subnet {data.get('subnet', '') or '-'}, {data.get('organisation', '') or data.get('network_name', '')}"
        elif name == "legal_entity":
            summ = f"{data.get('legal_name', '') or '-'}" + (f", CIN {data['cin']}" if data.get("cin") else "")
        elif name == "software_versions":
            osg = data.get("os_guess", {})
            os_txt = f", OS {osg.get('distro') or osg.get('os_family')}" if osg.get("os_family", "unknown") != "unknown" else ""
            summ = f"server {data.get('web_server', '') or '-'}, {len(data.get('services', []))} services{os_txt}"
        elif name == "india_legal_ids":
            summ = f"{len(data.get('gstins', []))} GSTIN, {len(data.get('pans', []))} PAN, {len(data.get('cins', []))} CIN"
        elif name == "exposed_files":
            summ = f"{data.get('count', 0)} exposed sensitive file(s)"
        elif name == "api_surface":
            oa = data.get("openapi", {})
            summ = (f"{oa.get('operation_count', 0)} API operations"
                    + (", GraphQL introspection ON" if data.get("graphql", {}).get("introspection_enabled") else ""))
        elif name == "site_metadata":
            summ = "security.txt / robots / sitemap"
        else:
            summ = "saved"
        lines.append(f"| {name} | {node.get('evidence_id', '')} | {summ} |")
    lines.append("")
    top = [g for g in profile.get("security_gaps", []) if g.get("severity") in ("critical", "high")]
    if top:
        lines.append("## Top risks (critical & high)")
        for g in top[:15]:
            lines.append(f"- **{g['severity'].upper()}** {g['title']} — evidence {g['evidence_id']}")
        lines.append("")
    legal = cats.get("legal_entity", {}).get("data")
    if legal:
        lines.append("## Registered legal entity")
        lines.append(f"- **Legal name:** {legal.get('legal_name') or '-'}")
        lines.append(f"- **Address:** {legal.get('registered_address') or '-'}")
        if legal.get("cin"):
            lines.append(f"- **CIN:** {legal['cin']}")
            lines.append(f"- **GST:** {legal.get('gst_lookup')}")
        lines.append(f"- **LEI:** {legal.get('lei') or '-'}  •  **Jurisdiction:** {legal.get('jurisdiction') or '-'}")
        lines.append("")
    india = cats.get("india_legal_ids", {}).get("data")
    if india:
        lines.append("## Indian legal identifiers (printed on the site)")
        for g in india.get("gstins", []):
            lines.append(f"- **GSTIN:** {g['gstin']} ({g['state']}) — checksum "
                         f"{'valid' if g['checksum_valid'] else 'INVALID'}; PAN {g['pan']}")
        for c in india.get("cins", []):
            lines.append(f"- **CIN:** {c}")
        for p in india.get("pans", []):
            lines.append(f"- **PAN:** {p}")
        lines.append("")
    contacts = cats.get("contacts", {}).get("data")
    if contacts:
        lines.append("## Contact OSINT")
        if contacts.get("emails"):
            lines.append(f"- **Emails:** {', '.join(contacts['emails'][:10])}")
        if contacts.get("phones"):
            lines.append("- **Phones:** " + ", ".join(
                f"{p['e164'] or p['as_written']}" + (f" ({p['country']})" if p['country'] else "")
                for p in contacts['phones'][:10]))
        if contacts.get("social_links"):
            lines.append("- **Social:** " + ", ".join(f"{k}" for k in contacts['social_links']))
        lines.append("")
    patch = profile.get("remediation_patch")
    if patch:
        lines.append(f"## Patch for the missing safety headers ({patch['server_type']}) — evidence {patch.get('evidence_id', '')}")
        lines.append("```")
        lines.append(patch["config_snippet"])
        lines.append("```")
        lines.append("")
    techs = cats.get("technologies", {}).get("data", {}).get("items", [])
    if techs:
        lines.append("## Technologies found")
        for t in techs:
            lines.append(f"- **{t['name']}** ({t['category']}) — {t['confidence']}; {', '.join(t['signals'][:2])}")
        lines.append("")
    gaps = profile.get("security_gaps", [])
    if gaps:
        lines.append("## Security gaps (each tied to its evidence)")
        for g in gaps:
            lines.append(f"- {g['id']} **{g['title']}** ({g['severity']}) — evidence {g['evidence_id']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Contact & phone OSINT, API/route discovery, network, legal entity, patches
# (all read a reply/record the caller already has; offline and testable)
# ---------------------------------------------------------------------------

# International dialing codes -> country, enough to name the common ones.
_DIAL_CODES: list[tuple[str, str]] = [
    ("+91", "India"), ("+1", "United States/Canada"), ("+44", "United Kingdom"),
    ("+61", "Australia"), ("+971", "United Arab Emirates"), ("+65", "Singapore"),
    ("+49", "Germany"), ("+33", "France"), ("+81", "Japan"), ("+86", "China"),
    ("+7", "Russia/Kazakhstan"), ("+92", "Pakistan"), ("+880", "Bangladesh"),
    ("+94", "Sri Lanka"), ("+977", "Nepal"), ("+60", "Malaysia"), ("+63", "Philippines"),
    ("+966", "Saudi Arabia"), ("+27", "South Africa"), ("+55", "Brazil"), ("+39", "Italy"),
]


def _classify_phone(raw: str) -> dict[str, Any]:
    """Tidy one phone number into E.164 where it can, and name the country it belongs to."""
    digits = re.sub(r"[^\d+]", "", raw)
    e164 = ""
    country = ""
    if digits.startswith("+"):
        e164 = digits
        for code, name in _DIAL_CODES:
            if digits.startswith(code):
                country = name
                break
    elif re.fullmatch(r"[6-9]\d{9}", digits):  # bare Indian 10-digit mobile
        e164, country = "+91" + digits, "India"
    elif digits.startswith("91") and len(digits) == 12:
        e164, country = "+" + digits, "India"
    elif digits.startswith("0") and len(digits) == 11:
        e164 = digits  # national format, country unknown without more context
    return {"as_written": raw.strip(), "e164": e164, "country": country}


def extract_contacts(body: str, base_url: str = "") -> dict[str, Any]:
    """Pull the contact facts a page shows: email addresses, phone numbers and the social
    accounts it links to. Reads only the page already fetched."""
    text = body or ""
    emails = sorted({m.group(0).lower() for m in re.finditer(
        r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}", text)
        if not re.search(r"\.(png|jpg|jpeg|gif|webp|svg|css|js)$", m.group(0), re.I)})
    # Phones: tel: links first (most reliable), then loose number shapes.
    phones_raw = {m.group(1) for m in re.finditer(r'tel:([+\d][\d\s().\-]{6,})', text)}
    for m in re.finditer(r'(?<![\w.])(\+?\d[\d\s().\-]{7,16}\d)(?![\w.])', text):
        cand = m.group(1)
        if sum(c.isdigit() for c in cand) >= 8:
            phones_raw.add(cand)
    phones = []
    seen_e164 = set()
    for p in sorted(phones_raw):
        c = _classify_phone(p)
        key = c["e164"] or c["as_written"]
        if key not in seen_e164:
            seen_e164.add(key)
            phones.append(c)
    socials: dict[str, str] = {}
    for host, label in (("facebook.com", "Facebook"), ("twitter.com", "Twitter/X"), ("x.com", "Twitter/X"),
                        ("instagram.com", "Instagram"), ("linkedin.com", "LinkedIn"), ("youtube.com", "YouTube"),
                        ("github.com", "GitHub"), ("t.me", "Telegram"), ("wa.me", "WhatsApp")):
        m = re.search(r'https?://(?:[\w.\-]*\.)?' + re.escape(host) + r'/[\w./\-?=&%@]+', text, re.I)
        if m and label not in socials:
            socials[label] = m.group(0)
    return {"emails": emails[:40], "phones": phones[:40], "social_links": socials}


def discover_endpoints(body: str, base_url: str = "") -> dict[str, Any]:
    """Find the APIs, routes, scripts and forms a page points at, so the attack surface is
    visible. Reads the page already fetched; starts no requests."""
    text = body or ""
    api_paths, routes, js_files, forms = set(), set(), set(), []
    for m in re.finditer(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', text, re.I):
        u = m.group(1).strip()
        if u.startswith(("mailto:", "tel:", "javascript:", "#", "data:")):
            continue
        if re.search(r'\.js(?:\?|$)', u, re.I):
            js_files.add(u)
        if re.search(r'/(?:api|rest|graphql|v\d+|wp-json|rpc|service|services|ajax)(?:/|$|\?)', u, re.I):
            api_paths.add(u)
        elif u.startswith("/") or (base_url and u.startswith(base_url)):
            routes.add(u.split("?")[0])
    # fetch()/axios/XHR calls in inline scripts
    for m in re.finditer(r'(?:fetch|axios\.\w+|\.open)\(\s*["\']([^"\']+)["\']', text):
        u = m.group(1)
        (api_paths if re.search(r'/(?:api|graphql|v\d+|rest)', u, re.I) else routes).add(u)
    for m in re.finditer(r'<form[^>]*\baction\s*=\s*["\']([^"\']*)["\'][^>]*>', text, re.I):
        method = re.search(r'\bmethod\s*=\s*["\']?(\w+)', m.group(0), re.I)
        forms.append({"action": m.group(1), "method": (method.group(1).upper() if method else "GET")})
    hints = {
        "openapi": bool(re.search(r'swagger|openapi|/api-docs|swagger-ui', text, re.I)),
        "graphql": bool(re.search(r'graphql|__typename|apollo', text, re.I)),
        "wordpress_rest": "/wp-json" in text,
    }
    return {
        "api_paths": sorted(api_paths)[:60], "routes": sorted(routes)[:80],
        "js_files": sorted(js_files)[:60], "forms": forms[:40], "surface_hints": hints,
        "counts": {"apis": len(api_paths), "routes": len(routes), "scripts": len(js_files), "forms": len(forms)},
    }


def _mask_secret(value: str) -> str:
    """Show just enough of a secret to recognise it, never the whole thing."""
    v = value.strip()
    if len(v) <= 8:
        return f"{v[:2]}…({len(v)} chars)"
    return f"{v[:4]}…{v[-2:]} ({len(v)} chars)"


# Parameter/field names whose VALUES must never be copied whole into a report.
_SENSITIVE_FIELD_RE = re.compile(
    r"pass(?:word|wd)?|pwd|secret|token|auth|bearer|session|sess|cookie|otp|pin|"
    r"card|cvv|cvc|cardnum|pan\b|ssn|aadha|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|refresh|id[_-]?token|signature", re.I)
_SENSITIVE_HEADER_RE = re.compile(r"authorization|cookie|x-api-key|x-auth|x-token|proxy-authorization", re.I)


def _summarize_payload_fields(body: str, content_type: str = "") -> dict[str, Any]:
    """Pull the field names (and safe, masked values) out of a request body so the payload can be
    analysed without copying passwords, tokens or card numbers whole into a report."""
    body = body or ""
    ct = (content_type or "").lower()
    fields: list[dict[str, str]] = []
    kind = "raw"
    parsed: Any = None
    if "json" in ct or body.strip()[:1] in ("{", "["):
        try:
            parsed = json.loads(body)
            kind = "json"
        except Exception:
            parsed = None
    if parsed is not None and isinstance(parsed, dict):
        for k, v in parsed.items():
            fields.append({"name": str(k), "value": _safe_field_value(str(k), _short(v))})
    elif kind != "json" and ("=" in body and ("&" in body or "application/x-www-form-urlencoded" in ct)):
        kind = "form"
        for pair in body.split("&"):
            if "=" not in pair:
                continue
            k, _, v = pair.partition("=")
            k = urllib.parse.unquote_plus(k.strip())
            if k:
                fields.append({"name": k, "value": _safe_field_value(k, urllib.parse.unquote_plus(v))})
    return {"kind": kind, "fields": fields[:60], "field_count": len(fields),
            "size_bytes": len(body.encode("utf-8", "replace"))}


def _short(v: Any, limit: int = 80) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return s if len(s) <= limit else s[:limit] + "…"


def _safe_field_value(name: str, value: str) -> str:
    """Redact a value whose field name says it is sensitive; otherwise keep it (shortened)."""
    if _SENSITIVE_FIELD_RE.search(name or ""):
        return f"[redacted · {len(value)} chars]"
    return _short(value)


def parse_har(raw: Any, *, same_origin_only: bool = False, base_host: str = "") -> list[dict[str, Any]]:
    """Turn a browser-exported HAR capture into the record shape `analyze_traffic` reads, so a
    real recorded session (with its POST bodies and headers) can be analysed. Accepts a HAR dict
    or its JSON text. Reads only; invents nothing. Entries that are not HTTP, or (with
    `same_origin_only`) not on `base_host`, are skipped. A HAR can hold credentials, so values are
    left for `analyze_traffic` to redact by field name."""
    data = _as_json(raw)
    if not isinstance(data, dict):
        return []
    entries = (((data.get("log") or {}).get("entries")) or []) if isinstance(data.get("log"), dict) else []
    out: list[dict[str, Any]] = []

    def _headers(items: Any) -> dict[str, str]:
        h: dict[str, str] = {}
        for it in items or []:
            if isinstance(it, dict) and it.get("name"):
                name = str(it["name"])
                if name.startswith(":"):  # HTTP/2 pseudo-headers (:method, :path) are not real headers
                    continue
                h[name] = str(it.get("value", ""))
        return h

    for e in entries:
        if not isinstance(e, dict):
            continue
        req = e.get("request") if isinstance(e.get("request"), dict) else {}
        resp = e.get("response") if isinstance(e.get("response"), dict) else {}
        url = str(req.get("url") or "")
        if not url or not url.lower().startswith(("http://", "https://")):
            continue
        host = urllib.parse.urlparse(url).netloc
        if same_origin_only and base_host and host.split(":")[0].lower() != base_host.split(":")[0].lower():
            continue
        post = req.get("postData") if isinstance(req.get("postData"), dict) else {}
        body = str(post.get("text") or "")
        # Some HARs give postData.params instead of a raw text body; rebuild a form body from them.
        if not body and isinstance(post.get("params"), list):
            parts = []
            for p in post["params"]:
                if isinstance(p, dict) and p.get("name"):
                    parts.append(f"{p['name']}={p.get('value', '')}")
            body = "&".join(parts)
        resp_content = resp.get("content") if isinstance(resp.get("content"), dict) else {}
        out.append({
            "method": str(req.get("method") or "GET").upper(),
            "url": url,
            "request_headers": _headers(req.get("headers")),
            "request_body": body,
            "status": resp.get("status"),
            "response_headers": _headers(resp.get("headers")),
            "response_body": str(resp_content.get("text") or "")[:20000],
            "resource_type": str(e.get("_resourceType") or ""),
        })
    return out


def analyze_traffic(
    captured: Sequence[dict[str, Any]] | None,
    *,
    base_host: str = "",
    static_routes: Iterable[str] | None = None,
    record_evidence: Callable[..., dict[str, Any]] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """Turn a list of observed request/response pairs (the real traffic the site sends) into a
    structured, analysable record: every endpoint hit, every payload's field names (sensitive
    values masked), and security findings drawn from the traffic. Nothing is invented — it only
    reads what was captured. Each endpoint and finding can be tied to an evidence id.

    Each `captured` item may carry: method, url, request_headers{}, request_body, status,
    response_headers{}, response_body, resource_type. All fields are optional and tolerated.
    """
    items = list(captured or [])
    known_routes = {str(r).split("?")[0].rstrip("/").lower() for r in (static_routes or [])}
    endpoints: dict[tuple[str, str, str], dict[str, Any]] = {}
    payloads: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    def _ev(source_type: str, payload: Any, summary: str) -> str:
        if record_evidence is None:
            return ""
        return record_evidence(source_type, target or base_host, payload, summary=summary).get("evidence_id", "")

    for it in items:
        method = str(it.get("method") or "GET").upper()
        url = str(it.get("url") or "")
        if not url:
            continue
        pu = urllib.parse.urlparse(url)
        host = pu.netloc or base_host
        path = pu.path or "/"
        same_origin = (not base_host) or (host.split(":")[0].lower() == base_host.split(":")[0].lower())
        qs = urllib.parse.parse_qsl(pu.query, keep_blank_values=True)
        query_fields = [{"name": k, "value": _safe_field_value(k, v)} for k, v in qs]
        req_headers = {str(k): str(v) for k, v in (it.get("request_headers") or {}).items()}
        ct = ""
        for k, v in req_headers.items():
            if k.lower() == "content-type":
                ct = v
        body = str(it.get("request_body") or "")
        body_summary = _summarize_payload_fields(body, ct)
        status = it.get("status")
        key = (method, host.lower(), path.lower())
        rec = endpoints.get(key)
        if rec is None:
            rec = {"method": method, "host": host, "path": path, "same_origin": same_origin,
                   "query_param_names": [], "body_field_names": [], "content_type": ct,
                   "statuses": [], "hits": 0, "resource_type": it.get("resource_type", "")}
            endpoints[key] = rec
        rec["hits"] += 1
        if status is not None and status not in rec["statuses"]:
            rec["statuses"].append(status)
        for f in query_fields:
            if f["name"] not in rec["query_param_names"]:
                rec["query_param_names"].append(f["name"])
        for f in body_summary["fields"]:
            if f["name"] not in rec["body_field_names"]:
                rec["body_field_names"].append(f["name"])

        payloads.append({
            "method": method, "url": _redact_url_query(url), "host": host, "path": path,
            "same_origin": same_origin, "status": status, "content_type": ct,
            "query": query_fields, "body": body_summary,
            "request_header_names": sorted(req_headers.keys()),
        })

        # --- findings drawn from this single request/response ---
        full_url_scheme = pu.scheme or "https"
        # 1) plaintext transport
        if full_url_scheme == "http":
            findings.append(new_finding(
                title=f"Request sent over plain HTTP: {method} {path}", severity="medium",
                tool="traffic", target=target or host, owasp="A02",
                description="A request travels unencrypted, so anyone on the path can read or change it.",
                observed=f"{method} {_redact_url_query(url)}",
                remediation="Send every request over HTTPS; redirect HTTP to HTTPS and set HSTS."))
        # 2) sensitive field carried in the URL query (logged everywhere)
        for f in query_fields:
            if _SENSITIVE_FIELD_RE.search(f["name"]):
                findings.append(new_finding(
                    title=f"Sensitive value in URL query: '{f['name']}'", severity="medium",
                    tool="traffic", target=target or host, owasp="A09",
                    description="A password, token or similar is put in the URL. URLs are saved in browser "
                                "history, server logs and referrer headers, so the secret leaks.",
                    observed=f"{method} {path}?…{f['name']}=…",
                    remediation="Move the value into a header or request body; never place secrets in the URL."))
        # 3) auth/token header sent to a third-party host
        if not same_origin:
            for k in req_headers:
                if _SENSITIVE_HEADER_RE.search(k):
                    findings.append(new_finding(
                        title=f"Auth header '{k}' sent to third-party host {host}", severity="high",
                        tool="traffic", target=target or host, owasp="A01",
                        description="An authorization or session header is sent to a host other than the site. "
                                    "If that third party is not trusted, the credential is exposed to it.",
                        observed=f"{method} {host}{path} carries '{k}'",
                        remediation="Only send credentials to hosts that must receive them; scope tokens per audience."))
        # 4) secrets inside request or response bodies
        for label, text in (("request body", body), ("response body", str(it.get("response_body") or ""))):
            for hit in scan_secrets(text, f"{method} {path} {label}"):
                findings.append(hit)
        # 5) shadow endpoint: a same-origin API path not seen in the static route list
        if same_origin and re.search(r"/(?:api|rest|graphql|v\d+|wp-json|rpc|ajax)(?:/|$)", path, re.I):
            if path.rstrip("/").lower() not in known_routes:
                findings.append(new_finding(
                    title=f"Live API endpoint not listed on the page: {method} {path}", severity="info",
                    tool="traffic", target=target or host, owasp="A05",
                    description="The site calls this API at runtime though it is not linked in the page source. "
                                "Such endpoints are easy to miss when securing an app.",
                    observed=f"{method} {path} (seen in live traffic)"))

    endpoint_list = sorted(endpoints.values(), key=lambda r: (r["host"], r["path"], r["method"]))
    ev_id = _ev("traffic_capture", {
        "endpoint_count": len(endpoint_list), "request_count": len(payloads),
        "endpoints": endpoint_list, "payloads": payloads},
        f"{len(endpoint_list)} endpoints from {len(payloads)} captured requests on {target or base_host}")
    if ev_id:
        for f in findings:
            attach_evidence(f, ev_id)
    return {
        "endpoints": endpoint_list, "payloads": payloads, "findings": findings,
        "evidence_id": ev_id,
        "counts": {"endpoints": len(endpoint_list), "requests": len(payloads),
                   "third_party": sum(1 for r in endpoint_list if not r["same_origin"]),
                   "findings": len(findings)},
    }


def _redact_url_query(url: str) -> str:
    """Keep the URL readable but redact the VALUE of any sensitive query parameter."""
    try:
        pu = urllib.parse.urlparse(url)
    except Exception:
        return url
    if not pu.query:
        return url
    out = []
    for k, v in urllib.parse.parse_qsl(pu.query, keep_blank_values=True):
        out.append(f"{k}=[redacted]" if _SENSITIVE_FIELD_RE.search(k) else f"{k}={v}")
    return urllib.parse.urlunparse(pu._replace(query="&".join(out)))


# Third-party services advertised in a site's own Content-Security-Policy. host-substring -> (name, category).
_CSP_SERVICE_MAP: list[tuple[str, str, str]] = [
    ("firebaseio.com", "Google Firebase", "Backend / Realtime DB"),
    ("firebaseapp.com", "Google Firebase", "Backend"),
    ("firebasestorage.app", "Google Firebase Storage", "Storage"),
    ("firebasestorage.googleapis.com", "Google Firebase Storage", "Storage"),
    ("identitytoolkit.googleapis.com", "Google Firebase Auth", "Authentication"),
    ("razorpay.com", "Razorpay", "Payments"),
    ("checkout.razorpay.com", "Razorpay Checkout", "Payments"),
    ("google-analytics.com", "Google Analytics", "Analytics"),
    ("analytics.google.com", "Google Analytics", "Analytics"),
    ("googletagmanager.com", "Google Tag Manager", "Tag management"),
    ("accounts.google.com", "Google Sign-In", "Authentication"),
    ("apis.google.com", "Google APIs", "Platform"),
    ("b-cdn.net", "Bunny.net CDN", "CDN / Media"),
    ("bunnycdn.com", "Bunny.net CDN", "CDN / Media"),
    ("mediadelivery.net", "Bunny Stream", "Video delivery"),
    ("fonts.googleapis.com", "Google Fonts", "Fonts"),
    ("fonts.gstatic.com", "Google Fonts", "Fonts"),
    ("gstatic.com", "Google Static", "Static assets"),
    ("cloudflare.com", "Cloudflare", "CDN / WAF"),
    ("cloudflareinsights.com", "Cloudflare Insights", "Analytics"),
    ("jsdelivr.net", "jsDelivr", "CDN"),
    ("unpkg.com", "unpkg", "CDN"),
    ("cdnjs.cloudflare.com", "cdnjs", "CDN"),
    ("stripe.com", "Stripe", "Payments"),
    ("js.stripe.com", "Stripe.js", "Payments"),
    ("paypal.com", "PayPal", "Payments"),
    ("recaptcha.net", "Google reCAPTCHA", "Bot protection"),
    ("google.com/recaptcha", "Google reCAPTCHA", "Bot protection"),
    ("hotjar.com", "Hotjar", "Analytics"),
    ("sentry.io", "Sentry", "Error tracking"),
    ("segment.com", "Segment", "Analytics"),
    ("intercom.io", "Intercom", "Support chat"),
    ("mixpanel.com", "Mixpanel", "Analytics"),
    ("amazonaws.com", "Amazon AWS", "Cloud"),
]


def mine_csp_technologies(headers: dict[str, str] | None) -> list[dict[str, Any]]:
    """Read the site's own Content-Security-Policy (and Report-Only) and name the third-party
    services it allows. A CSP lists the hosts a page may talk to, so it is a reliable, evidence-
    backed view of the stack (payments, analytics, auth, CDNs) that a homepage body alone misses."""
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    blob = " ".join(low.get(h, "") for h in ("content-security-policy", "content-security-policy-report-only"))
    if not blob:
        return []
    blob_low = blob.lower()
    seen: dict[str, dict[str, Any]] = {}
    for host_sub, name, category in _CSP_SERVICE_MAP:
        if host_sub in blob_low:
            rec = seen.get(name)
            if rec is None:
                seen[name] = {"name": name, "category": category, "source": "csp", "confidence": "firm",
                              "signals": [f"allowed in CSP: {host_sub}"]}
            else:
                sig = f"allowed in CSP: {host_sub}"
                if sig not in rec["signals"]:
                    rec["signals"].append(sig)
    return list(seen.values())


# Verbose-error / stack-trace fingerprints: a reply that shows these is leaking server internals.
# (label, regex). Kept specific so an ordinary page or a word like "warning" does not trip them.
_ERROR_LEAK_PATTERNS: list[tuple[str, str]] = [
    ("PHP error", r"<b>(?:Fatal error|Warning|Notice|Parse error|Deprecated)</b>:|"
                  r"(?:Fatal error|Parse error):.*in .*on line \d+"),
    ("PHP stack trace", r"Stack trace:\s*#0\s"),
    ("Python traceback", r"Traceback \(most recent call last\):"),
    ("Java stack trace", r"(?:Exception in thread|\bat [a-z][\w.]+\([\w.]+\.java:\d+\))"),
    ("ASP.NET error", r"(?:System\.[A-Za-z.]+Exception|at System\.[\w.]+\(| \[[A-Za-z]+Exception:)"),
    ("Ruby error", r"\.rb:\d+:in `"),
    ("Node/JS stack", r"\bat [\w.]+ \(.*?:\d+:\d+\)"),
    ("SQL error", r"SQLSTATE\[|SQL syntax.*?MySQL|mysql_fetch|ORA-\d{5}|PG::\w+Error|"
                  r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character"),
    ("Framework debug page", r"Whoops, looks like something went wrong|Werkzeug Debugger|"
                             r"DEBUG = True|django\.(?:core|db)\.|Rails\.application"),
]


def detect_error_leak(body: str) -> list[dict[str, str]]:
    """Name any verbose-error / stack-trace fingerprints in a reply body. A match means the server
    is showing its internals (file paths, SQL, framework), which both leaks information and often
    reveals the stack. Returns the kinds seen with a short snippet, never the whole body."""
    text = body or ""
    hits: list[dict[str, str]] = []
    for label, pat in _ERROR_LEAK_PATTERNS:
        m = re.search(pat, text, re.I)
        if m:
            start = max(0, m.start() - 20)
            snippet = re.sub(r"\s+", " ", text[start:m.end() + 60]).strip()
            hits.append({"kind": label, "snippet": snippet[:160]})
    return hits


def _allow_methods(headers: dict[str, Any] | None) -> list[str]:
    low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    raw = low.get("allow") or low.get("access-control-allow-methods") or ""
    return [m.strip().upper() for m in raw.split(",") if m.strip()]


def probe_endpoints(
    urls: Sequence[str],
    *,
    fetch: Callable[..., dict[str, Any]],
    record_evidence: Callable[..., dict[str, Any]] | None = None,
    target: str = "",
    max_urls: int = 40,
) -> dict[str, Any]:
    """Safely probe discovered endpoints for real weaknesses, READ-ONLY (GET + OPTIONS only; never
    a state-changing request). `fetch(url, method=...)` must return {status, headers, body}. Checks,
    each tied to evidence: verbose server errors / stack traces, directory listing, an API path that
    returns data with no credential sent (possible unauthenticated exposure), a server error, and
    dangerous HTTP methods (PUT/DELETE/TRACE/PATCH/CONNECT) left enabled. Nothing is mutated and
    nothing is invented — a check with no backing produces no finding."""
    seen: set[str] = set()
    findings: list[dict[str, Any]] = []
    probed: list[dict[str, Any]] = []

    for url in urls:
        u = str(url or "")
        if not u.lower().startswith(("http://", "https://")) or u in seen:
            continue
        seen.add(u)
        if len(probed) >= max_urls:
            break
        path = urllib.parse.urlparse(u).path or "/"
        try:
            r = fetch(u, method="GET")
        except Exception:
            continue
        status = r.get("status")
        headers = r.get("headers") or {}
        body = str(r.get("body") or "")
        rec: dict[str, Any] = {"url": u, "status": status, "methods_allowed": [], "checks": []}

        for leak in detect_error_leak(body):
            rec["checks"].append(f"error-leak:{leak['kind']}")
            findings.append(new_finding(
                title=f"Server error details exposed ({leak['kind']}): {path}", severity="medium",
                tool="endpoint-probe", target=target or u, owasp="A05", cwe="CWE-209",
                description="The endpoint returns a verbose error or stack trace. This leaks file paths, "
                            "framework and often SQL, which helps an attacker and can reveal the code path.",
                observed=f"{path} → {leak['snippet']}",
                remediation="Turn off detailed errors in production; show a generic error page and log the detail server-side."))

        if re.search(r"<title>\s*Index of /|Directory listing for |<h1>Index of /", body, re.I):
            rec["checks"].append("directory-listing")
            findings.append(new_finding(
                title=f"Directory listing is open: {path}", severity="low",
                tool="endpoint-probe", target=target or u, owasp="A05", cwe="CWE-548",
                description="The server lists the files in this folder, which exposes files that were not meant to be found.",
                observed=f"{path} returned an index listing",
                remediation="Turn off autoindex / directory browsing for this path."))

        is_api = bool(re.search(r"/(?:api|rest|graphql|v\d+|wp-json|rpc|ajax)(?:/|$)", path, re.I))
        looks_like_data = bool(re.search(r'^\s*[\[{]', body)) and len(body) > 40
        if is_api and status == 200 and looks_like_data:
            rec["checks"].append("unauth-data")
            findings.append(new_finding(
                title=f"API returns data with no credential sent: {path}", severity="info",
                tool="endpoint-probe", target=target or u, owasp="A01", cwe="CWE-306",
                description="This API answered with data when the probe sent no cookie or token. If the data is "
                            "meant to be private, this is a broken-access-control exposure; confirm by hand.",
                observed=f"GET {path} → HTTP 200, {len(body)} bytes of structured data, no auth sent"))

        if isinstance(status, int) and 500 <= status < 600:
            rec["checks"].append(f"server-error:{status}")
            findings.append(new_finding(
                title=f"Server error on a normal request: {path}", severity="info",
                tool="endpoint-probe", target=target or u, owasp="A05",
                description="A plain GET returned a 5xx server error, which can point to an unstable or mis-set endpoint.",
                observed=f"GET {path} → HTTP {status}"))

        try:
            o = fetch(u, method="OPTIONS")
            methods = _allow_methods(o.get("headers"))
        except Exception:
            methods = []
        rec["methods_allowed"] = methods
        dangerous = [m for m in methods if m in ("PUT", "DELETE", "TRACE", "PATCH", "CONNECT")]
        if dangerous:
            sev = "medium" if ("PUT" in dangerous or "DELETE" in dangerous) else "low"
            rec["checks"].append("dangerous-methods")
            findings.append(new_finding(
                title=f"Risky HTTP methods enabled ({', '.join(dangerous)}): {path}", severity=sev,
                tool="endpoint-probe", target=target or u, owasp="A05", cwe="CWE-650",
                description="The server says it allows methods that can change or probe server state. If they are not "
                            "needed, they widen the attack surface (TRACE can enable cross-site tracing).",
                observed=f"OPTIONS {path} → Allow: {', '.join(methods)}",
                remediation="Disable any method the endpoint does not need; restrict write methods to authenticated callers."))
        probed.append(rec)

    ev_id = ""
    if record_evidence is not None:
        ev = record_evidence("endpoint_probe", target or (probed[0]["url"] if probed else ""),
                             {"probed_count": len(probed), "finding_count": len(findings), "probed": probed},
                             summary=f"Read-only probe of {len(probed)} endpoints on {target}")
        ev_id = ev.get("evidence_id", "")
        for f in findings:
            attach_evidence(f, ev_id)
    return {"findings": findings, "probed": probed, "evidence_id": ev_id,
            "counts": {"probed": len(probed), "findings": len(findings)}}


def wordpress_checks(
    base_url: str,
    *,
    fetch: Callable[..., dict[str, Any]],
    record_evidence: Callable[..., dict[str, Any]] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """WordPress-specific checks (a native stand-in for WPScan, which needs Ruby and is hard to
    install on some systems). READ-ONLY GETs only. Looks for the common WordPress weaknesses, each
    evidence-linked: REST user enumeration, XML-RPC enabled (brute-force & pingback amplification),
    author-id user enumeration, the version shown in readme.html, an exposed login, and a readable
    debug log. Returns detected=False and no findings when the site is not WordPress."""
    import urllib.parse as _up
    findings: list[dict[str, Any]] = []
    detected = False
    version = ""
    checks: list[str] = []

    def _get(path: str) -> dict[str, Any]:
        try:
            return fetch(_up.urljoin(base_url, path))
        except Exception:
            return {"status": None, "headers": {}, "body": ""}

    # REST user enumeration — /wp-json/wp/v2/users lists accounts (names + login slugs).
    r = _get("/wp-json/wp/v2/users")
    body = str(r.get("body") or "")
    if r.get("status") == 200 and re.search(r'"slug"\s*:', body) and re.search(r'"id"\s*:\s*\d', body):
        detected = True
        checks.append("rest-user-enum")
        names = re.findall(r'"slug"\s*:\s*"([^"]{1,40})"', body)
        findings.append(new_finding(
            title="WordPress user names are listed by the REST API", severity="medium",
            tool="wpscan", target=target or base_url, owasp="A01", cwe="CWE-200",
            description="The /wp-json/wp/v2/users endpoint hands out the account login names, which gives an "
                        "attacker half of every login and a list to try passwords against.",
            observed="users seen: " + ", ".join(dict.fromkeys(names))[:160],
            remediation="Restrict the users REST route (require auth) or disable REST user listing."))

    # XML-RPC enabled — a GET returns the 'POST only' notice; it enables brute force and pingback DDoS.
    r = _get("/xmlrpc.php")
    body = str(r.get("body") or "")
    if r.get("status") in (200, 405) and "XML-RPC server accepts POST requests only" in body:
        detected = True
        checks.append("xmlrpc")
        findings.append(new_finding(
            title="WordPress XML-RPC is enabled", severity="low",
            tool="wpscan", target=target or base_url, owasp="A05", cwe="CWE-799",
            description="xmlrpc.php is active. It lets an attacker try many passwords in one request "
                        "(system.multicall) and can be abused for pingback denial-of-service.",
            observed="GET /xmlrpc.php returns the POST-only notice",
            remediation="Disable XML-RPC if unused, or block it at the web server / firewall."))

    # Author-id user enumeration — /?author=1 redirects to /author/<login>/.
    r = _get("/?author=1")
    loc = {str(k).lower(): str(v) for k, v in (r.get("headers") or {}).items()}.get("location", "")
    m = re.search(r"/author/([^/]+)/?", loc or str(r.get("body") or ""))
    if m:
        detected = True
        checks.append("author-enum")
        findings.append(new_finding(
            title="WordPress user name revealed by author id", severity="low",
            tool="wpscan", target=target or base_url, owasp="A01", cwe="CWE-200",
            description="Requesting ?author=1 reveals a login name, letting an attacker enumerate accounts by id.",
            observed=f"?author=1 → {m.group(1)}",
            remediation="Block author-id enumeration (redirect ?author= or a security plugin)."))

    # Version disclosure — readme.html states the exact WordPress version.
    r = _get("/readme.html")
    body = str(r.get("body") or "")
    if r.get("status") == 200 and "WordPress" in body:
        detected = True
        vm = re.search(r"Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", body)
        version = vm.group(1) if vm else ""
        checks.append("version-readme")
        findings.append(new_finding(
            title=f"WordPress version is shown in readme.html{(' (' + version + ')') if version else ''}",
            severity="low", tool="wpscan", target=target or base_url, owasp="A06", cwe="CWE-200",
            description="readme.html gives the exact WordPress version, which lets an attacker look up known weaknesses.",
            observed=f"/readme.html → version {version or 'shown'}",
            remediation="Remove or block readme.html; keep WordPress updated."))

    # Login page exposed (informational — normal, but worth noting with the rest).
    r = _get("/wp-login.php")
    body = str(r.get("body") or "")
    if r.get("status") == 200 and ("user_login" in body or "loginform" in body):
        detected = True
        checks.append("login-exposed")
        findings.append(new_finding(
            title="WordPress login page is reachable", severity="info",
            tool="wpscan", target=target or base_url, owasp="A07",
            description="The admin login is open to the internet. Pair it with a username list and it becomes a brute-force target.",
            observed="GET /wp-login.php → HTTP 200 login form",
            remediation="Add rate-limiting / 2FA on login; consider restricting wp-login.php by IP."))

    # Readable debug log — a classic WordPress leak of paths, queries and sometimes secrets.
    r = _get("/wp-content/debug.log")
    body = str(r.get("body") or "")
    if r.get("status") == 200 and re.search(r"PHP (?:Notice|Warning|Fatal)|\[\d{2}-\w{3}-\d{4}", body):
        detected = True
        checks.append("debug-log")
        findings.append(new_finding(
            title="WordPress debug log is publicly readable", severity="high",
            tool="wpscan", target=target or base_url, owasp="A05", cwe="CWE-532",
            description="wp-content/debug.log is served to anyone. It leaks file paths, SQL and sometimes tokens.",
            observed="GET /wp-content/debug.log → HTTP 200 with log lines",
            remediation="Delete the debug log, turn off WP_DEBUG_LOG in production, and block the path."))

    ev_id = ""
    if record_evidence is not None and (detected or findings):
        ev = record_evidence("wordpress_checks", target or base_url,
                             {"detected": detected, "version": version, "checks": checks,
                              "finding_count": len(findings)},
                             summary=f"WordPress checks on {target or base_url}")
        ev_id = ev.get("evidence_id", "")
        for f in findings:
            attach_evidence(f, ev_id)
    return {"detected": detected, "version": version, "checks": checks, "findings": findings,
            "evidence_id": ev_id, "counts": {"findings": len(findings)}}


# (name, severity, regex, owasp, cwe). Patterns are anchored so a normal page stays quiet.
_SECRET_PATTERNS: list[tuple[str, str, str, str, str]] = [
    ("Private key block", "critical", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----", "A02", "CWE-312"),
    ("AWS access key id", "critical", r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b", "A05", "CWE-798"),
    ("Stripe live secret key", "critical", r"\bsk_live_[0-9A-Za-z]{10,}\b", "A05", "CWE-798"),
    ("GitHub token", "critical", r"\bgh[posru]_[0-9A-Za-z]{36,}\b", "A05", "CWE-798"),
    ("Slack token", "high", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "A05", "CWE-798"),
    ("Slack webhook", "high", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}", "A05", "CWE-798"),
    ("SendGrid API key", "high", r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b", "A05", "CWE-798"),
    ("Twilio API key", "high", r"\bSK[0-9a-f]{32}\b", "A05", "CWE-798"),
    ("Mailgun API key", "high", r"\bkey-[0-9a-f]{32}\b", "A05", "CWE-798"),
    ("Credentials in URL", "high", r"\b[a-z]{3,6}://[^/\s:@\"']{1,40}:[^/\s:@\"']{1,40}@[a-z0-9.\-]+", "A07", "CWE-522"),
    ("Google API key", "medium", r"\bAIza[0-9A-Za-z_\-]{35}\b", "A05", "CWE-798"),
    ("Stripe test key", "info", r"\b[ps]k_test_[0-9A-Za-z]{10,}\b", "A05", "CWE-798"),
    ("JSON Web Token", "medium", r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b", "A05", "CWE-522"),
    ("Google OAuth client id", "low", r"\b\d{10,}-[0-9a-z]{32}\.apps\.googleusercontent\.com\b", "A05", "CWE-200"),
    ("OpenAI API key", "high", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b", "A05", "CWE-798"),
    ("GCP service account key", "critical", r'"type"\s*:\s*"service_account"', "A05", "CWE-798"),
    ("npm access token", "high", r"\bnpm_[A-Za-z0-9]{36}\b", "A05", "CWE-798"),
    ("Azure storage key (AccountKey)", "critical", r"AccountKey=[A-Za-z0-9+/]{80,}==", "A05", "CWE-798"),
    ("GitLab personal token", "high", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", "A05", "CWE-798"),
]

_SECRET_PLACEHOLDER = re.compile(r"xxxx|your[_-]?|example|changeme|placeholder|<[^>]+>|\{\{|\.\.\.|dummy|sample", re.I)


def scan_secrets(text: str, source_label: str = "") -> list[dict[str, Any]]:
    """Find keys, tokens and credentials left in a page or its scripts. The value is masked in
    the finding, never shown whole. A generic api_key="..." assignment is reported only tentatively,
    and obvious placeholders are skipped, so a normal page does not raise noise."""
    text = text or ""
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for name, sev, pat, owasp, cwe in _SECRET_PATTERNS:
        for m in re.finditer(pat, text):
            val = m.group(0)
            masked = _mask_secret(val if "PRIVATE KEY" not in val else "private-key-block")
            key = (name, masked)
            if key in seen:
                continue
            seen.add(key)
            out.append(new_finding(
                title=f"Exposed {name}", severity=sev, tool="secret-scan",
                target=source_label, owasp=owasp, cwe=cwe, confidence="firm",
                description=f"A {name.lower()} appears in {source_label or 'the page/script'}. "
                            "Anything shipped to the browser is public; a real key must be rotated and moved server-side.",
                observed=f"{name}: {masked}",
                remediation="Rotate or revoke the exposed value now, remove it from client-side code, and keep "
                            "secrets on the server (or in environment variables the browser never sees).",
                raw_excerpt=masked,
            ))
    # Generic key/secret assignments (tentative, redacted, placeholder-filtered).
    for m in re.finditer(r"""(?i)\b(api[_-]?key|secret|token|access[_-]?token|auth[_-]?token|client[_-]?secret)\b"""
                         r"""["']?\s*[:=]\s*["']([^"']{8,80})["']""", text):
        field, val = m.group(1), m.group(2)
        if _SECRET_PLACEHOLDER.search(val) or val.count(" ") > 1:
            continue
        masked = _mask_secret(val)
        key = ("assignment", masked)
        if key in seen:
            continue
        seen.add(key)
        out.append(new_finding(
            title=f"Possible secret in '{field}' assignment", severity="low", tool="secret-scan",
            target=source_label, owasp="A05", cwe="CWE-798", confidence="tentative",
            description="A value that looks like a credential is written into client-side code. Confirm whether it is "
                        "a real secret; if so, rotate it and move it server-side.",
            observed=f"{field} = {masked}", raw_excerpt=masked,
        ))
    return out


def parse_security_txt(text: str) -> dict[str, Any]:
    """Read a /.well-known/security.txt (RFC 9116): who to contact about security and the policy."""
    fields: dict[str, list[str]] = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields.setdefault(k.strip().lower(), []).append(v.strip())
    return {"present": bool(fields), "contact": fields.get("contact", []),
            "expires": (fields.get("expires") or [""])[0], "policy": fields.get("policy", []),
            "encryption": fields.get("encryption", []), "acknowledgments": fields.get("acknowledgments", [])}


_ROBOTS_SENSITIVE = re.compile(
    r"admin|backup|config|\.git|private|secret|login|wp-admin|/api|passwd|password|/db|\.sql|\.env|staging|internal", re.I)


def parse_robots_txt(text: str) -> dict[str, Any]:
    """Read a robots.txt: the paths it hides (often a map of admin/private areas) and the sitemaps."""
    disallow, sitemaps, uas = [], [], []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k == "disallow" and v:
            disallow.append(v)
        elif k == "sitemap":
            sitemaps.append(v)
        elif k == "user-agent":
            uas.append(v)
    sensitive = [d for d in disallow if _ROBOTS_SENSITIVE.search(d)]
    return {"present": bool(disallow or sitemaps), "disallow": disallow[:200],
            "sitemaps": sitemaps, "user_agents": uas, "sensitive_paths": sensitive}


def parse_sitemap_xml(text: str) -> dict[str, Any]:
    """Read a sitemap.xml (or sitemap index): the URLs it lists."""
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text or "", re.I)
    return {"present": bool(locs), "url_count": len(locs), "urls": locs[:500]}


# Sensitive files worth probing. Each: path, name, severity, a signature that must appear in the
# body so a catch-all 200 page is never mistaken for the real file.
EXPOSURE_PATHS: list[tuple[str, str, str, str]] = [
    ("/.git/HEAD", "Exposed .git repository (HEAD)", "critical", r"ref:\s*refs/"),
    ("/.git/config", "Exposed .git config", "critical", r"\[core\]"),
    ("/.env", "Exposed .env file", "critical", r"(?m)^[A-Z][A-Z0-9_]+="),
    ("/.svn/entries", "Exposed .svn metadata", "high", r"^\d+\s|svn://|dir"),
    ("/.htpasswd", "Exposed .htpasswd", "critical", r":\$(?:apr1|2y|1)\$"),
    ("/.aws/credentials", "Exposed AWS credentials file", "critical", r"aws_access_key_id"),
    ("/phpinfo.php", "Exposed phpinfo()", "high", r"phpinfo\(\)|<title>PHP \d|PHP Version"),
    ("/server-status", "Exposed Apache server-status", "medium", r"Apache Server Status"),
    ("/wp-config.php.bak", "Exposed WordPress config backup", "critical", r"DB_PASSWORD|DB_NAME"),
    ("/config.php.bak", "Exposed PHP config backup", "critical", r"<\?php|define\("),
    ("/backup.sql", "Exposed SQL dump", "critical", r"INSERT INTO|CREATE TABLE|DROP TABLE"),
    ("/dump.sql", "Exposed SQL dump", "critical", r"INSERT INTO|CREATE TABLE|DROP TABLE"),
    ("/.DS_Store", "Exposed .DS_Store", "low", r"Bud1"),
]


def classify_exposed_file(path: str, status: int, body: str) -> dict[str, Any] | None:
    """Decide whether a probed path returned the real sensitive file (not a 200 catch-all), by
    matching the file's own content signature. Returns a finding or None."""
    if status != 200:
        return None
    for epath, name, sev, sig in EXPOSURE_PATHS:
        if not name:
            continue
        if path.endswith(epath) and sig and re.search(sig, body or "", re.I):
            return new_finding(
                title=name, severity=sev, tool="exposure", target=path, owasp="A05", cwe="CWE-538",
                description=f"{name} is reachable over the web, which can leak source code, credentials or data.",
                observed=f"{path} returned 200 with matching content",
                remediation=f"Block web access to {epath} (deny the path at the server) and remove the file if it should not be deployed.")
    return None


_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}


def parse_openapi(data: Any) -> dict[str, Any]:
    """Read an OpenAPI 3 or Swagger 2 document into the API's operations (path + methods)."""
    d = _as_json(data)
    if not isinstance(d, dict):
        return {"present": False}
    info = d.get("info", {}) if isinstance(d.get("info"), dict) else {}
    paths = d.get("paths", {}) if isinstance(d.get("paths"), dict) else {}
    ops = []
    for p, item in paths.items():
        if isinstance(item, dict):
            ms = [m.upper() for m in item if str(m).lower() in _HTTP_METHODS]
            if ms:
                ops.append({"path": p, "methods": ms})
    servers = [s.get("url") for s in d.get("servers", []) if isinstance(s, dict) and s.get("url")]
    if not servers and d.get("host"):
        servers = [str(d.get("host"))]
    spec = (f"openapi {d.get('openapi')}" if d.get("openapi")
            else f"swagger {d.get('swagger')}" if d.get("swagger") else "")
    return {"present": bool(ops), "title": info.get("title", ""), "version": str(info.get("version", "")),
            "spec": spec, "servers": servers, "operation_count": sum(len(o["methods"]) for o in ops),
            "paths": ops[:200]}


def graphql_introspection_summary(data: Any) -> dict[str, Any]:
    """Read a GraphQL introspection reply. If it answers, the schema is exposed to everyone."""
    d = _as_json(data)
    if not isinstance(d, dict):
        return {"introspection_enabled": False}
    schema = None
    if isinstance(d.get("data"), dict):
        schema = d["data"].get("__schema")
    schema = schema or d.get("__schema")
    if not isinstance(schema, dict):
        return {"introspection_enabled": False}
    types = [t.get("name") for t in schema.get("types", [])
             if isinstance(t, dict) and t.get("name") and not str(t["name"]).startswith("__")]
    return {"introspection_enabled": True, "type_count": len(types), "types": types[:200],
            "query_type": (schema.get("queryType") or {}).get("name") if isinstance(schema.get("queryType"), dict) else "",
            "mutation_type": (schema.get("mutationType") or {}).get("name") if isinstance(schema.get("mutationType"), dict) else ""}


def parse_rdap_ip(data: Any) -> dict[str, Any]:
    """Read an RDAP reply for an IP into the network facts: the owning range (subnet), the
    network name, the organisation and the country. Tolerant of missing fields."""
    d = _as_json(data) or {}
    if not isinstance(d, dict):
        return {}
    cidr = ""
    for c in d.get("cidr0_cidrs", []) or []:
        if isinstance(c, dict) and c.get("v4prefix"):
            cidr = f"{c['v4prefix']}/{c.get('length', '')}"
            break
        if isinstance(c, dict) and c.get("v6prefix"):
            cidr = f"{c['v6prefix']}/{c.get('length', '')}"
            break
    org = ""
    for ent in d.get("entities", []) or []:
        if isinstance(ent, dict) and "registrant" in (ent.get("roles") or []):
            for item in (ent.get("vcardArray", [[], []])[1] if ent.get("vcardArray") else []):
                if isinstance(item, list) and item and item[0] == "fn":
                    org = str(item[-1])
    return {
        "network_name": d.get("name", ""),
        "handle": d.get("handle", ""),
        "range": f"{d.get('startAddress', '')} - {d.get('endAddress', '')}".strip(" -"),
        "cidr": cidr,
        "subnet": cidr or f"{d.get('startAddress', '')} - {d.get('endAddress', '')}".strip(" -"),
        "country": d.get("country", ""),
        "organisation": org,
        "type": d.get("type", ""),
    }


# India company registration authority code in GLEIF.
_INDIA_MCA_RA = "RA000487"


def parse_legal_entity(gleif_record: Any) -> dict[str, Any]:
    """Read a GLEIF record (the reliable, free legal-entity source) into the registered legal
    name, address and registration id. For an Indian company GLEIF's registration id IS the CIN,
    so it is reported as such; GST is not in GLEIF, so an official lookup pointer is given instead.
    Nothing is guessed: a field GLEIF does not carry comes back empty with a pointer."""
    rec = _as_json(gleif_record) or {}
    if isinstance(rec, dict) and "data" in rec and isinstance(rec["data"], list) and rec["data"]:
        rec = rec["data"][0]
    attrs = rec.get("attributes", rec) if isinstance(rec, dict) else {}
    ent = attrs.get("entity", {}) if isinstance(attrs.get("entity"), dict) else {}
    legal_name = (ent.get("legalName", {}) or {}).get("name", "") if isinstance(ent.get("legalName"), dict) else ""
    addr = ent.get("legalAddress", {}) if isinstance(ent.get("legalAddress"), dict) else {}
    address = ", ".join(x for x in (
        " ".join(addr.get("addressLines", []) or []), addr.get("city", ""),
        addr.get("region", ""), addr.get("postalCode", ""), addr.get("country", "")) if x).strip(", ")
    reg = ent.get("registeredAs", "") or ""
    ra_id = ""
    if isinstance(attrs.get("registration"), dict):
        pass
    # Registration authority id lives under entity.registeredAt in GLEIF.
    ra = ent.get("registeredAt", {}) if isinstance(ent.get("registeredAt"), dict) else {}
    ra_id = ra.get("id", "")
    is_india = (ra_id == _INDIA_MCA_RA) or (addr.get("country", "").upper() == "IN")
    out = {
        "legal_name": legal_name,
        "lei": attrs.get("lei", "") or rec.get("id", ""),
        "registered_address": address,
        "registration_authority": ra_id,
        "registration_id": reg,
        "jurisdiction": ent.get("jurisdiction", ""),
        "status": ent.get("status", ""),
    }
    if is_india:
        out["cin"] = reg  # GLEIF registeredAs for an Indian company is its CIN
        out["gst_lookup"] = ("GST is not held by GLEIF. Look it up by the company name or PAN at "
                             "https://services.gst.gov.in/services/searchtp")
        out["mca_lookup"] = ("https://www.mca.gov.in/mcafoportal/"
                             "viewCompanyMasterData.do (search by CIN)")
    return out


_GST_STATE_CODES = {
    "01": "Jammu & Kashmir", "02": "Himachal Pradesh", "03": "Punjab", "04": "Chandigarh",
    "05": "Uttarakhand", "06": "Haryana", "07": "Delhi", "08": "Rajasthan", "09": "Uttar Pradesh",
    "10": "Bihar", "11": "Sikkim", "12": "Arunachal Pradesh", "13": "Nagaland", "14": "Manipur",
    "15": "Mizoram", "16": "Tripura", "17": "Meghalaya", "18": "Assam", "19": "West Bengal",
    "20": "Jharkhand", "21": "Odisha", "22": "Chhattisgarh", "23": "Madhya Pradesh", "24": "Gujarat",
    "25": "Daman & Diu", "26": "Dadra & Nagar Haveli", "27": "Maharashtra", "28": "Andhra Pradesh (old)",
    "29": "Karnataka", "30": "Goa", "31": "Lakshadweep", "32": "Kerala", "33": "Tamil Nadu",
    "34": "Puducherry", "35": "Andaman & Nicobar", "36": "Telangana", "37": "Andhra Pradesh", "38": "Ladakh",
}
_GST_CHARSET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_GSTIN_RE = re.compile(r"\b[0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][0-9A-Z]Z[0-9A-Z]\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_CIN_RE = re.compile(r"\b[LUu][0-9]{5}[A-Za-z]{2}[0-9]{4}[A-Za-z]{3}[0-9]{6}\b")


def validate_gstin(gstin: str) -> bool:
    """Check a GSTIN's built-in checksum (the official base-36 algorithm), so a real id is told
    apart from a lookalike string."""
    g = (gstin or "").strip().upper()
    if len(g) != 15 or any(c not in _GST_CHARSET for c in g):
        return False
    total = 0
    for i, ch in enumerate(g[:14]):
        factor = 1 if i % 2 == 0 else 2
        prod = _GST_CHARSET.index(ch) * factor
        total += prod // 36 + prod % 36
    check = _GST_CHARSET[(36 - (total % 36)) % 36]
    return check == g[14]


def extract_indian_legal(body: str) -> dict[str, Any]:
    """Pull the Indian legal identifiers a site prints (GSTIN, PAN, CIN), with the GSTIN checksum
    verified and its state named. Many Indian company sites show these in the footer or legal page."""
    text = body or ""
    gstins = []
    pan_in_gstin: set[str] = set()
    for g in sorted(set(_GSTIN_RE.findall(text))):
        pan = g[2:12]
        pan_in_gstin.add(pan)
        gstins.append({"gstin": g, "pan": pan, "state_code": g[:2],
                       "state": _GST_STATE_CODES.get(g[:2], "unknown"),
                       "checksum_valid": validate_gstin(g)})
    pans = sorted(set(_PAN_RE.findall(text)) - pan_in_gstin)
    cins = sorted({c.upper() for c in _CIN_RE.findall(text)})
    return {"gstins": gstins, "pans": pans, "cins": cins,
            "found": bool(gstins or pans or cins)}


# host-suffix -> (service, body signature that means the name is unclaimed / takeable)
_TAKEOVER_FINGERPRINTS: list[tuple[str, str, str]] = [
    ("github.io", "GitHub Pages", r"there isn't a github pages site here"),
    ("herokudns.com", "Heroku", r"no such app"),
    ("herokuapp.com", "Heroku", r"no such app"),
    ("s3.amazonaws.com", "AWS S3", r"nosuchbucket|the specified bucket does not exist"),
    ("cloudfront.net", "AWS CloudFront", r"error.*the request could not be satisfied|bad request"),
    ("myshopify.com", "Shopify", r"sorry, this shop is currently unavailable"),
    ("fastly.net", "Fastly", r"fastly error: unknown domain"),
    ("pantheonsite.io", "Pantheon", r"the gods are wise|404 error unknown site"),
    ("wpengine.com", "WP Engine", r"no site is configured at this address"),
    ("zendesk.com", "Zendesk", r"help center closed|this help center no longer exists"),
    ("tumblr.com", "Tumblr", r"there's nothing here|whatever you were looking for doesn't currently exist"),
    ("surge.sh", "Surge", r"project not found"),
    ("bitbucket.io", "Bitbucket", r"repository not found"),
]


def detect_subdomain_takeover(records: Sequence[dict[str, Any]], target: str = "") -> list[dict[str, Any]]:
    """Given subdomain rows carrying a CNAME and the page body they return, flag a subdomain that
    points at an unclaimed third-party service (a takeover risk). A row without CNAME+body is skipped."""
    out: list[dict[str, Any]] = []
    for r in records or []:
        if not isinstance(r, dict):
            continue
        host = str(r.get("host") or r.get("name") or "")
        cname = str(r.get("cname") or "").lower()
        body = str(r.get("body") or "").lower()
        if not cname or not body:
            continue
        for suffix, service, sig in _TAKEOVER_FINGERPRINTS:
            if suffix in cname and re.search(sig, body):
                out.append(new_finding(
                    title=f"Possible subdomain takeover: {host} -> {service}", severity="high",
                    tool="takeover", target=host or target, owasp="A05", cwe="CWE-404",
                    description=f"{host} points (CNAME) at {service} but that service reports the name is unclaimed, "
                                "so an attacker could register it and serve content from your subdomain.",
                    observed=f"CNAME {cname}; service page says it is unclaimed",
                    remediation=f"Remove the dangling DNS record for {host}, or re-claim the name at {service}.",
                ))
                break
    return out


def generate_remediation_config(findings: Sequence[dict[str, Any]], server_type: str = "nginx") -> dict[str, Any]:
    """Turn the fixable findings into a ready-to-apply configuration snippet for the detected
    web server, so 'find and patch' ends with something the owner can paste in. Covers the
    missing safety headers; other findings get written guidance, not a guessed code change."""
    want = {f["title"].split(":")[-1].strip() for f in findings
            if f.get("title", "").startswith("Safety header not set")}
    header_values = {
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "geolocation=(), camera=(), microphone=()",
        "cross-origin-opener-policy": "same-origin",
        "cross-origin-resource-policy": "same-origin",
    }
    pretty = {"strict-transport-security": "Strict-Transport-Security", "content-security-policy": "Content-Security-Policy",
              "x-frame-options": "X-Frame-Options", "x-content-type-options": "X-Content-Type-Options",
              "referrer-policy": "Referrer-Policy", "permissions-policy": "Permissions-Policy",
              "cross-origin-opener-policy": "Cross-Origin-Opener-Policy", "cross-origin-resource-policy": "Cross-Origin-Resource-Policy"}
    chosen = [(pretty[h], header_values[h]) for h in header_values if h in want]
    st = (server_type or "nginx").lower()
    lines: list[str] = []
    if not chosen:
        snippet = "# No missing safety headers to patch from this scan."
    elif "apache" in st:
        lines = ["# Add to the site's Apache config or .htaccess:"]
        lines += [f'Header always set {name} "{val}"' for name, val in chosen]
        snippet = "\n".join(lines)
    elif "caddy" in st:
        lines = ["# Add inside the site block in your Caddyfile:", "header {"]
        lines += [f'    {name} "{val}"' for name, val in chosen]
        lines += ["}"]
        snippet = "\n".join(lines)
    else:  # nginx default
        lines = ["# Add inside the server { } block of your nginx config, then reload nginx:"]
        lines += [f'add_header {name} "{val}" always;' for name, val in chosen]
        snippet = "\n".join(lines)
    return {"server_type": st, "headers_patched": [c[0] for c in chosen], "config_snippet": snippet}


# Optional web-copy (site mirror) tool, kept out of the default finding flow.
def _argv_wget_mirror(path: str, target: str, outfile: str, workdir: str) -> list[str]:
    return [path, "--mirror", "--convert-links", "--adjust-extension", "--page-requisites",
            "--no-parent", "-e", "robots=off", "--timeout=20", "--tries=1",
            "-P", workdir, target]


MIRROR_SPEC: dict[str, Any] = {
    "bins": ["wget", "httrack"], "argv": _argv_wget_mirror, "output": "dir",
    "ext": "", "parse": lambda raw, target: [], "intrusive": False,
    "about": "web copy / offline site mirror",
}


def mirror_site(
    url: str,
    *,
    workdir: str | Path,
    record_evidence: Callable[..., dict[str, Any]],
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., dict[str, Any]] | None = None,
    logger: Callable[[str, str], None] | None = None,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Make an offline copy (mirror) of a site with wget or httrack when one is installed, and
    save the copied folder as a piece of evidence. A missing tool is reported, not faked."""
    runner = runner or _default_runner
    log = logger or (lambda cat, msg: None)
    binname = ""
    path = None
    for b in MIRROR_SPEC["bins"]:
        path = which(b)
        if path:
            binname = b
            break
    if not path:
        log("COPY", "No web-copy tool is installed (wget or httrack); the copy was skipped.")
        return {"ok": False, "reason": "no web-copy tool installed (wget or httrack)", "evidence_id": ""}
    wd = Path(workdir)
    wd.mkdir(parents=True, exist_ok=True)
    if binname == "httrack":
        argv = [path, url, "-O", str(wd), "-q", "-%v0", "-c4", "--timeout=20"]
    else:
        argv = _argv_wget_mirror(path, url, "", str(wd))
    log("COPY", f"Copying {url} with {binname}...")
    result = runner(argv, timeout=timeout, cwd=str(wd))
    files = sorted(str(p.relative_to(wd)) for p in wd.rglob("*") if p.is_file())
    ev = record_evidence("web_copy", url, {
        "tool": binname, "command": argv, "dir": str(wd),
        "file_count": len(files), "files": files[:500],
        "timed_out": result.get("timed_out", False),
    }, summary=f"Web copy of {url} ({len(files)} files)")
    return {"ok": True, "tool": binname, "files": len(files), "dir": str(wd),
            "evidence_id": ev.get("evidence_id", "")}


def autoload_default_fingerprint_db(search_paths: Sequence[str] | None = None) -> dict[str, Any]:
    """Load a bundled Wappalyzer-style technologies.json if one is on disk, so the OS ships with
    wide technology coverage without the caller naming a path. Returns what was loaded, if any."""
    paths = list(search_paths) if search_paths is not None else [
        "/usr/local/lib/spectranox/technologies.json",
        "/usr/share/spectranox/fingerprints/technologies.json",
        "/var/lib/spectranox/fingerprints/technologies.json",
        str(Path(__file__).resolve().parent / "technologies.json"),
    ]
    for p in paths:
        try:
            if Path(p).is_file():
                n = load_fingerprint_db(p)
                if n:
                    return {"loaded": n, "path": str(p), "engine_total": fingerprint_db_size()}
        except OSError:
            continue
    return {"loaded": 0, "path": "", "engine_total": fingerprint_db_size()}


_REPORT_STYLE = """
*{box-sizing:border-box}body{font:15px/1.5 'Segoe UI',Arial,sans-serif;color:#13202b;margin:0;background:#f4f7f9}
.wrap{max-width:900px;margin:auto;padding:28px}
header{border-top:5px solid #1D8FFF;padding-top:14px}
h1{font-size:26px;margin:6px 0}h2{font-size:18px;margin:22px 0 8px;border-bottom:1px solid #d6e0e6;padding-bottom:4px}
.sub{color:#5a7083;font-size:13px}
.tiles{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}
.tile{flex:1;min-width:90px;background:#fff;border:1px solid #e0e8ed;border-radius:8px;padding:10px;text-align:center}
.tile b{display:block;font-size:22px}
table{width:100%;border-collapse:collapse;background:#fff;font-size:13px;margin:6px 0}
th,td{border:1px solid #e0e8ed;padding:7px 9px;text-align:left;vertical-align:top}th{background:#13202b;color:#fff}
.f{background:#fff;border:1px solid #e0e8ed;border-left-width:5px;border-radius:6px;padding:10px 12px;margin:8px 0}
.s-critical{border-left-color:#b00020}.s-high{border-left-color:#e8590c}.s-medium{border-left-color:#f08c00}
.s-low{border-left-color:#1D8FFF}.s-info{border-left-color:#868e96}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:10px;color:#fff}
.b-critical{background:#b00020}.b-high{background:#e8590c}.b-medium{background:#f08c00}.b-low{background:#1D8FFF}.b-info{background:#868e96}
.ev{color:#5a7083;font-size:12px}code{background:#eef3f6;padding:1px 5px;border-radius:4px}
.mono{font-family:'Cascadia Code',Consolas,monospace;font-size:12px;word-break:break-all}
.dl{display:inline-block;background:#1D8FFF;color:#fff;text-decoration:none;font-weight:600;
font-size:13px;padding:8px 14px;border-radius:7px;margin:2px 4px 2px 0}
.dl.alt{background:#fff;color:#1D8FFF;border:1px solid #1D8FFF}
footer{color:#5a7083;font-size:12px;margin-top:24px}
"""


def collect_all_findings(profile: dict[str, Any], report: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Every finding from the scan and the profile, most severe first. One place, so the HTML, the
    SARIF and the JSON export all show exactly the same set."""
    report = report or {}
    findings = list(report.get("findings", [])) + list(profile.get("security_gaps", []))
    findings.sort(key=lambda f: (-int(f.get("severity_rank", severity_rank(f.get("severity", "")))),
                                 f.get("tool", "")))
    return findings


# Severity -> SARIF level. SARIF has three levels; map the five onto them.
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def render_sarif(profile: dict[str, Any], report: dict[str, Any] | None = None) -> str:
    """Export every finding as SARIF 2.1.0 — the format GitHub code scanning and most CI tools read,
    so the weaknesses can be tracked and 'find and patch' can run in a pipeline. Each result keeps
    its severity, OWASP, CWE and evidence id."""
    findings = collect_all_findings(profile, report)
    target = profile.get("target", "")
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        tool = f.get("tool", "scan")
        owasp = f.get("owasp", "") or "NA"
        rule_id = f"spectranox/{tool}/{owasp}"
        if rule_id not in rules:
            rule = {"id": rule_id, "name": f"{tool}-{owasp}",
                    "shortDescription": {"text": f"{tool} finding ({owasp})"}}
            props = {}
            if f.get("owasp"):
                props["owasp"] = f["owasp"]
            if f.get("cwe"):
                rule["properties"] = {"cwe": [f["cwe"]]}
            rules[rule_id] = rule
        loc = f.get("target") or f.get("observed") or target
        results.append({
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.get("severity", "info"), "note"),
            "message": {"text": (f.get("title", "") + ((" — " + f["description"]) if f.get("description") else "")).strip()},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": str(loc)}}}],
            "properties": {k: v for k, v in (
                ("severity", f.get("severity", "")), ("owasp", f.get("owasp", "")),
                ("cwe", f.get("cwe", "")), ("evidence_id", f.get("evidence_id", "")),
                ("remediation", f.get("remediation", "")), ("observed", f.get("observed", ""))) if v},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Spectranox WebScan", "informationUri": "https://spectranox.in",
                "version": "1.0", "rules": list(rules.values())}},
            "results": results,
            "properties": {"target": target, "built_at": profile.get("built_at", ""),
                           "evidence": "every result carries an evidence_id into the SHA-256 case ledger"},
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def export_report_json(profile: dict[str, Any], report: dict[str, Any] | None = None) -> str:
    """The whole scan as one JSON document: the profile (every evidence-backed category), the
    firewall/decoy reads, and every finding. For archiving, diffing scans, or feeding another tool."""
    report = report or {}
    doc = {
        "target": profile.get("target", ""),
        "built_at": profile.get("built_at", ""),
        "categories": profile.get("categories", {}),
        "waf": report.get("waf"),
        "honeypot": report.get("honeypot"),
        "tools_run": report.get("tools_run", []),
        "tools_missing": report.get("tools_missing", []),
        "findings": collect_all_findings(profile, report),
        "summary": report.get("summary", {}),
    }
    return json.dumps(doc, indent=2, ensure_ascii=False, default=str)


def _finding_key(f: dict[str, Any]) -> tuple[str, str, str]:
    """A stable identity for the same finding across two scans: tool, OWASP and title, ignoring
    the evidence id and volatile observed text (which change every run)."""
    return (str(f.get("tool", "")), str(f.get("owasp", "")),
            re.sub(r"\s+", " ", str(f.get("title", ""))).strip().lower())


def diff_scans(old: Any, new: Any) -> dict[str, Any]:
    """Compare two scans (export_report_json documents, as dicts or JSON text) so a patch can be
    checked: which findings are FIXED (were there, now gone), which are NEW, which PERSIST, and how
    the endpoint surface changed. Identity ignores evidence ids, so the same weakness matches across
    runs. Reads only; invents nothing."""
    od = _as_json(old) if not isinstance(old, dict) else old
    nd = _as_json(new) if not isinstance(new, dict) else new
    od = od if isinstance(od, dict) else {}
    nd = nd if isinstance(nd, dict) else {}
    old_f = {_finding_key(f): f for f in od.get("findings", []) if isinstance(f, dict)}
    new_f = {_finding_key(f): f for f in nd.get("findings", []) if isinstance(f, dict)}

    fixed = [old_f[k] for k in old_f if k not in new_f]
    appeared = [new_f[k] for k in new_f if k not in old_f]
    persisting = [new_f[k] for k in new_f if k in old_f]

    def _eps(doc: dict[str, Any]) -> set[str]:
        cats = doc.get("categories", {}) or {}
        tr = (cats.get("traffic", {}) or {}).get("data", {}) or {}
        ep = (cats.get("endpoints", {}) or {}).get("data", {}) or {}
        out = set()
        for e in tr.get("endpoints", []) or []:
            out.add(f"{e.get('method', 'GET')} {e.get('path', '')}")
        for p in (ep.get("api_paths", []) or []):
            out.add(f"GET {str(p).split('?')[0]}")
        return out

    old_eps, new_eps = _eps(od), _eps(nd)

    def _by_sev(items: Sequence[dict[str, Any]]) -> dict[str, int]:
        c = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
        for f in items:
            c[f.get("severity", "info")] = c.get(f.get("severity", "info"), 0) + 1
        return c

    return {
        "old_target": od.get("target", ""), "new_target": nd.get("target", ""),
        "fixed": fixed, "new": appeared, "persisting": persisting,
        "endpoints_added": sorted(new_eps - old_eps),
        "endpoints_removed": sorted(old_eps - new_eps),
        "counts": {
            "fixed": len(fixed), "new": len(appeared), "persisting": len(persisting),
            "fixed_by_severity": _by_sev(fixed), "new_by_severity": _by_sev(appeared),
            "endpoints_added": len(new_eps - old_eps), "endpoints_removed": len(old_eps - new_eps),
        },
    }


def render_diff_md(diff: dict[str, Any]) -> str:
    """A short plain-words summary of a scan-to-scan diff for the person reading it."""
    c = diff["counts"]
    lines = [f"# Scan comparison — {diff.get('new_target', '')}", "",
             f"- **Fixed:** {c['fixed']} finding(s) are gone since the earlier scan.",
             f"- **New:** {c['new']} finding(s) appeared.",
             f"- **Still open:** {c['persisting']} finding(s) remain.",
             f"- **Endpoints:** {c['endpoints_added']} added, {c['endpoints_removed']} removed.", ""]
    if diff["new"]:
        lines.append("## New findings")
        for f in sorted(diff["new"], key=lambda x: -severity_rank(x.get("severity", ""))):
            lines.append(f"- [{f.get('severity')}] {f.get('title')}")
        lines.append("")
    if diff["fixed"]:
        lines.append("## Fixed (no longer seen)")
        for f in sorted(diff["fixed"], key=lambda x: -severity_rank(x.get("severity", ""))):
            lines.append(f"- [{f.get('severity')}] {f.get('title')}")
        lines.append("")
    return "\n".join(lines)


def render_report_html(profile: dict[str, Any], report: dict[str, Any] | None = None) -> str:
    """One self-contained HTML page for the whole scan: critical-info categories and every
    finding with its severity and evidence id. No external resources, so it is safe to open."""
    import html as _html
    report = report or {}
    e = _html.escape
    cats = profile.get("categories", {})
    findings = list(report.get("findings", [])) + list(profile.get("security_gaps", []))
    findings.sort(key=lambda f: (-int(f.get("severity_rank", severity_rank(f.get("severity", "")))),
                                 f.get("tool", "")))
    counts = {k: 0 for k in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1

    tiles = "".join(f'<div class="tile"><b>{counts[k]}</b><span class="sub">{k}</span></div>'
                    for k in ("critical", "high", "medium", "low", "info"))
    cat_rows = ""
    for name, node in cats.items():
        cat_rows += f'<tr><td>{e(name)}</td><td class="ev">{e(node.get("evidence_id", ""))}</td></tr>'
    waf = report.get("waf") or {}
    hp = report.get("honeypot") or {}
    legal = cats.get("legal_entity", {}).get("data") or {}
    india = cats.get("india_legal_ids", {}).get("data") or {}
    net = cats.get("network", {}).get("data") or {}

    extra = []
    if waf.get("note"):
        extra.append(f"<p><b>Firewall:</b> {e(waf['note'])}</p>")
    if hp.get("note"):
        extra.append(f"<p><b>Decoy check:</b> {e(hp['note'])}</p>")
    if net.get("subnet"):
        extra.append(f"<p><b>Network:</b> subnet <code>{e(net.get('subnet'))}</code> {e(net.get('organisation', ''))}</p>")
    if legal.get("legal_name"):
        cin = f" — CIN <code>{e(legal['cin'])}</code>" if legal.get("cin") else ""
        extra.append(f"<p><b>Legal entity:</b> {e(legal['legal_name'])}{cin}</p>")
    for g in india.get("gstins", []):
        extra.append(f"<p><b>GSTIN:</b> <code>{e(g['gstin'])}</code> ({e(g['state'])}) — "
                     f"checksum {'valid' if g['checksum_valid'] else 'INVALID'}</p>")

    # --- endpoints & payloads: visible table + one-click downloads (data: URIs, no script) ---
    import base64
    ep_cat = cats.get("endpoints", {}).get("data", {}) or {}
    tr_cat = cats.get("traffic", {}).get("data", {}) or {}
    live_eps = tr_cat.get("endpoints", []) or []
    static_apis = ep_cat.get("api_paths", []) or []
    static_routes = ep_cat.get("routes", []) or []
    forms = ep_cat.get("forms", []) or []

    export = {
        "target": profile.get("target", ""), "built_at": profile.get("built_at", ""),
        "discovered_from_page": {"api_paths": static_apis, "routes": static_routes,
                                 "forms": forms, "js_files": ep_cat.get("js_files", [])},
        "live_traffic": {"endpoints": live_eps, "payloads": tr_cat.get("payloads", [])},
    }
    total_eps = len(live_eps) + len(static_apis) + len(static_routes)
    blob = json.dumps(export, indent=2, ensure_ascii=False)
    b64_json = base64.b64encode(blob.encode("utf-8")).decode("ascii")
    # CSV: one row per endpoint (live first, then page-discovered).
    csv_rows = ["source,method,host,path,query_params,body_fields,status"]
    for ep in live_eps:
        csv_rows.append(",".join('"' + str(x).replace('"', '""') + '"' for x in (
            "live", ep.get("method", ""), ep.get("host", ""), ep.get("path", ""),
            " ".join(ep.get("query_param_names", [])), " ".join(ep.get("body_field_names", [])),
            " ".join(str(s) for s in ep.get("statuses", [])))))
    for u in static_apis:
        csv_rows.append('"page-api","","","' + str(u).replace('"', '""') + '","","",""')
    for u in static_routes:
        csv_rows.append('"page-route","","","' + str(u).replace('"', '""') + '","","",""')
    b64_csv = base64.b64encode(("\n".join(csv_rows)).encode("utf-8")).decode("ascii")
    tgt_slug = re.sub(r"[^a-z0-9.\-]+", "_", profile.get("target", "site").lower())

    # Report-level exports: SARIF (for CI / code scanning) and the whole scan as JSON.
    sarif_b64 = base64.b64encode(render_sarif(profile, report).encode("utf-8")).decode("ascii")
    fulljson_b64 = base64.b64encode(export_report_json(profile, report).encode("utf-8")).decode("ascii")
    report_downloads = (
        f'<p><a class="dl" download="scan-{e(tgt_slug)}.sarif.json" '
        f'href="data:application/json;base64,{sarif_b64}">⬇ Download findings (SARIF)</a> '
        f'<a class="dl alt" download="scan-{e(tgt_slug)}.json" '
        f'href="data:application/json;base64,{fulljson_b64}">Download full report (JSON)</a></p>')

    ep_rows = ""
    for ep in live_eps:
        ep_rows += (f'<tr><td>live</td><td>{e(ep.get("method",""))}</td>'
                    f'<td class="mono">{e(ep.get("host",""))}{e(ep.get("path",""))}</td>'
                    f'<td>{e(", ".join(ep.get("query_param_names", [])) or "—")}</td>'
                    f'<td>{e(", ".join(ep.get("body_field_names", [])) or "—")}</td>'
                    f'<td>{e(" ".join(str(s) for s in ep.get("statuses", [])) or "—")}</td></tr>')
    for u in static_apis[:60]:
        ep_rows += f'<tr><td>page</td><td>—</td><td class="mono">{e(str(u))}</td><td>—</td><td>—</td><td>—</td></tr>'
    btn = (f'<a class="dl" download="endpoints-{e(tgt_slug)}.json" '
           f'href="data:application/json;base64,{b64_json}">⬇ Download all endpoints (JSON)</a> '
           f'<a class="dl alt" download="endpoints-{e(tgt_slug)}.csv" '
           f'href="data:text/csv;base64,{b64_csv}">Download as CSV</a>')
    endpoints_section = (f'<h2>Endpoints &amp; payloads ({total_eps})</h2>'
                         f'<p>{btn}</p>'
                         + (f'<table><tr><th>Source</th><th>Method</th><th>Host / path</th>'
                            f'<th>Query params</th><th>Body fields</th><th>Status</th></tr>{ep_rows}</table>'
                            if ep_rows else '<p>No endpoints captured yet. Run with live traffic capture to populate this.</p>'))

    fcards = ""
    for f in findings:
        sev = f.get("severity", "info")
        fcards += (f'<div class="f s-{sev}"><span class="badge b-{sev}">{e(sev)}</span> '
                   f'<b>{e(f.get("title", ""))}</b>'
                   f'<p>{e(f.get("description", "") or "")}</p>'
                   f'{"<p><b>Where:</b> " + e(f.get("observed", "")) + "</p>" if f.get("observed") else ""}'
                   f'<p><b>Fix:</b> {e(f.get("remediation", "") or "")}</p>'
                   f'<p class="ev">tool {e(f.get("tool", ""))} · evidence {e(f.get("evidence_id", ""))} · '
                   f'{e(f.get("owasp", "") or "-")}</p></div>')

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Web weakness report — {e(profile.get('target', ''))}</title><style>{_REPORT_STYLE}</style></head>
<body><div class="wrap"><header><div class="sub">Spectranox · Web weakness &amp; critical-information report</div>
<h1>{e(profile.get('target', ''))}</h1>
<div class="sub">Built {e(profile.get('built_at', ''))} UTC · {profile.get('category_count', 0)} categories, every one evidence-backed: {profile.get('all_categories_have_evidence')}</div></header>
<div class="tiles">{tiles}</div>
{report_downloads}
{''.join(extra)}
<h2>Information gathered</h2><table><tr><th>Category</th><th>Evidence</th></tr>{cat_rows}</table>
{endpoints_section}
<h2>Findings ({len(findings)})</h2>{fcards or '<p>No findings.</p>'}
<footer>Every finding above is tied to an evidence record in the case ledger (chain-of-custody, SHA-256).
No live testing is implied beyond what the tools actually ran.</footer></div></body></html>"""


# ---------------------------------------------------------------------------
# A light reply fetch, for the command layer (kept injectable for tests)
# ---------------------------------------------------------------------------

def fetch_reply(url: str, *, timeout: float = 20.0, user_agent: str = "SpectranoxWebScan/1.0") -> dict[str, Any]:
    """Make one GET and bring back the reply the readers need (headers, status, body, cookies,
    meta tags). Used only by the command layer; detection logic never calls the network itself.
    Any failure comes back as a plain note, never a raised internal error."""
    import urllib.request
    import urllib.error

    req = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
            raw = resp.read(600000)
            body = raw.decode("utf-8", errors="replace")
            headers = {k: v for k, v in resp.headers.items()}
            status = resp.status
            final_url = resp.geturl()
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(200000).decode("utf-8", errors="replace")
        except Exception:
            pass
        headers = {k: v for k, v in (exc.headers or {}).items()}
        status, final_url = exc.code, url
    except Exception:
        return {"ok": False, "url": url, "note": "The site could not be reached for a reply."}

    metas = {}
    for m in re.finditer(r'<meta[^>]+name=["\']([^"\']+)["\'][^>]+content=["\']([^"\']*)["\']', body, re.I):
        metas[m.group(1).lower()] = m.group(2)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']*)', body, re.I)
    if gen:
        metas["generator"] = gen.group(1)
    title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return {
        "ok": True, "url": url, "final_url": final_url, "status": status,
        "headers": headers, "body": body, "meta": metas,
        "title": (title_m.group(1).strip()[:200] if title_m else ""),
        "cookies": headers.get("Set-Cookie", "").split("\n") if headers.get("Set-Cookie") else [],
    }
