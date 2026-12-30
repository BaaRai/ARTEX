#!/usr/bin/env python3
"""
Spectranox Public-Source OSINT, Forensic Evidence Preservation & Entity-Graph Engine
====================================================================================
Zero-external-dependency (Python 3 stdlib only) OSINT investigation & evidence engine
designed to pair with the Spectranox Redevil Rust browser and local Ollama models.

Scope & Safety Policy (enforced in code):
  - Strictly PUBLIC, UNAUTHENTICATED open-web sources & official public registries:
      * Official public law-enforcement & legal open APIs:
          - FBI Wanted Public API (api.fbi.gov/wanted/v1/list)
          - INTERPOL Public Red Notices API (ws-public.interpol.int/notices/v1/red)
          - CourtListener Public Court Dockets/Opinions (courtlistener.com/api/rest/v4/search/)
      * Official public corporate & transparency registries:
          - GLEIF Global Legal Entity Identifier API (api.gleif.org/api/v1/lei-records)
          - Wikipedia / Wikimedia Public Reference API (en.wikipedia.org)
      * Public technical & archival OSINT:
          - Internet Archive Wayback Machine CDX API (web.archive.org)
          - Certificate Transparency logs (crt.sh)
          - Public RDAP domain & IP registration (rdap.org)
          - Spectranox Redevil live browser capture (/open, /refresh, /snapshot, /osint, /crawl)
  - EXPLICITLY REFUSES & BLOCKS:
      * Darkweb / Tor hidden services (.onion, .i2p) and breach/leak-dump harvesting
      * Bypassing logins, paywalls, access controls, or CAPTCHA / anti-bot challenges
      * Automated private-PII / doxxing / people-search aggregator scraping

Outputs per Case (`<knowledge_dir>/cases/<case_id>/`):
  - case.json               Case metadata & policy declaration
  - artifacts/EVID-xxxx.*   Immutable captured JSON + Markdown evidence artifacts
  - chain-of-custody.jsonl  Tamper-evident SHA-256 hash chain over every artifact
  - graph.json              Deduplicated Maltego-style entity-link graph
  - case-graph.mtgx         Genuine Maltego Graph Archive (opens directly in Maltego)
  - case-graph.html         Interactive dark-theme Entity Graph viewer (opens in Redevil)
  - CASE_REPORT.md          Structured Markdown case dossier citing EVID-xxxx & SHA-256
"""

from __future__ import annotations

import hashlib
import html
import io
import json
import math
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

USER_AGENT = "SpectranoxOSINT/1.0 (+https://spectranox.local; Public-Source-Evidence-Preservation)"

# Hard policy blocklist: never access darkweb hidden services or breach/leak-dump markets
BLOCKED_TLDS = (".onion", ".i2p", ".loki", ".bit")
BLOCKED_HOST_KEYWORDS = (
    "breachforums",
    "raidforums",
    "leakbase",
    "leakcheck",
    "dehashed",
    "snusbase",
    "intelx.io",
    "haveibeenpwned",
    "doxbin",
    "truepeoplesearch",
    "fastpeoplesearch",
    "whitepages",
    "spokeo",
    "beenverified",
    "radaris",
    "intelius",
    "mylife",
)

CAPTCHA_MARKERS = (
    "g-recaptcha",
    "h-captcha",
    "cf-turnstile",
    "challenges.cloudflare.com",
    "verify you are human",
    "checking your browser before accessing",
    "px-captcha",
    "arkoselabs",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(text: str, max_len: int = 56) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "-", (text or "item").strip()).strip("-.")
    return (clean[:max_len] or "item").lower()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_public_osint_url(url: str) -> tuple[bool, str]:
    """Enforce public open-web HTTP(S) policy: reject darkweb, local file, and leak/doxx hosts."""
    raw = (url or "").strip()
    if not raw:
        return False, "Empty URL"
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"Unsupported scheme '{scheme}': only public http:// and https:// URLs are allowed"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Missing hostname in URL"
    if any(host.endswith(tld) for tld in BLOCKED_TLDS):
        return False, f"Blocked by public-source OSINT policy: darkweb/hidden-service host '{host}' is not permitted"
    if any(kw in host for kw in BLOCKED_HOST_KEYWORDS):
        return False, f"Blocked by public-source OSINT policy: breach/leak or private-PII aggregator host '{host}' is not permitted"
    return True, "ok"


def detect_access_gate(status: int, body_snippet: str = "") -> str | None:
    """Detect login walls, rate limits, or CAPTCHAs so we stop cleanly without bypassing."""
    if status == 401:
        return "HTTP 401 Authentication Required (stopped cleanly; credentials/bypass not attempted)"
    if status == 403:
        low = (body_snippet or "").lower()
        if any(m in low for m in CAPTCHA_MARKERS):
            return "HTTP 403 Anti-bot / CAPTCHA gate detected (stopped cleanly; bypass not attempted)"
        return "HTTP 403 Access Restricted / Forbidden (stopped cleanly)"
    if status == 429:
        return "HTTP 429 Rate Limited (stopped cleanly; respectful backoff required)"
    low = (body_snippet or "").lower()
    if any(m in low for m in CAPTCHA_MARKERS):
        return "CAPTCHA / human verification gate detected (stopped cleanly; bypass not attempted)"
    return None


def _http_get_json(url: str, timeout: float = 15.0, headers: dict[str, str] | None = None) -> dict[str, Any]:
    ok, reason = validate_public_osint_url(url)
    if not ok:
        return {"ok": False, "url": url, "blocked": True, "error": reason}
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            raw = resp.read(2_500_000)
            text = raw.decode("utf-8", errors="replace")
            gate = detect_access_gate(status, text[:4000])
            if gate:
                return {"ok": False, "url": url, "status": status, "gated": True, "error": gate}
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = {"raw_text": text[:20000]}
            return {
                "ok": True,
                "url": url,
                "status": status,
                "captured_at": utc_now(),
                "sha256": sha256_bytes(raw),
                "data": data,
            }
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            body = exc.read(4096).decode("utf-8", errors="replace")
        except Exception:
            pass
        gate = detect_access_gate(exc.code, body)
        return {
            "ok": False,
            "url": url,
            "status": exc.code,
            "gated": bool(gate),
            # What the public site itself answered may be said; Python's wording is not.
            "error": gate or f"the site answered with error {exc.code}",
        }
    except Exception as exc:
        # Nothing usable came back: said in plain words, never as "gated" (that is for a site
        # that asks for a sign-in) and never with Python's own error text.
        if isinstance(exc, ValueError):
            why = "the site's answer could not be read"
        elif isinstance(exc, TimeoutError) or isinstance(getattr(exc, "reason", None), TimeoutError):
            why = "no answer in time"
        else:
            why = "no answer (check the internet connection)"
        return {"ok": False, "url": url, "unreachable": True, "error": why}


# =============================================================================
# 1. Official Public-Record & Open-Web OSINT Collectors (Keyless, Public Only)
# =============================================================================


def query_fbi_wanted(query: str, limit: int = 10) -> dict[str, Any]:
    """Query the official public FBI Wanted API (https://api.fbi.gov/wanted/v1/list)."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "source": "fbi_wanted", "error": "Query is empty"}
    url = f"https://api.fbi.gov/wanted/v1/list?title={urllib.parse.quote_plus(q)}&pageSize={min(max(limit, 1), 20)}"
    res = _http_get_json(url, timeout=15.0)
    if not res.get("ok"):
        return {"ok": False, "source": "fbi_wanted", "query": q, "url": url, "error": res.get("error"), "gated": res.get("gated", False)}
    payload = res.get("data") or {}
    raw_items = payload.get("items") or []
    records = []
    for item in raw_items[:limit]:
        records.append({
            "uid": item.get("uid") or "",
            "title": item.get("title") or "",
            "description": (item.get("description") or "")[:500],
            "subjects": item.get("subjects") or [],
            "field_offices": item.get("field_offices") or [],
            "status": item.get("status") or "",
            "publication": item.get("publication") or "",
            "modified": item.get("modified") or "",
            "url": item.get("url") or "",
            "caution": (item.get("caution") or "")[:400],
            "reward_text": item.get("reward_text") or "",
        })
    return {
        "ok": True,
        "source": "fbi_wanted",
        "source_label": "FBI Wanted Public API (official open registry)",
        "query": q,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "total": payload.get("total", len(records)),
        "records": records,
    }


def query_interpol_red_notices(query: str, limit: int = 10) -> dict[str, Any]:
    """Query the official public INTERPOL Red Notices API."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "source": "interpol_red_notice", "error": "Query is empty"}
    parts = [p for p in q.split() if p]
    if len(parts) >= 2:
        params = urllib.parse.urlencode({
            "forename": parts[0],
            "name": parts[-1],
            "resultPerPage": min(max(limit, 1), 20),
        })
    else:
        params = urllib.parse.urlencode({
            "name": q,
            "resultPerPage": min(max(limit, 1), 20),
        })
    url = f"https://ws-public.interpol.int/notices/v1/red?{params}"
    res = _http_get_json(url, timeout=15.0)
    if not res.get("ok"):
        return {"ok": False, "source": "interpol_red_notice", "query": q, "url": url, "error": res.get("error"), "gated": res.get("gated", False)}
    payload = res.get("data") or {}
    notices = ((payload.get("_embedded") or {}).get("notices")) or []
    records = []
    for n in notices[:limit]:
        eid = n.get("entity_id") or ""
        web_url = f"https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices#{eid.replace('/', '-')}" if eid else ""
        records.append({
            "entity_id": eid,
            "name": f"{n.get('forename') or ''} {n.get('name') or ''}".strip(),
            "date_of_birth": n.get("date_of_birth") or "",
            "nationalities": n.get("nationalities") or [],
            "url": web_url,
            "api_self": ((n.get("_links") or {}).get("self") or {}).get("href") or "",
        })
    return {
        "ok": True,
        "source": "interpol_red_notice",
        "source_label": "INTERPOL Public Red Notices API (official open registry)",
        "query": q,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "total": payload.get("total", len(records)),
        "records": records,
    }


def query_courtlistener(query: str, limit: int = 10) -> dict[str, Any]:
    """Query public US court records/opinions via Free Law Project CourtListener API."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "source": "courtlistener", "error": "Query is empty"}
    # Try public search API v4 (fallback v3 if needed)
    qs = urllib.parse.urlencode({"q": q, "type": "o", "page_size": min(max(limit, 1), 20)})
    url = f"https://www.courtlistener.com/api/rest/v4/search/?{qs}"
    res = _http_get_json(url, timeout=15.0)
    if not res.get("ok") and res.get("status") in (401, 403, 404):
        url_v3 = f"https://www.courtlistener.com/api/rest/v3/search/?{qs}"
        res3 = _http_get_json(url_v3, timeout=15.0)
        if res3.get("ok"):
            res = res3
            url = url_v3
    if not res.get("ok"):
        return {
            "ok": False,
            "source": "courtlistener",
            "source_label": "CourtListener Public Court Records (Free Law Project)",
            "query": q,
            "url": url,
            "public_search_url": f"https://www.courtlistener.com/?q={urllib.parse.quote_plus(q)}",
            "error": res.get("error"),
            "gated": res.get("gated", False),
        }
    payload = res.get("data") or {}
    raw_items = payload.get("results") or []
    records = []
    for item in raw_items[:limit]:
        abs_url = item.get("absolute_url") or ""
        if abs_url and abs_url.startswith("/"):
            abs_url = "https://www.courtlistener.com" + abs_url
        records.append({
            "case_name": item.get("caseName") or item.get("case_name") or "",
            "docket_number": item.get("docketNumber") or item.get("docket_number") or "",
            "court": item.get("court") or item.get("court_id") or "",
            "date_filed": item.get("dateFiled") or item.get("date_filed") or "",
            "status": item.get("status") or "",
            "citation": item.get("citation") or [],
            "snippet": re.sub(r"<[^>]+>", "", str(item.get("snippet") or ""))[:400],
            "url": abs_url,
        })
    return {
        "ok": True,
        "source": "courtlistener",
        "source_label": "CourtListener Public Court Records (Free Law Project)",
        "query": q,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "total": payload.get("count", len(records)),
        "records": records,
    }


def query_gleif_entities(query: str, limit: int = 10) -> dict[str, Any]:
    """Query the official GLEIF Global Legal Entity Identifier public corporate registry."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "source": "gleif_lei", "error": "Query is empty"}
    qs = urllib.parse.urlencode({"filter[fulltext]": q, "page[size]": min(max(limit, 1), 20)})
    url = f"https://api.gleif.org/api/v1/lei-records?{qs}"
    res = _http_get_json(url, timeout=15.0, headers={"Accept": "application/vnd.api+json"})
    if not res.get("ok"):
        return {"ok": False, "source": "gleif_lei", "query": q, "url": url, "error": res.get("error"), "gated": res.get("gated", False)}
    payload = res.get("data") or {}
    raw_items = payload.get("data") or []
    records = []
    for item in raw_items[:limit]:
        lei = item.get("id") or ""
        attrs = item.get("attributes") or {}
        ent = attrs.get("entity") or {}
        reg = attrs.get("registration") or {}
        legal_name = (ent.get("legalName") or {}).get("name") or ""
        hq = ent.get("headquartersAddress") or {}
        records.append({
            "lei": lei,
            "legal_name": legal_name,
            "jurisdiction": ent.get("jurisdiction") or "",
            "status": ent.get("status") or "",
            "city": hq.get("city") or "",
            "country": hq.get("country") or "",
            "initial_registration": reg.get("initialRegistrationDate") or "",
            "registration_status": reg.get("status") or "",
            "url": f"https://search.gleif.org/#/record/{lei}" if lei else "",
        })
    return {
        "ok": True,
        "source": "gleif_lei",
        "source_label": "GLEIF Global Legal Entity Identifier Registry (official public API)",
        "query": q,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "total": ((payload.get("meta") or {}).get("pagination") or {}).get("total", len(records)),
        "records": records,
    }


def query_wayback_snapshots(target: str, limit: int = 12) -> dict[str, Any]:
    """Query Internet Archive Wayback Machine CDX public API for historical page evidence."""
    t = (target or "").strip()
    if not t:
        return {"ok": False, "source": "wayback_cdx", "error": "Target domain/URL is empty"}
    qs = urllib.parse.urlencode({
        "url": t,
        "output": "json",
        "limit": min(max(limit, 1), 25),
        "collapse": "timestamp:6",
        "fl": "timestamp,original,mimetype,statuscode,digest",
    })
    url = f"https://web.archive.org/cdx/search/cdx?{qs}"
    res = _http_get_json(url, timeout=18.0)
    if not res.get("ok"):
        return {"ok": False, "source": "wayback_cdx", "query": t, "url": url, "error": res.get("error"), "gated": res.get("gated", False)}
    rows = res.get("data")
    records = []
    if isinstance(rows, list) and len(rows) > 1:
        for row in rows[1 : limit + 1]:
            if isinstance(row, list) and len(row) >= 5:
                ts, orig, mime, code, dig = row[:5]
                records.append({
                    "timestamp": ts,
                    "original_url": orig,
                    "mimetype": mime,
                    "status_code": code,
                    "digest": dig,
                    "archive_url": f"https://web.archive.org/web/{ts}/{orig}",
                })
    return {
        "ok": True,
        "source": "wayback_cdx",
        "source_label": "Internet Archive Wayback Machine CDX (public historical snapshots)",
        "query": t,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "total": len(records),
        "records": records,
    }


def query_crtsh(domain: str, limit: int = 25) -> dict[str, Any]:
    """Query public Certificate Transparency logs via crt.sh for domain/subdomain history."""
    dom = re.sub(r"^https?://", "", (domain or "").strip(), flags=re.I).split("/")[0].split(":")[0].lower()
    if not dom or "." not in dom:
        return {"ok": False, "source": "crtsh", "error": f"Invalid domain: {domain!r}"}
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(dom)}&output=json"
    res = _http_get_json(url, timeout=20.0)
    if not res.get("ok"):
        return {"ok": False, "source": "crtsh", "query": dom, "url": url, "error": res.get("error"), "gated": res.get("gated", False)}
    rows = res.get("data")
    subdomains: set[str] = set()
    issuers: set[str] = set()
    records = []
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            nv = str(row.get("name_value") or "")
            for line in nv.splitlines():
                h = line.strip().lower().lstrip("*.")
                if h and (h == dom or h.endswith("." + dom)):
                    subdomains.add(h)
            iss = str(row.get("issuer_name") or "").strip()
            if iss:
                issuers.add(iss[:120])
            if len(records) < limit:
                records.append({
                    "common_name": row.get("common_name") or "",
                    "name_value": nv[:200],
                    "issuer_name": iss[:160],
                    "not_before": row.get("not_before") or "",
                    "not_after": row.get("not_after") or "",
                    "cert_url": f"https://crt.sh/?id={row.get('id')}" if row.get("id") else "",
                })
    return {
        "ok": True,
        "source": "crtsh",
        "source_label": "crt.sh Certificate Transparency Logs (public)",
        "query": dom,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "subdomains": sorted(subdomains)[:100],
        "issuers": sorted(issuers)[:15],
        "total": len(subdomains),
        "records": records,
    }


def query_rdap(target: str) -> dict[str, Any]:
    """Query public RDAP registration metadata for a domain or IP address."""
    raw = re.sub(r"^https?://", "", (target or "").strip(), flags=re.I).split("/")[0].split(":")[0].lower()
    if not raw:
        return {"ok": False, "source": "rdap", "error": "Empty RDAP target"}
    is_ip = False
    try:
        socket.inet_aton(raw)
        is_ip = True
    except OSError:
        pass
    url = f"https://rdap.org/ip/{urllib.parse.quote(raw)}" if is_ip else f"https://rdap.org/domain/{urllib.parse.quote(raw)}"
    res = _http_get_json(url, timeout=15.0, headers={"Accept": "application/rdap+json, application/json"})
    if not res.get("ok"):
        return {"ok": False, "source": "rdap", "query": raw, "url": url, "error": res.get("error"), "gated": res.get("gated", False)}
    d = res.get("data") or {}
    nameservers = [ns.get("ldhName") for ns in (d.get("nameservers") or []) if isinstance(ns, dict) and ns.get("ldhName")]
    events = {ev.get("eventAction"): ev.get("eventDate") for ev in (d.get("events") or []) if isinstance(ev, dict) and ev.get("eventAction")}
    entities = []
    for ent in (d.get("entities") or [])[:10]:
        if not isinstance(ent, dict):
            continue
        roles = ent.get("roles") or []
        handle = ent.get("handle") or ""
        fn = ""
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    fn = str(prop[3])
                    break
        entities.append({"handle": handle, "name": fn, "roles": roles})
    return {
        "ok": True,
        "source": "rdap",
        "source_label": "Public RDAP Registration Lookup (rdap.org)",
        "query": raw,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "ldh_name": d.get("ldhName") or d.get("name") or raw,
        "status": d.get("status") or [],
        "nameservers": nameservers[:12],
        "events": events,
        "entities": entities,
    }


def query_wikipedia_reference(query: str, limit: int = 6) -> dict[str, Any]:
    """Query Wikipedia public OpenSearch API for public background context & citations."""
    q = (query or "").strip()
    if not q:
        return {"ok": False, "source": "wikipedia", "error": "Query is empty"}
    qs = urllib.parse.urlencode({"action": "opensearch", "search": q, "limit": min(max(limit, 1), 10), "format": "json"})
    url = f"https://en.wikipedia.org/w/api.php?{qs}"
    res = _http_get_json(url, timeout=12.0)
    if not res.get("ok"):
        return {"ok": False, "source": "wikipedia", "query": q, "url": url, "error": res.get("error")}
    arr = res.get("data")
    records = []
    if isinstance(arr, list) and len(arr) >= 4:
        titles, descs, links = arr[1], arr[2], arr[3]
        for t, ds, lk in zip(titles, descs, links):
            records.append({"title": t, "description": ds, "url": lk})
    return {
        "ok": True,
        "source": "wikipedia",
        "source_label": "Wikipedia Public Reference API",
        "query": q,
        "url": url,
        "captured_at": res["captured_at"],
        "response_sha256": res["sha256"],
        "total": len(records),
        "records": records,
    }


def run_public_records_bundle(
    query: str,
    sources: list[str] | None = None,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Run selected public open-data record collectors for a case subject / query."""
    wanted = [s.strip().lower() for s in (sources or ["fbi", "interpol", "courtlistener", "gleif", "wikipedia"])]
    if "all" in wanted:
        wanted = ["fbi", "interpol", "courtlistener", "gleif", "wikipedia"]
    out: list[dict[str, Any]] = []
    dispatch = {
        "fbi": query_fbi_wanted,
        "fbi_wanted": query_fbi_wanted,
        "interpol": query_interpol_red_notices,
        "interpol_red_notice": query_interpol_red_notices,
        "court": query_courtlistener,
        "courts": query_courtlistener,
        "courtlistener": query_courtlistener,
        "gleif": query_gleif_entities,
        "gleif_lei": query_gleif_entities,
        "corporate": query_gleif_entities,
        "wikipedia": query_wikipedia_reference,
        "wiki": query_wikipedia_reference,
    }
    seen_fn = set()
    for key in wanted:
        fn = dispatch.get(key)
        if fn and fn not in seen_fn:
            seen_fn.add(fn)
            out.append(fn(query, limit=limit))
    return out


# =============================================================================
# 2. Maltego-Style Entity-Link Graph (JSON + .mtgx + Interactive HTML)
# =============================================================================

MALTEGO_TYPE_MAP: dict[str, str] = {
    "case": "maltego.Phrase",
    "domain": "maltego.Domain",
    "website": "maltego.Website",
    "subdomain": "maltego.DNSName",
    "ip": "maltego.IPv4Address",
    "asn": "maltego.AS",
    "nameserver": "maltego.NSRecord",
    "mx": "maltego.MXRecord",
    "email": "maltego.EmailAddress",
    "username": "maltego.Alias",
    "profile": "maltego.URL",
    "phone": "maltego.PhoneNumber",
    "organization": "maltego.Company",
    "court_case": "maltego.Document",
    "public_notice": "maltego.Document",
    "archive": "maltego.URL",
    "certificate": "maltego.X509Certificate",
    "technology": "maltego.BuiltWithTechnology",
    "endpoint": "maltego.URL",
}

ENTITY_COLORS: dict[str, str] = {
    "case": "#00ff41",
    "domain": "#38bdf8",
    "website": "#0ea5e9",
    "subdomain": "#67e8f9",
    "ip": "#f59e0b",
    "asn": "#fb923c",
    "nameserver": "#a78bfa",
    "mx": "#c084fc",
    "email": "#f472b6",
    "username": "#fb7185",
    "profile": "#f43f5e",
    "phone": "#facc15",
    "organization": "#34d399",
    "court_case": "#ef4444",
    "public_notice": "#dc2626",
    "archive": "#94a3b8",
    "certificate": "#2dd4bf",
    "technology": "#818cf8",
    "endpoint": "#60a5fa",
}


class OsintEntityGraph:
    """Deduplicated entity-relationship graph with Maltego .mtgx & interactive HTML export."""

    def __init__(self, case_id: str, title: str = ""):
        self.case_id = case_id
        self.title = title or case_id
        self.nodes: dict[str, dict[str, Any]] = {}
        self.edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        self.root_id = self.add_node("case", f"Case: {self.title}", properties={"case_id": case_id})

    @staticmethod
    def _node_key(kind: str, value: str) -> str:
        norm = f"{kind.strip().lower()}::{(value or '').strip().lower()}"
        return "n_" + hashlib.sha1(norm.encode("utf-8")).hexdigest()[:12]

    def add_node(
        self,
        kind: str,
        label: str,
        *,
        url: str = "",
        evidence_id: str = "",
        properties: dict[str, Any] | None = None,
    ) -> str:
        clean_label = (label or "").strip()
        if not clean_label:
            return self.root_id
        nid = self._node_key(kind, clean_label)
        if nid not in self.nodes:
            self.nodes[nid] = {
                "id": nid,
                "kind": kind.lower(),
                "maltego_type": MALTEGO_TYPE_MAP.get(kind.lower(), "maltego.Phrase"),
                "label": clean_label[:180],
                "url": url,
                "evidence_ids": [evidence_id] if evidence_id else [],
                "properties": dict(properties or {}),
            }
        else:
            existing = self.nodes[nid]
            if url and not existing.get("url"):
                existing["url"] = url
            if evidence_id and evidence_id not in existing["evidence_ids"]:
                existing["evidence_ids"].append(evidence_id)
            if properties:
                existing["properties"].update({k: v for k, v in properties.items() if v not in (None, "", [])})
        return nid

    def add_edge(self, src_id: str, dst_id: str, relation: str, evidence_id: str = "") -> None:
        if not src_id or not dst_id or src_id == dst_id:
            return
        key = (src_id, dst_id, relation)
        if key not in self.edges:
            self.edges[key] = {
                "source": src_id,
                "target": dst_id,
                "relation": relation,
                "evidence_ids": [evidence_id] if evidence_id else [],
            }
        elif evidence_id and evidence_id not in self.edges[key]["evidence_ids"]:
            self.edges[key]["evidence_ids"].append(evidence_id)

    def ingest_browser_tab(self, tab: dict[str, Any], evidence_id: str) -> None:
        url = (tab.get("url") or "").strip()
        host = (tab.get("host") or "").strip().lower()
        title = (tab.get("title") or url or host).strip()
        if not host and url:
            host = (urllib.parse.urlparse(url).hostname or "").lower()
        if not host:
            return

        dom_id = self.add_node("domain", host, url=url, evidence_id=evidence_id)
        self.add_edge(self.root_id, dom_id, "investigates", evidence_id)
        if url:
            web_id = self.add_node("website", url, url=url, evidence_id=evidence_id, properties={"title": title[:120]})
            self.add_edge(dom_id, web_id, "hosts_page", evidence_id)
        else:
            web_id = dom_id

        net = tab.get("net_info") or {}
        for ip in (net.get("ips") or [])[:10]:
            ip_id = self.add_node("ip", str(ip), evidence_id=evidence_id)
            self.add_edge(dom_id, ip_id, "resolves_to", evidence_id)
        for asn_obj in (net.get("asn") or [])[:6]:
            if isinstance(asn_obj, dict) and asn_obj.get("asn"):
                asn_lbl = f"AS{str(asn_obj['asn']).lstrip('ASas')} ({asn_obj.get('asn_org') or ''})".strip()
                asn_id = self.add_node("asn", asn_lbl, evidence_id=evidence_id, properties={"country": asn_obj.get("country", "")})
                ip_val = asn_obj.get("ip")
                if ip_val:
                    ip_id = self.add_node("ip", str(ip_val), evidence_id=evidence_id)
                    self.add_edge(ip_id, asn_id, "belongs_to_asn", evidence_id)
                else:
                    self.add_edge(dom_id, asn_id, "belongs_to_asn", evidence_id)
        for ns in (net.get("ns") or [])[:8]:
            ns_id = self.add_node("nameserver", str(ns), evidence_id=evidence_id)
            self.add_edge(dom_id, ns_id, "uses_ns", evidence_id)
        for mx in (net.get("mx") or [])[:8]:
            mx_id = self.add_node("mx", str(mx), evidence_id=evidence_id)
            self.add_edge(dom_id, mx_id, "uses_mx", evidence_id)
        whois = net.get("whois") or {}
        if whois.get("registrar"):
            reg_id = self.add_node("organization", str(whois["registrar"]), evidence_id=evidence_id, properties={"role": "registrar", "created": whois.get("created_at", "")})
            self.add_edge(dom_id, reg_id, "registered_with", evidence_id)
        if whois.get("abuse_email"):
            em_id = self.add_node("email", str(whois["abuse_email"]), evidence_id=evidence_id)
            self.add_edge(dom_id, em_id, "abuse_contact", evidence_id)
        tls = net.get("tls") or {}
        if tls.get("issuer"):
            cert_id = self.add_node("certificate", f"TLS Issuer: {tls['issuer']}", evidence_id=evidence_id, properties={"grade": tls.get("grade", ""), "not_after": tls.get("not_after", "")})
            self.add_edge(dom_id, cert_id, "tls_cert", evidence_id)
        for sub in (net.get("live_subdomains") or [])[:20]:
            sub_id = self.add_node("subdomain", str(sub), url=f"https://{sub}", evidence_id=evidence_id)
            self.add_edge(dom_id, sub_id, "has_subdomain", evidence_id)

        tech = tab.get("tech_profile") or {}
        for t in (tech.get("technologies") or [])[:15]:
            if isinstance(t, dict) and t.get("name"):
                t_id = self.add_node("technology", str(t["name"]), evidence_id=evidence_id, properties={"category": t.get("category", ""), "version": t.get("version", "")})
                self.add_edge(web_id, t_id, "uses_tech", evidence_id)
        for ep in (tech.get("discovered_endpoints") or [])[:15]:
            if isinstance(ep, dict) and ep.get("url"):
                ep_id = self.add_node("endpoint", str(ep["url"]), url=str(ep["url"]), evidence_id=evidence_id)
                self.add_edge(web_id, ep_id, "exposes_endpoint", evidence_id)

        # Extract public email addresses visible on page text (for investigator visibility)
        pc = tab.get("page_content") or {}
        vis = str(pc.get("visible_text") or "")
        for em in sorted(set(re.findall(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b", vis)))[:10]:
            em_id = self.add_node("email", em.lower(), evidence_id=evidence_id)
            self.add_edge(web_id, em_id, "mentions_email", evidence_id)

    def ingest_public_record(self, rec_bundle: dict[str, Any], evidence_id: str) -> None:
        src = rec_bundle.get("source") or "public_record"
        q = str(rec_bundle.get("query") or "")
        if not rec_bundle.get("ok"):
            return

        if src == "fbi_wanted":
            for r in (rec_bundle.get("records") or [])[:12]:
                lbl = f"FBI Wanted: {r.get('title') or r.get('uid')}"
                nid = self.add_node("public_notice", lbl, url=r.get("url") or "", evidence_id=evidence_id, properties={"subjects": r.get("subjects"), "field_offices": r.get("field_offices"), "publication": r.get("publication")})
                self.add_edge(self.root_id, nid, "fbi_wanted_match", evidence_id)

        elif src == "interpol_red_notice":
            for r in (rec_bundle.get("records") or [])[:12]:
                lbl = f"INTERPOL Red Notice: {r.get('name') or r.get('entity_id')}"
                nid = self.add_node("public_notice", lbl, url=r.get("url") or "", evidence_id=evidence_id, properties={"entity_id": r.get("entity_id"), "nationalities": r.get("nationalities")})
                self.add_edge(self.root_id, nid, "interpol_notice_match", evidence_id)

        elif src == "courtlistener":
            for r in (rec_bundle.get("records") or [])[:12]:
                lbl = f"Court Case: {r.get('case_name') or r.get('docket_number') or 'Record'}"
                nid = self.add_node("court_case", lbl, url=r.get("url") or "", evidence_id=evidence_id, properties={"court": r.get("court"), "docket_number": r.get("docket_number"), "date_filed": r.get("date_filed")})
                self.add_edge(self.root_id, nid, "court_record_match", evidence_id)

        elif src == "gleif_lei":
            for r in (rec_bundle.get("records") or [])[:12]:
                lbl = f"{r.get('legal_name') or r.get('lei')} [LEI:{r.get('lei')}]"
                nid = self.add_node("organization", lbl, url=r.get("url") or "", evidence_id=evidence_id, properties={"jurisdiction": r.get("jurisdiction"), "status": r.get("status"), "country": r.get("country")})
                self.add_edge(self.root_id, nid, "corporate_registry_match", evidence_id)

        elif src == "wayback_cdx":
            dom_id = self.add_node("domain", re.sub(r"^https?://", "", q, flags=re.I).split("/")[0], evidence_id=evidence_id)
            self.add_edge(self.root_id, dom_id, "investigates", evidence_id)
            for r in (rec_bundle.get("records") or [])[:10]:
                arc_id = self.add_node("archive", f"Wayback {r.get('timestamp')}: {r.get('original_url')}", url=r.get("archive_url") or "", evidence_id=evidence_id, properties={"status": r.get("status_code"), "digest": r.get("digest")})
                self.add_edge(dom_id, arc_id, "archived_snapshot", evidence_id)

        elif src == "crtsh":
            dom_id = self.add_node("domain", q, evidence_id=evidence_id)
            self.add_edge(self.root_id, dom_id, "investigates", evidence_id)
            for sub in (rec_bundle.get("subdomains") or [])[:25]:
                sub_id = self.add_node("subdomain", sub, url=f"https://{sub}", evidence_id=evidence_id)
                self.add_edge(dom_id, sub_id, "ct_log_subdomain", evidence_id)

        elif src == "rdap":
            dom_id = self.add_node("domain", rec_bundle.get("ldh_name") or q, url=rec_bundle.get("url") or "", evidence_id=evidence_id)
            self.add_edge(self.root_id, dom_id, "investigates", evidence_id)
            for ns in (rec_bundle.get("nameservers") or [])[:8]:
                ns_id = self.add_node("nameserver", ns, evidence_id=evidence_id)
                self.add_edge(dom_id, ns_id, "rdap_ns", evidence_id)
            for ent in (rec_bundle.get("entities") or [])[:6]:
                if ent.get("name"):
                    org_id = self.add_node("organization", ent["name"], evidence_id=evidence_id, properties={"roles": ent.get("roles")})
                    self.add_edge(dom_id, org_id, "rdap_entity", evidence_id)

        elif src == "wikipedia":
            for r in (rec_bundle.get("records") or [])[:6]:
                nid = self.add_node("archive", f"Reference: {r.get('title')}", url=r.get("url") or "", evidence_id=evidence_id, properties={"description": r.get("description")})
                self.add_edge(self.root_id, nid, "public_reference", evidence_id)

    def ingest_browser_osint_subject(self, kind: str, subject: str, evidence_id: str) -> None:
        k = kind.lower()
        node_kind = k if k in ("email", "username", "phone") else "username"
        nid = self.add_node(node_kind, subject, evidence_id=evidence_id, properties={"browser_enriched": True})
        self.add_edge(self.root_id, nid, f"osint_{node_kind}", evidence_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "title": self.title,
            "generated_at": utc_now(),
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "nodes": list(self.nodes.values()),
            "edges": list(self.edges.values()),
        }

    def export_mtgx(self, dest_path: Path) -> Path:
        """Write a Maltego-compatible .mtgx Graph Archive (ZIP containing Graphs/Graph1.graphml)."""
        node_list = list(self.nodes.values())
        # Compute simple radial layout so Maltego renders cleanly on open
        positions: dict[str, tuple[float, float]] = {}
        non_root = [n for n in node_list if n["id"] != self.root_id]
        positions[self.root_id] = (0.0, 0.0)
        radius = max(260.0, len(non_root) * 18.0)
        for idx, n in enumerate(non_root):
            ang = (2.0 * math.pi * idx) / max(1, len(non_root))
            positions[n["id"]] = (round(radius * math.cos(ang), 1), round(radius * math.sin(ang), 1))

        xml_lines = [
            '<?xml version="1.0" encoding="UTF-8" standalone="no"?>',
            '<graphml xmlns="http://graphml.graphdrawing.org/xmlns" '
            'xmlns:mtg="http://maltego.paterva.com/xml/mtgx" '
            'xmlns:y="http://www.yworks.com/xml/graphml">',
            '  <key for="node" id="d0" attr.name="MaltegoEntity" attr.type="string"/>',
            '  <key for="node" id="d1" yfiles.type="nodegraphics"/>',
            '  <key for="edge" id="d2" attr.name="MaltegoLink" attr.type="string"/>',
            '  <key for="edge" id="d3" yfiles.type="edgegraphics"/>',
            '  <graph edgedefault="directed" id="G">',
        ]
        for n in node_list:
            nid = xml_escape(n["id"])
            mtype = xml_escape(n["maltego_type"])
            val = xml_escape(n["label"])
            x, y = positions.get(n["id"], (0.0, 0.0))
            ev_str = xml_escape(", ".join(n.get("evidence_ids") or []))
            url_str = xml_escape(n.get("url") or "")
            props_xml = [
                f'<mtg:Property displayName="Value" hidden="false" name="value" nullable="true" readonly="false" type="string"><mtg:Value>{val}</mtg:Value></mtg:Property>',
            ]
            if url_str:
                props_xml.append(
                    f'<mtg:Property displayName="URL" hidden="false" name="url" nullable="true" readonly="false" type="url"><mtg:Value>{url_str}</mtg:Value></mtg:Property>'
                )
            if ev_str:
                props_xml.append(
                    f'<mtg:Property displayName="Evidence IDs" hidden="false" name="spectranox.evidence_ids" nullable="true" readonly="false" type="string"><mtg:Value>{ev_str}</mtg:Value></mtg:Property>'
                )
            xml_lines.append(f'    <node id="{nid}">')
            xml_lines.append('      <data key="d0">')
            xml_lines.append(f'        <mtg:MaltegoEntity id="{nid}" type="{mtype}">')
            xml_lines.append("          <mtg:Properties>" + "".join(props_xml) + "</mtg:Properties>")
            xml_lines.append("        </mtg:MaltegoEntity>")
            xml_lines.append("      </data>")
            xml_lines.append('      <data key="d1">')
            xml_lines.append(f'        <y:ShapeNode><y:Geometry height="48.0" width="48.0" x="{x}" y="{y}"/><y:NodeLabel>{val}</y:NodeLabel></y:ShapeNode>')
            xml_lines.append("      </data>")
            xml_lines.append("    </node>")

        for idx, e in enumerate(self.edges.values(), 1):
            eid = f"e{idx}"
            src = xml_escape(e["source"])
            dst = xml_escape(e["target"])
            rel = xml_escape(e["relation"])
            xml_lines.append(f'    <edge id="{eid}" source="{src}" target="{dst}">')
            xml_lines.append('      <data key="d2">')
            xml_lines.append(f'        <mtg:MaltegoLink id="{eid}" type="maltego.link.manual-link">')
            xml_lines.append(f'          <mtg:Properties><mtg:Property displayName="Label" name="maltego.link.manual.type" type="string"><mtg:Value>{rel}</mtg:Value></mtg:Property></mtg:Properties>')
            xml_lines.append("        </mtg:MaltegoLink>")
            xml_lines.append("      </data>")
            xml_lines.append('      <data key="d3"><y:PolyLineEdge><y:EdgeLabel>' + rel + "</y:EdgeLabel></y:PolyLineEdge></data>")
            xml_lines.append("    </edge>")

        xml_lines.append("  </graph>")
        xml_lines.append("</graphml>")
        graphml_bytes = ("\n".join(xml_lines) + "\n").encode("utf-8")

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("version.properties", "maltego.client.version=4.13.0\nmaltego.graph.version=1.2\ngenerator=SpectranoxOSINT\n")
            zf.writestr("Graphs/Graph1.graphml", graphml_bytes)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_bytes(buf.getvalue())
        return dest_path

    def export_interactive_html(self, dest_path: Path) -> Path:
        """Write a self-contained dark-theme interactive Maltego-style HTML Entity Graph."""
        gdata = json.dumps(self.to_dict(), ensure_ascii=False)
        colors_json = json.dumps(ENTITY_COLORS)
        title_esc = html.escape(f"Spectranox OSINT Evidence Graph — {self.title}")
        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>{title_esc}</title>
<style>
  :root {{ --bg:#05080b; --panel:#0b1118; --border:#1b2a38; --fg:#d9f99d; --accent:#00ff41; --muted:#7f93a8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:#e2e8f0; font-family:ui-monospace,Consolas,monospace; display:flex; height:100vh; overflow:hidden; }}
  #sidebar {{ width:340px; background:var(--panel); border-right:1px solid var(--border); padding:14px; display:flex; flex-direction:column; gap:10px; overflow:auto; }}
  h1 {{ margin:0; font-size:15px; color:var(--accent); letter-spacing:0.5px; }}
  .meta {{ font-size:12px; color:var(--muted); }}
  input {{ width:100%; background:#070c12; color:#e2e8f0; border:1px solid var(--border); padding:7px 9px; border-radius:4px; font-family:inherit; }}
  .chips {{ display:flex; flex-wrap:wrap; gap:5px; }}
  .chip {{ font-size:11px; padding:3px 7px; border-radius:12px; border:1px solid var(--border); cursor:pointer; background:#0f1722; }}
  .chip.off {{ opacity:0.35; }}
  #details {{ background:#070c12; border:1px solid var(--border); border-radius:6px; padding:10px; font-size:12px; line-height:1.5; white-space:pre-wrap; word-break:break-word; }}
  #details a {{ color:#38bdf8; }}
  #stage {{ flex:1; position:relative; }}
  canvas {{ width:100%; height:100%; display:block; cursor:grab; }}
  canvas:active {{ cursor:grabbing; }}
</style>
</head>
<body>
<div id="sidebar">
  <h1>SPECTRANOX OSINT GRAPH</h1>
  <div class="meta" id="summary"></div>
  <input id="search" placeholder="Filter entities (domain, case, notice, IP...)"/>
  <div class="chips" id="chips"></div>
  <div id="details">Click any entity node to inspect its Maltego type, URL, properties, and SHA-256 evidence IDs. Drag nodes to rearrange; scroll to zoom.</div>
</div>
<div id="stage"><canvas id="c"></canvas></div>
<script>
const GRAPH = {gdata};
const COLORS = {colors_json};
const canvas = document.getElementById('c');
const ctx = canvas.getContext('2d');
const summaryEl = document.getElementById('summary');
const detailsEl = document.getElementById('details');
const searchEl = document.getElementById('search');
const chipsEl = document.getElementById('chips');

summaryEl.textContent = `${{GRAPH.title}} • ${{GRAPH.node_count}} entities • ${{GRAPH.edge_count}} links • Public-Source Evidence`;

const hiddenKinds = new Set();
const kinds = [...new Set(GRAPH.nodes.map(n => n.kind))].sort();
kinds.forEach(k => {{
  const el = document.createElement('span');
  el.className = 'chip';
  el.textContent = k;
  el.style.borderColor = COLORS[k] || '#64748b';
  el.style.color = COLORS[k] || '#cbd5e1';
  el.onclick = () => {{
    if (hiddenKinds.has(k)) hiddenKinds.delete(k); else hiddenKinds.add(k);
    el.classList.toggle('off', hiddenKinds.has(k));
    draw();
  }};
  chipsEl.appendChild(el);
}});

let W = 1200, H = 800, panX = 0, panY = 0, zoom = 1.0;
const nodes = GRAPH.nodes.map((n, i) => {{
  const isRoot = n.kind === 'case';
  const angle = (2 * Math.PI * i) / Math.max(1, GRAPH.nodes.length);
  const r = isRoot ? 0 : 180 + (i % 3) * 95;
  return {{ ...n, x: r * Math.cos(angle), y: r * Math.sin(angle), vx: 0, vy: 0 }};
}});
const nodeById = Object.fromEntries(nodes.map(n => [n.id, n]));
const edges = GRAPH.edges.map(e => ({{ ...e, s: nodeById[e.source], t: nodeById[e.target] }})).filter(e => e.s && e.t);

// Brief force-directed relaxation for clean layout
for (let iter = 0; iter < 120; iter++) {{
  for (let i = 0; i < nodes.length; i++) {{
    for (let j = i + 1; j < nodes.length; j++) {{
      const a = nodes[i], b = nodes[j];
      let dx = b.x - a.x, dy = b.y - a.y;
      let d2 = dx * dx + dy * dy + 0.01;
      let f = 2200 / d2;
      let fx = (dx / Math.sqrt(d2)) * f, fy = (dy / Math.sqrt(d2)) * f;
      if (a.kind !== 'case') {{ a.vx -= fx; a.vy -= fy; }}
      if (b.kind !== 'case') {{ b.vx += fx; b.vy += fy; }}
    }}
  }}
  for (const e of edges) {{
    const dx = e.t.x - e.s.x, dy = e.t.y - e.s.y;
    const d = Math.sqrt(dx * dx + dy * dy) || 1;
    const f = (d - 160) * 0.02;
    const fx = (dx / d) * f, fy = (dy / d) * f;
    if (e.s.kind !== 'case') {{ e.s.vx += fx; e.s.vy += fy; }}
    if (e.t.kind !== 'case') {{ e.t.vx -= fx; e.t.vy -= fy; }}
  }}
  for (const n of nodes) {{
    if (n.kind === 'case') {{ n.x = 0; n.y = 0; continue; }}
    n.x += n.vx * 0.3; n.y += n.vy * 0.3;
    n.vx *= 0.6; n.vy *= 0.6;
  }}
}}

function resize() {{
  W = canvas.parentElement.clientWidth; H = canvas.parentElement.clientHeight;
  canvas.width = W; canvas.height = H;
  draw();
}}
window.addEventListener('resize', resize);

function toScreen(x, y) {{ return [W / 2 + panX + x * zoom, H / 2 + panY + y * zoom]; }}
function toWorld(sx, sy) {{ return [(sx - W / 2 - panX) / zoom, (sy - H / 2 - panY) / zoom]; }}

let selected = null, dragging = null, panning = false, lastX = 0, lastY = 0;
function visible(n) {{
  if (hiddenKinds.has(n.kind)) return false;
  const q = searchEl.value.trim().toLowerCase();
  return !q || n.label.toLowerCase().includes(q) || n.kind.includes(q) || (n.url || '').toLowerCase().includes(q);
}}

function draw() {{
  ctx.clearRect(0, 0, W, H);
  ctx.font = '11px ui-monospace, Consolas, monospace';
  for (const e of edges) {{
    if (!visible(e.s) || !visible(e.t)) continue;
    const [x1, y1] = toScreen(e.s.x, e.s.y);
    const [x2, y2] = toScreen(e.t.x, e.t.y);
    ctx.strokeStyle = 'rgba(100,116,139,0.45)';
    ctx.lineWidth = 1.2;
    ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    ctx.fillStyle = 'rgba(148,163,184,0.7)';
    ctx.fillText(e.relation, (x1 + x2) / 2 + 4, (y1 + y2) / 2 - 3);
  }}
  for (const n of nodes) {{
    if (!visible(n)) continue;
    const [sx, sy] = toScreen(n.x, n.y);
    const r = n.kind === 'case' ? 16 : 10;
    const col = COLORS[n.kind] || '#38bdf8';
    ctx.beginPath(); ctx.arc(sx, sy, r, 0, Math.PI * 2);
    ctx.fillStyle = col; ctx.fill();
    if (selected && selected.id === n.id) {{ ctx.strokeStyle = '#ffffff'; ctx.lineWidth = 2.5; ctx.stroke(); }}
    ctx.fillStyle = '#e2e8f0';
    const lbl = n.label.length > 44 ? n.label.slice(0, 42) + '…' : n.label;
    ctx.fillText(lbl, sx + r + 5, sy + 4);
  }}
}}

function showDetails(n) {{
  selected = n;
  const props = JSON.stringify(n.properties || {{}}, null, 2);
  const urlHtml = n.url ? `\\nURL: <a href="${{n.url}}" target="_blank" rel="noopener">${{n.url}}</a>` : '';
  detailsEl.innerHTML =
    `<b>${{n.label}}</b>\\nType: ${{n.kind}} (${{n.maltego_type}})\\nEvidence IDs: ${{(n.evidence_ids || []).join(', ') || 'none'}}${{urlHtml}}\\n\\nProperties:\\n${{props}}`;
  draw();
}}

canvas.addEventListener('mousedown', ev => {{
  const rect = canvas.getBoundingClientRect();
  const [wx, wy] = toWorld(ev.clientX - rect.left, ev.clientY - rect.top);
  const hit = nodes.find(n => visible(n) && Math.hypot(n.x - wx, n.y - wy) < (n.kind === 'case' ? 20 : 14) / zoom);
  if (hit) {{ dragging = hit; showDetails(hit); }}
  else {{ panning = true; }}
  lastX = ev.clientX; lastY = ev.clientY;
}});
window.addEventListener('mousemove', ev => {{
  if (dragging) {{
    const rect = canvas.getBoundingClientRect();
    const [wx, wy] = toWorld(ev.clientX - rect.left, ev.clientY - rect.top);
    dragging.x = wx; dragging.y = wy; draw();
  }} else if (panning) {{
    panX += ev.clientX - lastX; panY += ev.clientY - lastY;
    lastX = ev.clientX; lastY = ev.clientY; draw();
  }}
}});
window.addEventListener('mouseup', () => {{ dragging = null; panning = false; }});
canvas.addEventListener('wheel', ev => {{
  ev.preventDefault();
  zoom = Math.max(0.25, Math.min(3.5, zoom * (ev.deltaY < 0 ? 1.12 : 0.89)));
  draw();
}}, {{ passive: false }});
searchEl.addEventListener('input', draw);
resize();
</script>
</body>
</html>
"""
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        dest_path.write_text(page, encoding="utf-8", newline="\n")
        return dest_path


# =============================================================================
# 3. Forensic Chain-of-Custody Case Store
# =============================================================================


class OsintCaseStore:
    """Tamper-evident SHA-256 chain-of-custody evidence vault for public-source OSINT cases."""

    GENESIS_HASH = "0" * 64

    def __init__(self, knowledge_dir: Path, case_id: str, title: str = "", investigator: str = "local-analyst"):
        self.knowledge_dir = Path(knowledge_dir)
        self.case_id = slugify(case_id, max_len=48)
        self.case_dir = self.knowledge_dir / "cases" / self.case_id
        self.artifacts_dir = self.case_dir / "artifacts"
        self.manifest_path = self.case_dir / "chain-of-custody.jsonl"
        self.meta_path = self.case_dir / "case.json"
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        if self.meta_path.exists():
            self.meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
        else:
            self.meta = {
                "case_id": self.case_id,
                "title": title or case_id,
                "investigator": investigator,
                "created_at_utc": utc_now(),
                "policy": "PUBLIC_OPEN_WEB_ONLY (no darkweb/breach scraping, no auth/CAPTCHA bypass)",
                "subjects": [],
            }
            self._save_meta()

        self.graph = OsintEntityGraph(self.case_id, self.meta.get("title") or self.case_id)

    def _save_meta(self) -> None:
        self.meta_path.write_text(json.dumps(self.meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")

    def add_subject(self, subject: str) -> None:
        s = (subject or "").strip()
        if s and s not in self.meta.setdefault("subjects", []):
            self.meta["subjects"].append(s)
            self._save_meta()

    def _read_manifest_entries(self) -> list[dict[str, Any]]:
        if not self.manifest_path.exists():
            return []
        entries = []
        for line in self.manifest_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                entries.append(json.loads(line))
        return entries

    def record_evidence(
        self,
        source_type: str,
        source_url: str,
        payload: Any,
        *,
        summary: str = "",
        markdown_body: str = "",
    ) -> dict[str, Any]:
        """Persist an immutable JSON (+ optional Markdown) artifact and append to SHA-256 hash chain."""
        entries = self._read_manifest_entries()
        seq = len(entries) + 1
        ev_id = f"EVID-{seq:04d}"
        prev_hash = entries[-1]["chain_hash"] if entries else self.GENESIS_HASH
        captured_at = utc_now()

        slug = slugify(f"{source_type}-{urllib.parse.urlparse(source_url).hostname or summary or 'record'}", max_len=48)
        json_rel = f"artifacts/{ev_id}-{slug}.json"
        json_path = self.case_dir / json_rel
        json_bytes = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        json_path.write_bytes(json_bytes)
        file_sha = sha256_bytes(json_bytes)

        md_rel = ""
        md_sha = ""
        if markdown_body:
            md_rel = f"artifacts/{ev_id}-{slug}.md"
            md_path = self.case_dir / md_rel
            md_bytes = markdown_body.encode("utf-8")
            md_path.write_bytes(md_bytes)
            md_sha = sha256_bytes(md_bytes)

        core_entry = {
            "evidence_id": ev_id,
            "captured_at_utc": captured_at,
            "source_type": source_type,
            "source_url": source_url,
            "summary": summary[:300],
            "json_file": json_rel,
            "json_sha256": file_sha,
            "markdown_file": md_rel,
            "markdown_sha256": md_sha,
            "prev_chain_hash": prev_hash,
        }
        canonical = json.dumps(core_entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        core_entry["chain_hash"] = sha256_bytes(canonical)

        with self.manifest_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(core_entry, ensure_ascii=False) + "\n")
        return core_entry

    def verify_chain(self) -> dict[str, Any]:
        """Cryptographically verify every artifact's SHA-256 digest and the entire chain-of-custody ledger."""
        entries = self._read_manifest_entries()
        expected_prev = self.GENESIS_HASH
        issues: list[str] = []
        for idx, entry in enumerate(entries, 1):
            ev_id = entry.get("evidence_id", f"line-{idx}")
            if entry.get("prev_chain_hash") != expected_prev:
                issues.append(f"{ev_id}: prev_chain_hash mismatch")
            core = {k: v for k, v in entry.items() if k != "chain_hash"}
            recomputed = sha256_bytes(json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            if recomputed != entry.get("chain_hash"):
                issues.append(f"{ev_id}: chain_hash mismatch (manifest entry modified)")
            jp = self.case_dir / str(entry.get("json_file") or "")
            if not jp.is_file():
                issues.append(f"{ev_id}: missing artifact {entry.get('json_file')}")
            elif sha256_bytes(jp.read_bytes()) != entry.get("json_sha256"):
                issues.append(f"{ev_id}: SHA-256 mismatch on {entry.get('json_file')}")
            if entry.get("markdown_file"):
                mp = self.case_dir / str(entry["markdown_file"])
                if not mp.is_file():
                    issues.append(f"{ev_id}: missing markdown artifact {entry['markdown_file']}")
                elif sha256_bytes(mp.read_bytes()) != entry.get("markdown_sha256"):
                    issues.append(f"{ev_id}: SHA-256 mismatch on {entry['markdown_file']}")
            expected_prev = entry.get("chain_hash") or ""
        return {
            "ok": len(issues) == 0,
            "case_id": self.case_id,
            "evidence_count": len(entries),
            "head_chain_hash": expected_prev,
            "issues": issues,
        }

    def export_all(self) -> dict[str, Path]:
        """Export graph.json, case-graph.mtgx, case-graph.html, and CASE_REPORT.md."""
        graph_json = self.case_dir / "graph.json"
        graph_json.write_text(json.dumps(self.graph.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        mtgx_path = self.graph.export_mtgx(self.case_dir / "case-graph.mtgx")
        html_path = self.graph.export_interactive_html(self.case_dir / "case-graph.html")
        report_path = self.write_case_report()
        return {
            "graph_json": graph_json,
            "mtgx": mtgx_path,
            "html_graph": html_path,
            "report": report_path,
            "manifest": self.manifest_path,
        }

    def write_case_report(self) -> Path:
        entries = self._read_manifest_entries()
        ver = self.verify_chain()
        lines = [
            f"# Spectranox OSINT Evidence Case Report: {self.meta.get('title')}",
            "",
            f"- **Case ID**: `{self.case_id}`",
            f"- **Created (UTC)**: `{self.meta.get('created_at_utc')}`",
            f"- **Policy**: `{self.meta.get('policy')}`",
            f"- **Subjects**: {', '.join(self.meta.get('subjects') or []) or '(none)'}",
            f"- **Chain-of-Custody Verification**: `{'VALID' if ver['ok'] else 'FAILED'}` ({ver['evidence_count']} artifact(s), head hash `{ver['head_chain_hash'][:16]}...`)",
            f"- **Entity Graph**: {len(self.graph.nodes)} entities, {len(self.graph.edges)} links (`case-graph.mtgx`, `case-graph.html`, `graph.json`)",
            "",
            "## Chain-of-Custody Evidence Ledger",
            "",
            "| Evidence ID | Captured (UTC) | Source Type | Source URL | SHA-256 (first 16) | Summary |",
            "|---|---|---|---|---|---|",
        ]
        for e in entries:
            lines.append(
                f"| `{e['evidence_id']}` | `{e['captured_at_utc']}` | `{e['source_type']}` | "
                f"{e.get('source_url') or '-'} | `{str(e.get('json_sha256', ''))[:16]}` | "
                f"{str(e.get('summary') or '').replace('|', '/')} |"
            )

        lines.extend(["", "## Extracted Entity Summary (by Type)", ""])
        by_kind: dict[str, list[dict[str, Any]]] = {}
        for n in self.graph.nodes.values():
            by_kind.setdefault(n["kind"], []).append(n)
        for kind in sorted(by_kind):
            items = by_kind[kind]
            lines.append(f"### {kind} ({len(items)})")
            for it in items[:25]:
                evs = ", ".join(it.get("evidence_ids") or [])
                u = f" — {it['url']}" if it.get("url") else ""
                lines.append(f"- **{it['label']}**{u} `[{evs}]`")
            lines.append("")

        report_path = self.case_dir / "CASE_REPORT.md"
        report_path.write_text("\n".join(lines).strip() + "\n", encoding="utf-8", newline="\n")
        return report_path
