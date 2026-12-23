#!/usr/bin/env python3
"""osv-intel: task-scoped stdio MCP giving workers current vulnerability
intelligence for the ARTEX engagement loop.

Three tools:
  osv_query   package+version -> known vulnerabilities (OSV API)
  osv_cve     CVE id -> OSV records with advisories and PoC references
  poc_search  GitHub repository search for public proof-of-concept code

Stdlib only. Traffic goes through the task egress proxy inherited from the
container environment (urllib honours http_proxy/https_proxy). Responses are
capped so a large advisory payload can never trip the oversized-response reset.
"""
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

NAME = "osv-intel"
UA = {"User-Agent": "artex-engagement/1.0", "Accept": "application/json"}
MAX_TEXT = 8000


def _http(url, body=None, timeout=45):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def _cap(s, n=MAX_TEXT):
    return s if len(s) <= n else s[:n] + "\n[truncated at %d chars]" % n


def _poc_links(v, limit=4):
    out = []
    for ref in v.get("references", []):
        u = ref.get("url", "")
        low = u.lower()
        if any(k in low for k in ("github.com", "poc", "exploit", "packetstorm")):
            out.append(u)
        if len(out) >= limit:
            break
    return out


def _brief(v):
    sev = ""
    for s in v.get("severity", []):
        if s.get("score"):
            sev = "%s %s" % (s.get("type", ""), s.get("score"))
            break
    fixed = []
    for aff in v.get("affected", [])[:3]:
        for r in aff.get("ranges", [])[:1]:
            ev = r.get("events", [])
            f = [e.get("fixed") for e in ev if e.get("fixed")]
            if f:
                fixed.append(f[0])
    return {
        "id": v.get("id"),
        "aliases": v.get("aliases", [])[:6],
        "summary": (v.get("summary") or "")[:200],
        "severity": sev,
        "fixed_in": fixed[:3],
        "poc_or_advisory_links": _poc_links(v),
    }


def osv_query(args):
    body = {
        "package": {
            "name": args["package"],
            "ecosystem": args.get("ecosystem", "PyPI"),
        },
        "version": args.get("version", ""),
    }
    try:
        d = _http("https://api.osv.dev/v1/query", body)
    except urllib.error.HTTPError as e:
        return "OSV query failed: HTTP %d" % e.code, True
    vulns = [_brief(v) for v in d.get("vulns", [])[:12]]
    return json.dumps({"count": len(vulns), "vulns": vulns}, indent=1), False


def osv_cve(args):
    url = "https://api.osv.dev/v1/vulns/" + urllib.parse.quote(args["cve_id"])
    try:
        v = _http(url)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return "no OSV record for %s" % args["cve_id"], False
        return "OSV lookup failed: HTTP %d" % e.code, True
    return json.dumps({"count": 1, "vulns": [_brief(v)]}, indent=1), False


def poc_search(args):
    q = args["query"]
    url = "https://api.github.com/search/repositories?q=%s&per_page=5" % urllib.parse.quote(q)
    try:
        d = _http(url)
    except urllib.error.HTTPError as e:
        if e.code == 403:
            return ("GitHub search rate-limited (anonymous quota). Retry later or "
                    "narrow the query.", True)
        return "GitHub search failed: HTTP %d" % e.code, True
    items = [
        {
            "repo": i.get("full_name"),
            "stars": i.get("stargazers_count"),
            "url": i.get("html_url"),
            "description": (i.get("description") or "")[:160],
        }
        for i in d.get("items", [])
    ]
    return json.dumps({"total": d.get("total_count"), "repos": items}, indent=1), False


TOOLS = {
    "osv_query": (
        "Known vulnerabilities for a named package version via OSV. Ecosystems: "
        "npm, PyPI, Go, Maven, RubyGems, Packagist (PHP), Hex, crates.io. Returns "
        "ids, CVE aliases, fixed versions and PoC/advisory links.",
        {
            "type": "object",
            "properties": {
                "ecosystem": {"type": "string", "description": "npm|PyPI|Go|Maven|RubyGems|Packagist|Hex|crates.io"},
                "package": {"type": "string"},
                "version": {"type": "string"},
            },
            "required": ["ecosystem", "package", "version"],
        },
        osv_query,
    ),
    "osv_cve": (
        "OSV records for a CVE id: advisories per ecosystem plus PoC and exploit "
        "reference links. Use after any tool names a CVE.",
        {
            "type": "object",
            "properties": {"cve_id": {"type": "string", "description": "e.g. CVE-2024-1234"}},
            "required": ["cve_id"],
        },
        osv_cve,
    ),
    "poc_search": (
        "Search GitHub for public proof-of-concept or exploit repositories. Query "
        "example: 'CVE-2024-1234 poc', 'wp-plugin-name exploit'.",
        {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        poc_search,
    ),
}


def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = req.get("method", "")
        rid = req.get("id")
        params = req.get("params") or {}
        if method == "initialize":
            send({
                "jsonrpc": "2.0", "id": rid,
                "result": {
                    "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": NAME, "version": "1.0.0"},
                },
            })
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": rid, "result": {}})
        elif method == "tools/list":
            send({
                "jsonrpc": "2.0", "id": rid,
                "result": {
                    "tools": [
                        {"name": n, "description": d, "inputSchema": s}
                        for n, (d, s, _) in TOOLS.items()
                    ]
                },
            })
        elif method == "tools/call":
            entry = TOOLS.get(params.get("name", ""))
            if entry is None:
                send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32602, "message": "unknown tool"}})
                continue
            try:
                text, is_err = entry[2](params.get("arguments") or {})
            except Exception as e:  # noqa: BLE001 - report, never crash the session
                text, is_err = "tool error: %r" % (e,), True
            send({
                "jsonrpc": "2.0", "id": rid,
                "result": {"content": [{"type": "text", "text": _cap(text)}], "isError": is_err},
            })
        elif method.startswith("notifications/"):
            pass
        elif rid is not None:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})


if __name__ == "__main__":
    main()
