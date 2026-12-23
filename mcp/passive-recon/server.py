#!/usr/bin/env python3
"""passive-recon: task-scoped stdio MCP for third-party historical and
certificate data about in-scope hosts. Never contacts the engagement target.

Three tools:
  wayback_cdx  archived URL history for a domain (Wayback CDX)
  crtsh        certificate transparency names for a domain (crt.sh)
  dns_doh      DNS records over DNS-over-HTTPS (dns.google)

Stdlib only. Traffic goes through the task egress proxy inherited from the
container environment; the three third-party endpoints must be in task scope.
Responses are capped against the oversized-response reset.
"""
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

NAME = "passive-recon"
# crt.sh answers 404 and Wayback silently returns [] for tool-like user
# agents; both serve real data to a plain browser string. Keep this in step
# with the neutral Chrome agent the engagement uses against targets.
UA = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "application/json",
}
MAX_TEXT = 8000


def _get(url, timeout=60, attempts=2, retry_codes=(502, 503), retry_empty=False):
    # crt.sh 502s, broken 404 backends and Internet Archive 503s or empty
    # results are routine flake, not answers: retry once before reporting.
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                d = json.loads(r.read().decode("utf-8", "replace"))
            if retry_empty and not d and i + 1 < attempts:
                time.sleep(5)
                continue
            return d
        except urllib.error.HTTPError as e:
            if e.code in retry_codes and i + 1 < attempts:
                time.sleep(8)
                continue
            raise
    raise RuntimeError("unreachable")


def _cap(s, n=MAX_TEXT):
    return s if len(s) <= n else s[:n] + "\n[truncated at %d chars]" % n


def wayback_cdx(args):
    domain = args["domain"]
    limit = min(int(args.get("limit", 200)), 500)
    url = (
        "https://web.archive.org/cdx/search/cdx?url=%s&output=json"
        "&matchType=domain&collapse=urlkey&fl=timestamp,original&limit=%d"
        % (urllib.parse.quote(domain), limit)
    )
    if args.get("filter_regex"):
        # CDX filter regexes are anchored to the whole URL: wrap the pattern so
        # a worker asking for "legacy" gets every URL containing it.
        url += "&filter=original:.*" + urllib.parse.quote(args["filter_regex"]) + ".*"
    if args.get("from_year"):
        url += "&from=%d" % int(args["from_year"])
    if args.get("to_year"):
        url += "&to=%d" % int(args["to_year"])
    try:
        rows = _get(url, retry_empty=True)
    except urllib.error.HTTPError as e:
        return "Wayback CDX failed: HTTP %d" % e.code, True
    if not rows or len(rows) < 2:
        return "no archived URLs for %s" % domain, False
    lines = ["%s %s" % (r[0], r[1]) for r in rows[1:]]
    return _cap("archived URLs (timestamp url), %d rows:\n%s" % (len(lines), "\n".join(lines))), False


def crtsh(args):
    domain = args["domain"]
    limit = min(int(args.get("limit", 300)), 1000)
    try:
        rows = _get("https://crt.sh/?q=%%2E%s&output=json" % urllib.parse.quote(domain),
                    retry_codes=(404, 502, 503))
    except urllib.error.HTTPError as e:
        return "crt.sh failed: HTTP %d (it is sometimes overloaded; retry once)" % e.code, True
    except json.JSONDecodeError:
        return "crt.sh returned non-JSON (overloaded); retry once", True
    names = set()
    for row in rows:
        for n in (row.get("name_value") or "").split("\n"):
            n = n.strip().lower()
            if n:
                names.add(n)
    out = sorted(names)[:limit]
    return _cap("names from certificate transparency, %d unique:\n%s" % (len(names), "\n".join(out))), False


def dns_doh(args):
    domain = args["domain"]
    rtype = args.get("type", "A").upper()
    if rtype not in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "CAA"):
        return "unsupported record type %s" % rtype, True
    url = "https://dns.google/resolve?name=%s&type=%s" % (urllib.parse.quote(domain), rtype)
    try:
        d = _get(url)
    except urllib.error.HTTPError as e:
        return "DoH failed: HTTP %d" % e.code, True
    answers = [
        {"name": a.get("name"), "TTL": a.get("TTL"), "type": a.get("type"), "data": a.get("data")}
        for a in d.get("Answer", [])
    ]
    return json.dumps(
        {"Status": d.get("Status"), "answers": answers[:40]}, indent=1
    ), False


TOOLS = {
    "wayback_cdx": (
        "Historical archived URLs for a whole domain from the Wayback Machine. "
        "Finds removed endpoints, old parameters and pre-launch paths a live crawl "
        "can no longer see. filter_regex is matched as a substring of each archived URL.",
        {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "e.g. example.com (matches subdomains)"},
                "filter_regex": {"type": "string", "description": "optional urlregex filter, e.g. \\.php|/api/"},
                "from_year": {"type": "integer"},
                "to_year": {"type": "integer"},
                "limit": {"type": "integer", "description": "rows, default 200, max 500"},
            },
            "required": ["domain"],
        },
        wayback_cdx,
    ),
    "crtsh": (
        "Certificate transparency names for a domain: forgotten, staging, internal "
        "and take-over candidate hostnames. Passive, never queries the target.",
        {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "e.g. example.com"},
                "limit": {"type": "integer", "description": "max names, default 300"},
            },
            "required": ["domain"],
        },
        crtsh,
    ),
    "dns_doh": (
        "DNS records over DNS-over-HTTPS for one name (A, AAAA, CNAME, MX, NS, "
        "TXT, SOA, SRV, CAA). Use to confirm dangling CNAMEs from crtsh results.",
        {
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
                "type": {"type": "string", "description": "record type, default A"},
            },
            "required": ["domain"],
        },
        dns_doh,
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
