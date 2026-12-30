"""Offline reports from reviewed, sanitized evidence. No target requests or model calls."""
from datetime import datetime, timezone
from html import escape
import json
from pathlib import Path
import re
import tempfile

CATALOG = {
    "web": ("Web Top 10", 2025, "https://owasp.org/Top10/2025/", [
        ("Broken Access Control", "Role matrix and access decisions for each resource owner"),
        ("Security Misconfiguration", "Response headers and deployed configuration"),
        ("Software Supply Chain Failures", "Dependency inventory and provenance review"),
        ("Cryptographic Failures", "Transport policy, key lifecycle and storage controls"),
        ("Injection", "Parameterized query review and regression results"),
        ("Insecure Design", "Threat model and business rule review"),
        ("Authentication Failures", "Session lifecycle and cookie purpose review"),
        ("Software or Data Integrity Failures", "Artifact signatures and update verification logs"),
        ("Security Logging and Alerting Failures", "Redacted event with corresponding alert and triage record"),
        ("Mishandling of Exceptional Conditions", "Error handling and recovery test results"),
    ]),
    "api": ("API Security Top 10", 2023, "https://owasp.org/API-Security/editions/2023/en/0x11-t10/", [
        ("Broken Object Level Authorization", "Object ownership rules and expected versus actual decisions"),
        ("Broken Authentication", "Token validation and expiry test results"),
        ("Broken Object Property Level Authorization", "Field permissions and redacted response schemas by role"),
        ("Unrestricted Resource Consumption", "Configured quotas and resource limit telemetry"),
        ("Broken Function Level Authorization", "Operation permissions and role-specific decisions"),
        ("Unrestricted Access to Sensitive Business Flows", "Business limits and abuse prevention records"),
        ("Server Side Request Forgery", "Outbound destination policy and enforcement logs"),
        ("Security Misconfiguration", "API response headers, error policy and gateway configuration"),
        ("Improper Inventory Management", "Versioned API inventory reconciled with traffic and service owners"),
        ("Unsafe Consumption of APIs", "External service contracts and response validation tests"),
    ]),
}
FIELDS = ("title", "observed", "source", "captured_at", "impact", "action", "retest")
STYLE = """
@page{size:A4;margin:15mm}
*{box-sizing:border-box}body{font:15px/1.4 'Segoe UI',Arial,sans-serif;color:#173046;margin:auto;max-width:850px;padding:24px;overflow-wrap:anywhere}
header{border-top:5px solid #08776e;display:flex;justify-content:space-between;padding-top:12px}
header,b,small{color:#096b65;font-weight:700}header,small{font-size:11px;letter-spacing:1.2px;text-transform:uppercase}
h1{font-size:30px;letter-spacing:-1px;margin:16px 0 0}h2{font-size:20px;margin:12px 0 6px}
p{margin:6px 0}aside{background:#edf7f6;border-left:4px solid #08776e;padding:12px;margin:14px 0}
table{width:100%;border-collapse:collapse;font-size:13px;text-align:left}
th,td{border-bottom:1px solid #cddade;padding:8px 5px;vertical-align:top}th{background:#173046;color:white}
td:first-child{width:10%}td:nth-child(2){width:35%}td:nth-child(3){width:17%}
article{break-inside:avoid;margin:18px 0;border-top:1px solid #b6c8cd;padding-top:10px}
footer{margin:14px 0;color:#476074;font-size:12px}a{color:#08655e}
@media print{body{padding:0;font-size:10pt;print-color-adjust:exact;-webkit-print-color-adjust:exact}
section{break-before:page}td,th{font-size:9pt;padding:6px}article{margin:10px 0}h2{font-size:14pt}}
"""


def said(sentence):
    """A ValueError whose text was written for the user: the sentence may be shown as it is
    (the `spectranox owasp` command shows plain_text and nothing else of an exception)."""
    exc = ValueError(sentence)
    exc.plain_text = sentence
    return exc


def build(data, redact):
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise said("That file is not a valid evidence file. It must be a JSON file with a domain and a list of items.")
    domain = data.get("domain")
    if not isinstance(domain, str) or not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", domain):
        raise said("The evidence file needs a domain written in small letters, for example example.com.")
    reports, categories = {}, {}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for kind, (name, year, url, rows) in CATALOG.items():
        entries = []
        for i, (title, guide) in enumerate(rows, 1):
            key = f"A{i:02}" if kind == "web" else f"API{i}"
            row = dict(id=key, category=title, evidence_needed=guide, status="Not assessed", items=[])
            categories[key] = row
            entries.append(row)
        reports[kind] = dict(domain=domain, framework=f"OWASP {name} {year}", reference=url,
                             generated_at=now, categories=entries)
    for i, item in enumerate(data["items"], 1):
        if not isinstance(item, dict) or item.get("category") not in list(categories):
            raise said(f"Item {i} of the evidence file has no category, or one that is not in the list "
                       "(use A01 to A10 or API1 to API10).")
        entry = {"id": f"E{i:02}"}
        for field in FIELDS:
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                raise said(f"Item {i} of the evidence file has no text for '{field}'.")
            entry[field] = redact(" ".join(value.split()))
        try:
            captured = datetime.fromisoformat(entry["captured_at"].replace("Z", "+00:00"))
        except ValueError:
            captured = None
        if captured is None or captured.tzinfo is None:
            raise said(f"The time on item {i} of the evidence file must be written with a time zone, "
                       "for example 2026-12-24T10:00:00+05:30.")
        row = categories[item["category"]]
        row["status"] = "Partial"
        row["items"].append(entry)
    return reports


def render(report):
    title = escape(report["framework"])
    header = f'<header><span>Spectranox &nbsp; / &nbsp; Evidence review</span>{escape(report["domain"])}</header>'
    rows, details = [], []
    count = 0
    for row in report["categories"]:
        count += bool(row["items"])
        refs = ", ".join(x["id"] for x in row["items"])
        rows.append(f'<tr><td><b>{row["id"]}</b></td><td>{row["category"]}</td><td>{row["status"]}</td>'
                    f'<td>{refs + " · " if refs else ""}{row["evidence_needed"]}</td></tr>')
        for item in row["items"]:
            v = {k: escape(s) for k, s in item.items()}
            details.append(f"""<article><small>{v['id']} &nbsp; / &nbsp; {row['id']} · {row['category']}</small>
<h2>{v['title']}</h2><p>{v['observed']}</p><p><b>Impact</b> &nbsp;{v['impact']}</p>
<p><b>Action</b> &nbsp;{v['action']}</p><p><b>Retest</b> &nbsp;{v['retest']}</p>
<footer>{v['captured_at']} &nbsp; · &nbsp; {v['source']}</footer></article>""")
    body = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>{report['domain']} | {title}</title><style>{STYLE}</style><body>{header}
<h1>{title}</h1><p>Historical review of supplied records &nbsp; / &nbsp; {report['generated_at'][:10]} UTC</p>
<aside><b>{len(details)} evidence items &nbsp; · &nbsp; {count} categories with partial evidence &nbsp; · &nbsp; {10-count} unassessed</b>
<p>Coverage describes the supplied records only. No live testing was performed for this report. A recorded observation cannot establish a category-wide pass or failure.</p></aside>
<table><thead><tr><th>ID</th><th>Category</th><th>Coverage</th><th>Evidence to review</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
<footer>Category names from <a href="{report['reference']}">{title}</a>. Evidence references point to the notes below. Review source records before making release decisions.</footer>"""
    if details:
        body += f"<section>{header}<h1>Evidence and follow-up</h1>{''.join(details)}</section>"
    return body + "</body></html>"


def export(data, root: Path, redact, progress):
    reports = build(data, redact)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=data["domain"] + "-", dir=root))
    for i, (kind, report) in enumerate(reports.items(), 1):
        progress(i, len(reports), report["framework"])
        (folder / f"{kind}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (folder / f"{kind}.html").write_text(render(report), encoding="utf-8")
    return folder
