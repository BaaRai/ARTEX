#!/usr/bin/env python3
"""audit_server.py — read-only LAN viewer for audit_logs/ (freshness gate).

Serves on :8790 (docker-compose.audit.yml mounts audit_logs/ read-only):
  /                 index: latest verdict + run links
  /latest.md        newest gate report
  /events           gate_events.jsonl, newest first
  /approvals        approvals.jsonl
  /runs/<ts>/...    one run's artifacts
  /healthz          liveness (used by the compose healthcheck)

Writes are impossible by construction: the volume is :ro and every handler
only reads. No auth — same trusted-LAN rule as the ARTEX web UI.

Usage (standalone):
  python3 scripts/audit_server.py [--port 8790] [--root audit_logs]
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MD_LINK = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")


class Handler(SimpleHTTPRequestHandler):
    root: Path = Path("audit_logs")   # audit directory (for handlers)

    def _send(self, body: str, ctype: str = "text/html; charset=utf-8",
              code: int = 200, title: str = "") -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            return self._index()
        if path == "/healthz":
            return self._send("ok\n", "text/plain")
        if path == "/latest.md":
            f = self.root / "latest.md"
            if f.exists():
                return self._send(md_to_html(f.read_text()), title="latest gate report")
            return self._send("<p>no gate runs yet</p>", code=404)
        if path == "/events":
            return self._jsonl("gate_events.jsonl", "gate events (newest first)")
        if path == "/approvals":
            return self._jsonl("approvals.jsonl", "approvals")
        if path == "/cron":
            return self._jsonl("/srv/cron_runs.jsonl", "cron 維運執行紀錄 (newest first)")
        if path.startswith("/runs/"):
            rel = path[len("/runs/"):]
            target = (self.root / rel).resolve()
            root = Handler.root.resolve()
            if str(target).startswith(str(root)) and target.is_file():
                if target.suffix == ".md":
                    return self._send(md_to_html(target.read_text()),
                                      title=str(target.name))
                return self._send(target.read_text(), "text/plain; charset=utf-8")
            if target.is_dir():
                links = "".join(
                    f'<li><a href="/runs/{target.name}/{p.name}">{p.name}</a></li>'
                    for p in sorted(target.iterdir()))
                return self._send(
                    f"<h1>run {html.escape(target.name)}</h1><ul>{links}</ul>",
                    title=f"run {target.name}")
            return self._send("<p>not found</p>", code=404)
        return self._send("<p>not found</p>", code=404)

    def _jsonl(self, name: str, title: str) -> None:
        f = Path(name) if name.startswith("/") else self.root / name
        rows = []
        if f.exists():
            for line in f.read_text().splitlines():
                if line.strip():
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        rows.append({"raw": line})
        rows.reverse()  # newest first
        trs = []
        for r in rows:
            tds = "".join(f"<td>{html.escape(str(v))}</td>" for v in r.values())
            trs.append(f"<tr>{tds}</tr>")
        heads = "".join(f"<th>{html.escape(str(k))}</th>"
                        for k in (rows[0].keys() if rows else []))
        self._send(
            f"<h1>{html.escape(title)}</h1>"
            f"<table border=1 cellpadding=4><tr>{heads}</tr>{''.join(trs)}</table>",
            title=title)

    def _index(self) -> None:
        runs = sorted((d.name for d in self.root.glob("2*/") if d.is_dir()),
                      reverse=True)
        latest = ""
        lf = self.root / "latest.md"
        if lf.exists():
            m = re.search(r"Verdict: \*\*(\w+)\*\*", lf.read_text())
            latest = m.group(1) if m else "?"
        run_items = "".join(f'<li><a href="/runs/{r}/audit_report.md">{r}</a></li>'
                            for r in runs[:20])
        self._send(
            "<h1>ARTEX freshness-gate audit logs</h1>"
            f"<p>latest verdict: <b>{html.escape(latest or 'none')}</b></p>"
            "<ul>"
            '<li><a href="/latest.md">latest gate report</a></li>'
            '<li><a href="/events">gate events</a></li>'
            '<li><a href="/approvals">approvals</a></li>'
            '<li><a href="/cron">cron 維運紀錄</a></li>'
            "</ul>"
            f"<h2>runs (newest first, max 20 of {len(runs)})</h2><ul>{run_items}</ul>",
            title="audit logs")

    def log_message(self, format: str, *args) -> None:  # quiet
        pass

    def translate_path(self, path: str) -> str:
        # All routing happens in do_GET; this keeps the base class quiet.
        return str(Handler.root)


def md_to_html(text: str) -> str:
    """Minimal markdown: headings, tables, bold, links, paragraphs."""
    out = []
    in_table = False
    for line in text.splitlines():
        s = line.rstrip()
        if s.startswith("#"):
            level = len(s) - len(s.lstrip("#"))
            body = inline(s.lstrip("# ").strip())
            out.append(f"<h{min(level + 1, 6)}>{body}</h{min(level + 1, 6)}>")
            continue
        if s.startswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                continue  # separator row
            tag = "th" if not in_table else "td"
            in_table = True
            out.append("<tr>" + "".join(f"<{tag}>{inline(c)}</{tag}>"
                                        for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if not s:
            continue
        out.append(f"<p>{inline(s)}</p>")
    if in_table:
        out.append("</table>")
    body = "\n".join(out)
    # wrap consecutive <tr> rows in a table
    body = re.sub(r"((?:<tr>.*?</tr>\n?)+)", lambda m: f"<table border=1 cellpadding=4>{m.group(1)}</table>", body)
    return (f"<html><head><meta charset=utf-8>"
            f"<style>body{{font-family:sans-serif;margin:2em;max-width:60em}}"
            f"table{{border-collapse:collapse}}th,td{{text-align:left}}"
            f"code{{background:#f4f4f4;padding:1px 4px}}</style></head>"
            f"<body>{body}</body></html>")


def inline(s: str) -> str:
    s = html.escape(s)
    s = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"`(.+?)`", r"<code>\1</code>", s)
    s = MD_LINK.sub(r'<a href="\2">\1</a>', s)
    return s


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8790)
    ap.add_argument("--root", default="audit_logs")
    args = ap.parse_args()

    Handler.root = Path(args.root)
    if not Handler.root.is_dir():
        print(f"no audit root at {args.root}", file=sys.stderr)
        return 2
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"audit viewer on :{args.port} serving {args.root}/ (read-only)")
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())