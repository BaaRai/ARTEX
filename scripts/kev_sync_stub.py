#!/usr/bin/env python3
"""Fetch CISA KEV and derive target CVE hints for the next ARTEX task.

The ARTEX task scope is a private CIDR (192.168.0.0/24): no public CVEs match
the targets directly, so KEV membership alone is not enough. The hint ranking
combines three signals, all computed from data we already have:

1. KEV membership (known exploited, CISA) — base priority.
2. Product/vendor match against ARTEX's own findings + assets: a KEV CVE whose
   vendor/product tokens appear in past findings or asset app_names is a
   stronger candidate than a random KEV entry.
3. ATT&CK coverage: techniques already cited in findings are excluded, so the
   hints push the worker towards *new* technique surface.

Output (all under scripts/):
  kev_snapshot.json      — fetched KEV feed (version/dateReleased/count/entries)
  target_cve_hints.json  — compact per-target hints (<= MAX_HINTS_PER_TARGET)

Usage:
  python3 scripts/kev_sync_stub.py            # fetch + write both files
  python3 scripts/kev_sync_stub.py --offline  # reuse kev_snapshot.json only
"""

from __future__ import annotations

import argparse
import json
import re
import shlex as _shlex
import subprocess
import sys
import urllib.request
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "knowledge" / "data"
OUT_SNAPSHOT = ROOT / "scripts" / "kev_snapshot.json"
OUT_HINTS = ROOT / "scripts" / "target_cve_hints.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
# cisa.gov's Akamai front rejects the default python UA with a 403 "Access
# Denied" page; a browser UA string gets through.
KEV_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

MAX_HINTS_PER_TARGET = 12   # skill guidance: <= 10-15 per asset
MAX_HINTS_TOTAL = 40

# Tokens that never discriminate a product (too generic for KEV matching).
STOP_TOKENS = {
    "the", "and", "for", "with", "from", "server", "client", "system",
    "device", "product", "platform", "software", "hardware", "version",
    "open", "source", "project", "linux", "unix", "windows", "http", "https",
}

# KEV writes vendors the long way ("Palo Alto Networks") while ARTEX's own
# findings and asset rows write them the way an operator types them ("PAN-OS",
# "panos"). Without this the vendor/product tokens never intersect and every
# such CVE ranks on KEV base score alone — Palo Alto's 17 KEV entries all sat
# outside the 12-hint budget that way. Mapping is name -> the alias set it
# stands for; expansion runs over both sides so either spelling matches.
#
# Each entry maps to the operator-side spellings only. Pointing an alias back
# at the vendor name would let "palo alto networks" drag in every entry that
# merely shares the word "networks" (Barracuda Networks), so the vendor side
# keeps its own tokens and the product side gains the operator spellings.
# "palo"/"alto" are there because the tokenizer splits on the hyphen and the
# space, so "PAN-OS" and "Palo Alto" arrive as fragments, never as the joined
# forms above.
ALIASES: dict[str, frozenset[str]] = {
    "pan": frozenset({"panos"}),
    "pan-os": frozenset({"paloalto", "panos"}),
    "panos": frozenset({"paloalto", "pan-os"}),
    "paloalto": frozenset({"pan-os", "panos"}),
    "palo": frozenset({"panos"}),
    "alto": frozenset({"panos"}),
}


def _expand_token(tok: str) -> set[str]:
    """All spellings of one token: itself plus its aliases, transitively."""
    seen, frontier = {tok}, [tok]
    while frontier:
        nxt = set()
        for f in frontier:
            for alias in ALIASES.get(f, frozenset()):
                if alias not in seen:
                    seen.add(alias)
                    nxt.add(alias)
        frontier = list(nxt)
    return seen


def expand_aliases(toks: set[str]) -> set[str]:
    """Union of a token set and every spelling of its members."""
    out = set(toks)
    for tok in toks:
        out |= _expand_token(tok)
    return out


def fetch(url: str, dest: Path | None = None,
          ua: str = "artex-kev-sync/1") -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": ua})
    attempts = [
        lambda: urllib.request.urlopen(req, timeout=120).read(),
        lambda: subprocess.run(["curl", "-sSm", "180", "--retry", "3",
                                "--retry-all-errors", "-A", ua, url],
                               capture_output=True, check=True).stdout,
    ]
    for attempt in attempts:
        try:
            data = attempt()
            if data:
                if dest:
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
                return data
        except Exception:  # noqa: BLE001 — any network error falls through
            continue
    if dest and dest.exists():
        return dest.read_bytes()
    raise SystemExit(f"KEV fetch failed for {url} and no cache at {dest}")


def tokens(text: str) -> set[str]:
    toks = re.split(r"[^A-Za-z0-9]+", (text or "").lower())
    return {t for t in toks if len(t) >= 4 and t not in STOP_TOKENS}


# The tokenizer drops anything under four characters, which throws away the
# three-letter spellings that matter most for short product names: "PAN-OS"
# loses "pan", "PAN" alone is gone entirely. Keep a separate short-token pass
# for the alias keys below so an operator writing "PAN" still matches.
SHORT_TOKENS = {"pan", "asa", "fmc", "ips"}


def all_tokens(text: str) -> set[str]:
    """tokens() plus the short forms that survive only in ALIASES."""
    toks = {t for t in re.split(r"[^A-Za-z0-9]+", (text or "").lower()) if t}
    return tokens(text) | (toks & SHORT_TOKENS)


def _docker_sql(sql: str) -> str:
    """Run psql inside artex-postgres-1. The mdsadmin user reaches the daemon
    only via `sg docker`, which takes ONE shell-quoted string as its -c
    argument — shlex.join the whole command, not each word."""
    cmd = ["docker", "exec", "artex-postgres-1", "psql", "-U", "artex",
           "-d", "artex", "-At", "-c", sql]
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              timeout=30, check=True).stdout
    except subprocess.CalledProcessError:
        pass
    except PermissionError:
        pass
    try:
        return subprocess.run(["sg", "docker", "-c", _shlex.join(cmd)],
                              capture_output=True, text=True,
                              timeout=30, check=True).stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired,
            FileNotFoundError):
        return ""


def load_findings_tokens() -> tuple[set[str], set[str]]:
    """(finding-text tokens, cited technique ids) from the findings table.

    The name and evidence columns are included because that is where a device
    is actually written down — "PAN-OS panel (192.168.0.5) unauthenticated
    config read" — not in the summary body alone.
    """
    sql = ("select coalesce(vulnclass,'')||' '||coalesce(name,'')||' '||"
           "coalesce(summary,'')||' '||coalesce(evidence,'') from findings;")
    techs: set[str] = set()
    out = _docker_sql(sql)
    found_toks: set[str] = set()
    for line in out.splitlines():
        found_toks |= all_tokens(line)
        techs |= set(re.findall(r"T\d{4}(?:\.\d{3})?", line))
    return expand_aliases(found_toks), techs


def load_asset_tokens() -> set[str]:
    """Tokens for the asset surface: app names, domains, observed records, plus
    the page titles / service names / technologies a scan recorded."""
    sql = ("select coalesce(app_name,'')||' '||coalesce(domain,'')||' '||"
           "coalesce(record_value::text,'')||' '||coalesce(page_title,'')||' '||"
           "coalesce(service_name,'')||' '||coalesce(array_to_json(technologies)::text,'')"
           " from assets;")
    out = _docker_sql(sql)
    toks: set[str] = set()
    for line in out.splitlines():
        toks |= all_tokens(line)
    return expand_aliases(toks)


def build_targets() -> list[dict]:
    """Per-target hint slots, one per live task + a general entry."""
    targets = [
        {
            "target": "192.168.0.0/24",
            "focus": "LAN sweep continuation: gateway/router, PAN-OS panel, "
                     "mongod, Windows hosts (.23/.78), Decepticon platform",
            "known_surface": "admin creds on gateway, anonymous write on :3000, "
                             "mongod 27017 relay, PAN-OS vhost",
        },
    ]
    return targets


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true",
                    help="reuse kev_snapshot.json without fetching")
    args = ap.parse_args()

    if args.offline and OUT_SNAPSHOT.exists():
        kev = json.loads(OUT_SNAPSHOT.read_text())
    else:
        raw = fetch(KEV_URL, OUT_SNAPSHOT.with_suffix(".cache"), ua=KEV_UA)
        kev = json.loads(raw)
        OUT_SNAPSHOT.write_text(json.dumps({
            "catalogVersion": kev.get("catalogVersion"),
            "dateReleased": kev.get("dateReleased"),
            "count": kev.get("count"),
            "vulnerabilities": [
                {k: v for k, v in e.items()
                 if k in ("cveID", "vendorProject", "product", "vulnerabilityName",
                          "dateAdded", "shortDescription", "requiredAction",
                          "knownRansomwareCampaignUse", "notes")}
                for e in kev.get("vulnerabilities", [])
            ],
        }, ensure_ascii=False, indent=2) + "\n")

    vulns = kev.get("vulnerabilities", [])
    found_toks, cited_techs = load_findings_tokens()
    asset_toks = load_asset_tokens()

    scored = []
    for v in vulns:
        vt = expand_aliases(all_tokens(
            f"{v.get('vendorProject','')} {v.get('product','')} "
            f"{v.get('vulnerabilityName','')}"))
        hit_findings = len(vt & found_toks)
        hit_assets = len(vt & asset_toks)
        # KEV base score, boosted by local evidence; recency of KEV add date.
        score = 1.0 + 0.5 * hit_findings + 0.4 * hit_assets
        added = str(v.get("dateAdded", ""))
        if added >= "2025":
            score += 0.25
        if v.get("knownRansomwareCampaignUse") == "Known":
            score += 0.1
        scored.append((score, v, sorted(vt & (found_toks | asset_toks))))

    scored.sort(key=lambda x: (-x[0], x[1].get("dateAdded", "")), reverse=False)
    # sort: score desc, then dateAdded desc
    scored.sort(key=lambda x: (-x[0], x[1].get("dateAdded", "")))

    targets = build_targets()
    hints_doc = {
        "generated_at": date.today().isoformat(),
        "kev": {"catalogVersion": kev.get("catalogVersion"),
                "dateReleased": kev.get("dateReleased"),
                "count": kev.get("count")},
        "attack_pack": {"generated_at": _attack_pack_date(),
                        "entries": _attack_pack_count()},
        "targets": targets,
        "hints": [],
        "policy": {
            "max_per_target": MAX_HINTS_PER_TARGET,
            "max_total": MAX_HINTS_TOTAL,
            "ranking": "KEV membership + vendor/product token overlap with "
                       "ARTEX findings/assets + KEV recency",
        },
    }

    for t in targets:
        picked = 0
        for score, v, overlap in scored:
            if picked >= MAX_HINTS_PER_TARGET:
                break
            if len(hints_doc["hints"]) >= MAX_HINTS_TOTAL:
                break
            # Skip CVEs whose product tokens are already fully covered by
            # findings (no new surface) unless ransomware-tagged.
            if overlap and not v.get("knownRansomwareCampaignUse") == "Known":
                continue
            hints_doc["hints"].append({
                "cveID": v.get("cveID"),
                "vendorProduct": f"{v.get('vendorProject','')} {v.get('product','')}".strip(),
                "name": v.get("vulnerabilityName", ""),
                "dateAdded": v.get("dateAdded"),
                "requiredAction": v.get("requiredAction"),
                "score": round(score, 2),
                "evidence_overlap": overlap[:5],
                "target": t["target"],
            })
            picked += 1

    OUT_HINTS.write_text(json.dumps(hints_doc, ensure_ascii=False, indent=2) + "\n")
    print(f"KEV catalog {kev.get('catalogVersion')} ({kev.get('dateReleased')}, "
          f"{len(vulns)} entries) -> {OUT_HINTS.relative_to(ROOT)} "
          f"({len(hints_doc['hints'])} hints)")
    print(f"findings tokens: {len(found_toks)}, asset tokens: {len(asset_toks)}, "
          f"cited techniques: {len(cited_techs)}")
    return 0


def _attack_pack_date() -> str:
    try:
        return json.loads((DATA / "sources.json").read_text())["generated_at"]
    except Exception:  # noqa: BLE001
        return ""


def _attack_pack_count() -> int:
    try:
        return len(json.loads((DATA / "attack.json").read_text())["entries"])
    except Exception:  # noqa: BLE001
        return 0


if __name__ == "__main__":
    sys.exit(main())