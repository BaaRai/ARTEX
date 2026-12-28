#!/usr/bin/env python3
"""Build Spectranox's defensive knowledge base from AUTHORITATIVE attack taxonomies.

Sources (downloaded from the official projects, never invented here):
  * MITRE ATT&CK Enterprise (STIX) — techniques + their real mitigations + detection guidance.
  * MITRE CAPEC (CSV) — ~500 attack patterns + their real mitigations.

For each attack category it emits: the authoritative description + defenses/detection, and the
Spectranox OS security tools (from KALI_TOOL_CATALOG) relevant to detecting/investigating that
class. The defensive text is the taxonomy's own mitigation/detection wording (trimmed), so there
is no fabricated security advice. Output is a JSON dataset + per-group Markdown the RAG ingests.

Run (untrusted inputs are passed by path; run isolated):
  python -I build-defense-knowledge.py --attack <enterprise-attack.json> --capec <capec.csv> \
      --catalog spectranox_kali_tools.py --out defense-knowledge
"""
from __future__ import annotations

import argparse
import csv
import html
import importlib.util
import json
import os
import re
import sys
from collections import defaultdict

csv.field_size_limit(10_000_000)

# ATT&CK tactic (kill-chain phase) -> Spectranox catalog categories whose tools help a DEFENDER
# detect / investigate that stage. Biased to defensive/investigative categories (forensics, packet
# capture, system audit, DNS/OSINT exposure checks); offensive categories (password cracking,
# wireless attack, web exploitation) are only included where the defender's own self-audit uses
# them, never as the lead. An association for triage, not a claim the tool performs the attack.
TACTIC_TO_CATS = {
    "reconnaissance": ["dns_osint", "network_discovery", "recon"],       # audit your own exposure
    "resource-development": ["dns_osint", "secret_scanning"],
    "initial-access": ["service_enum", "tls_crypto", "network_discovery"],
    "execution": ["forensics", "system_audit", "reverse_engineering"],
    "persistence": ["forensics", "system_audit"],
    "privilege-escalation": ["system_audit", "vulnerability_research"],
    "defense-evasion": ["forensics", "system_audit", "reverse_engineering"],
    "credential-access": ["forensics", "packet_capture", "sniffing", "system_audit"],
    "discovery": ["network_discovery", "service_enum", "dns_osint"],
    "lateral-movement": ["packet_capture", "network_diagnostics", "service_enum"],
    "collection": ["forensics", "packet_capture", "sniffing"],
    "command-and-control": ["packet_capture", "network_diagnostics", "dns_osint", "sniffing"],
    "exfiltration": ["packet_capture", "network_diagnostics", "tls_crypto"],
    "impact": ["forensics", "system_audit", "security_framework"],
}
# Categories whose tools are primarily offensive: allowed as a secondary association for a
# defender's own authorized self-test, but never the first tool shown.
_OFFENSIVE_CATS = {"password_audit", "wireless", "web_security", "database_assessment"}
# Keyword -> category, for CAPEC (which has no ATT&CK tactic) and keyword boosting.
KW_TO_CAT = {
    "sql": "database_assessment", "database": "database_assessment",
    "web": "web_security", "http": "web_security", "xss": "web_security", "injection": "web_security",
    "password": "password_audit", "credential": "password_audit", "brute": "password_audit", "hash": "password_audit",
    "dns": "dns_osint", "domain": "dns_osint", "osint": "dns_osint",
    "wireless": "wireless", "wifi": "wireless", "bluetooth": "wireless",
    "tls": "tls_crypto", "ssl": "tls_crypto", "certificate": "tls_crypto", "crypto": "tls_crypto",
    "sniff": "sniffing", "man-in-the-middle": "sniffing", "mitm": "sniffing", "spoof": "sniffing",
    "packet": "packet_capture", "traffic": "packet_capture", "network": "network_discovery",
    "port": "service_enum", "service": "service_enum", "scan": "network_discovery",
    "malware": "reverse_engineering", "binary": "reverse_engineering", "reverse": "reverse_engineering",
    "forensic": "forensics", "memory": "forensics", "disk": "forensics",
    "privilege": "system_audit", "configuration": "system_audit", "hardening": "system_audit",
    "tor": "privacy", "anonymity": "privacy",
}


def _clean(text: str, limit: int = 400) -> str:
    text = html.unescape(str(text or ""))
    text = re.sub(r"<[^>]+>", " ", text)            # strip any HTML/markup
    text = re.sub(r"\(Citation:[^)]*\)", "", text)  # ATT&CK citation markers
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit].rstrip() + ("…" if len(text) > limit else "")


def load_catalog(path: str) -> dict:
    spec = importlib.util.spec_from_file_location("spx_kt", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return dict(getattr(mod, "KALI_TOOL_CATALOG", {}) or {})


def tools_for(cats: list[str], text: str, catalog: dict, by_cat: dict, limit: int = 5) -> list[str]:
    """Defensive/investigative tools first; primarily-offensive tools only as a capped secondary
    (for the defender's own authorized self-test), so a cracking tool is never the lead for a
    defensive entry."""
    defensive: list[str] = []
    offensive: list[str] = []

    def _add(name: str) -> None:
        if name in defensive or name in offensive:
            return
        (offensive if catalog[name].get("category") in _OFFENSIVE_CATS else defensive).append(name)

    for c in cats:
        for name in by_cat.get(c, []):
            _add(name)
    # If the category gave no defensive tool (e.g. a web/SQL attack class), fall back to general
    # incident-investigation tools rather than guessing by loose keyword match (which pulls in
    # unrelated tools). Offensive tools, if any, stay a capped secondary for authorized self-test.
    if not defensive:
        for c in ("forensics", "packet_capture", "system_audit", "network_diagnostics"):
            for name in by_cat.get(c, []):
                _add(name)
                if len(defensive) >= 3:
                    break
            if len(defensive) >= 3:
                break
    return (defensive + offensive)[:limit]


def parse_attack(path: str, catalog: dict, by_cat: dict) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)
    objs = bundle["objects"]
    coa = {o["id"]: o for o in objs if o["type"] == "course-of-action"}
    mitigates: dict[str, list[str]] = defaultdict(list)
    for o in objs:
        if o["type"] == "relationship" and o.get("relationship_type") == "mitigates" \
                and o.get("source_ref", "").startswith("course-of-action") \
                and o.get("target_ref", "").startswith("attack-pattern"):
            m = coa.get(o["source_ref"])
            if m and not m.get("x_mitre_deprecated") and not m.get("revoked"):
                mitigates[o["target_ref"]].append(_clean(f"{m.get('name','')}: {m.get('description','')}", 300))
    out = []
    for o in objs:
        if o["type"] != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), {})
        tid = ext.get("external_id", "")
        if not tid:
            continue
        tactics = [p["phase_name"] for p in o.get("kill_chain_phases", []) if p.get("kill_chain_name") == "mitre-attack"]
        cats: list[str] = []
        for t in tactics:
            cats.extend(TACTIC_TO_CATS.get(t, []))
        defenses = mitigates.get(o["id"], [])
        detection = _clean(o.get("x_mitre_detection", ""), 400)
        out.append({
            "source": "ATT&CK",
            "id": tid,
            "name": o.get("name", ""),
            "group": tactics[0] if tactics else "other",
            "groups": tactics,
            "summary": _clean(o.get("description", ""), 400),
            "defenses": defenses[:4] or (["See detection guidance."] if detection else []),
            "detection": detection,
            "tools": tools_for(cats, f"{o.get('name','')} {o.get('description','')}", catalog, by_cat),
        })
    return out


def parse_capec(path: str, catalog: dict, by_cat: dict) -> list[dict]:
    # This CSV is spreadsheet-exported: every field (and the first header) is prefixed with a
    # literal apostrophe to force text. Parse with default quoting, then strip the apostrophes.
    def _v(row: dict, key: str) -> str:
        return (row.get(key) or row.get("'" + key) or "").lstrip("'").strip()
    out = []
    with open(path, encoding="utf-8-sig", errors="ignore", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rid = _v(row, "ID")
            status = _v(row, "Status").lower()
            name = _v(row, "Name")
            if not rid or not name or status in ("deprecated", "obsolete"):
                continue
            desc = _v(row, "Description")
            mit = _v(row, "Mitigations")
            # CAPEC packs multiple mitigations with ::-style separators
            mits = [_clean(m, 300) for m in re.split(r"::+|\n", mit) if m.strip() and m.strip() != "::"][:4]
            text = f"{name} {desc}"
            # word-level token set — substring matching wrongly tags short keys like "tor"
            # (inside "executor"/"directory"), "sql", "http", etc.
            words = set(re.findall(r"[a-z0-9]+", text.lower()))
            cats = []
            for kw, c in KW_TO_CAT.items():
                if (kw in words or (" " in kw and kw in text.lower())) and c not in cats:
                    cats.append(c)
            abstraction = _v(row, "Abstraction") or "Standard"
            out.append({
                "source": "CAPEC",
                "id": rid if rid.upper().startswith("CAPEC") else f"CAPEC-{rid}",
                "name": name,
                "group": abstraction,
                "groups": [abstraction],
                "summary": _clean(desc, 400),
                "defenses": mits,
                "detection": "",
                "tools": tools_for(cats, text, catalog, by_cat),
            })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", required=True)
    ap.add_argument("--capec", required=True)
    ap.add_argument("--catalog", default="spectranox_kali_tools.py")
    ap.add_argument("--out", default="defense-knowledge")
    args = ap.parse_args()

    catalog = load_catalog(args.catalog)
    by_cat: dict[str, list[str]] = defaultdict(list)
    for name, meta in catalog.items():
        by_cat[meta.get("category", "other")].append(name)

    entries = parse_attack(args.attack, catalog, by_cat) + parse_capec(args.capec, catalog, by_cat)
    os.makedirs(args.out, exist_ok=True)

    with open(os.path.join(args.out, "defense-knowledge.json"), "w", encoding="utf-8") as fh:
        json.dump({"generated_from": ["MITRE ATT&CK Enterprise (STIX)", "MITRE CAPEC (CSV)"],
                   "count": len(entries), "entries": entries}, fh, indent=1, ensure_ascii=False)

    # Per-group Markdown for the RAG document store.
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in entries:
        groups[(e["source"], e["group"])].append(e)
    docs_dir = os.path.join(args.out, "docs")
    os.makedirs(docs_dir, exist_ok=True)
    index = [f"# Spectranox Defensive Knowledge — {len(entries)} attack categories",
             "Authoritative defenses from MITRE ATT&CK (techniques + mitigations + detection) and "
             "MITRE CAPEC (attack patterns + mitigations), each mapped to the relevant Spectranox "
             "OS tools. Generated by build-defense-knowledge.py; not hand-written.\n"]
    for (src, grp), es in sorted(groups.items()):
        slug = re.sub(r"[^a-z0-9]+", "-", f"{src}-{grp}".lower()).strip("-")
        index.append(f"- **{src} / {grp}** — {len(es)} categories (`docs/{slug}.md`)")
        lines = [f"# Defending against {src} · {grp.replace('-', ' ').title()} ({len(es)} attack categories)\n"]
        for e in sorted(es, key=lambda x: x["id"]):
            lines.append(f"## {e['id']} — {e['name']}")
            lines.append(e["summary"])
            if e["defenses"]:
                lines.append("\n**Defenses:**")
                lines += [f"- {d}" for d in e["defenses"]]
            if e["detection"]:
                lines.append(f"\n**Detection:** {e['detection']}")
            if e["tools"]:
                lines.append(f"\n**Related Spectranox tools (detect / investigate / authorized test):** {', '.join(e['tools'])}")
            lines.append("")
        with open(os.path.join(docs_dir, f"{slug}.md"), "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
    with open(os.path.join(args.out, "INDEX.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(index) + "\n")

    by_src = defaultdict(int)
    for e in entries:
        by_src[e["source"]] += 1
    with_def = sum(1 for e in entries if e["defenses"])
    with_tools = sum(1 for e in entries if e["tools"])
    print(f"entries={len(entries)} by_source={dict(by_src)} with_defenses={with_def} with_tools={with_tools} "
          f"groups={len(groups)} docs={len(groups)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
