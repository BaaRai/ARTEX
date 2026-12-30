#!/usr/bin/env python3
"""
Authoritative Official Catalog Diff: Parrot OS (echo) vs Kali Linux (kali-rolling).
Parses official Parrot APT Packages.gz + Kali APT metadata to identify every Parrot OS
tool missing from Kali Linux (both missing from kali-linux-default and missing from Kali APT).
"""
import gzip
import json
import os
import re
import subprocess
from collections import defaultdict

AUDIT_DIR = "/build/tool-audit"

def parse_deb822_packages(text: str):
    pkgs = {}
    cur = {}
    last_key = None
    for line in text.splitlines():
        if not line.strip():
            if "Package" in cur:
                pkgs[cur["Package"]] = cur
            cur = {}
            last_key = None
            continue
        if line[0] in (" ", "\t"):
            if last_key:
                cur[last_key] = cur.get(last_key, "") + "\n" + line.strip()
        elif ":" in line:
            k, v = line.split(":", 1)
            k = k.strip()
            cur[k] = v.strip()
            last_key = k
    if "Package" in cur:
        pkgs[cur["Package"]] = cur
    return pkgs

def parse_dep_list(field: str):
    """Extract package names from Depends/Recommends/Suggests (keeping first alternative + tracking all)."""
    out = []
    if not field:
        return out
    for clause in field.split(","):
        clause = clause.strip()
        if not clause:
            continue
        alts = []
        for alt in clause.split("|"):
            name = re.sub(r"\s*\([^)]*\)", "", alt).strip()
            name = name.split(":")[0].strip()
            if name:
                alts.append(name)
        if alts:
            out.append(alts)
    return out

def load_parrot_packages():
    pkgs = {}
    for comp in ("main", "contrib", "non-free"):
        path = os.path.join(AUDIT_DIR, f"parrot-echo-{comp}.Packages.gz")
        if os.path.exists(path) and os.path.getsize(path) > 0:
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                p = parse_deb822_packages(f.read())
                pkgs.update(p)
    return pkgs

def load_kali_packages():
    raw = subprocess.check_output(["apt-cache", "dumpavail"], text=True, errors="replace")
    return parse_deb822_packages(raw)

def expand_meta(pkgs, root_names, include_recommends=True):
    """Expand metapackages recursively (only expanding kali-*/parrot-* metas, stopping at leaf tools)."""
    visited = set()
    leaf_by_cat = defaultdict(set)
    queue = [(r, r) for r in root_names if r in pkgs]

    while queue:
        pkg_name, category = queue.pop(0)
        if (pkg_name, category) in visited:
            continue
        visited.add((pkg_name, category))
        meta = pkgs.get(pkg_name)
        if not meta:
            continue
        fields = [meta.get("Depends", "")]
        if include_recommends:
            fields.append(meta.get("Recommends", ""))
        for fld in fields:
            for alts in parse_dep_list(fld):
                primary = alts[0]
                if primary.startswith(("parrot-tools-", "parrot-meta-", "kali-tools-", "kali-linux-")) and primary in pkgs:
                    # Keep specific sub-category name
                    subcat = primary
                    queue.append((primary, subcat))
                else:
                    leaf_by_cat[category].add(tuple(alts))
    return leaf_by_cat

def main():
    os.makedirs(AUDIT_DIR, exist_ok=True)
    print("Loading Parrot OS (echo) official Packages.gz...")
    parrot_pkgs = load_parrot_packages()
    print(f"  Loaded {len(parrot_pkgs)} Parrot OS packages.")

    print("Loading Kali Linux Rolling official APT catalog...")
    kali_pkgs = load_kali_packages()
    print(f"  Loaded {len(kali_pkgs)} Kali Rolling packages.")

    # Find all Parrot tool/security/privacy/crypto metapackages
    parrot_metas = sorted([
        p for p in parrot_pkgs
        if p.startswith(("parrot-tools-", "parrot-meta-")) or p in ("anonsurf", "anonsurf-cli", "anonsurf-gui", "parrot-privacy")
    ])
    print("\nParrot OS official metapackages found:")
    for m in parrot_metas:
        desc = parrot_pkgs[m].get("Description", "").splitlines()[0]
        print(f"  - {m}: {desc}")

    # Expand Parrot Security toolset: parrot-tools-* + parrot-meta-crypto + parrot-meta-privacy + anonsurf
    target_parrot_roots = [
        p for p in parrot_metas
        if p.startswith("parrot-tools-")
        or p in ("parrot-meta-crypto", "parrot-meta-privacy", "parrot-meta-sdr", "parrot-meta-automotive", "parrot-privacy")
    ]
    parrot_by_cat = expand_meta(parrot_pkgs, target_parrot_roots, include_recommends=True)

    # Also explicitly track anonsurf packages
    for extra in ("anonsurf", "anonsurf-cli", "anonsurf-gui"):
        if extra in parrot_pkgs:
            parrot_by_cat["parrot-privacy-anonsurf"].add((extra,))

    # Expand Kali toolsets
    kali_default_map = expand_meta(kali_pkgs, ["kali-linux-default"], include_recommends=True)
    kali_large_map = expand_meta(kali_pkgs, ["kali-linux-large"], include_recommends=True)
    kali_everything_map = expand_meta(kali_pkgs, ["kali-linux-everything"], include_recommends=True)
    all_kali_tool_metas = [p for p in kali_pkgs if p.startswith("kali-tools-")]
    kali_tools_map = expand_meta(kali_pkgs, all_kali_tool_metas, include_recommends=True)

    def flatten_names(cat_map):
        s = set()
        for alts_set in cat_map.values():
            for alts in alts_set:
                for a in alts:
                    s.add(a)
        return s

    kali_default_set = flatten_names(kali_default_map)
    kali_large_set = flatten_names(kali_large_map)
    kali_everything_set = flatten_names(kali_everything_map) | flatten_names(kali_tools_map)
    kali_all_apt_set = set(kali_pkgs.keys())

    # Flatten unique Parrot tools with their categories
    parrot_tool_cats = defaultdict(list)
    parrot_tool_alts = {}
    for cat, alts_set in sorted(parrot_by_cat.items()):
        for alts in sorted(alts_set):
            primary = alts[0]
            if primary.startswith("parrot-"):
                # Keep real parrot utilities (e.g., parrot-menu / parrot-privacy excluded if pure desktop branding)
                if primary in ("parrot-tools-full", "parrot-core", "parrot-interface", "parrot-interface-full", "parrot-desktop-mate", "parrot-desktop-kde"):
                    continue
            if cat not in parrot_tool_cats[primary]:
                parrot_tool_cats[primary].append(cat)
            parrot_tool_alts[primary] = list(alts)

    in_kali_default = []
    in_kali_everything_not_default = []
    in_kali_apt_not_kali_tools = []
    missing_from_kali_apt = []

    for tool in sorted(parrot_tool_cats.keys()):
        alts = parrot_tool_alts[tool]
        pmeta = parrot_pkgs.get(tool, {})
        entry = {
            "package": tool,
            "alternatives": alts,
            "categories": parrot_tool_cats[tool],
            "version_parrot": pmeta.get("Version", ""),
            "filename_parrot": pmeta.get("Filename", ""),
            "size_parrot": int(pmeta.get("Size", "0") or 0),
            "homepage": pmeta.get("Homepage", ""),
            "description": (pmeta.get("Description", "") or "").splitlines()[0] if pmeta.get("Description") else "",
        }
        if any(a in kali_default_set for a in alts):
            in_kali_default.append(entry)
        elif any(a in kali_everything_set for a in alts):
            matched = [a for a in alts if a in kali_everything_set][0]
            entry["kali_package"] = matched
            in_kali_everything_not_default.append(entry)
        elif any(a in kali_all_apt_set for a in alts):
            matched = [a for a in alts if a in kali_all_apt_set][0]
            entry["kali_package"] = matched
            in_kali_apt_not_kali_tools.append(entry)
        else:
            missing_from_kali_apt.append(entry)

    report = {
        "counts": {
            "parrot_repo_total": len(parrot_pkgs),
            "kali_repo_total": len(kali_pkgs),
            "kali_default_tools": len(kali_default_set),
            "kali_large_tools": len(kali_large_set),
            "kali_everything_tools": len(kali_everything_set),
            "parrot_security_tools_total": len(parrot_tool_cats),
            "already_in_kali_default": len(in_kali_default),
            "in_kali_everything_not_default": len(in_kali_everything_not_default),
            "in_kali_apt_not_kali_tools": len(in_kali_apt_not_kali_tools),
            "missing_from_kali_apt_completely": len(missing_from_kali_apt),
        },
        "parrot_metapackages": parrot_metas,
        "in_kali_default": in_kali_default,
        "in_kali_everything_not_default": in_kali_everything_not_default,
        "in_kali_apt_not_kali_tools": in_kali_apt_not_kali_tools,
        "missing_from_kali_apt": missing_from_kali_apt,
    }

    with open(os.path.join(AUDIT_DIR, "diff-report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\n================ OFFICIAL DIFF SUMMARY ================")
    for k, v in report["counts"].items():
        print(f"  {k:38s}: {v}")

    print("\n--- MISSING FROM KALI APT COMPLETELY (PARROT-EXCLUSIVE) ---")
    for e in missing_from_kali_apt:
        print(f"  - {e['package']:32s} [{', '.join(e['categories'])}] :: {e['description']}")

    print("\n--- IN KALI APT BUT NOT IN KALI-TOOLS METAPACKAGES ---")
    for e in in_kali_apt_not_kali_tools:
        print(f"  - {e['package']:32s} (kali: {e['kali_package']}) [{', '.join(e['categories'])}] :: {e['description']}")

    print("\n--- IN KALI-EVERYTHING BUT MISSING FROM KALI-DEFAULT ---")
    for e in in_kali_everything_not_default:
        print(f"  - {e['package']:32s} (kali: {e['kali_package']}) [{', '.join(e['categories'])}]")

if __name__ == "__main__":
    main()
