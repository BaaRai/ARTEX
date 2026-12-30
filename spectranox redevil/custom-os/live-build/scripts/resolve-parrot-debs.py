#!/usr/bin/env python3
"""
Download & SHA256-verify Parrot-exclusive .deb packages (plus any Parrot-only shared libs)
from official https://deb.parrot.sh/parrot, then test Kali Rolling apt dependency compatibility
and compute exact disk footprints for all Parrot tool batches.
"""
import gzip
import hashlib
import json
import os
import re
import subprocess
import urllib.request

AUDIT_DIR = "/build/tool-audit"
DEB_DIR = "/build/parrot-debs"
PARROT_BASE = "https://deb.parrot.sh/parrot/"

# Curated Parrot-exclusive packages (safety-clean, real Parrot OS utilities)
PARROT_EXCLUSIVE_TARGETS = [
    "anonsurf",
    "anonsurf-cli",
    "anonsurf-gui",
    "zulucrypt-cli",
    "zulucrypt-gui",
    "zulumount-cli",
    "zulumount-gui",
    "zulupolkit",
    "encryptpad",
    "bluez-hcidump",
    "s3backer",
    "rtlsdr-scanner",
    "rocket",
    "logseq",
    "codium",
    "zed",
]

def parse_deb822(path):
    pkgs = {}
    cur, last = {}, None
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if not line.strip():
                if "Package" in cur:
                    pkgs[cur["Package"]] = cur
                cur, last = {}, None
            elif line[0] in (" ", "\t") and last:
                cur[last] += " " + line.strip()
            elif ":" in line:
                k, v = line.split(":", 1)
                cur[k.strip()] = v.strip()
                last = k.strip()
        if "Package" in cur:
            pkgs[cur["Package"]] = cur
    return pkgs

def load_kali_pkg_set():
    out = subprocess.check_output(["apt-cache", "pkgnames"], text=True, errors="replace")
    return set(line.strip() for line in out.splitlines() if line.strip())

def parse_deps(field):
    res = []
    if not field:
        return res
    for clause in field.split(","):
        alts = []
        for alt in clause.split("|"):
            name = re.sub(r"\s*\([^)]*\)", "", alt).strip().split(":")[0].strip()
            if name:
                alts.append(name)
        if alts:
            res.append(alts)
    return res

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def download_deb(pkg_meta):
    rel = pkg_meta["Filename"]
    expected = pkg_meta.get("SHA256", "").strip()
    fname = os.path.basename(rel)
    dest = os.path.join(DEB_DIR, fname)
    if os.path.exists(dest) and expected and sha256_file(dest) == expected:
        print(f"  [CACHED] {fname}")
        return dest
    url = PARROT_BASE + rel
    print(f"  [FETCH]  {fname} ({int(pkg_meta.get('Size', 0)) // 1024} KB) <- {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "SpectranoxOS-Builder/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
    if expected:
        actual = sha256_file(dest)
        if actual != expected:
            os.remove(dest)
            raise RuntimeError(f"SHA256 mismatch for {fname}: expected {expected}, got {actual}")
    return dest

def apt_dry_run(args):
    p = subprocess.run(
        ["apt-get", "install", "-s", "--no-install-recommends"] + args,
        capture_output=True, text=True
    )
    size_line = ""
    for line in (p.stdout + "\n" + p.stderr).splitlines():
        if "additional disk space will be used" in line or "Need to get" in line:
            size_line += line.strip() + " | "
    err_lines = [l for l in (p.stdout + "\n" + p.stderr).splitlines() if "Depends:" in l or "broken" in l or "Unable to" in l or "E:" in l]
    return p.returncode == 0, size_line.strip(" |"), err_lines[:5]

def main():
    os.makedirs(DEB_DIR, exist_ok=True)
    if not os.path.isdir("/var/lib/apt/lists") or len(os.listdir("/var/lib/apt/lists")) <= 2:
        subprocess.run(["apt-get", "update", "-qq"], check=True)
    parrot_pkgs = {}
    for comp in ("main", "contrib", "non-free"):
        p = os.path.join(AUDIT_DIR, f"parrot-echo-{comp}.Packages.gz")
        if os.path.exists(p) and os.path.getsize(p) > 0:
            parrot_pkgs.update(parse_deb822(p))
    kali_set = load_kali_pkg_set()

    # Recursively find all Parrot-only dependencies needed by our targets
    to_fetch = []
    seen = set()
    queue = list(PARROT_EXCLUSIVE_TARGETS)
    while queue:
        name = queue.pop(0)
        if name in seen or name not in parrot_pkgs:
            continue
        seen.add(name)
        to_fetch.append(name)
        for alts in parse_deps(parrot_pkgs[name].get("Depends", "")):
            # If none of the alternatives exist in Kali APT, pull the first alternative from Parrot repo
            if not any(a in kali_set for a in alts):
                if alts[0] in parrot_pkgs and alts[0] not in seen:
                    queue.append(alts[0])

    print(f"=== Downloading & SHA256-verifying {len(to_fetch)} Parrot-exclusive .deb packages ===")
    downloaded = {}
    for name in sorted(to_fetch):
        try:
            downloaded[name] = download_deb(parrot_pkgs[name])
        except Exception as exc:
            print(f"  [ERROR] {name}: {exc}")

    print("\n=== Testing Kali Rolling APT compatibility for each Parrot-exclusive package ===")
    # Group packages that depend on each other so dry-run checks groups accurately
    groups = {
        "anonsurf-cli": ["anonsurf", "anonsurf-cli"],
        "anonsurf-gui": ["anonsurf", "anonsurf-cli", "anonsurf-gui"],
        "zulucrypt-suite": [n for n in to_fetch if "zulu" in n],
        "encryptpad": ["encryptpad"],
        "bluez-hcidump": ["bluez-hcidump"],
        "s3backer": ["s3backer"],
        "rtlsdr-scanner": ["rtlsdr-scanner"],
        "rocket": ["rocket"],
        "logseq": ["logseq"],
        "codium": ["codium"],
        "zed": ["zed"],
    }
    compat_results = {}
    for gname, members in groups.items():
        paths = [downloaded[m] for m in members if m in downloaded]
        if not paths:
            compat_results[gname] = {"ok": False, "reason": "not downloaded"}
            continue
        ok, size_info, errs = apt_dry_run(paths)
        compat_results[gname] = {"ok": ok, "size": size_info, "errors": errs, "debs": [os.path.basename(x) for x in paths]}
        status = "COMPATIBLE" if ok else "NEEDS-ADAPT"
        print(f"  [{status:11s}] {gname:18s} | {size_info}")
        if not ok:
            for e in errs:
                print(f"      -> {e}")

    # Dry-run sizing for Batch B (32 Parrot-in-Kali-APT packages) & Batch C (Parrot tools in kali-everything)
    with open(os.path.join(AUDIT_DIR, "diff-report.json")) as f:
        rep = json.load(f)

    batch_b = sorted(set(e["kali_package"] for e in rep["in_kali_apt_not_kali_tools"]))
    ok_b, size_b, err_b = apt_dry_run(batch_b)
    print(f"\n=== Batch B (32 Parrot tools in Kali APT outside kali-tools-*) ===")
    print(f"  OK={ok_b} | {size_b}")
    if err_b:
        print("  Errors:", err_b)

    # Check Batch B without azure-cli & torbrowser-launcher (in case huge/GUI)
    batch_b_cli = [p for p in batch_b if p not in ("azure-cli", "torbrowser-launcher", "onionshare", "seahorse", "etherape", "sirikali")]
    ok_bc, size_bc, _ = apt_dry_run(batch_b_cli)
    print(f"  CLI-focused subset ({len(batch_b_cli)} pkgs): OK={ok_bc} | {size_bc}")

    batch_c_all = sorted(set(e["kali_package"] for e in rep["in_kali_everything_not_default"]))
    ok_c, size_c, err_c = apt_dry_run(batch_c_all)
    print(f"\n=== Batch C ({len(batch_c_all)} Parrot tools in kali-everything missing from kali-default) ===")
    print(f"  ALL {len(batch_c_all)} pkgs: OK={ok_c} | {size_c}")
    if err_c:
        print("  Errors:", err_c[:5])

    # Identify heaviest packages in Batch C (> 150MB installed size)
    heavy = []
    light = []
    for pkg in batch_c_all:
        p = subprocess.run(["apt-cache", "show", pkg], capture_output=True, text=True)
        sz = 0
        for line in p.stdout.splitlines():
            if line.startswith("Installed-Size:"):
                try:
                    sz = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
                break
        if sz > 150000:  # > 150 MB
            heavy.append((pkg, sz // 1024))
        else:
            light.append(pkg)
    print(f"  Heavy individual pkgs (>150MB): {heavy}")
    ok_cl, size_cl, err_cl = apt_dry_run(light)
    print(f"  Light/medium subset ({len(light)} pkgs): OK={ok_cl} | {size_cl}")
    if err_cl:
        print("  Errors:", err_cl[:5])

    with open(os.path.join(AUDIT_DIR, "compat-report.json"), "w", encoding="utf-8") as f:
        json.dump({
            "parrot_exclusive": compat_results,
            "batch_b": {"packages": batch_b, "ok": ok_b, "size": size_b, "errors": err_b},
            "batch_c_heavy": heavy,
            "batch_c_light": {"packages": light, "ok": ok_cl, "size": size_cl, "errors": err_cl},
        }, f, indent=2)

if __name__ == "__main__":
    main()
