#!/usr/bin/env python3
"""Measure real download & unpacked disk sizes (MB) for Parrot tool batches on Kali Rolling."""
import glob, json, re, subprocess

def measure(label, args):
    # Use apt-get --print-uris + dry-run with -o Dir::Cache to parse real size via python-apt or apt-get --assume-no
    p = subprocess.run(
        ["apt-get", "install", "--no-install-recommends", "--assume-no"] + args,
        capture_output=True, text=True, env={"DEBIAN_FRONTEND": "noninteractive", "LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    )
    out = p.stdout + "\n" + p.stderr
    dl = next((l.strip() for l in out.splitlines() if "Need to get" in l), "n/a")
    disk = next((l.strip() for l in out.splitlines() if "additional disk space will be used" in l or "disk space will be freed" in l), "n/a")
    err = next((l.strip() for l in out.splitlines() if l.startswith("E:")), "")
    print(f"[{label}] ({len(args)} targets)\n  DL  : {dl}\n  DISK: {disk}")
    if err:
        print(f"  ERR : {err}")

with open("/build/tool-audit/diff-report.json") as f:
    rep = json.load(f)

debs = sorted(glob.glob("/build/parrot-debs/*.deb"))
measure("Phase A: All 19 Parrot-exclusive .debs + afl++/readpe/apktool", debs + ["afl++", "readpe", "apktool"])

batch_b = sorted(set(e["kali_package"] for e in rep["in_kali_apt_not_kali_tools"]))
measure("Phase B: All 32 Parrot tools in Kali APT outside kali-tools-*", batch_b)

# Split Batch C by category (excluding any unsafe C2/exploitation frameworks if desired, or check categories)
by_cat = {}
for e in rep["in_kali_everything_not_default"]:
    cat = e["categories"][0]
    by_cat.setdefault(cat, []).append(e["kali_package"])

for cat in sorted(by_cat):
    measure(f"Phase C [{cat}]", sorted(set(by_cat[cat])))
