#!/usr/bin/env python3
import json, subprocess

with open("/build/tool-audit/diff-report.json") as f:
    rep = json.load(f)

out = subprocess.check_output(["dpkg-query", "-W", "-f=${Status}\t${Package}\n"], text=True)
inst = set()
for line in out.splitlines():
    if line.startswith("install ok installed\t"):
        inst.add(line.split("\t", 1)[1].strip())

def stats(label, items, key):
    have = sorted(e[key] for e in items if e[key] in inst)
    miss = sorted(e[key] for e in items if e[key] not in inst)
    print(f"=== {label}: {len(have)}/{len(items)} installed, {len(miss)} remaining ===")
    if miss:
        print("  Remaining:", ", ".join(miss))

stats("Parrot-in-Kali-APT (outside kali-tools-*)", rep["in_kali_apt_not_kali_tools"], "kali_package")
stats("Parrot-in-kali-everything (missing from kali-default)", rep["in_kali_everything_not_default"], "kali_package")
stats("Parrot-in-kali-default", rep["in_kali_default"], "package")
