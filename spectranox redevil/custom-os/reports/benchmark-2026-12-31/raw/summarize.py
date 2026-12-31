#!/usr/bin/env python3
"""Reads out/*-live-*.txt and prints the comparison tables (median of the 2 GB rounds)."""
import glob, os, re, statistics, sys
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "out")
SYS = ("spectranox", "kali", "parrot")
def load(path):
    kv, t25 = {}, []
    for line in open(path, encoding="utf-8-sig", errors="replace"):
        line = line.strip()
        if line.startswith("t25|"):
            t25.append(line.split("|"))
        elif "=" in line and not line.startswith("t25_"):
            k, v = line.split("=", 1); kv.setdefault(k, v)
    return kv, t25
def num(v):
    m = re.match(r"\s*(-?\d+(\.\d+)?)", str(v)); return float(m.group(1)) if m else None
def med(vals):
    vals = [v for v in vals if v is not None]; return statistics.median(vals) if vals else None
def fmt(v, unit=""):
    return "n/a" if v is None else (f"{v:.0f}{unit}" if abs(v) >= 10 else f"{v:.1f}{unit}")
runs = {s: {} for s in SYS}
for s in SYS:
    for mem in (2048, 1024):
        runs[s][mem] = [load(p) for p in sorted(glob.glob(os.path.join(OUT, f"{s}-r*-live-{mem}.txt"))) if "bench_done=1" in open(p, encoding="utf-8-sig", errors="replace").read()]
KEYS = [("desktop_panel_started_at_s", "Desktop ready, seconds after start", " s"), ("mem_used_mb", "Memory used at rest", " MB"),
        ("mem_available_mb", "Memory still free for programs", " MB"), ("processes", "Processes running", ""),
        ("services_running", "Background services", ""), ("idle_cpu_percent", "Processor free at rest", " %"),
        ("terminal_first_start", "Terminal opens, first time", " ms"), ("terminal_second_start", "Terminal opens, again", " ms"),
        ("firefox_first_start", "Firefox opens, first time", " ms"), ("firefox_second_start", "Firefox opens, again", " ms"),
        ("mem_used_with_firefox_mb", "Memory used with Firefox open", " MB"), ("file_manager_start", "File manager opens", " ms"),
        ("packages", "Packages installed", ""), ("commands_on_path", "Commands available", ""), ("cpu_hash_300mb", "Test bed check: fixed sum job", " ms")]
for mem in (2048, 1024):
    print(f"\n## {mem} MB  (runs: " + ", ".join(f"{s} {len(runs[s][mem])}" for s in SYS) + ")")
    print("| Measure | " + " | ".join(SYS) + " |\n|---|---|---|---|")
    for k, label, unit in KEYS:
        row = []
        for s in SYS:
            vals = [kv.get(k) for kv, _ in runs[s][mem]]
            if any(v and "NO WINDOW" in v for v in vals): row.append("no window in 120 s" if all((v and "NO WINDOW" in v) for v in vals) else "/".join((v or "-")[:9] for v in vals))
            else:
                m = med([num(v) for v in vals]); spread = [num(v) for v in vals if num(v) is not None]
                row.append(fmt(m, unit) + (f" ({min(spread):.0f}-{max(spread):.0f})" if len(spread) > 1 else ""))
        print(f"| {label} | " + " | ".join(row) + " |")
    for k in ("failed_units", "session_type", "desktop", "kernel", "os", "login_manager", "swap_total_mb", "zram"):
        print(f"| {k} | " + " | ".join((runs[s][mem][0][0].get(k, "-") if runs[s][mem] else "-")[:48] for s in SYS) + " |")
    # tools
    print(f"\n### 25 tools at {mem} MB: time to start (first / again), processor time, peak memory, result")
    print("| Tool | " + " | ".join(SYS) + " |\n|---|---|---|---|")
    names = []
    for s in SYS:
        for _, t in runs[s][mem]:
            for r in t:
                if (r[1], r[2]) not in names: names.append((r[1], r[2]))
    def cell(s, tool, what):
        rows = [r for _, t in runs[s][mem] for r in t if r[1] == tool and r[2] == what]
        if not rows: return "-"
        if rows[0][6].startswith("not installed"): return "not installed"
        w = med([num(r[3]) for r in rows]); c = med([num(r[4]) for r in rows]); codes = sorted({r[6] for r in rows})
        extra = " ".join(sorted({r[7] for r in rows if len(r) > 7}))[:70]
        return f"{fmt(w,' ms')} / cpu {fmt(c,' ms')} / exit {','.join(codes)}" + (f" / {extra}" if extra else "")
    tools = []
    for n, w in names:
        if n not in tools: tools.append(n)
    for tool in tools:
        for what in [w for n, w in names if n == tool]:
            if what == "peak-memory-alone":
                vals = [" / ".join(sorted({r[5] for _, t in runs[s][mem] for r in t if r[1] == tool and r[2] == what})) or "-" for s in SYS]
                print(f"| {tool}: peak memory MB | " + " | ".join(vals) + " |")
            else:
                print(f"| {tool}: {what} | " + " | ".join(cell(s, tool, what) for s in SYS) + " |")
