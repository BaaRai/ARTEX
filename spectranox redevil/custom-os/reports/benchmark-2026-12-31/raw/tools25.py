#!/usr/bin/env python3
"""The same 25 widely used security tools on each system: for every tool, how long it takes to
start (first time and again), how much processor time and memory it uses, and whether it ends
without an error. Tools with a built-in self-test or a harmless job on this machine itself also
run that. Nothing outside this machine is touched (the network cable is unplugged).
Prints: t25|tool|what|wall_ms|cpu_ms|peak_mb|exit"""
import os, resource, shutil, subprocess, sys, time

def run(tool, what, cmd, limit=180):
    exe = shutil.which(cmd[0])
    if not exe:
        print(f"t25|{tool}|{what}|-|-|-|not installed", flush=True); return
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.monotonic()
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=limit)
        code = str(p.returncode); tail = (p.stdout or b"")[-2000:].decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        code = f"timeout {limit}s"; tail = ""
    wall = (time.monotonic() - t0) * 1000
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = ((after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)) * 1000
    # ru_maxrss of the children is a running maximum: it is this tool's peak only when it grew
    peak = after.ru_maxrss / 1024 if after.ru_maxrss > before.ru_maxrss else -1
    note = ""
    if what == "john-selftest":
        for line in tail.splitlines():
            if "c/s" in line: note = "|" + " ".join(line.split())[:60]
    if what == "aircrack-selftest":
        for line in tail.replace("\r", "\n").splitlines():
            if "k/s" in line: note = "|" + " ".join(line.split())[:40]
    if code not in ("0",) and not note:
        lines = [l.strip() for l in tail.splitlines() if l.strip()]
        if lines: note = "|said: " + lines[-1].replace("|", "/")[:110]
    print(f"t25|{tool}|{what}|{wall:.0f}|{cpu:.0f}|{peak:.0f}|{code}{note}", flush=True)

def peak_of(cmd, limit=180):
    """Peak memory of one command, measured in a fresh helper so earlier tools do not hide it."""
    code = ("import resource,subprocess,sys\n"
            "try:\n subprocess.run(sys.argv[1:],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=%d)\n"
            "except Exception: pass\n"
            "print(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss//1024)" % limit)
    try:
        return subprocess.run([sys.executable, "-c", code] + cmd, stdout=subprocess.PIPE, timeout=limit + 20).stdout.decode().strip()
    except Exception:
        return "-"

START = [
    ("nmap", ["nmap", "--version"]), ("metasploit", ["msfconsole", "-q", "-x", "version; exit"]),
    ("sqlmap", ["sqlmap", "--version"]), ("john", ["john", "--list=build-info"]), ("hashcat", ["hashcat", "--version"]),
    ("hydra", ["hydra", "-h"]), ("aircrack-ng", ["aircrack-ng", "--help"]), ("nikto", ["nikto", "-Version"]),
    ("gobuster", ["gobuster", "--help"]), ("dirb", ["dirb"]), ("wpscan", ["wpscan", "--version"]),
    ("wireshark", ["tshark", "--version"]), ("burpsuite", ["burpsuite", "--version"]),
    ("searchsploit", ["searchsploit", "--help"]), ("whatweb", ["whatweb", "--version"]), ("ffuf", ["ffuf", "-V"]),
    ("enum4linux", ["enum4linux", "-h"]), ("netexec", ["netexec", "--version"]), ("tcpdump", ["tcpdump", "--version"]),
    ("masscan", ["masscan", "--version"]), ("amass", ["amass", "-version"]), ("theharvester", ["theHarvester", "-h"]),
    ("recon-ng", ["recon-ng", "--version"]), ("binwalk", ["binwalk", "--help"]), ("radare2", ["radare2", "-v"]),
]
if not shutil.which("netexec") and shutil.which("crackmapexec"):
    START = [(n, (["crackmapexec", "--version"] if n == "netexec" else c)) for n, c in START]
print(f"t25_start_epoch={int(time.time())}", flush=True)
for name, cmd in START:
    run(name, "start-first", cmd)
for name, cmd in START:
    run(name, "start-again", cmd)
for name, cmd in START:
    if shutil.which(cmd[0]):
        print(f"t25|{name}|peak-memory-alone|-|-|{peak_of(cmd)}|-", flush=True)
# jobs on this machine itself, the same on every system
run("nmap", "scan-own-machine-1000-ports", ["nmap", "-sT", "-n", "-p", "1-1000", "127.0.0.1"])
run("john", "john-selftest", ["john", "--test=5", "--format=raw-sha256"])
run("aircrack-ng", "aircrack-selftest", ["aircrack-ng", "-S", "-Z", "8"], limit=60)
run("radare2", "analyse-own-file", ["radare2", "-q", "-c", "aa;afl~?", "/bin/ls"])
run("binwalk", "look-into-own-file", ["binwalk", "/bin/bash"])
run("hashcat", "self-benchmark", ["hashcat", "-b", "-m", "1400", "--quiet"], limit=120)
run("tshark", "list-interfaces", ["tshark", "-D"])
print(f"t25_end_epoch={int(time.time())}", flush=True)
