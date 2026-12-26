import base64
import binascii
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from registry import CATEGORY_LABELS, PROFILES, TOOLS, Target, tool_env

BASE = os.path.dirname(os.path.abspath(__file__))
REPORTS = os.path.join(BASE, "reports")
STATIC = os.path.join(BASE, "static")
AUDIT = os.path.join(BASE, "audit.log")
os.makedirs(REPORTS, exist_ok=True)

app = FastAPI(title="Artex Security Console")
app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.middleware("http")
async def basic_auth_guard(request, call_next):
    user = os.environ.get("ARTEX_USER", "")
    password = os.environ.get("ARTEX_PASS", "")
    if not user or not password:
        return await call_next(request)
    header = request.headers.get("authorization", "")
    if header.startswith("Basic "):
        try:
            raw = base64.b64decode(header[6:]).decode("utf-8")
            u, p = raw.split(":", 1)
        except (binascii.Error, UnicodeDecodeError, ValueError):
            u = p = ""
        if u == user and p == password:
            return await call_next(request)
    return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="Artex Security Console"'})

JOBS = {}
LOCK = threading.Lock()
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def audit(entry):
    entry["ts"] = now()
    with open(AUDIT, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def cmdline(exe, args):
    if exe.lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/d", "/c", exe] + args
    return [exe] + args


def probe(tool):
    exe = tool.resolve()
    if not exe:
        tool.available = False
        tool.version = "not installed"
        return
    tool.available = True
    args = list(tool.version_args or ["--version"])
    timed_out = False
    try:
        p = subprocess.Popen(cmdline(exe, args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, encoding="utf-8", errors="replace",
                             env=tool_env(), creationflags=CREATE_NO_WINDOW)
        try:
            out = p.communicate(timeout=25)[0] or ""
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
                out = p.communicate(timeout=10)[0] or ""
            except Exception:
                p.kill()
                out = ""
        if "Application Control policy" in out or "blocked this file" in out:
            tool.blocked = True
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        if timed_out:
            tool.version = "responds (timeout on version)"
        else:
            tool.version = lines[0][:120] if lines else "ok"
        if tool.id == "semgrep" and tool.available:
            core = os.path.join(os.environ.get("ARTEX_ROOT", r"D:\artex"), "_toolchain", "pipx",
                                "venvs", "semgrep", "Lib", "site-packages", "semgrep", "bin",
                                "semgrep-core.exe")
            try:
                rc = subprocess.run([core, "-version"], capture_output=True, timeout=20).returncode
                if rc != 0:
                    tool.available = False
                    tool.version = "engine failed (exit %s)" % rc
            except Exception:
                tool.available = False
                tool.version = "engine failed to start"
    except Exception as e:
        msg = str(e)
        if "Application Control policy" in msg or "blocked this file" in msg:
            tool.blocked = True
            tool.version = "blocked by Windows Application Control"
        else:
            tool.version = "installed (version check failed: %s)" % msg[:80]


def probe_all():
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(probe, TOOLS.values()))


@app.on_event("startup")
def startup():
    threading.Thread(target=probe_all, daemon=True).start()


class StartReq(BaseModel):
    profile: str = ""
    target: str
    authorization: bool = False
    wordlist: str = ""
    extra: str = ""
    tool: str = ""


def finding_stats(text):
    pats = {
        "critical": re.compile(r"\[critical\]|\bcritical\b", re.I),
        "high": re.compile(r"\[high\]|\bhigh\b|\bH S [A-Z]|\"type\": \"(?:AWS|Secret Keyword|JSON Web Token|Private Key|[^\"]*Token)\"|\[(?:Amazon_AWS_Access_Key_ID|AWS_API_Key|Firebase|Google_API_Key)\]", re.I),
        "medium": re.compile(r"\[medium\]|\bmedium\b|\bM S [A-Z]|Base64 High Entropy", re.I),
        "low": re.compile(r"\[low\]", re.I),
        "cve": re.compile(r"CVE-\d{4}-\d+", re.I),
    }
    counts = {k: 0 for k in pats}
    hits = []
    for line in text.splitlines():
        for k, p in pats.items():
            if p.search(line):
                counts[k] += 1
        if pats["critical"].search(line) or pats["high"].search(line):
            hits.append(line.strip()[:300])
    return counts, hits[:40]


def run_job(job_id):
    job = JOBS[job_id]
    job["status"] = "running"
    job["started"] = now()
    target = Target(job["target"], job.get("kind", ""))
    outdir = os.path.join(REPORTS, job_id)
    os.makedirs(outdir, exist_ok=True)
    agg = open(os.path.join(outdir, "job.log"), "w", encoding="utf-8", errors="replace")

    def emit(s):
        agg.write(s + "\n")
        agg.flush()

    for i, step in enumerate(job["steps"]):
        tid = step["tool"]
        tool = TOOLS.get(tid)
        step["status"] = "running"
        step["started"] = now()
        emit("\n" + "=" * 78)
        emit(f"[{i+1}/{len(job['steps'])}] {tool.name if tool else tid}")
        emit("=" * 78)
        exe = tool.resolve() if tool else None
        if not tool or not exe:
            step["status"] = "skipped"
            step["note"] = "tool not installed"
            emit("SKIPPED: tool not installed")
            continue
        if tool.available is False:
            step["status"] = "skipped"
            step["note"] = tool.version or "tool unavailable"
            emit("SKIPPED: " + step["note"])
            continue
        if tool.id in ("testssl", "sslyze") and not (target.scheme == "https" or target.port in (443, 8443, 9443)):
            step["status"] = "skipped"
            step["note"] = "target is not a TLS endpoint"
            emit("SKIPPED: target is not a TLS endpoint (use https:// or a 443/8443 port)")
            continue
        if tool.blocked:
            step["status"] = "skipped"
            step["note"] = "blocked by Windows Application Control"
            emit("SKIPPED: blocked by Windows Application Control policy")
            continue
        opts = {"outdir": outdir, "wordlist": job.get("wordlist", ""), "extra": job.get("extra", "")}
        try:
            args = tool.args(target, opts)
        except Exception as e:
            step["status"] = "error"
            step["note"] = f"bad arguments: {e}"
            emit(f"ERROR building arguments: {e}")
            continue
        logfile = os.path.join(outdir, f"{i+1:02d}-{tid}.log")
        start = time.time()
        deadline = start + float(job.get("timeout", 1800))
        emit("$ " + " ".join(cmdline(exe, args)))
        timed_out = False
        try:
            p = subprocess.Popen(cmdline(exe, args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding="utf-8", errors="replace", env=tool_env(),
                                 cwd=(target.raw if getattr(tool, "cwd_target", False) and os.path.isdir(target.raw) else outdir), creationflags=CREATE_NO_WINDOW)
            step["pid"] = p.pid
            lines = deque()
            eof = threading.Event()

            def _reader():
                try:
                    for line in p.stdout:
                        lines.append(line)
                finally:
                    eof.set()

            threading.Thread(target=_reader, daemon=True).start()
            with open(logfile, "w", encoding="utf-8", errors="replace") as lf:
                while True:
                    while lines:
                        line = lines.popleft()
                        lf.write(line)
                        lf.flush()
                        agg.write(line)
                        agg.flush()
                    if p.poll() is not None and not lines:
                        break
                    if eof.is_set() and not lines:
                        break
                    if time.time() > deadline:
                        timed_out = True
                        try:
                            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"],
                                           capture_output=True)
                        except Exception:
                            p.kill()
                        break
                    time.sleep(0.15)
            try:
                p.wait(timeout=15)
            except subprocess.TimeoutExpired:
                p.kill()
            step["exit"] = p.returncode
            findings_rc = {"testssl", "sslyze", "semgrep", "gitleaks", "trivy", "checkov", "kics", "horusec", "bandit", "grype", "nikto", "wapiti", "nuclei", "retire", "npm-audit"}
            if timed_out:
                step["status"] = "timeout"
                emit(f"TIMEOUT: step exceeded {int(deadline - start)}s")
            elif p.returncode == 0:
                step["status"] = "done"
            elif tool.id in findings_rc:
                head = ""
                try:
                    with open(logfile, encoding="utf-8", errors="replace") as hf:
                        head = hf.read(4000)
                except Exception:
                    pass
                if "FATAL" in head:
                    step["status"] = "finished-with-errors"
                    step["note"] = "tool aborted; see log"
                else:
                    step["status"] = "done"
                    step["note"] = "findings reported (exit %s)" % p.returncode
            else:
                step["status"] = "finished-with-errors"
        except Exception as e:
            step["status"] = "error"
            step["note"] = str(e)[:200]
            emit(f"ERROR: {e}")
        finally:
            step["seconds"] = round(time.time() - start, 1)
            step["finished"] = now()
            if os.path.exists(logfile):
                txt = open(logfile, encoding="utf-8", errors="replace").read()
                counts, hits = finding_stats(txt)
                step["counts"] = counts
                step["hits"] = hits
            if job.get("cancel"):
                emit("JOB CANCELLED")
                if step["status"] in ("running", "done", "finished-with-errors", "timeout"):
                    step["status"] = "cancelled"
                job["status"] = "cancelled"
                break

    agg.close()
    if job["status"] == "running":
        job["status"] = "done"
    job["finished"] = now()
    summary = {k: job.get(k) for k in ("id", "profile", "target", "status", "created", "started", "finished")}
    summary["steps"] = job["steps"]
    with open(os.path.join(outdir, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    with open(os.path.join(outdir, "report.html"), "w", encoding="utf-8") as f:
        f.write(render_report(summary, outdir))
    with open(os.path.join(outdir, "report-simple.html"), "w", encoding="utf-8") as f:
        f.write(render_simple(summary, outdir))
    audit({"action": "job_finish", "job": job_id, "status": job["status"]})


def esc(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def render_report(summary, outdir):
    rows = []
    for i, s in enumerate(summary["steps"]):
        counts = s.get("counts", {})
        hits = "\n".join(s.get("hits", []))
        logname = f"{i+1:02d}-{s['tool']}.log"
        logtxt = ""
        p = os.path.join(outdir, logname)
        if os.path.exists(p):
            logtxt = open(p, encoding="utf-8", errors="replace").read()
        rows.append(f"""
        <section class="step {esc(s['status'])}">
          <h2>{i+1}. {esc(s['tool'])} <span class="badge">{esc(s['status'])}</span></h2>
          <p class="meta">exit {esc(s.get('exit', '-'))} Â· {esc(s.get('seconds', '-'))}s
             Â· critical {counts.get('critical',0)} Â· high {counts.get('high',0)}
             Â· medium {counts.get('medium',0)} Â· CVEs {counts.get('cve',0)}</p>
          {'<pre class="hits">' + esc(hits) + '</pre>' if hits else ''}
          <details><summary>Full output</summary><pre>{esc(logtxt)}</pre></details>
        </section>""")
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Security report {esc(summary['id'][:8])}</title>
<style>
body{{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#0b1220;color:#e6edf7}}
header{{padding:28px 36px;background:linear-gradient(120deg,#10203a,#0b1220)}}
h1{{margin:0 0 6px;font-size:24px}} .meta{{color:#8fa3c0;font-size:13px}}
main{{padding:24px 36px;max-width:1100px}} .step{{background:#111a2e;border:1px solid #1e2c47;
border-radius:12px;padding:18px 22px;margin:16px 0}}
.step h2{{font-size:16px;margin:0 0 8px}} .badge{{font-size:11px;padding:3px 8px;border-radius:99px;
background:#22406b;margin-left:8px;text-transform:uppercase;letter-spacing:.4px}}
.badge.done{{background:#14532d}} .finished-with-errors{{border-color:#7c2d12}}
pre{{white-space:pre-wrap;word-break:break-word;font-size:12px;line-height:1.45;
background:#0a1120;border-radius:8px;padding:12px;max-height:360px;overflow:auto}}
.hits{{border-left:3px solid #b91c1c}} details summary{{cursor:pointer;color:#93c5fd;font-size:13px}}
</style></head><body>
<header><h1>Security assessment report</h1>
<p class="meta">Job {esc(summary['id'])} Â· profile {esc(summary['profile'])} Â·
target {esc(summary['target'])} Â· status {esc(summary['status'])} Â·
{esc(summary.get('started') or '')} â†’ {esc(summary.get('finished') or '')}</p></header>
<main>{''.join(rows)}
<p class="meta">Generated by Artex Security Console. Results are indicators, not proof;
validate findings before remediation.</p></main></body></html>"""


PLAIN_TOOLS = {
    "nuclei": ("Known-weakness scan", "looked for publicly known weaknesses and exposed files on the site"),
    "nuclei-headers": ("Browser security settings", "checked the security headers a browser relies on"),
    "nuclei-spring": ("Java framework exposure", "looked for Spring Boot management pages that should not be public"),
    "nikto": ("Web server check", "probed the web server for outdated software and risky defaults"),
    "wapiti": ("Web application fuzzing", "sent unexpected input to forms and parameters to trigger errors"),
    "feroxbuster": ("Hidden content discovery", "looked for files and folders that are not linked publicly"),
    "joomscan": ("CMS check", "checked the Joomla site and its add-ons for known problems"),
    "wafw00f": ("Firewall detection", "checked whether a web application firewall is in front of the site"),
    "arjun": ("Parameter discovery", "found hidden request parameters that may accept input"),
    "testssl": ("Encryption check", "checked the HTTPS certificate, protocols and cipher suites"),
    "sslyze": ("Encryption check", "checked the HTTPS certificate, protocols and cipher suites"),
    "nmap": ("Open port scan", "looked for network doors (ports) that are open on the host"),
    "rustscan": ("Open port scan", "looked for network doors (ports) that are open on the host"),
    "subfinder": ("Domain mapping", "found public sub-domains that belong to the organisation"),
    "amass": ("Domain mapping", "found public sub-domains and related infrastructure"),
    "dnsx": ("DNS records", "looked up the domain's public DNS records"),
    "httpx": ("Live web services", "confirmed which discovered hosts actually serve a website"),
    "trivy": ("Component vulnerability check", "compared software components and images against known vulnerability lists"),
    "grype": ("Component vulnerability check", "compared software components against known vulnerability lists"),
    "retire": ("JavaScript library check", "checked bundled JavaScript libraries for known vulnerabilities"),
    "npm-audit": ("Node dependency check", "checked installed Node packages for known vulnerabilities"),
    "detect-secrets": ("Secret search", "looked for passwords, API keys and tokens left in the code"),
    "gitleaks": ("Secret search", "looked for passwords, API keys and tokens left in the code"),
    "opengrep": ("Source code review", "looked for risky coding patterns such as injection or weak cryptography"),
    "semgrep": ("Source code review", "looked for risky coding patterns in the source code"),
    "bandit": ("Python code review", "looked for risky patterns in Python code"),
    "spotbugs": ("Java bytecode review", "inspected compiled Java code for bug and security patterns"),
    "javac": ("Build check", "compiled the Java source so it could be inspected"),
    "checkov": ("Infrastructure-as-code review", "checked deployment configuration files for unsafe settings"),
    "kics": ("Infrastructure-as-code review", "checked deployment configuration files for unsafe settings"),
    "horusec": ("Source code review", "looked for risky patterns and exposed secrets in the code"),
    "apkid": ("App fingerprint", "identified how the Android app was built and which protections it uses"),
    "apkleaks": ("App secret search", "searched the app package for embedded keys, URLs and service names"),
    "jadx": ("App decompilation", "unpacked the Android app so its code and resources can be reviewed"),
    "apktool": ("App unpacking", "unpacked the Android app's manifest and resources"),
    "zap": ("Web app baseline scan", "ran an automated baseline scan of the live web application"),
}

PLAIN_PROFILES = {
    "web-quick": ("Quick website check", "website",
                  "A fast, non-invasive check of a live website. Good first step for any site.",
                  "https://example.com"),
    "web-deep": ("Thorough website check", "website",
                 "A slower, deeper look at a live website, including hidden files and content.",
                 "https://example.com"),
    "react-web": ("Modern website check", "website",
                  "Checks a deployed React/Next.js-style site for security settings and known issues.",
                  "https://example.com"),
    "spring-api": ("Java / Spring website check", "website",
                   "Looks for exposed Spring Boot admin pages and common weaknesses in a live Java site.",
                   "https://example.com"),
    "api": ("API / web service check", "website",
            "Checks a web API for exposed endpoints, hidden parameters and security headers.",
            "https://api.example.com"),
    "tls": ("HTTPS / encryption check", "website",
            "Checks the site's certificate, encryption settings and whether older protocols are allowed.",
            "https://example.com"),
    "cms": ("Joomla site check", "website",
            "Checks a Joomla site and its add-ons for known problems and exposed admin paths.",
            "https://example.com"),
    "recon": ("Domain look-around", "domain",
              "Finds public sub-domains and services that belong to a domain name.",
              "example.com"),
    "network": ("Server / IP port check", "server",
                "Scans a server or IP address for open network doors (ports) and service versions.",
                "192.168.1.10"),
    "container": ("Container image check", "server",
                  "Checks a Docker container image's software packages for known vulnerabilities.",
                  "nginx:latest"),
    "java-app": ("Java project check", "code",
                 "Reads a Java project's source and compiled code, and checks its libraries for known issues.",
                 "D:\\path\\to\\java-project"),
    "react-app": ("React / Node project check", "code",
                  "Reads a React/Node project for vulnerable libraries, risky code and leaked secrets.",
                  "D:\\path\\to\\node-project"),
    "sast": ("Source code folder check", "code",
             "Scans a folder of source code for risky coding patterns and leaked secrets.",
             "D:\\path\\to\\source-folder"),
    "flutter-app": ("Android app file check", "app",
                    "Unpacks an Android app (.apk) and looks for embedded keys, URLs and weak protections.",
                    "D:\\path\\to\\app.apk"),
    "mobile": ("Android app quick check", "app",
               "A faster check of an Android app file for embedded secrets and build information.",
               "D:\\path\\to\\app.apk"),
}

PLAIN_CATEGORY_ADVICE = {
    "web": "Fix the configuration or software weaknesses listed in the technical report, then repeat the check.",
    "api": "Fix the exposed endpoints or input handling described in the technical report, then repeat the check.",
    "tls": "Update the web server's encryption settings (protocols, ciphers and certificate).",
    "network": "Close or restrict network ports that are not needed for the service.",
    "recon": "Review the publicly visible hosts and services and remove anything unintended.",
    "cloud": "Review the cloud configuration and apply least privilege and encryption.",
    "sast": "Have a developer fix the highlighted code patterns, rebuild, and re-test.",
    "container": "Update the base image and application packages, then rebuild the container.",
    "mobile": "Rebuild the app without embedded secrets and with updated libraries, then rescan.",
    "ad": "Review directory permissions and remove exposed credentials.",
    "cms": "Update the CMS and its plugins to current supported versions.",
    "osint": "Reduce publicly exposed information where it is not needed.",
}

PLAIN_TOOL_ADVICE = {
    "detect-secrets": "Rotate any real keys or passwords that were found, then remove them from the code.",
    "gitleaks": "Rotate any real keys or passwords that were found, then remove them from the code.",
    "apkleaks": "Rotate any real keys found in the app and remove them from the build.",
    "trivy": "Update the affected libraries or base image to a fixed version.",
    "grype": "Update the affected libraries or base image to a fixed version.",
    "retire": "Update the affected JavaScript libraries to a supported version.",
    "npm-audit": "Update the affected Node packages (npm audit fix) and re-test.",
    "nuclei-spring": "Disable or protect the management endpoints (actuator) from public access.",
    "nuclei-headers": "Add the missing browser security headers at the web server or application.",
    "zap": "Review the ZAP findings in the technical report and confirm each one.",
}


def _plain_status(step):
    st = step.get("status")
    counts = step.get("counts") or {}
    note = (step.get("note") or "").lower()
    if st == "skipped":
        if "blocked" in note:
            return "not-checked", "Not run - blocked by this PC's security policy."
        if "tls" in note:
            return "not-checked", "Not applicable - the target does not use HTTPS."
        if "not installed" in note or "unavailable" in note:
            return "not-checked", "Not run - the tool is not available on this machine."
        return "not-checked", "Not run."
    if st in ("error", "finished-with-errors", "timeout", "cancelled"):
        return "incomplete", "Did not complete - results from this check are incomplete."
    if counts.get("critical") or counts.get("high"):
        return "attention", "Found issues that usually need prompt attention."
    if counts.get("medium"):
        return "review", "Found issues that should be reviewed and fixed."
    if counts.get("low") or "findings reported" in note:
        return "review", "Reported minor findings or warnings."
    return "clear", "Nothing notable was reported."


def render_simple(summary, outdir):
    steps = summary["steps"]
    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "cve": 0}
    for s in steps:
        for k in totals:
            totals[k] += int((s.get("counts") or {}).get(k, 0))
    rows, advice, skipped = [], [], []
    for i, s in enumerate(steps):
        tid = s["tool"]
        label, purpose = PLAIN_TOOLS.get(tid, (tid, (TOOLS[tid].desc if tid in TOOLS else "ran a security check")))
        cls, text = _plain_status(s)
        if cls == "not-checked":
            skipped.append(label)
        if cls in ("attention", "review"):
            tip = PLAIN_TOOL_ADVICE.get(tid)
            if not tip:
                cat = TOOLS[tid].category if tid in TOOLS else ""
                tip = PLAIN_CATEGORY_ADVICE.get(cat, "Review this item in the technical report and decide on a fix.")
            if tip not in advice:
                advice.append(tip)
        examples = ""
        hits = [re.sub(r"\x1b\[[0-9;]*m", "", h).strip() for h in (s.get("hits") or [])]
        hits = [h for h in hits if h][:3]
        if hits and cls != "clear":
            examples = ("<details><summary>Examples seen (technical)</summary><pre>"
                        + esc("\n".join(h[:200] for h in hits)) + "</pre></details>")
        rows.append(f"""
        <tr class="r-{cls}">
          <td><b>{esc(label)}</b><br><span class="why">{esc(purpose)}</span></td>
          <td>{esc(text)}{examples}</td>
        </tr>""")

    if totals["critical"] or totals["high"]:
        verdict, vcls = "Issues need attention", "bad"
        lead = ("The automated checks found problems that are commonly exploited. "
                "Treat the highest-severity items first and confirm them with someone technical.")
    elif totals["medium"] or totals["cve"]:
        verdict, vcls = "Some items to review", "warn"
        lead = ("The checks completed and found issues worth fixing, but nothing was rated urgent. "
                "Review the list below and plan the fixes.")
    else:
        verdict, vcls = "No obvious problems found", "good"
        lead = ("The checks that could run did not report serious issues. This is not a guarantee - "
                "keep software updated and repeat the checks regularly.")
    if skipped:
        lead += " Note: %d check(s) could not run, so coverage is partial." % len(skipped)

    if advice:
        advice.append("Validate the flagged items before making changes; automated tools can produce false positives.")
    else:
        advice = ["Keep software and libraries updated.",
                  "Repeat these checks after significant changes or at least every few months.",
                  "Validate any future findings before acting on them."]

    checked = sum(1 for s in steps if s.get("status") not in ("skipped", "pending"))
    plain_rows = "".join(rows)
    advice_html = "".join(f"<li>{esc(a)}</li>" for a in advice)
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>Security summary {esc(summary['id'][:8])}</title>
<style>
body{{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#f5f7fb;color:#1b2436}}
main{{max-width:900px;margin:0 auto;padding:28px 28px 48px}}
header{{border-bottom:4px solid #1f4e8c;padding-bottom:14px;margin-bottom:20px}}
h1{{margin:0 0 4px;font-size:26px}} h2{{font-size:18px;margin:26px 0 8px}}
.meta{{color:#5b6b82;font-size:13px}}
.verdict{{border-radius:12px;padding:16px 20px;margin:18px 0;font-size:14px;line-height:1.5}}
.verdict b{{display:block;font-size:18px;margin-bottom:4px}}
.verdict.good{{background:#e6f6ec;border:1px solid #9ad9b0}} .verdict.warn{{background:#fff6e0;border:1px solid #f0cf7a}}
.verdict.bad{{background:#fdeaea;border:1px solid #eab0b0}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}}
.card{{flex:1 1 150px;background:#fff;border:1px solid #dce3ee;border-radius:10px;padding:12px 14px}}
.card b{{font-size:24px;display:block}} .card span{{font-size:12px;color:#5b6b82}}
table{{width:100%;border-collapse:collapse;background:#fff;border:1px solid #dce3ee;border-radius:10px;overflow:hidden}}
th,td{{text-align:left;padding:12px 14px;border-top:1px solid #e8edf5;font-size:13.5px;vertical-align:top}}
th{{background:#eef2f9;font-size:12px;letter-spacing:.3px;text-transform:uppercase;color:#41506a;border-top:0}}
.why{{color:#5b6b82;font-size:12px}}
tr.r-attention td:first-child{{box-shadow:inset 4px 0 #c0392b}} tr.r-review td:first-child{{box-shadow:inset 4px 0 #d68910}}
tr.r-clear td:first-child{{box-shadow:inset 4px 0 #2e8b57}} tr.r-incomplete td:first-child{{box-shadow:inset 4px 0 #7f8c8d}}
tr.r-not-checked td:first-child{{box-shadow:inset 4px 0 #bdc3c7}}
ul{{line-height:1.6}} pre{{white-space:pre-wrap;font-size:11.5px;background:#f0f3f8;padding:8px;border-radius:6px}}
details summary{{cursor:pointer;color:#1f4e8c;font-size:12px}}
.small{{color:#5b6b82;font-size:12px;line-height:1.5}}
@media print{{body{{background:#fff}} details{{display:none}}}}
</style></head><body><main>
<header><h1>Security check - plain-language summary</h1>
<p class="meta">Target: <b>{esc(summary['target'])}</b><br>
Assessment: {esc(summary['profile'])} &middot; Job {esc(summary['id'])} &middot; {esc(summary.get('started') or summary.get('created') or '')}</p></header>

<div class="verdict {vcls}"><b>{verdict}</b>{lead}</div>

<div class="cards">
  <div class="card"><b>{totals['critical'] + totals['high']}</b><span>items needing prompt attention</span></div>
  <div class="card"><b>{totals['medium']}</b><span>items to review soon</span></div>
  <div class="card"><b>{totals['cve']}</b><span>known-vulnerability references</span></div>
  <div class="card"><b>{checked}</b><span>checks completed (of {len(steps)})</span></div>
</div>

<h2>What we checked and what we found</h2>
<table><tr><th>Check</th><th>Result</th></tr>{plain_rows}</table>

<h2>What to do next</h2>
<ul>{advice_html}</ul>

<p class="small">These are automated indicators, not proof of a break-in or an exploit. A technical
report with commands, logs and exact findings is available next to this summary
(<code>report.html</code>). Counts above are signals from tool output, not a certified score.
{(" Checks not run: " + esc(", ".join(skipped)) + ".") if skipped else ""}</p>
</main></body></html>"""


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.get("/api/profiles")
def profiles():
    out = []
    for p in PROFILES:
        steps = []
        for t in p["steps"]:
            tool = TOOLS.get(t)
            steps.append({"tool": t, "name": tool.name if tool else t,
                          "available": bool(tool and tool.available and not tool.blocked),
                          "blocked": bool(tool and tool.blocked)})
        q = dict(p)
        q["steps_detail"] = steps
        plain_name, group, plain_desc, example = PLAIN_PROFILES.get(
            p["id"], (p["name"], "other", p["desc"], p.get("example", "")))
        q["plain_name"] = plain_name
        q["plain_desc"] = plain_desc
        q["group"] = group
        q["example"] = example
        q["recommended"] = p["id"] == "web-quick"
        out.append(q)
    return out


@app.get("/api/tools")
def tools():
    return [{
        "id": t.id, "name": t.name, "category": t.category, "desc": t.desc,
        "risk": t.risk, "available": bool(t.available and not t.blocked),
        "blocked": bool(t.blocked), "version": t.version, "target": t.target_kind,
        "category_label": CATEGORY_LABELS.get(t.category, t.category),
        "plain": PLAIN_TOOLS.get(t.id, (t.name, t.desc))[0],
    } for t in TOOLS.values()]


@app.get("/api/about")
def about():
    return {
        "permissions": [
            "No administrator rights are required for the default profiles.",
            "Admin (optional): raw SYN scans (-sS), packet capture, Wireshark/npcap, monitor-mode Wi-Fi, some host discovery.",
            "Docker Desktop is needed only for the container platform suites that were cloned (DefectDojo, Faraday, rengine, etc.).",
            "Windows Application Control (Smart App Control) blocks a few unsigned binaries here: grype, syft, kiterunner (kr). Sign them or turn SAC off to use them.",
            "Cloud tools need credentials you provide; nothing is stored by the console.",
        ],
        "safety": [
            "Bind address is 127.0.0.1 only; the console is not reachable from the network.",
            "Every job requires the authorization checkbox and is written to audit.log with time and target.",
            "Default profiles run non-destructive checks; active exploit tooling (sqlmap, commix, XSStrike, SSRFmap, Hydra, etc.) is never part of a profile and only exists in Expert mode.",
            "Targets must be systems you own or are explicitly authorized to test.",
        ],
        "versions": {"console": "1.0", "tools": len(TOOLS)},
    }


@app.post("/api/scan")
def start_scan(req: StartReq):
    if not req.authorization:
        raise HTTPException(400, "You must confirm you are authorized to test the target.")
    target = (req.target or "").strip()
    if not target or len(target) > 500:
        raise HTTPException(400, "Enter a valid target.")
    profile = next((p for p in PROFILES if p["id"] == req.profile), None)
    expert = req.tool not in ("", None)
    tool = None
    if expert:
        tool = TOOLS.get(req.tool)
        if not tool:
            raise HTTPException(400, "Unknown tool.")
        steps = [tool.id]
        profile_name = f"expert:{tool.id}"
        if tool.risk == "active" and not req.authorization:
            raise HTTPException(400, "Active testing requires explicit authorization.")
    elif profile:
        steps = list(profile["steps"])
        profile_name = profile["id"]
        if profile["target"] == "path":
            if not os.path.exists(target):
                raise HTTPException(400, "Path not found on this machine.")
    else:
        raise HTTPException(400, "Unknown profile.")

    job_id = uuid.uuid4().hex[:12]
    job = {
        "id": job_id, "profile": profile_name, "target": target,
        "kind": (profile["target"] if profile else tool.target_kind),
        "steps": [{"tool": s, "status": "pending"} for s in steps],
        "status": "queued", "created": now(), "started": None, "finished": None,
        "wordlist": req.wordlist.strip(), "extra": req.extra.strip(), "cancel": False,
    }
    with LOCK:
        JOBS[job_id] = job
    audit({"action": "job_start", "job": job_id, "profile": profile_name,
           "target": target, "tools": steps, "expert": expert})
    threading.Thread(target=run_job, args=(job_id,), daemon=True).start()
    return {"job": job_id}


@app.get("/api/jobs")
def list_jobs():
    return sorted([{k: j.get(k) for k in ("id", "profile", "target", "status", "created", "finished")}
                   for j in JOBS.values()], key=lambda x: x["created"], reverse=True)


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "No such job")
    return job


@app.get("/api/jobs/{job_id}/log")
def get_log(job_id: str, offset: int = 0):
    p = os.path.join(REPORTS, job_id, "job.log")
    if not os.path.exists(p):
        return {"text": "", "size": 0}
    data = open(p, "rb").read()
    chunk = data[offset:].decode("utf-8", "replace")
    return {"text": chunk, "size": len(data)}


@app.post("/api/jobs/{job_id}/cancel")
def cancel(job_id: str):
    job = JOBS.get(job_id)
    if not job:
        raise HTTPException(404, "No such job")
    job["cancel"] = True
    pid = next((s.get("pid") for s in job["steps"] if s.get("status") == "running" and s.get("pid")), None)
    if pid:
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    audit({"action": "job_cancel", "job": job_id})
    return {"ok": True}


@app.get("/api/jobs/{job_id}/report")
def get_report(job_id: str):
    p = os.path.join(REPORTS, job_id, "report.html")
    if not os.path.exists(p):
        raise HTTPException(404, "Report not ready")
    return FileResponse(p, filename=f"report-{job_id}.html")


@app.get("/api/jobs/{job_id}/report-simple")
def get_report_simple(job_id: str):
    outdir = os.path.join(REPORTS, job_id)
    p = os.path.join(outdir, "report-simple.html")
    if not os.path.exists(p):
        sm = os.path.join(outdir, "summary.json")
        if not os.path.exists(sm):
            raise HTTPException(404, "Report not ready")
        with open(sm, encoding="utf-8") as f:
            summary = json.load(f)
        with open(p, "w", encoding="utf-8") as f:
            f.write(render_simple(summary, outdir))
    return FileResponse(p, filename=f"report-{job_id}-plain.html")


@app.get("/api/health")
def health():
    return {"ok": True, "tools": len(TOOLS), "available": sum(1 for t in TOOLS.values() if t.available and not t.blocked)}


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("ARTEX_PORT", "8799"))
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


