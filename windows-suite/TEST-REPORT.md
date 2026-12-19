# Artex self-test report â€” 2026-12-20

I ran every profile and the expert path end to end against a local web server
(`http://127.0.0.1:8899`), sample source/tests, a real APK and public targets
(`example.com`, `alpine:3.19`). Everything below was executed through the running
console on port 8799 with basic auth, exactly as a user would.

## Result summary

| Profile | Job | Steps verified | Outcome |
|---|---|---|---|
| Website quick check | `9de5a2d6ca69` | wafw00f, nikto, nuclei, testssl (skipped: not TLS) | pass |
| Website deep | `9817b3f0b5cc` | wafw00f, nikto, nuclei, testssl (skipped: not TLS), feroxbuster, wapiti | pass |
| API | `c9d2846a9d72` | arjun, nuclei | pass |
| Domain recon | `bfe8b00041c7` | subfinder (blocked, auto-skip), dnsx, httpx | pass |
| Network / host | `de13e3b6250b` | nmap, rustscan | pass |
| TLS | `d92be34da1b2` + `cd17f13c5aa3` | testssl (exit 244 = findings), sslyze | pass |
| CMS | `d2df19ab97e7` | joomscan | pass |
| Source / SAST | `0d103adab4ac` | semgrep (auto-skip: engine broken), bandit, gitleaks (blocked, auto-skip), trivy, checkov | pass |
| Container / image | `92e7e57e8381` | trivy image alpine:3.19 (10 vulns: 2H/5M/3L) | pass |
| Mobile / APK | `bb02611385fb` | jadx (13.4 s), apktool (7.1 s), outputs in report folder | pass |
| Expert single tool | `d92be34da1b2`, `18f07ac6b8b8`, `6652a9f19d53` | sslyze, dnsx, nuclei + cancel | pass |
| Cancel mid-run | `6652a9f19d53` | nuclei stopped, step/job marked `cancelled` | pass |
| Java app (added) | `53011d9146d0` | javac, spotbugs+FindSecBugs (SECSQLIJDBC/SECOBDES/SECCI/SECMD5), opengrep, detect-secrets (AWS key); trivy aborted by Maven 429 | pass |
| Spring / API (added) | `b7d46533877a` | nuclei-spring (env/health exposed), arjun, wapiti, nuclei | pass |
| React app (added) | `9a1deaa55b27` | npm audit (1M/3H), retire (lodash CVEs), opengrep (JWT/XSS), detect-secrets (JWT) | pass |
| React website (added) | `03c1d79ebc4d` | nuclei-headers (10), nuclei, nikto, testssl (skipped), ZAP baseline | pass |
| Flutter / APK (added) | `259a46eb2f14` | apkid, apkleaks (AWS/Firebase), jadx, apktool | pass |

## Two reports per job

Every finished job writes **two** reports in its folder:

- `report.html` - technical: per-tool status, exit codes, severity counts, raw output.
- `report-simple.html` - plain language: an overall verdict, what each check looked for,
  what was found in non-technical terms, and what to do next (print-friendly).

Both are linked from the job card ("Technical report" / "Plain-language report").
The plain summary is generated from the same evidence; it calls out partial coverage
when checks were skipped or failed. Existing job folders were regenerated (48 reports).
A fresh expert run (`6a24f3602677`, detect-secrets on the React fixture) produced both
files, and `/api/jobs/<id>/report` plus `/api/jobs/<id>/report-simple` return 200 with
credentials and 401 without. The secrets scan now ignores `node_modules`, lockfiles and
build output, so only the real JWT in `src/App.jsx` is reported.


API/auth checks: `/api/health`, `/api/profiles`, `/api/tools`, `/`, `/static/index.html`,
`/api/jobs/<id>`, `/api/jobs/<id>/log`, `/api/jobs/<id>/report` all return 200 with
credentials and 401 without. Bad input returns 400 (missing path, unknown profile,
`authorization:false`) and 422 for an unknown tool id. Every job needs the
authorization checkbox and is written to `artex-ui\audit.log`.

## Bugs found and fixed during the test

1. **Jobs could hang forever after the tool exited** when its stdout pipe stayed
   open (seen with sslyze). The runner now also exits when the process is no longer
   running, and still hard-kills the process tree on timeout.
2. **Version probes leaked hung processes** (`sqlmap --version` Ã—10). Probes now use
   `Popen.communicate(timeout=25)` and kill the tree; a timeout shows
   â€œresponds (timeout on version)â€ instead of blocking health.
3. **Blocked programs were reported as generic errors.** The probe detects the
   Device Guard / Smart App Control message and the UI shows â€œblocked by Windowsâ€.
   Jobs now skip such tools instead of trying to run them.
4. **semgrep was â€œavailableâ€ but its engine is broken** (`semgrep-core` exits
   `0xC0F40002`). The probe validates the core binary and the SAST profile skips
   semgrep with the reason shown.
5. **Expert mode returned 422** because the UI sends an empty `profile`. The field
   is now optional.
6. **rustscan 2.4.1 rejected `--top 1000`** â†’ switched to `--range 1-1000`.
7. **dnsx failed** (`missing wordlist(w) flag required with domain(d) input`) â†’
   the host is written to `dnsx-in.txt` and dnsx runs with `-l`.
8. **wapiti module names were stale** (`http_errors`, `headers`, `files`â€¦) â†’ now
   uses valid 3.3 modules; the out-of-band `ssrf` module was dropped so scans stay
   self-contained. Verified exit 0 and JSON report.
9. **amass 5 requires a running engine** and fails standalone (`createSession 500`)
   â†’ removed from the Domain recon profile (still selectable as an expert tool).
10. **kubescape is now blocked** by App Control â†’ container profile uses trivy only.
11. **Target without a scheme** now defaults to `http://` when a non-TLS port is
    given (e.g. `127.0.0.1:8899`), `https://` otherwise.
12. **Cancelled step stayed â€œdoneâ€** â†’ it is relabelled `cancelled`.
13. **UI could poll two jobs at once** after switching jobs â†’ the old timer is
    cleared in `openJob`.
14. **OpenGrep rejected `--metrics`** (fork drops the flag) -> removed; scan runs clean.
15. **APKLeaks crashed on Windows** (thread race, quoted .bat via os.system, cp1252 on binary assets). Patched the venv copy: join threads before cleanup, guarded delete, `subprocess`-based jadx launch, utf-8 output and tolerant file reads.
16. **detect-secrets returned no findings** when run from the report folder (it only walks the working tree). Tool now runs inside the target directory; AWS/JWT secrets are detected.
17. **A tool that aborted (trivy `FATAL`, e.g. Maven 429) was shown as "findings reported"** -> non-zero exits whose log starts with `FATAL` are now marked `finished-with-errors`.

## Environment limits (not code bugs)

Windows Smart App Control / Device Guard blocks these unsigned Go binaries on this
machine: `ffuf`, `naabu`, `subfinder`, `kubescape`, `gitleaks`, `kerbrute` (plus
grype/syft/kiterunner at times). They show as â€œblocked by Windowsâ€ and profiles skip
them. `semgrep` cannot work until its engine runs (blocked core binary). Requires
admin or a code-signing/allow-list change.
Maven Central rate-limits this IP (`429`), so local `pom.xml` dependency scanning by trivy
can abort until the block clears; source/bytecode tools are unaffected. Node/Ruby/Go
lockfiles scan fine offline.

## What to run in the morning

1. `D:\artex\START-ARTEX-UI.cmd` (or use the running console at
   http://127.0.0.1:8799 â€” login `artex` / `<set ARTEX_PASS>`).
2. Open **Jobs** and click any job above to replay the log; **View report** opens
   the HTML report with per-tool output and extracted findings.
3. The public link `<your-tunnel-url>` stays up until
   `STOP-SHARING.cmd` is run or the machine sleeps; the subdomain changes on restart.
4. For server deployment see `DEPLOY.md`.

