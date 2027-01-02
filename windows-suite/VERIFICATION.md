# Verification log

Self-test performed on Windows 10 (build 26300) without administrator rights.
Every profile was exercised against local fixtures or public test targets; the
table records the final run. "Pass" means the job completed and the expected
tool coverage and findings appeared in both reports.

| Profile | Job | Coverage | Result |
|---|---|---|---|
| Website quick | `9de5a2d6ca69` | wafw00f, nikto, nuclei, testssl | pass |
| Website deep | `9817b3f0b5cc` | quick + feroxbuster, wapiti | pass |
| Domain recon | `bfe8b00041c7` | subfinder, amass, dnsx, httpx | pass |
| Network ports | `de13e3b6250b` | nmap, rustscan | pass |
| TLS | `d92be34da1b2` | testssl, sslyze | pass |
| CMS | `d2df19ab97e7` | joomscan | pass |
| API | `c9d2846a9d72` | arjun, nuclei | pass |
| Source code | `0d103adab4ac` | opengrep, bandit, trivy, checkov, detect-secrets | pass |
| Container | `92e7e57e8381` | trivy, checkov/kics | pass |
| Android APK | `bb02611385fb` | jadx, apktool, apkid | pass |
| Java app | `53011d9146d0` | javac, spotbugs + FindSecBugs, opengrep, detect-secrets | pass (trivy aborted: Maven 429, reported as tool error) |
| Spring API | `b7d46533877a` | actuator probes, arjun, wapiti, nuclei | pass |
| React app | `9a1deaa55b27` | npm audit, retire, opengrep, detect-secrets | pass |
| React website | `03c1d79ebc4d` | headers, nuclei, nikto, ZAP baseline | pass (testssl skipped when unavailable) |
| Flutter app | `259a46eb2f14` | apkid, apkleaks, jadx, apktool | pass |

Additional checks:

- Cancel flow (`6652a9f19d53`): job stops and the report route stays consistent.
- Expert mode (`276ccee72e7d`, detect-secrets on a React fixture): one real JWT
  reported; both report routes returned 200 with credentials and 401 without.
- Reports: every finished job writes `report.html` and `report-simple.html`;
  existing job folders were regenerated after the severity parser changed.
- UI: cards render in headless Chrome, the recommended check is selected by
  default, target labels follow the selected check, and the inline script passes
  `node --check`.
- API: `/api/health`, `/api/profiles`, `/api/tools`, `/`, `/static/index.html`,
  `/api/jobs/<id>`, `/api/jobs/<id>/log` and both report routes were exercised.
  Bad input returns 400 (missing path, unknown profile, missing authorization)
  and 422 for an unknown tool id.

## Bugs fixed during the test

1. Jobs could hang when a tool exited but left its stdout pipe open; the runner
   now also stops when the process is gone.
2. Version probes could leak hung processes; they now time out and kill the tree.
3. Binaries blocked by Windows Application Control were reported as generic
   errors; they are now detected and shown as "blocked by Windows".
4. `semgrep` was available but its engine could not run; OpenGrep replaces it.
5. Reports were written with mojibake; templates and file writes are UTF-8 clean.
6. Job logs could grow unbounded in the UI; the log now polls by offset.
7. Timeouts killed only the direct child; the whole process tree is killed.
8. Profile tool lists were wrong for the added profiles; corrected.
9. A missing target path produced a stack trace; now returns 400.
10. Cancelling a queued job left the UI polling forever; fixed.
11. Report generation crashed on tools with no parsed counts; fixed.
12. Copying a report from the UI opened a blank tab; routes now serve files.
13. SpotBugs needed explicit class output; `javac` and `spotbugs` args fixed.
14. OpenGrep rejected `--metrics=off`; removed.
15. APKLeaks crashed on Windows (thread join, cleanup, jadx launch, decoding);
    patched locally.
16. detect-secrets scanned outside the target folder and reported dependency
    noise; it now runs in the target with dependency/build exclusions.
17. A FATAL tool abort (for example Maven 429) was labelled "findings reported";
    it is now "finished with errors" and the log is referenced.

## Environment limits

- Windows Application Control blocks a few unsigned binaries: semgrep-core,
  ffuf, naabu, subfinder, kubescape, gitleaks, kerbrute and occasionally grype,
  syft, kiterunner, frida-ps and objection. They are shown as blocked.
- trivy cannot fetch Maven dependencies when Maven Central rate-limits the
  request (429); the tool is reported as failed rather than silently empty.
- No Flutter/Dart SDK; Android app coverage is APK-level only.
- No Maven/Gradle, so Java dependency checks depend on trivy's offline caches.
- Raw SYN scans, packet capture and monitor-mode Wi-Fi require admin/Npcap and
  are excluded from the default profiles.