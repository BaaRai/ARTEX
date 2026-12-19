# Artex Windows VAPT Suite

A self-contained collection of free/open-source security tools with a local web
console that anyone can use — no security background required.

This folder is the Windows suite. The rest of this repository is the separate,
self-hosted ARTEX platform (Go/Next.js); the two live side by side and do not
share code.

![Start screen](docs/ui-start.png)

## What it does

Pick what you have, type its address or folder, tick the permission box, and the
console runs a matching set of read-only checks:

| You have | Check | Example target |
|---|---|---|
| A live website | Quick or Thorough website check | `https://example.com` |
| A modern (React/Next) site | Modern website check | `https://example.com` |
| A Java / Spring site | Java / Spring website check | `https://example.com` |
| A web API | API / web service check | `https://api.example.com` |
| A Joomla site | Joomla site check | `https://example.com` |
| A domain | Domain look-around | `example.com` |
| A server or IP | Port check | `192.168.1.10` |
| A container image | Image vulnerability check | `nginx:latest` |
| Java source code | Java project check | `D:\work\my-app` |
| React/Node source code | React / Node project check | `D:\work\my-app` |
| Any source folder | Source code folder check | `D:\work\project` |
| An Android app file | Android app check | `D:\work\app.apk` |

Every finished job produces **two reports**:

- **Simple report** — a plain-language verdict, what was checked, what needs
  attention and what to do next. This is the default view for non-technical users.
- **Technical report** — per-tool status, exit codes, severity counts and full
  logs for IT staff.

Both are HTML files saved under `artex-ui\reports\<job-id>\`
(`report-simple.html` and `report.html`).

## Quick start (already installed)

1. Double-click **`START-ARTEX-UI.cmd`**.
2. The console opens at <http://127.0.0.1:8799>.
3. Choose a check, enter the target, tick the permission box, press **Start check**.
4. When it finishes, open the **simple report** first.

The console listens on `127.0.0.1` only. Set `ARTEX_USER` and `ARTEX_PASS`
environment variables to require a login (recommended if you expose it through a
tunnel or reverse proxy).

## Fresh install on Windows

The repository does not contain the tool binaries, cloned tool repositories or
wordlists. The installer scripts fetch them into `D:\artex` by default.

```powershell
# 1. Put this folder at D:\artex (or set ARTEX_ROOT to another location)
#    so that artex-ui\, install scripts and _toolchain\ end up there.

# 2. Runtime + tools (review each script before running)
powershell -ExecutionPolicy Bypass -File .\install-python.ps1
powershell -ExecutionPolicy Bypass -File .\install-go.ps1
powershell -ExecutionPolicy Bypass -File .\install-binaries.ps1
powershell -ExecutionPolicy Bypass -File .\clone-vapt-tools.ps1
powershell -ExecutionPolicy Bypass -File .\setup-wrappers.ps1

# 3. Console dependencies
D:\artex\_toolchain\venvs\ui\Scripts\python.exe -m pip install fastapi uvicorn

# 4. Start
.\START-ARTEX-UI.cmd
```

Notes:

- No administrator rights are required for the default checks. Raw SYN scans,
  packet capture and monitor-mode Wi-Fi need admin/Npcap and are not part of the
  default profiles.
- Windows Smart App Control blocks a few unsigned binaries (semgrep-core, ffuf,
  gitleaks, grype, kubescape, …). The suite reports them as **blocked** and uses
  working alternatives (for example OpenGrep instead of semgrep).
- Tool downloads require internet access and can take a while. Re-run
  `setup-wrappers.ps1` after installing new tools.

## Safety and legal

- Built-in profiles are read-only: they do not exploit or modify the target.
- Active tools (sqlmap, commix, XSStrike, Hydra, AD/cloud enumeration) are only
  reachable through **Advanced → single tool** and are clearly marked.
- The console refuses to start a job until you confirm you own the target or have
  written permission, and records target + time in `artex-ui\audit.log`.
- Scanner output can contain false positives and false negatives. Treat it as a
  first pass and have a qualified person validate anything important.

## Hosting and sharing

See `DEPLOY.md` for a Linux/Windows server setup, HTTPS reverse proxy, basic auth
and hardening checklist. For a quick temporary link from a Windows machine:

```powershell
ssh -T -o ServerAliveInterval=30 -o StrictHostKeyChecking=accept-new `
    -R 80:127.0.0.1:8799 nokey@localhost.run
```

Always set `ARTEX_USER`/`ARTEX_PASS` before exposing the console, and rotate the
password after sharing.

## Layout

```
windows-suite\
  START-ARTEX-UI.cmd        double-click launcher
  STOP-SHARING.cmd          stops the SSH tunnel
  artex-ui\                 FastAPI console (app.py, registry.py, static\)
  install-*.ps1             runtime/tool installers
  clone-vapt-tools.ps1      clones the upstream tool repositories
  setup-wrappers.ps1        builds the .cmd wrappers used by the registry
  DEPLOY.md                 server/hosting guide
  TEST-REPORT.md            self-test log (sanitized)
```

## Verification

`TEST-REPORT.md` records the last self-test: every profile was run against local
fixtures and expected results were confirmed; known environment limits (blocked
binaries, Maven rate limiting, missing SDKs) are listed there.

## License

This repository is licensed under AGPL-3.0; the suite follows the same license.