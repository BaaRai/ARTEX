# Roadmap

Status legend:

- **Delivered** — on this branch and verified in the running stack.
- **Available** — already supported; enable it with configuration, no code change.
- **Next** — high value, low effort; the recommended order.
- **Later** — useful but needs hardware, a Linux host or an external integration.
- **Linux-only** — depends on host features Docker Desktop on Windows does not expose.

See [QUICKSTART.md](QUICKSTART.md) for the operator path and
[Architecture.md](Architecture.md) for topology, service URLs and the full
optional-services table.

## Delivered

| Item | Notes |
|---|---|
| **bbot passive recon sidecar** | `docker-compose.bbot.yml`, `Dockerfile.bbot`, typed `bbot_*` tools with Task Scope checks, Engagements → Recon page, output written into the task workspace for `ingest_bbot`. |
| **Ghidra sidecar** | `docker-compose.ghidra.yml`, 7 `ghidra_*` tools, hardened internal sidecar. |
| **Shared browser** | `ARTEX_SHARED_BROWSER=true`; live view/take-over plus browser MCP tools in sandbox mode. |
| **Extended worker toolset** | Nuclei, httpx, subfinder, katana, dalfox, sqlmap, bbot and Playwright CLI/Chromium in `artex-worker-tools:local`; 4 GB worker memory. |
| **Architecture + operator docs** | `Architecture.md` (topology, flow, URLs, networks/volumes), `QUICKSTART.md`, `docs/bbot.md`. |

## Next (P1)

| Item | Why | Done when |
|---|---|---|
| **Local LLM profile** | Privacy/cost; no task data leaves the host. | Ollama/vLLM profile added; model list and connection test pass; one scoped task completes with proof. |
| **Telegram chat bridge** | Check on long tasks and approve from a phone. | Bot shows **Online**; a task can be started, followed and approved from an allowed chat. |
| **Notifications** | Get findings/task state without watching the UI. | At least one channel (Telegram, Slack, Teams, DingTalk, Feishu, WeCom, email or webhook) delivers a task/finding event with filters. |
| **Backups on a schedule** | A pentest store is evidence; losing it loses the engagement. | `scripts/backup.sh --with-data` runs on a schedule, rotation verified, one restore rehearsed. |

## Next (P2)

| Item | Why | Done when |
|---|---|---|
| **REA MCP container** | Mobile/APK work: JADX, static surface, Frida/ADB. | `artex-mcp-rea:local` built, runner profile registered, `rea` visible to an agent, a synthetic APK analyzed from `/workspace`. |
| **Android ADB path** | Reach a real device/emulator without exposing a second port. | `ARTEX_ADB_ENDPOINTS` + `ARTEX_ADB_SERIAL` set; `adb devices` in the worker shows only that serial; `adb forward`/Frida works; another serial is refused. |
| **Remote MCP tooling** | Bring Burp/ZAP/internal APIs into the agent. | A Streamable HTTP or SSE MCP server is registered, tools discover in a task, and egress/scope rules still apply. |

## Later

| Item | Why | Constraint |
|---|---|---|
| **Egress-guard allowlist** | Strongest containment: host-firewall allowlist for panel/sidecar egress. | Linux host with `NET_ADMIN`; not usable from Docker Desktop Windows. |
| **KVM-accelerated Android emulator** | Native-speed emulator in the worker. | Linux host exposing `/dev/kvm`; `ARTEX_WORKER_KVM=on` + GID; the worker image must carry the emulator. |
| **ScopeSentry asset sync** | Import an existing inventory. | External ScopeSentry instance and API key; the seeded MCP row is disabled. |
| **Benchmark harness** | Reproducible Tencent TSec evaluation. | Separate `docker-compose.bench.yml` and `bench/.env`; not part of the production stack. |
| **SELinux overlay** | `:Z` labels on enforcing Fedora/RHEL. | Linux-only. |
| **Burp/ZAP bridge** | Reuse an existing proxy as an MCP tool. | A maintained MCP bridge for the chosen proxy; remote MCP transport. |

## bbot sidecar follow-ups

| Item | Why |
|---|---|
| **Job persistence across restarts** | Currently jobs are in memory; the volume keeps `output.json` but the list resets with the container. |
| **Retention/quota for `bbot-data`** | Passive scans accumulate; add an age/size cap and a prune command. |
| **Scheduled / diffed scans** | Run a passive scan on a schedule and diff new subdomains/URLs between runs. |
| **Operator-only active modes** | If ever exposed, require an explicit operator switch and log it as outside the sandbox; active modules bypass the per-task egress proxy and traffic capture. |
| **Per-scan source selection** | Let an operator narrow the fixed Mode P module list (still seeds-only) to respect program rules and rate limits. |
| **Direct task attach from Recon page** | Write an operator scan into a chosen task and kick off `ingest_bbot`, instead of downloading the file. |
| **Result summary in the page** | Counts by event type/scope distance and a link into Assets/Findings, instead of raw JSON. |

## Explicitly out of scope

- Running active/invasive bbot modules by default. Discovery is passive; all
  target contact stays in the sandbox through the egress proxy.
- Publishing the bbot or Ghidra sidecar on a host port. Both APIs have no
  authentication of their own.
- Using the bbot sidecar to bypass Task Scope or the target gate.

## Decision notes

- **Windows/Docker Desktop:** prioritize local LLM, Telegram/notifications,
  REA MCP and remote MCP. Skip egress-guard, KVM and SELinux until the stack
  moves to a Linux host.
- **Mobile-heavy engagements:** REA MCP + ADB before anything else.
- **Compliance/containment:** move to Linux and enable egress-guard; then add
  retention/backup policy for `bbot-data` and `ghidra-data`.
