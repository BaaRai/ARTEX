# ARTEX — Complete Working, Functionalities & Step-by-Step Build Guide

> **Scope of this document:** This guide provides a complete, source-verified technical breakdown of **ARTEX** (`d:\artex`)—including its companion browser extension (`extension/`), native Rust desktop browser (`spectranox redevil/`), and local LLM helper (`local-llm/`). It covers:
> 1. **Complete Architecture & End-to-End Working** (dual-graph model, event-driven agent loop, container sandbox, trust boundaries)
> 2. **Full Functionalities & Subsystem Reference** (all 28+ Go packages, 8 binaries, 302 API endpoints, 29 Next.js UI pages, 14 skills, and companion apps)
> 3. **Step-by-Step Engineering Blueprint** to build the project from scratch (12 ordered phases)
> 4. **Step-by-Step Build, Configuration, Run, Test & Deployment Instructions** for this repository (Docker Compose, Windows/macOS Docker Desktop, native source build, dev mode, Chrome extension, Spectranox Redevil, and local LLM)

---

## Table of Contents

- [1. Project Overview & Tech Stack](#1-project-overview--tech-stack)
- [2. Complete Architecture & How ARTEX Works](#2-complete-architecture--how-artex-works)
  - [2.1 High-Level Component Architecture](#21-high-level-component-architecture)
  - [2.2 The Dual-Graph Data Model](#22-the-dual-graph-data-model)
  - [2.3 Closed-Loop Event-Driven Execution Engine](#23-closed-loop-event-driven-execution-engine)
  - [2.4 The 8 Go Binaries & Sandbox Container Topology](#24-the-8-go-binaries--sandbox-container-topology)
  - [2.5 Security Architecture & Trust Boundaries](#25-security-architecture--trust-boundaries)
- [3. Complete Functionalities Breakdown](#3-complete-functionalities-breakdown)
  - [3.1 Multi-Agent Roles, Orchestration & Triggers](#31-multi-agent-roles-orchestration--triggers)
  - [3.2 Built-In Domain Tools, Custom Tools, Skills, MCP & Knowledge Pack](#32-built-in-domain-tools-custom-tools-skills-mcp--knowledge-pack)
  - [3.3 LLM Pool, Multi-Provider Rotation, Compaction & Telemetry](#33-llm-pool-multi-provider-rotation-compaction--telemetry)
  - [3.4 Recording MITM/SOCKS5 Proxy, Rewrite Rules, Tamper Hook VM & Evidence](#34-recording-mitmsocks5-proxy-rewrite-rules-tamper-hook-vm--evidence)
  - [3.5 Safety Gates, Scope, Budgets, Leases & Noise Governor](#35-safety-gates-scope-budgets-leases--noise-governor)
  - [3.6 Assets, Enrichment, Coverage & ScopeSentry Sync](#36-assets-enrichment-coverage--scopesentry-sync)
  - [3.7 Notifications, Telegram Chat Bridge, Shared Browser, Ghidra, Archives & RSI](#37-notifications-telegram-chat-bridge-shared-browser-ghidra-archives--rsi)
  - [3.8 HTTP API Surface & Next.js Web Console](#38-http-api-surface--nextjs-web-console)
  - [3.9 Companion Components (Extension, Spectranox Redevil & Local LLM)](#39-companion-components-extension-spectranox-redevil--local-llm)
- [4. Step-by-Step Blueprint: Building This Project From Scratch](#4-step-by-step-blueprint-building-this-project-from-scratch)
  - [Phase 1: Repository Layout, Go Module & Configuration Layer](#phase-1-repository-layout-go-module--configuration-layer)
  - [Phase 2: PostgreSQL Dual-Graph Schema, Migrations & AES-256-GCM Secret Sealing](#phase-2-postgresql-dual-graph-schema-migrations--aes-256-gcm-secret-sealing)
  - [Phase 3: LLM Abstraction, Circuit-Breaker Pool & Wire Telemetry](#phase-3-llm-abstraction-circuit-breaker-pool--wire-telemetry)
  - [Phase 4: Recording MITM/SOCKS5 Proxy, SQLite FTS, Tamper Hook VM & Evidence Store](#phase-4-recording-mitmsocks5-proxy-sqlite-fts-tamper-hook-vm--evidence-store)
  - [Phase 5: Safety Control Plane (Interception, Target Gate, Stateful Leases & Egress Pacing)](#phase-5-safety-control-plane-interception-target-gate-stateful-leases--egress-pacing)
  - [Phase 6: Multi-Agent Core, Domain Tools, Skills, Knowledge Pack & Cold-Digest Compaction](#phase-6-multi-agent-core-domain-tools-skills-knowledge-pack--cold-digest-compaction)
  - [Phase 7: Isolated Per-Task Container Sandbox & Companion Binaries](#phase-7-isolated-per-task-container-sandbox--companion-binaries)
  - [Phase 8: HTTP Server, Event-Driven Engine, Auth, SSE & Background Daemons](#phase-8-http-server-event-driven-engine-auth-sse--background-daemons)
  - [Phase 9: Next.js 16 Frontend, Interactive Graphs & `go:embed` Single-Binary Packaging](#phase-9-nextjs-16-frontend-interactive-graphs--goembed-single-binary-packaging)
  - [Phase 10: Multi-Stage Dockerfiles, Compose Overlays, Helm Chart & Verification](#phase-10-multi-stage-dockerfiles-compose-overlays-helm-chart--verification)
  - [Phase 11: Chrome MV3 Traffic Capture Extension](#phase-11-chrome-mv3-traffic-capture-extension)
  - [Phase 12: Spectranox Redevil Native Rust Desktop Browser & Local LLM Launcher](#phase-12-spectranox-redevil-native-rust-desktop-browser--local-llm-launcher)
- [5. Step-by-Step Build, Configuration & Run Instructions (This Repository)](#5-step-by-step-build-configuration--run-instructions-this-repository)
  - [5.1 Prerequisites](#51-prerequisites)
  - [5.2 Method A: Docker Compose Stack (Recommended Production & Sandbox Setup)](#52-method-a-docker-compose-stack-recommended-production--sandbox-setup)
  - [5.3 Method B: Build Single Binary & CLI Tools From Source (Native Host)](#53-method-b-build-single-binary--cli-tools-from-source-native-host)
  - [5.4 Method C: Hot-Reload Development Mode & Mock UI Mode](#54-method-c-hot-reload-development-mode--mock-ui-mode)
  - [5.5 First-Run Initialization & LLM Setup (Cloud, Ollama, Bedrock, or Local `llama.cpp`)](#55-first-run-initialization--llm-setup-cloud-ollama-bedrock-or-local-llamacpp)
  - [5.6 Installing & Using the Chrome Traffic Capture Extension](#56-installing--using-the-chrome-traffic-capture-extension)
  - [5.7 Building & Running Spectranox Redevil (Rust Browser)](#57-building--running-spectranox-redevil-rust-browser)
  - [5.8 Verification, Tests, Backups, Secret Rotation & Troubleshooting](#58-verification-tests-backups-secret-rotation--troubleshooting)

---

## 1. Project Overview & Tech Stack

**ARTEX** (*Autonomous Penetration Testing that Keeps its Receipts*) is a self-hosted, multi-agent offensive security platform. Rather than wrapping a vulnerability scanner inside a chat box, ARTEX operates an autonomous closed loop:

1. A **Goal Decomposer** splits an engagement goal into verifiable sub-goals and operational allow/deny constraints.
2. A **Planner** continuously observes a **dual-graph PostgreSQL store** (a shared *Asset Graph* and a per-task *Exploration Graph*), maintains a cross-round attack-chain todolist, judges goal completion, and dispatches concrete exploration **intents** to a priority frontier queue.
3. Multiple concurrent **Workers** claim intents using fenced heartbeating leases, execute real tools inside **disposable per-task Docker/Kubernetes sandbox containers** (routed through a scope-enforcing egress allowlist proxy and a recording MITM proxy), write back structured facts, assets, coverage outcomes, and evidence-backed findings, and then stop.
4. Every finding stays cryptographically and structurally bound to captured HTTP requests/responses (`data/evidence/blobs/`), can be independently retested by a dedicated **Retester** agent, and can be exported into offline-verifiable `md-zip` archives.
5. Every autonomous action is constrained by **defense-in-depth brakes**: shell AST command interception (`argv`/regex/string rules), human approval gates, DNS-pinned target gates, per-host stateful mutation leases, token/turn run budgets, a target noise governor, and nonce-tagged prompt-injection framing.

### Technology Stack

| Layer | Technology / Dependency | Role in Project |
| :--- | :--- | :--- |
| **Core Backend** | Go `1.26.11` (`CGO_ENABLED=0` static binaries) | Monolithic HTTP API (`net/http`), engine loop, proxy, sandbox runner, CLI tools |
| **Agent Framework** | `github.com/Autumn-27/norma` (replaced by `github.com/BaaRai/Norma v0.4.13`) | `agentcore`, `tool`, `permission`, `harness`, `memory`, `transcript`, `noaadapter`, `llm` |
| **Primary Database** | PostgreSQL `16` (`github.com/jackc/pgx/v5`) | Dual graphs, tasks, findings, LLM profiles/records/usage, RBAC/sessions, outbox |
| **Traffic Index** | Pure-Go SQLite (`modernc.org/sqlite`) + blob files | Full-text search (`FTS`) traffic index + spilled HTTP/TCP/UDP bodies (`data/traffic/_blobs`) |
| **MITM Proxy & DNS** | `go-mitmproxy`, `miekg/dns`, `projectdiscovery/dnsx` | HTTPS MITM capture, SOCKS5 TCP/UDP, rewrite engine, async DNS/HTTP enrichment |
| **Shell AST Parser** | `mvdan.cc/sh/v3` | Strict Bash parsing for `argv` allow/deny rules and compound command inspection |
| **Archive & Object Store** | `klauspost/compress` (`.tar.zst`), `aws-sdk-go-v2` (S3) | Cold task archiving to local disk or S3-compatible buckets |
| **Frontend UI** | Next.js `16.4.6`, React `19.2.7`, TypeScript `5.9`, Tailwind CSS `4`, shadcn/ui, Radix UI, Zustand `5` | 29-page web console statically exported and embedded into the Go binary via `go:embed` |
| **Graph & Charts** | `@xyflow/react` `13`, `@antv/g6` `5`, `recharts` `3` | Exploration graph, force-directed asset coverage graph, dashboard token/finding charts |
| **Security Toolchain** | `nmap`, `nuclei` (+10k baked templates), `httpx`, `subfinder`, `katana`, `ffuf` (+wordlists), `dalfox`, `sqlmap`, `bbot`, `playwright`, `impacket`, `hydra`, `john`, `hashcat` | Pre-pinned, SHA-256-verified offensive security utilities baked into panel/worker images |
| **Container / K8s Sandbox** | Docker Engine + Compose v2 + Buildx, Kubernetes Helm chart (`>=1.31`) | Per-task isolated worker containers + allowlist egress proxy + optional Ghidra/JADX sidecars |
| **Browser Extension** | Chrome / Edge Manifest V3 (`chrome.debugger` CDP API) | Authenticated operator tab traffic capture pushed to `POST /api/traffic/ingest` |
| **Companion Desktop Browser** | Rust (`edition = 2021`), `tao` `0.34`, `wry` `0.53`, `ureq`, `serde` | **Spectranox Redevil** — native multi-tab browser with ARTEX proxy routing & live traffic capture |

---

## 2. Complete Architecture & How ARTEX Works

### 2.1 High-Level Component Architecture

```mermaid
flowchart TB
  subgraph Clients["Operators & Capture Clients"]
    WEB["Next.js Web Console (embedded on :8787)"]
    EXT["Chrome MV3 Extension (extension/)"]
    SPEC["Spectranox Redevil Rust Browser"]
    TG["Telegram Operator Chat"]
  end

  subgraph Panel["artex Panel Container (:8787 API/UI · :8788 Proxy)"]
    API["Go net/http API (~302 routes) · JWT Auth · SSE Broadcaster"]
    MGR["Manager (Lifecycle · Stores · Broadcaster · LogSink)"]
    ENG["Engine (Planner Loop · N Worker Goroutines · Budgets · Deadlines)"]
    AGENTS["Agent Roles: goals · planner · worker · mainagent · auto · pentest · retester"]
    GUARD["Safety Plane: guard · intercept · TargetGate · PinnedDialer · StatefulGuard · egress"]
    PROXY["Recording Proxy (:8788 MITM/SOCKS5 · Rewrite Rules · Pure-Go Tamper VM)"]
    LLMPOOL["llmpool (Circuit-Breaker Failover · Multi-LLM Rotation · llmrec Wire Recorder)"]
    AUX["Background Daemons: enrich · notify · chatbridge · scheduler · archivestore · evidence GC"]
  end

  subgraph Data["Persistence & Storage"]
    PG[("PostgreSQL 16 (Dual Graphs · Findings · Encrypted Secrets)")]
    DISK[("data/ (SQLite Traffic FTS · Evidence Blobs · Transcripts · Workspaces · Archives)")]
    KEYS[("keys/ (jwt.key · secret.key — 0700 Root-Only)")]
    S3[("Optional S3 Bucket (Cold Task Archives)")]
  end

  subgraph Sandbox["Isolated Sandbox Plane (internal runner-net)"]
    RUNNER["artex-runner (:8789 — ONLY holder of docker.sock)"]
    WORKER["artex-worker-{id} (UID 10001 · RO rootfs · cap_drop ALL · internal net only)"]
    EGRESS["artex-egress-{id} (HTTP :3128 · SOCKS5 :1080 · Scope Allowlist · Never-CIDRs)"]
    AUDIT[("data/egress-audit/{id}/egress.jsonl (Proxy-Only Mount)")]
  end

  subgraph Sidecars["Optional Sidecars & Providers"]
    GHIDRA["ghidra-headless-rest (:9090 on internal no-egress net)"]
    LLMS["LLM Providers (Anthropic · OpenAI · Bedrock · Ollama · Local llama.cpp :8790)"]
    TARGETS["Authorized Target Systems"]
  end

  WEB -->|"HTTP / SSE"| API
  EXT -->|"POST /api/traffic/ingest"| API
  SPEC -->|"Health / Ingest + MITM Proxy"| API
  SPEC -.->|"Proxy :8788"| PROXY
  TG <-->|"Long Polling HTTPS"| AUX

  API --> MGR --> ENG
  ENG --> AGENTS
  AGENTS --> GUARD
  AGENTS --> LLMPOOL --> LLMS
  AGENTS -->|"Exec API (Bearer Token)"| RUNNER
  AGENTS -.->|"ghidra_* tools"| GHIDRA

  MGR --> PG
  MGR --> DISK
  MGR --> KEYS
  AUX --> S3

  RUNNER -->|"Create/Exec/Kill"| WORKER
  RUNNER -->|"Create/Configure"| EGRESS
  WORKER -->|"HTTP/SOCKS5 Only (artex-task-{id})"| EGRESS
  EGRESS -->|"Allowed Scope Only"| TARGETS
  EGRESS --> AUDIT
  PROXY --> TARGETS
```

### 2.2 The Dual-Graph Data Model

ARTEX separates **target inventory** from **testing reasoning** into two linked PostgreSQL graphs:

1. **Asset Graph (Globally Shared across tasks, company-scoped):**
   - Stores normalized observations across 6 typed entity classes in `assets`: `root_domain`, `subdomain`, `ip`, `service` (`http` or `other`), `app`, and `endpoint`.
   - Enforces programmatic deduplication via partial unique indexes (`uq_av2_root_domain`, `uq_av2_ip`, `uq_av2_subdomain`, `uq_av2_service_http`, `uq_av2_service_other`, `uq_av2_endpoint`) so agents submit raw observations while PostgreSQL maintains canonical identity.
   - `companies` and `company_scope` (`domain`, `ip`, `cidr`, `icp`, `keyword`) attribute assets to organizations; `task_scope` defines a task's coverage denominator and operator-approved egress (`approved_by_operator`), while `task_scope_egress` snapshots frozen company grants so later agent writes cannot silently widen network egress.
2. **Exploration Graph (Per Task):**
   - Each task owns one `explorations` row (with `round_no` counter) containing `exploration_nodes` of 7 kinds: `begin`, `goal`, `intent`, `fact`, `finding`, `hint`, and `digest`.
   - Nodes are connected by directed causal `exploration_edges` (`spawns`, `derived_from`, `yields`, `proves`, and `covers` for cold-digest folding).
   - **Cold-Digest Compaction (`agent/coldgraph.go`):** Once settled `intent`/`fact` subgraphs have no live downstream intents (`open`/`running`/`paused`) for at least `R = 6` planner rounds (and block size `K >= 2`), they are folded into `digest` nodes linked via `covers` edges. `goal`, `finding`, `hint`, and `begin` nodes are never folded, and agents can expand any digest via `expand_digest`.
3. **Anchors & Coverage Ledger:**
   - `exploration_anchors(node_id, asset_id)` links exploration nodes (intents, facts, findings) directly to concrete assets.
   - `coverage_ledger` + append-only `coverage_ledger_history` track per-`(task, surface, risk_area)` testing outcomes (`reported`, `no_issue_found`, `ruled_out`, `not_applicable`, `needs_follow_up`). An unrecorded risk area is always considered *unexamined*, never *clean*.

```mermaid
flowchart LR
  subgraph EG["Exploration Graph (Per-Task Reasoning Lineage)"]
    direction TB
    BG["begin"]
    G["goal (open → met)"]
    I1["intent A (open → running → done)"]
    F1["fact (confirmed)"]
    I2["intent B (open → running → done)"]
    FD["finding (POE + verification)"]
    DG["digest (folded cold branch)"]
    BG -->|spawns| G
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
    DG -.->|covers| I1
  end

  subgraph AG["Asset Graph (Shared Source of Truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service (HTTP/TCP)"]
    EP["endpoint (URL + method)"]
    RD --> SD --> SV --> EP
  end

  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor and evidence .-> EP
```

### 2.3 Closed-Loop Event-Driven Execution Engine

The engine (`server/engine.go`) runs one `plannerLoop`, `N` concurrent worker goroutines (configurable in System Settings, default `3`), and a deadline/budget coordinator per active task:

```mermaid
sequenceDiagram
  autonumber
  participant OP as Operator / API
  participant ENG as Engine & Broadcaster
  participant GD as Goals Role
  participant PL as Planner Loop
  participant DB as PostgreSQL (Dual Graphs)
  participant WK as Worker xN
  participant GD2 as Guard / Intercept
  participant SB as Sandbox Runner / Worker / Egress

  OP->>ENG: POST /api/tasks (goal, scope, company, LLM chain)
  ENG->>DB: Create task + exploration + frozen task_scope_egress
  ENG->>GD: Run goals decomposition (round 0)
  GD->>DB: set_goals + set_constraints
  DB-->>ENG: Graph-change notification (debounced)
  ENG->>PL: Wake Planner (skipped in quiet mode if open-goal fingerprint unchanged & work in-flight)
  PL->>DB: Read graph_overview + assets + coverage + persistent todolist
  PL->>DB: Dispatch 0..N intents (priority + asset_ids) / prove_goal / steer_work / kill_work
  WK->>DB: Claim highest-priority open intent (with unclaim_token & heartbeat lease)
  WK->>GD2: PreToolUse hook (argv/regex rules, TargetGate, StatefulTargetGuard, steerBox drain)
  GD2-->>WK: Allow / Deny / Pause for Human Approval / Course-Correction
  WK->>SB: Execute Bash/script/nmap inside artex-worker-{id} via artex-runner
  SB-->>WK: Tool output (wrapped in nonce-tagged UNTRUSTED_OUTPUT boundary)
  WK->>DB: Write facts, assets, coverage_ledger, credentials, findings + evidence snapshots
  DB-->>ENG: Graph change + SSE activity stream + notification_events outbox
  ENG-->>PL: Wake Planner again until all goals are met or budget/deadline triggers wrap-up
```

**Key runtime execution guarantees:**
- **Fenced Intent Leases:** `exploration_nodes` carries `unclaim_token` and `last_heartbeat_at`. Stale claims past `IntentClaimTTL` can be safely reclaimed without split-brain double writes.
- **Live Steering (`steerBox`):** Both the Planner (`steer_work`) and the Human via Main Agent can queue course-corrections for a running worker; the worker's `PreToolUse` hook drains `steerBox` before the next tool call without killing the worker or discarding its session transcript.
- **Delete Barrier (`Engine.BeginDelete`):** Atomically prevents any new task-owned writes while cancelling task contexts and waiting for in-flight writers to drain before removing workspace/DB records.
- **Forced Wrap-Up & Settlement:** When a task approaches its wall-clock deadline (`deadline_at`, which pauses while a task is paused via `paused_at`) or its token/turn budget reserve (`max(5%, 20,000 tokens)` and `2 turns`), the engine enters `settling` mode: no new intents are claimed, workers only write back discoveries, and the planner performs a final summary and goal judgment.

### 2.4 The 8 Go Binaries & Sandbox Container Topology

| Binary (`cmd/`) | Purpose | Runs Where |
| :--- | :--- | :--- |
| `cmd/artex` | Main monolithic server: HTTP API, embedded Next.js UI, Engine, Agents, MITM Proxy, Enrichment, Notifications, ChatBridge, CLI modes (`-rotate-secrets`, `-export-egress-guard-scope`) | `artex` container (or host) |
| `cmd/artex-runner` | Container sandbox orchestrator API (`:8789` on internal `runner-net`); the **only** component mounting `/var/run/docker.sock` (or talking to Kubernetes API) | `artex-runner` container |
| `cmd/artex-egress-proxy` | Per-task HTTP/CONNECT (`:3128`) + SOCKS5 (`:1080`) egress allowlist proxy with DNS pinning, `ARTEX_NEVER_CIDRS` blocking, and tamper-proof JSONL audit logging | `artex-egress-<id>` (per task) |
| `cmd/artex-exec-wrap` | Runs as PID 1 (`--init`) inside worker containers to reap zombies, and provides kernel-backed `--kill-uid 10001` process termination via `/proc` scanning | Inside `artex-worker-<id>` |
| `cmd/artex-nmap` | Installed as `/usr/local/bin/nmap` inside workers; executes bounded TCP connect scans (`-sT`) exclusively through the task's SOCKS5 egress proxy (replacing stock nmap which has no direct route) | Inside `artex-worker-<id>` |
| `cmd/artex-mcp-bridge` | Bridges containerized stdio MCP servers (such as `Dockerfile.mcp-rea` with JADX Android decompilation) into sandboxed task execution | Inside MCP sidecar images |
| `cmd/artex-evidence-verify` | Zero-dependency offline CLI verifier for exported `md-zip` finding evidence packages (manifest integrity, SHA-256 body verification, `.http` consistency, archive digest check) | Operator workstation / CI |
| `cmd/artex-archive-check` | Integrity verification tool for local or S3 `.tar.zst` cold task archive packages | Operator workstation / Ops |

**Sandbox Container Hardening (`ARTEX_SANDBOX=required`, the default):**
- **`artex-worker-<id>`:** Runs as `10001:10001`, `--read-only` rootfs, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, `--pids-limit 512`, `--memory 2g`, `--cpus 2`, bounded `tmpfs` on `/tmp` and `/home/exec`, mounts **only** `/app/data/tasks/<id>:/workspace:rw`, and attaches **only** to the `internal: true` network `artex-task-<id>` (no default internet route, no direct DNS resolution).
- **`artex-egress-<id>`:** Bridges `artex-task-<id>` and `egress-net`, enforces domain suffix + CIDR allowlists derived strictly from operator-approved `task_scope`, frozen `task_scope_egress`, and operator allow rules, blocks RFC1918/loopback/link-local/cloud metadata (`169.254.169.254`, `168.63.129.16`, `100.100.100.200`, `fd00:ec2::254`, `fd20:ce::254`), Docker bridge gateways, and NAT64 forms via `ARTEX_NEVER_CIDRS`, and writes tamper-proof connection logs to `/app/data/egress-audit/<id>/egress.jsonl` (never mounted into the worker).

### 2.5 Security Architecture & Trust Boundaries

1. **Tool Output → LLM (Prompt-Injection Boundary):** Enabled by default (`ARTEX_UNTRUSTED_BOUNDARY=1`). Every tool result returned to planner/worker/chat/main agents is wrapped in per-run nonce-tagged `UNTRUSTED_OUTPUT` markers (`agent/untrusted_boundary.go`, `agent/data_envelope.go`), and RSI lessons / planner todos are similarly data-enveloped.
2. **Command → Host (Shell AST Interception):** `intercept/argv.go` parses Bash commands using `mvdan.cc/sh/v3`. `allow` argv rules match **only** a single simple command with the exact token prefix—pipelines, lists, redirections, subshells, substitutions, and wrapper programs (`sudo`, `env`, `xargs`, `find -exec`, `sh -c`) never inherit an allow, whereas `deny` and `ask` rules recursively inspect every simple command inside wrappers and pipelines.
3. **URL → Network (Anti-DNS-Rebinding):** Platform HTTP clients (`WebFetch`, enrichment probes, target fingerprinting, MCP HTTP, notifications) use `intercept.PinnedDialer` + `intercept.RedirectCheck`, re-evaluating DNS and scope rules at dial time and connecting only to the exact IP addresses that passed inspection.
4. **Secrets at Rest (AES-256-GCM with Per-Column AAD):** `db/secrets.go` encrypts 17+ sensitive table columns and 5 secret settings keys (`llm_profiles.{api_key,proxy,custom_headers}`, `mcp_servers.env`, `task_credentials.password`, `notification_channels.config`, `chat_bridges.config`, `tools.exec`, `traffic_evidence_snapshots.{req_head,resp_head}`, `traffic_rewrite_rules.{matchers,actions}`, `traffic_tamper_hooks*`, `proxy_pool.address`, and search/proxy settings) with AES-256-GCM, random nonces, and AAD `<table>.<column>` (or `settings.<key>`). Key is read from `ARTEX_SECRET_KEY` or `keys/secret.key` (`0600`). Startup refuses to boot if encrypted rows exist without a valid key.
5. **Process Isolation Self-Test (Fail-Closed):** On Linux, `cmd/artex` drops executor privilege to `uid/gid 10001`, locks down `keys/`, CA private key, transcripts, and `noa/` archives, strips setuid/setgid bits in the Docker image, seals secret env vars via `server.SealProcessEnv()`, and runs `server.IsolationSelfTest` before opening stores. If the executor can write to protected paths or read keys/DB credentials, startup aborts (this is why Windows/macOS Docker Desktop requires `docker-compose.desktop.yml` named volumes).
6. **Authentication & HTTP Hardening:** First-run `/setup` requires a one-time setup token logged at startup; JWT HS256 keys live in `keys/jwt.key` (outside `data/`); sessions are tracked in `users`, `user_identities`, `user_sessions` + `auth.password_version`; login is rate-limited (10/min/IP, honoring `X-Forwarded-For` only from `ARTEX_TRUSTED_PROXIES` CIDRs); responses include `X-Content-Type-Options: nosniff`, `frame-ancestors 'self'` CSP, COOP/CORP, and conditional HSTS.

---

## 3. Complete Functionalities Breakdown

### 3.1 Multi-Agent Roles, Orchestration & Triggers

ARTEX ships with **6 built-in DB-seeded agents**, a seeded **Retester**, plus **custom user-defined agents**:

| Agent Key | Role | Core Responsibility |
| :--- | :--- | :--- |
| `goals` | `goals` | Round-0 decomposer: converts task description/goal into verifiable sub-goals (`set_goals`) and allow/deny operation constraints (`set_constraints`). |
| `planner` | `planner` | Sole intent generator: inspects `graph_overview`, assets, hypotheses, capabilities, coverage gaps, and cross-round persistent todolist; dispatches prioritized intents (`add_intent`), steers/kills workers (`steer_work`, `kill_work`), and proves goals (`prove_goal`). |
| `worker` | `worker` | Concurrent executor (`×N`): claims one intent, runs Bash/file/WebFetch/Ghidra/scan-ingest/traffic tools, records facts/assets/coverage/credentials/findings, searches peer worker traces, and exits. |
| `mainagent` | `main` | Per-task human-in-the-loop chat operator: translates operator instructions into hints (`add_hint`), high-priority intents, real-time worker steering, and live goal/constraint updates across resettable conversation segments (`main_sessions`). |
| `auto` | `assistant` | Chat-page platform operations assistant: creates/pauses/manages tasks, scopes, assets, skills, custom tools, and MCP servers via orchestration tools. |
| `pentest` | `assistant` | Solo end-to-end pentest chat agent (interactive shell enabled by default, unlimited `run_seconds`) performing recon → exploitation → verification in a standalone conversation. |
| `retester` | `assistant` | Dedicated vulnerability verification agent launched from a finding's detail page in its own isolated sandbox worker (`tasks/retest-<conversation-id>`); argues the opposite case along 5 axes and records `reproduced`, `fixed` (auto-updates finding status to Fixed), or `inconclusive`. |

- **Prompt Versioning & Wrap-Up Overrides:** Every agent's system prompt is versioned in `agent_prompts` with one-click rollback, plus customizable `wrapup_prompt`, `wrapup_max_turns`, `task_timeout_wrapup_prompt`, `max_turns`, `run_seconds`, `interactive_shell`, `web_search`, and per-agent LLM profile binding.
- **Agent Triggers (`agent_triggers`):** Event-driven and cron-interval automation for custom/report agents firing on `interval_sec`, `on_finding`, `on_goal_met`, `on_task_timeout`, `on_tool_call` (filtered by `tool_names`), and `on_task_create`, supporting `serial` vs `parallel` (`trigger_max_parallel`) and event coalescing (`merge_mode`: `by_task` / `all` / `none`).

### 3.2 Built-In Domain Tools, Custom Tools, Skills, MCP & Knowledge Pack

- **Built-in Domain Tool Catalog (`agent/toolcatalog.go`):** All domain tools are seeded into PostgreSQL (`tools` table) so operators can enable/disable them, bind them per agent, edit descriptions/parameter docs, and inject scalar default values without recompiling:
  - *Graph & Planning:* `graph_overview`, `node_detail`, `expand_digest`, `list_goals`, `set_goals`, `prove_goal`, `goal_met` (unbound by default), `set_constraints`, `add_intent`, `add_hint`, `upsert_hypothesis`, `record_capability`, `report_planning_wait`, `list_planning_continuations`, `kill_work`, `steer_work`, `task_brief`
  - *Execution & Write-Back:* `get_intent_context`, `record_fact`, `report_finding`, `list_findings`, `list_facts`, `record_coverage`, `save_task_credential`, `list_task_credentials`, `network_access`, `lease_status`, `wait_for_lease`
  - *Cross-Worker Memory:* `get_worker_output`, `get_worker_trace`, `search_all_worker_traces`
  - *Assets, Scope & Scan Ingestion:* `insert_assets`, `list_assets`, `list_companies`, `add_company_scope`, `add_task_scope`, `list_untested_assets`, `ingest_bbot`, `ingest_scan_output` (`nmap -oX`)
  - *Traffic & Evidence (host tools):* `traffic_search`, `traffic_get`, `bind_finding_traffic`, `get_finding_traffic`, `update_finding_report`
  - *Static Binary Analysis:* `ghidra_status`, `ghidra_analyze`, `ghidra_job`, `ghidra_functions`, `ghidra_decompile`, `ghidra_strings`, `ghidra_attack_surface`
  - *Taxonomy Lookup:* `knowledge_lookup`
  - *SDK General Execution Tools (role-assigned):* `Read`, `Write`, `Edit`, `MultiEdit`, `LS`, `Glob`, `Grep`, `Bash`, `WebFetch`, `WebSearch` (Brave, Tavily, Keenable, DDGS, or DeepSeek server search)
- **Custom Tools:** Operators can author custom `http`, `command`, or `script` (Python/shell) tools in the UI; their execution specs are sealed with AES-256-GCM at rest.
- **14 Built-In Skills (`skills/`):** Modular Markdown playbooks (`SKILL.md` with YAML frontmatter and optional MCP bindings), individually toggleable per agent (`agent_skill_visibility`) with hit/miss telemetry (`skill_usage`, `GET /api/skill-gaps`):
  - `api-recon` (enabled by default for `worker` and `pentest`), `api-security`, `bbot-recon`, `codeaudit`, `edr-bypass-re`, `finding-evidence`, `ghidra`, `gsc-sast`, `nuclei-scan`, `patch-diff`, `playwright-cli`, `rea`, `scopesentry`, `third-party-code-review`.
- **MCP Servers (`mcp_servers`, `mcphttp/`):** Supports `stdio`, Streamable `http`, and legacy `sse` transports (with per-server timeouts, connection health status, SSRF protection, tool discovery cache `mcp_tools_cache`, and per-agent/per-tool visibility). In sandboxed mode, containerized stdio MCP servers (e.g., `Dockerfile.mcp-rea` with JADX) bridge safely via `artex-mcp-bridge`.
- **Embedded Security Knowledge Pack (`knowledge/`):** Compiles official MITRE ATT&CK (`attack.json`), OWASP WSTG (`wstg.json`), and CWE (`cwe.json`) directly into the Go binary via `go:embed` for offline agent lookups and standardized finding taxonomy citations.

### 3.3 LLM Pool, Multi-Provider Rotation, Compaction & Telemetry

- **5 Supported Provider Formats (`llm_profiles`):**
  1. `anthropic` (base URL without `/v1`, appends `/v1/messages`)
  2. `openai` (base URL ending in `/v1`, appends `/chat/completions`; supports `max_tokens` or `max_completion_tokens` for o-series/GPT-5 models)
  3. `openai-responses` (OpenAI Responses API `/responses`)
  4. `ollama` (keyless local OpenAI-compatible servers, default `http://127.0.0.1:11434/v1`)
  5. `bedrock-gateway` (bearer-authenticated Bedrock `InvokeModel` / `InvokeModelWithResponseStream` gateways with binary eventstream decoding, automatic Anthropic→OpenAI 400 fallback, and encrypted custom headers)
- **Resilience & Failover (`llmpool/`):**
  - Per-profile rate limits (`rate_per_second`, `rate_per_minute`), streaming toggle, thinking/reasoning controls (`thinking_type` + `reasoning_effort`), custom session headers & prompt-cache affinity (`session_header_mode`, `prompt_cache_key_mode`, `session_recovery_mode`), and 3-layer retry overrides (connect, empty-response, safe-window stream replay).
  - Persistent circuit-breaker health (`llm_profile_health`) trips on repeated failures (401/402/429/5xx) with exponential cooldowns and half-open probing. Failover occurs only in the safe window before any bytes reach the caller.
- **Multi-LLM Worker Rotation (`llm_rotate`):** When enabled on a task's ordered LLM profile chain with concurrency `>= 2`, successive worker intents rotate round-robin across providers (`A, B, A, B`), allowing simultaneous execution across different LLM providers while preserving failover.
- **Context Compaction & Experimental NOA (`agent/compaction.go`, `agent/noa.go`):** Built-in window-aware compaction plus optional experimental **NOA** (`noaadapter`) model-driven context compression that archives compressed originals under `<data>/noa`.
- **Full Observability (`llmrec/`):** Raw request/response wire capture (`llm_records`), token/cache/EUR cost accounting (`llm_usage`, `price_*_per_m`), and context-utilization telemetry (`llm_context`).

### 3.4 Recording MITM/SOCKS5 Proxy, Rewrite Rules, Tamper Hook VM & Evidence

- **Multi-Protocol Capture (`traffic/`):**
  - Recording MITM HTTP/HTTPS proxy (`:8788`) with an auto-generated root CA (`data/traffic/ca.crt` / `ca.key`).
  - SOCKS5 TCP & UDP proxy (`socks5.go`, `socks5_udp.go`), raw TCP/UDP logging, and Linux transparent proxy (`transparent_linux.go`).
  - Fast SQLite FTS index with spilled large-body blobs under `data/traffic/_blobs`, live SSE traffic stream, HAR import/export, and one-click Request Replay (`replay.go`).
- **Declarative Rewrite Rules (`traffic_rewrite_rules`):** Priority-ordered request/response matchers and mutators (headers, path/query, body regex) with sensitive-field taint tracking (keyed HMAC fingerprints in traces).
- **Constrained Pure-Go Tampering Hooks (`traffic_tamper_hooks`, opt-in via `ARTEX_TAMPER_HOOKS_ENABLED=1`):**
  - Operator-only scripts parsed via Go's `go/parser` and executed inside a deterministic, interpreter-free pure-Go VM (`OnRequest(req *Request) error` / `OnResponse(req *Request, resp *Response) error`).
  - Strict bounds: `25ms` per-hook timeout, `100ms` per-phase timeout, `100,000` CPU steps, `4 MiB` allocation limit, call depth `32`, closed virtual stdlib (`strings`, `bytes`, `encoding/json`, `base64`, `hex`, `net/url`, `regexp`, `crypto/sha256`, `crypto/hmac`, `strconv`, `errors`), no `os`/`net`/`go`/`chan`.
  - Fail-open with atomic rollback on error, up to 20 retained versions with rollback, and a `/api/traffic/hooks/dry-run` simulator.
- **Multi-Traffic Evidence & Offline Verification (`evidence/`, `cmd/artex-evidence-verify`):**
  - Findings carry `poe_level`, `verification_status` (`verified` / `unverified` / `blocked` / `not_assessed` / `false_positive`), `verification_note`, `counterevidence`, `confidence_rationale`, `status` (triage disposition), and `report_state` (`none` / `submitted` / `accepted` / `rejected` / `duplicate`).
  - Bound exchanges are frozen into `traffic_evidence_snapshots` (encrypted headers + SHA-256 hashes) with immutable content-addressed bodies in `<data>/evidence/blobs/<xx>/<sha256>.bin`, linked via `finding_traffic_bindings` with roles (`baseline`, `proof`, `verification`, `supporting`) and versioned against the finding's Markdown report.
  - Exported `md-zip` bundles embed `evidence/<finding_id>/<binding_id>/{manifest.json,request.http,response.http,request.bin,response.bin}` and can be cryptographically verified offline using `artex-evidence-verify`.

### 3.5 Safety Gates, Scope, Budgets, Leases & Noise Governor

- **Interception Gate (`intercept/`, `guard/`):**
  - Evaluates `intercept_rules` (`string`, `regex`, or Bash AST `argv` prefix) against `tool_name` or `tool_input`, producing `allow`, `deny`, or `ask` (suspending tool execution in `intercept_pending` until approved by a human in the UI or Telegram, or expiring per `timeout_action`).
  - Ships with seeded built-in safety rules blocking destructive OS commands (`rm -rf`, `mkfs`, `dd`, fork bombs, `shutdown`, `kill -9 -1`, `iptables -F`), destructive DB commands (`DROP`, `TRUNCATE`, `FLUSHALL`), destructive HTTP `DELETE` / wipe endpoints, and pipes into shells (`| sh`).
  - Supports risk scoring (`risk.go`), optional closed-list LLM Judge fallback (`closed_judge.go`), and full execution audit trails (`decided_by`: `human`/`rule`/`model`/`system`).
- **Asset Interception Rules (`asset_intercept_rules` & `task_intercept_rules`):**
  - Global blocklist seeded with `.gov`, `.gov.cn`, `.edu`, `.edu.cn`; per-task `block` and `allow` rules supporting `exact_domain`, `domain_suffix`, `fuzzy_domain`, `exact_ip`, `fuzzy_ip`, `exact_url`, `fuzzy_url`, and `cidr`.
- **Target Gate & Target Pins (`target_pins`):** Opt-in per task (default ON when linked to a company or asset rules) or conversation; prompts operator approval on undeclared targets and records versioned DNS-pinned approvals (`pinned_ips`, `name_only_effective`, `decided_by`, `decided_from`).
- **Stateful Target Guard (`intercept/stateful_guard.go`):** Coordinates per-host mutation leases across concurrent workers (`lease_status`, `wait_for_lease`) so two workers never mutate state on the same host simultaneously.
- **Hierarchical Run Budgets (`agent/budget.go`):** `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` cap the entire task (restored from `llm_usage` across restarts); `ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` cap individual worker runs.
- **Target Noise Governor (`egress/`):** Runtime-switchable profiles (`off`, `quiet`: 2 req/s, `balanced`: 5 req/s, `aggressive`: 20 req/s) adding per-host token buckets, jitter, concurrency caps, 429/503 `Retry-After` backoff, short GET deduplication/caching, optional `ARTEX_TARGET_USER_AGENT`, and code-owned low-and-slow scanner rate flags injected into agent prompts.
- **Optional `egress-guard` Container Overlay (`egress-guard/`, `docker-compose.egress.yml`):** Network-level firewall container enforcing scope allowlists exported via `artex -export-egress-guard-scope`.

### 3.6 Assets, Enrichment, Coverage & ScopeSentry Sync

- **Company & Asset Inventory:** Unified search DSL across root domains, subdomains, IPs (with `c_segment` CIDR GiST index and open ports), HTTP/TCP services (tech fingerprints, favicon mmh3, status codes, titles), apps, and endpoints.
- **Async Enrichment (`enrich/`):** Resolves DNS directly via configured `ARTEX_DNS_RESOLVERS` (never leaking silently to public resolvers if unconfigured/disabled) and probes HTTP metadata asynchronously.
- **Coverage Graph & Ledger:** Force-directed coverage visualization (`@antv/g6`) distinguishing tested vs. untested in-scope assets with drill-down into linked intents, facts, and findings.
- **ScopeSentry Sync:** Imports projects/tasks/assets from an external ScopeSentry MCP server and merges them into company scopes.
- **Upstream Proxy Pool (`proxy_pool`):** Encrypted pool of upstream HTTP/SOCKS proxies with keyed HMAC uniqueness hashes and one-click activation.

### 3.7 Notifications, Telegram Chat Bridge, Shared Browser, Ghidra, Archives & RSI

- **Outbound Notification Engine (`notify/`):** Transactional outbox (`notification_events` written inside `RecordFindingTx`, fanned out to `notification_deliveries`) supporting **DingTalk, Feishu (Lark), WeCom, Slack, Telegram, Email (SMTP/TLS), and Generic Webhooks**, with realtime & digest batching, severity/task/asset/vulnclass filters, per-minute rate caps, SSRF guards, and secret masking.
- **Inbound Telegram Chat Bridge (`chatbridge/`):** Outbound-only long-polling Telegram bot with strict chat/user allowlists, task commands (`/tasks`, `/task`, `/pause`, `/resume`, `/findings`, `/whoami`, `/help`), main-agent message relay (with default summary-only privacy or filtered excerpts), and cryptographic single-use SHA-256-nonce inline **Allow / Block** buttons for remote interception approvals.
- **Opt-In Shared Browser (`-shared-browser` / `ARTEX_SHARED_BROWSER=true`):** Panel-managed Chromium over `--remote-debugging-pipe` behind a per-run token-authenticated CDP proxy so operators can watch agents browse live under **Function → Browser**, press **Take over** to solve logins/2FA/CAPTCHAs, and **Hand back** control with automatic idle lock expiry.
- **Optional Ghidra Static Analysis Sidecar (`docker-compose.ghidra.yml`, `ghidra/`):** Digest-pinned `ghidra-headless-rest` container running on an `internal: true` no-egress, read-only network exposing `ghidra_analyze`, `ghidra_decompile`, `ghidra_functions`, `ghidra_strings`, and `ghidra_attack_surface`.
- **Side Questions (`sidequestion/`):** `/btw` mid-run operator Q&A against a captured agent checkpoint without interrupting or polluting the main execution thread.
- **Cold Task Archives (`archivestore/`, `task_archives`):** Asynchronous FIFO worker compressing finished tasks (DB snapshot, transcripts, evidence blobs, workspace files) into versioned `.tar.zst` archives stored locally (`data/archives/tasks`) or in S3-compatible object storage (`ARTEX_ARCHIVE_STORAGE=s3`), verifiable via `artex-archive-check` and restorable on demand.
- **RSI Lesson Library (`RSI.md`, `rsi_lessons`):** Deterministic, evidence-gated lessons extracted from closed tasks (`ARTEX_RSI_LESSONS=off|shadow|inject`), strictly governed by an immutable safety contract (no self-approval, no self-modifying code).
- **Reports & Exports (`report/`):** Renders single-finding and task-level deliverables in Markdown, CSV, JSON, and `md-zip` with consistent proof-strength summaries.

### 3.8 HTTP API Surface & Next.js Web Console

- **HTTP API (`server/`):** **302 method+path routes** on Go's `net/http` mux, every route explicitly registered with `perm.Public` or `perm.Authenticated` (`server/perm/perm.go`):
  - Core domains: `/api/tasks` (52), `/api/exploration` (26), `/api/traffic` (25), `/api/intercept` (20), `/api/agents` (19), `/api/llm` (19), `/api/skills` (12), `/api/conversations` (12), `/api/notify` (8), `/api/workspace` (7), `/api/tools` (7), `/api/companies` (6), `/api/settings` (6), `/api/task-archives` (6), `/api/mcp` (5), `/api/proxy-pool` (5), `/api/sync` (5), `/api/browser` (5), `/api/asset-intercept` (5), `/api/auth` (5), `/api/assets` (4), `/api/task-categories` (4), `/api/task-templates` (4), `/api/visibility` (4), `/api/target-gate` (4), `/api/logs` (3), `/api/chat` (3), `/api/tokens` (3), `/api/chat-bridges` (3), `/api/triggers` (2), `/api/commands` (2), `/api/side-questions` (2), plus `/api/health`, `/api/ready`, `/api/stats`, `/api/skill-gaps`, `/api/gc`, `/api/report`, `/api/active`, `/api/audit`.
- **Web Console (`web/src/app/`, 29 pages, i18n in English + `fr`, `pt-BR`, `tr`, `vi`, `zh-CN`):**
  - *Auth & Entry:* `/login`, `/setup`, `/`
  - *Core Operations:* `/dashboard`, `/chat`, `/function/tasks`, `/function/tasks/detail` (sessions, transcripts, `@xyflow/react` exploration graph, scope, task egress view, credentials, constraints, main-agent chat), `/function/findings`, `/function/findings/detail` (evidence bindings, retests, reports), `/function/assets` (inventory + `@antv/g6` coverage graph), `/function/traffic` (MITM stream, replay, rewrite rules, tamper hooks), `/function/browser` (live shared browser take-over), `/function/commands` (tool/command audit log), `/function/llm-records`, `/function/sync` (ScopeSentry), `/function/workspace` (file manager)
  - *System Administration:* `/system/agents`, `/system/agents/detail`, `/system/llm`, `/system/mcp`, `/system/skills`, `/system/tools`, `/system/intercept`, `/system/intercept/approvals`, `/system/intercept/assets`, `/system/notify`, `/system/chat-bridge`, `/system/logs`, `/system/settings`

### 3.9 Companion Components (Extension, Spectranox Redevil & Local LLM)

1. **Chrome/Edge Traffic Capture Extension (`extension/`):**
   - Manifest V3 extension using `chrome.debugger` (`Network.enable` / `Network.getResponseBody`).
   - Captures operator-authenticated browsing sessions (after manually solving CAPTCHAs/2FA), skips binary MIME types (`image/`, `font/`, `audio/`, `video/`, `application/octet-stream`), caps bodies at `256 KiB`, queues batches of 10 (max 50/request), and POSTs to `POST /api/traffic/ingest` with the operator's Bearer JWT token.
2. **Spectranox Redevil (`spectranox redevil/`):**
   - Native multi-tab desktop web browser written in **Rust** (`tao` + `wry` WebView2 on Windows / WebKit on macOS & Linux).
   - Strictly isolates chrome & sidebar UI on custom `spectranox://` scheme from untrusted web tabs so pages cannot access ARTEX JWT tokens, bookmarks, or history (`%LOCALAPPDATA%\SpectranoxRedevil\state.json`).
   - Built-in **ARTEX Inspector Sidebar (`Ctrl+Shift+A`)**: one-click ARTEX console launch (`http://127.0.0.1:8787`), live `/api/health` monitoring, toggleable HTTP/SOCKS5 proxy routing through ARTEX `:8788` (with isolated WebView2 profiles per proxy target), and real-time `fetch()`/`XMLHttpRequest` capture (`REC`) batch-ingesting directly into `POST /api/traffic/ingest`.
3. **Local LLM Launcher (`local-llm/start-artex-llm.bat`):**
   - Windows helper script launching `llama-server.exe` on `127.0.0.1:8790` with a 32K context window (`-c 32768 --jinja --offline`) so Dockerized ARTEX can connect to it via `http://host.docker.internal:8790/v1` using the keyless `ollama` profile format.

---

## 4. Step-by-Step Blueprint: Building This Project From Scratch

Follow these **12 ordered engineering phases** if you want to architect and build a complete ARTEX-style autonomous pentesting platform from an empty directory.

### Phase 1: Repository Layout, Go Module & Configuration Layer

1. **Initialize the Go module** targeting Go 1.26+ with `CGO_ENABLED=0` compatibility:
   ```text
   artex/
   ├── cmd/                # 8 executable entrypoints (artex, artex-runner, artex-egress-proxy, ...)
   ├── config/             # JSON file + env resolution, DSN builder, credential redaction
   ├── db/                 # PostgreSQL pool, embedded schema.sql, migrations/*.sql, AES-GCM secrets
   ├── agent/              # Norma SDK roles (goals/planner/worker/mainagent/retester), tools, budgets
   ├── llmpool/ llmpolicy/ llmrec/  # Failover circuit breaker, retry policy, raw wire recorder
   ├── traffic/ evidence/  # MITM/SOCKS5 proxy, SQLite FTS, rewrite/tamper VM, SHA-256 evidence blobs
   ├── intercept/ guard/ egress/    # Shell AST gate, TargetGate, PinnedDialer, StatefulGuard, noise pacing
   ├── sandbox/            # Docker & Kubernetes runner backend, allowlist egress proxy, policy engine
   ├── server/             # net/http API mux, Engine loop, Manager, JWT/RBAC, SSE, go:embed UI
   ├── enrich/ notify/ chatbridge/ archivestore/ report/ ghidra/ mcphttp/ knowledge/ sidequestion/
   ├── skills/ wordlists/  # Modular SKILL.md playbooks and curated offline fuzzing wordlists
   ├── web/                # Next.js 16 + React 19 + TypeScript static-export frontend
   ├── extension/          # Chrome MV3 traffic capture extension
   ├── deploy/helm/        # Kubernetes Helm chart
   └── spectranox redevil/ # Optional native Rust companion browser
   ```
2. **Implement `config/config.go`:**
   - Resolve `BaseDir()` (detecting temporary `go run` directories so dev runs resolve relative to CWD), `KeyDir()` (`ARTEX_JWT_KEY_DIR` outside `data/`), `SkillDir()`, and `Path()` (`ARTEX_CONFIG` > `./config.json` > `<BaseDir>/config.json`).
   - Implement strict DSN precedence (`ARTEX_PG_DSN` > `ARTEX_PG_HOST/PORT/USER/PASSWORD/DBNAME/SSLMODE` with proper URL percent-encoding > `config.json`) with **fail-closed behavior** (no silent default database).
   - Implement `config.Redact(dsn)` to scrub URL userinfo, secret query/fragment params, and libpq `password=` keywords before any log line is emitted.

### Phase 2: PostgreSQL Dual-Graph Schema, Migrations & AES-256-GCM Secret Sealing

1. **Design `db/schema.sql` (idempotent baseline):**
   - **Asset Layer:** `companies`, `company_scope`, `assets` (6 types with partial unique dedup indexes, GIN indexes on `task_ids`/`technologies`/`open_ports`, GiST `inet_ops` on `c_segment`).
   - **Exploration Layer:** `explorations` (`round_no`), `exploration_nodes` (7 kinds, `content_version`, `cold_since_round`, `last_heartbeat_at`, `unclaim_token`), `exploration_edges` (`spawns`, `derived_from`, `yields`, `proves`, `covers`), `exploration_anchors`, `task_constraints`, `activity`, `main_sessions`.
   - **Task & Scope Layer:** `tasks`, `task_categories`, `task_templates`, `task_relations`, `task_asset_links`, `task_scope` (`approved_by_operator`), `task_scope_egress`, `task_credentials`, `task_archives`.
   - **Agent & Extensibility Layer:** `agents`, `agent_prompts` (versioned), `agent_prompt_vars`, `tools`, `mcp_servers`, `mcp_tools_cache`, `agent_visibility`, `agent_skill_visibility`, `skill_usage`, `tool_usage`, `agent_triggers`, `scheduler_state`.
   - **Findings & Evidence Layer:** `findings` (`poe_level`, `verification_status`, `status`, `report_state`, `evidence_version`), `finding_retests`, `traffic_evidence_snapshots`, `finding_traffic_bindings`, `coverage_ledger`, `coverage_ledger_history`.
   - **Control, LLM & Ops Layer:** `settings`, `llm_profiles`, `llm_profile_health`, `conversations`, `conversation_activities`, `intercept_rules`, `intercept_pending`, `target_pins`, `target_gate_exemption_log`, `asset_intercept_rules`, `task_intercept_rules`, `notification_channels`, `notification_events`, `notification_deliveries`, `side_question_sessions`, `side_question_requests`, `rsi_lessons`, `rsi_lesson_evidence`, `rsi_lesson_usage`, `server_logs`.
2. **Build versioned migration runner (`db/db.go` + `db/migrations/0001..0029`):**
   - Embed `schema.sql` and `migrations/*.sql` via `//go:embed`.
   - Acquire a session-pinned PostgreSQL advisory lock (`pg_advisory_lock(7337741001)`), run `schema.sql` with deadlock retry, apply pending numbered migrations transactionally, and store `(name, sha256)` in `schema_migrations`—refusing startup if an already-applied migration's checksum changes.
   - Add migrations for `llm_records`, `llm_usage`, `llm_context`, `traffic_rewrite_rules`, `activity_outbox`, `traffic_tamper_hooks`, `chat_bridges*`, `planner_progress`, `proxy_pool`, and `users`/`user_identities`/`user_sessions`.
   - Seed built-in agents, prompt variables, default browser/ScopeSentry MCP rows, default destructive-command intercept rules, and `.gov`/`.edu` asset block rules idempotently (guarded by one-time `settings` flags so user edits are never overwritten).
3. **Implement `db/secrets.go`:**
   - Generate or load a 32-byte key (`ARTEX_SECRET_KEY` or `keys/secret.key` mode `0600`).
   - Encrypt text columns as `enc:v1:<base64(nonce||ciphertext)>` and JSONB columns as `{"__artex_enc":"enc:v1:..."}` using AES-256-GCM with AAD `<table>.<column>` or `settings.<key>`.
   - Derive domain-separated HMAC sub-keys (`deriveSubKey`) for proxy-pool uniqueness hashes and sensitive traffic-trace fingerprints.
   - Implement atomic `RotateSecretKey` (re-encrypts all secret columns + rehashes `proxy_pool` + bumps `auth.password_version` + revokes `user_sessions` in one transaction).

### Phase 3: LLM Abstraction, Circuit-Breaker Pool & Wire Telemetry

1. **Build `agent/provider.go` and `agent/bedrock_gateway.go`:**
   - Implement `llm.Provider` adapters for Anthropic Messages API, OpenAI Chat Completions, OpenAI Responses API, keyless Ollama, and bearer-authenticated Bedrock Gateways (decoding AWS binary eventstream frames and adapting Anthropic/OpenAI response shapes).
   - Add per-profile token-bucket rate limiting, custom User-Agent, custom encrypted headers, prompt-cache session affinity headers, and `max_tokens`/`max_completion_tokens` handling.
2. **Build `llmpool/` and `llmpolicy/`:**
   - Wrap provider chains in `llmpool.Pool` implementing `Stream()` and `Complete()`.
   - Track consecutive failures, circuit-breaker trips, and exponential cooldowns in `llmpool.Registry` (periodically flushed to `llm_profile_health`).
   - Enforce the **safe-window failover rule**: only fail over to the next profile if an error occurs *before* the first token or tool call event is yielded to the caller.
   - Support task-level round-robin worker rotation (`llm_rotate`).
3. **Build `llmrec/`:**
   - Wrap every provider in a recording decorator persisting sanitized wire exchanges to `llm_records`, token/cache/EUR cost rows to `llm_usage`, and prompt-size breakdowns to `llm_context`.

### Phase 4: Recording MITM/SOCKS5 Proxy, SQLite FTS, Tamper Hook VM & Evidence Store

1. **Build `traffic/`:**
   - Generate and persist a local root CA (`ca.go`, key locked to `0600`).
   - Start a `go-mitmproxy`-backed HTTP/HTTPS MITM listener (`:8788`) plus SOCKS5 TCP/UDP and optional Linux transparent listeners.
   - Index captured exchanges in pure-Go SQLite (`modernc.org/sqlite`) with an async FTS indexing queue (`fts_queue.go`), spilling large bodies into `data/traffic/_blobs`.
   - Implement `har.go` (HAR import/export), `replay.go` (request replay), `external.go` (`POST /api/traffic/ingest` for extensions/Spectranox), and `stream.go` (live SSE updates).
   - Implement `rewrite_flow.go` (declarative request/response matchers & mutations with sensitive taint tracking) and `rewrite_hooks.go` (AST-validated pure-Go interpreter VM using `go/parser` with strict step/memory/wall-clock/stdlib sandboxing).
2. **Build `evidence/store.go` and `cmd/artex-evidence-verify`:**
   - Copy captured request/response bodies to content-addressed paths `<data>/evidence/blobs/<first2>/<sha256>.bin`, verify hashes before committing PostgreSQL `traffic_evidence_snapshots` and `finding_traffic_bindings` under advisory lock `7337741004`, and run a 24-hour-delayed hourly garbage collector for unreferenced blobs.
   - Build `cmd/artex-evidence-verify` to validate exported `md-zip` archives completely offline with zip-bomb caps.

### Phase 5: Safety Control Plane (Interception, Target Gate, Stateful Leases & Egress Pacing)

1. **Build `intercept/` and `guard/`:**
   - Implement rule matching (`string`, `regex`, and `mvdan.cc/sh/v3` AST `argv` prefix) plus compound command decomposition (`argv_compound.go`) so wrappers (`sudo`, `env`, `xargs`, `sh -c`) cannot bypass deny/ask rules or inherit allow rules.
   - Build pending human approval queuing (`intercept_pending`), risk scoring (`risk.go`), optional closed-list LLM judge (`closed_judge.go`), and Norma `PreToolUse` hook wiring (`guard/guard.go`).
   - Build Target Gate (`target_gate.go`, `target_extract.go`, `target_pins`) and `PinnedDialer` + `RedirectCheck` (`target_dial.go`, `target_redirect.go`) so every HTTP dial re-resolves DNS and connects only to approved IPs.
   - Build `StatefulTargetGuard` (`stateful_guard.go`) providing per-host mutation leases with TTL/heartbeat and server-side waiting (`wait_for_lease`).
2. **Build `egress/`:**
   - Implement per-host token-bucket pacing, jitter, concurrency caps, 429/503 `Retry-After` backoff, and short GET coalescing/caching for `quiet` / `balanced` / `aggressive` profiles, wired into both platform HTTP clients and the recording proxy.

### Phase 6: Multi-Agent Core, Domain Tools, Skills, Knowledge Pack & Cold-Digest Compaction

1. **Integrate `norma` SDK (`agent/`):**
   - Implement `Goals`, `Planner`, `Worker`, `MainAgent`, `ChatAgent` (`auto`/`pentest`), and `Retester` using `norma/agentcore`, `norma/harness`, and `norma/transcript`.
   - Implement `ToolSet` (`agent/tools.go`, `tools_insert.go`, `tools_ghidra.go`, `tools_creds.go`, `bbot_ingest_tool.go`, `scan_ingest_tool.go`, `knowledge_tool.go`) and the `ToolResolve` decorator (`agent/toolcatalog.go`) that overrides descriptions/schemas and injects scalar defaults from PostgreSQL.
2. **Add Autonomy & Safety Enhancers:**
   - Nonce-tagged `UNTRUSTED_OUTPUT` framing (`untrusted_boundary.go`, `data_envelope.go`).
   - Persistent per-task planner `TodoStore`, hypothesis tracking (`hypothesis.go`), capability ledger (`capability.go`), anti-poll (`antipoll.go`), fail-loop breaker (`failloop.go`), and constant-gate detector (`gate_constant.go`).
   - Cold-digest graph folding (`coldgraph.go`, `tools_digest.go`).
   - Hierarchical `BudgetLedger` (`budget.go`) and forced wrap-up settlement (`wrapup.go`).
   - Built-in compaction + optional NOA integration (`compaction.go`, `noa.go`).
3. **Bundle Knowledge & Skills:**
   - Generate `knowledge/data/{attack,wstg,cwe}.json` via `scripts/knowledge/build.py` and embed with `go:embed`.
   - Author reusable playbooks under `skills/<name>/SKILL.md` with YAML frontmatter.

### Phase 7: Isolated Per-Task Container Sandbox & Companion Binaries

1. **Implement `sandbox/`:**
   - Define the runner HTTP protocol (`POST /v1/tasks/{id}/ensure`, `POST /v1/tasks/{id}/exec`, `POST /v1/tasks/{id}/kill`, `DELETE /v1/tasks/{id}`, `GET /v1/health`) authenticated with `Authorization: Bearer $ARTEX_RUNNER_TOKEN`.
   - Implement Docker Engine backend (`sandbox/docker.go`, `docker_mcp.go`) and Kubernetes backend (`sandbox/kube.go`).
   - Implement `sandbox/policy.go` + `sandbox/never.go` + `sandbox/proxy.go` for per-task allowlist enforcement (domain suffixes + CIDRs, deny-by-default, blocking RFC1918/link-local/metadata/bridge-gateways/NAT64, DNS pinning, and `/audit/egress.jsonl` logging).
2. **Build the 5 Sandbox Binaries:**
   - `cmd/artex-runner` (listens on `:8789` over internal `runner-net`).
   - `cmd/artex-egress-proxy` (HTTP/CONNECT `:3128` + SOCKS5 `:1080`).
   - `cmd/artex-exec-wrap` (PID-1 zombie reaper + `/proc`-backed `--kill-uid 10001` kill switch).
   - `cmd/artex-nmap` (SOCKS5-only TCP connect scanner shim placed at `/usr/local/bin/nmap`).
   - `cmd/artex-mcp-bridge` (stdio MCP bridge for containerized MCP servers like `Dockerfile.mcp-rea`).

### Phase 8: HTTP Server, Event-Driven Engine, Auth, SSE & Background Daemons

1. **Build `server/engine.go` and `server/manager.go`:**
   - Wire debounced graph-change notifications, quiet-mode open-goal fingerprinting, concurrent worker claiming loops, deadline/pause shifting, budget enforcement, delete barriers, and sandbox client calls.
2. **Build `server/server.go`:**
   - Register all REST and SSE endpoints with explicit `perm.Public` / `perm.Authenticated` enforcement, JWT HS256 middleware, login rate limiter, `ARTEX_TRUSTED_PROXIES` extraction, security headers, and first-run one-time setup token claim.
   - Implement Linux executor privilege dropping (`uid/gid 10001`), startup workspace permission migration (`.exec-permissions-v1`), and fail-closed `IsolationSelfTest`.
   - Implement opt-in `sharedBrowser` (`--remote-debugging-pipe` + per-run token CDP proxy + operator take-over lock).
3. **Wire Background Subsystems:**
   - `enrich/`: async DNS + HTTP asset enrichment.
   - `notify/`: outbox fan-out and delivery worker for 7 channels with SSRF guards.
   - `chatbridge/`: Telegram long-polling bot + cryptographic nonce approval buttons.
   - `archivestore/`: FIFO `.tar.zst` archiver/restorer supporting local disk and S3.
   - `sidequestion/`: `/btw` checkpoint Q&A runner.
   - `ghidra/`: HTTP client for the internal Ghidra sidecar.
   - `report/`: Markdown/CSV/JSON/`md-zip` exporter.
   - `scheduler`: P3 agent trigger scheduler (`interval`, `on_finding`, `on_goal_met`, `on_task_timeout`, `on_tool_call`, `on_task_create`).

### Phase 9: Next.js 16 Frontend, Interactive Graphs & `go:embed` Single-Binary Packaging

1. **Scaffold `web/`** with Next.js 16, React 19, TypeScript, Tailwind CSS v4, shadcn/ui, Radix UI, Zustand, Biome linter/formatter, and multi-locale `src/i18n/` dictionaries.
2. **Configure dual build modes in `web/next.config.mjs`:**
   - *Development (`npm run dev`):* reverse-proxies `/api/*` to `http://localhost:8787` with hot reload.
   - *Mock Demo (`NEXT_PUBLIC_MOCK=1`):* intercepts API calls in `src/lib/mock/` for backend-free previews.
   - *Static Export (`NEXT_EXPORT=1 next build`):* emits `output: "export"` + `trailingSlash: true` into `web/out/`.
3. **Implement all 29 UI pages:**
   - SSE live activity & traffic viewers (`src/lib/sse.ts`, `src/lib/traffic-stream.ts`).
   - Interactive Exploration Graph with `@xyflow/react` and Force-Directed Asset Coverage Graph with `@antv/g6`.
   - Dashboard charts with `recharts`, approval banners/queues, task egress audit panel, tamper-hook code editor + dry-run tester, and live shared-browser canvas with Take Over / Hand Back controls.
4. **Embed into Go (`server/webui_embed.go`):**
   - Use `//go:build embedui` with `//go:embed all:webui/dist` (note `all:` is mandatory to include `_next/`), serving immutable hashed chunks with ETags + gzip and SPA fallback to `index.html`.

### Phase 10: Multi-Stage Dockerfiles, Compose Overlays, Helm Chart & Verification

1. **Author `Dockerfile` (4 stages):**
   - `web` (`node:22-bookworm-slim`): `npm ci --ignore-scripts && npm run build:static`
   - `build` (`golang:1.26.11-bookworm`): copies `web/out` → `server/webui/dist` and runs `build.sh` with `-tags embedui -trimpath -ldflags "-s -w"`
   - `tools` (`debian:bookworm-slim`): downloads SHA-256-pinned `nuclei`, `httpx`, `subfinder`, `katana`, `ffuf`, `dalfox`, commit-pinned `sqlmap`, and commit-pinned `nuclei-templates` (>10,000 templates)
   - `runtime` (`python:3.12-slim-bookworm`): installs OS/Python recon tools, pinned Node 22, hash-locked `bbot` venv (`requirements-bbot.lock`), pinned Playwright MCP/CLI + Chromium, creates `artex-exec` (`10001:10001`), strips all setuid/setgid bits (`chmod a-s`), copies `artex`, `start.sh`, `skills/`, and `wordlists/`.
2. **Author Sandbox & Sidecar Dockerfiles:** `Dockerfile.runner`, `Dockerfile.worker`, `Dockerfile.egress-proxy`, `Dockerfile.mcp-rea`, `egress-guard/Dockerfile`.
3. **Author Compose Stack & Overlays:**
   - `docker-compose.yml` (`postgres` SCRAM-SHA-256, `artex`, `artex-runner`, and `build-only` services `artex-worker` & `artex-egress-proxy`)
   - `docker-compose.desktop.yml` (named volumes for Windows/macOS Docker Desktop POSIX isolation)
   - `docker-compose.ghidra.yml` (internal no-egress Ghidra sidecar)
   - `docker-compose.egress.yml` (optional `egress-guard` overlay)
   - `docker-compose.selinux.yml` (private `:Z` bind-mount labels)
   - `docker-compose.ghcr.yml` (prebuilt GHCR release stack)
4. **Author Kubernetes Helm Chart (`deploy/helm/artex/`)** and **CI verification script (`scripts/verify.sh`)** running `gofmt`, `go build`, `go vet`, `go test -race`, `govulncheck`, `tsc --noEmit`, web unit tests, `shellcheck`, and Python benchmark/posture tests.

### Phase 11: Chrome MV3 Traffic Capture Extension

1. Create `extension/manifest.json` (Manifest V3) requesting `debugger`, `storage`, `tabs`, and `<all_urls>`.
2. Implement `extension/background.js` service worker attaching `chrome.debugger` (`v1.3`) to the active tab, listening to `Network.requestWillBeSent`, `Network.responseReceived`, and `Network.loadingFinished`, fetching non-binary response bodies (truncated at 256 KiB), batching 10 exchanges at a time, and POSTing to `${serverUrl}/api/traffic/ingest` with `Authorization: Bearer <token>`.
3. Create `extension/popup.html` and `extension/popup.js` for server URL/token setup, Start/Stop capture, flush button, and live counters.

### Phase 12: Spectranox Redevil Native Rust Desktop Browser & Local LLM Launcher

1. Initialize Cargo project (`spectranox redevil/Cargo.toml`) using `tao`, `wry` (`devtools` feature), `serde`, `serde_json`, `url`, `ureq`, `chrono`, `dirs`, and `uuid`.
2. Structure `src/` cleanly:
   - `main.rs`: multi-WebView window layout (top `92px` chrome WebView, optional `370px` sidebar WebView, active tab WebViews with isolated proxy `WebContext` profiles, CLI options `--proxy`, `--no-proxy`, `--artex-url`, `--devtools`).
   - `navigation.rs`: smart omnibar resolving URLs, bare domains, loopback hosts, `spectranox://` internal pages, search engine fallback, and blocking unsafe `javascript:` omnibar inputs.
   - `state.rs`: atomic persistence of bookmarks, history, and settings under `%LOCALAPPDATA%\SpectranoxRedevil\state.json`.
   - `artex.rs`: health check (`GET /api/health`), proxy URL validation, exchange sanitization (256 KiB cap, skipping binary MIME types), and batch ingestion (`POST /api/traffic/ingest`).
   - `ipc.rs` & `ui/{mod.rs,chrome.html,home.html,sidebar.html}`: strict IPC boundary between isolated `spectranox://` UI and content tabs.
3. Add `local-llm/start-artex-llm.bat` to launch a local OpenAI-compatible `llama-server` on port `8790` with `32768` context length for offline local-GPU operation.

---

## 5. Step-by-Step Build, Configuration & Run Instructions (This Repository)

### 5.1 Prerequisites

| Deployment Path | Required Software |
| :--- | :--- |
| **Docker Compose (Recommended)** | Docker Engine 24+ (or Docker Desktop on Windows/macOS), Docker Compose v2, Docker Buildx plugin; free host ports `8787` (UI/API) and `8788` (recording proxy) |
| **Native Source Build** | Go `1.26.11+`, Node.js `>= 20.9` (Node `22 LTS` recommended), npm, PostgreSQL `16+` |
| **Spectranox Redevil (Optional)** | Rust toolchain (`rustup` / `cargo`, edition 2021); on Windows: Microsoft Edge WebView2 Runtime (preinstalled on Win 10/11) |
| **LLM Exploration** | An Anthropic / OpenAI / OpenAI-compatible / Bedrock Gateway API key, local Ollama, or local `llama.cpp` server (can be configured after startup in the UI) |

---

### 5.2 Method A: Docker Compose Stack (Recommended Production & Sandbox Setup)

> **Critical rule:** `artex-worker` and `artex-egress-proxy` are `build-only` services instantiated dynamically per task by `artex-runner`. A plain `docker compose up -d --build` **skips them** and causes the first task to fail with `No such image: artex-egress-proxy:local`. Always run **both** build commands below!

#### Step 1 — Prepare `.env`

**On Windows (PowerShell):**
```powershell
cd d:\artex
Copy-Item .env.example .env
# Generate a 64-char hex token for ARTEX_RUNNER_TOKEN:
-join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Maximum 256) })
```

**On Linux / macOS / WSL2 (Bash):**
```bash
cd /path/to/artex
cp .env.example .env
openssl rand -hex 32   # paste into ARTEX_RUNNER_TOKEN
```

Edit `.env` and set at minimum:
- `POSTGRES_PASSWORD=<strong-password>`
- `ARTEX_RUNNER_TOKEN=<64-hex-char-secret>`
- Optional: `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` (or leave empty and configure in the UI)
- Optional (for local Ollama / local `llama.cpp`): `ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434,host.docker.internal:8790`
- Optional (to access from another host or Windows browser into WSL): `ARTEX_BIND_ADDR=0.0.0.0`

#### Step 2 — Build All 4 Images (Panel, Runner, Worker, Egress Proxy)

```bash
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
```

#### Step 3 — Start the Stack

Choose the command matching your OS:

- **Windows / macOS (Docker Desktop) — REQUIRED Desktop Overlay:**
  Docker Desktop bind mounts do not enforce POSIX `chown`/`chmod`, which causes the fail-closed agent isolation self-test to fail. Layer `docker-compose.desktop.yml` to use VM-native named volumes for `data`, `keys`, and `skills`:
  ```powershell
  docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
  ```
  *(Use the same `-f docker-compose.yml -f docker-compose.desktop.yml` flags for all subsequent `logs`, `ps`, `up`, and `down` commands.)*

- **Native Linux (ext4/XFS filesystem):**
  ```bash
  docker compose up -d
  ```

- **Fedora / RHEL / Rocky / Alma with SELinux Enforcing:**
  ```bash
  docker compose -f docker-compose.yml -f docker-compose.selinux.yml up -d
  ```

- **Optional — Add Ghidra Static Binary Analysis Sidecar:**
  ```bash
  # Native Linux:
  docker compose -f docker-compose.yml -f docker-compose.ghidra.yml up -d

  # Windows / macOS Docker Desktop:
  docker compose -f docker-compose.yml -f docker-compose.desktop.yml -f docker-compose.ghidra.yml up -d
  ```

- **Optional — One-Click Linux/macOS Script:**
  ```bash
  ./install.sh   # detects Docker/Podman, generates .env & ARTEX_RUNNER_TOKEN, builds all images, starts stack
  ```

#### Step 4 — Verify Stack Health & Get Setup Token

```powershell
# On Windows Docker Desktop:
docker compose -f docker-compose.yml -f docker-compose.desktop.yml ps
curl.exe -sS http://127.0.0.1:8787/api/health
docker compose -f docker-compose.yml -f docker-compose.desktop.yml logs artex | Select-String "Setup token"
```

```bash
# On Native Linux:
docker compose ps
curl -sS http://127.0.0.1:8787/api/health
docker compose logs artex | grep -i "Setup token"
```

Expected health output: `{"ok":true}` (plus version info).

---

### 5.3 Method B: Build Single Binary & CLI Tools From Source (Native Host)

Use this path if you want a standalone single Go binary with the Next.js UI embedded (requiring an existing PostgreSQL 16 database).

#### Step 1 — Build & Stage the Static Next.js Frontend

**On Windows (PowerShell):**
```powershell
cd d:\artex\web
npm ci --ignore-scripts
npm run build:static
cd ..
if (Test-Path .\server\webui\dist) { Remove-Item -Recurse -Force .\server\webui\dist }
New-Item -ItemType Directory -Force -Path .\server\webui\dist | Out-Null
Copy-Item -Recurse -Force .\web\out\* .\server\webui\dist\
```

**On Linux / macOS (Bash):**
```bash
cd web && npm ci --ignore-scripts && npm run build:static && cd ..
mkdir -p server/webui/dist
rsync -a --delete web/out/ server/webui/dist/
```

#### Step 2 — Compile the Embedded `artex` Binary (and Companion CLIs)

**On Windows (PowerShell):**
```powershell
cd d:\artex
$env:CGO_ENABLED = "0"
$ver = (git describe --tags --always --dirty) -replace '^v',''
$rev = git rev-parse HEAD

go build -tags embedui -trimpath `
  -ldflags "-s -w -buildid= -X main.version=$ver -X main.revision=$rev" `
  -o artex.exe ./cmd/artex

# Optional: build standalone verification CLI tools
go build -trimpath -ldflags "-s -w" -o artex-evidence-verify.exe ./cmd/artex-evidence-verify
go build -trimpath -ldflags "-s -w" -o artex-archive-check.exe ./cmd/artex-archive-check
```

**On Linux / macOS (Bash):**
```bash
# Quick build for current OS/Arch using the official build script:
./build.sh
# Or build multi-platform release zips (linux/darwin/windows):
./build.sh --release

# Or compile directly:
CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
CGO_ENABLED=0 go build -trimpath -o artex-runner ./cmd/artex-runner
CGO_ENABLED=0 go build -trimpath -o artex-egress-proxy ./cmd/artex-egress-proxy
CGO_ENABLED=0 go build -trimpath -o artex-exec-wrap ./cmd/artex-exec-wrap
CGO_ENABLED=0 go build -trimpath -o artex-nmap ./cmd/artex-nmap
CGO_ENABLED=0 go build -trimpath -o artex-mcp-bridge ./cmd/artex-mcp-bridge
CGO_ENABLED=0 go build -trimpath -o artex-evidence-verify ./cmd/artex-evidence-verify
CGO_ENABLED=0 go build -trimpath -o artex-archive-check ./cmd/artex-archive-check
```

#### Step 3 — Configure PostgreSQL & Launch

1. Copy `config.example.json` to `config.json` and fill in your PostgreSQL connection (`host`, `port`, `user`, `password`, `dbname`, `sslmode`), or set `ARTEX_PG_DSN` / `ARTEX_PG_*`.
2. Decide sandbox mode:
   - With `artex-runner` running: set `ARTEX_SANDBOX=required`, `ARTEX_RUNNER_URL`, `ARTEX_RUNNER_TOKEN`.
   - Local development without Docker sandbox: explicitly set `ARTEX_SANDBOX=off` (prints a degraded-mode warning banner).
   - On non-root Linux or Windows native host dev without UID-10001 isolation: set `ARTEX_ALLOW_UNISOLATED=1` if startup isolation self-test stops.
3. Launch via the supervisor script (handles crash backoff and graceful restart):
   ```powershell
   # Windows:
   $env:ARTEX_SANDBOX = "off"
   .\start.bat -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788
   ```
   ```bash
   # Linux / macOS:
   ARTEX_SANDBOX=off ./start.sh -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788
   ```

---

### 5.4 Method C: Hot-Reload Development Mode & Mock UI Mode

- **Full-Stack Dev Mode (Linux / macOS / WSL2):**
  ```bash
  ./dev.sh
  # Starts Go backend (:8787) + MITM proxy (:8788) + Next.js dev server (:5173, proxying /api -> :8787)
  ```
- **Full-Stack Dev Mode (Windows — two PowerShell terminals):**
  ```powershell
  # Terminal 1 (Backend):
  cd d:\artex
  $env:ARTEX_SANDBOX = "off"
  go run ./cmd/artex -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788

  # Terminal 2 (Frontend with hot reload):
  cd d:\artex\web
  npm run dev
  ```
- **Frontend-Only Mock Preview (No PostgreSQL or Go backend needed):**
  ```powershell
  cd d:\artex\web
  $env:NEXT_PUBLIC_MOCK = "1"
  npm run dev
  ```

---

### 5.5 First-Run Initialization & LLM Setup (Cloud, Ollama, Bedrock, or Local `llama.cpp`)

1. Open **http://127.0.0.1:8787** in your browser.
2. On first visit you are redirected to `/setup`. Paste the one-time **Setup token** printed in the startup logs and set your administrator password.
3. Navigate to **System → LLM** and add one or more LLM profiles:
   - **Anthropic:** Format `anthropic`, Base URL `https://api.anthropic.com` *(no `/v1`)*, API key, Model.
   - **OpenAI / Compatible Gateway:** Format `openai` (or `openai-responses`), Base URL `https://api.openai.com/v1` *(with `/v1`)*, API key, click **↻** to refresh models.
   - **Bedrock Gateway:** Format `bedrock-gateway`, Gateway URL, full Bedrock model ID, Bearer token, optional custom headers (`Name: Value` per line).
   - **Local Ollama:** Format `ollama`, Base URL `http://host.docker.internal:11434/v1` (from Docker) or `http://127.0.0.1:11434/v1` (native), leave API key empty. Add `host.docker.internal:11434` to `ARTEX_LLM_PRIVATE_ENDPOINTS` in `.env` to allow UI model refresh & connection tests.
   - **Local `llama.cpp` GPU Server (`local-llm/`):**
     1. Run `d:\artex\local-llm\start-artex-llm.bat` (starts `llama-server.exe` on `127.0.0.1:8790` with `-c 32768 --jinja`).
     2. Add `host.docker.internal:8790` to `ARTEX_LLM_PRIVATE_ENDPOINTS` in `.env` and recreate `artex`.
     3. In **System → LLM**, create a profile with Format `ollama`, Base URL `http://host.docker.internal:8790/v1`, Model `deepseek-v4-pro-4b-uncensored`, no API key.
4. *(Optional)* **Enable Multi-LLM Worker Rotation:**
   - Set **Concurrent Workers** `>= 2` in **System → Settings**.
   - Leave **Worker** agent's model set to follow task in **System → Agents → Worker**.
   - When creating a task, select multiple profiles in **LLM config chain** and toggle **Enable multi-LLM worker rotation**.
5. **Create Your First Engagement:**
   - Add a **Company** & **Company Scope** (or explicit **Task Scope** with operator approval so sandbox egress allows your authorized target).
   - Go to **Tasks → New Task**, enter target description, goal, optional constraints/credentials/budgets, verify **Target Gate** posture, and start the task.

---

### 5.6 Installing & Using the Chrome Traffic Capture Extension

1. Open Chrome or Edge and navigate to `chrome://extensions` (or `edge://extensions`).
2. Enable **Developer mode** (top right).
3. Click **Load unpacked** and select `d:\artex\extension`.
4. Click the **ARTEX Traffic Capture** extension icon, enter:
   - **ARTEX URL:** `http://127.0.0.1:8787`
   - **Token:** Your authenticated ARTEX JWT token (from browser login session/storage).
5. Browse and authenticate to your authorized target normally, click **Start capture** (`REC` badge turns orange), interact with the app, and click **Stop** when done. Captured exchanges appear immediately under **Function → Traffic**.

---

### 5.7 Building & Running Spectranox Redevil (Rust Browser)

1. Ensure Rust (`cargo`) is installed (`rustc --version`).
2. Run unit tests and build the optimized release binary:
   ```powershell
   cd "d:\artex\spectranox redevil"
   cargo test
   cargo build --release
   ```
3. Launch Spectranox Redevil:
   ```powershell
   # Standard launch (opens spectranox://home):
   .\target\release\spectranox-redevil.exe

   # Launch pre-routed through ARTEX's MITM recording proxy and opening ARTEX console:
   .\target\release\spectranox-redevil.exe --proxy http://127.0.0.1:8788 http://127.0.0.1:8787
   ```
   Or double-click `d:\artex\spectranox redevil\launch.bat`.
4. Press `Ctrl+Shift+A` inside the browser to open the **ARTEX Inspector & Traffic Capture Sidebar**, check live ARTEX health, toggle proxy routing (`:8788`), paste your ARTEX JWT token, and toggle `REC` to push `fetch`/`XHR` traffic into ARTEX.

---

### 5.8 Verification, Tests, Backups, Secret Rotation & Troubleshooting

#### Running Automated Verification & Test Suites

```bash
# Full fast CI check (gofmt, go build, go vet, go test, web tsc + unit tests, shell/python checks):
./scripts/verify.sh

# Full CI check including Go race detector and static Next.js export:
./scripts/verify.sh --full

# Include vulnerability check (requires govulncheck):
./scripts/verify.sh --security
```

**On Windows (PowerShell):**
```powershell
# Go checks:
go build ./...
go vet ./...
go test -p 1 ./...

# Frontend type-check & unit tests:
cd d:\artex\web
npx tsc --noEmit
npm run test:navigation
npm run test:reducers
npm run test:polling
npm run test:replay
npm run test:tamper-hooks
npm run test:traffic-stream
npm run test:sse
npm run test:auth
```

*(Note: Setting `ARTEX_PG_DSN` enables PostgreSQL integration tests; each test package suffixes its own isolated test database via `db.SuffixTestDatabase`.)*

#### Offline Evidence Verification

```powershell
.\artex-evidence-verify.exe findings-export.zip
.\artex-evidence-verify.exe -sha256 <expected-archive-sha256> findings-export.zip
```

#### Backups & Secret Rotation

- **Always back up PostgreSQL + `data/` + `keys/secret.key` together.** A PostgreSQL dump without `keys/secret.key` (or `ARTEX_SECRET_KEY`) **cannot** decrypt stored API keys, credentials, or evidence headers.
- Native Linux backup: `./scripts/backup.sh --with-data`
- Docker Desktop named-volume backup:
  ```powershell
  docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/data ./backup-data
  docker compose -f docker-compose.yml -f docker-compose.desktop.yml cp artex:/app/keys ./backup-keys
  ```
- Atomic secret key rotation: `./scripts/rotate-secrets.sh` (invokes `artex -rotate-secrets -rotate-old-secret-file ... -rotate-new-secret-file ...`).

#### Common Troubleshooting

| Symptom | Root Cause & Fix |
| :--- | :--- |
| `No such image: artex-egress-proxy:local` on first task | You skipped the `build-only` profile. Run `docker compose --profile build-only build artex-worker artex-egress-proxy`. |
| `artex` container crash-loops with `self-test failed ... Bash can create files in /app/data` | Running on Windows/macOS Docker Desktop (or WSL `/mnt/c`) without named volumes. Start with `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`. |
| `failed to parse platform` during Docker build | Missing Docker Buildx plugin (`docker-buildx-plugin`). Install Buildx or use Docker Desktop. |
| Worker receives HTTP `403` from egress proxy even after approving Target Gate | Target Gate approves the tool call, not sandbox egress. Add and approve the domain/CIDR in **Task Scope** (`POST /api/tasks/{id}/scope`) or a task `allow` rule. |
| UI shows `dev` in the top bar | Normal for manual local builds without `ARTEX_VERSION` / `ARTEX_REVISION` build args. |
| Lost first-run setup token | Run `docker compose logs artex \| grep -i "setup token"` (on Desktop overlay, include `-f docker-compose.yml -f docker-compose.desktop.yml`). |
| Forgot console password after setup | Run `./reset-password.sh`. |
