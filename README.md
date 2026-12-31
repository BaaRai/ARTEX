<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX

[English](README.md) · [Bahasa Indonesia](docs/i18n/README.id.md) · [Deutsch](docs/i18n/README.de.md) · [简体中文](docs/i18n/README.zh-CN.md)

**Self-hosted autonomous penetration testing that keeps its receipts.**

Multi-agent offensive security built in Go. A planner breaks goals into targeted intents,
isolated workers run real tools and deterministic verifiers, and every finding stays bound to the
assets and captured HTTP traffic that prove it.

[![Release](https://badgen.net/github/release/BaaRai/ARTEX?label=release&color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![Downloads](https://img.shields.io/github/downloads/BaaRai/ARTEX/total?color=6b34db)](https://github.com/BaaRai/ARTEX/releases)
[![License](https://img.shields.io/github/license/BaaRai/ARTEX?color=6b34db)](LICENSE)
[![CI](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/BaaRai/ARTEX/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/BaaRai/ARTEX?color=6b34db)](go.mod)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20server-5865F2?logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh)
[![X](web/public/x-badge.svg)](https://x.com/racem_m3lm)

[Quick start](#quick-start) · [Capabilities](#what-artex-does) · [Screenshots](#screenshots) · [How it works](#how-it-works) · [Documentation](#documentation) · [Security](SECURITY.md) · [iOS client](ios/)

[![Join us on Discord](https://img.shields.io/badge/JOIN%20US%20ON-DISCORD-5865F2?style=for-the-badge&logo=discord&logoColor=white)](https://discord.gg/VKyvMTcgXh) [![Follow on X](web/public/x-badge-big.svg)](https://x.com/racem_m3lm)

</div>

---

> **Led and developed by [BaaRai](https://github.com/BaaRai) and 275+ contributors** (3,400+
> commits since `v0.3.15`). Thanks to [Autumn-27](https://github.com/Autumn-27) for the early
> `v0.3.15` foundation (457 commits, repository no longer public); modern ARTEX has since been
> largely rebuilt and expanded here with isolated Docker/Kubernetes sandboxes, Linux Landlock,
> deterministic Go verifiers, replayable proof bundles, live browser sessions, Stateful Twin, and
> offline AD, cloud, source, binary, and Android analysis.

## What ARTEX does

ARTEX is not a chat wrapper around a scanner. It runs a closed exploration loop over two linked
graphs (assets and reasoning), backed by real protocol verifiers and strict execution boundaries.

- **Replayable proof bundles & fix verification**: Findings bind to captured HTTP traffic, export
  as sanitized JSON/ZIP PoC bundles (`repro.py` and `repro.sh`), and can be replayed against a
  patched target with deterministic verdicts (`reproduced`, `not_reproduced`, `inconclusive`)
  requiring no LLM.
- **Deterministic Go verifiers**: Native engines for SQL injection, timing differentials, race
  conditions (`RaceHTTP`), HTTP desync, WAF/403 differential evasion, parameter mining, GraphQL,
  JWT/OIDC, and built-in HTTP + DNS out-of-band callbacks.
- **Multi-account access control & Stateful Twin**: Sync live authenticated browser sessions into
  an in-memory vault (`extension/`), replay requests across identities (`AuthMatrix`) with CSRF
  swapping, and build an application state model directly from recorded traffic.
- **Beyond web apps**: Offline attack-path graphs for Active Directory, AWS, Azure/Entra ID, GCP,
  and Kubernetes; source-code surface graphs (Go, JS/TS, Python, Java, PHP, Ruby, C/C++); ELF, PE,
  and Mach-O binary analysis (plus optional Ghidra); and static + ADB Android APK analysis.
- **Isolated execution with brakes**: Ephemeral per-task Docker or Kubernetes workers with Linux
  Landlock, port-level egress allowlists, human-in-the-loop interception (`argv`/regex/string),
  optional Turbo mode, token/turn budgets, a target noise governor, and untrusted-output framing.
- **Self-hosted & model-agnostic**: Single Go binary with an embedded Next.js UI and PostgreSQL.
  Works with Anthropic, OpenAI, OpenAI-compatible relays, or local Ollama, with failover and
  multi-provider worker rotation.

---

## Quick start

> First time installing ARTEX? See [INSTALL.md](INSTALL.md) for prerequisites, Docker Desktop
> instructions, and troubleshooting.

### Option 1: One-click installer (recommended)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
./install.sh
```

Select **1) all-Docker**. The script configures `.env`, starts PostgreSQL, the panel, and the
runner, and prints the login URL.

### Option 2: Prebuilt GHCR images (no local build)

```bash
git clone https://github.com/BaaRai/ARTEX.git
cd ARTEX
cp .env.example .env            # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN (openssl rand -hex 32)
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

Open **http://localhost:8787** and paste the one-time setup token printed at startup:

```bash
docker compose logs artex | grep "Setup token"
```

### Option 3: Prebuilt binary archive (Linux, GitHub Releases)

Download the Linux ZIP from [GitHub Releases](https://github.com/BaaRai/ARTEX/releases). Each
archive unpacks into `artex-<version>-linux-<arch>/`; move it to a root-owned path whose parents
are traversable by UID `10001` (such as `/opt/artex` mode `0755`, not `/root` or a `0750` home
directory).

Native binary deployments require **Linux started as `root`**, an existing **PostgreSQL 16+**
instance, and a loopback-reachable **`artex-runner`** (built from `./cmd/artex-runner`, as the
release archive bundles the panel only) sharing `/opt/artex/data` and `/opt/artex/keys`:

```bash
# 1. Place the extracted archive directory directly at /opt/artex:
unzip artex-<version>-linux-amd64.zip -d /tmp
sudo mv /tmp/artex-<version>-linux-amd64 /opt/artex
sudo chown -R root:root /opt/artex && sudo chmod 0755 /opt/artex

# 2. Pull the matching sandbox images and start a host artex-runner:
docker pull ghcr.io/baarai/artex-worker:<version>
docker pull ghcr.io/baarai/artex-egress-proxy:<version>
export ARTEX_RUNNER_TOKEN="<your-runner-token>"
export ARTEX_RUNNER_ADDR="127.0.0.1:8789"
export ARTEX_WORKER_IMAGE="ghcr.io/baarai/artex-worker:<version>"
export ARTEX_EGRESS_PROXY_IMAGE="ghcr.io/baarai/artex-egress-proxy:<version>"
export ARTEX_WORKSPACE_ROOT="/opt/artex/data/tasks"
export ARTEX_AUDIT_ROOT="/opt/artex/data/egress-audit"
export ARTEX_KEYS_ROOT="/opt/artex/keys"
./artex-runner

# 3. Configure and start the panel from /opt/artex (in another terminal):
cd /opt/artex
cp config.example.json config.json   # set your PostgreSQL DSN (skill_dir matches /opt/artex/skills; clear if moved)
export ARTEX_RUNNER_URL="http://127.0.0.1:8789"
export ARTEX_RUNNER_TOKEN="<your-runner-token>"
sudo -E ./start.sh                   # starts ARTEX on http://localhost:8787
```

- **Windows (Docker Desktop):** use Option 1 (`./install.sh` on Git Bash layers
  `docker-compose.desktop.yml` automatically) or Option 2 with `-f docker-compose.desktop.yml`.
- **macOS (Docker Desktop):** use Option 2 with `-f docker-compose.desktop.yml` (or the manual
  Compose commands in [INSTALL.md](INSTALL.md#docker-desktop-on-windows-and-macos); `./install.sh`
  applies the Desktop overlay only on Windows). Bare-binary privilege-drop isolation is unsupported
  on Windows and macOS.
- For building from source, release signature verification, reverse proxies, and Kubernetes Helm
  charts, see [INSTALL.md](INSTALL.md) and the full
  [Deployment, Config & Ops Reference](https://github.com/BaaRai/ARTEX/blob/main/docs/DEPLOYMENT.md).

---

## Screenshots

| Tasks | Findings |
| :---: | :---: |
| ![Tasks](screenshots/tasks.png) | ![Findings](screenshots/findings.png) |

| Task execution and tool calls | Exploration graph |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| Asset coverage graph | Traffic recording |
| :---: | :---: |
| ![Asset coverage graph](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

<details>
<summary>More screenshots (chat, interception approvals, assets, agents, LLM, logs)</summary>

| Human-in-the-loop chat | Interception approvals |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Interception](screenshots/intercept.png) |

| Assets | Agent management |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Agent](screenshots/agents.png) |

| LLM configuration | Backend logs |
| :---: | :---: |
| ![LLM](screenshots/llm.png) | ![Logs](screenshots/logs.png) |

</details>

---

## How it works

ARTEX separates **what exists on the target** from **what has been tested** using two linked
PostgreSQL graphs:

- **Asset graph (shared per company):** Canonical tree of domains, subdomains, IPs, services, apps,
  and endpoints with automatic deduplication and coverage tracking.
- **Exploration graph (per task):** Directed lineage of `goal`, `intent`, `fact`, `finding`, and
  `hint` nodes connected by `spawns`, `derived_from`, `yields`, and `proves` edges.
- **Anchors & closed loop:** `exploration_anchors` ties every intent, fact, and finding to concrete
  assets. Any graph change wakes the planner, which dispatches focused intents to concurrent
  workers. Workers execute tools through the recording MITM proxy (`:8788`), share trace search
  memory across intents, and write evidence back until goals are proven.

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per task)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (shared per company)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the code-level package map, trust boundaries,
and database schema details.

---

## Documentation

| Area | Guides |
| :--- | :--- |
| **Install & deploy** | [INSTALL.md](INSTALL.md) · [Deployment, Config & Ops Reference](docs/DEPLOYMENT.md) · [Operations & Key Rotation](docs/OPS.md) · [Local systemd](docs/local-systemd-deployment.md) |
| **Isolation & security** | [SECURITY.md](SECURITY.md) · [Container Sandbox & Egress](docs/SANDBOX.md) · [Linux Landlock](docs/LANDLOCK.md) · [LLM Data Retention](docs/llm-data-retention.md) |
| **Proof & traffic** | [Proof Bundles & Verify-Fix](docs/proof-bundles.md) · [Browser Sessions & AuthMatrix](docs/browser-sessions.md) · [Traffic Evidence](docs/vulnerability-traffic-evidence.md) · [Rewrite Rules](docs/traffic-rewrite-rules.md) · [HAR Import/Export](docs/traffic-har.md) |
| **Offense & attack graphs** | [Active Directory Graph](docs/ad-graph.md) · [Cloud & Kubernetes Graph](docs/cloud-graph.md) · [Code Graph](docs/code-graph.md) · [Binary Surface](docs/binary-surface.md) · [Ghidra Sidecar](docs/ghidra.md) · [Android APK](docs/android.md) · [Injection Probes](docs/injection-probes.md) |
| **Models, MCP & modes** | [Local Models (Ollama)](docs/local-models.md) · [MCP Server](docs/MCP_SERVER.md) · [CTF Mode](docs/ctf-mode.md) · [Chat Bridges (Telegram)](docs/chat-bridge.md) · [Scanner User-Agent & SOC Correlation](docs/scanner-user-agent.md) |
| **Contributing** | [CONTRIBUTING.md](CONTRIBUTING.md) · [Architecture Companion](docs/ARCHITECTURE.md) · [CHANGELOG.md](CHANGELOG.md) |

---

## Development

Requires **Go 1.26+**, **Node.js 22+**, and **PostgreSQL 16+**.

```bash
./dev.sh                                # backend (:8787), proxy (:8788), and Next.js HMR (:3000)
go test ./...                           # Go unit tests
cd web && npm ci && node scripts/run-tests.mjs  # frontend tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and test isolation notes.

---

## Security

Please report security vulnerabilities privately through
[GitHub Security Advisories](https://github.com/BaaRai/ARTEX/security/advisories/new) instead of
opening a public issue. Full policy, disclosure timelines, and hardening notes live in
[SECURITY.md](SECURITY.md).

---

## Credits and prior art

Thank you to the 275+ contributors who helped build and harden ARTEX, and to
[Autumn-27](https://github.com/Autumn-27) for the original `v0.3.15` prototype that started it.

Prior art: [Cairn](https://github.com/oritera/Cairn) and approval-details UI inspired by
[AegisHook](https://github.com/RuoJi6/AegisHook).

---

## License and authorized use

Licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**; see [LICENSE](LICENSE).

ARTEX is built strictly for authorized security testing, penetration testing, red-team exercises,
and educational labs where you hold explicit written permission from the asset owner. Unauthorized
scanning or exploitation is prohibited, and you remain solely responsible for compliance with
applicable laws and engagement scope.
