<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX · Claude Subscription Bridge

**Run [ARTEX](https://github.com/BaaRai/ARTEX) agents on your Claude subscription via the Claude Agent SDK instead of a pay-per-token API key.**

[简体中文](README.zh.md) · [Bridge Guide](docs/claude-oauth.md) · [Sidecar Protocol](sidecar/claude-bridge/PROTOCOL.md) · [Install Guide](INSTALL.md) · [Upstream ARTEX](https://github.com/BaaRai/ARTEX)

</div>

---

## Overview

[ARTEX](https://github.com/BaaRai/ARTEX) is a self-hosted, multi-agent security testing platform. A planner breaks an assessment goal into smaller tasks, isolated worker containers run tools against the target, and every finding stays linked to the captured traffic that proves it. Upstream connects to Anthropic or OpenAI-compatible APIs (or a local Ollama), so long autonomous runs consume a large volume of billed tokens.

This fork adds a `claude-oauth` LLM format so ARTEX's planner, workers, main agent, and chat can run on a personal Claude subscription instead. Each role maintains a stateful session in the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview), which drives the stock Claude Code CLI with a `claude setup-token` credential. Model usage counts against your subscription's five-hour and weekly windows rather than an API bill.

Outside of the bridge layer, this repository is upstream ARTEX. Tools, container sandboxes, scope rules, approval gates, budgets, context compaction, and evidence tracking work unchanged. The diff stays small so upstream releases merge cleanly, and upstream's documentation ([Architecture](docs/ARCHITECTURE.md), [Sandbox](docs/SANDBOX.md), [Operations](docs/OPS.md)) applies directly.

![Bridge deployment view](docs/diagrams/bridge-deployment.svg)

## How the Bridge Works

- **Go provider + Node.js sidecar**: `agent/claude_bridge*.go` spawns `sidecar/claude-bridge` and talks to it over stdio JSON Lines ([protocol v4](sidecar/claude-bridge/PROTOCOL.md)). One sidecar serves all active sessions; each live session runs one Claude Code CLI process.
- **Session reuse and prompt caching**: ARTEX sends the full conversation history on every call, whereas SDK sessions are stateful. The provider tracks what each session has already processed and forwards only the new user message or tool result, keeping the prompt cache warm. After compaction, a tool-set change, a resumed task, or a desync, it opens a fresh session and replays prior history as a transcript.
- **ARTEX tools only**: Host tools are exposed to the CLI through an in-process MCP server (`mcp__artex__<name>`), while all built-in CLI tools are removed and blocklisted by name. Tool calls stay parked until ARTEX runs them through its own sandbox and approval pipeline.
- **Quota hold without paid failover**: Rate-limit events from the CLI trigger a hold on the credential when any limiting window (five-hour, weekly or per-model) reaches 90%, runs out, or begins drawing from paid extra usage. Workers stop cleanly between turns, the planner and task timeout pause, and execution resumes automatically after the window resets. Subscription profiles never fail over to pay-per-token profiles.
- **Refusal fallback**: When model safeguards refuse a turn, that conversation rebuilds on `claude-opus-5` under the same subscription using ARTEX's history without the refused reply.
- **Usage panel**: The dashboard displays five-hour, weekly, and model-specific usage windows from the rate-limit metadata attached to normal Claude responses, making no extra polling calls.

![One tool-use turn and its continuation](docs/diagrams/claude-bridge-sequence.svg)

> Review Anthropic's [legal and compliance documentation](https://code.claude.com/docs/en/legal-and-compliance) and your plan's terms before using subscription login this way. If in doubt, configure a standard API-key profile—everything else in ARTEX works identically with any provider.

## Quick Start (Docker)

Requires Docker (Compose v2 and Buildx) plus the Claude Code CLI (to generate a token).

```bash
git clone https://github.com/cos7/ARTEX-claude-bughunter.git
cd ARTEX-claude-bughunter
cp .env.example .env
# Edit .env: set POSTGRES_PASSWORD=<password> and ARTEX_RUNNER_TOKEN=<output of: openssl rand -hex 32>

docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep -i "setup token"
```

On **Docker Desktop (Windows or macOS)**, layer `docker-compose.desktop.yml` when starting the stack and include both `-f` flags on subsequent `docker compose` commands:

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```

Note: `docker-compose.ghcr.yml` pulls upstream images that do not include the bridge; build locally as shown above.

1. Open `http://localhost:8787`, paste the setup token, and set a console password.
2. Run `claude setup-token` on a machine with a browser and copy the token.
3. Open **LLM** in the sidebar, go to **Model profiles → Create**, select **Claude OAuth**, and paste the token into `CLAUDE_CODE_OAUTH_TOKEN`.
4. Click **Test connection**, then **Set as active** on the profile card (or bind it to specific agents), and start a task.

For source builds, compile the sidecar once (`cd sidecar/claude-bridge && npm ci && npm run build`, Node.js 22+) and follow [INSTALL.md](INSTALL.md). Full bridge documentation is in [docs/claude-oauth.md](docs/claude-oauth.md).

## What This Fork Changes

```text
sidecar/claude-bridge/       Node.js sidecar driving the Claude Agent SDK
agent/claude_bridge*.go      claude-oauth provider: sessions, history diffing, quota hold, refusal fallback
server/task_llm_wait.go      Task checkpoint waits on a held subscription, auto-resume after reset
server/claude_usage.go       Dashboard subscription usage endpoint
db/migrations_fork/          Fork-specific schema migrations applied after upstream's track
docs/claude-oauth*.md        Bridge guide plus Chinese architecture and implementation notes
docs/diagrams/               Architecture and state diagrams (generated by gen_bridge_diagrams.py)
```

Fork database changes live in `db/migrations_fork/` with their own numbering and tracking table (`fork_schema_migrations`), avoiding migration conflicts when merging upstream.

## Syncing with Upstream

```bash
git remote add upstream https://github.com/BaaRai/ARTEX.git
git fetch upstream
git merge upstream/main
```

## License

AGPL-3.0, same as upstream. See [LICENSE](LICENSE).
