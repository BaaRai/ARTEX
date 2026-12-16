<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX logo" />

# ARTEX (claude-oauth fork)

Run [ARTEX](https://github.com/BaaRai/ARTEX) on a personal Claude subscription instead of a pay-per-token API key.

[简体中文](README.zh.md) · [Bridge Docs](docs/claude-oauth.md) · [Sidecar Protocol](sidecar/claude-bridge/PROTOCOL.md) · [Install Guide](INSTALL.md) · [Upstream](https://github.com/BaaRai/ARTEX)

</div>

---

Upstream [ARTEX](https://github.com/BaaRai/ARTEX) is a self-hosted multi-agent pentest platform where every LLM call goes through an API key. This fork adds a `claude-oauth` format so the planner, workers, main agent, and chat can run on a `claude setup-token` credential instead, billing usage against your Claude subscription's 5-hour and weekly windows. Tools, container sandboxes, approvals, and traffic capture work the same as upstream.

Subscription tokens only work through the Claude Code binary, while ARTEX is written in Go. To bridge the two, Go talks over stdio JSON Lines to a Node.js sidecar running the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) and the stock `claude` CLI:

![Bridge deployment view](docs/diagrams/bridge-deployment.svg)

Claude Code's built-in tools are disabled; ARTEX exposes its own tools over an in-process MCP server and executes every command inside its normal sandbox. Because ARTEX resends the full chat history on each call while CLI sessions keep state, the Go provider hashes seen messages and forwards only new turns so the prompt cache stays intact. When any usage window hits 90%, runs out, or enters paid overage, tasks pause after the active turn, freeze their timeout clock, and resume once the window resets without failing over to paid API profiles. Window usage is shown on the dashboard.

See [docs/claude-oauth.md](docs/claude-oauth.md) for full details (session rebuilds, safeguard refusal fallback, credential isolation, and limitations).

> Check Anthropic's [legal and compliance page](https://code.claude.com/docs/en/legal-and-compliance) and your plan's terms before using subscription login this way. Standard API-key profiles still work as usual.

## Quick start

Requires Docker (Compose v2 and Buildx), plus the Claude Code CLI on any machine with a browser to generate a token.

```bash
git clone https://github.com/cos7/ARTEX-claude-bughunter.git
cd ARTEX-claude-bughunter
cp .env.example .env
# Edit .env and set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN (e.g. openssl rand -hex 32)

docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

On Docker Desktop (Windows / macOS), include `docker-compose.desktop.yml` on `up` and subsequent compose commands so runtime directories use named volumes (otherwise `artex` fails its startup ownership check):

```bash
docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d
```


Once running:

1. Run `docker compose logs artex | grep -i "setup token"`, open `http://localhost:8787`, and set your password.
2. Run `claude setup-token` on a machine with a browser and copy the `sk-ant-oat01-...` token.
3. Go to **LLM → Model profiles → Create**, select **Claude OAuth**, paste the token, run **Test connection**, and click **Set as active** on the profile card.

Profiles default to `opus` (`high` effort). If parallel workers drain your window too quickly, create a second `claude-oauth` profile with the same token set to `sonnet` and bind workers to it. For source builds, compile the sidecar once with Node.js 22+ (`cd sidecar/claude-bridge && npm ci && npm run build`) and follow [INSTALL.md](INSTALL.md).

## Code layout

Bridge changes live in `agent/claude_bridge*.go`, `sidecar/claude-bridge/` (wire protocol in [PROTOCOL.md](sidecar/claude-bridge/PROTOCOL.md)), `server/task_llm_wait.go`, and `server/claude_usage.go`. Fork database migrations sit in `db/migrations_fork/` under their own tracking table so upstream merges do not collide on migration numbers. For ARTEX itself, see [Architecture](docs/ARCHITECTURE.md), [Sandbox](docs/SANDBOX.md), and [Operations](docs/OPS.md).

## License

AGPL-3.0 ([LICENSE](LICENSE)). Test only systems you own or have explicit authorization to test.
