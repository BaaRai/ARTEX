# Handoff — ARTEX on FayaaLink (2026-12-09)

Focus for the next session: **drive and report on ARTEX task #1** (the live self-pentest engagement), resolve the two loose ends below, and keep operating ARTEX through its REST API from this Mac.

## What exists now

ARTEX v0.7.1 (`76f81256`) is deployed and running on the home server `fayaalink` (ssh alias `fayaalink`):

- Source: `/srv/apps/source/ARTEX` (git clone, source of truth)
- Compose: `/srv/docker/artex/` (`docker-compose.yml` + `.env`; secrets in `.env`, incl. `ADMIN_PASSWORD`)
- DB: shared `postgres17` → db `artex`, role `artex_app`
- Data: `/srv/data/artex/` (tasks, egress-audit, keys)
- Route: `https://artex.fayaa92.sa` → Caddy → `artex:8787` (public via Cloudflare tunnel)
- Images: `artex:local`, `artex-runner:local`, `artex-worker:local`, `artex-egress-proxy:local` (built on the server)
- Containers: `artex` + `artex-runner` (healthy); per-task `artex-worker-1` + `artex-egress-1` spawned by the runner
- Docs updated: `/srv/MDs/service-inventory.md`, `/srv/MDs/route-map.md` (contain the update command)

Install claimed: admin password set (user did `/setup`; value lives only in `/srv/docker/artex/.env`). LLM profile **"Infron"** in DB (`openai` format → `https://llm.onerouter.pro/v1`, model `qwen/qwen4-35b-a3b-uncensored:free`, default). No failover profile; `cli-proxy-api:8317` on the server is the optional backup (needs `ARTEX_LLM_PRIVATE_ENDPOINTS` in artex `.env` first).

## The live engagement — task #1 "FayaaLink self-pentest"

Created via API 2026-12-09. Goal: enumerate ports/services of the host, fingerprint, find misconfigs/CVEs, keep receipts. Last observed state: **running, 5 goals, 1 intent in flight, 0 findings** (port scan phase).

### Critical discovery: the host IP moved

Recon said the server LAN IP was `192.168.0.234`; it is now **`192.168.0.235`** (`enp1s0`). `.234` is dead (ARP `FAILED`, ping loss). The first worker scan hit the ghost IP — every egress decision was `error`, 0 findings. Fix applied:

- Approved scope + allow rule for `192.168.0.235/32` via API
- Human correction goal #7 telling the planner to re-point at `.235`
- Egress proxy auto-recreated on the next exec; verified `socks5 .235:22 → open`

### Open questions (asked, unanswered at handoff)

1. Was `.234` a *different* machine that is offline, or just the server's old DHCP lease? (Determines whether to keep or prune the old entries.)
2. Prune the stale `.234` scope row + allow rule, and fix the IP in `/srv/MDs` docs?

## How to operate ARTEX (the standing capability)

No MCP server exists for ARTEX — drive it via REST over ssh. Username for login is **`ARTEX`** (uppercase; lowercase fails). Password is in `/srv/docker/artex/.env` (`ADMIN_PASSWORD`); never print it.

```sh
ssh fayaalink 'PW=$(grep "^ADMIN_PASSWORD=" /srv/docker/artex/.env | cut -d= -f2-)
TOKEN=$(curl -s -X POST http://127.0.0.1:8787/api/auth/login -H "Content-Type: application/json" \
  -d "{\"username\":\"ARTEX\",\"password\":\"$PW\"}" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"token\"])")'
```

Useful endpoints (JWT bearer): `GET/POST /api/tasks`, `GET /api/tasks/{id}` (status, findings-by-severity, goals_met/total, in_flight), `GET/POST /api/tasks/{id}/scope` (POST = operator approval; promotes agent rows in place), `POST /api/tasks/{id}/goals` (wakes planner, revives task), `GET/POST /api/tasks/{id}/intercept-rules`, `GET /api/tasks/{id}/egress` (allowlist + audit tail), `GET /api/health`.

Task-create payload shape: `server/server.go` → `createTaskReq` (name, description, goal ≥80 chars naming an IPv4/URL target, `llm_profile_ids`, `intercept_rules[]`, `timeout_seconds`, `seed_first_intent`).

## Behaviors worth remembering

- **Egress is deny-by-default.** Agent-written scope rows are coverage-only until an operator approves (`POST .../scope`). The egress proxy is recreated with the new allowlist **on the next worker exec** — approvals take effect at the next intent boundary, not instantly.
- Remote zsh on the server: quote heredocs/args (p10k `=cmd` expansion breaks bare `====`).
- `[mcp] ScopeSentry connect failed: "http transport is missing a URL"` in logs = harmless unconfigured placeholder MCP; disable in System → MCP if noisy.
- Workers run uid `10001:10001`; the runner (root) chowns task workspaces — no manual permission fixes needed.
- Isolation self-test passed at boot; runner healthcheck green.

## Not yet verified / next actions

1. **First real findings** — task was mid-scan; check `GET /api/tasks/1` for findings, then summarize with evidence for the user (this is the likely next ask).
2. End-to-end closure cycle: finding → retester → `Fixed` (untested).
3. Optional: backup LLM profile via `cli-proxy-api`; Ghidra overlay; notification channels (Telegram/Slack/email); daily-report cron/n8n digest (user asked about "daily reports" earlier — ARTEX is engagement-driven, not a watchdog).
4. Browser-extension capture flow (untested).

## Artifacts (reference, don't duplicate)

- Compose/.env: `/srv/docker/artex/` · Docs: `/srv/MDs/service-inventory.md`, `/srv/MDs/route-map.md`
- Repo reference: `server/server.go` (routes), `db/task_scope_egress.go` (egress model), `docs/MCP-CONTAINERS.md`
- Earlier explainer page: `/Users/fayaamini/.answer-me-with-html/pages/How-ARTEX-works-20261209-051002.html`
- Build log: `/Users/fayaamini/.local/share/opencode/shell/cfd7c93ff10f71e3b605e195debd98e7d1e89853/sh_25897f80c001M0vurfmHSksIKV.out`

## Suggested skills

- **deploy-changes** — if any server change gets committed/deployed (runbook + evidence style: SHA, build result, health).
- **verification-before-completion** — before claiming the engagement or fixes are done; evidence-first (curl/psql/`docker ps` output).
- **ponytail** (active in this session) — keep any MCP-shim or tooling minimal; curl-over-ssh already works.
- **answer-me-with-html** — if the user asks "explain what ARTEX found / how the loop works" visually again.