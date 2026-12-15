# ARTEX MCP plugin

A local, passive-first security research toolkit that any MCP-capable agent
(Claude Code, Cursor, OpenCode, Codex, Gemini/Antigravity, ...) can use.

It is the headless half of ARTEX: no web UI, no PostgreSQL, no autonomous
scanning. It records the browser traffic a researcher generates by hand,
analyses it, enforces the program's scope, keeps an asset/coverage ledger,
and drafts evidence-bound SRC reports for human review.

- **Passive by default.** No scanning, fuzzing, or bulk-request tool is exposed.
  An optional L1 single-step verification tool (`request_send`, via `--enable-replay`)
  is strictly gated behind hard compliance rules, agent self-check, and out-of-band
  human TTY approval.
- **Human in the loop.** A finding is only marked `verified_by_human` after a
  person reproduced it; the plugin never submits anything.
- **Evidence or it didn't happen.** A finding can only be bound to a real
  exchange with a verbatim quote that must exist in the captured traffic.

## Requirements

- Linux/macOS, Go 1.26+ only if you build from source (`install.sh` builds it).
- An MCP-capable agent.
- Nothing else: traffic and state live in SQLite files under `~/.artex`.

## Install

```bash
# from the repository root
plugin/scripts/install.sh --agent opencode     # or cursor, gemini, claude, codex
plugin/scripts/install.sh --all                # every agent config dir found
```

The script builds `plugin/bin/artex-mcp` and merges the server entry into the
agent config (with a timestamped backup). It never sends traffic anywhere.

Manual configuration (`mcp.example.json`, showing both the default passive server
and the opt-in L1 approval-gated server):

```json
{
  "mcpServers": {
    "artex": {
      "command": "/absolute/path/to/ARTEX/plugin/bin/artex-mcp",
      "args": ["serve", "--data", "/home/you/.artex", "--proxy", "127.0.0.1:8788"]
    },
    "artex_l1_approved": {
      "command": "/absolute/path/to/ARTEX/plugin/bin/artex-mcp",
      "args": ["serve", "--data", "/home/you/.artex", "--proxy", "127.0.0.1:8788", "--enable-replay"]
    }
  }
}
```

OpenCode uses its own shape:

```json
{
  "mcp": {
    "servers": {
      "artex": {
        "type": "local",
        "command": ["/absolute/path/to/artex-mcp", "serve", "--data", "/home/you/.artex", "--proxy", "127.0.0.1:8788"]
      }
    }
  }
}
```

## Use

1. Start the recording proxy (once; or let an agent session start it):
   `plugin/bin/artex-mcp proxy`
2. Trust the MITM CA in the browser:
   `plugin/bin/artex-mcp ca` prints the PEM path (import it into the browser or
   the system trust store).
3. Point the browser's proxy at `127.0.0.1:8788` (or use an extension such as
   `extension/` for Chrome traffic ingestion).
4. Browse the target as the authorized user would.
5. In the agent: `project_manage` → `scope_manage` → `scope_check` →
   `traffic_search` → `asset_sync_from_traffic` → `finding_manage` →
   `finding_bind_traffic` → `report_export_src`.

Shared mode: run one long-lived server for several agent sessions:

```bash
plugin/bin/artex-mcp serve --http 127.0.0.1:8790 --proxy 127.0.0.1:8788
```

## Tools (16 + 1 opt-in)

| Tool | Read-only | Purpose |
| --- | --- | --- |
| `proxy_status` | yes | proxy address, CA path, counts, active project |
| `traffic_hosts` | yes | hosts with exchange counts |
| `traffic_search` | yes | metadata search: host/method/status/path/full-text |
| `traffic_get` | yes | one exchange: headers + size-capped bodies |
| `traffic_blob` | yes | spilled body chunks by hash |
| `traffic_messages` | yes | WebSocket/SSE frames |
| `traffic_import_har` | no | import a browser .har export |
| `traffic_export_har` | yes | export filtered traffic to .har |
| `project_manage` | no | create/list/switch/update SRC projects |
| `scope_manage` | no | allow/deny/ignored-vendor rules |
| `scope_check` | yes | compliance verdict for a URL |
| `asset_sync_from_traffic` | no | extract in-scope domains/endpoints |
| `asset_coverage` | no | list assets / mark testing status |
| `finding_manage` | no | draft, update, read, list findings |
| `finding_bind_traffic` | no | bind verbatim evidence (rejects fakes) |
| `report_export_src` | yes | redacted Markdown SRC draft + checklist |
| `request_send` | no (opt-in) | ONE verification request behind three gates: hard rules, agent self-check, out-of-band human TTY approval (`--enable-replay`) |

## Opt-in request sending (L1 approval-gated single-step verification)

`request_send` is registered only when `--enable-replay` is explicitly enabled
(or via `install.sh --enable-replay`). Each single request passes three gates in
strict order:

1. **Hard rules** (`internal/plugin/sendguard`): target must be `in_scope`,
   `http(s)` only, method restricted to `GET/HEAD/OPTIONS/POST/PUT/PATCH`, body
   ≤ 64 KiB, ≤ 50 headers, no embedded URL credentials, no header injection, no
   destructive database/OS/availability-impacting payloads, and no high-risk
   notification or state-mutating endpoints (such as SMS/OTP/captcha or
   deletion). A Gate 1 blocker can never be overridden by later gates.
2. **Agent self-check**: the caller must state `purpose`, `expected_result`,
   `risk_notes`, and attest `minimal=true`; otherwise no preview is created.
3. **Out-of-band human TTY approval**:
   - `action=preview` persists the exact pending request and returns an
     `approval_id`, request diff/details, risk verdict, and storage status. The
     agent must immediately **STOP** and present the preview to the human
     operator.
   - The operator reviews and approves in an independent interactive terminal
     (real TTY):
     - `artex-mcp approve --list` — list pending approvals
     - `artex-mcp approve --show <id>` — inspect full request details and risk verdict
     - `artex-mcp approve <id>` — type `APPROVE` interactively to obtain a single-use `approval_token`
   - The agent must **never** invoke `artex-mcp approve` itself.
   - `action=send` requires both `approval_id` and the human-issued single-use
     `approval_token`.

**Runtime limits & baseline diffing:**

- **Rate limits & expiry**: single-use tokens expire after **10 minutes**, with
  a **5-second minimum interval** between sends and a hard cap of **10 sends per
  run**.
- **Baseline derivation & structured diff**: supports `from_exchange_id` to
  derive a minimal single-step change directly from a previously recorded
  exchange, and `compare_to_exchange_id` to compute a structured response diff
  against a baseline exchange.
- **Automatic traffic recording**: every approved request goes through the
  recording proxy and automatically returns its newly persisted `exchange_id`,
  ready for `traffic_get` and verbatim binding via `finding_bind_traffic`.

### Single-Track L1 principle

Local lab/training ranges and formal authorized SRC targets share the **exact
same hard compliance gates**. There is no relaxed lab mode or unchecked sending
path. This single-track L1 architecture ensures that the behavioral safety floor
validated in a local range is identical to the floor enforced during authorized
production engagements.

## Skills

`plugin/skills/` ships 5 plugin-specific SRC/MCP skills (agentskills.io format):
`src-safety-rules`, `src-passive-triage`, `l1-approved-send`,
`src-report-draft`, and `finding-evidence`.
General security research skills (`api-recon`, `api-security`, `codeaudit`,
`patch-diff`, `third-party-code-review`, etc.) remain in the repository's
top-level `skills/` directory without duplication.

## Data and privacy

- `~/.artex/traffic/` - recorded exchanges + FTS index (SQLite, blobs on disk).
- `~/.artex/plugin.sqlite` - projects, scope rules, assets, findings, evidence bindings.
- Reports are redacted (cookies, auth headers, JWTs, API keys, phone/ID numbers)
  before export, but review them yourself: redaction is best-effort.

## Compliance

This plugin targets authorized SRC and defensive security review work. By
default it is strictly passive; even when `--enable-replay` is opted in, it
allows only single-step, rate-limited, out-of-band human-approved verification
requests, never performs autonomous scanning or bulk requests, and never submits
reports. Follow each program's rules: scope, rate limits, forbidden tests, and
data handling. You are responsible for what you do with the traffic you record.

## Development

```bash
go build ./cmd/artex-mcp
go test ./internal/plugin/...
```

See `docs/PLUGIN-ARCHITECTURE.md`.
