# ARTEX MCP plugin architecture

## Goal

Deliver ARTEX's security-research value as a **headless local MCP plugin** that
any MCP-capable agent can consume, with **no web UI and no PostgreSQL**, and a
compliance posture suitable for authorized SRC work: passive-first, human in
the loop, evidence-bound.

Non-goals for the plugin: autonomous scanning, replay/fuzzing, report
submission, and the web console. The upstream ARTEX platform keeps those for
authorized engagements; the plugin does not import its agent/engine/server
layers.

## Package layout

```
cmd/artex-mcp/              entry point: stdio (default) / --http, subcommands
internal/plugin/
  mcpserver/                JSON-RPC 2.0 MCP server + tool registry
    server.go               protocol: initialize, tools/list, tools/call, ping
    http.go                 Streamable HTTP transport (loopback, origin check)
    tools_traffic.go        group A: proxy + passive traffic analysis (8)
    tools_state.go          group B/C: projects, scope, assets (5)
    tools_finding.go        group D: findings, evidence, reports (3)
  store/                    plugin.sqlite: projects, scope_rules, assets,
                            findings, finding_traffic_bindings (+state)
  scope/                    fail-closed scope matcher
  redact/                   credential/PII masking
  report/                   SRC six-element validation + Markdown draft
plugin/                     distributable package: manifest, example config,
                            README, install.sh, cleaned skills
docs/PLUGIN-ARCHITECTURE.md  this file
```

Everything new lives under `cmd/artex-mcp/` and `internal/plugin/`: upstream
packages are untouched, so `git fetch upstream` keeps working.

## Reuse matrix

| Upstream | Use | Note |
| --- | --- | --- |
| `traffic/` | direct | pure-Go SQLite index, MITM proxy, FTS, HAR import/export, blobs, stream frames |
| `skills/` | cleaned copy | 6 core skills adapted, 3 optional, active-scan skills excluded |
| `report/`, `evidence/` | ideas only | verbatim-evidence discipline and Markdown structure re-implemented locally |
| `extension/` | direct | Chrome traffic ingestion into the same store |
| `server/`, `agent/`, `db/`, `sandbox/`, `web/` | not imported | keeps the plugin small and upstream sync clean |

The traffic package transitively links the `db` package for one pure
path-template function, so the binary compiles in the Postgres driver, but it
**never opens a PostgreSQL connection**: there is no server to run.

## Data model (`plugin.sqlite`)

| Table | Rows |
| --- | --- |
| `projects` | one SRC program / workspace; `program_type` = exclusive_src, public_src, authorized_pentest |
| `scope_rules` | per project: allow_domain, allow_url, deny_domain, deny_path, ignored_vendor |
| `assets` | in-scope domains and endpoint templates with coverage status |
| `findings` | human-verified drafts: title, type, severity, URL, steps, impact, remediation |
| `finding_traffic_bindings` | finding ↔ exchange with a verbatim quote and role |
| `state` | the active project id |

Traffic itself stays in `traffic/_index/index.sqlite` managed by the
`traffic` package; the plugin DB holds only metadata.

## MCP protocol layer

Hand-written, dependency-free JSON-RPC 2.0:

- **stdio**: newline-delimited frames on stdin/stdout; logs go to stderr only.
- **Streamable HTTP** (`--http`): POST `/mcp` with JSON responses, legacy JSON
  batches accepted, GET/DELETE answered 405 (no server-initiated SSE, no
  sessions). It binds loopback by default, rejects foreign `Origin` headers
  (DNS-rebinding guard) and supports an optional bearer token
  (`--http-token` / `ARTEX_MCP_HTTP_TOKEN`).
- Negotiation echoes the client's protocol version when known
  (2024-11-05 … 2025-11-25), otherwise the latest.
- Every tool carries MCP annotations (`readOnlyHint`, `destructiveHint`,
  `idempotentHint`, `openWorldHint`) so hosts can auto-approve read-only calls.
- Tool failures are `isError` results (the model can recover), unknown
  tools/methods are JSON-RPC errors.

## Tool contract

- Inputs are JSON objects validated by the handler; outputs are text (mostly
  pretty JSON) so any model can read them.
- `traffic_*` tools never modify recorded data except HAR import/export.
- State tools operate on the **active project**; scope is fail-closed
  (deny > ignored_vendor > allow, and no allow rules authorizes nothing).
- `finding_bind_traffic` refuses a quote that is not a literal substring of
  the exchange, and an exchange id that does not exist.
- `report_export_src` redacts before writing and lists missing elements.
- `request_send` (opt-in, `--enable-replay`) is the only tool that sends
  traffic. Preview and send are separate calls; the approval id is single-use;
  rules re-run at send time.

## Security posture

- **No outbound requests to targets** are exposed by default; with
  `--enable-replay`, `request_send` sends exactly one request per preview that a
  human explicitly approved, through the recording proxy (three gates: hard
  rules → agent self-check → human approval).
- **Scope first**: every workflow skill instructs `scope_check` before target
  interaction; unmatched targets are out of scope.
- **Evidence integrity**: bindings are verbatim-checked against stored bytes.
- **Secrets**: the store is local; exported reports are redacted; the HTTP
  transport can require a bearer token and rejects cross-origin requests.

## Upstream sync

Only `plugin/` (new), `cmd/artex-mcp/` (new) and `internal/plugin/` (new) are
added. Upstream changes to `traffic/` are picked up with a normal
`git fetch upstream && git merge upstream/main`; conflicts are unlikely
because no upstream file is modified by the plugin.

## Testing

- `internal/plugin/mcpserver`: protocol unit tests (stdio + HTTP), plus an
  end-to-end smoke test that starts the recording proxy against an httptest
  target and calls `traffic_search` / `traffic_get` over stdio JSON-RPC.
- `scope`, `redact`, `report`, `store`: focused unit tests.

Run everything with `go test ./internal/plugin/...`.
