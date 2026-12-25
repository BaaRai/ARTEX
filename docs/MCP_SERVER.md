# ARTEX MCP Stdio Server (`artex-mcp-server`)

`cmd/artex-mcp-server` exposes a running ARTEX instance over the Model Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs can inspect companies, tasks, coverage, findings, egress posture, and reports, or start tasks and finding retests via ARTEX's authenticated HTTP API.

## Build

```bash
go build -trimpath -o artex-mcp-server ./cmd/artex-mcp-server
```

## Configuration

| Environment variable | Required | Description |
| --- | --- | --- |
| `ARTEX_URL` | Yes | Base `http://` or `https://` URL of the ARTEX server (for example `http://127.0.0.1:8787`). Credentials embedded in the URL are rejected. |
| `ARTEX_TOKEN` | Recommended | Operator Bearer JWT sent in `Authorization: Bearer <token>`. Never logged or echoed in errors. |

## Security Boundaries

- **No approval-decision tools**: `artex-mcp-server` does not expose target-gate or command-intercept decision endpoints. Note that `POST /api/tasks` defaults to `turbo: true` when `turbo` is omitted, which auto-accepts non-`HumanOnly` approval requests (including plain target-gate prompts enabled by `company_ids`) unless Turbo is disabled in the Web UI; `HumanOnly` requests and tasks with Turbo disabled still require an operator in the Web UI.
- **No redirect following**: HTTP redirects are refused so Bearer tokens cannot leak to another origin.
- **Strict ID validation**: `task_id`, `finding_id`, `company_id`, and each entry in `company_ids` (at most 32 unique IDs) must be positive integers before constructing API requests.
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB.

## Available Tools

- Read-only: `artex_health`, `artex_list_companies`, `artex_list_tasks` (optional `company_id` filter), `artex_get_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`
- Operator actions: `artex_create_task` (supports optional `company_ids`; inherits the `POST /api/tasks` `turbo: true` default), `artex_start_finding_retest`
