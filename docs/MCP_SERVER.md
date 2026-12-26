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

- **No approval-decision tools and Turbo off by default**: `artex-mcp-server` does not expose target-gate or command-intercept decision endpoints. `artex_create_task` explicitly sends `"turbo": false` unless the caller passes `turbo: true`, so target-gate prompts, command intercepts, and agent-discovered scope additions stay pending for an operator in the Web UI by default. Linking `company_ids` through the operator-authenticated `POST /api/tasks` API enables `target_gate` and records the operator-linked company scope; passing `turbo: true` opts in to Turbo auto-acceptance for non-`HumanOnly` approval requests and auto-promotion of in-scope agent-discovered scope additions.
- **No redirect following**: HTTP redirects are refused so Bearer tokens cannot leak to another origin.
- **Strict argument validation**: `task_id`, `finding_id`, `company_id`, and each entry in `company_ids` (at most 32 unique IDs) must be positive integers before constructing API requests; `artex_list_companies`, `artex_list_tasks`, `artex_create_task`, `artex_list_finding_retests`, and `artex_list_active_retests` require a JSON object, enforce exact case-sensitive field names without duplicates, and reject unknown arguments and trailing JSON before sending a request.
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB (`artex_list_companies`, `artex_list_finding_retests`, and `artex_list_active_retests` return `isError: true` if a response exceeds 512 KiB rather than returning truncated JSON).

## Available Tools

- Read-only: `artex_health`, `artex_list_companies`, `artex_list_tasks` (optional `company_id` filter), `artex_get_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`, `artex_list_finding_retests`, `artex_list_active_retests`
- Operator actions: `artex_create_task` (supports optional `company_ids` and `turbo`, defaulting to `turbo: false`), `artex_start_finding_retest`

### Finding Retests (`artex_list_finding_retests`, `artex_list_active_retests`)

- `artex_list_finding_retests` calls `GET /api/exploration/findings/{id}/retests` and returns `{"retests": [...]}` ordered newest first (`id DESC`), including `id`, `finding_id` (JSON integer), `conversation_id`, `status`, `verdict`, `notes`, `summary`, `evidence`, `error`, `created_at`, `started_at`, and `finished_at`. Internal agent `snapshot` payloads are omitted by the server, an unknown `finding_id` returns `HTTP 404`, and a response exceeding the 512 KiB cap returns `isError: true`.
- `artex_list_active_retests` calls `GET /api/exploration/findings/retests/active` and returns `{"retests": [...]}` for all `pending` or `running` finding retests with an associated `conversation_id` across all findings (all tasks as well as standalone/detached findings), ordered ascending by retest ID, with compact status fields (`id`, `finding_id` as a JSON string matching `/api/exploration/findings`, `conversation_id`, `status`). It takes no arguments (omitted `arguments` are normalized to `{}`); explicit non-object values (including `null`) and unexpected fields (such as `task_id` or `finding_id`) are rejected client-side instead of being silently ignored, and a response exceeding the 512 KiB cap returns `isError: true`.
