# ARTEX MCP Stdio Server (`artex-mcp-server`)

`cmd/artex-mcp-server` exposes a running ARTEX instance over the Model Context Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs can inspect tasks, coverage, findings, egress posture, and reports, or start tasks and finding retests via ARTEX's authenticated HTTP API.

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

- **No approval bypass**: target-gate and command-intercept approvals remain human-only in the ARTEX Web UI and are intentionally not exposed as MCP tools.
- **No redirect following**: HTTP redirects are refused so Bearer tokens cannot leak to another origin.
- **Strict argument validation**: `task_id` and `finding_id` must be positive integers before constructing API paths; `artex_list_finding_retests`, `artex_list_active_retests`, and `artex_set_finding_status` require a JSON object, enforce exact case-sensitive field names without duplicates, and reject unknown arguments and trailing JSON before sending a request (`artex_set_finding_status` also validates `status` against the exact server triage enum).
- **Bounded payloads**: JSON-RPC input lines are capped at 1 MiB and HTTP responses at 512 KiB (`artex_list_finding_retests` and `artex_list_active_retests` return `isError: true` if a response exceeds 512 KiB rather than returning truncated JSON).

## Available Tools

- Read-only: `artex_health`, `artex_list_tasks`, `artex_get_task`, `artex_list_findings`, `artex_get_task_coverage`, `artex_get_task_frontier`, `artex_get_task_egress`, `artex_get_task_report`, `artex_list_finding_retests`, `artex_list_active_retests`
- Operator actions: `artex_create_task`, `artex_start_finding_retest`, `artex_set_finding_status`

### Finding Retests (`artex_list_finding_retests`, `artex_list_active_retests`)

- `artex_list_finding_retests` calls `GET /api/exploration/findings/{id}/retests` and returns `{"retests": [...]}` ordered newest first (`id DESC`), including `id`, `finding_id` (JSON integer), `conversation_id`, `status`, `verdict`, `notes`, `summary`, `evidence`, `error`, `created_at`, `started_at`, and `finished_at`. Internal agent `snapshot` payloads are omitted by the server, an unknown `finding_id` returns `HTTP 404`, and a response exceeding the 512 KiB cap returns `isError: true`.
- `artex_list_active_retests` calls `GET /api/exploration/findings/retests/active` and returns `{"retests": [...]}` for all `pending` or `running` finding retests with an associated `conversation_id` across all findings (all tasks as well as standalone/detached findings), ordered ascending by retest ID, with compact status fields (`id`, `finding_id` as a JSON string matching `/api/exploration/findings`, `conversation_id`, `status`). It takes no arguments (omitted `arguments` are normalized to `{}`); explicit non-object values (including `null`) and unexpected fields (such as `task_id` or `finding_id`) are rejected client-side instead of being silently ignored, and a response exceeding the 512 KiB cap returns `isError: true`.

### Finding Triage (`artex_set_finding_status`)

`artex_set_finding_status` calls `PATCH /api/exploration/findings/{id}` with `{"status": "<value>"}` using the operator Bearer token. Accepted values match ARTEX's triage states (`pending`, `in_progress`, `confirmed`, `resolved`, `fixed`, `false_positive`, `ignored`, `duplicate`, `risk_accepted`).

The server updates the standalone finding row and mirrors the status onto the originating exploration node (when present) in one transaction; an unknown `finding_id` returns `HTTP 404`. It also attempts to register a status-change notification in that transaction on a best-effort basis; if notification registration fails, the status update still commits and resubmitting the same status does not register the event again. Triage states `false_positive`, `duplicate`, and `ignored` exclude the finding from generated task reports (`artex_get_task_report`) and reopen any task goal proved solely by that finding; `fixed` and `risk_accepted` keep the finding counted as a valid finding in task reports and goal proof. Explicit non-object values (including `null`), duplicate or case-variant field names, trailing JSON, and unknown fields (for example `note`) are rejected client-side instead of being silently ignored.
