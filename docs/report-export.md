# Task report export (CSV)

One download per task: a ZIP of CSV files and a `manifest.json` with every finding, its retest status and dates,
and what is needed to reproduce it (the exploration-graph lineage, the tool calls of every intent in that lineage
with the commands that were run, and the test accounts that exist). All files come from one read-only database
snapshot.

**The bundle is confidential client data, including raw evidence.** Commands, tool output, target responses and
finding evidence are exported as stored, after the secret scrub described below. Treat a bundle like the database
itself.

Design: [adr/0013-task-report-export.md](adr/0013-task-report-export.md). Source: `server/task_report_export.go`,
`server/task_report_export_build.go`, `db/report_export.go`, `report/csvsafe.go`, `report/secretscrub.go`,
`report/lineage.go`.

## Exporting from the console

On the task details page, open the **Report** tab and click **Export CSV**. The menu has two items:

- **Linked steps**: the activity of the intents in the findings' lineages (`activity=linked`).
- **Full activity**: every activity row that belongs to a graph node (`activity=full`).

A confirmation dialog shows the notice "The export contains confidential client data, including raw evidence". The
request is sent only after **Export** is clicked; **Cancel** sends nothing. The browser saves the file under the
name the server sends. A failure is shown as a message with the server's error text.

## API

```
GET /api/tasks/{id}/report/export?activity=linked|full|none
```

- **Token in the `Authorization` header only:** `Authorization: Bearer <token>`. A cookie or a `?token=` query
  parameter is not accepted by this route, so the export cannot be started from a plain link and the token never
  appears in a URL. The token must verify and carry a subject.
- **Parameters:** `activity` only, at most once, with one of the exact values `linked`, `full` or `none`. Without the
  parameter the export uses `linked`. Any other parameter (including `token`), a repeated `activity`, an empty value
  or any other value answers `400`.
- `HEAD` is answered like `GET`, without a body. It builds the whole bundle.

Example with a placeholder token in `ARTEX_TOKEN` and task 42:

```bash
curl -fsS -OJ \
  -H "Authorization: Bearer $ARTEX_TOKEN" \
  "https://artex.example.com/api/tasks/42/report/export?activity=linked"
```

`-OJ` saves the file under the name from `Content-Disposition`.

### Activity modes

| Value | `activity.csv` | `finding_steps.csv`, `reproduction.csv` |
|---|---|---|
| `linked` (default) | the rows of every intent in the lineage of any exported finding (the union over all findings) | included |
| `full` | every row of the task's exploration that is tied to a graph node (`activity.node_id` is set) | included, the same rows as with `linked` |
| `none` | not in the bundle | not in the bundle |

In every mode, rows of kind `thinking` and `usage` are left out. The step columns of `findings.csv`
(`step_count`, `finding_anchor_activity_id`, `anchor_method`) are filled in every mode, also with `none`.

### Responses

Every response carries `Cache-Control: no-store`, including the answers that Go's `net/http` writes by itself for
range and conditional requests: `http.ServeContent` removes `Cache-Control` from its own error answers, so the
export sets it again on every status it writes. Error bodies are `{"error": "<text>"}`.

| Status | Body or headers | When |
|---|---|---|
| 200 | `Content-Type: application/zip`, `Content-Disposition: attachment; filename="artex-task-<id>-report-<YYYYMMDD-HHMMSS>Z.zip"` (UTC time of the response), `X-Content-Type-Options: nosniff` | the bundle was built and checked |
| 206, 416 | the requested byte range, or the range error of `net/http` | a `Range` header. Each request builds a new archive (timestamps and `generated_at` differ), so ranges from different requests do not fit together |
| 304, 412 | no body | `If-None-Match: *` (304) or `If-Match` with any tag other than `*` (412). The response has no `ETag` or `Last-Modified` |
| 400 | `bad parameter: activity must be linked, full or none` | the parameter rules above |
| 401 | `Unauthorized` or `token is invalid or expired` | no valid token. Without any token, or with an invalid one, the global authentication answers. With a valid token only in a cookie or in `?token=`, or a token without a subject, the export route answers `Unauthorized` |
| 404 | `task not found` | the id is not a positive integer, or the task does not exist, is deleted or is archived |
| 413 | `the report is too large to export` | the uncompressed bundle would exceed 2 GiB |
| 500 | `report export failed` | any other failure, including the 10-minute deadline. The reason is only in the server log |
| 503 | `management console data source (PostgreSQL) is not connected` | no database |

The checks run in this order: token, parameters, task. A failed export never sends part of a file: the bundle is
built and checked completely before the first byte is sent.

## Files in the bundle

ZIP member order: `manifest.json`, `task.csv`, `findings.csv`, `retests.csv`, `finding_dependencies.csv`,
`finding_steps.csv`, `reproduction.csv`, `activity.csv`, `graph_nodes.csv`, `graph_edges.csv`, `credentials.csv`.
With `activity=none` the three activity files are missing.

Columns marked (L) are long text. Each is followed by three columns: `<col>_truncated` (`true` when the cell cap cut
it), `<col>_bytes` (UTF-8 size after the scrub and control escaping, before the formula guard and the cap) and
`<col>_guarded` (`true` when the formula guard changed it). List cells (`|`-joined) are a convenience; the mapping
files hold the same relations one row each.

### `task.csv` (one row)

`id`, `name`, `category_id`, `status`, `company_id`, `parent_ref`, `created_at`, `first_run_at`, `deadline_at`,
`completed_at`, `updated_at`, `timeout_seconds`, `exploration_id`, `exploration_status`, `round_no`, `description`
(L), `goal` (L), `source_task_ids` (ids from `task_relations`, `|`-joined).

### `findings.csv` (order: severity `critical`, `high`, `medium`, `low`, other; then `id`)

All findings with `findings.task_id` equal to the task.

| Columns | Meaning |
|---|---|
| `id`, `task_id`, `node_id`, `severity`, `status`, `worker`, `created_at`, `evidence_version`, `report_evidence_version`, `vulnclass`, `name`, `ticket_id` | `findings.*` (`status` defaults to `pending`) |
| `title` | `name`, else `vulnclass`, else `Uncategorized` |
| `report_stale` | `true` when a report exists and `evidence_version` differs from `report_evidence_version` |
| `asset_ids`, `asset_count` | `findings.asset_ids`, `\|`-joined, and their number |
| `traffic_binding_count` | rows in `finding_traffic_bindings` |
| `summary`, `evidence` (L), `report` (L) | `findings.*` |
| `dependency_status` | `ok`; `no_node` (`findings.node_id` is empty, also after the node was deleted); `node_missing` (the node is not in this exploration); `no_producing_intent` (no intent has a `yields` edge to the finding node); `no_steps` (the lineage has no stored tool rows) |
| `producing_intent_ids` | intents with a `yields` edge to the finding node, follow-up intents excluded |
| `lineage_node_count`, `lineage_intent_count`, `lineage_truncated` | size of the lineage, the finding node included; `true` when a bound cut it (depth 64, 5,000 nodes) |
| `step_count` | `tool_use` and `tool_result` rows of all lineage intents |
| `finding_anchor_activity_id`, `anchor_method` | the activity row that marks when the finding was recorded, see "Phase" below |
| `followup_intent_ids` | intents with a `derived_from` edge from the finding node. They are later work, not dependencies |
| `proved_goal_node_ids` | goals the finding node `proves` |
| `retest_count` | rows in `finding_retests` |
| `last_retest_id`, `last_retest_status`, `last_retest_verdict`, `last_retest_created_at`, `last_retest_started_at`, `last_retest_finished_at` | the retest with the highest id |
| `last_completed_retest_id`, `last_completed_retest_verdict`, `last_completed_retest_finished_at` | the retest with the highest id among those with status `completed` |

### `retests.csv` (order: `finding_id`, `id`)

`id`, `finding_id`, `conversation_id`, `status`, `verdict`, `created_at`, `started_at`, `finished_at`,
`duration_ms` (`finished_at` minus `started_at`, empty when one is missing), `notes`, `error`, `summary` (L),
`evidence` (L). The retest snapshot is not exported.

### `finding_dependencies.csv` (order: `finding_id`, `depth`, `node_id`)

`finding_id`, `node_id`, `depth`, `role`, `via_rel`, `from_node_id`, `node_kind`, `node_state`. Ids only; node
content is in `graph_nodes.csv`.

The lineage is a backward walk from the finding node over `yields` and `derived_from` edges, and over legacy
`spawns` edges that end at an intent. `covers` and `proves` edges are never followed, and follow-up intents are never
entered.

- `depth`: the fewest edges between the node and the finding node (0 for the finding node itself).
- `role`: `finding`, `producing_intent`, `ancestor_intent`, `ancestor_fact` or `ancestor_other`.
- `via_rel`, `from_node_id`: the edge over which the walk reached the node: its relation, and the node one step
  closer to the finding. Both are empty for the finding node. When several shortest paths exist, the edge to the
  `from_node_id` with the lowest id is recorded; between edges to the same node, the lowest relation name.
- Intents in state `deleted` stay in the lineage; `node_state` shows it.

The lineage is the provenance the agents **declared** through graph edges. It does not record which facts a worker
actually read.

### `finding_steps.csv` (order: `finding_id`, `seq`)

One row per finding and per `tool_use` or `tool_result` row of an intent in its lineage:
`finding_id`, `seq`, `intent_node_id`, `depth`, `role`, `activity_id`, `created_at`, `worker`, `kind`, `tool`,
`tool_use_id`, `paired_activity_id`, `is_error`, `phase`, `command` (L).

- `seq`: 1, 2, 3, … per finding, in `activity_id` order (execution order).
- `depth`, `role`: of the intent, as in `finding_dependencies.csv`.
- `paired_activity_id`: for a `tool_result`, the latest earlier `tool_use` of the same intent with the same
  `tool_use_id`; for a `tool_use`, the first result that answers it.
- `command`: the scrubbed payload of a `tool_use`; empty for a `tool_result` (its text is in `activity.csv`).
- **Phase.** The anchor is the `report_finding` call that recorded the finding: when a producing intent has as many
  successful `report_finding` calls as findings, they are paired in id order (`anchor_method=report_finding_call`).
  Otherwise the anchor is the highest activity id of a producing intent created at or before the finding
  (`timestamp_fallback`), or there is none (`none`). Rows of a producing intent get `phase` `before` (id at or
  below the anchor), `after`, or `unknown` (no anchor). Rows of the other intents in the lineage are `before`.

### `reproduction.csv` (order: as `findings.csv`, then `seq`)

The steps in one sheet for spreadsheet use: one row per finding and `tool_use` step, with the first result of that
call folded in.

`finding_id`, `severity`, `status`, `title`, `last_retest_verdict`, `last_retest_finished_at`, `seq`, `phase`,
`intent_node_id`, `intent_summary` (the `summary` of the intent's payload), `depth`, `activity_id`, `created_at`,
`tool`, `is_error`, `command` (L), `result_activity_id`, `result_is_error`, `result_excerpt`.

- `seq` is the same number as in `finding_steps.csv`.
- `result_excerpt` is the first 2,000 characters of the scrubbed result, cut without a flag. The full text is in
  `activity.csv` under `result_activity_id`.
- A finding without any `tool_use` step has one row with empty step columns, so every finding appears.
- `tool_result` rows without a matching `tool_use`, and later results of the same call, appear only in
  `finding_steps.csv`.

### `activity.csv` (order: `id`)

`id`, `created_at`, `node_id`, `node_kind`, `worker`, `main_seg`, `kind`, `tool`, `tool_use_id`, `is_error`,
`summary`, `detail` (L), `metadata` (JSON text), `input_tokens`, `output_tokens`, `cache_read_tokens`,
`cache_write_tokens`. The row set depends on the activity mode. `detail` is scrubbed or replaced by a fixed marker
(see "Secrets"); `summary` is rebuilt from the exported `detail` with the recorder's rule (first line,
trimmed, cut at 200 characters with `…` appended when cut; `<tool> <first line>` for a `tool_use`). The stored summary is used, scrubbed, only when `detail` is empty.

### `graph_nodes.csv` (order: `id`) and `graph_edges.csv` (order: `src_id`, `rel`, `dst_id`)

`graph_nodes.csv`: `id`, `kind`, `state`, `priority`, `origin`, `owner`, `blocked_reason`, `delete_reason`,
`created_at`, `updated_at`, `completed_at`, `summary` (the payload's `summary`), `payload` (L, JSON text),
`asset_ids` (anchored assets, `|`-joined), `finding_id` (the lowest finding id that points at the node),
`activity_rows`, `first_activity_id`, `last_activity_id` (counted without `thinking` and `usage` rows). All nodes of
the task's exploration.

`graph_edges.csv`: `src_id`, `rel`, `dst_id`, `created_at`. All edges of the exploration.

### `credentials.csv` (order: `id`)

`id`, `domain`, `username`, `source`, `note`, `created_at`, `updated_at`, `password_present`, `password_len`
(characters), `scrubbed` (`false` when the password is shorter than 8 characters). Source: `task_credentials` of the
task. **No password is exported.** Redaction markers in commands name the credential id
(`[REDACTED:task_credential#<id>]`), so a reader can see which account a step used.

## Reconstructing a finding

1. Find the finding in `findings.csv` (`id`). `dependency_status` says whether a lineage and steps exist; the
   `last_retest_*` and `last_completed_retest_*` columns give the current retest state.
2. The `finding_dependencies.csv` rows with that `finding_id` list the finding node and its ancestors. Join `node_id`
   to `graph_nodes.csv` `id` for content, and follow `from_node_id` / `via_rel` towards the finding (depth 0).
   `graph_edges.csv` has every edge, including the ones the walk does not follow.
3. The `finding_steps.csv` rows with that `finding_id`, in `seq` order, are the tool calls. Join `activity_id` and
   `paired_activity_id` to `activity.csv` `id` for the full payloads. `reproduction.csv` has the same calls with the
   first result in the same row.
4. The `retests.csv` rows with that `finding_id` give every retest with status, verdict and dates.
5. `credentials.csv` resolves `[REDACTED:task_credential#<id>]` markers to an account (without its password).

## CSV encoding

- UTF-8 with a byte order mark, CRLF record ends, quoting per RFC 4180, one header row, snake_case names.
- Times: `YYYY-MM-DD HH:MM:SS`, always UTC. An empty cell is NULL. Booleans are `true` / `false`.
- List cells are joined with `|`.
- String cells run through, in this order: secret scrub; invalid UTF-8 to U+FFFD; CRLF and CR to LF; other control
  characters (C0 except TAB and LF, DEL, C1) to a visible `\xNN`; formula guard; cell cap.
- **Formula guard:** a cell that starts with `=`, `+`, `-`, `@`, TAB, CR or the full-width forms `＝`, `＋`, `－`,
  `＠` gets a leading `'`. Wherever a `;` is followed (after optional spaces) by one of those characters, a `'` is
  inserted before that character, because spreadsheets that use `;` as list separator can split a cell there.
  Examples: `=1+1` becomes `'=1+1`; `a; -b` becomes `a; '-b`. Numbers, booleans and times are written by the server
  and never guarded. The guard cannot be undone mechanically; the unmodified text is in ARTEX.
- **Cell cap:** 32,000 UTF-16 code units per string cell, counted after the guard prefix, cut on a character
  boundary.

## `manifest.json`

| Field | Meaning |
|---|---|
| `schema_version` | `1` |
| `release` | file set identifier, `r1` in this version |
| `generated_at` | UTC, RFC 3339 |
| `artex_version` | server build version |
| `task_id`, `exploration_id` | |
| `parameters.activity` | the activity mode |
| `limits` | `max_bundle_bytes` (2147483648), `cell_cap_utf16` (32000), `lineage_max_depth` (64), `lineage_max_nodes` (5000), `request_deadline_seconds` (600) |
| `time_zone`, `formula_guard`, `list_joiner` | `UTC`, `apostrophe-prefix, also after ';'`, `\|` |
| `classification` | `confidential client data, including raw evidence` |
| `files` | per CSV member: `rows` (data rows, header excluded) and `sha256` of the uncompressed file |
| `asset_counts_by_type` | the task's own assets by type (`assets.task_ids` contains the task, or a `task_asset_links` row links it) |
| `truncated_cells`, `guarded_cells` | string cells cut by the cap, and changed by the formula guard |
| `sidecars`, `sidecars_cut` | always `0` in this version |
| `lineage_truncated_findings` | findings with `lineage_truncated=true` |
| `findings_without_steps` | findings without any step row |
| `findings_without_node` | findings with `dependency_status` `no_node` or `node_missing` |
| `finding_nodes_without_finding_row` | graph nodes of kind `finding` that no finding row points at |
| `short_secrets_not_scrubbed` | distinct known secrets shorter than 8 characters (not scrubbed) |
| `unparseable_proxy_urls` | LLM profile proxy URLs that could not be parsed (their password is not scrubbed) |
| `omitted_payloads` | count per fixed marker (see "Secrets") |
| `notes` | fixed text, below |

The `notes`, verbatim:

1. Lineage is declared provenance: it follows the dependencies the agents recorded as graph edges, not what a
   worker actually read.
2. The stored activity log can be incomplete: activity writes that cannot be persisted are dropped at record time.
3. A finding without steps may have lost its rows at record time, may belong to a planner or main-agent session (not
   part of this bundle), or may depend on work outside its lineage.
4. Secret scrubbing covers the secrets ARTEX knows (LLM keys, task credentials including rotated and deleted ones
   that a tool saw, environment keys) as raw text, JSON-escaped (with and without HTML escaping), URL-escaped for a
   query and for a path, as the password part of URL userinfo (user:password@host) and as basic-authentication
   base64 of user:password with and without padding; the percent-escaped forms are also matched with lowercase hex
   digits. The proxy passwords of the environment and of the LLM profiles are covered the same way (a profile proxy
   URL that cannot be parsed is skipped and counted in unparseable_proxy_urls). A password no tool ever saw cannot
   be scrubbed. Other encodings, secrets ARTEX does not know and secrets shorter than 8 characters remain (see
   short_secrets_not_scrubbed).
5. The tool payloads of insert_assets inputs and list_assets results can contain asset authentication data (auth,
   params, extra).
6. Findings inherited from source tasks are not walked: their lineage lives in the source task.
7. reproduction.csv lists one row per tool_use. Tool_result rows without a matching tool_use, and repeated results
   of the same call, appear only in finding_steps.csv.
8. result_excerpt is cut at 2,000 characters without a truncation flag.
9. With activity=none the step-related columns of findings.csv (step_count, finding_anchor_activity_id and
   anchor_method) are still filled, although activity.csv, finding_steps.csv and reproduction.csv are not part of
   the bundle.
10. A string cell that starts with a formula character, or has one after a semicolon, got a leading apostrophe; the
    long-text columns say so in <column>_guarded. The unmodified text is in ARTEX.

## Secrets

The scrub list is built once per export, inside the snapshot. If it cannot be built (for example, the environment
LLM proxy URL does not parse), the export fails with `500`. The scrub runs on every string cell of every CSV file.

**Known secrets and their markers**

| Secret | Marker |
|---|---|
| `llm_profiles.api_key` of every profile, and the environment LLM key | `[REDACTED:llm_api_key]` |
| The password in the userinfo of `llm_profiles.proxy` of every profile, and of the environment LLM proxy | `[REDACTED:llm_proxy_credential]` |
| `task_credentials.password` of the task | `[REDACTED:task_credential#<id>]` |
| Passwords a tool saw: the `password` input of `save_task_credential` calls, `task_credentials[].password` in `graph_overview` results and `credentials[].password` in `list_task_credentials` results, in the exploration's activity and in the task's retest conversations. This covers rotated and deleted credentials | `[REDACTED:task_credential#<id>]` when domain and username match a current credential, else `[REDACTED:task_credential#old]` |

**Forms matched** for each secret: raw text; JSON string-escaped with and without HTML escaping; URL query-escaped;
URL path-escaped; the password part of URL userinfo (`user:password@host`); for the escaped forms that contain
`%XX`, also with lowercase hex digits. For credentials and proxy passwords with a known username, also the base64
of `username:password` (HTTP Basic authentication), with and without padding. Longest match first; overlapping
matches are replaced as one region.

**Whole payloads replaced by a fixed marker** (counted in `omitted_payloads`):

| Payload | Marker |
|---|---|
| Results of `get_finding_retest_context` | `[OMITTED:retest_context]` |
| Results of `list_task_credentials`, and `graph_overview` results that do not parse | `[OMITTED:credential_list]` |
| `save_task_credential` inputs that do not parse | `[OMITTED:credential_input]` |

**Not exported at all:** passwords (`credentials.csv` has only presence and length), LLM profile keys, URLs and
proxies, finding comments, the retest snapshot, settings, notification channels, MCP configuration, and asset
`auth`, `params` and `extra` as columns.

**Not scrubbed** (stated in the manifest as well):

- Secrets shorter than 8 characters; their number is in `short_secrets_not_scrubbed`.
- A password that no tool ever saw (for example, one that appeared only in a prompt or in free text and was then
  changed or deleted) leaves no trace to match.
- The cut-off start of a secret in a stored summary that was truncated when it was recorded (the stored summary is
  used only when the payload is empty).
- Percent escapes with mixed-case hex digits (for example `%2b%4A`).
- Other JSON encoders' `\uXXXX` forms; base64, hex or hashes of anything other than `username:password`; secrets
  ARTEX does not know (for example, target-side tokens and cookies in tool output).
- Tool payloads of `insert_assets` inputs and `list_assets` results, which can contain asset `auth`, `params` and
  `extra` values.

## Limits and database access

| Limit | Value | On breach |
|---|---|---|
| Uncompressed bundle size | 2 GiB | `413`, no file |
| Request deadline | 10 minutes | `500`; the error line usually shows `class=deadline`, or `class=sqlstate=57014` when PostgreSQL cancels the statement first |
| Cell cap | 32,000 UTF-16 code units | cell cut, `_truncated=true`, counted |
| Lineage per finding | depth 64, 5,000 nodes | `lineage_truncated=true` |

- All reads use one `REPEATABLE READ, READ ONLY` transaction. Inside it, `statement_timeout` is set to the request
  deadline and `idle_in_transaction_session_timeout` to 60 seconds (`SET LOCAL`, so the pooled connection keeps its
  settings). The transaction ends before the archive is checked and served.
- **Staging directory:** `<data dir>/export-staging/export-<random>/`. The parent is root `0700` and closed to agent
  tools ([tool-isolation.md](tool-isolation.md)); each request's directory is `0700` and its files `0600`, created
  exclusively. Activity is never held in memory as a whole: the step files are sorted on disk. The directory is
  removed after every request, successful or not.
- **After an unclean stop** (crash, kill, power loss during an export), a request directory can remain. Remove
  leftover `<data dir>/export-staging/export-*` directories by hand while no export runs. Removal at start is not
  implemented yet.
- There is no limit on concurrent exports yet; each export holds one database connection and its staging files.

**Measured size and time** (test container, synthetic fixture: 20 findings that share one ancestor intent with
5,100 activity rows): bundle 1004.3 MiB uncompressed, 13.8 s, peak heap in use 140.4 MiB. The test is opt-in:

```bash
ARTEX_REPORT_EXPORT_SIZE_TEST=1 go test -count=1 -run TestReportExportSizeSharedAncestors -v -timeout 30m ./server/
```

It needs a throw-away PostgreSQL in `ARTEX_PG_DSN`, like the other database tests.

## Server log

**Audit line**, one per request that reaches the export route:

```
[report-export] task=42 operator=<subject> remote=192.0.2.10:51234 activity=linked findings=8 activity_rows=13 bytes=104857 truncated_cells=0 duration_ms=412 result=ok
```

- Requests without any valid token are answered by the global authentication and get no audit line. Requests with a
  valid token only in a cookie or `?token=` reach the route, are refused with `401` and are audited.
- `task`, `operator` and `activity` are `-` when the request was refused before they were known. `remote` is the
  connection's address.
- `result`: `ok` (bundle served; also for `206`, `304`, `412` and `416`, and for `HEAD`), `denied` (`400`, `401`,
  `404`), `limit` (`413`), `error` (`500`, `503`), `client_gone` (the client disconnected or a write to it failed),
  `busy` (not used yet).
- `findings`, `activity_rows`, `bytes` and `truncated_cells` describe a built bundle and are `0` otherwise.
  `bytes` is the uncompressed bundle size, not the number of bytes sent. `activity_rows` counts the rows of
  `activity.csv` (without `thinking` and `usage`).

**Error line**, written before a `500`:

```
[report-export-error] task=42 failed: step=streams class=deadline reason=unknown
```

- `step` (missing when the failure is outside a named step): `staging`, `secrets`, `graph`, `findings`, `retests`,
  `credentials`, `assets`, `node_activity`, `narrow_activity`, `lineage`, `streams`, `close_snapshot`, `files`,
  `manifest`, `zip`, `validate`, `serve`.
- `class`: `deadline`, `canceled`, `sqlstate=<code>`, `fs op=<operation>` or `internal`.
- `reason`: `lineage_edge_outside_exploration` or `edge_outside_exploration` (a graph edge joins a node of another
  exploration; the export fails closed), `step_count_mismatch`, `unexpected_step_kind`, `orphan_tool_result`,
  `scrub_failed`, or `unknown`.

The error text itself is never logged, because it can echo data.

If the staging directory cannot be removed:

```
[report-export-error] task=42 cleanup failed class=fs op=unlinkat reason=unknown
```

Remove the directory by hand.

## Related change: the findings CSV export

`GET /api/exploration/findings/export?format=csv` (the Findings page export) now uses the same CSV writer: CRLF
record ends, the formula guard on every text cell, and `500` when a write fails (the error used to be ignored). Its
11 columns are unchanged.
