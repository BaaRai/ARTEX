# Legacy compatibility paths: telemetry and sunset criteria

Every legacy-compatibility path that still executes a fallback is
instrumented with a per-process counter (`atomic.Int64`) incremented only
when the legacy path is actually exercised, plus a once-per-process
`slog.Warn` (`sync.Once`) naming the path and pointing back here. No legacy
feature was removed by this instrumentation; removal happens later, per
path, when its sunset criterion is met.

Sunset criteria are date-free and counter-tied: **a path may be removed
when its counter stays 0 for one full release cycle** (plus the
path-specific precondition where listed). Counters are per-process and
reset on restart, so "stays 0 for one release cycle" means no process
instance during that cycle recorded a non-zero value — snapshot the
counters at deploy boundaries (or surface them, below) before comparing.

## Instrumented paths

| Path | Where it fires | Counter / accessor | Sunset criterion |
| --- | --- | --- | --- |
| Legacy MCP SSE transport (protocol `2024-11-05`, GET `/sse` + POST `/message`) | `mcphttp/client.go`: connect in `NewSSE` (stream established), every `legacyRoundTrip` | `mcphttp.LegacyUsage()` → `sse_connects`, `sse_round_trips` | Remove `NewSSE`/`legacyRoundTrip`/`legacySSEProtocolVersion` when both counters are 0 for one full release (no configured MCP server uses transport `sse`; migrate such servers to Streamable HTTP first) |
| Traffic legacy-directory body fallback, evidence reads | `traffic/evidence.go`: `readEvidence` when the `exchange_bodies` row is absent and `exchanges.path` is non-empty | `traffic.LegacyUsage()` → `legacy_evidence_reads` | Remove the fallback readers and the `path` column when the counters are 0 for one full release **and** no `exchanges` rows carry a non-empty `path` |
| Traffic legacy-directory body fallback, `Get` | `traffic/traffic.go`: `Get` when no body row exists and `path` is non-empty | `traffic.LegacyUsage()` → `legacy_get_reads` | Same as above |
| Traffic legacy-directory body fallback, archive export | `traffic/archive.go`: archive snapshot build when no body row exists and `exchanges.path` is non-empty | `traffic.LegacyUsage()` → `legacy_archive_reads` | Same as above |
| Traffic legacy-directory body fallback, HAR export | `traffic/har.go`: `loadFullExchange` when no body row exists and `legacyPath` is non-empty | `traffic.LegacyUsage()` → `legacy_har_reads` | Same as above |
| Task archive format v1 restore | `db/task_archives_restore.go`: `restoreTaskArchive` accepts `FormatVersion == TaskArchiveLegacyFormatVersion` (1) | `db.LegacyUsage()` → `task_archive_legacy_restores` | Drop v1 acceptance (`TaskArchiveLegacyFormatVersion`) when restores stay 0 for one full release |
| Legacy password setting → users table move | `db/settings.go`: `MovePasswordSetting` after a successful commit with a non-empty setting hash | `db.LegacyUsage()` → `password_setting_moves` | Remove `MovePasswordSetting` (and the setting it drains) when moves stay 0 for one full release (no install still carries a pre-users-table password setting at startup) |
| Legacy password replacement (`legacyKey` write) | `db/settings.go`: `MovePasswordSetting` when the moved hash replaces a different existing user hash | `db.LegacyUsage()` → `password_setting_replacements` | Remove the `legacyKey` write (and the server-side refusal of session-less tokens it drives) when replacements stay 0 for one full release |
| Task legacy LLM pin without a chain | `db/task_context.go`: `applyTaskLLMContext` when `llm_profile_id` is set but the task has no `task_llm_profiles` rows (per hydration) | `db.LegacyUsage()` → `task_profile_without_chain` | Remove the `llm_profile_id` alias column when hydrations stay 0 for one full release and no client sends `llm_profile_id` on task create/update any more |
| `traffic_search` legacy built-in description rewrite | `server/finding_workflow.go`: `seedFindingWorkflowTools`, only when the UPDATE replaces the legacy text (`RowsAffected > 0`) | `server.LegacyUsage()` → `traffic_search_description_rewrites` | Remove the legacy string and rewrite block when rewrites stay 0 for one full release (all databases upgraded or fresh) |
| `traffic_get` legacy built-in description rewrite | `server/finding_workflow.go`: `seedFindingWorkflowTools`, only when the UPDATE replaces the legacy text | `server.LegacyUsage()` → `traffic_get_description_rewrites` | Same as above |
| Finding-workflow reporter migration (v2 schema/bindings) | `server/finding_workflow.go`: counted once when the flag is set after a run that actually changed a legacy row (a missing property inserted, or an `agents` UPDATE matching an old binding); identical-content CAS rewrites on fresh installs do not count | `server.LegacyUsage()` → `finding_workflow_reporter_migrations` | Remove the migration block and its flag when migrations stay 0 for one full release |
| `record_fact` legacy contract texts | `server/fact_input_schema.go`: `refreshRecordFactContract`, only when a known legacy default (tool, `facts`, or item description) is actually replaced and the UPDATE succeeds | `server.LegacyUsage()` → `record_fact_contract_rewrites` | Remove `RecordFactLegacyDescriptions` handling when rewrites stay 0 for one full release |
| `record_fact` schema repair on every start | `server/fact_input_schema.go`: `seedFactInputSchema`, only when the repair UPDATE changes the stored schema | `server.LegacyUsage()` → `record_fact_schema_repairs` | Remove the startup repair call when repairs stay 0 for one full release (every stored schema already current) |

Notes on the traffic counters: they are process-wide (shared by every
`Traffic` store in the process), unlike the per-store `RewriteStats`.
The `task_profile_without_chain` counter counts hydrations, not distinct
tasks — a zero is still a reliable sunset signal.

## Skipped: historical-record rendering in the web UI

`web/src/components/approval-records.tsx` renders genuinely old approval
records verbatim: the `Legacy` decided-by badge for rows predating the
`decided_by` column, review inputs with `version < 4`, worker-intent
backgrounds, and digest-only legacy snapshots. This is data parsing of
retained history, not a compatibility fallback that new data can stop
exercising, so it is deliberately **not** instrumented (no `console.warn`:
there is no analytics/log bridge in `web/src`, only theme/script logging,
and a render-time warning would fire for every old record viewed). The
branches die naturally if/when a retention policy purges pre-v4 /
digest-only / actor-less records; the comments at `DecidedByBadge` and
`ModelReviewContext` say the same in code.

## Known legacy sites not instrumented here

These execute legacy handling too but were outside the owned-file scope
of the instrumentation pass; listed so they are not mistaken for covered:

- `traffic/traffic.go` delete/reclaim handling of legacy host trees
  (`hostTrees`, `stageTrees`, `legacyBlobRefs`): deletion-time cleanup,
  not a body-read fallback. It must remain while legacy rows exist; the
  body counters reaching 0 plus an empty `path` column are its
  preconditions for removal.
- `db/schema.sql` one-time backfills and NULL-means-legacy row semantics
  (e.g. `main_seg`, `decided_by`): migration-time or historical-data
  meanings, not runtime fallback branches in the instrumented files.
- Server legacy session tokens (no `jti`) were already instrumented
  separately in `server/auth.go` (`LegacyTokenAccepts()`), outside this
  pass's owned files.

## Surfacing the counters

Wired into HTTP surfaces in `server/server.go`:

- `(*Server).stats` (`GET /api/stats`) carries
  `legacy_usage: {mcphttp, db, traffic, server, legacy_token_accepts}`
  from `mcphttp.LegacyUsage()`, `db.LegacyUsage()`,
  `traffic.LegacyUsage()`, `LegacyUsage()`, and `LegacyTokenAccepts()`.
- `(*Server).getTraffic` (`GET /api/traffic`) carries
  `"legacy": traffic.LegacyUsage()` next to `"rewrite"`.

Each path also emits one `slog.Warn` per process when first exercised,
so first use in a release cycle is visible in logs even without polling
the endpoints.
