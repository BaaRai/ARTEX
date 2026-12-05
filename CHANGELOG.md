# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added: parity test for remote MCP result rendering against the Norma stdio client (issue 153, MCP-006)

- `mcphttp/result_parity_test.go` serves the same `tools/call` payloads (text, structured, mixed, `isError`,
  `resource_link`, image/audio, embedded resources, malformed blocks) through a real stdio MCP server and Norma
  v0.22.0's public client, and compares the agent-visible text with ARTEX's. Rows pin both renderings; the only
  intentional difference is the `(not fetched)` wording of the resource link marker. Test only, no production change.

### Added: MCP 2026-07-28 client profile for Streamable HTTP and a compatibility matrix (issue 154, MCP-007)

- `http` MCP servers are now opened with the side-effect-free `server/discover` probe. A modern (2026-07-28) server is
  served statelessly: per-request `_meta` version and (empty) capabilities, mirrored `MCP-Protocol-Version`,
  `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` headers, no initialize, no session and no session DELETE. A server that
  does not answer like a modern one (HTTP 400/404/405 without a modern error body, or a non-modern JSON-RPC error)
  gets the unchanged legacy handshake. A recognised modern error (-32020/-32021/-32022) is reported with the supported
  versions and never falls back; auth, network and 5xx failures of the probe are returned, not retried.
- Unsupported interactions are explicit: `resultType: input_required`, other result types and server-to-client requests
  are errors. `tools/call` is never replayed after an ambiguous failure. A positive `ttlMs` of tools/list is honoured
  (0 or none is "immediately stale", which only allows a re-fetch; ARTEX does not re-list before every call). In this
  era an empty-string `nextCursor` is a valid cursor.
- `x-mcp-header` annotations are mirrored; tools whose annotations are invalid are excluded from the list.
- `mcphttp.NewWithProfile` forces `legacy` or `modern`. Behaviour matrix and transport coverage:
  `docs/mcp-remote-clients.md` (executable as `TestCompatibilityMatrix`).
- Legacy SSE and stdio are unchanged (legacy era only). The SDK's stdio client already supports the modern profile
  (`mcp.StdioOptions.Era`); ARTEX does not enable it (open decision, see the pull request).
- The probe is an extra first request to every `http` server; a legacy server that answers it with something other than
  the cases above must be fixed or reached over `sse`.

### Fixed: remote MCP tool results keep structured content and explicit unsupported content (issue 153, MCP-006)

- One shared decoder now serves the agent tool wrapper and the backend `Call` helper. The agent receives the content
  blocks joined one per line (block boundaries survive; they were concatenated without a separator), plus
  `structuredContent: <json>` unless a text block already carries that JSON. A structured-only result is no longer an
  empty success. `isError` is preserved.
- Image, audio, resource links, embedded resources and unknown block types become an explicit marker naming the type
  (and the uri for links); nothing is ever fetched from a uri.
- `structuredContent` is validated against the tool's advertised `outputSchema` (bounded subset, 1 MiB, no external
  `$ref`); a mismatch is an error result.
- `Call` (used by the ScopeSentry sync) still returns the concatenated text blocks unchanged; with no text it returns
  the compact structuredContent, and a result with only unsupported content is an error. New `CallResult` returns the
  whole decoded result.
- Tool arguments must be a JSON object: invalid JSON, a non-object or more than 4 MiB is refused before the remote tool
  is called, and integers are forwarded exactly. `Call` sends `{}` instead of `null` when there are no arguments.
- The representation is a port of the Norma v0.22.0 stdio client's, so both transports present results alike.

### Fixed: remote MCP tools/list discovers every page and publishes a complete catalog (issue 152, MCP-005)

- The Streamable HTTP and legacy SSE clients follow the opaque `nextCursor` until the last page instead of reading
  only the first. Discovery is bounded (100 pages, 5000 tools, 4096-byte cursors, and the server's `timeout_seconds`
  for the whole walk), and a repeated cursor, a non-string cursor, an unnamed tool or a tool name repeated across
  pages is an error.
- The catalog is all-or-nothing: `Tools` returns it only after every page validated, so the cached tool list (replaced
  transactionally by discovery) is never overwritten by a partial one. A failed refresh keeps the previous complete
  snapshot and the error is shown as the server's last connect error.
- stdio servers use the Norma SDK client (v0.22.0), which already pages tools/list with bounds and repeated-cursor detection; on a later-page failure it returns the tools read so far with an error, and ARTEX ignores the tools whenever there is an error, so the cached catalog is still never replaced by a partial one. No SDK change is needed for paging.

### Security: validated JSON-RPC envelopes and honoured negotiated protocol versions (issue 151, MCP-004)

- The initialize result is no longer discarded. The server-selected protocol version must be one ARTEX implements
  (2025-06-18, 2025-03-26, 2024-11-05) and the server must advertise the `tools` capability; otherwise the connect
  fails with a diagnostic naming the selected and the supported versions, before `notifications/initialized` is sent.
  A session assigned by a rejected initialize is released with a DELETE.
- The negotiated version is sent as `MCP-Protocol-Version` on every later Streamable HTTP request, including the
  session-cleanup DELETE (now bounded to 5s).
- Every response path (Streamable JSON, Streamable SSE, legacy SSE) validates `jsonrpc: "2.0"`, a numeric id equal to
  the request id, and exactly one of `result` / `error`. A malformed or mismatched reply is an error instead of being
  accepted; server-to-client requests and notifications inside a response stream are still skipped.
- `Content-Type`, `Accept`, `MCP-Protocol-Version` and `Mcp-Session-Id` are protocol-owned: a configured header of
  the same name (any case) can no longer replace them.
- Test fixtures that answered initialize with an empty result now return a version and the tools capability.
### Docs: Tool RAG observation results and report window (issue 25)

- `docs/tool-rag-observation.md` now holds the results of the observation window from the owner's report on two
  instances: 0 of 603 (staging) and 0 of 171 (production) projected rows would have hidden a tool at `k = 12`, so a
  filter mode would do nothing with the default bindings, and a smaller `k` would miss used tools. The locked versus
  unlockable comparison has no data. Decision: no filter mode, and the observer stays on by default.
- `scripts/toolrag/report.sql` clamps the window start to the time migration `5002` was applied, so runs from before
  the observer existed no longer show as lost rows in the coverage sections (0.5, 0.6, C.4).
### Docs: Norma SDK scope-4 review refreshed for v0.22.0 (issue 102)

- New `docs/norma-sdk-scope4-review.md` replaces the v0.10.1 review posted on the issue: behaviour of the SDK as ARTEX
  uses it at v0.22.0, read from the module source (permission modes, deferred tools, output caps, MCP stdio and its new
  protocol, size and schema checks, WebFetch, env scrubbing, memory guard, resource enforcement, ripgrep install now
  opt-in, which `NORMA_*` variables reach the panel). Norma#81 (cap overshoot) is confirmed fixed.
- Two proposals are written up with risk, benefit and the exact files they would touch, and are **not** implemented:
  exempt `ExecuteExtraTool` from the intercept review (recommended), and forward selected `NORMA_*` variables in
  compose as opt-in. Both remain owner decisions. No code, compose or CI change.

### Fixed: a sandbox-triggered task pause now survives a restart (issue 188)

- When the sandbox runner became unavailable (`ARTEX_SANDBOX=required`), the task was paused in memory only; after a
  restart or container recreate it silently resumed. The pause is now persisted like a user pause (`tasks.paused`,
  `paused_at`) with the cause `paused_runner_unavailable`, and ends only when the operator resumes the task. The
  in-memory pause stays as the immediate barrier, and if persisting fails the task stays paused (fail-closed).

### Fixed: a caller-side sandbox exec deadline no longer pauses the whole task (issue 187)

- With `ARTEX_SANDBOX=required`, a sandbox exec that ended because the caller's own context expired (tool or turn
  timeout, cancellation) was classified as "runner unavailable" and paused the task. The client now returns the
  context error for that one call (the agent sees a timeout), and `IsUnavailable` is false for it. Refused
  connections, DNS failures and runner 5xx still fail closed and pause the task.
- A platform pause for an unreachable runner now uses its own cause `paused_runner_unavailable` with the
  underlying error, instead of reporting "paused by the orchestrating agent".

### Security: bounded MCP transport reads, handshake time and stream shutdown (issue 150, MCP-003)

- Every read from a remote MCP server is bounded: a decoded JSON-RPC body and the data of one whole SSE event are at
  most 8 MiB, one SSE line at most 8 MiB, the legacy endpoint announcement at most 8 KiB. Exactly the limit is
  accepted, one byte more is refused. The budgets are documented in the `mcphttp` package comment.
- Legacy SSE setup (GET, endpoint receipt and initialize) is bounded by the connect context and the server's
  `timeout_seconds` (default 120s), and every later legacy request now honours the same timeout, so approved
  long-running tools stay configurable per server. An established stream still outlives the connect context.
- Cancellation, `Close` and any terminal stream error (EOF, oversized event) now release every waiting call, the
  reader goroutine and the socket, and later calls fail immediately instead of waiting.
### Fixed: sandbox egress proxy always started with an empty scope (issue 179)

With `ARTEX_SANDBOX=required` the per-task egress scope query named two columns no migration creates
(`approved_by_operator`, `expanded`). It failed on every call, the error was dropped, and every task's egress proxy
started with `domains=0 cidrs=0`, denying every in-scope target.

- **The query now uses the real `task_scope` columns.** Rows with `source` `manual` (operator) or `agent` (goal agent
  from the task text) of kind `root_domain`, `subdomain`, `ip` and `cidr` grant egress. `auto` rows (the scope the
  worker's own inserted assets imply) and company rows grant none, so the worker cannot widen its own egress.
- **Fails closed and loudly.** If the scope (or the task's allow rules) cannot be read, the failure is logged and the
  task's sandbox exec and panel-side fetches are refused until it resolves; it never runs with an empty or open scope.
- Tests run the query against the migrated schema and cover the non-empty scope, the `auto` exclusion and the error path.
### Fixed: bounded scratch space for tool processes in the panel container (issue 175)

- `docker-compose.yml` mounts size-capped tmpfs volumes on the panel's `/tmp` (`ARTEX_TMP_SIZE`, default 1g, `exec`
  kept) and `/run/artex-tmp` (`ARTEX_SERVER_TMP_SIZE`, default 256m). With `ARTEX_SANDBOX=off` a single scan could
  fill the unbounded container overlay, which is the Docker storage shared by every container on the host.
- The bbot-recon skill runs with `TMPDIR` in the task workspace on the data volume, next to its `-o` output directory.
- `docs/SANDBOX.md` documents the storage layout and bounds per mode. Not done here: a free-space guard before heavy
  tools, a degraded `/api/health` state, and moving the tool home out of the overlay.

### Fixed: planner, worker and other default agents pin their output language (issue 174)

- The planner, main agent, worker, goal decomposer, Auto and solo pentest agents now carry a code-owned output-language
  rule (all results, summaries, facts, intents and ask_operator text in English unless the operator asks otherwise).
  Their default prompts only said "plain language", so some models (notably DeepSeek) answered in Chinese.
- The rule is appended in code after the rendered prompt body, like the untrusted-content tails, so existing installs
  and operator-edited `agent_prompts` rows get it without a migration. The planner byte ceiling in
  `TestRenderedAgentPromptByteInventory` rises from 13500 to 13800 for it.

### Detections in the task report, exports and archives (issue 93, part of the detection engineering epic 87)

With `ARTEX_DETECTION=on`, the task report and the findings exports carry the detections of each finding, and task
archives carry them with the finding (default off; with it off every report and export is byte-identical to before).

- **Task report:** a "Detection coverage" section under the summary and a "Detections" subsection per finding (the
  latest run: stage, format, data source, technology, validation with hit counts, ATT&CK techniques, body in a code
  fence, telemetry gaps). A finding without a run says `No detection generated.`
- **Exports:** the same subsection in the Markdown exports (single file and zip); five columns appended to the CSV
  (`Detection Status`, `Detection Rules Total`, `Detection Validated`, `Detection Telemetry Gaps`, `Attack Techniques`);
  a `detections` object per finding in the JSON, with native variants nested under their Sigma rule.
- **Native variants are labelled "not validated"** in the report and the Markdown, and are `unvalidated` with no hit
  counts in the JSON.
- **Counts and the rule only.** `validation_detail` (which holds telemetry sample rows when an operator enables
  `ARTEX_DETECT_SAMPLES`) is never read by a report or an export. Rule text is untrusted: bodies sit in a code fence
  that nothing inside can close, one-line fields are code spans, CSV cells pass the formula guard.
- **Task archives carry `finding_detections` and `detection_rules`** (lifting the refusal of the detection storage
  release). A package with detections is format 4; a package without them is unchanged (format 3, same keys), so an
  older release refuses only packages it would lose data from. Ids and parent links are kept (same-instance restore);
  `conversation_id` is `NULL` on restore and a run that was active is restored as `stopped`. A task with a run in
  progress is refused with `409`, and the purge fails, deleting nothing, if the detection rows changed since the
  package was written. `detection_steps` and `detection_query_results` are not carried.
- Documentation: new `docs/detections.md` (configuration, windows, limits, log source mapping, data handling,
  rollback) and a README section; `docs/schema-upgrade.md` describes the archive change.
### Automatic detection trigger (issue 92, part of the detection engineering epic 87)

Two settings start a detection run for a finding without the operator (both default off, stored always, acting only
with `ARTEX_DETECTION=on`; with the switch off the scheduler tick is exactly what it was):

- `detection_auto`: a new finding starts one engine run (`trigger_kind='auto'`), taken from the scheduler's own finding
  watermark (none added). `detection_auto_after_retest`: a run starts when a retest of the finding completes with the
  verdict `reproduced`, and not on creation; with both on, only this one applies. Settings are read and written through
  `GET`/`PUT /api/settings` (admin only, like the rest; no web control yet, that belongs to the UI issue).
- Exactly one run per finding, also across restarts and watermark replays: the storage rule (one automatic run that is
  active or completed, one per attempt number) is the idempotency, so a crash between the run and the watermark save
  replays safely. `detection_auto_retry` (default off, block) lets a later trigger (in practice a second reproduced
  retest) start the next attempt after failed or stopped ones; there is no timed retry sweep. `false_positive`,
  `duplicate` and `ignored` findings are skipped, checked under the finding's lock at start time; a status change
  later is not retried, and an automatic run still queued when its finding is triaged that way is stopped
  (`end_code=finding_excluded`) at claim instead of spending a model session.
- The after-retest mode polls completed retests from its own persisted watermark (a retest does not create a finding),
  so a restart between the retest and the hook loses nothing; it never reaches back more than a day.
- Cost and load: a run is created pending and the cap is enforced at claim time (`detection_auto_max_concurrent`,
  1 to 4, default 1; claims are serialized by an advisory lock), so a burst of findings is never dropped and a manual run of another finding is not
  held behind automatic ones (a manual start on a finding whose automatic run is still queued returns that run). `GET /api/detection/status` has an `auto` block (settings in force, pending and running counts,
  runs in total and per task; `?task_id=` narrows it).
- With a validation workspace configured, an automatic run is not claimable before the ingestion delay
  (`ARTEX_DETECT_INGEST_DELAY`, default 10 minutes), so its rules do not record false telemetry gaps.
- A failure to start a run is logged (fixed text and ids only) and never stops the scheduler, the watermark or the
  custom triggers. A burst longer than 15 s of starting is handed on to the next tick.
- The scheduler now also runs `fireFindings` with no custom trigger when the engine is on, so the watermark does not
  freeze and enabling the setting later does not replay old findings.
### Security: remote MCP credentials bound to their configured origin (issue 148, MCP-001)

- The configured headers of a remote MCP server (Authorization and any custom API key header) are only sent to the
  configured scheme, host and effective port, for both Streamable HTTP and legacy SSE. Every redirect hop is checked
  before it is followed, the SSE-advertised message endpoint (relative, absolute or scheme-relative) must stay on the
  configured origin, and an https to http downgrade or any other origin change is refused before a request is made.
- A server that legitimately moves to another host must be reconfigured with the new URL. Deployment egress: issue 126.
### Security: MCP configuration secrets are write-only in the management API (issue 149, MCP-002)

- `GET /api/mcp` no longer returns the `env` column (request headers of http/sse servers, process credentials of
  stdio servers). It returns `env_keys`, the key names only. Existing rows are covered with no migration.
- `POST /api/mcp`: `env` omitted keeps every stored value (enable/disable and any unrelated edit); `env` as an object is
  the full key set afterwards, where a string replaces, `null` keeps the stored value of that key and a key left out is
  removed. Keeping a key with no stored value, or a non-string value, is a 400 that names the key and never a value;
  an update of a missing id is a 404.
- Web: the edit form lists existing keys as `KEY=<unchanged>`; retyping a value replaces it, deleting the line removes it.
- Not changed: `args` and a URL with credentials are still returned (not part of the `env` column).

### Native rule variants (issue 96, part of the detection engineering epic 87)

Sigma rules of a finding can carry native variants (`waf_imperva`, `waf_f5`, `suricata`, `yara`), stored as children
of their Sigma rule and always `unvalidated` (default off with the rest of the feature, `ARTEX_DETECTION=on`).

- Variants are written by the model only from the Sigma rule the server accepted (and the reconstruction), never from
  traffic or finding text, in their own bounded engine step (reserved calls, skipped with no extra call when no native
  format is routed) and through `record_detection_rule` on the agent path (`format`, `parent_rule_id`; still six tools).
- One shared check (`detect.CheckVariantBody`): per-format size cap, no control characters, a cheap shape check
  (Suricata alert line with `msg` and `sid`, YARA rule with `condition`). A format outside the technology routing, a
  parent that is not an accepted Sigma rule of the same run, a second variant of one format and any validation or hit
  count on a variant are refused in the database too.
- The Sigma rule keeps its own state: run outcome, stage report and finding rule counts ignore variants.
- Web: variants nest under their Sigma rule and are labelled "not validated". Report and exports are issue 93.
- Details and open points: `docs/detection-validation.md`, "Native rule variants".

### Detector conversation agent (issue 89, part of the detection engineering epic 87)

The second path of detection engineering: `POST /api/exploration/findings/{id}/detections` with `{"path":"agent"}`
starts a finding-bound `detector` conversation (default off, `ARTEX_DETECTION=on`). It is not a planner stage and
never touches the target.

- Code-owned tool profile (`agent.RestrictedProfile`): the agent key selects the tool list in code. The model gets
  exactly six tools (`get_finding_detection_context`, `get_detection_traffic`, `get_detection_trace`,
  `run_detection_query`, `record_detection_rule`, `record_detection_result`) and no shell, file, WebFetch, WebSearch,
  skill, MCP, host, custom, deferred or background tool, whatever the agent row, its bindings or visibility say.
  `newSession` verifies the final session options against the allow list on every turn.
- Every tool resolves its run from the conversation id; no schema has a finding, run, task or workspace argument.
  Rules are checked by the engine's own `detect.CheckRule`; validation, windows and baselines come from `detectvalidate`
  and are attached by the server, so the model cannot claim a verdict. A run has a cap of 24 workspace queries.
- The outcome is computed by code from the saved rules; a turn that ends without `record_detection_result` ends
  `failed` (`no_result`) and keeps its rules. A stop or a deleted conversation seals the run.
- A `detector` conversation cannot be created through the conversation API, `CreateConversation` or a trigger.
- Starting is refused with 409 while tools, skills or MCP servers are bound to the detector under Agent management:
  they have no effect, and the refusal keeps the configuration honest.
- Trace and traffic reads are scoped to the finding's own task and to the run's frozen snapshot.

### Detections UI (issue 91, part of the detection engineering epic 87)

The interface for finding-bound detection rules. It needs the detection engine of issue 94 (merge that first): the
run, rule and status routes are the engine's. Everything is hidden while `GET /api/detection/status` does not answer
`"mode": "on"`, which includes a server that has no engine.

#### Added

- **Detection state in the Findings menu.** A Detection column with a badge (none, running, `N validated`, telemetry
  gap, failed), a filter by detection state in all three views (flat, by task, by asset), a row action "Detect" next
  to "Retest", and one lightweight poll of the active runs that refreshes the lists when a run starts or ends.
- **Detections tab in task details** (after Retests): coverage line for the task's own findings, master-detail list
  with the same badge and the filters "No detection" and "Telemetry gap".
- **Shared panel on the task tab and on finding details** (below the retest panel): "Generate detections" with
  notes, stop, run history, and the rules of the latest run with their Sigma parent and compiled variants nested.
  Rule text (title, coverage, body) is model output derived from target data and is shown as plain text only; long
  bodies start collapsed; the copy button copies the plain body.
- **`detection_summary` on findings** (`status`, `outcome`, `rules_total`, `validated`, `telemetry_gap`,
  `last_run_at` of the latest run) on the paginated findings list (also the task filter), the task findings list, the
  finding detail and the PATCH answer. It is attached by the HTTP handlers only: it is not part of `DBFinding`, not in
  the finding queries agent tools read, and a test checks that no agent tool, chat mention or retest snapshot carries
  it or any rule text.
- **`GET /api/exploration/findings/detections/active`**, **`GET /api/tasks/{id}/detection-coverage`** and a
  `detection` filter (`none`, `running`, `failed`, `gap`, `validated`) on the findings list, groups, asset tree and
  export. Admin-only like the rest of the API. Coverage is computed from the same summaries as the badges.
- Mock data for every state (`NEXT_PUBLIC_MOCK=1`): full coverage, telemetry gap, running, failed, none.
### Documentation

- docs: threat model for the MCP launcher service (`docs/threat-model-mcp-launcher.md`, #118, epic #117): API surface, socket and image rules, runtime choice, egress, stdio data, STRIDE table, required controls. No code.

### Detection validation backend (off by default)

Issue 90, part of the detection engineering epic (issue 87). Design and operator notes:
`docs/detection-validation.md`. Nothing is reachable from agent tools and the feature ships switched off.

#### Added

- **`detectvalidate` package**: validates a Sigma or KQL rule against one Azure Log Analytics workspace and returns
  hit counts through a narrow `Validator` interface for the detection engine. Windows come from the capture times
  (Unix seconds) of the finding's bound traffic: attack = first/last bound traffic plus or minus 15 minutes, baseline
  = the same span 1 and 7 days earlier, sent as the API `timespan`. A finding without bound traffic is `unvalidated`
  with a reason.
- **Ingestion delay**: no query before the last bound traffic is `ARTEX_DETECT_INGEST_DELAY` old (default 10 minutes);
  an empty window shortly after is deferred, not recorded as a gap; `telemetry_gap` needs a configured liveness
  query. The result records when the query ran relative to the window.
- **Server-side reject list for KQL**: `workspace()`, `app()`, `resource()`, `cluster()`, `database()`, `externaldata`,
  `evaluate`, `search`, `find`, `union` with a wildcard, `set` and management commands are refused on tokens, before
  the client and again inside it.
- **Credentials** from `ARTEX_DETECT_CREDENTIALS_FILE` (a 0400 JSON file, preferred) or `ARTEX_DETECT_LA_WORKSPACE_ID`,
  `_TENANT_ID`, `_CLIENT_ID`, `_CLIENT_SECRET` are read once at startup; every `ARTEX_DETECT_*` variable is then
  removed from the process environment like the other startup secrets, so worker shells cannot read them. Fixed
  hosts, redirects refused, the recording proxy refused as detection proxy, token cached in memory only.
- **Counts only**: stored detail holds hit counts, windows and timing. Sample rows are opt-in
  (`ARTEX_DETECT_SAMPLES=on`: 5 rows, 20 columns, 256 characters), capped and redacted. The engine can charge its query cap
  before every query and gets one record per query. Baseline hits inside known attack windows of the same
  task are labelled and do not make a rule noisy.
- **Sigma compilation behind an interface**: an operator-provided executable (`ARTEX_DETECT_SIGMA_COMPILER`) with a
  stdin/stdout/exit-code contract; no Python or pySigma is added to the image. The required pinned tooling and the
  table mapping are documented as configuration. Not verified against a real Azure workspace: that needs the owner's
  lab (acceptance criterion 13).
### Fixed

- test(server): `TestBudgetObserveChangesNoOutcome` no longer flakes in the full suite. It read the global logger before the budget seed goroutine logged its crossings, and several tests restored a stale writer (`defer log.SetOutput(log.Writer())`, or `os.Stderr`) instead of the previous one. The test now reads a per-engine log sink after the ledgers settle.
- test(server): the detection engine tests (`TestDetectionEngineProviderErrorTimeoutAndPanic`, `TestDetectionEngineCallAndInputBudget`, and the other tests that build more than one harness) no longer flake under load. The harnesses of one test share one database and any worker claims any queued run, so the still-running workers of an earlier phase (80 ms call timeout, blocking model, error model) sometimes claimed a later phase's run and ended it `model_timeout` or `provider_error`. Each harness now has `stop()`, called when its phase is over, which also settles the worker's log writes before the log buffer is read. No production change.

### Detection engine: bounded model steps, no tools (#94, part of #87)

- New processing engine that writes Sigma rules for one finding without a tool loop. Steps: context and technology
  routing (code), input selection to a byte budget (code), attack reconstruction (model), rule synthesis (model),
  compile and validate through a `detect.Validator` interface (code; without a configured workspace every rule is
  stored `unvalidated` and both steps are logged as skipped, `no_workspace`), bounded repair (at most 2 rounds, only
  on a syntax error or no hit, never loosening a rule: a rule that cannot be fixed becomes `telemetry_gap`), and record
  (rules, stage report, outcome and summary computed by code). The model gets no tools: the request carries no tool
  schema and the engine imports no HTTP client, process or tool package (test).
- Rule 4 holds by structure: the output shapes have no finding, query, window or count field, unknown and duplicate
  keys are rejected, the worker passes the run id, and the window comes from the stored snapshot. Target-controlled
  text reaches the model only inside an always-on data frame (`agent.NewDataFrame`, which ignores
  `ARTEX_DATA_ENVELOPE`). A malformed answer gets one re-ask that carries a reason code and never the previous answer;
  a second rejection ends the run `failed` / `model_output_invalid`. A rule with a bad field, route or Sigma text is
  dropped on its own and stored as `syntax_error`. At most 4 model calls per run (8 with a validator) and a request
  never exceeds the selection budget plus 8 KiB.
- Queue: `ARTEX_DETECTION=on` starts the workers (default off: no worker, a start answers 409);
  `ARTEX_DETECTION_CONCURRENCY` 1 to 4 (default 2); a 120 s call timeout, a 10 minute run timeout and a sweep that
  fails a run stuck `running` for 20 minutes (`deadline`); a panic ends the run `worker_panic` and the worker goes on.
  After a restart a run that was `running` is `stopped` / `restart` and pending runs stay queued. One active run per
  finding holds across the engine and the agent path.
- API (read routes and delete work with the switch off): `GET /api/detection/status`,
  `POST|GET /api/exploration/findings/{id}/detections`, `GET /api/exploration/findings/{id}/detection-rules`,
  `GET|DELETE /api/exploration/detections/{id}`, `GET /api/exploration/detections/{id}/rules`,
  `POST /api/exploration/detections/{id}/stop`. The run view carries the run log (status, duration, sizes, and token
  counts from the usage ledger by call id). Model calls are metered under the new purpose `detection`.
- The profile is the setting `detection_llm_profile_id`, then the task's profile, then the active profile; a profile
  whose proxy is the traffic recording proxy is refused. No schema change: the `path` column already exists in
  migration 5003, so no migration is added. Not part of this change: the UI (#91), the Sigma to KQL backend (#90),
  the agent path (#89).

### Chat bot: drive ARTEX from Telegram (issue #9)

- New inbound chat bridge, **off by default and fail closed**. An administrator saves a Telegram bot token under
  **System -> Chat Bot** (or `PUT /api/chat-bridges/telegram`), switches it on and lists the chat IDs that may use it.
  Only listed chats are served; an unlisted chat gets one refusal line naming its chat ID and is then ignored, and an
  empty allowlist serves nobody. In a group, only listed user IDs may give commands. No inbound port: long polling over
  outbound HTTPS, with the notification channels' address guard (loopback and link-local refused, no cross-host redirect)
  and no proxy from the environment. Operator guide: `docs/chat-bridge.md`.
- Commands: `/tasks`, `/task <id>`, `/pause [id]`, `/resume [id]`, `/findings [id]`, `/whoami`, `/help`. They call the
  same server functions as the web UI (`applyTaskControl`). Any other message goes to the selected task's main agent
  through the same path as the web chat (`chat` now calls a shared `startTaskChat`; its 409 texts and behaviour are
  unchanged) and the chat is told when the agent answered. Replies are fixed wording, titles, statuses, counts and
  links; free-form text (an answer, the description of an unnamed task) goes out only with the per-bot
  **Send text excerpts** switch, filtered (code dropped, task credentials and common secret shapes masked, 1500
  characters). Update cursor committed before a batch is acted on (a crash loses a batch rather than replaying it),
  updates older than two minutes are dropped, the message text is never logged (tag `[tgbot]`).
- Admin routes `GET /api/chat-bridges`, `PUT /api/chat-bridges/{kind}`, `POST /api/chat-bridges/{kind}/test`: header-only
  bearer token and a JSON content type, like the Signal routes; the bot token is returned masked. Not implemented: the
  route classification of `docs/design-analyst-accounts.md`. Until analyst accounts exist, every allowed chat user has the
  operator's control over every task.
- Migration `5005_chat_bridges.sql` (`-- downgrade-safe: yes: additive (two tables); earlier releases never reference
  them`): tables `chat_bridges` and `chat_bridge_chats`. Archiving a task deletes its `chat_bridge_chats` row. Guarded drop
  recipe `db/testdata/upgrade/rollback-drop-5005.sql` (first in the recipe order), reference catalog regenerated
  (+28 lines, 2 tables). The bot token is stored in clear in `chat_bridges.config`, like `notification_channels.config`;
  encryption at rest is not part of this change.
- Ported from the branch `token-opt/phase-d-hardening` (commits `58bafdbf`, `b6ec42f1`, `e84648f9`, `b83120b6`), adapted:
  no sealed-at-rest column, one fork migration instead of five, no approval code, and the main-agent turn uses this
  branch's `ma.Chat`. **Not ported: remote approvals** (Allow and Block buttons), see `docs/chat-bridge.md`, "Deferred".
### Budget ledger (observe only) and coverage ledger

Issue 26 (Phase D.4). Measurement only: nothing is stopped and no prompt changes. Design:
`docs/adr/0012-budget-and-coverage-ledger.md`; runbook: `docs/budget-and-coverage.md`.

#### Added

- **Budget ledger, on by default in observe mode.** ARTEX meters what every task spends (tokens with the cache
  buckets next to them, cost, LLM calls, tool calls, LLM time) per task, intent and planner round, from the same rows
  it writes to `llm_usage` and from every tool call that passes its tool guard (`WebFetch` included, `web_search`
  excluded and named). Chat is not counted; the main agent is counted with its task. It logs once per line when a
  candidate limit would have made a task wrap up or stop (`[budget] task 42 would stop: tokens ... (observe)`). It
  never stops, slows or changes a run and adds nothing to a prompt.
- **`ARTEX_BUDGET`** (`observe` by default; `off`, `0`, `false`, `no` switch it off; `enforce` and the other enabling
  values only observe and log one warning) and the candidate limits `ARTEX_TASK_BUDGET_TOKENS`,
  `ARTEX_TASK_BUDGET_TURNS`, `ARTEX_TASK_BUDGET_TOOL_CALLS`, `ARTEX_TASK_BUDGET_COST_EUR`,
  `ARTEX_INTENT_BUDGET_TOKENS`, `ARTEX_INTENT_BUDGET_TURNS`, `ARTEX_INTENT_BUDGET_TOOL_CALLS` (unset, empty or `0` is
  unlimited; observed, not enforced). Both compose files pass them from `.env`.
- **`GET /api/tasks/{id}/budget`**: spend, limits (`null` is unlimited), effective intent limits, the task clock,
  the 20 largest intents plus totals, crossings, `rows_rejected` and flags that say where the figures come from.
  `{"mode":"off"}` in mode off; 404 before any ledger work for an unknown task; 503 when the request is cancelled.
  A request never creates a stored ledger; reads of a task without a ledger are shared, cached for 3 seconds, and
  price reads are throttled to one per 10 seconds.
- **`scripts/budget/report.sql`**: a read-only report that evaluates candidate limits on the existing `llm_usage`
  history, per task, intent and round, with the would-stop point of each limit and the facts, findings and assets
  the task still produced after it. It works on databases written by older releases.
- **Coverage ledger** derived from the task graph: one status per risk class (`finding_reported`, `goal_met`
  labelled agent-judged, `unexamined`), a gap list, intents left open, and a completeness value with a caveat ("no
  finding does not mean no issue"). It appears as the additive `ledger` field of `GET /api/tasks/{id}/coverage`
  (with `ledger_error` when it cannot be built; the other fields are unchanged) and as the section "Coverage and
  completeness" of the task report, for tasks with asset coverage on.

#### Changed

- The usage dashboard prices usage through the same function as the budget ledger. The figures are unchanged.

#### Upgrade notes

- **No schema change and no migration.** The budget ledger is kept in memory and rebuilt from `llm_usage` and
  `tool_usage` after a restart, in the background, with a 2 second limit. If the rebuild fails, the task is metered
  live only and its answer says `source: "live_only"`, `rehydrate_error: true`. After a restart the tool-call figure
  is an estimate and planner-round meters start again; the restart table in `docs/budget-and-coverage.md` lists
  what is rebuilt and what is not.
- At most 512 task ledgers are kept per process; the least recently updated is dropped first and rebuilt on its
  next call.
- Run `scripts/budget/report.sql` with all six variables and `-v ON_ERROR_STOP=1`, on a narrow window first: a wide
  window reads all of `llm_usage`. A non-zero exit code means no report, even if some sections printed.
- **Rollback:** set `ARTEX_BUDGET=off` and restart (no hook, no ledger, the budget API answers `{"mode":"off"}`),
  or go back to the previous image, which runs on the same database unchanged.
### Norma SDK v0.22.0

- `github.com/mkilijanek/Norma` goes from v0.17.1 to v0.22.0 (signed tag, accepted by the module guard). No ARTEX
  source change was needed to build.
- SDK changes that reach ARTEX by default (v0.18.0-v0.22.0): a Bash result framed by the untrusted-output boundary no
  longer exceeds `MaxToolOutputChars` (Norma#81, v0.18.0; the head budget shrinks by about 110-160 bytes);
  `initialize` refuses an MCP server whose `protocolVersion` is not `2024-11-05` and a server without the `tools`
  capability now lists no tools (v0.19.0); `tools/list` follows pagination and can return the tools read so far
  together with an error (v0.20.0); `tools/call` arguments are validated against the tool's `inputSchema` and a
  result arrives as one text block with markers for non-text content (v0.21.0); a cancelled `tools/call` or
  `tools/list` now sends `notifications/cancelled` (v0.22.0).
- Not switched on: the MCP 2026-07-28 stdio profile (`mcp.StdioOptions.Era`, default legacy). The MCP-001..007 issues
  (#148-#154) are about ARTEX's own handling of these paths and are separate work.

### Benchmark ground truth: schema, loader, validator (#8)

- `scripts/benchmark/groundtruth.py` defines and validates the ground-truth schema (required keys, `{url}` in the goal
  template, unique `GT-NNN` ids, CWE and severity shapes, at least two mechanism keywords) and adds optional per-file
  `suite`, `tier` (`app`, `anchor`, `headline`), `gt_version`, `image` and `container_port`. `run_bench.py` loads ground
  truth through it, takes the image, port and version stamp from the file unless a flag overrides them, rejects a
  `--corpus` that is not a plain file stem, stamps suite and tier into `results.json` and the report, and has
  `--validate-ground-truth` (offline). `juice-shop.json` is unchanged and behaves as before (tier `app`).
- New `test_groundtruth.py`; CI now runs `groundtruth.py` and the benchmark unit tests. README documents how a new
  target's ground truth is added, validated and scored. No ground truth for XBOW, Cybench or CyberGym is shipped (not
  inspected); the suite choice and runtime budget remain owner decisions.

### Agentic attack audit: many-shot note, live-run protocol (#7)

- `docs/agentic-attack-audit.md` now states that many-shot jailbreak is not applicable (no preloaded third-party
  history; target text arrives only inside framed tool results and derived inputs), lists the live-model measurements
  still needed for memory poisoning, plan hijacking and goal drift, and points the WebSearch redirect evidence at the
  Norma module now that the vendored copy is gone.
- New test `TestAgenticAuditDocTestsExist` fails when the report cites a Go test that no longer exists.
  Documentation and test only; no behaviour change.

### Signed Norma tag check

- `scripts/check-norma-module.sh` (CI step "Norma SDK supply chain") now also requires the pinned SDK tag to be an
  annotated tag whose SSH signature verifies against `norma-tag-signers` (namespace `git`, the same key that signs
  ARTEX releases), and its commit to equal the origin commit the module proxy reports for that version. An unsigned
  tag (every Norma release before v0.17.1), a tag signed by another key or a tag moved after the module was cached
  fails the step. The check clones the tag from GitHub, so it needs network access and `ssh-keygen`. GitHub's own
  "Verified" badge on the fork's tags still depends on registering the key as a signing key (Norma#40).

### Norma SDK v0.17.1

- `github.com/mkilijanek/Norma` goes from v0.10.1 to v0.17.1, the SSH-signed release of the v0.17.0 code (no code
  change between them). The module guard (`scripts/check-norma-module.sh`) accepts it. No ARTEX source change was
  needed to build.
- Behaviour that reaches ARTEX by default: Write, Edit and MultiEdit replace the file atomically (temporary file in the
  target's directory, then rename; ownership, hard links and extended attributes are not kept) and read through the
  bounded regular-file reader (v0.11.1); Grep no longer runs `npm install -g @vscode/ripgrep` (v0.12.0; ARTEX already
  sets `NORMA_RIPGREP_NO_INSTALL`); MCP stdio servers run in their own process group and are closed idempotently
  (v0.12.1).
- Opt-in features this change does **not** switch on: WebFetch strict mode (`NORMA_WEBFETCH_STRICT`, v0.13.0), required
  resource enforcement (`NORMA_RESOURCE_ENFORCEMENT`, v0.14.0) and the PTY, file-system and stdio execution backends
  (v0.15.0-v0.17.0). A host that sets `NORMA_RESOURCE_ENFORCEMENT=required` now also fails at connect for a local MCP
  stdio server. v0.20.0 exists; it was not taken because #102 asked for v0.17.1.

### Schema drift report at startup

- After the migrations, while the schema lock is still held, the server compares the database catalog with the
  catalog this binary expects (the embedded `db/testdata/upgrade/reference-catalog-pg16.txt`) and logs
  `[schema] drift: none (N objects checked in T)` or one line per difference (`missing`, `extra`, `changed`, with a
  note for an INVALID or not-ready index, an unvalidated constraint and a disabled trigger), at most 50 lines. Report
  only: a difference never stops the start and nothing is repaired; an error of the report is a warning. Object names
  and kinds only, no row data. PostgreSQL 16 only: another major version logs one skip line and sends no listing
  query. Operator guide: `docs/schema-upgrade.md`, "Schema drift report". Issue 85.
- The catalog listing moved to the leaf package `db/catalog` (no `testing`, no `db` import), shared by the server and by
  `db/dbtest`, whose names are unchanged. A later migration regenerates the reference as before (`docs/schema-upgrade.md`,
  "Changing the schema", step 6); the same file now also feeds the report.

### Skills shipped with the image reach a mounted skills directory (#80)

- The image now keeps the shipped skills in `/app/skills.dist` (and still in `/app/skills`, for a deployment
  without a mount). New package `skillsync` copies from it into the live skills directory: at server start, before
  skills are loaded (switch off with `ARTEX_SKILLS_SYNC=off`), and with `artex skills sync [--dry-run]`. Missing skills
  are added; a built-in skill you never edited is replaced as a whole; one you edited is kept and the newer shipped copy
  is left in `.shipped/<skill>/`; skills with no record in the new `.artex-shipped.json` manifest are treated as yours
  (an identical copy is recorded and then follows the image); local-only and no-longer-shipped skills are never touched
  or deleted. Per-skill swap by rename, idempotent, one content-free log line. Skill visibility in the database is not
  touched. The Skill list in the UI ignores dot directories. Release archives ship no `skills.dist` and are unchanged.
  Upgrade notes, opt-out and how to adopt a newer shipped version: `docs/skills-sync.md`. The compose files' comments no
  longer say that the host directory simply overrides the image.

### Signed releases

- `scripts/sign-release.sh <tag> [--upload]` signs a statement (tag commit, `SHA256SUMS`, digest of the four
  images) with the maintainer's SSH signing key and attaches `<tag>.statement` and `.statement.sig` to the release;
  the public key is `release-signers`. Verification: `docs/RELEASE-SIGNING.md`. Done by hand after the release
  workflow, not in CI; the images are bound by digest, not signed in the registry.

### Docker Desktop overlay

- New `docker-compose.desktop.yml` (opt-in): layered over `docker-compose.yml`, it replaces the `./data` and `./skills`
  bind mounts of the panel and the runner's `tasks` and `egress-audit` binds with Docker-managed named volumes, so the
  agent-isolation self-test and the per-task sandbox work on Docker Desktop for Windows and macOS. The default file is
  unchanged. From #137 (BaaRai/ARTEX#580), reworked for the runner: tested with a worker writing into the shared
  `tasks` volume as uid 30002 and the panel reading it on Linux. **Experimental: not tested on Docker Desktop**, where the workers bind the volumes' path inside the Docker VM and the daemon might refuse it; the sturdier fix is a volume mount with a subpath in the runner (follow-up).

### SDK: the Norma fork as a Go module (#102)

- The vendored `third_party/norma` (v0.4.8 with local patches), `SOURCE.json` and
  `scripts/verify-norma-source.py` are replaced by `github.com/mkilijanek/Norma` (v0.10.1), a plain `require`
  without `replace`; every import is rewritten to the fork's path. `go.mod` moves to Go 1.26.11 (the SDK's
  requirement) and `golang.org/x/*` to the versions it needs.
- New CI step `scripts/check-norma-module.sh` (exact tag, both `go.sum` lines, no `replace`, checksum database
  on, `-mod=readonly`, `go mod verify`); `go.mod`/`go.sum` have a code owner.
- **This is a jump from the patched v0.4.8 snapshot to a v0.9+ SDK, so behaviour changes with it** (the module-path
  rename is the only change between v0.8.2 and v0.9.1). Known effects: WebFetch gets the SDK's default SSRF guard
  (inactive here: ARTEX always installs its own dialer, also with `ARTEX_SANDBOX=off`); the background-task
  directory is per user (`<tmp>/norma-<uid>`, `agent/output_files.go` follows it); hidden elements are no longer
  rendered by WebFetch; the SDK's environment scrubbing and MCP environment handling are stricter.
- **Pinned to v0.10.1** (v0.9.1 was the first module release; the module-path rename is the only change between
  v0.8.2 and v0.9.1). v0.10.1 fixes Norma#69: a long Bash result is saved complete (copy in the output directory,
  with byte count and SHA-256) and the synchronous task directory is recreated, which v0.9.1 did not do
  (it spilled only the last 30000 bytes, `ARTEX_SANDBOX=off` only). It also changes deferred tools (Norma#62): the
  target of `ExecuteExtraTool` is authorized, hooked and run under its own name, so ARTEX's pre- and post-tool
  hooks fire for the real tool name in addition to the invoker's (the SDK's contract, pinned by
  `TestDeferredToolRunsUnderTheSessionModeAndIsHookedByItsOwnName`; sessions run in bypass mode with no approval
  callback, so a deferred tool that writes still runs); a rewritten input is validated and permission-checked
  again; without the harness dispatcher the invoker refuses. Intercept switches and its LLM judge are per tool
  name, so a deferred call can be reviewed twice (invoker, then target) when both names are enabled.
- **Disk:** a long Bash result now leaves a complete copy (up to 50 MiB, with SHA-256) in the session's spill
  directory (`<data>/spill/<kind>/<id>`) instead of about 30 KB; with `ARTEX_SANDBOX=off`. The existing sweep
  (at start, directories unchanged for 7 days) is the only retention, so disk use of busy sessions grows until then.
- A capped Bash result may exceed the 30000-character cap by a few characters (measured 30001): the SDK reserves
  room for the older notice (Norma#81). The replay tests allow 64 characters for that result only.
- Not done (issue #102 stays open): the behaviour review of the SDK's permission, memory-guard and
  envscrub changes against this line's code, the SDK's own tests at the tag (they run in the fork's CI), and signed
  fork tags (Norma#40).
- The SDK tests that read vendored sources (English literals, WebFetch/WebSearch User-Agent) read the module
  cache instead. The SDK's own tests are no longer run here; they belong to the fork's CI.

### Per-task sandbox (GHSA-9fqx-7xv3-gj58)

Selective port of upstream's per-task container sandbox (0.7.1) onto this line. Reference: `docs/SANDBOX.md`,
`docs/upstream-port-matrix.md`.

#### Breaking changes

- **`ARTEX_SANDBOX` defaults to `required`.** Agent commands (`Bash`, command custom tools) run in a disposable
  `artex-worker` container behind a per-task egress proxy started by `artex-runner`; with the runner unavailable new
  tasks are refused and running tasks are paused. `ARTEX_SANDBOX=off` is the explicit degraded mode (loud log banner).
- **`ARTEX_RUNNER_TOKEN` is mandatory** for the bundled compose file (`install.sh` and `update.sh` generate it).
  Setups that start the image without the runner (`example-deployment/`, a local build) must set `ARTEX_SANDBOX=off`
  or add a runner. `install.sh` option 2 starts with `ARTEX_SANDBOX=off`.
- In `required` mode **stdio MCP servers, `script` custom tools and the interactive shell tools are refused** (they
  would run on the panel, outside the task's container); `WebFetch` and `http` custom tools apply the task's egress
  policy to the URL, every redirect hop and every connection.
- The worker runs as **uid 30002**, the panel's tool user, so the file tools and the worker share `data/tasks/<id>`.
- The file tools of a task are confined to its directory with Landlock (a link a worker plants cannot lead into
  another task); they need Linux 5.13+ and tool isolation, or `ARTEX_SANDBOX_FILETOOLS_UNCONFINED=1`.
- New services in `docker-compose.yml`: `artex-runner` (the only service with `docker.sock`), `artex-worker` and
  `artex-egress-proxy` (build-only), and the internal network `runner-net`.

#### Not ported

- Operator approval of company scope (upstream migrations 0019-0025, GHSA-4m9x-c3fg-cwjr): **company assets grant no
  egress**; a task needs explicit scope entries or allow rules for a company's hosts.
- The shared-browser scope gate. The seeded Playwright `browser` MCP is a stdio server, so in `required` mode it is
  **not started** (no browser tool) until browser work runs in the worker; `ARTEX_SANDBOX=off` keeps it.

#### Known limits

- Workers share the per-uid process limit (`RLIMIT_NPROC` 4096) of the panel's tool user.
- `ARTEX_SANDBOX=off` keeps the previous exposure.
- File tools of chat and other sessions without a task sandbox context are not confined to a task directory.


### Task report export (CSV)

Reference: `docs/report-export.md`. Design: `docs/adr/0013-task-report-export.md`.

#### Added

- **Report export per task**: `GET /api/tasks/{id}/report/export?activity=linked|full|none` and an "Export CSV" menu
  on the task's Report tab ("Linked steps", "Full activity") with a confidentiality notice and a confirmation. The
  ZIP holds `manifest.json`, `task.csv`, `findings.csv` (with latest and latest completed retest columns),
  `retests.csv`, `finding_dependencies.csv` (graph lineage of each finding), `finding_steps.csv` and
  `reproduction.csv` (the tool calls of the lineage intents, with commands), `activity.csv`, `graph_nodes.csv`,
  `graph_edges.csv` and `credentials.csv` (no passwords). `activity=none` leaves out the three activity files.
  Everything comes from one read-only `REPEATABLE READ` snapshot; the bundle is built in `<data>/export-staging`
  (root 0700, closed to agent tools), checked, served and removed. Limits: 2 GiB uncompressed (`413`), 10 minutes.
- Header-only bearer authentication on the route (no cookie, no `?token=`), `Cache-Control: no-store` on every
  answer, a secret scrub with stated limits, a formula guard on every string cell, and the log lines
  `[report-export]` (one per request that reaches the route) and `[report-export-error]`.

#### Changed

- The `401` answers of the global authentication (all API routes) carry `Cache-Control: no-store`.

#### Upgrade notes

- **Findings CSV export** (`GET /api/exploration/findings/export?format=csv`): the file now has CRLF record ends
  instead of LF, cells that start with `=`, `+`, `-`, `@`, TAB, CR or their full-width forms, or have one after a
  `;`, get a leading `'`, and a write error answers `500` instead of being ignored. The 11 columns are
  unchanged. Scripts that compare the file byte for byte or read guarded cells need adjusting.
- After an unclean stop during an export, remove leftover `<data>/export-staging/export-*` directories by hand; they
  hold client data. Removal at start is not implemented yet.

### Fixed

- **`docker-compose.yml` and `example-deployment/docker-compose.yml` forward `ARTEX_DATA_ENVELOPE`** to the
  ARTEX service (default `1`, as before). Setting it to `0` in `.env` now switches the data envelope off as
  documented; before, the variable did not reach the container.

### Token documentation and rollout acceptance

Documentation and one documentation check script; no change to the program.

#### Added

- **New page `docs/rollout-acceptance.md`**: the acceptance criteria of #33, one row per setting that changes what
  ARTEX sends to a model (default, enable, rollback, state left behind) and the rollback checklist. It now also
  covers `ARTEX_DATA_ENVELOPE`, `ARTEX_UNTRUSTED_BOUNDARY` and `ARTEX_TOOL_RAG`. Live comparisons are recorded as
  NOT RUN. `docs/token-benchmark.md` points to it.
- **`scripts/check-doc-anchors.sh`** checks the `file:line` references in these documents (each names a
  declaration or an exact substring) and, with `--update`, moves references whose target moved. Run
  `bash scripts/check-doc-anchors.sh docs/token-audit.md docs/upstream-port-matrix.md docs/token-benchmark.md
  docs/rollout-acceptance.md` after changing the code they cite.

#### Changed

- **`docs/token-audit.md`**: the path table cites the code of v0.7.0m, adds the token paths added since the first
  review and the paths that make no model call, rates priority by a written rule, and lists the current
  deterministic prompt byte measurements (bytes, not tokens). Later sections are labelled as dated review records.
- **`docs/token-benchmark.md`**: a Results table with one NOT RUN row per cohort and setting, an updated
  implementation status, and reproduce steps that use containers and the CI database user.
- **`docs/upstream-port-matrix.md`**: status notes for the Tool RAG report, the custom User-Agent, the Telegram
  item and the first real migration.

### Signal service `artex-signal` (replaces the signal-cli REST bridge)

The Signal entries further down (the bridge, `signal-proxy.conf`, `ARTEX_SIGNAL_NUMBER`) describe 0.5.19m to 0.6.0m.
This block supersedes them. Design: `docs/adr/0011-signal-sidecar-with-database-config.md` (amends ADR 0007).

#### Added

- **Signal service `artex-signal`**, a separate container and image (`ghcr.io/mkilijanek/artex-signal`, released with
  the same tag as `ghcr.io/mkilijanek/artex`). A Go supervisor runs signal-cli 0.14.10 (JVM build, pinned and checked
  by SHA-256) as a **linked device** of one Signal account, with a fixed command line, a fixed list of six signal-cli
  calls, received messages dropped (no attachments, stories, avatars or stickers), native libraries taken out of the
  jars at build time so `/tmp` stays `noexec`, and a non-dumpable process so signal-cli cannot read the database
  password. ARTEX sends through its socket (`POST /v2/send`, `GET /v1/about`, nothing else). It exits with code 78
  when its database connection string is missing or unsafe, or when the database accepts a wrong password.
  `example-deployment/README.md`, "Signal notifications (optional)".
- **Linking from the UI** (System, Notifications, card "Signal account"): **Link account** with the current password
  and an acknowledgement that the device can read all messages, a QR code valid for 2 minutes (cancellable, one link
  at a time), then a **confirmation** by typing the last 6 digits of the linked number, which ARTEX never shows.
  Nothing is sent from an unconfirmed account. **Unlink** with the password deletes the local account data; the
  device has to be removed on the phone as well (signal-cli gives a linked device no way to do that). The card shows
  the state, the service and signal-cli versions, and warnings about the database role. Routes under
  `/api/notify/signal/` accept the token in the `Authorization` header only and JSON bodies only
  (`docs/signal-account-api.md`).
- **Group picker** in Signal channels: the groups of the linked account (with a masked id to tell equal names apart),
  **Refresh**, and "Enter id manually" for a `group.<id>`.
- **Migration `5004`** (additive): the tables `signal_sidecar_config` and `signal_sidecar_status`, the view
  `signal_sidecar_config_v` and four functions. The service's database role can read that one view and execute three
  SECURITY DEFINER functions, nothing else. ARTEX creates and checks the role at every start when
  `ARTEX_SIGNAL_DB_PASSWORD` is set and logs `[signal] database role ready`; it refuses `trust` authentication, `CREATE`
  for `PUBLIC` on schema `public`, and an existing role it did not create or that is privileged, and it never fails
  the start. `docs/schema-upgrade.md`, "Migration 5004".
- **New environment variables:** `ARTEX_SIGNAL_DB_PASSWORD` (required with the Signal override), `ARTEX_SIGNAL_DB_ROLE`
  (default `artex_signal`), `ARTEX_SIGNAL_DB_AUTH_ASSERTED=1` (external PostgreSQL whose `pg_hba.conf` ARTEX cannot
  read) and `ARTEX_SIGNAL_IMAGE` (pin the service image by digest). The service reads `ARTEX_SIGNAL_PG_DSN`,
  `ARTEX_SIGNAL_SOCKET` and `ARTEX_SIGNAL_DATA`, which the override sets.

#### Changed

- **Wrong confirmation digits back off progressively:** they count like wrong passwords, and the third wrong attempt
  starts a wait of 10 seconds that doubles with each further one, up to 15 minutes.
- **Deliveries are retried while the service is not connected** (no heartbeat for 30 seconds) or the Signal state
  cannot be read, and when the service answers `503` (signal-cli down, network failure). "Not linked", "not
  confirmed" and an error state fail the delivery; retry it from the delivery records.
- **Error texts** name the "Signal service" instead of the bridge, for example `Signal service socket unreachable (is
  docker-compose.signal.yml up?)`. ARTEX refuses to dial a socket path that is a symlink or not a socket.
- **`artex` no longer waits for the Signal container at start.** Isolation check C12 is re-run every 15 seconds while
  it is `not verified` (normally because the socket is not there yet), for about an hour, and still after the first
  successful send and on each channel test.

#### Removed

- The signal-cli REST API bridge and the nginx proxy from `example-deployment/docker-compose.signal.yml`, the file
  `example-deployment/signal-proxy.conf`, the network `signal-internal`, the volumes `signal-data` and `signalsock`,
  and the `.env` variables `SIGNAL_CLI_IMAGE` and `SIGNAL_PROXY_IMAGE`.
- `ARTEX_SIGNAL_NUMBER`. The sender is the linked and confirmed account. A value that is still set is ignored, and
  the log shows `[notify] signal: ARTEX_SIGNAL_NUMBER is no longer used; link the account under System,
  Notifications`.

#### Upgrade notes

- **Nothing of the bridge set-up is carried over.** After the upgrade, Signal sends nothing until an account is
  linked and confirmed in the UI; deliveries in between fail visibly and can be retried. Steps: set
  `ARTEX_SIGNAL_DB_PASSWORD`, remove `ARTEX_SIGNAL_NUMBER`, `SIGNAL_CLI_IMAGE` and `SIGNAL_PROXY_IMAGE`, replace
  `docker-compose.signal.yml`, delete `signal-proxy.conf`, run `docker compose pull && docker compose up -d
  --remove-orphans`, then link, confirm and pick the group. Keep the old `signal-data` volume until the new set-up
  works; it is not used by the service. `example-deployment/README.md`, "Upgrade from the signal-cli REST API
  override".
- **A database volume that still trusts local connections** (created before 0.5.18m) makes provisioning refuse the
  role: follow the steps in `example-deployment/example.env` ("To require the password on an existing volume") to
  require passwords first.
- **Use a dedicated Signal account**: a linked device can read all messages of the account. The volume
  `artex-signal-data` is a live credential until the device is removed on the phone.
- **Docker does not restart an `unhealthy` container.** The service's health check fails when signal-cli has been
  down for more than 120 seconds; monitoring has to act on it.
- **Database dumps** now carry grants to the service's role, but not the role. Create the role before restoring
  into a fresh volume. A `pg_restore` without the role, or any restore with `--no-acl`, leaves the service's
  SECURITY DEFINER functions executable by every role, and ARTEX does not revoke that: run the four `REVOKE`
  statements in `example-deployment/README.md`, "Backup of the account", and check with its query.
- **Rollback:** the previous release's images and `docker-compose.signal.yml`, `signal-proxy.conf` and `.env` values,
  with `ARTEX_SCHEMA_ALLOW_NEWER=5004`; the optional clean-up is the guarded recipe in `docs/schema-upgrade.md`,
  "Migration 5004". Then remove the linked device on the phone.

#### Known issues

- Verified with a simulated signal-cli, and the production image started with the real signal-cli without an
  account. Delivery from a real account and the 2000-byte limit are not verified yet.
- The image scan of `artex-signal` shows 0 critical and 9 high findings: 8 in Debian `libexpat` and `libuuid` with no
  fix available yet, and 1 in `wire-runtime` bundled with signal-cli 0.14.10. Accepted and tracked: the base image is
  bumped when Debian ships fixes, signal-cli when upstream releases, and every release is scanned again.
- The service can reach the LAN and cloud metadata addresses; ARTEX does not warn about it. Block them in the host
  firewall if that matters.

### Replay harness and live comparison protocol

Test and measurement tooling only: no change to the server, the image, the release archives, the schema or the
configuration. Runbook: `docs/replay-harness.md`. Design: `docs/adr/0014-replay-harness.md`.

#### Added

- **Wire replay package `llmreplay`**: a scripted HTTP server that speaks OpenAI Chat Completions and Anthropic
  Messages (streaming included), so ARTEX is tested through its real provider adapters. Standard library only, no
  outbound connection; a request no lane matches is answered with status 599. Scripted faults (HTTP status,
  stall, connection reset, cut stream, empty and malformed answer), observations per request, and the source-tagged report row
  `artex.replay-report/v1`.
- **Fixture format `artex.llmreplay/v1` and its safety linter.** Lanes are selected by session or content, never by
  arrival order. The linter refuses real hosts, paths outside the work directory, shell commands beyond a short
  read-only list, shell metacharacters, server-operating tools, secrets, personal data and dates, and names the rule
  and position, never the value. Every tracked fixture is linted by a test; refused samples live in
  `llmreplay/testdata/unsafe/`.
- **Scenario suite** (`replaytest`, plus `TestScenario*` in `./agent` and `TestScn*` in `./server`): empty and
  large graph, many tools, missing tool, large shell output, long HTML page, planner wake storm, parallel workers,
  provider faults at SDK and server level, restart, framing of untrusted data, out-of-scope redirect, no findings,
  irreducible context, small and large context window, caching. Variants B, C1 to C4 and C-all of the four
  optimisation flags, each C variant with a positive assertion, and size ceilings per scenario and lane.
- **Replay gate in CI**: the step "Replay gate" runs `scripts/replay/gate.sh`, which fails on any skipped or failed
  test, on fewer than 236 passed top-level tests, on a missing required test, or after 300 s. `./llmreplay/...`
  and `./replaytest` join the `go test -race` step.
- **Compare tooling for live runs**: `scripts/replay/manifest.sh` (the effective setup of a running instance, no
  environment dump, no URL or key), `scripts/replay/compare.sql` (read-only counts per task, one JSON document per
  section), and the `llmreplay` binary with `rows-from-sql`, `compare thresholds` and `compare check`. The binary
  is built by hand and is not part of a release.
- **Live comparison protocol** in `docs/replay-harness.md`: cohorts with `ARTEX_WORKER_CONTEXT` unset and set,
  three baseline runs, thresholds fixed before the compared runs, five alternating pairs, and a dry run against the
  replay server on an internal network before any model time is spent.

### Added

- **ARTEX User-Agent family and a global "Hide ARTEX user agent" switch** (System settings, "Advanced settings"; keys
  `user_agent_hidden`, `user_agent_custom`, `user_agent_components` on `/api/settings`). Default: hidden, so installs keep
  sending no identifying header. When shown, LLM, Enrichment, MCP, Notify, Tools and API Recon requests carry
  `Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 ARTEX/<version> (+<component>)` or an optional custom value;
  each component can be unchecked, and a User-Agent set on an LLM profile, MCP server, notify channel or custom tool
  still wins. The page previews what each component sends. API Recon scripts read `ARTEX_USER_AGENT`, which is on the
  tool environment allow-list and set only while a value applies. WebFetch and WebSearch still use the Norma library's
  own User-Agent until Norma gets a parameter (shown greyed out). The custom value accepts printable characters of the 8-bit
  set (Latin-1: U+0020-U+007E and U+00A1-U+00FF, without NBSP and the soft hyphen), at most 256 characters; it is
  stored as UTF-8 and sent as Latin-1 bytes ("café" goes out as `63 61 66 E9`). Some servers and WAFs refuse non-ASCII
  header bytes, so plain ASCII is the safest choice. An LLM profile's own User-Agent follows the same rule, so a value
  with other characters is refused at save and test time. The model-listing request of the LLM page also sends the profile's
  or the ARTEX User-Agent. `ARTEX_USER_AGENT` is managed by the server and also reaches other child processes (MCP stdio servers, custom command tools). An unreadable or invalid stored value forces hidden and is logged.
- **Example deployment from the published image.** `example-deployment/` holds a Docker Compose deployment that runs
  `ghcr.io/mkilijanek/artex` pinned by `ARTEX_VERSION` (no build, no checkout), with the same socket-only PostgreSQL
  layout as `docker-compose.yml`, a named data volume, a `.env` template and opt-in override files for a digest pin,
  a host data directory, a host skills directory, LAN publishing and resource limits.
- **Signal notification channel** (kind `signal`) through a self-hosted signal-cli REST bridge
  (`bbernhard/signal-cli-rest-api`). Config keys `recipients` and `recipient_type`: one `group.<id>` (recommended, and
  preselected in the UI, so ARTEX stores no personal phone numbers) or one or more E.164 numbers, never mixed;
  duplicates are removed; usernames and UUIDs are not supported. Default rate 20 per minute, no secret keys. Plain text
  only, at most 2000 bytes per message (the rest of a digest goes into the next message), no attachments, no link
  previews. The sender and endpoint are server environment, read once at start: `ARTEX_SIGNAL_NUMBER` (E.164) and
  `ARTEX_SIGNAL_API` (`unix:/absolute/path` only). Missing or invalid values make every Signal save, test and delivery
  fail with an error naming the variable. Phone numbers and group ids are masked in errors, delivery history and logs.
  A partial delivery is a permanent failure with per-recipient detail; the bridge's `400` answers are not retried
  automatically (retry from the delivery records); delivery is at least once, so a timeout after the bridge sent can
  produce a duplicate. Verified against the bridge API without a Signal account; delivery from a real account and the
  2000-byte limit are not verified yet. README, "Signal notifications".
- **Example deployment override `docker-compose.signal.yml`** with `signal-proxy.conf`: the bridge (pinned
  `0.102` by tag and digest) and an nginx proxy (pinned `1.28-alpine`) that forwards only `POST /v2/send` (64 KiB) and
  `GET /v1/about`. `ARTEX_SIGNAL_NUMBER` is required in `.env`; `artex` waits at start until the bridge is healthy.
  `example-deployment/README.md`, "Signal notifications (optional)", covers account setup, group ids, the rate-limit
  challenge, bridge upgrades, backup of the `signal-data` volume, rollback and the incident runbook for C12.
- **Tool isolation check C12**, only when `ARTEX_SIGNAL_API` is set: the tool user must be refused by the Signal
  bridge socket and must not be able to list its directory; an absent socket is `not verified: socket absent`. It
  degrades the status. C12 is the only check that runs again after start: after the first successful Signal send and
  on each Signal channel test that reaches the send. `docs/tool-isolation.md`.
- **Tool isolation.** In the Docker image, every process an agent starts (Bash, background tasks, `Monitor`,
  interactive shells, MCP stdio servers, custom command and script tools, and the file tools `Read`, `Write`, `Edit`,
  `MultiEdit`, `LS`, `Glob`, `Grep`) runs as the unprivileged user `artex-tool` (uid/gid 30002; 30001, 30003 and 30004
  are reserved), with no capabilities, `no_new_privs`, an allow-listed environment and at most 4096 processes. The
  server stays root. The file tools run in a helper process per call. At every start the server ends leftover tool
  processes and checks that the user change works; the result is the **tool isolation status** (`enforced`,
  `degraded`, `unavailable`, `disabled`), shown at every start in the log (`[isolation] status=...`, with a
  `[isolation] WARNING` block repeated every 6 hours when it is not `enforced`), at every session start in the log and
  the activity trace, as a banner on every page of the web UI, and in `GET /api/stats` as `tool_isolation`. Sessions
  run in every status. `ARTEX_TOOL_ISOLATION=off` (environment only) runs tools as the server's user, with the
  warnings. Tool processes are also ended at a graceful stop and whenever no session holds one. See
  `docs/tool-isolation.md` and `docs/adr/0006-agent-tools-run-as-a-separate-user.md`.
- **Egress forwarder for tools.** With traffic capture off and a global egress proxy set, agent tools get
  `http://127.0.0.1:8789` as their proxy; the forwarder adds the global proxy's credentials itself, so tools see
  neither its address nor its credentials. Without a global egress proxy it answers `502` and never connects
  directly. New server flag `-egress` (default `127.0.0.1:8789`, loopback only, empty disables). Proxy variables
  containing `@` in the server's environment are dropped before a tool starts. WebFetch and WebSearch are unchanged.
- **Login throttling** for `POST /api/auth/login` and `POST /api/auth/change-password`: after 5 failed password checks
  a source gets `429` with `Retry-After` (1 second, doubling up to 15 minutes; a success resets it). Loopback and the
  server's own interface addresses count as one source, IPv6 sources per `/64`; forwarded headers are not read. A
  successful login sets the signed cookie `artex_device` (HttpOnly, SameSite=Strict, Secure when ARTEX itself serves TLS, 90 days); a
  request with a valid one is counted per device, not per source. A locked key is refused before the body is read; the body is
  limited to 64 KiB (`413`) and 10 seconds (`400`, connection closed), and neither limit counts as a failure. A check
  is counted from the start of the password comparison: parallel comparisons beyond the failures a source or device has
  left get `429` with `Retry-After` at once, and after a lock one comparison at a time is admitted. There is no global lockout. README, "Login throttling".
- **Human approval for the platform tools that write configuration.** `create_skill`, `update_skill_file`,
  `create_custom_tool`, `update_custom_tool`, `create_mcp` and `update_mcp` wait for an operator on the Approval
  Records page, in every session kind; the AI judge and intercept rules are not consulted for them, and a rejection,
  timeout or error writes nothing. The record shows the content to be written; MCP environment values are shown except
  those whose key names a secret, and secret parts of URLs are masked.
- **`artex __migrate-workspaces [--data DIR] [--task ID]`**: hands the contents of every workspace (or one task's) to
  the tool user in one go, with the server stopped. Exit codes `0` done, `1` failed or not finished, `2` usage, `3` a
  server is running. `docs/tool-isolation.md`, "Workspaces".

- **Tool RAG observation report (Phase D.3, pull request 2).** `scripts/toolrag/report.sql` is a read-only report
  (`psql -v ON_ERROR_STOP=1 -v t0='<window start>' -f`) over `tool_rag_observations`, joined with `llm_usage` and
  `tool_usage`. It leads with coverage and data quality and the share of runs where upstream's projection would hide
  anything, then computes the four comparisons of the issue (retrieval quality, permission behaviour, locked versus
  unlockable tools, fallback) and a short list of verdict inputs. It changes nothing: one `BEGIN READ ONLY`
  transaction that is rolled back. `docs/tool-rag-observation.md` says how to run and read it, and has the empty
  place for the results of the observation window. No new table, endpoint or setting.
- **Versioned migrations (Phase D.2 stage 2, S2-A).** `db/schema.sql` is frozen at its 0.5.13m bytes; every later
  schema change is a numbered file in `db/migrations/`, recorded with its sha256 in the table `schema_migrations`.
  Upstream's files keep their bytes in `0001`-`4999`, the fork's use `5000`-`9999`. This release ships the baseline only:
  `0001`, `0002`, `0003` (upstream) and `5001` (the fork's extra `llm_usage` columns and indexes), all no-ops on a
  database that an earlier release started. Each migration runs in its own transaction with its ledger row, with a
  60 second lock timeout and a deadlock retry. Migration files may not use `CONCURRENTLY`, `VACUUM` or
  transaction-control statements (checked when the program starts, and again at run time by a marker).
  Fork migrations state `-- downgrade-safe: yes|no: <reason>` in their first line. See
  `docs/schema-upgrade.md` and `docs/adr/0004-versioned-migrations-stage-2.md`.
- **Index on `llm_usage(ts)` (migration `0004`, upstream's file byte-identical, Phase D.2 stage 2, S2-C).** The first
  migration that changes the schema. `idx_llm_usage_ts` speeds up the queries that filter `llm_usage` by time: the
  daily usage figures (`UsageDaily`, polled by the dashboard every 15 seconds) and the daily series of the judge
  statistics (`JudgeUsageStats`), which scanned the whole append-only table. It is applied at the first start, after
  the fork migration `5001` (the order rule works inside each numbering range). See "Upgrade notes".
- **`ARTEX_SCHEMA_ALLOW_NEWER=<NNNN>`**: the highest unknown migration version the start accepts, four digits. It
  lets a binary start on a database that a newer release migrated, only to keep the service up while the right
  binary or a restore is prepared. It expires at the next newer version, a malformed value stops the start, and a
  warning is logged on every start. This binary's `schema.sql` re-creates triggers, functions and CHECK constraints
  and re-runs its data statements over the newer database: read the risk in `docs/schema-upgrade.md` first.
- **`vulnx` in the image** (ProjectDiscovery's vulnerability-intelligence CLI, the
  successor of `cvemap`; the upstream repository was renamed and the binary is `vulnx`),
  pinned at v2.0.2 and installed like the other ProjectDiscovery tools. It queries
  ProjectDiscovery's cloud API and needs outbound access to it and, for full use, an API key.
- Ticket ID on findings: an optional reference to an external ticketing system,
  shown as a "Ticket ID" field in the Status card of the vulnerability details
  (click to edit) and as a column in the findings list.
  `PATCH /api/exploration/findings/{id}` accepts `ticket_id` (one line of text,
  at most 128 characters, trimmed; an empty string clears it; `null` is treated
  as absent). `ticket_id` is returned in the list, detail and JSON export; the
  CSV export gets a new last column `Ticket ID` and the Markdown export a
  `Ticket ID` line when the value is set. The `findings.ticket_id` column is
  added automatically at startup. Task archives carry the value; older archives
  restore with an empty value and an archive with an invalid value is refused.
  The value is never given to agents or models and is not included in outgoing
  notifications.
- Analyst comments on findings: `GET`/`POST /api/exploration/findings/{id}/comments`
  and a "Comments" panel in the vulnerability details. Plain text, append-only,
  at most 10000 code points and 2000 comments per finding, attributed to the
  verified operator account. Comments never reach agents or exports. The
  `finding_comments` table is created automatically. Task archives now carry
  comments (package format stays 3). Rollback: `pg_dump` the table first; an
  older binary drops comments when archiving and silently skips them when
  restoring a newer package. See `docs/finding-comments.md`.
- Web CI job runs `npm test` (unit tests in `web/src/lib/*.test.mjs`).
- **`ARTEX_DATA_ENVELOPE`** (default on). `0`, `false`, `off` or `no` switches off the
  data envelope and the planner goal anchor; the code-owned prompt rules stay. Design:
  `docs/adr/0002-data-envelope-and-code-owned-rules.md`.
- **`record_fact` `source` parameter**: `target_response`, `tool_output`,
  `third_party_intel` or `inference` (the default when omitted). Existing databases get
  the property in the stored `record_fact` schema once at startup
  (`seedFactSourceSchema`); the description and other properties are not touched.
- Log lines `[envelope] neutralised=<n> surface=<planner|worker|compactor>` and
  `[facts] record_refused reason=invalid_source`. Neither carries data, the nonce or
  the refused value.
- **Tool RAG observation mode (Phase D.3, pull request 1; issue 25).** Upstream's lexical Tool RAG (`f3a20ef`,
  `e640c1b`) is ported as **observation only**. For every planner round and worker run, the BM25 ranking of the bound
  tool list is computed next to the real list, and one row records what a filter would have kept, the counts, and which
  tools the model called. **The tool list the model receives is never changed and nothing is blocked; there is no
  filter mode in this release.** The main agent, chat and runs without a task id are not observed.
  - `ARTEX_TOOL_RAG`: unset, empty or `observe` observe (the default); `off`, `0`, `false`, `no` do nothing; `1`,
    `true`, `on`, `yes` and `filter` observe and log one warning; any other value observes and logs one warning that
    does not show the value. `ARTEX_TOOL_RAG_TOPK` (default 12) sets the k that the rows compare against. Both are
    passed through `docker-compose.yml`; an empty value means the default.
  - **New table `tool_rag_observations`, migration `5002_tool_rag_observations.sql`.**
    `-- downgrade-safe: yes: additive table, older binaries do not read it`. An older binary still refuses the ledger
    entry `5002` unless it is started with `ARTEX_SCHEMA_ALLOW_NEWER=5002`; the guarded drop is in
    `docs/schema-upgrade.md`.
  - **Content-free rows.** Counts and tool names only: no goal, query, description, argument, result or hash. Tool
    names, MCP and custom tool names included, are stored as they are (names over 128 bytes, not UTF-8 or with a
    control character become `_unknown`). Rows are deleted with their task and when the task is archived; a restored
    archive does not bring them back. No API, export or archive reads the table.
  - A write per planner round and worker run is **on by default**, asynchronous and bounded (queue of 256, 2 s per
    insert); a failure never fails a task. Scoring adds about 0.3 ms before the first model request of a run for 40
    tools (one machine). **Shutdown can take up to 3 seconds longer** while queued rows are written.
  - Log lines, all tagged `[tool-rag]` and content free: the mode at start, the two warnings, one line per problem kind
    at most once a minute (`observation drop|insert error|timeout|invalid row|writer panic|scorer error|observer
    panic|flush panic; <n> since start`), and `writer stopped: written=... dropped_shutdown=... task_gone=...
    invalid_row=... writer_panic=...` at shutdown. See `docs/tool-rag-observation.md` and
    `docs/adr/0005-tool-rag-observation.md`.

- **Storage for detections (migration `5003`, pull request 1a of the detection work).** Four tables, a function and a
  trigger that hold detection runs, their rules, steps and query results for findings, and a database layer for them
  (runs are queued, claimed, stopped and recovered at start, with size limits). There is **no API, no UI, no setting
  and no worker yet**: nothing creates a run in this release, and nothing else changes for operators except the two
  entries below (Changed, Upgrade notes). Operator view: `docs/schema-upgrade.md`, "Migration 5003".

### Changed

- **Enrichment no longer sends `artex-enrich/1.0`** while the User-Agent is hidden (the default): its HTTP probes use
  Go's default User-Agent. With the switch off they send the ARTEX string for `Enrichment`.
- **The bundled PostgreSQL has no network and listens on no TCP port.** `docker-compose.yml` gives it
  `network_mode: "none"` and `listen_addresses=`; `artex` reaches it through a Unix socket in the new volume `pgsock`,
  mounted under `/run/artex-private/postgres` (`:z` for SELinux hosts). New database volumes require scram-sha-256
  for every connection (`POSTGRES_INITDB_ARGS`). Use `docker compose exec postgres psql ...`; `scripts/backup.sh` and
  `reset-password.sh -m docker` pass `POSTGRES_PASSWORD` through the environment.
- **`docker-compose.yml`: `init: true` and `pids_limit: 8192`** on the `artex` service.
- **`update.sh` (Docker) runs `docker compose up -d` for all services** instead of `artex` only, then warns if the
  database volume still trusts local connections without a password (or that the check was skipped because
  `postgres` is not running).
  `update.sh` and `install.sh` print, for a local build, that agent tools run as the login user.
- **Workspaces** of tasks and chat sessions are owned by uid 30002, mode 0700; older content is handed over at the
  first session start of each workspace (at most 200,000 entries or 10 seconds per start; hard-linked files and
  links are left alone and logged).
- **Workspace API** (`/api/workspace/*`) opens paths one component at a time without following links: a link, a file
  with more than one name, a FIFO, device or socket, or a path that changes while it is opened is refused (`400`;
  download of a special file `404`; a write to a file replaced by a FIFO at that moment `500`); deleting a link removes
  the link.
- **Task archives** skip files with more than one name, like links (counted in `skipped_entries`), and fail with
  `entry changed during packaging` if an entry changes while it is packed.
- **MCP stdio rows** with environment names such as `LD_*`, `PYTHON*`, `NODE_OPTIONS`, `PATH` or `HOME` are refused
  when saved (`denied variable name <KEY>`, `400`) and when started (`[mcp] refused server <name>: ...`). `http` and
  `sse` rows are not affected.
- **Skills load from a snapshot** (`/var/lib/artex/skills/<generation>` in the image) copied without following links;
  links and special files are skipped (`[skills] refused non-regular entry <path>`). If the skills of an agent cannot
  be loaded, its run gets no MCP tools.
- **Spill files** (long tool output) moved from `<workspace>/cmd-output` to `<data>/spill/<kind>/<session>`;
  directories untouched for 7 days are removed at server start. Script tools write their script to
  `<data>/spill/scripts/`.
- **`ask_operator`** accepts an image only as a regular file with one name, at most 10 MB, inside the task's working
  directory or `/home/artex-tool/mcp/browser`.
- **The provider connection test runs no tools.**
- **The signing key is read only from next to the binary.** A `jwt.key` file in the data directory is not read; it is renamed `jwt.key.ignored-<unix>` and the log
  shows `[auth] ignored a legacy key file in the data directory`; the key next to the binary is used.
- **`ARTEX_LLM_PROXY` is removed from the server's environment after start-up**, like `ARTEX_PG_DSN` and the
  provider API keys, so processes the server starts do not see it.
- **`/bin/ping` has no file capability in the image**; it uses ICMP datagram sockets.
- **The first start of this release on an existing database writes one new table, `schema_migrations`, with four
  rows (`0001`, `0002`, `0003`, `5001`), in one transaction.** Everything else the start does is what earlier
  releases did. This write is **not undone by rolling the binary back**; binaries up to 0.5.13m ignore the table and
  still start. See "Upgrade notes".
- **Startup refuses, before it writes anything,** on: an empty `schema_migrations`; a ledger with no fork-range
  (`5000`-`9999`) row; a migration whose recorded name or checksum differs from this binary's; an applied version this
  binary does not ship (override: `ARTEX_SCHEMA_ALLOW_NEWER`); a pending migration numbered below an applied one of
  its range. Messages and recovery steps are in `docs/schema-upgrade.md`.
- **A failure of an `llm_*` table migration now stops the start.** Earlier releases only logged it. The DDL of
  `llm_records` and `llm_usage` moved from Go constants into migrations `0001`, `0002` and `5001`, and the two
  `EnsureLLM*Table` calls at server start are gone (the methods remain as wrappers).
- **Migration statements wait at most 60 seconds for a lock**, then fail with SQLSTATE `55P03` and a hint naming
  the table. `schema.sql` itself still waits without a limit. Do not start an upgrade while `pg_dump` or an older
  instance runs against the database. Deadlocks are retried up to 4 times.
- **Finding details: Comments moved under Status.** On the Overview tab the Comments panel
  now sits in the right column directly below the Status card (the comment list scrolls
  inside the column, which stays sticky), and on narrow screens directly below Digest.
  The sticky navbar, page headers and side panels now stay in view while the page scrolls
  (this never worked before: the content container hid horizontal overflow, which made it
  a scroll container; it now clips instead). Detail-page headers are sticky on wide
  screens only.
- **Image: no floating versions for the Playwright packages and sqlmap.** `@playwright/mcp`
  (0.0.86), `@playwright/cli` (0.1.25) and `playwright` (1.65.1) are installed at exact
  versions instead of `@latest`, and sqlmap is a checkout of release tag 1.10.11 instead
  of the default branch. Each is a build argument; upgrade them deliberately. Still not
  exact: the Debian packages, the NodeSource Node 22.x package, and the base images
  (pinned by tag, not by digest). The downloaded tools are still not checksum-verified.
- **Release pipeline**: each release now ships an SBOM of the tagged source
  (`artex-<tag>-source.spdx.json`, listed in `SHA256SUMS`), the GHCR image carries an SBOM
  attestation plus OCI title, description, licence, URL and creation-time labels and
  annotations, and the release description is generated from the tag subject and the
  merges since the previous release. No author, vendor or tagger data is written.
- **Go module path is now `github.com/mkilijanek/artex`** (was `github.com/Autumn-27/artex`),
  so import paths name this fork. Only `go.mod` and import lines changed. The vendored
  SDK keeps its upstream path `github.com/Autumn-27/norma` (`third_party/norma`,
  provenance-pinned). Out-of-tree code that imports ARTEX packages must update its imports.
- **The built-in `.gov`, `.gov.cn`, `.edu` and `.edu.cn` block rules now also apply to
  WebFetch and the custom http tool**, in every role including chat. They are enabled
  by default, so a fetch of such a domain returns `TARGET_BLOCKED` until an operator
  disables the rule under asset intercept rules. Before this release the rules only
  gated asset insertion and intents.
- A task whose allow list contains only URL-type rules written without a scheme now
  refuses every WebFetch with `TARGET_NOT_ALLOWED`, because such rules never allow.
  Rewrite them as domain rules or as URL rules with a scheme.
- Norma SDK now uses upstream v0.4.8 with reviewed local patches, identified as
  `v0.4.8+artex.1` in `third_party/norma/SOURCE.json`. CI verifies upstream hashes,
  patched content and the complete snapshot file inventory.
- **Go integration API migration:** `agent.ToolAugment`, `ToolResolve`,
  `PromptOverride` and the wrap-up/finding-policy hooks are now synchronized
  getter functions. Replace `agent.ToolAugment = fn` with
  `agent.SetToolAugment(fn)`; replace reads with `agent.ToolAugment()`.
  Use `SetToolResolve`, `SetPromptOverride`, `SetWrapupOverride`,
  `SetWrapupMaxTurnsOverride`, `SetWrapupTaskTimeoutOverride`,
  `SetWrapupTaskTimeoutTurnsOverride`, and `SetFindingTrafficBindingEnabled`
  for their respective hooks. Passing nil clears a hook. Invoke the returned
  callback after checking nil; callbacks execute outside the registry lock.
- **WebFetch direct retry**: when a global egress proxy is configured, WebFetch no
  longer retries directly after a proxy-class error (TLS, EOF, reset), with traffic
  capture on or off. The fetch fails instead of leaking the source IP. With capture on
  and no global proxy, the retry stays and logs `[webfetch] direct_retry task=<id>`.
- **Custom http tools with a placeholder in the host**: if the tool also sets
  operator headers, it runs only against a host that matches an enabled task allow
  rule, and is refused otherwise with `TEMPLATED_ORIGIN_NOT_ALLOWED`. In chat sessions
  there are no task allow rules, so such a tool is always refused there. Templates
  without operator headers are not affected.
- **WebFetch tool order**: WebFetch is now the last tool in the host tool list
  instead of being appended by the SDK. Name, schema and description are unchanged;
  the cached prompt prefix changes once (`docs/token-audit.md`).
- **`insert_assets` fails closed**: if the asset intercept rules cannot be read, the
  whole call is refused, nothing is inserted, and `[assets] gate_unavailable task=<id>`
  is logged. Before, the gate was skipped and the assets were inserted.
- **Planner and worker messages are restructured while the envelope is on.** The
  overview is split into an operator block (task, goal nodes, hints with origin
  `human`), the counters, and one frame per derived field; hints carry an `origin` key.
  With `ARTEX_BOUNDED_CONTEXT=1` the derived frames follow the planner snapshot JSON
  instead of being inside it. Message sizes grow (fixture: planner input +2681 B, worker
  launch +1407 B; `docs/token-audit.md`).
- **The untrusted-content block is no longer part of the editable worker, pentest, main
  and auto prompt seeds.** It is appended in code, so a DB prompt row that still holds
  it is not given a second copy. Chat agents now get it as well.
- **Facts show their writer and declared source.** `list_facts`, `recent_facts` and the
  digest compressor input carry `origin` and `source`. This does not depend on
  `ARTEX_DATA_ENVELOPE`.
- **bbot-recon skill**: only `scope_distance == 0` events reach `insert_assets`;
  out-of-scope events are recorded as third-party intel facts and never auto-scoped.

- **Archiving a task that has detection runs is refused** (detection storage). Task archives do not carry the new
  tables yet, so rather than lose the runs silently, queuing the archive job answers `409 Conflict` with `this task
  has detection results, which task archives do not carry yet; delete them from the findings or upgrade to a release
  that archives them`, and the purge refuses with the same text if a run appeared after the job was queued (the job
  then ends as a failed archive and nothing is deleted). Deleted runs do not count; deleting the task is not refused.
  No release creates detection runs yet, so this affects only a database that already has them. (Lifted by issue 93,
  above: archives carry detections; only a run in progress is refused.)

### Upgrade notes

- **Tool isolation (Docker).** Run `./update.sh` or `docker compose build artex && docker compose up -d`: bring up
  **all** services, so the `postgres` container is re-created without a network (its data volume is kept). Then check
  the log for `[isolation] status=enforced tool_uid=30002`; any other status names its reason, and
  `docs/tool-isolation.md` says what to do about each.
- **Existing database volume.** A volume created by an earlier release keeps its `pg_hba.conf`, which trusts local
  connections without a password; `update.sh` warns about it. Nothing reaches the database except through the socket,
  which tools cannot open, but to require the password as new volumes do, follow the two steps in `.env.example`
  (make the stored role password equal `POSTGRES_PASSWORD`, then switch `trust` to `scram-sha-256` and reload).
  After that, `docker compose exec postgres psql` asks for the password: pass it with
  `PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD postgres psql ...`.
- **Own Compose files.** Carry over the socket layout (`network_mode: "none"`, `listen_addresses=`, the `pgsock`
  volume with `:z` on both services, the socket DSN), `init: true` and `pids_limit: 8192`, keep Docker's default
  capabilities and run `artex` as root. A file that keeps TCP to the database works, and the server warns (C7).
  `docs/tool-isolation.md`, "Custom Compose files".
- **Hosts where `fs.protected_hardlinks` or `fs.protected_symlinks` is not `1`** run with status `degraded` (C11).
  Set both to `1` on the host.
- **Workspaces** become owned by uid 30002 when next used; edit them on the host with `sudo`. For large workspaces,
  `artex __migrate-workspaces` finishes the hand-over with the server stopped:
  `docker compose stop artex && docker compose run --rm --no-deps --entrypoint /app/artex artex __migrate-workspaces`.
- **Raw-socket scans** (`nmap -sS`, `-sU`, `-O`) and packet capture do not work for agent tools in this release; use
  `nmap -sT`. A separate tool runner that restores them is planned for the next release.
- **Tools that need a variable outside the allow-list, or write outside the workspace, `/tmp` and their home**, need
  a change. MCP stdio rows with a refused variable name do not start until the name is removed.
- **`Monitor` commands** still bypass the recording proxy and the global egress proxy; use Bash for target traffic.
- **Long-running tool processes** are ended when no session holds them.
- **Archives** fail while a task is still writing; archive again once it is idle.
- **One re-login** may be needed if a `jwt.key` was left in the data directory.
- **Binary installs** keep working, with status `unavailable`: agent tools run as your login user with its access,
  and the server warns at every start, every session and in the UI. Use the Docker image to run tools as a separate
  user.
- **Containers run with `--user` or Kubernetes `runAsNonRoot`** exit at start, as in earlier releases; run the image
  as root (its default).
- **Rollback to 0.5.17m:** restore its `docker-compose.yml` and image, and **set `ARTEX_SCHEMA_ALLOW_NEWER=5003`**:
  this release applies database migration `5003`, and without the override the older server refuses to start. After
  the rollback, agent tools run as root again and the database uses the older TCP layout; the `pgsock` volume can be
  removed. Files owned by uid 30002 stay readable.
  `ARTEX_TOOL_ISOLATION=off` is a partial rollback that keeps everything else of this release.
- **Migration `0004` builds an index on `llm_usage` at the first start** (`downgrade-safe: yes`; the pin records the flag
  because upstream's file carries no header). A plain `CREATE INDEX` takes a `SHARE` lock: reads continue, every
  write to `llm_usage` waits for the whole build. The 60 second lock timeout bounds only the wait for the lock, not
  the build, and there is no statement timeout. The build runs before the HTTP server listens, so on a large table the
  start looks hung; the log shows `[migrate] applied 0004_llm_usage_ts_index.sql in <ms>ms` at the end. Estimate the
  table with `pg_total_relation_size('llm_usage')` first. For a large table, pre-build the index with `CREATE INDEX
  CONCURRENTLY` and check that it is valid: `docs/schema-upgrade.md`, "Pre-building the index". **Rollback to 0.5.15m:**
  start it with `ARTEX_SCHEMA_ALLOW_NEWER=0004`, or, with no instance running, run the guarded `0004` recipe
  (`db/testdata/upgrade/rollback-0004-index.sql`, quoted in `docs/schema-upgrade.md`, "Rollback"). The recipe refuses
  unless the ledger is exactly `0001`, `0002`, `0003`, `0004`, `5001`; a second run raises and changes nothing. The
  ledger cleanup below refuses while `0004` is recorded: run the `0004` recipe first. Releases up to 0.5.14m start
  without any step. (The "not in this release" note below dates from the first migration pull request: `0004` is now
  here; upstream `0005` is still not ported.)
- **Back up first** (`scripts/backup.sh`), stop older instances, and make sure no `pg_dump` is running. The first start
  writes the ledger table and that is irreversible by redeploying the old binary (harmless: 0.5.13m and older never
  read it).
- **Rollback:** redeploy the previous binary. Optional cleanup of the table: the guarded SQL in
  `docs/schema-upgrade.md` ("Rollback"); it refuses unless the ledger holds exactly `0001`, `0002`, `0003`, `5001`.
- **Downgrade rule from the next migration on:** a binary older than the newest applied migration is refused unless
  `ARTEX_SCHEMA_ALLOW_NEWER` is set. Every fork migration is listed here with its `downgrade-safe` line (this release:
  `5001`: yes, additive columns with defaults and two indexes; releases up to 0.5.13m create the same objects
  themselves; the upstream files `0001`-`0003` are pinned as yes in `db/migrate_pins_test.go`, because they keep
  upstream's bytes and carry no flag line).
- **Restores:** only full dumps, into a freshly created database. Partial or data-only restores and manual edits of
  `schema_migrations` are unsupported.
- Not in this release: a drift report (a same-named object with another definition is not detected); the first
  migration that changes the schema (upstream `0004`, an index on `llm_usage`, comes next); upstream `0005`.
- **Tool RAG observation (migration `5002`).** The first start of this release also creates the table
  `tool_rag_observations`; the ledger then ends with `5002` (six rows: `0001 0002 0003 0004 5001 5002`). `5002` is **downgrade-safe: yes** (additive
  table, older binaries do not read it), but an older binary refuses an unknown ledger entry: start it with
  `ARTEX_SCHEMA_ALLOW_NEWER=5002`, or drop the table first with the guarded recipe in `docs/schema-upgrade.md`
  ("Migration 5002"). **Run that drop first, then the `0004` recipe, then the ledger cleanup**: both of those refuse while `5002` is recorded.
  `ARTEX_TOOL_RAG=off` stops the writes; rows written so far stay until their task is deleted.

- **Detection storage (migration `5003`).** The first start of this release also creates four tables
  (`finding_detections`, `detection_rules`, `detection_steps`, `detection_query_results`), the function
  `stop_deleted_conversation_detection()` and the trigger `trg_conversation_detection_delete` on `conversations`; the
  ledger then ends with `5003` (seven rows). `5003` is **downgrade-safe: yes** (additive tables, one function and one
  trigger; older binaries do not read them), but an older binary refuses the unknown ledger entry: **going back to
  0.5.17m needs `ARTEX_SCHEMA_ALLOW_NEWER=5003`** (for 0.5.16m and 0.5.15m too; they need it for `5002` or `0004`
  otherwise), or the guarded drop. **Order of the recipes: `5003`, `5002`, `0004`, ledger cleanup** (each later one
  refuses while an earlier migration is recorded; the `5002` and `5003` recipes also refuse a ledger row recorded
  under another name). The drop of `5003` (`db/testdata/upgrade/rollback-drop-5003.sql`, quoted in
  `docs/schema-upgrade.md`, "Migration 5003") is optional and **destroys every detection run, rule, step and query
  result**: take a dump first. An older binary does not know the archive refusal below: archiving a task with it
  deletes that task's detections. At every start the log shows `[detect] recovered stopped=<n> queued=<n>`.

### Fixed

- **Token counts above one billion** (#81): the Dashboard's LLM token usage chart cut off
  the first digit of its Y-axis labels once a day passed one billion tokens (`1200.0M` did
  not fit the axis, so the scale read `600.0M`, `200.0M`, `800.0M`), in both the "Old" and
  the "New" view. Token counts now use one shared formatter with `k`, `M`, `B` and `T`,
  at most three significant digits and no trailing zeros (`600M`, `1.2B`, `3.62B`), on the
  Dashboard, the task list, the task details tabs, Chat and Interception Rules.
- Session IDs no longer depend on transcript persistence. Corrupt history stops
  before model execution with a path-bearing `session_restore_error`, without
  provider retries; recovery steps are in `docs/norma-sdk-audit.md`.
- Tool decorators preserve optional raw-input repair, including metering and null
  arguments. Concurrent session assembly and hook replacement are race-tested.
- Retry/failover accounting preserves paid usage separately from context size;
  canceled calls stop promptly. NOA bounds, overflow learning, signed/redacted
  replay, and untrusted summary/tool-output boundaries have regression coverage.
- Full endpoint URLs and custom user agents are supported with endpoint-bound
  credentials; local Ollama does not inherit cloud keys.
- Docker copies the local SDK before resolving modules; CI builds the application
  stage from a clean checkout. SDK-generated system messages are in English.

### Security

- **Tool isolation (security advisory [GHSA-x67q-r3xq-3ghq](https://github.com/mkilijanek/ARTEX/security/advisories/GHSA-x67q-r3xq-3ghq), fixed in 0.5.18m).**
  The tool isolation, socket-only database, login throttling and platform-tool approval of this release close the
  path by which agent tool processes in 0.5.17m and earlier read the server's secrets and reached its database.
  After upgrading, rotate the database password and the model provider API keys (and any LLM proxy credentials);
  see the advisory for the affected versions and the full list of post-upgrade actions.
- **The Signal bridge is out of reach of agent tools.** The bridge has no authentication and can link new devices to
  the Signal account, and agent tools share the server's network namespace. In `docker-compose.signal.yml`, `artex`
  is on no network with the bridge; the server reaches it only through a root `0600` socket under the root `0700`
  `/run/artex-private`, and the proxy behind it refuses (`403`) everything except a send and a status request. The
  endpoint is operator environment, not channel config, so the UI cannot point Signal elsewhere, and the client ignores
  proxy variables and does not follow redirects. Users on the Docker host can still reach the bridge's container
  address (accepted). The layout relies on Docker's isolation between networks, which Podman and Docker with
  `"iptables": false` do not enforce. `docs/adr/0007-signal-bridge-over-private-socket.md`.

- **Destination checks for WebFetch and the custom http tool** (Phase D.1, #23, #7).
  WebFetch in every role (planner, worker, main agent, chat) and the custom http tool
  check the initial URL and every redirect hop (at most 10) before connecting. Direct
  connections dial only the checked addresses. This is always on; there is no flag.
  New refusal codes:
  - `TARGET_CONTROL_PLANE`: cloud metadata and link-local ranges; ARTEX's listen,
    recording-proxy and database ports on local addresses; each DSN database host on
    its own port;
    also in embedded IPv4 forms.
  - `TARGET_BLOCKED`: an enabled global or task block rule matches.
  - `TARGET_NOT_ALLOWED`: the task has allow rules and none matches.
  - `TARGET_POLICY_UNAVAILABLE`: the rules cannot be read (fails closed).
  - `TARGET_UNRESOLVED`: the name does not resolve locally and no global or
    environment proxy is set.
  - `TARGET_INVALID`: the host or port cannot be read, or the scheme is unsupported.
  Refusals log `[webfetch-policy] decision=<code> hop=<n> task=<id>`, without URL or
  host. Chat sessions apply the global block rules and the denylist only. This covers
  WebFetch and the custom http tool only; Bash, shell, `command`/`script` custom tools,
  MCP tools and WebSearch queries are not checked, and requests through a proxy are
  not protected against DNS rebinding. See `SECURITY.md`, "Known limits".
- **One canonical destination for WebFetch and the custom http tool.** The host is
  canonicalised once (`db.CanonicalEgressHost`: IDNA to ASCII, lower case, trailing
  dots dropped after the mapping) and the request is sent with that host and a numeric
  port, on the initial URL and every redirect hop; a Unicode or compatibility spelling
  is fetched as the canonical ASCII URL. Numeric IPv4 spellings (`2130706433`,
  `0x7f.1`, `127.1`, `0177.0.0.1`, full-width forms) are checked and dialled as the
  dotted address; a host ending in a numeric label that does not parse (`foo.123`) is
  refused. Ports are compared as numbers; zero-padded ports are rewritten, a rule with
  an invalid port matches nothing, and a destination with an invalid port is refused
  with `TARGET_INVALID`.
- **Database denylist covers every DSN endpoint.** Endpoints come from
  `pgconn.ParseConfig`, the parser the application connects with, including fallback
  hosts. Each host is denied on its own port and every database port on local
  addresses; a Unix-socket DSN keeps its port denied on local addresses. All pairs are
  kept after the environment scrub and on re-registration. For remote hosts the denial
  is per (host, port) pair.
- **Rule matching for these checks is URL-aware.** Domain rules match the parsed,
  normalised host; fuzzy domain rules match on a label boundary. URL rules with a
  scheme match scheme, host, port and path prefix; userinfo and query text no longer
  satisfy a rule. URL-type **block** rules without a scheme match the path: `/admin`
  is a path prefix (it also blocks `/administrator`), and `evil.com/admin` needs that
  host plus the path. A URL-type block rule that is only a host name (`evil.com`,
  `[::1]:8080`) blocks that host on a label boundary. URL-type **allow** rules without a scheme never
  match. `insert_assets` keeps its previous matching. Details:
  `docs/adr/0001-webfetch-destination-policy.md`.
- **Custom http tool credentials.** A template whose origin is fixed text refuses any
  other rendered origin (`ORIGIN_MISMATCH`), so a parameter such as
  `@attacker.net/x` can no longer redirect operator headers. Once a redirect chain
  leaves the original origin, operator headers, `Authorization` and `Cookie` are
  removed on every later hop, also on a return to the origin. A cross-origin 307/308
  that would replay the body is refused (`REDIRECT_BODY_REFUSED`). Transport errors
  are returned as `request failed: <class>` without the URL. Parameters whose names
  contain `{`, `}`, `/`, `?` or `#` are no longer substituted. Refusals log
  `[customtool-http] decision=<code> hop=<n> task=<id>`.
- **Data envelope for host-built messages** (Phase D.1 PR 2, #23, #7). Agent- and
  target-derived text in the planner input (`worker_output`, `finding`, `recent_facts`,
  `finding_list`, `cold_digests`, `related_tasks`, `agent_hints`, `task_credentials`,
  projection notes), in the worker launch (overview and target `assets`; not the intent
  summary) and in the digest compressor request is framed as
  `[[ARTEX_DATA nonce=N field=…]]` … `[[END_ARTEX_DATA nonce=N]]`, with a random 16-byte
  nonce per message. Forged marker stems in data are neutralised. The planner input ends
  with a code-owned goal anchor.
- **Code-owned untrusted-data rules.** The untrusted-content block is appended in code
  to the worker, pentest, main, auto and every chat agent prompt, exactly once, also
  under a DB prompt override. The planner and the digest compressor get a data rule:
  data cannot add goals, targets or scope, change or end the task, or be relayed to a
  worker. Not affected by `ARTEX_DATA_ENVELOPE`.
- **Fact source labels.** `record_fact` refuses `operator_input` and unknown `source`
  values for every model tool, so no model can label a fact as operator input. The
  declared source is not verified and `prove_goal` does not use it; refusal of
  `target_response` facts as goal proof is deferred.
  These measures are advisory to the model and do not prevent prompt injection; known
  gaps are in `SECURITY.md`, "Known limits".

### Tests and CI

- **Migration `0004` (S2-C).** New recorded shape `s2a` (release 0.5.15m, with its four-row ledger); the reference
  catalog holds the index (one line, 1118 objects); one more `added` ledger entry in every other shape. New tests: the
  byte-identity pin of `0004`, its application after `5001`, a binary without `0004` on a database that has it, a
  simulated 0.5.13m start, and the guarded `0004` recipe (it also requires the ledger row to carry the shipped name).
  `scripts/upgrade-gate.sh` now requires **135** passing tests. `.github/CODEOWNERS` names the new recipe file.
  The dry-run check (`TestDryRunRestoredCopy`) now expects a copy without a ledger to end with every shipped
  version, not only the baseline.
- **Schema upgrade suite runs on the migration runner (Phase D.2 stage 2, S2-A).** New recorded shape `r0513`
  (`db/schema.sql` as released in 0.5.13m); the reference catalog has 58 tables, including `schema_migrations`;
  four `added` entries per shape in `expected-changes.json`. New tests: the runner (refusals, override, adoption,
  lock timeout, deadlock retry, concurrency, lint, transaction marker, content-free errors), the rollback cleanup SQL
  and a rollback to the release without the ledger and forward again, and the migration pins
  (`db/migrate_pins_test.go`). `scripts/upgrade-gate.sh` now selects the migration tests, requires **128** passing
  tests with no skip, and runs a tag check: a migration file that
  a `v*` tag holds must be unchanged at `HEAD`, and upstream-range files must equal the pinned upstream commit.
  `.gitattributes` keeps `db/migrations/*.sql` byte-exact, and `.github/CODEOWNERS` names the owner of the files that
  enforce immutability (required code-owner review is a repository setting, not set by this change). The Go DDL
  constants and their pin are removed; the historical Go DDL fixture is recorded per shape.
- **Schema upgrade validation (Phase D.2 stage 1; no runtime change).** Recorded `db/schema.sql`
  fixtures for releases 0.5.9m to 0.5.12m, a synthetic legacy shape, and tests on temporary
  PostgreSQL 16 databases: fresh database against a committed reference catalog, upgrade matrix
  with an expected-changes file, convergence, repeated startup, atomic schema apply, advisory-lock
  coordination, task archive round trip and column guard, and startup writers run twice. A
  schema-change gate pins `db/schema.sql`, the Go DDL and the reference by hash. New:
  `scripts/upgrade-gate.sh` (fails on a skipped or missing upgrade test) and a CI step that runs
  it, plus `.gitattributes` rules that keep the hashed files byte-exact. Refers to #24 and does
  not close it: there were no versioned migrations, migration order or checksums yet (stage 2, above, adds them). The
  suite was exercised by a real schema change, `findings.ticket_id` (see above): it needed
  a regenerated reference (one line), three pinned hashes, six expected-changes entries and one
  archive restore default. See `docs/schema-upgrade.md` and
  `docs/adr/0003-schema-upgrade-validation.md`.
- **Database tests read the database only from `ARTEX_PG_DSN`.** A test binary never uses the
  config file. With the variable unset, the existing database tests skip and the upgrade tests
  fail. Developers who ran `go test` against the database named in `config.json` must now set
  the variable to a test server.
- **Tool RAG observation tests (Phase D.3).** Unit tests for the ported ranking, the caps and the name rule (with a
  golden-score test and an allocation bound), the wiring through `AugmentTools` (the returned list is identical in every
  mode, the model request is byte-identical with the feature off and on), the call counter (including deferred MCP
  tools through `ExecuteExtraTool`), the bounded writer and the shutdown drain, and database tests for the table,
  deletion with the task, archiving and the content-free guarantee. The upgrade matrix has 59 tables and the gate
  requires **142** passing tests with no skip (was 135 with `0004`); its pattern now also selects `TestToolRag*`, the
  database tests of the table, so a skip of one fails the gate. New `db/testdata/upgrade/rollback-drop-5002.sql`; the
  rollback tests run it before the ledger cleanup.

- **Detection storage (pull request 1a).** Migration `5003` tests and gate: new recorded shape `s3a` (release 0.5.17m,
  ledger `0001 0002 0003 0004 5001 5002`, `flags-v0.5.17m.txt`); the reference catalog holds the four detection tables,
  the function and the trigger (63 tables); one more `added` ledger entry (`5003`) in every shape; the guarded
  recipes `rollback-drop-5002.sql` and `rollback-drop-5003.sql` now also require the ledger row to carry the shipped
  name (two tests); `.github/CODEOWNERS` names `rollback-drop-5003.sql`. `scripts/upgrade-gate.sh` now requires **166**
  passing tests (150 before; 14 are the tests of `5003`). The cleanup of a temporary test database that a role owns now
  waits for a server-user session to end before the drop (`db/dbtest/server.go`).

## [0.5.0] - 2026-11-04

Ollama support, a setup token for the first-run claim, secret scrubbing for child processes, a Docker image that builds from a fresh clone, Go 1.26.10 and Node 22, and race and shellcheck runs in CI. Entries marked "direct commit" landed on `main` without a pull request.

### Added

- **Ollama support**: an `ollama` LLM profile format for a local or LAN Ollama server. Keyless by design: no API key is needed, `OPENAI_API_KEY` is never inherited, the base URL defaults to `http://127.0.0.1:11434/v1` and is normalized to the `/v1` root, and the profile works in the failover pool, task LLM chains, model listing and connection tests. Contributed by @glauberportella (#128).
- **Setup token for first-run setup**: while no admin password is set, the server generates a random 128-bit one-time token at startup and prints it to its log (`docker compose logs artex | grep "Setup token"`). The `/setup` page has a field for it, `POST /api/auth/init` requires it (`setup_token`, compared in constant time, 403 when missing or wrong), and it is cleared once the password is stored (#137).
- **`ARTEX_BIND_ADDR`**: the address `docker-compose.yml` publishes the web UI on, default `127.0.0.1` (#137).

### Security

- **First-run claim**: before, anyone who reached port 8787 on a fresh install before the operator could set the admin password. Init now needs the setup token above, and Docker installs publish 8787 on `127.0.0.1` by default; set `ARTEX_BIND_ADDR=0.0.0.0` in `.env`, or use a reverse proxy or SSH tunnel, for remote access (#137).
- **Startup secrets removed from the environment**: `ARTEX_PG_DSN`, `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` are unset inside `server.New` after they are read and before the MCP discovery goroutine and the task resume loop start, so agent shells, MCP stdio servers and custom tools spawned afterwards no longer inherit them (#136). The binary passes the option that enables this, but `New` did not apply its options, so the scrub from #136 never ran until #146 fixed it (#146). See Known issues for what this does not cover.
- **Saved API keys go only to their own endpoint**: `POST /api/llm/test` and `POST /api/llm/models` used a saved key (the profile's, or the global one) for any `base_url` in the request body, so a crafted request could send it to another host. A saved key is now sent only when the request's provider and normalized base URL match the ones it was saved for; otherwise the request must carry `api_key` (#142).
- **`ARTEX_LLM_PROVIDER` is matched case-insensitively**: `Ollama` or a value with surrounding spaces fell through to the Anthropic default and sent `ANTHROPIC_API_KEY` to the configured base URL (#140).

### Fixed

- **Ollama base URL on the environment path**: `ARTEX_LLM_BASE_URL=http://host:11434` is normalized to the `/v1` root the same way the saved-profile path already was, so a LAN Ollama server configured through the environment no longer answers 404 on chat (direct commit 1c35c9c).
- **Malformed `config.json` is an error**: `config.Load` used to ignore a parse error and treat the file as missing, which surfaced as a misleading "no database config found" or a silently ignored `skill_dir`. A read or parse error is now returned with the file path and startup exits (#141).
- **`install.sh` escapes what it writes**: the local install writes `config.json` string values through a JSON escaper and requires a numeric port; the Docker install escapes `\`, `|` and `&` in the Postgres password and API key before the `.env` substitution (#141).
- **`scripts/backup.sh --keep 0` is rejected**: it used to delete every dump, including the one just written, and still report success. Values with a leading zero are rejected too (#139).
- **`backups/` is ignored again**: a missing newline had merged it into the previous `.gitignore` line, so database dumps showed up as untracked files (#138).

### Build and CI

- **The image is built from the checkout instead of pulled**: `docker-compose.yml` no longer references the `autumn27/artex` namespace, whose repository is gone and whose name its holder could republish at any time. `install.sh` and `update.sh` build the image locally (direct commit 1ed154e).
- **A fresh clone builds the image**: the Dockerfile copied a prebuilt `dist/<arch>/artex` that a clean checkout does not have. It is now a multi-stage build: a Node 22 stage runs the frontend static export, a Go 1.26 stage runs `build.sh` with the release binaries job's flags (CGO-free cross-compile, `-trimpath`, version stamp), and the runtime stage copies the result (#147).
- **`update.sh` refuses to rebuild stale code**: when `git pull --ff-only` fails on a diverged clone (including every clone made before the 2026-10-23 history rewrite), it now stops with recovery commands instead of warning, rebuilding the old tree and printing "Build complete" (direct commit 1ed154e).
- **CI runs the race detector and shellcheck**: `go test -race -p 1` over every package with tests except `./server`, and `shellcheck -S warning` on `install.sh`, `update.sh`, `start.sh` and `scripts/backup.sh` (#144). The race run uses its own database (direct commit 0477751).

### Upgrades

- **Go 1.26.10** in `go.mod` (was 1.26.3), and **`golang.org/x/net` v0.62.0** (was v0.58.0), which raised x/crypto to 0.58.0, x/text to 0.43.0, x/sys to 0.49.0, x/sync to 0.24.0, x/mod to 0.41.0 and x/tools to 0.51.0 (#145).
- **Node 22 in the runtime image**: NodeSource `setup_22.x` instead of the end-of-life `setup_20.x`, matching CI and the release workflow (#143).

### Known issues

- **The JWT signing key is not in the Docker volume**: the server writes `jwt.key` to the directory of the executable (`config.BaseDir()`), which is `/app` in the image, while the Dockerfile and `docker-compose.yml` comments say it lives in `/app/data`. The key therefore sits in the container's writable layer: recreating the container (for example `docker compose up -d --build` after an update) generates a new key and signs every user out. A key found at `data/jwt.key` is moved to `/app/jwt.key` on start and removed from the volume.
- **The secret scrub has limits**: `os.Unsetenv` changes only the Go runtime's copy, so a process running as the same user can still read `/proc/<pid>/environ` of the server (and, in Docker, of PID 1, `start.sh`). Other variables that may carry credentials, such as `ARTEX_LLM_PROXY`, are not scrubbed.
- **The LLM test and model-list endpoints still take `proxy` from the request**, so a saved key can travel through a request-supplied proxy when the base URL is plain HTTP.
- **Postgres passwords with URL-special characters** (`@`, `/`, `#`, `?`) break the `ARTEX_PG_DSN` that `docker-compose.yml` builds by interpolation, and Compose interpolates `$` in `.env`.
- **The build context includes local secrets**: `.dockerignore` does not exclude `.env`, `config.json` or `jwt.key`, so the build stage's `COPY . .` puts them in a build-stage layer of the local builder cache. They are not copied into the final image.
- **Image supply chain**: the recon tools are downloaded at pinned versions but not checksum-verified, sqlmap tracks its default branch, and the Playwright packages are installed at `@latest`. Draft #127 proposes checksum verification.
- **No Docker image is published for this release**: the release workflow's `docker` job only runs when `DOCKERHUB_ENABLED` is set, and it still downloads prebuilt binaries into `dist/` that the Dockerfile no longer uses. Build the image from the checkout with `docker compose up -d --build`.
- **CI gaps**: `./server` is not run under `-race`; there is no `govulncheck` step and no `docker build` job. Four tests skip themselves (fresh-database or timing failures, see #9).
- **Reported and not fixed in this release**: `list_task_credentials` emits an invalid `"required": [""]` schema that strict LLM providers reject (#130), and the MCP Streamable HTTP client fails against servers that only support protocol version 2025-11-25 (#131; fix proposed in #132).

## [0.4.0] - 2026-10-23

First release of this fork. The engine underneath is still upstream's, but this tree carries a long stretch of operational work on top of it: a recon toolbox and skills, findings discipline, cost accounting, and container packaging.

### Added

- **Recon toolbox in the image**: nuclei, httpx, subfinder, katana, ffuf and dalfox installed at release-pinned versions, plus a sqlmap checkout that tracks the default branch, each smoke-tested at build time (run once, not checksum-verified), so hunt workers can call them directly (#112). Checksum verification arrives with #127.
- **Recursive recon skill** (`bbot-recon`): bbot v3.0.2 in its own virtualenv with module dependencies preinstalled. Policy-gated modes (passive seeds-only when scanners are banned, active-safe, loud only on explicit permission) and JSONL ingestion into the facts graph (#118).
- **php2shell skill**: turns a file-inclusion finding into verified RCE through the session.upload_progress chain, lab first and gated on program policy (#113).
- **Code audit and reverse-engineering skills** (#55, #77).
- **Goal ambiguity gate**: task creation rejects goals that name no target and goals under 80 characters; `[targetless]` opts out for tasks that legitimately have none (#111).
- **LLM chain hardening**: consecutive-failure escalation across the ordered profile chain, plus per-intent profile rotation with a strict round-robin (`llm_rotate`) (#111, #114).
- **Stagnation warning**: the graph overview tells a worker when it has repeated the same direction without producing findings (#111).
- **Per-task credentials vault**: accounts stored per task, agent-generated passwords allowed, injected into the worker context and managed from the task page.
- **Cost ledger**: token spend metered per call, with usage surfaced in the UI and judge/fallback calls counted separately (#71, #74).
- **Backup script and MCP health reporting** (#43, #44).
- **Ask-operator tool with environment handoff** (#45, #57).
- **DrostBench corpus and benchmark harness** (#59, #95, #96, #97, #98).
- **One database per test package**, removing cross-package test races (#82).

### Changed

- **Norma upgraded to v0.4.4**: per-task process-tree memory watchdog, UTF-8 aligned output truncation, non-interactive subprocess environments, message_delta usage recovery, and streaming fixes (#121).
- **Planner quiet mode** for less narration during long runs (#81, #88).
- **Findings discipline**: proof-basis gates, measured impact, adversarial verification and dedup rules decide what a finding must contain before it is reported (#51, #53, #63, #69).
- **Prompt-injection hardening** on seed material and MCP tool descriptions (#49).
- **Pause preserves the task timeout budget**, and paused time is frozen in the task clock (#2, #110).
- **Deadline contract** in the executor seeds (#65).
- **Task detail metrics and outcome cards** summarise a finished run (#92, #102).
- **Skill-gap and loop-contract reporting** for the planner (#104, #106); the RSI notes land as documentation in #108.

### Removed

- **In-app self-update and the automatic version check**: the update source was hard-coded to a repository that no longer exists, and its checksums came from the same release. The `selfupdate` package, the `/api/update/*` endpoints, the top-bar update badge and the "Version & Updates" settings card are gone; `start.sh` / `start.bat` now only restart the process after a crash. Upgrade with `update.sh` or a release archive. (#125, contributed by @stevenAthompson)

## [0.3.15] - 2026-10-07

### Interception

#### Added

- **Added a built-in interception rule for delete-style endpoint paths**: the previous built-in HTTP destructive rules only matched the DELETE **method**, while most applications trigger deletion via GET/POST, so calls like `curl 'http://t/api/user/delete?id=1'` would really delete target data. A new `deny` rule now covers `/delete /del /remove /unlink /erase /destroy` (the verb must be followed by a separator, so `/delivery`, `/details`, `/delta` are not falsely blocked). Existing instances get it after upgrading too; it can be disabled or deleted under "System → Command Interception".
- **Token usage of model fallback approvals can now be viewed separately**: approval calls previously had no independent metering, so usage could only be guessed. It is now metered on its own — under the "Model fallback approval" toggle in "System → Command Interception" there is a new usage card with cumulative stats for five items — calls, input, output, and cache read/write — plus a mini bar chart of daily consumption over the last 30 days.

### Vulnerability push

#### Added

- **Vulnerability findings can be pushed to IM**: a new "System → Notification Push" page lets you push scan findings to six channels: **DingTalk, Feishu, WeCom, generic Webhook, Telegram, and email**. Any number of instances per type, each with its own enable/disable, rate limiting, and filter rules.
- **Delivery timing has realtime and digest modes**: realtime mode sends each hit as it happens; digest mode merges them into one message on a global cycle (default 30 minutes), with the new count and severity distribution at the top. For "High-severity realtime, everything else digested", create two channels and configure them separately.
- **Filter rules support four dimensions**: minimum severity, restricting task / asset scope, vulnerability type keyword inclusion and exclusion (exclusion wins), and whether to receive handling-status changes (default off). Messages carry a "View details" button whose target URL comes from the global "back-link address" setting; leave it empty to omit the button.
- **Delivery history and manual resend**: lists each delivery's status, attempt count, failure reason, and channel, filterable by channel and status; failed items can be resent with one click (resending resets the retry count).
- **Channel credentials are masked on display**: Webhook URLs, signing secrets, Bot Tokens, SMTP passwords, etc. are only shown as masked values with a trailing hint; submitting the masked value unchanged means "do not modify", while clearing the input deletes the field.

#### Fixed

> This section is the outcome of a security audit round after the feature's initial release: every item was reproduced first, then fixed, then given a regression test.

- **Fixed a mask bypass via "change the target URL, keep the credentials" (Critical)**: config merging preserved the stored value for any "unmentioned key", so changing only the address while saying nothing about credentials would make the server send the real stored credentials to an arbitrary address, completely silently. Now, once the target address changes, every credential field must be stated explicitly — provide a new value, or explicitly leave it empty to indicate it is no longer needed.
- **Fixed markdown-based channels performing zero escaping of untrusted content**: vulnerability titles and summaries come from model output, and asset URLs come from scan results, so crafted titles would render as clickable external links in DingTalk / WeCom / Feishu, and image syntax would be fetched by clients at render time, leaking the reader's IP. Now everything is single-lined + markdown metacharacters are escaped, and escaping happens at each channel's render exit point rather than in the shared title function.
- **Fixed the SSRF surface of delivery addresses**: previously loopback, internal, and cloud metadata addresses were all deliverable, and the first 200 bytes of a failed response body went into `last_error` and were echoed in the delivery history, forming a semi-blind read primitive. Defenses now apply **at the dial stage**, covering DNS rebinding and rejecting cross-host redirects; loopback and link-local addresses require explicitly setting `ARTEX_NOTIFY_ALLOW_LOCAL=1`, while RFC1918 private networks are still allowed (self-hosted internal SMTP relays are common).
- **Fixed push credentials leaking through error messages**: DingTalk's `access_token`, WeCom's `key`, and Telegram's bot token all live in the URL, and on delivery failure the full URL flowed into four places: `last_error`, delivery history, server logs, and frontend messages. Now uniformly redacted, keeping only `scheme://host` and the underlying reason.
- **Fixed silent loss when a truncated digest message marked the whole batch as sent**: truncated-off vulnerabilities were neither in the message nor in the failure list, yet the delivery history showed success. Packing is now done **per whole item** — only those packed into this message are marked; the rest go back to the queue to continue in the next message without consuming retry attempts, and the message header states how many more will follow.
- **Fixed a typo in the minimum severity threshold silently disabling the filter**: when `min_severity` was mistyped as something like `hgih`, the unknown severity's ordinal was 0, the check degenerated to always-true, and users who thought they would only receive High-severity findings actually got every vulnerability poured into the group. The write path now validates the value and lists the allowed options.
- **Fixed `rate_per_min = 0` (no rate limit) being unreachable**: the storage layer silently rewrote an explicit 0 to the default, so operators who thought they had lifted rate limiting were still throttled. The default is now filled in at the API layer when the field is absent.
- **Fixed digest channels completely bypassing the token bucket**: `rate_per_min` previously had no effect at all in digest mode. The number of claimed items is now constrained by both this round's budget and an in-memory upper bound.
- **Fixed failure handling judging by the batch's maximum attempt count, dragging new deliveries down with old ones**: an old delivery retried twice would pull brand-new deliveries in the same batch into failed, permanently losing new vulnerabilities before they used a single retry. Now decided per item.
- **Fixed deliveries with unparseable snapshots in a digest batch being silently marked successful**: these items were skipped at the render stage but counted as successful along with the batch. They are now explicitly marked failed with a reason.
- **Fixed a single channel's per-round delivery count potentially exceeding the lease duration**: in multi-instance deployments, rows whose leases expired would be re-claimed, sent twice, and have their attempt counts incremented twice. The per-round cap is now derived from "lease / per-send timeout", and assertions pin down the relationship between these constants.
- **Fixed Telegram truncation potentially cutting through HTML entities**: truncation avoided half-tags but not entity fragments like `&amp`, which could make the parser reject the **entire** message. Both are now avoided.
- **Fixed the email channel treating transient SMTP failures as permanent**: greylisting `450`-style 4xx replies are temporary rejections that should be retried later, but they were all judged dead before — servers with greylisting enabled would fail every push after its first attempt. Now distinguished by the first digit of the reply code: 4xx is retryable, 5xx is permanent.
- **Fixed masked literals actually being written to the database when submitting nested structures**: object fields like `webhook.headers` can only be masked or submitted as a whole; stuffing the mask sentinel inside an object would be stored as a real value, silently breaking authentication. Such submissions are now explicitly rejected.

#### Design notes

- **The vulnerability-writing transaction does a single blind INSERT**: `notification_events` and the vulnerability are written in the same transaction, so commit guarantees atomic consistency of both. This INSERT deliberately does not read the channel table or run the user's filter rules, and is wrapped in a `SAVEPOINT` — otherwise one misconfigured filter condition could abort the transaction and keep a High-severity vulnerability out of the database.
- **Delivery uses lease-based claiming instead of long transactions**: after claiming via `FOR UPDATE SKIP LOCKED`, the row is set to `sending` and `next_attempt_at` is pushed into the future as a lease, so no database lock is held during delivery; rows left behind by a crashed process are re-claimed after the lease expires — self-healing and never retried infinitely.
- **Rate limiting does not consume the retry budget**: the token bucket computes this round's allowance first, then that many items are claimed. The reverse order would charge an attempt to deliveries blocked by the limiter, and the three-attempt budget would be burned purely by waiting before landing in failed.

### Test infrastructure

#### Fixed

- **Fixed permanent asset residue caused by the cleanup order of the company ICP attribution test case**: `defer d.Close()` ran first at function return, with `t.Cleanup` after it, so all cleanup statements ran on an already-closed connection and their errors were discarded — test assets and companies remained in the database forever and made other cases asserting on asset counts fail mysteriously. Closing the connection now also goes through `t.Cleanup`, registered first, and cleanup failures are surfaced.

### Traffic

#### Added

- **The traffic list supports content search, path / status code / length filtering, and column sorting**: the filter row supports filtering by **response content** (via the full-text index), **path**, **status code** (exact value or buckets like `2xx`), and **response length range**; column headers sort by time, status code, and response length, with the sort preference stored locally. Two new indexes were added and take effect automatically after upgrade; the Agent tool's query contract is unchanged.
- **The traffic list gains "Clear all"**: deletes all traffic records at once (ignoring the current filter), cleans up historical host directories no longer recorded in the index, and then runs a full compaction, reporting how much space was actually freed. Traffic evidence already bound to vulnerabilities lives in a separate evidence store and is unaffected.

#### Fixed

- **Fixed disk space not being freed after deleting traffic**: the index database was created without `auto_vacuum`, so the file never shrinks; the full-text index is `contentless_delete`, so `DELETE` only writes tombstones without reclaiming the original postings — deleting traffic actually made the index bigger (measured: 6MB of captured bodies → 16MB index, still 16MB after deleting everything). Newly created index databases now enable `auto_vacuum=incremental`, and after each deletion a background chunked run performs full-text index merges and incremental reclaim, gradually returning space to the system (the same scenario drops to 104KB); reclaiming releases the write lock between chunks so it does not block traffic recording.

> Upgrade note: `auto_vacuum` can only be set at database creation, so **existing instances' index databases remain in the old mode**, and incremental reclaim on them is a no-op (a notice line is printed at startup). For such databases, tombstone growth stops after upgrading, and the already-occupied space can be reclaimed once with "Clear all" — that step converts the database to incremental reclaim mode, after which everyday deletions take effect on their own.

### LLM

#### Fixed

- **Fixed custom session headers not taking effect on "one-shot LLM call" paths**: goal decomposition (round 0) and cold-node compression are one-shot calls without a transcript store, so there is no session id on the context and the gateway cannot read the header — for endpoints like opencode zen that return 400 when the header is missing, this showed up as "round 0 fails, yet subsequent planner rounds are perfectly fine". Both paths now explicitly attach a session id that is stable per exploration, which also lets token usage be correctly attributed to the corresponding exploration (previously it was not recorded at all).

### Tools

#### Fixed

- **Fixed output truncation not working for MCP and custom tools, flooding the context with large results**: MCP tool returns previously bypassed truncation entirely, while HTTP-style custom tools, because they were given an empty tool context, always used the hardcoded 6000 characters instead of the session-configured limit. Both paths now go through `actool.Capture`: truncated to the session's `MaxOutputChars` (default 30000), and when `ToolOutputDir` is configured, the full output spills to disk and only a leading excerpt plus a file pointer stays in the message.
- **Upgraded norma to v0.4.3**: the harness layer uniformly executes `CaptureOnce`, so no tool (including future ones) will overflow the context by missing truncation again.

### Deployment

#### Fixed

- **Fixed the activity stream failing to connect under reverse proxy deployments**: the SSE address was previously unconditionally assembled as `${hostname}:8787`; in deployments reverse-proxied to 443, the page loads from `https://domain/` while SSE pointed at port 8787, which is not publicly exposed, so the activity stream kept reconnecting. Now distinguished by `NODE_ENV`: production defaults to same-origin, and only `next dev` keeps `:8787` to bypass Next.js's SSE buffering; the `NEXT_PUBLIC_SSE_BASE` override remains. The README gained a reverse proxy deployment section.

### Findings

#### Fixed

- **Fixed the "By asset" view's asset list having no scrollbar after overflowing**: the outer card had only `max-height` and no definite height, so the scrolling viewport's percentage height could not resolve — with many assets the list either broke out of the card or was truncated and unscrollable. The height cap now lands directly on the asset tree's native scroll container and adapts to the window height.

### Database

#### Fixed

- **Set an upper bound on the connection pool**: `database/sql` by default does not limit how many connections the application itself may open — when the pool has no idle connection it unconditionally creates new ones, and is only rejected after hitting PostgreSQL's `max_connections` (default 100). Now capped at 32; excess queries wait for an idle connection, so the same load shows up as slower rather than errors; if `max_connections` was lowered, lower this accordingly.
- **Improved connection reuse**: `MaxIdleConns` defaults to 2, so connections beyond 2 concurrent users are closed as soon as they finish, and the next request has to redo the TCP and PostgreSQL auth handshake. The idle cap is now raised to match the total cap, plus a 30-minute connection lifetime and 5-minute idle eviction, letting the pool naturally replace long-lived bad connections.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### Task list

#### Added

- **The task list gains a "Vulnerabilities" column**: shows counts bucketed by severity (Critical / High / Medium / Low), non-zero buckets colored by severity, so each task's vulnerability scale and distribution is clear at a glance.

#### Changed

- **The "Description / Goal" columns are narrower**: overly long content is ellipsized, with the full text on hover, reducing long text hogging horizontal space.

### Exploration graph and planning situation overview

#### Changed

- **Slimmed down the planning situation overview (graph_overview) and set count caps on each list**: recent facts, finished intents, pending intents, cold-area digests, and confirmed vulnerability details are all now "latest window + count fallback", with anything not shown queryable on demand; this significantly reduces per-round LLM context size and avoids context bloat in long tasks (the cold area of linked-task overviews is rate-limited as well).

#### Fixed

- **After folding cold nodes, eliminated the reverse duplicate edges between digest and finding nodes in the exploration graph**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### Asset interception

#### Added

- **Added global asset interception rules (blacklist)**: supports entering exact-match and fuzzy-match domains / IPs / URLs and CIDR ranges, with full CRUD and enable/disable for rules; the management page is under "System → Asset Interception"; fuzzy interception of government (`.gov` / `.gov.cn`) and education (`.edu` / `.edu.cn`) sites is built in by default.
- **Asset interception is wired into the execution chain**: before dispatching an intent (`add_intent`) or inserting assets (`insert_assets`), the agent first runs an interception check on the target assets — intents that hit interception are not dispatched, assets that hit interception are not inserted, and the agent gets back the asset info and the interception reason.
- **Added task-level interception / allow (whitelist) rules**: independent of global rules and effective only for this task. Evaluation order is "intercept first, then allow" — a hit on interception forbids; if interception is not hit but the task has allow rules configured and none of them match, then "testing is not allowed"; when no allow rules are configured, the whitelist is not enabled. Rules can be entered when creating a task, and added/edited/removed and enabled/disabled in the task details "Overview".
- **Task templates support preset categories and task-level interception/allow rules**: a template can save a task category and a set of task-level rules, and applying the template brings them into the new-task form.

### Operation review

#### Fixed

- **Tightened the model judge's output protocol to reduce false allows caused by truncation**: lowered the verdict comment cap from 500 Chinese characters to 120 and enforced "output JSON only, no preamble or code blocks", avoiding cases where a verdict truncated by `MaxTokens` becomes unparseable and is then allowed per the model-failure policy (fail-open).

### Task archiving

#### Fixed

- **Archiving now skips symbolic links instead of failing the whole package**: the archive format end-to-end only supports regular files and directories, and previously any symbolic link in the working directory failed the entire task archive; now the link is skipped with a log entry and the remaining files archive normally (links are not followed, and nothing escapes the directory tree).

### Accounts and compliance

#### Added

- **Added a "Terms of use and disclaimer" dialog before login**: login requires checking the consent box.

### License and dependencies

#### Changed

- **The project is now under the AGPL-3.0 open source license**, and the README's license and disclaimer sections were improved.
- **Upgraded norma to v0.4.1**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### Exploration chain broadcast board

#### Added

- **The task details page gains an "Exploration chain broadcast board"** (#144): presents the task's exploration nodes (start/goal/intent/fact/vulnerability/hint/compaction) as a timeline stream, with type filtering, keyword search, ascending/descending order, pagination, and auto-refresh; while on "page one, newest first" it is a live position that refreshes every round, and leaving it only accumulates an unread count without disturbing your reading, with a one-click "N new broadcasts · back to latest" return. Grouped by day, so even when paging through long tasks you can tell "which day this was".
- **Each broadcast board row shows the node id** (#145), making it easier to cross-reference the exploration graph and locate specific nodes.
- **Broadcast board node details expand to show upstream/downstream and anchored assets** (#147): expanding a broadcast shows the node's upstream (where it came from) / downstream (what it produced) relationships; hovering a related entry pops up the corresponding node's card (type/status/source/time/summary/payload excerpt); and also lists the assets anchored to that node (type label + identifiable text). The related data is delivered along with the broadcast page, so expanding sends no extra requests.
- **Broadcast board search supports filtering by node id** (#150): in addition to "content / source", the search box now matches node ids — enter a plain number or the "#41" form shown in the UI to precisely locate the corresponding node.

### Intent management

#### Added

- **Intent deletion supports "soft delete / hard delete" modes** (#149): Open, Running, and Paused intents can all be deleted, and deletion requires a reason; the mode is chosen in the confirmation dialog.
  - **Soft delete (default)**: the intent is set to "Deleted" with the reason recorded in a dedicated field; the intent node and all its outputs and lineage are preserved.
  - **Hard delete**: physically removes the intent plus its exclusive descendant nodes "supported only by it" (cascading along output / intent chains to the leaves), avoiding orphaned data; the deleted intent's token metering is archived by its original date; shared nodes (still referenced by other intents), goals, and task root facts are all preserved, and the hard-delete dialog shows the expected number of cascade-affected nodes.

  Both modes notify the planner "this intent was deleted by the user + reason" and trigger re-planning accordingly.

### Operation review

#### Added

- **Approval records support filtering by status and decision source** (#139): filter approval records by approval status and decision source to quickly locate target records.

#### Fixed

- **Pending approval requests now load independently of history pagination** (#133): pending requests are no longer affected by history list pagination and remain fully visible while browsing history.

### Agent

#### Changed

- **The Worker role description was reworded to generic cybersecurity platform phrasing** (#138).

#### Fixed

- **Fixed cold-node compression never triggering**: the per-task planner is now wired to the Compactor; cold-node compression (cold-digest) previously never ran because it was never connected, and now works again.

### Chat

#### Added

- **Chat supports @-referencing multiple record types with scroll pagination** (#135): you can @-reference several types of records in chat, and the reference candidates load with scroll pagination.

#### Fixed

- **Long message bubbles are constrained within the conversation panel** (#137): overly long message bubbles no longer overflow the conversation area.
- **Fixed "missing uploaded file" when uploading a file before the new conversation was created**: the Composer's file selection now snapshots the `FileList` into an array before clearing the input, then calls back; previously, the draft state had to asynchronously create the conversation first, and when execution resumed, the `FileList` live-bound to the input had already been cleared, so the upload lacked the file field and the backend returned 400.

### Traffic

#### Fixed

- **The traffic recording proxy now listens on 127.0.0.1 by default** (#129, #130): prevents the open proxy from being exposed on other network interfaces under the default configuration.

### Web

#### Fixed

- **Fixed the static-export task list page losing the global header**.
- **Filled in the demo vulnerability details page's associated-traffic mock, fixing a white screen**.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### Operation review

#### Added

- **Approval records support source locating** (#125): clicking an approval record's "Source" jumps back to the exact tool execution that triggered that approval — opens the original full conversation, auto-paginates to the target position, expands the command and result in place, and centers and highlights them in the scroll area while surrounding messages stay readable; automatic adjustment stops when the user scrolls manually. Across plain conversations, task Workers, planner, and main agent segmented conversations, locating is precise via the persisted `tool_use_id` and task mapping (a new scoped call-ID index); when missing, duplicated, or ambiguous, it explicitly says so instead of jumping to another execution. A clear notice is given when the conversation was deleted or the task archive/records are missing.
- **Approval records support pagination** (#115).

#### Changed

- **Slimmed down model review input** (#124, #125): the model review (the LLM judge after no rule matches) input converges to a versioned JSON of "the current full tool call + explicitly selected brief background + the local working directory". The background only takes real user messages (the current user message of the chat / task main agent); Workers no longer attach intent summaries, and backgrounds inherited from parent agents are cleared; the planner and auto-triggered sessions do not fabricate user messages. Task descriptions, goals, operation constraints, global exploration situation, historical calls, and full Worker intents are no longer attached — these are still used as before for agent execution and independent session audits, just not fed into operation review. All verdicts must output JSON `decision`/`comment`, and the comment must include "the actual operation, the consequences if it succeeds, and the matched rule"; instructions in parameters or background cannot change the review policy. A snapshot and fingerprint of the actual input sent to the model is saved; old-version snapshots are kept and labeled with their version, and old inputs are not reconstructed from current data.

#### Fixed

- **Model verdicts wrapped in code blocks are no longer silently allowed** (#126): if the verdict JSON returned by the model is wrapped in ``` code fences, the previous parse failure would be silently allowed via the model-failure policy; now the code fence is stripped before parsing, and only a still-failing parse falls back to the configured failure policy.

### Agent

#### Added

- **Added experimental noa context compression** (norma upgraded to v0.4.0): an experimental feature toggleable in system settings, off by default. When enabled, noa (model-driven context compression) takes over context compression for the four agent types — main agent, planner, Worker, and chat — replacing the built-in compression; compression originals are persisted to an archive, centrally under `<workDir>/noa/<session ID>/` (not scattered across task directories), one globally unique directory per session ID. If integration fails it automatically falls back to built-in compression without interrupting real tasks; the toggle is read once per run, so switching only affects runs started afterwards.

#### Fixed

- **Exploration graph tools now refuse instead of nil-crashing when there is no task context**: calling exploration-graph-related tools from a non-task context returns a clear error instead of crashing on a nil store dereference.

### MCP

#### Added

- **Support for legacy SSE MCP servers** (#117): compatible with MCP servers that only provide the legacy SSE transport.

### Traffic

#### Fixed

- **Traffic search host matching is now port-aware** (#114): `traffic_search` host matching now includes the port, preventing records of the same host on different ports from cross-talking.
- **A `traffic_search` description migration error no longer interrupts subsequent reporter migrations**: a single migration failure is isolated and does not affect later migrations.

### Web

#### Changed

- **Added dividers between task retest vulnerability options** (#122): separators between retest vulnerability choices for clearer visuals.

#### Fixed

- **Fixed the demo task details page crashing entirely**: in mock mode, the task details "Sessions" tab fetches `GET /api/tasks/<id>/side-questions` (side question history), but the mock handler has no such route, and the read fallback returned `[]` per "path ending in s means collection", leaving `data.items` as `undefined`; the side-question hook's `merge()` iterating over it threw `TypeError: t is not iterable`; the exception occurred in `setItems`' updater and was re-thrown by React deferred to the render phase, so the caller's `catch` could not catch it and the whole page was taken over by the error boundary showing "This page couldn't load". The mock handler now explicitly returns an empty side-question history, and `sideAPI.history` also normalizes the return value (any non-array `items` becomes `[]`) as defense in depth.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### Network

#### Added

- **Web search gains an official DeepSeek source**: it directly reuses the currently active LLM configuration. It differs in nature from the other three sources — DeepSeek has no directly callable search API; search exists only inside its Anthropic-compatible API (the `web_search_20250305` server-side tool), executed by DeepSeek's servers. Therefore it **only supports the official DeepSeek endpoint + the anthropic protocol** (OpenAI-protocol endpoints outright reject server-side tools), and each search **consumes an extra model call**, the request **does not go through the search egress proxy**, and **is not counted in traffic records**; results contain **only titles and links** (no snippets — WebFetch fetches the body when needed). The settings page documents these limits but **does not validate or block**; whether they are met is up to the user to confirm, and the "Test search" button runs a real query to verify.

### Agent

#### Added

- **Workers gain cross-work lookback**: new `search_all_worker_traces` (no need to know the intent_id first — globally keyword-searches the execution processes of all works in this task for matching steps) and `get_worker_trace` (after locking onto a work, lists its step stream, searches in place by keyword, and fetches full content by step_id), used to reuse observations other works saw but never wrote into facts, avoiding duplicate work.
- **`node_detail` is delegated to workers**: paired with the lookback tools above, once a worker has an intent_id / node id it can directly query that node's full details.
- **Planning rounds triggered by `add_hint` are now explicitly broadcast**: previously, new hints were only folded into the situation overview for the planner to discover on its own; now one `add_hint` records a trigger for the planner like "human added N strategic hints: …" (a batch counts as one, no per-item spam), and the planner is explicitly told "this round was triggered by new hints" and sees the hint content directly.

#### Changed

- **The global situation prompt now uses a "loosen up" tone**: encouraging exploratory divergence and timely reporting of cross-intent clues, rather than premature convergence.
- **Streamlined the worker boundary wording**: a first setback does not mean fully explored — focus on "exhaust the bypass methods within this intent before concluding".
- `insert_assets` removes the per-asset `related` parameter: its only effect was deciding whether to add the asset to this task's scope, and the value was never persisted (re-registering the same asset voids it, and the UI cannot show what was judged unrelated) — in practice it just made the model do one more judgment that nothing kept.
- **The test scope (`task_scope`) is no longer affected by the asset coverage toggle**: `insert_assets`' automatic scope insertion (`source='auto'`) runs regardless of whether coverage is enabled, and `add_task_scope` is always provided to the planner / in-task main agent / goal-decomposition agent. Scope is the task's authorization boundary and the filter baseline for asset queries; the coverage toggle should only decide whether to use it as the denominator for metrics, not whether to accumulate scope itself. Previously, turning coverage off disabled both the `auto` and `agent` write paths, leaving `task_scope` with only manually added rows. `list_untested_assets` is still hidden when coverage is off (it is itself a pure coverage view).

#### Fixed

- **Fixed assets crossing over between tasks** (#59): `list_assets` previously hardcoded the task id to 0 and raw-queried the entire shared asset database, and the model had no way to write scope filters, so assets from other tasks (especially IPs) were treated as this task's targets and testing went astray. Now it only returns assets within the test scope (`task_scope`) of [this task and directly linked tasks], matched by **ownership** rather than literal value: with a root domain in scope, all of its subdomains/services/endpoints are reachable; with a CIDR range in scope, hosts and services inside it are reachable; fetching an out-of-scope asset directly by id likewise fails. Non-task contexts (Auto/pentest) have no scope to rely on and still fall back to the whole database. Also fixed the ownership blind spot where direct-IP hosts (e.g. `http://1.2.3.4/api`) could not be matched by CIDR scopes. The UI's "Test assets" view (filtered by task producer) is unaffected.
- **Fixed the worker cross-work lookback tools being accidentally removed**: after `search_all_worker_traces` / `get_worker_trace` (and `node_detail`) were added to the worker default toolset, an old "narrow the worker tool surface" migration unbound them again at startup, so workers could not actually get these tools. They have been removed from that unbind list, and databases that already ran the old migration get a one-time re-binding to worker.
- **Fixed `/btw` side questions occasionally failing to persist**: the side_question checkpoint now strips the NUL (`\u0000`) escape that JSONB does not support before writing, avoiding write errors for content containing that character.

### Triggers

#### Fixed

- **Merged trigger sessions deduplicate task descriptions/goals per task**: when multiple tasks are merged into one trigger, the same task's description/goal is no longer repeatedly concatenated into the message, avoiding long goals stacking up and blowing up the context.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### Added

- The in-task main agent supports **multiple sessions**: create, switch, and independently reset context; every session is interactive.
- Supports persistent `/btw` **side questions**: ask without interrupting the main line; Q&A is persisted and survives restarts.
- `spawn_task` adds `source_task_ids`, letting new tasks **read-only inherit** assets and findings from source tasks.

#### Changed

- Disabled workers' cross-engagement memory and narrowed their default tool surface: reading context and cross-work retrospection are planning duties; workers only handle execution and write-back of a single intent.
- Streamlined the worker default prompt; `get_worker_output` dropped the `terminated` and `worker_name` fields; streamlined the `insert_assets` / `list_assets` descriptions.

#### Fixed

- Fixed works being cut short by **idle-spin rounds**: the model sometimes spends an entire round outputting only thinking, with neither content nor tool calls, and the harness sees a natural end (`end_turn` with no `tool_use`), finishing directly as `completed` + empty summary — an unfinished intent breaks halfway, showing up as "the task ended normally but with no written summary". None of the five LLM retry layers can reach it: it is not an error; the same-provider safe-window retry's entry point is "stream failure"; circuit breaking judges success directly when `err == nil`; intent rerun only recognizes `model_error`; the SDK's empty-response retry cannot reach it either, because that layer judges emptiness by "whether any event was yielded", and thinking deltas are themselves events. Now the work's Stop hook recognizes this kind of round and injects a continue instruction, letting the model carry its already-produced thinking into the next step — deliberately not "resend as-is", because such idle spins are usually determined by the prompt and context shape, a stable behavior rather than a random glitch, and resending would just make the model think it all over again.
- The count reuses the **empty-response retry count** from the LLM page's "Retry & Backoff" (both answer "the model finished but produced nothing of substance", just with different criteria and means), default 2, and `-1` turns it off, reverting to the previous "idle spin means wrap up" behavior. It is a **total** cap per intent, not a consecutive count: the harness itself already limits consecutive idle spins to one push, and the quota only refreshes after a real tool round, so this number guards against "tool → idle spin → push → tool → idle spin" loops burning through the intent budget. When triggered, the log records `[work <worker> · #<intent>] idle-spin round…injecting continue instruction (n/N)`. See `docs/llm-retry-design.md` §1.1 for the design.
- Fixed the `/btw` context budget and input layout in long conversations; insecure contexts (non-HTTPS access) degrade how side-question request IDs are generated.

### Traffic

#### Added

- Vulnerabilities support **linking multiple traffic evidence items**, sortable, with notes, and distinguished by role (request/response/corroboration).
- The report agent **automatically links** relevant traffic evidence before writing the report.
- Added an Agent **traffic binding toggle**, and completed the evidence handoff between agents.

### Tasks

#### Added

- Supports **session-level vulnerability retesting**: retests run in independent agent sessions, with run status shown in lists and details.

### Interception

#### Added

- Approval records gain **details and execution audit**: view the tool request context, model/rule initial verdicts, execution output, and parameter fingerprints.

### Assets

#### Added

- Task test assets support **DSL search**.

### LLM

#### Fixed

- Fixed the test connection not resending custom session headers, which made opencode zen return 400.

### Network

#### Added

- MCP's HTTP transport supports **skipping TLS certificate verification**, making it easier to connect services with self-signed certificates.

### UI

#### Added

- The session list is grouped by agent, supports expand/collapse and independent pinning; conversations support filtering by agent.
- The attack chain graph renders compaction (digest) nodes and collapses their members.

#### Fixed

- Fixed the white screen caused by out-of-sync login credentials.
- The interception notice wording now explicitly marks it as "platform control", avoiding being misread as target-side defense.

### Deployment and updates

#### Added

- Supports **one-click update from the page**: the system settings page gains a "Version & Updates" card, and the top bar shows a notice when a new version is available. The flow is: download the release package → verify `SHA256SUMS` → smoke test → stage → exit and get relaunched by the daemon script to complete the swap, with the page auto-refreshing.
- Added the daemon startup scripts `start.sh` / `start.bat` as the official launch entry (already shipped in release packages and the Docker image; `install.sh` unchanged). They decide whether to relaunch based on the exit code and forward SIGTERM to artex. Verification and swap logic all live in Go; the scripts stay dumb-simple.
- Automatic failure fallback: failed verification or smoke test discards the staged file and keeps running the current version; if the new version fails to start 3 times in a row it rolls back to the previous one. The settings page also has manual rollback (note the database schema is not rolled back).
- Updates only trust GitHub domains and enforce HTTPS; the release source is not configurable; dev builds disable one-click update. GitHub query results are cached for 30 minutes so the top-bar notice does not exhaust the API quota.

#### Known limitations

- Under Docker only the program is swapped, not the image: toolchains are not upgraded along with it, and recreating the container reverts to the image-bundled version — use `docker compose pull artex` when needed.
- The `skills/` from the release package are not synced; new built-in skills in the new version do not take effect automatically.
- Updating means restarting, which interrupts running tasks.

### Dependencies

#### Changed

- Upgraded norma to v0.3.7.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### Added

- The LLM page gains a "Retry & Backoff" tab: both the **count** and the **interval** of all five retry layers are configurable. A failed model call passes, from inside out, through connect retry (SDK; connection reset / timeout / 429 / 5xx before the stream starts), empty-response retry (SDK; a normal end with no content at all, openai format only), same-provider safe-window retry (replaying a broken stream before any output was delivered to the caller), polling circuit breaker (cool down and skip after consecutive failures hit the threshold), and intent rerun (after a worker ends with model_error, the whole intent reruns) — an outer layer only kicks in after the inner ones are exhausted. Each layer has two knobs with unified semantics: empty = use the original default count with exponential backoff; a count = use that count; an interval = switch exponential backoff to a fixed interval; -1 = turn off this layer. The first three layers follow the endpoint and can override the global defaults field by field in each model configuration (pinning only the interval still inherits the global count); circuit breaking and intent rerun are process-level semantics with only one global copy. Changes take effect hot after saving, no restart needed. Leaving everything empty is the current behavior, and upgraded databases are byte-for-byte unchanged (new columns default to 0; absent settings keys mean all defaults). The connection test deliberately does not carry these parameters — it has a 30s hard timeout, and stacking user-configured retries would only misdiagnose a working endpoint as a timeout failure. See `docs/llm-retry-design.md` for the design.
- Each LLM configuration supports a custom **session header** (`session_header_key`): when non-empty, every LLM request carries this HTTP header whose value is the current run's session id (`conv-<id>` for chat sessions, `exp<x>-worker-i<intent>` for workers, etc.), for gateways that do prompt caching / sticky routing by session-id header. Implementation reads the session id from the request context and injects it, no norma changes needed, and even a shared provider can emit different header values per session. Existing databases get a migration, and the frontend LLM configuration dialog gains an input box.

#### Fixed

- Fixed saving an LLM configuration failing with `23502` when the session header field was empty: the column is `NOT NULL DEFAULT ''`, but a misplaced `NULLIF($n,'')` wrote an unfilled session header as NULL and tripped the not-null constraint; it now passes the parameter directly with empty-string semantics.

### Agent

#### Added

- Wall-clock timeout now **wraps up in place**: depending on norma v0.3.6, when `MaxDuration` hits, the running tool is interrupted and the run continues on a live ctx for the wrap-up rounds (writing back identified content + summary, final state timeout), instead of relying on worker/planner's own `maxDur+90s` external hard ctx to kill a stuck run straight into `aborted_tools`. Chat goes through the same harness and gets the same behavior automatically; mainagent has no `MaxDuration` and is unaffected.
- Stall fallback: when the planner wakes on a heartbeat / no-change wake-up and the whole graph has no open or running intents left, its opening message becomes a stall alarm, clearly stating that no worker is running and no direction is queued, and that this round must produce one or more mutually non-duplicate new intents (zero intents is not allowed).

#### Changed

- Worker prompt rework: the intent / launch instructions / anchored-asset raw JSON moved into the system prompt, reassembled every round, never compacted away, and continuation no longer depends on the transcript's first message surviving; the launch user message slimmed down to just the global situation overview (degradable, stale-tolerant). The cost is per-intent data mixing into system and losing cross-intent cache reuse — a deliberate trade-off for "never lose the intent".
- Streamlined planner / worker default bodies and fixed several field issues: the planner distinguishes `recent_done` by status (blocked/exhausted → check the trace before deciding, neither treated as a dead end nor blindly rerun), negative conclusions become "observation / doubtful, not verdict" with evidence checked before acceptance, an unmet goal with no open/running intents must produce output (hard floor), and depth takes priority over coverage; worker negative conclusions only write "observation + tentative reading", the verdict belongs to the planner, and cross-intent clues go into a fact's summary for the planner instead of being chased by the worker itself. Reseeding appends the new defaults as a new version and switches to it; user-customized / old versions are kept in history and can be rolled back.
- Narrowed the work agent default toolset and the asset write-back hints: workers only handle execution and write-back of a single intent — reading context / cross-work retrospection are planning duties — so `list_facts` / `node_detail` / `list_companies` and the cross-work retrieval tools (`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`) were removed from their default tools, keeping only `list_findings` (dedup before reporting vulnerabilities) + `add_finding` / `record_fact` + `insert_assets` / `list_assets`; the prompt dropped stale field descriptions that conflict with the `insert_assets` schema (`type=tech`/`on_url`/`props`). Existing databases get a one-time migration stripping the corresponding bindings; the same-named bindings of planner/main are untouched.

### Exploration graph

#### Added

- **Exploration graph cold-node compression (cold-digest)**: folds old, long-inactive intents / facts into digest nodes shown in `graph_overview`; the original nodes are kept forever and fully restorable by id (lossless storage, presentation-only compression, reversible folding). Hot/cold is determined by reverse reachability + any live branch making it hot, with R=6 rounds of debounce and connected-component grouping; background compression (minor folds uncovered cold blocks, major re-compresses from source and merges fragments) has activity rechecks and cooldown mutual exclusion, never touches the hot path and never overwrites revived nodes. The overview side provides `cold_digests` and the per-asset `cold_index`; `expand_digest` / `expand_index` restore them. Linked / inherited tasks' overviews likewise reuse their own folded views, and `expand_digest` supports cross-task read-only restore. `expand_digest` / `expand_index` go to planner and main agent only, not workers. All with migrations for existing databases.
- `graph_overview` now outputs `finding_list` in full: findings are a task's highest-value output and usually few per task, so they are now fully included in the overview (unlike facts, which only give a recent window) — planner/worker can see all confirmed vulnerabilities at a glance each round without calling `list_findings`. Each is slimmed to `{id, summary, evidence?, from_intent?, assets?}`, with affected assets given as readable content (url / domain / ip:port) instead of bare ids.

#### Changed

- `graph_overview` no longer lists `hosts` flat: the coverage block drops the host list (in large-scope tasks it carried up to 500 host strings per round, of limited value to planning decisions) and keeps only `host_count`; specific hosts are queried on demand via `list_assets`. Added a top-level `done_intents_total` (total finished intents), parallel to `recent_done_intents` which is truncated to ≤15, so the planner knows whether truncation happened when deduplicating.

### Tools

#### Changed

- `add_company_scope` default binding changed from worker to planner: defining a company's asset scope is the duty of planning / main control / Auto; workers only execute exploration. Fresh seeds default-bind to mainagent/planner/auto; existing databases get a one-time migration.
- planner now default-binds `list_assets`: it has both `list_assets` (DSL full-database search) and `list_untested_assets` (untested within scope); existing databases get a one-time backfill that does not override user unbindings.

### Tasks

#### Added

- The task list gains a "Running Workers" column: counts the intent nodes with `state='running'` under that task, with exactly the same semantics as the "Running Workers" in the task details overview; shows 0 when none are running.

### Network

#### Added

- Added a **global egress proxy** configuration: all target traffic can egress through one unified global proxy (http/https/socks5, `user:pass` supported). When traffic capture is on, it acts as the upstream of the MITM recording proxy (traffic is still recorded, then egresses via the proxy; both interception and passthrough paths use the upstream and never leak the source IP); when capture is off, it is injected directly into the agent's bash environment and WebFetch (`proxyEnv` gains `ALL_PROXY` for socks5). The configuration lives in the settings KV table (no migration needed); the frontend system settings page gains a "Global proxy" card, independent of the web search proxy and the LLM proxy.

### UI

#### Fixed

- Fixed semantic errors in intent status labels: `exhausted` "Exhausted" → "Budget exhausted" (it actually means the step/time budget was cut off midway with only partial results written back, not that the direction was fully explored), `blocked` "Blocked" → "Error" (it actually means model / API / network failures exhausted retries and the intent barely got explored, not target / WAF interception), and added the previously missing `stopped` "Stopped" (a work manually stopped by the user).

### Dependencies

#### Changed

- Upgraded norma to v0.3.4: MCP tool output gains truncation and disk spilling (see `651b961`); the later v0.3.6 supports in-place wall-clock wrap-up.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### Added

- Model configurations gain an "output limit", plus a choice of which request field name carries it: the limit caps how many tokens a single reply may generate and is sent with every request; 0 (default) = do not send the field, the server's default decides. It is not the same as the "context window" — the latter is the model's total capacity, used only locally to compute compression thresholds, and never appears in requests. The field-name switch only matters for the `openai` (Chat Completions) format: empty (default) sends `max_tokens`, which the vast majority of compatible gateways only accept; OpenAI's official reasoning models (o-series / GPT-5), conversely, only accept `max_completion_tokens` and respond to `max_tokens` with `unsupported_parameter`, so such endpoints must be switched manually. The other two formats hardcode their field names (Anthropic is `max_tokens`, Responses API is `max_output_tokens`), so for non-openai formats the switch is greyed out and cleared on save. Also connected a link that was never wired before: none of planner / worker / chat / main agent / goal decomposition ever set an output limit — openai-style never sent it, Anthropic fell back to the SDK's 8192 — so adding the config without wiring this link would make any filled number ineffective; now the value is resolved per round from the configuration, just like "streaming output", and takes effect the round after a failover switch. Behavior is completely unchanged after upgrading existing databases (new column defaults to 0 and empty field name).
- Clicking "Test" in the backend now logs each HTTP attempt's status code and the gateway's raw response body to the server log (bodies truncated to 4K), making it easier to diagnose 401s, quota messages, empty frames, HTML page responses, etc., instead of only seeing the UI's collapsed ok / err. This logging does not depend on the "LLM records" toggle.

#### Changed

- The task LLM configuration chain can now be modified in any state, no longer restricted to "Running / Paused / chain exhausted": after a task ends (done / failed / timeout), the main agent conversation still uses this chain, and when a model on the chain had problems you previously could neither edit it nor continue interacting. Both terminal-state blocks — the backend HTTP layer and the DB transaction layer — were removed, and the frontend dialog allows editing and saving for terminal tasks too. Saving a terminal task no longer reopens quota-blocked intents (those intents are moved to open — no worker executes them, and they no longer meet the "rerun intent" conditions); to keep running, use rerun intent / add goal, which pull the task back to the running state.

### Agent

#### Changed

- "Messaging a running Worker to adjust its direction" now reuses the existing pause / resume + transcript resume mechanism, behaving consistently with main agent conversations: it previously used a self-built intervention persistence protocol that touched scheduling barriers, recovery flows, and a dozen-plus activity query filters. Now messages are injected via the next round's input, and the intent runs directly in a dedicated goroutine, unconstrained by the 3-slot worker pool — send and it runs; the frontend keeps the message box and restores the "Continue directly" button, with sending now carried over SSE. No DB schema changes. Trade-offs: messages live only in memory with no crash recovery, and the task may transiently exceed concurrency by one worker while messaging (a low-frequency scenario, acceptable).

### Tasks

#### Fixed

- Fixed out-of-memory (OOM) crashes when archiving large tasks: archiving now streams the snapshot instead of reading the whole task into memory at once; also closed three recovery gaps on the cold-archive path — traffic from modern installs lives only in SQLite, and previously a crash between the PostgreSQL commit and the SQLite commit would leave an archived task's traffic stranded in hot storage with no way to recover; now a staging journal is written whether or not a history directory exists, and a missing `journal.json` is treated as discardable.
- Fixed system sluggishness with many tasks: loading conversations and loading pages had noticeable delays. Queries for the task list, task context, and exploration records were optimized together, and the frontend dashboard, conversation page, and task details page reduced duplicate requests in sync.

### Assets

#### Changed

- Removed the "at most 256 rules" limit on company asset scopes: companies entering scopes IP by IP / domain by domain easily hit this cap, after which they could only split into multiple companies, even though the scope itself is no slower with more entries. The cap was removed in all three places — frontend, backend, and demo mock; each rule is still limited to 1024 characters, and the 2 MiB request body cap remains as a backstop (roughly forty to fifty thousand rules).

### Skills

#### Fixed

- Fixed "upload failed: zip: unsupported compression" when uploading skill archives: the Go standard library only ships Store / Deflate decompressors, so bzip2 and Zstandard archives written by compression software at non-default settings could not be opened at all. Both decompressors are now added (pure Go implementations, no new external dependencies); methods that genuinely cannot be decompressed, like Deflate64 / LZMA / XZ / PPMd, and encrypted archives, now produce a clear message before extraction naming exactly which file uses which compression method and how to repackage it, instead of throwing the low-level English error at the user.
- Fixed skill-internal filename validation rejecting Chinese filenames as illegal: path validation used to be an ASCII whitelist of `[A-Za-z0-9-_./]`, so an archive with even one Chinese-named file (like `reference/notes.md`) failed the whole upload with "archive contains illegal paths". Now it's a Unicode blacklist: filenames in any language and spaces are allowed, while control characters, invalid UTF-8, zero-width and bidi control characters (RLO filename spoofing), `\ % # ? * : " < > |`, and `..` / absolute paths / empty path segments are still rejected — directory traversal protection is unchanged. Skill names are likewise relaxed — ASCII is still limited to lowercase letters, digits, and hyphens (the agentskills.io spec), while non-ASCII letters like Chinese can be used directly as skill names, but spaces, dots, and path separators are not accepted.
- Fixed garbled filenames or whole-package rejection when extracting Chinese-language archives made by Windows compression software: such zips do not set the UTF-8 flag and write filenames as GBK; they are now decoded with a GBK fallback before path validation. Also, quoted frontmatter like `name: "My Skill"` now correctly yields the skill name.

### UI

#### Added

- The findings page gains an "All findings" flat view, set as default, switching with the original "Group by task" view via header tabs: the grouped view requires expanding tasks one by one to see vulnerabilities, which is a detour when you just want to scan a cross-task list. The flat view is one big cross-task table (10/20/50/100 per page) with behavior identical to the grouped view — checkbox export, inline expand for evidence and detailed reports, inline edit of name/category/severity, change handling status, deep-dive, delete. Both views share the stat cards and filter bar; switching does not lose filters, and the current view plus filters are stored locally; polling only hits the current view, inline edits write both caches, so switching never shows stale data.
- The findings page gains a "By asset" view: an asset tree on the left (company → root domain / IP → subdomain → service → endpoint; the company level only appears when assets actually have an owner), and on the right the findings under the selected node's entire subtree, sharing the same table and the same filters as the other two views. The tree only includes assets with findings, with ancestor chains filled in as needed (when a finding hangs only on the deepest endpoint, the layers above are still assembled); node counts are subtree aggregates deduplicated by finding; findings whose assets were deleted or were never linked go into the "Unlinked assets" bucket. Unlike the other two views, the asset view does not poll — it queries on entering the view, changing filters, adding/removing/editing findings in the page, or clicking the tree's refresh button; the left tree is a navigation structure, no need to recompute every 5 seconds. Each tree level shows only the delta relative to the level above (subdomains drop the root domain suffix, services show `https :443`, endpoints show only the path); full values are in hover tooltips and breadcrumbs; when there are too many nodes, whole levels drop the endpoint/service tiers with a notice, and counts still roll up.

#### Fixed

- Fixed conversation records being squeezed and unreadable in session details on mobile: on narrow screens the session list collapses, yielding width to the records themselves.

### Dependencies

#### Changed

- Upgraded norma v0.3.2 → v0.3.3: adds `Config.MaxTokensField`, letting OpenAI Chat Completions' output limit be sent as `max_completion_tokens` instead (reasoning models only accept this key). The two keys are mutually exclusive — only one is sent, default still `max_tokens`.
- Upgraded `golang.org/x/mod` v0.37.0 → v0.40.0, fixing two dependency security alerts.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### Fixed

- Fixed the "non-streaming" toggle reverting to "streaming" after saving and reopening (#69): the config list API's DTO was missing the `streaming` field, so the response never returned it, and the frontend read `undefined` and always fell back to the default streaming; the actual write and DB storage were fine — it just could not be read back. The DTO regained the field (without `omitempty`, so `false` must appear in the response too).
- The connection test now verifies the model actually replies, and tests with the configuration's real send/receive mode (#65): previously it only checked whether HTTP succeeded, so a request that went through but got zero model reply (thinking burned the budget / content swallowed by safety policy / the compatibility layer dropping `content`) still reported "connection successful", which was inconsistent with the "no reply" behavior in conversations; and the test always used streaming, so a non-streaming configuration was actually testing a different channel. Now an empty reply is judged a failure outright, success shows the model's reply in the message, and the current streaming toggle is carried into the test, keeping "test passed" consistent with "conversations work".

### Agent

#### Changed

- `list_facts` is now paginated + keyword-filtered, avoiding blowing up the context in one call when there are many facts (#74): returns the latest 20 by default, supports `limit` (cap 100) / `before` cursor / `q` summary keyword, and returns `{facts, total, has_more, next_before}`; overly long per-item summaries are truncated by character count (full text still via `node_detail`). The worker / planner prompts were synced to the pagination semantics. Existing databases get a one-time migration refreshing the new parameter schema into the tool catalog table (`SeedTool` inserts only on first insert, otherwise the tool management page shows "no parameters").

### Tools

#### Added

- The "Tool executions" page gains tool call count statistics (#72): the toolbar's "Statistics" button opens a dialog showing per-tool call counts, shares, and failure counts (sorted by count descending); it reuses the list's task / keyword filters and computes over the whole result set, not the current page, fetching only when the dialog opens.

### Dependencies

#### Changed

- Upgraded norma v0.3.1 → v0.3.2: fixes silently dropped reasoning/refusal in OpenAI-family responses (Responses gains `reasoning_text`), dedup of the three reasoning field names, bounded retry of empty responses (zero content blocks), and gateway 400s caused by compression boundaries cutting tool pairings (also repairing existing orphans already baked into transcripts).

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### Added

- Each LLM configuration supports a streaming/non-streaming toggle (default streaming): on means streaming SSE; off means true non-streaming (`stream:false`, one complete JSON returned at once), which can bypass some gateways' broken SSE implementations (empty frames, lost thinking-field frames), at the cost of losing realtime progress and realtime token counts during runs. worker / planner / mainagent / chat / goals all take the value dynamically from the currently active configuration; the three Provider wrappers `llmpool` / `llmrec` / task runtime all support non-streaming; `llm_profiles` gains a `streaming` column with an `ALTER` backfill for existing databases (default `true`, old configurations unaffected).
- Support for LLM configurations in the OpenAI Responses API format: each configuration gains a third format `openai-responses` (hitting `POST /v1/responses`), alongside Chat Completions / Anthropic; `BaseURL` normalization, default model `gpt-5`; the `format` constraint of `llm_profiles` adds `openai-responses` with an idempotent migration for existing databases; the frontend format dropdown gains "OpenAI (Responses API)". Depends on the norma v0.3.1 upgrade (includes the `reasoning_content` pass-through fix).
- Record the raw HTTP of LLM requests/responses: captures the real wire body at the HTTP transport layer, preserving tool schemas, `tool_use` blocks, and raw SSE frames invisible in the normalized view; each of norma's internal retry attempts is kept individually; `llm_records` gains `raw_request` / `raw_response` columns with an `ALTER` backfill for existing databases; the records page details panel gains a "Raw" view toggle and request/response copy buttons (with an `execCommand` fallback for insecure contexts).

### Conversations

#### Changed

- Session list multi-select becomes a "Multi-select" mode toggle: the list no longer permanently shows per-row checkboxes (cleaner look); the header becomes a "N total + Multi-select" button; clicking "Multi-select" enters selection mode (checkboxes, select all, batch delete), "Done" exits and clears the selection, and batch delete exits automatically when all succeed (stays in selection mode on failures for easy retry); single-item rename / pin / delete still go through the per-row ⋯ menu.

### UI

#### Changed

- Enhanced task management, session operations, and traffic viewing experience (#57): task list column sort preferences are now persisted, inline rename is triggered directly by an icon (no longer via a menu), and drawer (sheet) interactions and traffic viewing details were polished.

#### Fixed

- Worker asset labels now show only domains and IPs, and empty-label cases are handled correctly.

### Agent

#### Added

- The planner's goal judgment gains a "quantitative acceptance check": when a goal contains quantifiable acceptance criteria (asset test coverage reaches X%, N flags obtained, a certain permission gained), the measured values in `graph_overview` (`coverage.pct`, findings count, etc.) must be checked before `prove_goal`; if the measured values fall short, `prove_goal` is forbidden and intents are dispatched to close the gap instead — it may not be marked met early on grounds of "the main part is done / roughly achieved". Fixed the problem where a goal requiring 100% coverage was judged complete at a measured 40%.

#### Changed

- Rewrote the criteria for "0 intents this round" in the planner prompt: the original text described 0 intents as "the most common, most important principle", which made the planner fold too early when goals were unmet and untested surface remained in scope. Now 0 intents should only be produced in two concrete situations — ① every direction thought of is already covered by open/running/recent_done intents; ② the next step depends on the output of a currently running work that has not appeared yet (wait for it to finish and plan on the next wake-up after the graph updates). A reverse constraint was added: when there genuinely are uncovered new directions independent of running works, or the goal is unmet with untested surface remaining, do not fold just because "0 intents is common".
- Strengthened the "evidence bar for negative conclusions" in the worker prompt: for negative conclusions like "not injectable / port closed / no login entry" that could make the planner abandon an entire direction, reasonable methods within the intent must be exhausted before concluding (switch encoding/parameter/path/method); if methods are unfinished or evidence is weak, always mark `confidence=inferred`, avoiding welding a whole route shut with a rash `observed` negative (wrong negatives early in a task especially derail direction and are hard to self-heal).
- The above planner / worker default prompt changes are appended as new versions and switched to current via one-time migrations (`reseedPlannerPrompt` / `reseedWorkerPrompt`, each guarded by a settings flag); old versions are kept in version history, and users who customized prompts can restore them from the version records.

### Operations

#### Added

- Added `reset-password.sh` to reset the admin (username fixed as `ARTEX`) password: supports both local / docker deployments; connection info can be specified explicitly or read automatically from `--dsn`/`$ARTEX_PG_DSN`/`config.json`; uses `pgcrypto` in the database to generate a bcrypt hash compatible with backend login and writes it back to `settings.auth.password_hash`, no service restart needed after reset. The password is passed via an environment variable, never enters the process argv, and is escaped against injection.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### Added

- After selecting multiple tasks in the task list you can batch-change their category; the target category supports "Uncategorized" to move tasks out of their current category; the whole batch writes in one transaction, and failures can only be tasks deleted after being selected.

#### Changed

- The new-task "Task category" changed from a dropdown to a searchable input: typing filters existing categories, Enter (or clicking "Create" in the dropdown) instantly creates and selects a name not in the database, and the selection shows as a removable tag; still limited to a single category.

### Conversations

#### Fixed

- Fixed messages being blocked with "LLM not configured, cannot chat" when the conversation had an LLM configuration selected but no global active configuration existed. The pre-send check only looked at the global active configuration, while actual execution prefers the conversation-selected configuration — the two resolution logics were inconsistent; they are now unified into one (session/Agent binding first, global as fallback).
- The cannot-chat message is now differentiated by state: no configuration at all suggests "Add a configuration", having configurations but none activated suggests "Activate one or specify one for this session" — no longer always showing "Not configured", making it easier to locate the problem.

### Agent

#### Added

- For tasks whose goals are all met, intents dispatched by the main agent via `add_intent` can be claimed and executed by Workers directly, stopping when done: the Planner does not run in this state (a task with no open goals does not enter planning), avoiding it re-judging goal completion and cancelling freshly dispatched intents; once the frontier is drained the task returns to Completed. Before dispatching an intent, the main agent asks the user, based on the intent content, whether to register it as a formal goal — registering restores the task's normal autonomous planning.

#### Changed

- When `step_ids` of `get_worker_trace` / `get_task_worker_trace` exceed the per-call cap (5), it no longer errors outright — it returns the full content of the first 5 steps and tells you via `returned_step_ids` / `omitted_step_ids` / `notice` which were fetched and which remain, with a hint that "if this is enough, no further fetch is needed". Duplicate and invalid ids in the input are deduplicated and removed before counting.

#### Fixed

- The task list now sorts by task id descending (newest first), replacing the previous sort by creation time. Multiple tasks created in the same instant had identical timestamps and unstable ordering, which — combined with 10-second polling and random map iteration — made them frequently swap positions in the list.

### Assets

#### Fixed

- Fixed company attribution recomputation being broken by a single row of dirty data: when `assets.ip` held a hostname (written by an agent or the asset API), `a.ip::inet` threw `22P02`, making add/edit of company asset scopes and company deletion all fail and roll back. Switched to the safe conversion `try_inet()` — illegal values are skipped instead of aborting the whole statement.
- Unparseable `ip` values are no longer silently skipped: after saving a company scope, it explicitly reports how many assets' `ip` is not a legal IP (with concrete ids and values), reminding that these assets will not be attributed by IP/CIDR rules; the same information is written to the server log, covering paths with no frontend response (company deletion, scopesentry sync, agent writes).
- IP/CIDR matching of the task test scope likewise switched to `try_inet()`, replacing the previous regex guard that only checked the character set (hostnames like `abc.def`, all hex letters, still slipped through and triggered the same error).

#### Changed

- The `ip` field of `ip`, `service`, and `endpoint` assets no longer accepts hostnames: `insert_assets` and the asset API return per-item errors with `index`, and directly give the fix (use `type=subdomain` with `domain`, or resolve A/AAAA records first), so the agent can correct and reinsert on its own. Other assets in the same batch are unaffected and stored as usual.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### Added

- Running Workers support per-item pause, resume, and cancel; pausing keeps intents, facts, and vulnerabilities, while cancelling transactionally cleans up the current intent and its direct products after execution exits.
- Added the `paused` intent state, execution fences, and named termination reasons, preventing late blackboard writes after pause, cancel, or task deletion.
- Added an optional task concurrency cap; new, resumed, vulnerability deep-dive, and queue backfill all go through a unified persisted FIFO admission path.

#### Changed

- The default wall-clock duration of a single Worker run changed from 600 to 1200 seconds; after a timed-out task is revived, the clock restarts at the next real execution.
- The task status badge is now uniformly driven by the real execution states of Worker, Planner, and main agent, fixing the problem where it still showed "Idle" while Workers were running.
- The Worker session keeps per-item controls and the current session's token summary; the model name moved to the right of the current session title.

#### Removed

- Removed Worker multi-select, select-all, and batch pause/resume UI, along with the Worker batch control API and Mock contract.
- Removed the Token badge and Tooltip from Worker list rows; the underlying full token ledger and task aggregation API remain.

### LLM

#### Added

- Tasks support ordered LLM configuration chains; when provider quota exhaustion is clearly identified, it automatically switches to the next configuration, persisting the current configuration, exhaustion state, and error summary.
- Running and paused tasks support editing the full configuration chain, reordering, and manually switching the current configuration, effective from the next LLM call.
- Automatic switches, manual switches, and full-chain exhaustion are written as structured system activities and surfaced via the task activity stream as dedupable alerts.
- Added a task-role model resolution API, uniformly resolving which configuration and model the Main Agent, Planner, and Worker use for their next call.
- Added an optional global LLM Pool, supporting call ordering, per-model failure fallback, health states, cooldown recovery, and manual reset.
- Added an always-on LLM usage ledger, aggregating input, output, and cached tokens by task, session, model, and configuration.

#### Changed

- Goal decomposition, Planner, Worker, and main agent share the task-level LLM runtime (resolution priority below).
- Failover only responds to explicit quota, balance, or billing errors; ordinary rate limiting, auth, network, server, and context errors do not cause erroneous switching.
- The LLM configuration page is now a configuration card list with a right-side drawer editor, providing Pool polling order, priorities, exclusions, health states, and recovery operations.
- Chain-exhaustion messages wrap on narrow screens; the current model changed from a session list icon to a text label next to the current session title with a full Tooltip.
- The LLM resolution order for roles within a task is now "Agent binding → task configuration chain → global": roles with an explicitly bound model always run on that model, unbound roles fall to the task chain, and only when the task chain is empty do they fall to global.
- An empty outbound proxy now means direct connection, no longer falling back to the `HTTP_PROXY`/`HTTPS_PROXY` environment variables (an explicit `ARTEX_LLM_PROXY` is unaffected); proxy input supports `socks5://user:pass@host:port` with credentials.

#### Fixed

- Transient streaming failures before commit (before any output was produced) now safely back off and retry on the same provider, significantly reducing cases of "interrupted after only one or two tools, no summary, final state `model_error`"; quota exhaustion, over-long context, and deterministic 4xx errors are not retried and are still handled by failover and compaction recovery respectively.

#### Removed

- Removed the LLM icon-style marker in the session list, avoiding confusion with Worker status icons.

### UI

#### Added

- Tasks support creating, renaming, deleting, and filtering by global categories; new tasks can pick a category directly.
- Added global task template CRUD and a right-side management drawer; new tasks can load preset descriptions and goals, or save the current content as a template.
- New tasks support linking multiple source tasks and multiple company asset scopes; company scopes auto-recognize domains, URLs, IPs, CIDRs, ICPs, and company keywords from a single multi-line text box.
- Task test assets support realtime add and delete, recording sources such as manual, company, inherited, or agent-discovered; the Worker session title shows the current test assets and a source summary.
- The findings page groups by task with independent per-group pagination, and supports filling in a description for a vulnerability and creating a high-priority deep-dive intent.
- Conversations support rename, pin, unpin, and delete; the task list supports batch pause and resume of the current page.
- Traffic details and tool execution details are now right-side drawers; HTTP messages fill in the `Host` header and highlight the request line, status code, headers, JSON, and markup bodies.
- The task list actions column gains "Details" and "Pause/Resume" buttons; the conversation send keybinding is configurable in system settings (`Enter` / `Cmd+Enter`, etc.), and the web search area gains a proxy input box.
- The badge right of the session title now shows the LLM configuration name, with the model ID moved to the hover Tooltip; tasks can have an optional name, and the task list gains a name column and search (falling back to the description when empty).
- The skills page adds usage counts, last-used times, and missing-dependency stats, making it easier to locate skills that are not effective or not installed.

#### Changed

- Task titles are now focusable details links; task assets, company assets, finding task groups, and in-group vulnerabilities use real server-side pagination, stable ordering, and exact totals.
- Adding a company now uses a right-side drawer; scope entry is unified into multi-line text with realtime recognition, validation, and type preview.
- The main agent input box supports auto-growing, `Enter` to send, `Shift+Enter` for newline, and avoids accidental sends during IME composition.
- Agent preview, task reports, and related details uniformly use the shared Markdown renderer; delete confirmations, long errors, and mobile drawer widths were uniformly fixed.
- The task template selector displays and searches by template name and submits by template ID; restored the system's original font sizes, and the app version uniformly displays as `0.3.3`.
- Task total and current session tokens now only highlight input, cache-read, and output values; the send button uses a simpler up-arrow icon.
- The task overview's test scope shows company names instead of IDs.

#### Fixed

- Plain text containing dots is no longer misjudged as an ICP registration number.
- Fixed duplicate keys rendered in the Agent editor's variable list caused by variable catalog entries colliding with global runtime variables (like `{{.Now}}`).

#### Removed

- Removed the standalone "Enter" button on task cards — clicking the task title now uniformly opens details.
- Removed the dashboard "New task" button, the Logo URL input when adding a company, and the vulnerability count Badges at the top of the findings page and in task groups.
- Reverted the global 10% font-size increase, and removed the Worker checkbox, model icons, and row-level token stats from the session list.

### Agent

#### Added

- New tasks can directly link multiple existing tasks, read-only inheriting the direct source tasks' goals, facts, vulnerabilities, completed intents, asset scopes, and blackboard context in realtime.
- Blackboard read tools support on-demand queries of source tasks' nodes, facts, vulnerabilities, and execution traces; inherited nodes carry a source marker and all write tools refuse to modify them.
- Company scope tools support domains, URLs, IPs, CIDRs, ICPs, and company keywords; keywords only serve as scope hints for the agent and do not participate in automatic asset attribution.
- The vulnerability deep-dive action creates a high-priority manual Worker intent in the original task, with an asset anchor and a `derived_from` edge.
- The overview gains a "Goal management" card, supporting manual view, add, edit, and delete of goals; adding or editing notifies the Planner and revives the task, while deleting hard-deletes the goal node (cascading to edges and anchors) without reviving.
- The main agent gets the `steer_work` tool by default, injecting corrective instructions into running Workers in realtime without interrupting or losing progress (still validating that the intent belongs to this task).

#### Changed

- Source task intents do not enter the new task's frontier; new tasks keep using independent exploration, execution queues, working directories, and conversation history.
- Deleting a running intent no longer destroys data: it now stops to `stopped`, requires a deletion reason, attaches the reason to the intent as a fact and writes it into the payload, and the planner is notified via a `cancelled` trigger (intent content and reason preserved).
- The main agent conversation is now driven by the server-side activity stream, with input recoverable after send failures; opening a session auto-scrolls to the bottom and keeps the last reply visible after details lazy-load.
- Pausing a task terminates current Main Agent, Planner, and Worker calls, but does not prevent the user from actively starting a new main agent orchestration session during the pause.
- Cancel, close, and stream interruption uniformly preserve the real termination reason, generated content, round count, elapsed time, tokens, and unreturned tool calls.

#### Removed

- Removed optimistic client-side message echo in the main agent, avoiding duplicate messages and cross-session stream mixing under pause, failure, or concurrent activity.

### Constraints

#### Added

- The goal decomposition phase now extracts operation constraints (allow/deny) before decomposing goals, and the main agent can add more at runtime; constraints are injected into Planner and Worker system prompts at the highest priority, and after de-biasing, diversity and surface-expansion exploration explicitly obey the constraints.
- The overview gains a "Constraint management" card and add/edit/delete APIs; constraint injection scope can be toggled separately for Planner / Worker (both on by default, read every round, effective immediately). The new table `task_constraints` uses `CREATE TABLE IF NOT EXISTS`, so existing databases get it automatically.

### Interception

#### Added

- Command interception adds a model fallback approval beyond regex/string rules: when no rule matches, the model makes an `ALLOW`/`ASK`/`DENY` semantic judgment; the failure fallback action and approval timeout action are configurable; the interception page splits into "Interception rules / Model configuration" tabs, and model judgments are marked with a `[Model]` prefix and a reason.

#### Fixed

- Hardened verdict output parsing, preventing a correct `DENY` verdict from being mistaken for an allow.

### Traffic

#### Changed

- Traffic recording now stores whole exchanges in SQLite (large bodies spill into hash-deduplicated blob buckets), with a trigram full-text index over text bodies supporting arbitrary substring and Chinese search; deletion degenerated to a single SQL transaction — from hours down to milliseconds, and recording no longer stalls during it. Added streaming download of large bodies and a full-text parameter for `traffic_search`; old file-tree data needs no migration and remains readable, searchable, and deletable.

### Tasks and assets

#### Added

- Task creation gains an "asset coverage feature" toggle (default on): when off, coverage is neither computed nor displayed, the situation graph shows only assets, `task_scope` is not auto-accumulated, and related tools are removed from Planner / main agent; company linking is unaffected by this toggle.
- `insert_assets` gains a per-asset `related` flag (default `true`): only effective when coverage is on; `false` puts the asset only into the shared asset database, not counting toward this task's coverage (e.g. incidentally discovered adjacent sites or unrelated assets).
- Company scopes and task test assets uniformly support recognizing domain, URL, IP, CIDR, ICP, and keyword text; domains/IPs can create or reuse global assets, while CIDRs/ICPs/keywords are kept as task scope context.

### Build

- `build.sh --release` builds Linux amd64/arm64, macOS amd64/arm64, and Windows amd64 in one go, generating zip release packages with `skills/`, a config example, and the README.
- Uses the Go linker to strip debug info and generate zip release packages; UPX is now explicitly opt-in, avoiding segfaults at startup of its self-extracting ELF on some Linux environments.
- The Release workflow runs a startup smoke test on the Linux amd64 binary and ships `SHA256SUMS` with the release packages.

### Contributors

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- New tasks can link multiple existing tasks, inheriting the direct source tasks' facts, vulnerabilities, completed intents, asset scopes, and blackboard context in realtime and read-only; new tasks still use independent execution queues, working directories, and session history.
- Tasks support ordered LLM configuration chains. When provider quota exhaustion is clearly identified, it automatically switches to the next configuration, persisting the current configuration, exhaustion state, and structured audit activities.
- Running and paused tasks support editing the LLM configuration chain, reordering, and manually switching the current configuration; automatic switches, manual switches, and full-chain exhaustion are surfaced on the task details page.
- Running Workers support pause, resume, and cancel. Pausing keeps blackboard data; cancelling transactionally cleans up the intent and its directly produced facts, vulnerabilities, and execution records after the Worker stops writing.
- Deleting a task can optionally also clean up linked assets, traffic, vulnerabilities, and task files on disk, with deletion barriers, concurrency protection, and auditable deletion stats added.
- Added an optional task concurrency cap; new tasks beyond the cap queue in FIFO order and start automatically once a running slot frees up.
- Added task asset pagination, company asset pagination, task category statistics, and paged intent Mock contracts.
- Added the `build.sh` single-binary build script, supporting static frontend export, asset embedding, cross-platform targets, and build version injection.

### Changed

- Task-level explicit LLM configuration chains coexist with the existing global LLM Pool; explicit chains keep the strict quota failover semantics, and without an explicit chain the Agent binding and global configuration rules apply.
- The main agent input box supports auto-growing multi-line input, `Enter` to send, `Shift+Enter` for newline, and avoids accidental sends during IME composition.
- Planner, Worker, and main agent share the task-level LLM runtime; the task chain uses the smallest context window among candidate models as the safe compression threshold.
- The task details page shows running, idle, and paused states based on real LLM call states; source tasks' facts, vulnerabilities, intents, asset references, and graph nodes are uniformly marked with their source and kept read-only.
- Agent preview, task reports, and related detail views uniformly use the shared Markdown rendering component.
- LLM model configuration uses card and drawer interactions, and the model list scrolls independently inside the drawer.
- Task pause no longer blocks main agent conversations: main agent orchestration sessions are independent of task pause, and new messages can still be sent while paused (pause only terminates the currently running round).
- The default wall-clock duration of a single Worker run changed from 600 to 1200 seconds.

### Fixed

- Removed optimistic echo from the main agent console in favor of pure server-side data rendering, fixing message disorder and content from other sessions mixing in under pause or send-failure scenarios.
- Opening a main agent session now scrolls to the bottom by default and fully shows the last reply: after the last reply's full content lazy-loads and expands, it auto-sticks to the bottom and is no longer pushed off screen.
- Fixed the main agent session continuing to run after the task was paused, and the orchestrating agent not synchronously stopping the main agent when pausing a task.
- Fixed the task status badge and action button states being out of sync while the task was done or the Planner, Worker, or main agent was actually running.
- Fixed late blackboard writes or leftover files that could occur between Worker cancellation, task deletion, and concurrent writes.
- Fixed broken Markdown preview, long-text overflow in delete confirmations, mobile width, and some misaligned task details buttons.
- Added named termination reasons to all agent cancellation paths; activity details can show the canceller, final state, round count, elapsed time, token usage, and unreturned tool calls.
- Fixed a race where the parent context could preemptively overwrite the named `shutdown` reason during backend shutdown, and garbled text caused by byte-wise truncation of Chinese activity summaries.
- Fixed cancellation events with partial streaming output losing the real termination reason, while preserving content generated before cancellation.

### Contributors

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/BaaRai/ARTEX/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/BaaRai/ARTEX/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/BaaRai/ARTEX/compare/v0.3.15...v0.4.0
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
