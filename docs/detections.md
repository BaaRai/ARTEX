# Detections

Finding-bound detection engineering (epic issue 87): for a finding ARTEX reports, it writes detection rules for the
technology the vulnerability was found in, checks them against lab telemetry where it can, and lists the telemetry gaps
(the attack happened, but no log source saw it). This page is the operator's reference: switching it on, what runs,
the limits, where the rules travel (views, reports, exports, archives) and how to roll back. The validation backend
(Azure Log Analytics, Sigma compilation, windows, ingestion delay) has its own page,
[detection-validation.md](detection-validation.md); it is not repeated here.

**The feature is off by default.** With it off, no detection run starts, no report or export mentions detections and
every download is byte-identical to a release without the feature. Stored runs stay in the database.

## Rules of the feature

1. A detection never exists without a finding. Rows reference `findings(id)` with `ON DELETE CASCADE`; every view,
   report, export and archive shows rules under their finding.
2. Detection is not a stage of the planner and worker loop. A run is a separate, finding-bound session (the server's
   engine, or the `detector` conversation agent), modelled on the retest feature.
3. The `detector` agent never touches the target: a code-owned tool profile of six task-scoped tools, no shell, HTTP,
   Kali or MCP tools.
4. Ownership comes from the conversation, never from tool arguments.
5. Detection results never flow back into the planner, the workers, lessons or checkpoints (ARTEX must not learn to
   evade its own rules). Reports and exports are written into a download response and nothing else reads them; a test
   holds that no agent code imports the report package.

## Configuration

| Variable | Meaning | Default |
| --- | --- | --- |
| `ARTEX_DETECTION` | `on` (also `1`, `true`, `yes`) starts the detection workers and allows starting runs. Anything else is off. | off |
| `ARTEX_DETECTION_CONCURRENCY` | Number of engine runs at once, `1` to `4`. | `2` |
| `ARTEX_DETECT_*` | The validation backend: workspace, service principal, ingestion delay, samples, proxy, Sigma compiler. See [detection-validation.md](detection-validation.md#configuration). Without them every rule stays `unvalidated`. | off |

`GET /api/detection/status` answers the mode, the concurrency, the model profile a start would use and the queue
counts. It returns no value from the environment. An engine run is stopped after 10 minutes and one model call of the engine after 120 seconds; the sweep fails an engine run whose claim is older than 20 minutes. These timeouts are the engine's; the `detector` conversation agent is bounded by its agent settings and ends with its conversation, a stop or a server restart.

## Where a run starts

`POST /api/exploration/findings/{id}/detections` with an optional JSON body `{"notes": "...", "path": "engine"}`.
`path` is `engine` (default; server-run bounded model steps, no tools) or `agent` (the `detector` conversation).
Notes are limited to 4000 characters. A second start while a run is active returns the active run. With the switch off
the answer is `409` (`detection is switched off on this server`); the read and delete routes work either way. The web
panel on the task's Detections tab, the Findings menu and the finding details uses the same route.

## Limits

| Limit | Value |
| --- | --- |
| Runs per finding | 100 (delete older ones to start another) |
| Rules per run | 24 |
| Native variants per run | 8; at most one per format under one Sigma rule |
| Variant body | Suricata 1024 bytes; WAF and YARA 4096 bytes; valid UTF-8, no control characters |
| Rule body | 65536 bytes |
| Attack window | bound traffic first and last capture, 15 minutes either side, at most 6 hours; baselines one and seven days earlier |
| Active runs per finding | 1 |

The limits are `db.MaxDetectionRunsPerFinding`, `db.MaxDetectionRulesPerRun`, `detect.MaxVariants`,
`detect.MaxVariantBytes` and the checks of migration `5003`; the windows are `detectvalidate/windows.go`.

## Log source mapping

The data source of a rule comes from the technology of the finding's assets (`detect.RouteAssets`, deterministic, no
model). A web asset behind a detected WAF gets both the WAF route and `http_access`.

| Technology of the asset | Data source | Formats offered |
| --- | --- | --- |
| Imperva, F5 | `waf` | Sigma, KQL, and the WAF's native format |
| Azure Front Door | `waf` | Sigma, KQL |
| Tomcat, IIS, nginx, Apache, Jetty, Node, PHP, ASP.NET, Java | `http_access` | Sigma, KQL |
| SSH, SMB, RDP, FTP, LDAP | `auth`, `network` | Sigma, KQL, Suricata |
| PostgreSQL, MySQL, MSSQL, Oracle, Redis, MongoDB | `network`, `db_audit` | Sigma, KQL, Suricata |
| Windows, Active Directory | `windows_security` | Sigma, KQL |
| Linux | `linux_audit` | Sigma, KQL |
| any other HTTP service | `http_access` | Sigma, KQL |
| any other service, or no asset | `network` | Sigma, Suricata |

The model writes Sigma; a native variant is a child of its Sigma rule, **never validated**, and every view, report and
export says so next to it.

## What a run stores

`finding_detections` (one row per run: status, outcome, notes, the snapshot of the finding frozen at the start) and
`detection_rules` (Sigma rules and their variants, with validation state and hit counts). `detection_steps` is the run
log and `detection_query_results` the cache of workspace queries. Validation stores hit counts only; telemetry sample
rows exist only when an operator switches `ARTEX_DETECT_SAMPLES` on, are redacted and capped, and stay in
`validation_detail`.

## Reports and exports (switch on)

Every download below is built only while `ARTEX_DETECTION=on`.

| Output | What it carries |
| --- | --- |
| Task report (`GET /api/report?task=<id>`) | A "Detection coverage" section under the summary (findings, findings with a run, with a validated rule, with a telemetry gap, runs in progress, rule counts), and a "Detections" subsection in every finding. |
| Findings Markdown (`format=md-single`, `md-zip`) | The same subsection per finding; the zip has it in each finding's file. |
| Findings CSV (`format=csv`) | Five columns appended: `Detection Status` (`none`, `running`, `failed`, or the outcome: `validated`, `partial`, `telemetry_gap`, `unvalidated`, `no_rules`), `Detection Rules Total`, `Detection Validated`, `Detection Telemetry Gaps`, `Attack Techniques`. The counts are those of the Sigma rules of the latest run, the same numbers as the badges in the application. |
| Findings JSON (`format=json`) | A `detections` object per finding that has a run: the latest run (`run_id`, `path`, `trigger_kind`, `status`, `outcome`, times) and its `rules`, with `variants` nested under their Sigma rule. A finding without a run has no `detections` key. |

The subsection of a finding lists, for the **latest run** (it supersedes earlier ones), each rule: stage, format, data
source, technology, validation with attack-window and baseline hit counts, ATT&CK techniques, the coverage text and the
body in a code fence; then a list of telemetry gaps. A finding without a run says `No detection generated.`

Decisions that apply to all of them:

- **Counts and the rule only; no telemetry samples.** `validation_detail` is never read by a report or an export, so a
  sample row cannot leave the application this way. Samples stay in the application (and in task archives, see below).
- **Rule text is untrusted** (model-written, derived from target traffic). Bodies are in a code fence longer than any
  backtick run inside them; titles and other one-line fields are code spans with line breaks removed; native variants
  are labelled "not validated". CSV cells pass the existing formula guard (`report/csvsafe.go`), so a technology such
  as `=cmd|...` is exported as text.
- **Not extended:** the task report CSV bundle (`GET /api/tasks/{id}/report/export`, [report-export.md](report-export.md))
  has no detection columns; its schema is documented and unchanged.

## Task archives

Task archives carry `finding_detections` and `detection_rules`, so archiving a task no longer deletes its detections.

- A package that carries detections is written in format `4`; a package without them stays in format `3` and is
  byte-for-byte what earlier releases wrote. A release that does not know format 4 refuses the package instead of
  restoring the findings without their detections.
- Restore keeps the ids of runs and rules and the parent links, as it keeps the finding ids. It is therefore for the
  same instance only; a package from another instance fails on the primary key. Export, archive and restore keep the
  finding, run, rule and parent mapping identical (`TestTaskArchiveRoundTripKeepsDetections`).
- `conversation_id` is `NULL` after a restore (conversations are not restored). A run that was pending or running in
  the package is restored as `stopped` with the end code `archived_active`.
- Automatic-run tombstones are carried (they hold the attempt numbers).
- Restore re-applies the write-path rules: run and rule limits, native variants unvalidated with no hit counts and a
  body that passes `detect.CheckVariantBody`.
- Not carried: `detection_steps` and `detection_query_results` (the run log and the query cache; the stored results do
  not depend on them).
- Archiving is refused with `409` while a run of the task is pending or running (`this task has a detection run in
  progress; stop it from the finding details, then archive the task`), and the purge fails, deleting nothing, if the
  detection rows differ from what the package was written from.
- Deleting an archive deletes its package, detections included; there is nothing of it in the hot store to clean up.
  Deleting a task, or a finding, removes its runs and rules by cascade, as before. Archiving, restoring and deleting
  need no extra step for detections.
- On an older binary do not restore a package whose manifest has `data_counts.finding_detections` above zero (it
  refuses format 4 anyway) and do not archive tasks that have detections (the cascade removes them unpackaged).
- Archives always carry existing detections, whatever the switch says: dropping data because a switch is off would
  lose it.

## Data handling

- Rule titles, bodies and coverage texts are model output derived from findings and traffic. Treat a report or export
  that carries them like the findings export itself.
- Telemetry sample rows are off by default; with `ARTEX_DETECT_SAMPLES=on` they are redacted (best effort), capped, and
  carried in task archives but never in reports or exports.
- The validation credentials are read once at startup and removed from the process environment.
- Detection results are not inputs of the planner, workers, lessons or checkpoints.

## Rollback

Switch the feature off by removing `ARTEX_DETECTION` (or setting it to `off`) and restarting: no run starts, reports and
exports are those of a release without the feature, the stored rows stay. Going back to an older binary, the guarded
recipes and the `ARTEX_SCHEMA_ALLOW_NEWER` override for migration `5003` are in
[schema-upgrade.md](schema-upgrade.md). An older binary does not read the detection tables and does not carry them in
task archives: archiving a task with detections on such a binary **deletes** them, and restoring a format 4 package on
it is refused.

## Checking this page

The variables, limits and messages above are those of `server/detection_engine.go`, `server/finding_detections.go`,
`db/finding_detections.go`, `detect/routing.go`, `detect/variants.go`, `report/detections.go` and
`db/finding_detections_export.go`. The tests that pin them:

```bash
go test -p 1 -count=1 ./report
go test -p 1 -count=1 ./db -run 'TestTaskArchive|TestDetectionExport|TestFindingDetectionArchive'
go test -p 1 -count=1 ./server -run 'TestReportAnd|TestReportShows|TestArchiveHandlers|TestDetectionTables'
```

The database tests need `ARTEX_PG_DSN` to name a disposable PostgreSQL 16 database.
