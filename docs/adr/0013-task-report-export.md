# ADR 0013: Task report export as a ZIP of CSV files

- **Status:** Accepted, built. Not built yet: a limit on concurrent exports, removal of leftover staging
  directories at start, and further files (scope, assets, traffic bindings, retest steps, statistics).
- **Date:** 2026-11-30
- **Reference:** [../report-export.md](../report-export.md)

## Context

Operators need, per task, every finding with its retest status and dates and what is needed to reproduce it, in a
form that spreadsheets and scripts can read. The data is spread over `findings`, `finding_retests`, the exploration
graph (`exploration_nodes`, `exploration_edges`), `activity`, `task_credentials` and `tasks`. Reproducing a finding
needs more than the intent that reported it: the preparing work lives in ancestor intents of the graph.

Constraints:

- No schema change.
- Activity can be very large; it must not be held in memory.
- The bundle is confidential client data and contains raw tool output. It must not leak ARTEX's own secrets (LLM
  keys, proxy credentials, task credential passwords), must not open as active content in a spreadsheet, and must
  not be cached or fetched with a token in a URL.
- A failed export must not look like a successful download.

## Decision

1. **One ZIP of CSV files plus `manifest.json`**, one file per relation (`task.csv`, `findings.csv`, `retests.csv`,
   `finding_dependencies.csv`, `finding_steps.csv`, `reproduction.csv`, `activity.csv`, `graph_nodes.csv`,
   `graph_edges.csv`, `credentials.csv`). `reproduction.csv` repeats the steps in one denormalised sheet for
   spreadsheet users. The manifest carries row counts, SHA-256 sums, counters and fixed notes on the limits.
2. **One snapshot.** All reads run in one `REPEATABLE READ, READ ONLY` transaction with `statement_timeout` set to
   the request deadline (10 minutes) and `idle_in_transaction_session_timeout` to 60 seconds. The task is re-read
   inside the snapshot. Reads follow a fixed order with one open result set at a time and no query per finding. The transaction ends before the archive is checked and served.
3. **Build on disk, check, then serve.** Members are written to a private staging directory under the data
   directory (`export-staging`, root 0700, closed to agent tools; files 0600 created exclusively). Activity streams
   once in id order; the per-finding step files are sorted afterwards with an on-disk merge sort in fixed-size chunks.
   The ZIP is reopened and every member is checked against its recorded size and hash before
   `http.ServeContent` sends it. The directory is removed after every request.
4. **Lineage by a backward walk over declared edges.** From the finding node, edges `yields` and `derived_from` (and
   legacy `spawns` into an intent) are followed backwards, bounded at depth 64 and 5,000 nodes per finding; `covers`
   and `proves` are not followed, and intents derived from the finding are reported as follow-up work, not as
   dependencies. The walk is pure code over the in-memory edge list, deterministic on ties. The steps of a finding
   are the tool rows of every intent in its lineage, with a phase relative to the `report_finding` call that recorded
   it.
5. **String cells pass one pipeline: scrub, then normalise, then guard, then cap.** The scrub replaces every secret
   ARTEX knows (LLM keys, proxy passwords, current task credential passwords and passwords harvested from earlier
   credential tool calls) in its raw, JSON-escaped, URL-escaped, userinfo and Basic-authentication forms by a
   marker naming its source. Then control characters are made visible, a leading apostrophe defuses formula
   triggers (also after `;` and in full-width forms), and the cell is capped at 32,000 UTF-16 code units with a flag.
   The writer has no unguarded string cell type.
6. **Header-only bearer authentication** on the route, through a helper shared with the Signal routes: no cookie, no
   `?token=`, a subject is required, and `Cache-Control: no-store` on every response, including the answers
   `net/http` writes itself. The global authentication's `401` answers carry `no-store` as well.
7. **One audit line per request** that reaches the route, and an error line with fixed step, class and reason codes;
   error texts are never logged.

## Alternatives rejected

- **One wide CSV for everything.** Several one-to-many relations either multiply rows or put JSON into cells.
  `reproduction.csv` covers the spreadsheet reader for the relation that matters most.
- **Extending the existing findings CSV export.** It has a fixed 11-column format and cannot carry dependencies. It
  only received the CSV writer's safety fixes.
- **Streaming the ZIP straight to the response.** A late failure would truncate a response that already said `200`.
- **Reusing the existing per-finding lineage query.** It runs queries per finding, is unbounded and follows
  `covers`.
- **Steps of the producing intent only.** Not enough to reproduce a finding; the preparing work is in ancestor
  intents.
- **Node payloads in the dependency file.** They would be repeated once per finding; ids join to `graph_nodes.csv`
  instead.
- **Pattern-based secret detection.** False positives destroy evidence, false negatives give false assurance.
- **Scrubbing every conceivable encoding** (hex, hashes, base64 of any string). No finite list exists. The matched
  forms cover how ARTEX stores and echoes values, and Basic-authentication base64; the rest is a stated limit.
- **Dropping all `insert_assets` payloads.** They are part of what the agent did; they stay, and the documentation
  and manifest say they can contain asset authentication data.
- **ISO 8601 times with `T`, `Z` and fractions.** Spreadsheets do not read them as dates; ordering is by id anyway.
- **Staging in the system temporary directory.** It may be memory-backed or shared with other users.
- **A background job, XLSX, or a CLI command.** Not needed for the use case; a new format or dependency; duplicated
  wiring.

## Consequences

- An export of a large task takes time and disk space: a synthetic fixture of 20 findings sharing one ancestor with
  5,100 activity rows gave a 1004.3 MiB bundle in 13.8 s with 140.4 MiB peak heap. The uncompressed bundle is
  limited to 2 GiB (`413`).
- The snapshot holds back vacuum for its duration; the 10-minute deadline bounds that.
- The bundle contains raw evidence and target-side data. Secret scrubbing has stated limits: secrets shorter than 8
  characters (counted), passwords no tool ever saw, cut-off secrets in stored truncated summaries, mixed-case percent
  escapes, other encoders' `\uXXXX` forms and other encodings, and secrets ARTEX does not know.
- The lineage is declared provenance, not proof of what a worker read. Findings inherited from source tasks are not
  walked.
- The findings CSV export now writes CRLF record ends, guards formula-like cells and answers `500` on a write error.
- Not implemented yet: a limit on concurrent exports (each export holds a database connection and disk space until
  it ends), removal of leftover staging directories at start (after an unclean stop they must be removed by hand),
  and further files: constraints, scope, intercept rules, LLM profiles without secrets, assets, finding-asset and
  finding-traffic mappings, statistics and retest steps.

## Rollback

The feature adds a route, a UI menu and a closed staging directory and changes no schema. Going back to the previous
build removes the route and the menu; the empty `export-staging` directory can be deleted. The findings CSV export
then writes LF record ends without the formula guard again.

## Outcome to check

`[report-export]` lines with `result=ok` for real exports, no `[report-export-error]` lines other than deadlines on
very large tasks, and no leftover `export-staging/export-*` directories during normal operation.
