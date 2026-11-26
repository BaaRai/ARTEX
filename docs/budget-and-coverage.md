# Budget and coverage

Draft. This page is extended as the rest of the feature lands; the section below covers the budget report.

## Budget report

`scripts/budget/report.sql` evaluates candidate limits on the LLM usage history that ARTEX already keeps in the
`llm_usage` table. It needs no new column or table, so it also works on a database written by an older release.
It changes nothing: the file is one `BEGIN READ ONLY` transaction that ends in `ROLLBACK`, and holds only
`SELECT` and `WITH` statements.

### Run it

Use a role that can read `llm_usage` and `llm_profiles`. A read-only role, or a session with
`default_transaction_read_only=on`, works as well.

```sh
PGOPTIONS='-c default_transaction_read_only=on' psql "$ARTEX_DSN" \
  -v ON_ERROR_STOP=1 \
  -v t0='2026-11-01 00:00:00+00' \
  -v task_tokens=2000000 -v task_calls=200 -v task_cost=5 \
  -v intent_tokens=500000 -v intent_calls=60 \
  -f scripts/budget/report.sql
```

| Variable | Meaning |
|---|---|
| `t0` | Start of the window. Only rows from `t0` on are read. |
| `task_tokens`, `task_calls`, `task_cost` | Candidate limits for one task: tokens, LLM calls, cost in the price currency of the profiles. |
| `intent_tokens`, `intent_calls` | Candidate limits for one intent. |

All five limits must be set. `0` means unlimited: that limit is never reported as reached. A limit is reached when
the spend is greater than or equal to it. Try several sets of values by running the file again; each run is independent.

### What the sections show

Each section is introduced by a comment line `-- [id] title`.

| Section | Content |
|---|---|
| `0.1` | Coverage of the window: rows, rows with a task id, tasks, rows without an intent id or round number, rows whose status is not `ok`, rows whose cost cannot be computed, first and last row (UTC). Read this first. |
| `1.1` | One row per task: LLM calls, tokens, input and output tokens, cache buckets, cost, calls of unknown cost, LLM seconds, span in seconds, and one true or false column per task-level candidate limit. |
| `1.2` | The same per task and intent (intent 0 holds every call without an intent id), with the intent-level limit columns. |
| `1.3` | The same per task, intent and round (round 0 means no round number was recorded). |
| `1.4` | Median, 90th percentile and maximum over tasks and over intents. Use it to pick candidate limits. |
| `1.5` | Would-stop points: for every limit that was reached, the call at which the running total first reached it, the total at that call, and the calls and tokens spent after it. Three more columns, `facts_after`, `findings_after` and `assets_after`, count (numbers only, no content) the facts, findings and assets of the task that were created strictly after the time of that call. |

### How to read the numbers

- Tokens are input plus output tokens. The cache buckets `cache_read` and `cache_write` are subsets of the input
  tokens; they are shown in their own columns and are never added to the token figure.
- Cost uses the prices in `llm_profiles` and the dashboard rule: the fresh share of the input is the input minus
  the cache buckets, never below zero. A call whose cost cannot be computed (no profile of that name, all prices
  zero, or a cache bucket used while its price is zero) adds nothing to `cost_eur` and is counted in
  `cost_unknown_calls`. `cost_eur` is empty when no call of the group has a known cost. The cost limit in `1.5`
  treats such a call as zero, so the figures are a lower bound when `cost_unknown_calls` is not zero.
- Time is the sum of the call latencies (`llm_seconds`), not wall-clock time of the task. `span_seconds` is the time
  between the first and the last call in the window.
- The three `*_after` counts in `1.5` cover the whole task, also on an intent row. Facts are the exploration nodes of
  kind `fact` in any state. An asset belongs to the task when the task id is in its `task_ids`; its creation time is
  when it was first stored, so an asset an earlier task found first is not counted. A task id without a task row (for
  example a deleted task) gives 0.
- Tool calls are not stored in `llm_usage` and are not part of this report.
- Archived tasks have no rows in `llm_usage` and do not appear. A window that starts after a task began shows only
  the part of the task inside the window.
- A row count of zero means no data, not a healthy system.
- Task and profile names are printed as stored. Quote the output before it goes into a spreadsheet.

### Checking the report is read-only

The test `TestBudgetReportSQLReadOnly` in package `db` (needs PostgreSQL) inserts its own rows, runs the file,
compares the numbers and checks that the file contains no write statement and leaves the row counts unchanged.
