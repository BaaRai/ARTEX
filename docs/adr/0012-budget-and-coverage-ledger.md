# ADR 0012: Observe-only budget ledger and derived coverage ledger

- **Status:** Accepted for the part built: the budget ledger in observe mode, its API, the read-only budget report
  (`scripts/budget/report.sql`) and the coverage ledger derived from the task graph. Not built, and not accepted
  here: any enforcing mode, and agent-reported coverage entries (a tool, a table and a migration).
- **Date:** 2026-11-29
- **Runbook:** [../budget-and-coverage.md](../budget-and-coverage.md)
- **Issue:** 26. Upstream: #206 (budgets), #207 (coverage ledger).

## Context

Issue 26 asks that ARTEX can say, for every task, what it spent at task, intent and round level against configured
limits, and which risk classes it examined, so that a missing finding never reads as "clean" and a run that ended
early says so.

Upstream #206 adds an in-memory budget per task that enforces token and turn limits. Its ledger is not persisted, so
a restart or a crash loop hands every task a fresh budget, and its default constants were not measured. Upstream
#207 adds a coverage tool whose evidence is free text the agent writes. The fork had neither.

Facts of the fork that shape the design:

- `llm_usage` already holds one row per LLM call, with task, intent, tokens, cache buckets, latency and profile.
  Most of the spend is persisted.
- `llmrec` calls one point for every row just before it inserts it, and every tool ARTEX hands to an agent passes
  `guardedTool.Call`. `web_search` is run by the SDK itself and passes no ARTEX code.
- `tool_usage` has rows for catalog tools only.
- Goals and findings carry a `vulnclass`; a goal is marked met by the planner agent, citing an evidence node.

## Decision

1. **Own implementation, observe only.** No upstream file is copied; the `min(own, parent remaining)` rule and
   upstream's four variable names are kept. The ledger counts and reports. It never stops, clamps, refuses or
   reroutes anything and adds nothing to a prompt. `ARTEX_BUDGET=enforce` (and `1`, `true`, `on`, `yes`) observes
   and logs one warning.
2. **Two write points, both hooks that cannot fail a call.** A process-wide usage hook in `llmrec` receives the row
   that is about to be inserted into `llm_usage`; a process-wide tool hook in `guardedTool.Call` receives the run
   attribution and the tool name. Both recover their own panics, return nothing and do no I/O. Calls without a task
   id are not counted. The main agent carries its task id and is counted. `web_search` is excluded and named in every
   answer. The hooks are installed before task runtimes are restored, so a run that restarts with the server is
   metered from its first call.
3. **Rebuild from the persisted rows, do not persist the ledger.** A ledger is created in memory the first time a
   task is metered in a process and is seeded from `llm_usage` and `tool_usage`. No table, column or migration is
   added. Cost is never stored: it is computed at read time with the same price function as the usage dashboard
   (`budget.Price`, which the dashboard now calls as well).
4. **Asynchronous seed with a fence.** The seed must not block an LLM or tool call, so it runs on its own goroutine
   with a 2 second timeout. Calls hooked while it runs go into a buffer of 256. The seed reads the aggregates in one
   read-only repeatable-read transaction. After it has read them, and inside the same snapshot, it asks the entry
   for the `(call_id, attempt)` keys of the buffered LLM calls and reports which of those rows are already in the
   snapshot. The fold then counts the buffered calls in order and skips those keys, and seals the entry; later calls
   go straight to the ledger. A call hooked after the keys were taken is inserted after the snapshot was taken, so it
   cannot be in the aggregates. Each LLM call is therefore counted once, by the seed or live.
5. **A failed seed is final for that ledger.** On a timeout, an error or a bad row the ledger is metered live only and
   flagged `rehydrate_error`. It is not retried, because a second seed would have to be merged into live counts.
   Without a database there is nothing to seed, which is not an error.
6. **Bounded memory and bounded request cost.** At most 512 ledgers per process, evicted least recently updated, a
   task that is gone or finished first. Deleting or archiving a task drops its ledger. An API request never creates
   or stores a ledger: a task without one gets a one-shot snapshot from the seed queries, shared by concurrent
   reads and cached for 3 seconds (64 tasks at most). The coverage answer and the report read the budget the same
   way. Profile prices are read at most once every 10 seconds. A shared read stops when the last API request waiting
   for it goes away; a coverage or report read is not tied to its request and ends at the 2 second seed timeout.
7. **Coverage ledger derived from the graph.** A class is `finding_reported` when a confirmed finding of the class
   exists, `goal_met` (labelled agent-judged) when a goal of the class is met, and `unexamined` otherwise. No status
   is derived from the absence of a finding. The ledger is computed on read, added as the `ledger` field of the
   coverage answer (the other fields keep their bytes) and as a report section; a load failure is reported in
   `ledger_error` and in the report, never dropped. A completeness value and a caveat sentence describe the run.
   `budget_would_stop` is taken from the budget snapshot of the task (live or one-shot) and is false in mode off or
   when the snapshot cannot be rebuilt.
8. **Evaluate limits offline first.** `scripts/budget/report.sql` evaluates any set of candidate limits on existing
   `llm_usage` history, read-only, including what the task still produced after the point where a limit would have
   stopped it.

## Alternatives rejected

| Alternative | Why rejected |
|---|---|
| Port upstream #206 and #207 as they are | Memory-only budget (a restart refills it), unmeasured constants, enforcement before measurement, unverified free-text coverage evidence |
| Enforce now, off by default | No measured limits and no live-model evidence on how a forced wrap-up affects results; a wrong limit silently shortens a test |
| SQL report only, no in-process ledger | No live view, and no proof that live counting matches the persisted rows, which a later enforcement needs |
| Persist the ledger in its own table | A second source of truth beside `llm_usage` and one more write per LLM call |
| A synchronous seed under a per-task lock | The first call of a task would wait up to the seed timeout for the database, on the LLM or tool path |
| An asynchronous seed without a fence | A call hooked before the seed's snapshot and inserted before it would be counted twice, once by the seed and once by the buffer |
| Retry a failed seed later | Needs a second merge of persisted rows into live counts, with its own double-count window; the flag tells the reader instead |
| Count tool calls in the SDK's pre-tool hook | It wraps worker intents only, sees refused calls, and would double count with the guard |
| Count in a per-lane context observer | Lanes outside the task router (judge, side questions) would be missed |
| Store cost at call time | Needs a column; the dashboard already prices at read time |
| A table for crossings | Crossings can be recomputed from `llm_usage` for any limit |

## Consequences

- **No schema change.** The previous image runs on the same database; `ARTEX_BUDGET=off` installs no hook.
- **The LLM figures are exact per ledger lifetime** for one process per database: seed plus every call hooked into
  the ledger, counted once. They can be lower than the persisted rows, never higher, when a call was in flight at a
  crash, when its insert failed, or when its ledger was evicted between its hook and its insert.
- **The tool-call figure is an estimate after a rebuild.** Tool calls have no row identity, so the fence cannot cover
  them: a tool call hooked while the seed runs and stored in `tool_usage` before the seed's snapshot is counted twice.
  The window is the length of one seed query. Only catalog tools are persisted, so MCP, skill and `WebFetch` calls
  from before a restart are missing; `tool_calls_partial` says so. The figure is neither a strict upper nor a strict
  lower bound.
- **Planner-round meters and crossing times are live only** and reset on a restart.
- **A seed failure leaves a ledger `live_only` for its life**, visible in the answer and in one rate-limited log line.
- **Memory is bounded** (ledgers, meters, crossings, buffer, snapshot cache), and every bound that is reached is
  visible in the answer or the log.

## Invariant for any later enforcing mode

Enforcement is not part of this decision. When it is built (under its own plan) it must satisfy all of:

1. It is off unless the mode is `enforce` and a limit is set.
2. It never cuts a run hard: the task path uses the existing settle sequence, the worker path the harness wrap-up.
3. Write-back tools (`record_fact`, `insert_assets`, `report_finding`) stay allowed during a wrap-up.
4. It has its own end reason; the `timeout` status and its notification are not reused.
5. A restart does not refill a budget, and the undercount cases above are closed first.
6. Whether a revive refills a budget is decided by the owner.
7. Default limits come from the budget report on real history, not from constants.
8. Time is not enforced by the budget.
