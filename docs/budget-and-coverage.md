# Budget and coverage

ARTEX keeps two read-only views of a task:

- the **budget ledger** says what the task has spent (tokens, cost, LLM calls, tool calls, time) and when a candidate
  limit would have stopped it;
- the **coverage ledger** says which risk classes the task examined, with what result, and which it did not.

Both only observe. The budget ledger never stops, slows, clamps or reroutes anything, and it adds nothing to a
prompt, a tool list, an activity, a notification or a task status. Limits are **candidate** limits: they are logged
and reported when they are reached, never applied. There is no enforcing mode in this release. The design and the
alternatives that were rejected are in [ADR 0012](adr/0012-budget-and-coverage-ledger.md).

## Budget ledger

### What is counted

The ledger is a tree of meters, kept in memory, one tree per task.

| Level | What it holds |
|---|---|
| Task | every LLM call and tool call attributed to the task: planner rounds, worker runs, the final round, the judge, side questions, summaries |
| Intent | the calls of one intent, reruns and resumes included. Intent `0` holds everything outside an intent session (the planner, for example); intent limits are not applied to it |
| Planner round | the calls of one planner round. Other lanes are metered at round `0`. Live only (see [After a restart](#after-a-restart)) |

| Dimension | Definition |
|---|---|
| tokens | input tokens plus output tokens, as the provider reported them. The cache buckets (`cache_read`, `cache_write`) are shown next to it and never added to it |
| fresh input | per call `max(0, input - cache_read - cache_write)`, summed per call (never recomputed from the sums), the same rule the usage dashboard uses |
| cost | EUR, computed when the ledger is read from the fresh input, the output and the two cache buckets of each profile and the current profile prices. Unknown (`cost_eur: null`, `cost_unknown: true`) when a profile with usage has no price at all or a used cache bucket has no price |
| LLM calls | one per recorded provider call; a retry attempt is a call of its own. The `*_TURNS` variables limit this figure |
| tool calls | see [What a tool call is](#what-a-tool-call-is) |
| LLM time | the sum of the call latencies, reported only. Task time comes from the task clock (`first_run_at`, `deadline_at`); the budget sets no time limit |

The ledger counts exactly the rows that ARTEX writes to `llm_usage` for a task: the usage hook receives the same row,
just before it is inserted. A row without a task id (the chat assistant) is not counted. A usage row with a negative
token count is not counted and is reported in `rows_rejected`; a negative latency is counted as zero.

### What a tool call is

A tool call is one call of a tool that passes the ARTEX tool guard, attributed by the task id of the run that made it.

- **Counted:** every tool in the list ARTEX hands to the agent: domain tools, the SDK tools it wraps, MCP tools,
  skill tools and host tools, and `WebFetch`.
- **Counted for the main agent:** it runs for a task and carries the task id, so its tool calls are counted with the
  task (its LLM calls are in `llm_usage` with the task id too).
- **Not counted:** calls without a task id, which means the chat assistant and any run that carries no task.
- **Not counted, ever:** tools that the SDK runs itself and that never pass the guard. Today that is `web_search`.
  Every answer lists them in `tool_calls_excluded`, so the figure is never read as complete. A test checks the list
  against the SDK options of the planner, the worker, the main agent and chat.

Only the name of a tool reaches the meter. No argument, result or content is counted or stored.

### Configuration

All variables are read from the environment once, at start. A change needs a restart. `docker-compose.yml` and
`example-deployment/docker-compose.yml` pass them from `.env`; an empty value means the default.

| Variable | Default | Valid values | Effect |
|---|---|---|---|
| `ARTEX_BUDGET` | `observe` | unset, empty or `observe`: observe. `off`, `0`, `false`, `no`: off. `enforce`, `1`, `true`, `on`, `yes`: observe and log one warning, because this build does not enforce. Any other value: observe and log one warning that lists the accepted values (the value is not printed). Case and surrounding spaces are ignored | Observe meters every task. Off installs no hook, keeps no ledger, and the API answers `{"mode":"off"}` |
| `ARTEX_TASK_BUDGET_TOKENS` | unlimited | integer, `0` or more | candidate limit on the tokens of one task |
| `ARTEX_TASK_BUDGET_TURNS` | unlimited | integer, `0` or more | candidate limit on the LLM calls of one task |
| `ARTEX_TASK_BUDGET_TOOL_CALLS` | unlimited | integer, `0` or more | candidate limit on the tool calls of one task |
| `ARTEX_TASK_BUDGET_COST_EUR` | unlimited | decimal number, `0` or more | candidate limit on the cost of one task, in the price currency of the profiles |
| `ARTEX_INTENT_BUDGET_TOKENS` | unlimited | integer, `0` or more | candidate limit on the tokens of one intent |
| `ARTEX_INTENT_BUDGET_TURNS` | unlimited | integer, `0` or more | candidate limit on the LLM calls of one intent |
| `ARTEX_INTENT_BUDGET_TOOL_CALLS` | unlimited | integer, `0` or more | candidate limit on the tool calls of one intent |

- Unset, empty or `0` means unlimited. An invalid value (not a number, negative, not finite) means unlimited, plus
  one warning per variable that does not print the value. There is no intent-level cost variable.
- The four `*_TOKENS` and `*_TURNS` names are the ones upstream ARTEX uses, so an existing `.env` keeps working. Here
  they are observed only.
- When any limit is set, ARTEX logs once at start, for example
  `[budget] candidate limits are observed, not enforced: task tokens=2000000, task cost_eur=5`.
- **Effective intent limit.** An intent can get its own limit, cut by what the task has left minus the task's reserve:
  `min(own, task remaining - task reserve)` per dimension, never below zero.
- **Reserve.** Each limit has a reserve of `max(5 % of the limit, floor)`: the floor is 20 000 tokens, 2 LLM calls,
  2 tool calls and 0 EUR. The ledger records two lines per limit: the reserve line (`limit - reserve`, logged as
  "would wrap up") and the limit itself ("would stop"). A limit at or below its floor has no reserve line; ARTEX
  says so once at start (`[budget] ARTEX_TASK_BUDGET_TURNS=2 is at or below its reserve floor 2: ...`).

### Log lines

Every line starts with `[budget]` and holds numbers, ids, profile names and error classes only.

| Line (after `[budget]`) | Meaning |
|---|---|
| `task 42 would wrap up: tokens 1900000/1900000 (observe)` | the reserve line of a task limit was reached. With `intent 7` after the task id: an intent limit |
| `task 42 would stop: tokens 2000310/2000000 (observe)` | the limit was reached. Each line is logged once per level, id, dimension and line |
| `task 42 rehydrated with 3 crossing(s) already passed (observe)` | the ledger was rebuilt after a restart and the persisted spend had already passed lines; they are not logged one by one |
| `task 42 rehydration failed: SQLSTATE 57014` (or `timeout`, `negative usage value`, `SQLSTATE unknown`, `panic`) | the rebuild failed; the ledger is live only (see [After a restart](#after-a-restart)). The same line is logged when the rebuild for a one-shot snapshot read fails; that answer then has `rehydrate_error: true` and nothing is kept |
| `task 42 counting the calls made during the seed failed: <type>` | a fault while the calls buffered during the rebuild were counted; the rest of the buffer is dropped and the ledger gets `rehydrate_error` |
| `task 42 ledger start failed: panic` | a fault while the ledger was set up at the start of a run; the run goes on unchanged |
| `task 42 usage row not counted: negative usage value` | a usage row had a negative token count; it is in no figure and is counted in `rows_rejected` |
| `task 42 2 crossing(s) not recorded: the record is full` | the task already holds 64 crossings; the rest are counted in `crossings_dropped` |
| `task 42 3 call(s) not counted: they arrived while the seed ran and the buffer was full` | more than 256 calls arrived during the rebuild; the ledger gets `rehydrate_error` |
| `profile prices unavailable: <class>` | the prices could not be read; the last prices are used and the answer says `prices_stale: true` |
| `ledger map full (512): evicted the ledger of task 42 while it was running; ...` | see [Memory bounds](#memory-bounds) |
| `task 42 started before the budget hooks were installed; ...` | must not happen in a normal start; the first calls of that run can be missing |
| `hook panic (<type>)` with a stack | a fault in the ledger; the LLM call or tool call went on unchanged |
| `ARTEX_BUDGET=off: no budget ledger` | logged at start in mode off |

Failure lines are rate-limited: at most one line per error class per minute, and the next line says how many were
left out.

### API: `GET /api/tasks/{id}/budget`

Same authentication as the other task routes. Read-only.

| Status | When | Body |
|---|---|---|
| 200 | mode observe | the snapshot below |
| 200 | mode off | `{"mode":"off"}` and nothing else |
| 401 | no valid session or token | as for every API route |
| 404 | unknown task, or a task being deleted | `{"error":"task not found"}`. The task is looked up first, so a probe for an unknown id does no ledger work and allocates nothing |
| 503 | the request was cancelled or its deadline passed while the ledger was read | `{"error":"budget read did not complete"}`. The database reads that only this request was waiting for stop with it |

Example (shortened):

```json
{
  "mode": "observe",
  "source": "rehydrated",
  "since": "2026-11-29T08:00:00Z",
  "rehydrate_error": false,
  "tool_calls_partial": true,
  "prices_stale": false,
  "tool_calls_excluded": ["web_search"],
  "planner_round": 4,
  "task": {
    "tokens": 412000, "input_tokens": 380000, "fresh_input_tokens": 120000, "output_tokens": 32000,
    "cache_read_tokens": 260000, "cache_write_tokens": 0, "llm_calls": 57, "tool_calls": 140,
    "llm_seconds": 512.4, "cost_eur": 1.84, "cost_unknown": false
  },
  "task_limits": {"tokens": 2000000, "llm_calls": null, "tool_calls": null, "cost_eur": 5},
  "intent_limits": {"tokens": null, "llm_calls": null, "tool_calls": null, "cost_eur": null},
  "effective_intent_limits": {"tokens": 1488000, "llm_calls": null, "tool_calls": null, "cost_eur": 2.91},
  "time": {"first_run_at": "2026-11-29T07:30:00Z", "deadline_at": null, "elapsed_seconds": 1800, "remaining_seconds": null},
  "intents": [{"id": 12, "tokens": 98000, "llm_calls": 14, "tool_calls": 31, "cost_eur": 0.44, "cost_unknown": false}],
  "intents_total": 9,
  "intents_omitted": 0,
  "intents_overflow": false,
  "rounds_overflow": false,
  "crossings": [],
  "crossings_dropped": 0,
  "rows_rejected": 0
}
```

The intent entry is shortened: each intent carries the same spend fields as `task`, plus its `id`.

| Field | Meaning |
|---|---|
| `source` | `rehydrated`: rebuilt from the persisted rows, then metered live. `live_only`: nothing was rebuilt (no database, or the rebuild failed). `snapshot`: the task has no ledger in this process (never metered since the start, or evicted); the figures were computed from the persisted rows for this answer and are not kept |
| `since` | the start of this process: live counting begins here |
| `rehydrate_error` | the rebuild failed or calls were lost while it ran: the totals miss spend from before this ledger existed |
| `tool_calls_partial` | true when the rebuild found persisted rows (in `llm_usage` or `tool_usage`), or the rebuild failed: the tool figure then misses earlier calls of tools that are not catalog tools (see [After a restart](#after-a-restart)). False for a ledger whose rebuild found no rows, and for a ledger without a database |
| `prices_stale` | the profile prices could not be read; cost uses the last prices read, or is unknown |
| `task`, `intents[]` | spend per level. `cost_eur` is `null` when `cost_unknown` is true |
| `task_limits`, `intent_limits` | the configured candidate limits. **`null` means unlimited** in every limit object |
| `effective_intent_limits` | what one more intent could get now: its own limit cut by what the task has left minus the task reserve. `cost_eur` is `null` while the task cost is unknown and a task cost limit is set |
| `time` | the task clock as RFC 3339 times; `null` until the task has run, or when it has no deadline |
| `intents` | the **20 largest intents by tokens** (ties by id). `intents_total` is the number of intent meters and `intents_omitted` how many are not listed. The `task` totals always include all of them |
| `intents_overflow`, `rounds_overflow` | a task with more than 5 000 intents or 2 000 planner rounds: the rest is folded into one meter, still in the task total |
| `planner_round` | the current planner round of the task in this process |
| `crossings` | the lines reached, oldest first: `level` (`task` or `intent`), `id`, `dimension` (`tokens`, `llm_calls`, `tool_calls`, `cost_eur`), `line`, `reserve` (true for the reserve line), `spent`, `at`. `at` is `null` for a line found while rebuilding. At most 64 are kept; `crossings_dropped` counts the rest |
| `rows_rejected` | usage rows refused because a token count was negative; they are in no figure |

No prompt text, tool argument or model output is in the answer.

**Load on the database.** The answer for a task with a live ledger reads nothing but the profile prices. Without a
live ledger (`source: "snapshot"`) it runs the two seed queries (indexed by task id, 2 second timeout). The coverage
answer and the task report read the budget the same way to set `budget_would_stop`, so for such a task they run the
same seed queries. Three limits keep repeated reads cheap:

- concurrent reads of the same task share one seed, and its result is reused for 3 seconds (at most 64 tasks are
  cached);
- the profile prices are read at most once every 10 seconds per process, and concurrent readers share one read;
- a seed started by the budget API stops when the last request waiting for it goes away. A seed started by a
  coverage or report read is not tied to the request and ends at the 2 second timeout at the latest.

### After a restart

The ledger is not stored. When a task is first metered in a process (its run starts, or its first LLM or tool call
arrives) ARTEX rebuilds it from `llm_usage` and `tool_usage`, in one read-only transaction, in the background. The
calls that arrive meanwhile wait in a buffer of 256 and are counted when the rebuild is done; no LLM or tool call
waits for the database. Each LLM call is counted once, either by the rebuild or live, even when its row is inserted
while the rebuild runs ([ADR 0012](adr/0012-budget-and-coverage-ledger.md) explains how).

| Item | After a restart |
|---|---|
| Task and intent tokens, cache buckets, LLM calls, LLM time | **rebuilt** from `llm_usage` |
| Cost | **rebuilt**, at the current prices |
| Tool calls | **approximate**: only catalog tools have persisted rows (`tool_usage`), so MCP, skill and `WebFetch` calls from before the restart are missing. `tool_calls_partial` is true when the rebuild found rows or failed. A tool call that is stored while the rebuild query runs can also be counted twice. Treat the figure as an estimate |
| `web_search` calls | never counted, before or after a restart |
| Planner-round meters | **reset**: rounds restart, earlier rounds are in the task and intent totals only |
| Crossings | **reset**, found again from the rebuilt spend without a time (`at: null`) and summarised in one log line |
| A call in flight when the process died | **lost**: no usage was reported for it |
| A call whose `llm_usage` insert failed | counted until the restart, **missing** after it; the `[llmusage] insert` log line is the trace |
| Limits and mode | read again from the environment |
| Task time | unchanged (`first_run_at`, `deadline_at` are stored) |
| Coverage ledger | unchanged: it is derived when it is read |

**When the rebuild fails.** The rebuild has 2 seconds. On a timeout, a database error or a bad row the ledger stays
empty and is metered live from then on, with `source: "live_only"` and `rehydrate_error: true`, and one rate-limited
log line names the error class. This is final for that ledger: it is not retried while it lives, even if the
database is back a second later, because a second rebuild would have to be merged into live counts. A restart, or an
eviction followed by the next call, rebuilds it. Without a recorder database there is nothing to rebuild from: the
ledger is `live_only` without an error.

A revived task keeps its ledger. Deleting or archiving a task drops its ledger (archiving also deletes the task's
usage rows, so nothing could rebuild it).

### Memory bounds

- At most **512** ledgers per process. When a new one is needed at the cap, the least recently updated ledger is
  dropped: first one of a task that no longer exists, then one of a finished task, then any other, and a ledger that
  is still being rebuilt last. Dropping a running task's ledger logs one rate-limited line; its next call rebuilds it
  as after a restart.
- An API request never creates or stores a ledger.
- Per task: 5 000 intent meters, 2 000 round meters, 64 crossings, 256 buffered calls during a rebuild. Calls lost
  because the buffer was full set `rehydrate_error` and are logged.

### Not covered

- The figures are exact for **one ARTEX process per database**. Two processes on one database are not a supported
  deployment.
- Usage of a call in flight at a crash, and of a call hooked but not yet inserted when its ledger is dropped and
  rebuilt, is lost. This is not tested: there is no deterministic way to reproduce the timing.
- Cost follows the prices entered in the profiles. It was not compared with a provider invoice.
- No live model run was part of the tests: the hooks were driven directly. Whether a candidate limit is sensible
  needs real task history; use the [budget report](#budget-report).

## Budget report

`scripts/budget/report.sql` evaluates candidate limits on the LLM usage history that ARTEX already keeps in the
`llm_usage` table. It needs no new column or table, so it also works on a database written by an older release. It
is independent of the budget ledger and of `ARTEX_BUDGET`.

It changes nothing: the file is one `BEGIN READ ONLY` transaction that ends in `ROLLBACK`, and holds only `SELECT`
and `WITH` statements.

### Run it

Use a role that can read `llm_usage`, `llm_profiles`, `tasks`, `exploration_nodes`, `findings` and `assets`. A
read-only role, or a session with `default_transaction_read_only=on`, works as well.

```sh
PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=60s' psql "$ARTEX_PG_DSN" \
  -v ON_ERROR_STOP=1 \
  -v t0='2026-11-01 00:00:00+00' \
  -v task_tokens=2000000 -v task_calls=200 -v task_cost=5 \
  -v intent_tokens=500000 -v intent_calls=60 \
  -f scripts/budget/report.sql
echo "exit=$?"
```

The bundled PostgreSQL of the Docker deployment has no TCP port. Run the report inside its container, from the
directory of the compose file. `POSTGRES_PASSWORD` (and `POSTGRES_USER`, `POSTGRES_DB` if you changed them) must be
set in the shell; the first line takes them from `.env`. In `example-deployment/` the script is
`../scripts/budget/report.sql`.

```sh
set -a; . ./.env; set +a
PGPASSWORD="$POSTGRES_PASSWORD" docker compose exec -T -e PGPASSWORD \
  -e PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=60s' \
  postgres psql -U "${POSTGRES_USER:-artex}" -d "${POSTGRES_DB:-artex}" -v ON_ERROR_STOP=1 \
  -v t0='2026-11-01 00:00:00+00' \
  -v task_tokens=2000000 -v task_calls=200 -v task_cost=5 \
  -v intent_tokens=500000 -v intent_calls=60 \
  -f - < scripts/budget/report.sql
```

| Variable | Meaning |
|---|---|
| `t0` | Start of the window. Only rows from `t0` on are read. |
| `task_tokens`, `task_calls`, `task_cost` | Candidate limits for one task: tokens, LLM calls, cost in the price currency of the profiles. |
| `intent_tokens`, `intent_calls` | Candidate limits for one intent. |

**All six variables must be set.** `0` means unlimited for the five limits: that limit is never reported as reached.
A limit is reached when the spend is greater than or equal to it. Try several sets of values by running the file
again; each run is independent.

**Exit code.** Always pass `-v ON_ERROR_STOP=1`. A variable that is not set is a syntax error in the first section
that uses it: psql stops there with exit code `3`, **after the sections before it have already printed** (with
`task_tokens` missing, for example, section `0.1` is still printed). A statement timeout ends the run the same way.
Treat any non-zero exit code as "no report", whatever was printed.

**Cost of a run.** The cost grows with the window. A window of a day or a week reads `llm_usage` through its time
index. A window that covers most of the table makes PostgreSQL read all of `llm_usage` (a sequential scan) and sort
on disk; on a test database with 400 000 rows in the window, one section took about 7 seconds. On a production
database:

- start with a narrow window (a recent day or week) and widen it only if needed;
- run it off-peak;
- set a `statement_timeout`, as in the examples above, so a slow run ends instead of competing with ARTEX.

### What the sections show

Each section is introduced by a comment line `-- [id] title`.

| Section | Content |
|---|---|
| `0.1` | Coverage of the window: rows, rows with a task id, tasks, rows without an intent id or round number, rows whose status is not `ok`, rows whose cost cannot be computed, first and last row (UTC). Read this first. |
| `1.1` | One row per task: LLM calls, tokens, input and output tokens, cache buckets, cost, calls of unknown cost, LLM seconds, span in seconds, and one true or false column per task-level candidate limit. |
| `1.2` | The same per task and intent (intent 0 holds every call without an intent id), with the intent-level limit columns. |
| `1.3` | The same per task, intent and round (round 0 means no round number was recorded). |
| `1.4` | Median, 90th percentile and maximum over tasks and over intents. Use it to pick candidate limits. |
| `1.5` | Would-stop points: for every limit that was reached, the call at which the running total first reached it, the total at that call, the calls and tokens spent after it, and `facts_after`, `findings_after` and `assets_after` (below). |

**`facts_after`, `findings_after`, `assets_after`** show what a limit would have cost the task: how many facts,
findings and assets of the task were created **strictly after** the call that reached the limit. They are counts
only; no content is read. A high count means the task still produced results after that point, and the limit would
have cut them off.

- They cover the whole task, also on an intent row.
- Facts are the exploration nodes of kind `fact`, in any state. Findings are the rows of the `findings` table for the
  task.
- An asset belongs to the task when the task id is in its `task_ids`. Its creation time is when it was first stored,
  so an asset that an earlier task found first is not counted.
- A task id without a task row (for example a deleted task) gives 0.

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
- Tool calls are not stored in `llm_usage` and are not part of this report.
- Archived tasks have no rows in `llm_usage` and do not appear. A window that starts after a task began shows only
  the part of the task inside the window.
- A row count of zero means no data, not a healthy system.
- Task and profile names are printed as stored. Quote the output before it goes into a spreadsheet.

### Checking the report is read-only

The test `TestBudgetReportSQLReadOnly` in package `db` (needs PostgreSQL) inserts its own rows, runs the file,
compares the numbers and checks that the file contains no write statement and leaves the row counts unchanged.

## Coverage ledger

The coverage ledger is derived from the task graph each time it is read: goals and their evidence, confirmed
findings, intents and the asset coverage. Nothing is stored, no tool is added and no prompt changes. It is shown for
tasks with asset coverage switched on (`coverage_enabled`).

### Classes and statuses

A **risk class** is the `vulnclass` of a goal or a finding after normalisation: trimmed, lower-case, runs of white
space folded to one space. A name outside `[a-z0-9 _./+-]{1,64}` goes to the class `other`. Goal classes and finding
classes are compared only in this form, so `SQLi` and `sqli` meet, but `sqli` and `sql injection` are two classes.

Each class has one status, the first that applies:

| Status | Meaning | `basis` |
|---|---|---|
| `finding_reported` | at least one confirmed finding of the class | `derived` |
| `goal_met` | a goal of the class is marked met. This is a decision of the planner agent, which cites an evidence node; the report labels it "judged by the agent" | `agent_judged` |
| `unexamined` | neither | none |

**A missing finding never means "clean".** No status is derived from the absence of a finding. Every `unexamined`
class is in the gap list. Goals without a class are counted in `unclassified_goals` and create no class. A confirmed
finding without a class is counted under the class `other`.

### API: the `ledger` field of `GET /api/tasks/{id}/coverage`

The coverage answer keeps all its fields, byte for byte, and gains two:

- `ledger`: the coverage ledger, when it could be built;
- `ledger_error`: `"coverage ledger unavailable"` when it could not. The answer is still 200 with the asset coverage,
  and the server logs `[coverage] ledger of task <id> unavailable: ...`. The ledger is never dropped silently.

With asset coverage off the answer stays `{"enabled":false,...}`, without either field.

```json
"ledger": {
  "classes": [
    {"class": "idor", "status": "unexamined", "findings": 0, "goals": 2, "goals_met": 0, "evidence_ids": []},
    {"class": "sqli", "status": "finding_reported", "basis": "derived", "findings": 2, "goals": 1, "goals_met": 0, "evidence_ids": []},
    {"class": "xss", "status": "goal_met", "basis": "agent_judged", "findings": 0, "goals": 1, "goals_met": 1, "evidence_ids": [311]}
  ],
  "gaps": ["idor"],
  "unclassified_goals": 1,
  "intents": {"by_state": {"done": 14, "exhausted": 2, "open": 1}, "left_open": 3},
  "assets": {"denominator": 40, "tested": 31},
  "completeness": "in_progress",
  "budget_would_stop": false,
  "caveat": "The run has not finished. Classes listed as unexamined have not been examined yet; no finding does not mean no issue."
}
```

- Classes are sorted by name. `evidence_ids` are the evidence nodes of the met goals of the class.
- `intents.left_open` is the sum of the intents in the states `exhausted`, `blocked`, `stopped`, `open` and `paused`.
- `budget_would_stop` is true when the budget ledger of the task shows a reached limit (a reserve line does not
  count). It is an observation, not an end reason. It is always false in mode off. For a task without a live ledger
  in this process it is computed from the persisted rows, as for `source: "snapshot"`, so a limit that the persisted
  spend already reached counts. If that rebuild fails, it is false.

### Completeness and its caveat

`completeness` describes the run the ledger belongs to, and `caveat` is the sentence that goes with it:

| `completeness` | When | Caveat |
|---|---|---|
| `complete` | task status `done` | "The run finished. Coverage shows what the run examined; no finding does not mean no issue." When it finished after its deadline: "The run finished after its deadline. ..." |
| `timeout` | status `timeout` | "The run ended at its time limit. Classes listed as unexamined were not examined before it ended; no finding does not mean no issue." |
| `failed` | status `failed` | "The run failed before it finished. Classes listed as unexamined were not examined; no finding does not mean no issue." |
| `paused` | task paused | "The run is paused. Classes listed as unexamined have not been examined yet; no finding does not mean no issue." |
| `in_progress` | anything else | "The run has not finished. Classes listed as unexamined have not been examined yet; no finding does not mean no issue." |

When `budget_would_stop` is true the caveat ends with "A candidate budget limit was crossed during the run
(observation only, nothing was stopped)." The value of `completeness` does not change.

### The "Coverage and completeness" section of the report

The Markdown report (`GET /api/report?task=<id>`) of a task with asset coverage on ends with the section
**Coverage and completeness**:

```markdown
## Coverage and completeness

- Run: **in_progress**. The run has not finished. Classes listed as unexamined have not been examined yet; no finding does not mean no issue.
- Assets tested: 31 of 40 in scope
- Intents left open: 3
- Goals without a risk class: 1 (no class obligation)

- `idor`: not examined: no finding does not mean no issue
- `sqli`: finding reported (2 confirmed)
- `xss`: goal met (judged by the agent), evidence nodes 311
```

- Classes are listed in name order, at most 200 lines, then `- ... and N more`.
- A task without classes gets "_No risk classes are recorded for this task._".
- When the ledger cannot be loaded the section says "_Status: coverage ledger unavailable. It could not be loaded,
  so this report says nothing about what was examined._" instead of being left out, and the server logs
  `[report] coverage ledger of task <id> unavailable: ...`.
- Only numbers, ids, class names and statuses are written; no goal text.

Read the run line first: on a run that is not `complete`, an `unexamined` class may simply not have been reached.

## Switching off and rollback

- `ARTEX_BUDGET=off` and a restart: no hook is installed, no ledger is kept, the budget API answers `{"mode":"off"}`
  and `budget_would_stop` is always false. Nothing else changes, because the ledger never changed a run.
- The coverage ledger has no switch of its own. It is read-only; going back to the previous image removes the
  `ledger` field and the report section.
- Neither feature adds a table, a column or a migration, so the previous image runs on the same database unchanged.
