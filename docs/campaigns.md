# Multi-target campaigns (design + Phase 1 MVP)

Issue: #2087. Status: Phase 1 backend implemented as described here; UI and
Phase 2 items are explicit cuts (see "Cuts").

## Problem

Testing several authorized targets means creating and babysitting each task by
hand: same objective, same settings, repeated N times, started one by one,
results scattered. A campaign groups tasks that share an objective/template
and posture, one task per target, with orchestration **on top of the existing
task engine** — not a second engine. Tasks remain first-class: a campaign task
can be opened, paused, resumed or deleted through the normal task endpoints
without breaking the campaign record.

## Principles (non-negotiable)

1. **Scope safety is per-target.** Campaign settings bundle posture
   (approvals, budgets, timeout, LLM chain), never authorization. No target
   inherits scope from another target or from the campaign. Each target's
   scope is validated individually before anything starts; an invalid target
   blocks only itself, with a clear error, and never widens a sibling.
2. **Confirmation before start.** Creating a campaign starts nothing. The
   operator first gets a confirmation summary (every target with its scope,
   the shared settings, per-target budget and campaign ceiling, stagger and
   concurrency cap) and only an explicit start begins admission.
3. **Failure isolation.** One target's task failing, being paused by the
   operator, or failing to be created never cancels or blocks siblings.
4. **Budgets are per-target with a campaign ceiling.** One runaway target
   cannot consume the whole engagement budget.

## Data model

Two tables (migration `0050_campaigns.sql`, mirrored idempotently in
`db/schema.sql`):

- `campaigns`: name, objective text (description + goal, snapshotted from a
  task template when `template_id` is given), shared posture
  (`llm_profile_ids` JSONB, template `intercept_rules` snapshot,
  `timeout_seconds`, `target_gate`, `turbo` — default **off** for campaigns,
  unlike single-task creation, so auto-approval is never amplified across
  targets by accident),
  orchestration (`stagger_seconds`, `max_concurrent`),
  budgets (`per_target_budget_micros`, `campaign_budget_micros`; 0 = no cap,
  micro-units as in `llm_usage` cost accounting, 1_000_000 = 1.00),
  `status` (`draft|running|paused|cancelled|completed`), `pause_reason`,
  timestamps, `last_admitted_at` (stagger clock).
- `campaign_targets`: campaign FK (cascade), position, raw `target` as typed,
  validated `scope_kind` (`subdomain` exact host | `ip` single host) and
  `scope_value`, `state`
  (`pending|blocked|running|paused|budget_exceeded|failed|cancelled|done`),
  `task_id` FK (`ON DELETE SET NULL`, so deleting a task never breaks the
  campaign), `accounting_task_id` (the admitted task id retained without an
  FK, so a deleted task's `llm_usage` spend still counts toward budgets and
  the rollup), `admission_pending` / `pause_pending` markers (unfinished
  admission / unfinished campaign pause, retried by the scheduler —
  including clearing an admission marker whose target was parked or whose
  campaign was cancelled, and finishing a pause whose local process
  cleanup did not complete), `admission_launched` (recorded after scope
  seeding, before launch, so recovery never relaunches a task the
  operator paused after a successful launch whose marker clear failed),
  `pause_pending_state` (the label a deferred stop records once it
  succeeds, e.g. `budget_exceeded`), `error`, `started_at`.

The campaign row is the record; the task row stays the unit of execution.
Deleting a campaign deletes only the campaign/target rows, never tasks.

## Scope validation

A target is one exact host: a hostname or a single IP, optionally as an
`http(s)://` URL (the host is extracted; the URL is kept for the goal text).
Validation mirrors the guardrails of the existing initial-scope seeding
(`db/initial_scope.go`): no wildcards, no CIDR ranges, no localhost /
`.localhost` / `localdomain` aliases, no userinfo, no whitespace or path
tricks in a bare host. Anything else marks that one target `blocked` with the
reason; the rest of the campaign is unaffected.

On admission the task is created through the same manager path as
`POST /api/tasks`, but durably **paused** and attached to the target in the
same transaction (`admission_pending` set), then the target's exact-host
operator scope is seeded with the existing `SeedInitialGoalOperatorScope`
(which additionally applies block rules and hard-deny prefixes) and only then
launched. A crash anywhere before launch therefore leaves a non-runnable,
attached task the scheduler finishes admitting (or parks) — never an
unattached, unscoped task that a restart would run, and never a second task
for the same target; individual resume — and every other revive route
(goal add/edit, rerun, follow-up), which share the same admission gate —
is refused while admission is pending and the task has not been launched
yet. If seeding refuses (e.g. a block rule covers the host), the target
is marked `blocked` and its task stays paused before launch — the campaign
never launches a task whose declared target could not be scoped. Note the scope row is the coverage/declared scope; the
enforcement layers (target gate, egress policy, block rules) are unchanged
and still apply per task exactly as for a hand-created task.

## Orchestration

A single scheduler goroutine ticks every few seconds over `running`
campaigns. Each tick, per campaign, in order:

1. **Reconcile target states** from their tasks (terminal task → `done`;
   operator-paused task stays `running` from the campaign's point of view —
   the campaign does not fight individual task control, it just does not
   count a paused task against the concurrency cap).
2. **Budget enforcement.** Spend is read from the existing `llm_usage`
   ledger (`TaskLLMSpendWithCost`), priced at the LLM profiles'
   *current* prices: editing a profile's prices revalues already-recorded
   usage for budget decisions (there is no per-call price snapshot yet).
   A running target at/over its per-target
   budget is paused and marked `budget_exceeded`; siblings continue. If
   aggregate spend reaches the campaign ceiling, every active attached task
   is paused — including one resumed individually past its per-target budget
   (the individual override covers the per-target budget, never the ceiling;
   such tasks also count against `max_concurrent`) — and the campaign moves
   to `paused` with `pause_reason='campaign_budget'`. Unknown spend (a
   failed ledger read) is never treated as zero: a budgeted campaign makes
   no budget/admission decision that tick. A target whose task was deleted
   is marked `failed` (its spend still counts via `accounting_task_id`), so
   siblings are never stalled behind it or given a replacement task. Enforcement granularity is the tick
   (seconds), not per-LLM-call; the existing env-level run budgets
   (`agent.BudgetLedger`) still apply inside each task unchanged.
3. **Admission.** While `running targets < max_concurrent` and the stagger
   clock allows (`now >= last_admitted_at + stagger_seconds`; the first
   admission is immediate), admit the next `pending` target: create its task
   with the shared posture, seed its scope, launch it through the existing
   `launchTask` path (which itself goes through the global concurrency
   admission queue — the campaign cap is an additional, stricter limit, never
   a bypass). A creation failure marks only that target `failed`.
4. **Completion.** When every target is in a terminal campaign state
   (`done|blocked|failed|cancelled|budget_exceeded`) the campaign becomes
   `completed`.

The decision logic (who may start, who must pause for budget, when the
campaign is complete) is a pure function in the `campaign` package over a
snapshot, unit-tested with fakes — no LLM, no network, no database. The
server layer only executes the decisions through existing task controls
(`applyTaskControl`, `launchTask`).

### Pause / resume / cancel

- **Pause** (`running → paused`): stops admission and pauses every active
  attached task, whatever its label (marked `paused`, i.e. paused *by the
  campaign*; `blocked`/`budget_exceeded` labels are preserved). A target the
  operator had already paused individually is left alone and not marked. If
  a task cannot be paused, its label is kept, `pause_pending` is set, the
  scheduler retries it even though the campaign is no longer running, and
  the API reports the partial failure instead of a clean pause.
- **Resume** (`paused → running`): campaign-paused targets return to
  `pending`-resume and are re-admitted subject to the same stagger and
  concurrency cap, so a resume does not spike load either. Budget-exceeded
  targets are not resumed automatically; the operator can resume that task
  individually (individual control always works) or raise the budget in a
  future phase. A successful individual admission consumes any deferred
  campaign stop recorded for that target (recording its outcome label,
  e.g. `budget_exceeded`), so the scheduler retry never pauses the new
  execution; the one exception is a campaign parked at its budget
  ceiling, whose deferred stop cannot be overridden individually. While
  a campaign stop or its local cleanup is unfinished, the target keeps
  its concurrency slot even if its task already reads paused.
- **Cancel** (`draft|running|paused → cancelled`): pending targets become
  `cancelled`; attached targets are recorded `cancelled` only once their
  task is actually paused, already paused, or terminal (tasks are never
  deleted — findings and spend stay inspectable), with the same
  `pause_pending` retry and partial-failure reporting as pause. No further
  admission. Terminal campaigns cannot be cancelled.

## API (Phase 1)

All authenticated, same permission as task creation:

- `POST /api/campaigns/preview` — validate + confirmation summary, creates
  nothing. Per target: raw target, normalized scope, valid/blocked + reason,
  budget; plus shared settings, totals, stagger/concurrency, warnings
  (e.g. unpriced LLM profiles make cost budgets count 0).
- `POST /api/campaigns` — create in `draft` (starts nothing), returns the
  same summary plus ids. Blocked targets are stored as `blocked`.
- `GET /api/campaigns`, `GET /api/campaigns/{id}` — aggregate view:
  per-target state/task/status/spend/findings count, campaign totals
  (spend, findings, counts by state).
- `POST /api/campaigns/{id}/start|pause|resume|cancel`.

## Cuts (explicit, Phase 1)

- **No UI.** Backend + API only; the confirmation summary is an endpoint a UI
  can render. (Largest remaining Phase 1 item.)
- **No per-task noise profile.** Noise is a global setting today
  (`noise_profile`); the preview reports the current global profile instead
  of pretending a per-campaign value applies. Per-task noise needs engine
  work and its own change.
- **Budget enforcement is tick-granular** (pause at/over cap), not a
  pre-call reservation inside the engine budget ledger.
- **No budget editing after creation** (so a campaign paused at its ceiling
  can only be cancelled, not resumed past the ceiling, until editing lands),
  no adding targets to a live campaign,
  no detach endpoint (deleting/pausing the task individually already works;
  the campaign record tolerates it).
- **Phase 2** (unchanged from the issue): aggregate report, cross-target
  dedup hints, scheduling/recurrence.
