# The life of a task: draft, run, stop

This document covers the three lifecycle changes that ship together: a task can
be prepared as a draft (#1590), a task's company scope can be set and approved
from the UI (#1679), and a task can be stopped when it stops producing findings
(#2055). They are one story because they are the three points at which an
operator decides what a task is allowed to do and when it is no longer worth
doing: before it starts, what it is attached to, and when it ends.

## Draft state (#1590)

A draft is a task row in the pre-run `draft` status. It is created exactly like a
normal task, with the same relations, credentials and rules, and nothing of it
runs:

- `POST /api/tasks` with `draft: true` writes the row and skips the initial scope
  seed, goal decomposition, admission and launch.
- `PATCH /api/tasks/{id}/draft` edits the name, description, goal and timeout
  while the row is a draft. These are the fields a create cannot change
  afterwards, which is the whole point of the state.
- `POST /api/tasks/{id}/start` validates the goal with the same gate a create
  uses, checks the sandbox, seeds the initial scope and calls the same
  `launchTask` a create calls.

The transition is one statement:

```sql
UPDATE tasks SET status='created'
WHERE id=$1 AND deleted_at IS NULL AND status='draft'
RETURNING ...
```

The guard is the concurrency control. Two starts cannot both match the row, so
the loser matches nothing, answers 409 and never launches a second copy of the
task. The same guard protects a draft edit: a save that races a start changes
nothing instead of overwriting a running task's description.

### A draft is inert everywhere

The hard part is not the state, it is every place that assumes a non-terminal
task is live. Each of these checks the status first:

| Path | Why it matters |
| --- | --- |
| restart resume (`runTasksAfterReload`) | a draft has no run to restore |
| deadline coordinator | no first run means no deadline |
| `occupiesConcurrencySlot` | a draft must not hold a running slot |
| LLM-unavailable parking | a draft must not be enqueued for admission |
| `reconcileConcurrency` | the same, for the FIFO path |
| `setActive` | opening a draft in the UI must not start the engine |
| pause/resume control | a draft has nothing to pause; start is its only action |
| `resolvedTaskStatus` | a draft reports `draft`, never a derived `created` |

`TestDraftTaskStaysDraftUntilStarted` covers the database half of the guard:
the row is listed, the edit lands, the first start wins, and the second start and
a late edit match no row.

## Company scope from the UI (#1679)

The task list filters on `task_scope` rows of kind `company`, and asset
attribution reads the same rows. Until now the only ways to create one were
`company_ids` at creation or a hand-written row, and the hand-written one
disappeared from the filter after a restart because nothing refreshed the live
task.

`GET`, `POST` and `DELETE` on `/api/tasks/{id}/companies` list the links with
their approval state, attach a company (or approve the link already there), and
remove one. Every write refreshes the live task, so the filter and attribution
see it without a restart. Attaching the same company twice is a no-op rather than
a second row: the table has no unique key on the pair, and two rows would double
that company's scope in every aggregate.

## Stagnation stop (#2055)

The only brake a task had was `timeout_seconds`. A reported run spent 78 hours
and about a million input tokens after its final finding. The policy adds a
second brake beside the clock: stop after N quiet minutes since the last finding,
after N input tokens spent since it, or both.

It is **off by default**, and that is a deliberate decision, not caution. The
reporter's own follow-up measured runs that went quiet for 41 and 56 hours and
then produced findings again; a house default would have cut work that was still
paying off. An enabled policy with no threshold normalizes to off rather than
stopping on the first check.

`db.EvaluateStagnation` is a pure function of the policy, the sample and the
clock, so the thresholds are tested without a task or a database. The sample
comes from the tables that own the facts: the newest `findings` row for the task,
and `llm_usage` input tokens after it. The stop is the same guarded transition
the rest of the lifecycle uses, it records `end_reason='stagnation'` and the stop
time in that one statement, and it writes one activity entry naming the measured
value and the limit. That entry is what makes the stop explainable later.

This is not the traffic frontier stagnation in `server/stagnation.go`: that warns
a planner about an exhausted direction. This ends the task's run.

## What this does not change

- No enforcement, proxy or gate behaviour changes.
- A draft is not a security boundary: starting one runs exactly the checks a
  create runs.
- The stagnation policy cannot be turned on globally; it is per task by design.
