# Scenario presets (Lab / Client engagement / Bug bounty)

A scenario preset is a named, reviewable starting point chosen when a task is
created. It bundles knobs ARTEX already has — the noise profile, Turbo mode
(approvals), the task timeout and the run-budget caps — so the operator does
not have to remember the safe combination for each engagement context. It adds
no new enforcement machinery.

**A preset never touches scope, target authorization, the target gate or
sandbox egress policy.** Those stay exactly as configured, in every preset,
Lab included: out of scope stays out of scope.

Selecting no preset (the default) is today's behavior, byte for byte: nothing
is recorded on the task and no knob changes.

## The presets

| | Lab | Client engagement | Bug bounty |
|---|---|---|---|
| Intent | Own or disposable target, maximize coverage | Authorized test, protect production | Third-party program scope, protect the account |
| Noise profile | `aggressive` (20 rps/host) | `quiet` (2 rps/host) | `quiet` (2 rps/host) |
| Approvals (Turbo) | On — accepted automatically, recorded as Turbo decisions | Off — every approval waits for the operator | Off — every approval waits for the operator |
| Task timeout | No limit | 4 h | 2 h |
| Task budget cap | 5,000,000 tokens / 500 turns | 1,000,000 tokens / 200 turns | 500,000 tokens / 100 turns |
| Per-worker (intent) budget cap | 500,000 tokens / 50 turns | 200,000 tokens / 30 turns | 100,000 tokens / 20 turns |
| Cost cap | — | — | — |

Budget caps are sized against the estimator defaults (one worker run
≈ 50k tokens / 10 turns). No preset invents a cost cap: the currency amount
stays the operator's `ARTEX_TASK_BUDGET_COST` / `ARTEX_INTENT_BUDGET_COST`
setting. `GET /api/scenario-presets` returns these exact values; the creation
form shows them before anything is applied.

## How each knob is applied

- **Turbo and timeout** are per-task fields. Applying a preset sets them at
  creation; the form shows the values and they stay editable.
- **Budget caps** intersect with the env-configured budgets
  (`ARTEX_TASK_BUDGET_*` / `ARTEX_INTENT_BUDGET_*`) dimension by dimension when
  the task's budget ledger is created. A preset can only tighten a task's
  budget, never loosen the operator's env caps — and the env caps can only
  tighten the preset. With neither set, there is no budget, as today.
- **Noise** is a process-wide setting (`noise_profile` /
  `ARTEX_NOISE_PROFILE`), so a task's recorded profile combines with it as the
  **stricter of the two**. A Client/Bug bounty task paces `quiet` even when
  the global setting is `off`; a Lab task under a global `quiet` setting still
  paces `quiet` — a preset can tighten pacing for its own task, never loosen
  the operator's global setting. Preset traffic also counts against the
  global per-host pacing caps, so it never adds a slot or token bucket on
  top of them. The effective profile drives the planner/
  worker scanner guidance and the pacing of platform-owned requests that know
  their task (WebFetch, the http custom tools). Recording-proxy pacing of Bash
  traffic stays on the global profile; the prompt's scanner flags remain the
  brake there, as today.

## Customized presets and the recorded bundle

A preset is a starting point, not a lock. Explicit values at creation (the
form's Turbo/timeout fields, or `scenario_overrides` in the API) win over the
bundle, and flipping Turbo or extending/clearing the timeout afterwards
updates the recorded bundle. Whenever the final values deviate from the
preset, the task shows as e.g. **"Client engagement (customized)"** so the
deviation stays visible.

The chosen preset and the final bundle values are recorded on the task
(`scenario_preset`, `scenario_preset_customized`,
`scenario_preset_bundle`) and returned by the task API, so a report or audit
can state under which posture the run happened.

## API

```json
POST /api/tasks
{
  "description": "...",
  "goal": "...",
  "scenario_preset": "bug_bounty"
}
```

An explicit `timeout_seconds` (including `0`, no limit) or `turbo` field
wins over the bundle; omitting them keeps the preset values. Optional
per-knob replacements go in `scenario_overrides` (same field names
as the bundle: `noise_profile`, `turbo`, `timeout_seconds`,
`budget_task_tokens`, `budget_task_turns`, `budget_task_cost_micros`,
`budget_intent_tokens`, `budget_intent_turns`,
`budget_intent_cost_micros`). A budget dimension of `0` is uncapped and a
timeout of `0` is no limit. An unknown preset name, or overrides without a
preset, is a `400`.

User-defined presets ("save my current bundle") are not included; the three
built-ins cover the common contexts and prove the mechanism.
