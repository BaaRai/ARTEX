# A2 — blind independent validator (foundation slice)

A1 (`docs/FINDING_ASSERTIONS.md`) makes the machine verdict deterministic. A2
adds the independent worker that actually runs the experiments those assertions
describe. This document describes the contract landed by the first slice;
worker orchestration is still to come.

## Trust boundary

The validator receives `db.BlindValidatorContext`: finding/task IDs, target
asset IDs, bound traffic IDs and roles, and A1 assertion specs. It does **not**
receive the finder's summary, name, severity, evidence, report,
counterevidence, confidence rationale, POE claim, verification note, traffic
notes, response bodies or headers. The projection is an allow-list, so adding
a new finding field cannot silently leak narrative into the validator.

The validator runs under the task's own sandbox, scope and intercept rules: it
must replay captured traffic through the recording proxy and `target_gate`,
bind new baseline and verification snapshots, and report the IDs it executed.

## Verdict contract

`finding_validator_verdicts` stores `agree | reject | inconclusive`, a reason,
and the baseline/verification traffic IDs the validator executed. Writing a
verdict also creates a confirmed fact node and a structural
`validator --validates--> finding` edge, so a rejection is visible in the task
graph and the raw candidate finding is never deleted. A finder cannot record a
verdict on its own finding (`db.ErrSelfValidation`).

`server.applyValidatorGate` folds the latest verdict into the machine verdict:

- `reject` / `inconclusive` always withhold `verified`;
- `agree` counts only when both named traffic IDs are bound to the finding with
  the `baseline` and `verification` roles;
- assertion-backed findings require a validator verdict at all — an A1 pass
  alone no longer promotes a finding;
- the gate can withhold verification but never grants it: A1 (or the legacy S1
  path for findings without assertions) still decides the underlying verdict.

The reason is written to `findings.verification_note` through the existing
`SetFindingVerification` path. `findings.status` (human disposition) and
`poe_level` remain separate from the machine verdict.

## Still to land

1. Create a `validator` worker role / `intent.kind=validate` with a blinding
   projection at trigger time, fired from `report_finding` before the reporter
   finalises its Markdown report.
2. Give that worker the replay/bind tools and a prompt that forbids trusting
   finder prose, then wire `RecordFindingValidatorVerdict` to its machine
   output.
3. Extend the gate to legacy S1 findings once validator coverage is complete,
   and expose validator verdicts in the findings detail UI and export.

Migration `0040_finding_validator_verdicts.sql` adds the table and extends the
`exploration_edges.rel` check with `validates`; `covers` and `validates` are
both treated as structural (non-causal) by the cold-graph projection.
