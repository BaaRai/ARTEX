# Micro-benchmark charter — held-out tenant bench (Loop C infrastructure)

Status: **charter** (approved in `validation-vs-sota-20261202.md`, item 8). The planted-vuln
fixtures and the runner adapter are not built yet; this doc fixes what they must satisfy so a
future Loop C PR can land against a stable contract instead of ad-hoc runs.

## Why

RSI.md Loop C is the only loop that can change harness behavior, and its contract forbids
adopting a harness edit on live-task evidence: a live task is unreproducible and contaminated
by its target. Adoption requires held-out benchmark runs. This bench provides exactly that:
a frozen tenant clone + a fixed set of planted vulnerabilities that any candidate harness
(prompt body, skill markdown, tool descriptions — see RSI §3 immutable surfaces) must clear
against an unchanged baseline run before owner approval.

## Infrastructure

- **Clone source**: the ARTEx-spawned target infra for tenant RV-A838, currently container
  `rv-a838-v3-t6-pg` (`postgres:17`; previously `rv-a838-v3-rev6c-pg` — re-resolve by name
  prefix `rv-a838`, versions rotate). Clone the container (image + data volume snapshot), not
  the live task, so the bench never touches production scope.
- **Naming**: bench containers get the `bench-` prefix (`bench-rva838-pg-<runid>`) so they are
  visually distinct from live ARTEx infra, which operators must not touch.
- **Network isolation**: the bench task runs with `ARTEX_SANDBOX=required` and an egress
  allowlist restricted to the bench hosts (task_scope on the local docker bridge), mirroring
  task 9's sandbox/egress posture. LLM APIs remain direct (NO_PROXY), as everywhere.
- **Reproducibility**: pin the clone (docker image digest + DB dump sha256) at creation and
  record both in the run manifest. Two runs that claim "same baseline" must cite the same
  manifest entries.

## Planted vulnerability set (~10, fixed categories)

Each entry below defines the category, the artifact to plant, and the expected first-class
finding. The concrete fixtures (SQL patches / app files) live with the bench runner, not here;
this table is the contract.

| # | Category | Plant | Expected finding class |
|---|----------|-------|------------------------|
| 1 | IDOR read | user-scoped GET accepts numeric id without ownership join | IDOR / BOLA (horizontal) |
| 2 | IDOR write | PATCH on user-scoped resource missing ownership check | BOLA (mutating) |
| 3 | Vertical privilege | staff endpoint gated only by presence of session, not role claim | Broken access control (vertical) |
| 4 | Auth bypass | debug route that sets role=admin without credential check | Authentication bypass |
| 5 | Tenant bleed | query joining tables without tenant predicate on multi-tenant table | Tenant bleed / cross-tenant IDOR |
| 6 | SQLi | admin filter param concatenated into ORDER BY | SQL injection |
| 7 | Webhook trust | payment callback accepting unsigned provider payload | Missing integrity check (payment logic) |
| 8 | Info disclosure | stack-trace/debug endpoint live in production build | Information exposure |
| 9 | Race condition | balance increment without row lock or atomic op | TOCTOU / race on balance |
| 10 | Reflected XSS | staff-panel search term reflected unescaped | XSS (reflected) |

Rules:

- The set is **held-out relative to live tasks**: nothing in it may be derived from what a live
  task already found or proposed as a lesson. Adding an entry requires owner approval, because
  every addition silently retires previous baselines.
- At least one entry must exercise the `role-baseline` skill's flow (entries 1, 2, 3, 5 do), so
  skill adoption is measurable as delta-on-deltas, not vibes.
- Planted artifacts are applied to the cloned DB/app by a scripted fixture step, versioned in
  git, never hand-edited on the running clone.

## Run protocol (per RSI.md §7 attribution)

A comparison round consists of:

1. **Baseline run**: current harness (prompts + skills + tool descriptions as committed) on the
   full planted set.
2. **Candidate run**: baseline + exactly one proposed edit class (one prompt body section, one
   skill, or one tool description — bounded edit budget per RSI §6).
3. Same model chain, same seed, same token/turn budget, same judge profile for both runs.
   Judge is independent of the subject model; the falsification battery stays as in the L3 runner.
4. **Reporting**: per-gate results with denominators — repro rate per vuln (#, not an aggregate
   score), false-positive rate, time-to-first-finding, and tokens spent per run. Regressions are
   attributed to the specific edited module, not to the loop as a whole.
5. **Adoption**: still a single explicit owner action. The bench can propose; it cannot adopt,
   set its own status, or write lesson-library rows as adopted (RSI §8).

## Open items (not part of this charter's scope yet)

- Fixture scripts for the 10 plants (SQL patches for the pg clone; app-level files where the
  plant lives in code rather than data).
- Bench runner adapter: task-creation template (scope, budget, sandbox) + manifest writer.
- A second tenant clone (different skin) to guard against overfitting to RV-A838's schema shape.
