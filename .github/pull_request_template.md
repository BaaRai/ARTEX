# ARTEX pull request: [one focused change]

<!-- Leave a box unchecked until its evidence is attached. Use PASS / FAIL / NOT RUN
     for gates. Explain N/A for conditional checks. A required check that was
     skipped, not run, or cannot be traced to the candidate SHA blocks merge. -->

## 1. Change and scope

- **Issue / related PRs:**
- **ARTEX base SHA / candidate SHA:**
- **Upstream repo, SHA, and source paths:** <!-- N/A if not a port -->
- **Behavior before:**
- **Behavior after:**
- **Not changing:**
- **Classification:** <!-- C1 external tool · C2 built-in tool · C3 orchestration ·
  C4 interception · C5 state · C6 sidecar · C7 skills · C8 UI · C9 provider -->
- **Existing ARTEX seam (`file:line`, symbol):**
- **Execution owner and write-back path:**

## 2. Acceptance and disable contract

| Contract | Expected result | Evidence |
|---|---|---|
| Feature works | Given [input], observe [independent result] | |
| Negative case | Given [rejection/error input], observe [expected failure and absence of side effects] | |
| Feature off | Existing behavior matches the pinned base | |
| Feature on | Only these predeclared differences occur: [list] | |
| Disable after use | No new feature work or feature-specific writes after [cutoff]; baseline protections remain active | |

- **Default on fresh install / upgrade:**
- **Enable / live-disable control and required operator permission:**
- **In-flight work on disable:** <!-- Drain or cancel; state the cutoff and how it is observed. -->
- **State retained after disable:** <!-- Include schema, history and retention. Disable must not require a DB restore. -->
- **Baseline fixture and normalization:** <!-- Declare exclusions such as timestamps or generated IDs. Do not normalize away policy decisions, graph/evidence links, or execution counts. -->

## 3. Verification gates

**Evidence environment:** [OS, Go/PostgreSQL versions, image digests, fixture revision, effective configuration]. Attach sanitized logs and receipts. Record skips explicitly; do not attach secrets or sensitive payloads.

### Gate A — Unit and storage contracts

**Status:** [PASS / FAIL / NOT RUN]  
**Evidence:** [candidate SHA, command, run/log link, exit code, skips]

- [ ] `go test -count=1 -p 1 ./...` passes. Required PostgreSQL tests ran with a configured `ARTEX_PG_DSN`.
- [ ] Tests cover changed behavior, rejection, and applicable bounds and cancellation.
- [ ] **If schema changes:** fresh install, upgrade from the supported base, and second startup pass. Attach `schema_migrations` version, filename, and matching file SHA-256. Verify existing records and archive/restore behavior.
- [ ] **If secrets or tool execution change:** verify the actual execution path, wrong-key failure, rejection of masked-secret reuse after a destination/kind change, and a canary check for exposure outside the intended secret boundary.

**Fail if:** a required test was skipped, an upgrade changes existing relationships, the migration reapplies or its checksum differs, or a secret canary escapes its intended boundary.

### Gate B — Isolation and race

**Status:** [PASS / FAIL / NOT RUN]  
**Evidence:** [race log, startup isolation log, worker/proxy receipts, cleanup result]

- [ ] `go test -count=1 -race ./sandbox ./agent ./server` passes.
- [ ] Startup `IsolationSelfTest` passes with bypasses off.
- [ ] Required-sandbox fixture confirms the expected execution identity, no worker access to keys/panel/DB, an allowed fixture receipt, **zero** receipts for denied egress, and cleanup of owned resources.
- [ ] **If a sidecar is added or changed:** verify network separation, required authentication, and safe removal without breaking the panel.

**Fail if:** there is a race, an isolation bypass, execution in the wrong process/container, a denied fixture receipt, or an owned resource left behind.

### Gate C — Feature acceptance

**Status:** [PASS / FAIL / NOT RUN]  
**Evidence:** [acceptance test log, manual E2E run, independent receipt/query]

- [ ] Spec-derived acceptance tests pass.
- [ ] A manual end-to-end run records the input, observed result, and independent proof. Include success and one meaningful rejection or failure.
- [ ] **If UI changes:** attach a screenshot of the actual changed surface. **If provider wire format changes:** attach profile save/load and live connection-test results.

**Fail if:** compilation, mock output, a success flag, or a screenshot alone is the only proof the feature works.

### Gate D — Regression with feature off and on

**Status:** [PASS / FAIL / NOT RUN]  
**Evidence:** [base artifact, candidate-off log, candidate-on log, canonical diff, graph/evidence queries]

- [ ] Full Go suite passes in both modes; attach the effective setting for each run.
- [ ] The existing benign planner → intent → worker → graph write-back → finding-with-evidence fixture passes in both modes. Verify the finding's intent provenance, asset anchors, and evidence links.
- [ ] Feature **off**: canonical output matches the pinned base. Feature **on**: only predeclared differences appear. Scope-negative fixture still receives zero requests.

**Fail if:** either mode was not exercised, an unrelated output or policy decision changes, a graph/evidence link is broken, or a denied action reaches the fixture.

### Gate E — Disable after use

**Status:** [PASS / FAIL / NOT RUN]  
**Evidence:** [enable/exercise/disable log, post-disable regression log, comparison against off baseline]

- [ ] Enable → exercise → live-disable on the **same upgraded database**. Verify the documented drain/cancel behavior and cutoff.
- [ ] Rerun Gate D's regression workload with the feature disabled. Canonical output is byte-identical to the off baseline, and no new feature-specific work or records appear after the cutoff.
- [ ] Disable requires no DB restore, destructive migration, or reduction in baseline protections. Any binary downgrade claim has separate evidence.

**Fail if:** work continues beyond the cutoff, baseline behavior differs, or rollback depends on restoring data.

### Gate F — Architecture and review

**Status:** [PASS / FAIL / NOT RUN]  
**Evidence:** [final candidate SHA, invariant matrix, diffstat, review notes]

| Invariant | Evidence required | `file:line` + test/artifact | PASS / FAIL / N/A |
|---|---|---|---|
| I1 — Planner owns autonomous intents | No worker, hook, or sidecar gains autonomous intent-authoring authority. | | |
| I2 — Trusted code owns graph writes | Observations use validated handlers; trusted code owns parent/anchor links, dedup keys, and task ownership. | | |
| I3 — Sandbox and secrets stay isolated | No panel-side agent command execution, worker DB/key route, or worker env/argv secret transport. | | |
| I4 — Existing guards remain authoritative | Direct and deferred calls preserve applicable deny, approval, scope, and budget checks. | | |
| I5 — Operators grant egress | Agent-authored inventory or scope cannot grant egress; verify revocation if grants change. | | |
| I6 — State changes are additive | Numbered, checksum-verified migration if applicable; no edits to released migrations or broken anchor/provenance/archive contracts. | | |
| I7 — Risky behavior is opt-in | Off on fresh install and upgrade; live disable demonstrated without lowering baseline protections. | | |

- [ ] One independently reviewable subsystem; ≤2,500 changed lines and ≤15 changed files for this PR; no more than seven open PRs per contributor.
- [ ] Security, concurrency, and database paths flagged for line-by-line review. Related PRs and merge dependencies listed.
- [ ] Every N/A is justified. Evidence applies to the final candidate SHA; affected gates were rerun after the last change.

**Fail if:** a required invariant is unsupported, review scope is exceeded, or evidence is stale.

## 4. Merge sign-off

- [ ] **AC1:** Feature works as specified — Gates A and C.
- [ ] **AC2:** No regression observed in the covered behavior — Gates A, B, and D.
- [ ] **AC3:** Architecture and security invariants hold — Gate F.
- [ ] **AC4:** Live disable restores baseline behavior — Gate E.
- [ ] **AC5:** Change is focused and reviewable — Gate F.

**Reviewer / final candidate SHA:**
