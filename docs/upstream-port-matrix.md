# Selective upstream port matrix

Reviewed against fetched `481dd1c3f299c73eea2f33ed1ab186482effad2f`,
195 commits ahead of baseline `fc35dddee8286d584f71ba751a02c48bc60835a3`.
PORT means prioritized for a tested port, not already applied. ADAPT requires
integration with this fork; DEFER leaves runtime unchanged; REJECT excludes the
proposal from this program. This table records the historical selection, not the current implementation status.
File paths in the selection table are upstream paths; several have no counterpart in this fork. Status notes
dated 2026-11-26 were added to rows whose status changed later.

Re-reviewed against `81eafd0` on 2026-11-23; port selection pending.

| Decision | Upstream evidence | Upstream intent | Files / functions | Dependencies and risk | Token effect / acceptance |
| --- | --- | --- | --- | --- | --- |
| PORT | `8c3bae4`, `c73e287` untrusted boundary | Preserve trust and target boundaries | `agent/untrusted_boundary.go`, assembly/provider hooks | Baseline Norma replace v0.4.4 versus upstream v0.4.8; inspect SDK hook support and opt-out before enabling. Keep operator instructions trusted. | May add tokens; injection resistance takes priority. Boundary-on/off and tool-result tests. |
| PORT | `975f634` derived data envelopes | Preserve trust and target boundaries | `agent/data_envelope.go`, planner/worker/tools | Nonce generation, shared rendering, provenance and prompt ordering must land together. Never truncate away framing. | Measure envelope overhead; test malicious field content and delimiter collisions. |
| PORT | `f6b29b8`, `1c3a5f4` target checks | Preserve trust and target boundaries | `intercept/target_*.go`, `agent/webfetch.go`, `server/customtool.go`, `guard/guard.go` | Target extraction, resolution, scope schema, request approvals, pinned dialer and redirect checks form one dependency chain. `mvdan.cc/sh/v3` added upstream. | No savings expected; test redirect, private address, credentials, disabled gate and every HTTP path. |
| ADAPT | `1da0d07`, `f3b9f6f` versioned migrations | Integrate compatibility or data-model improvements | `db/migrate.go`, `db/migrations`, `db/db.go`, EnsureLLM*Table | Retain advisory-lock coordination and archive restore compatibility; reject checksum mismatch or old pending migration. Do not replace schema.sql wholesale. | **Status: adapted and delivered** (Phase D.2 stage 2, S2-A; [schema-upgrade.md](schema-upgrade.md), [adr/0004-versioned-migrations-stage-2.md](adr/0004-versioned-migrations-stage-2.md)). Adaptations: the order rule applies inside each numbering range (upstream `0001`-`4999`, fork `5000`-`9999`; unknown versions count as applied); the preflight reads the ledger before `schema.sql` runs and refuses an empty ledger, a ledger with no fork-range row, a changed name or checksum, an unknown version and an out-of-order migration; the unknown-version refusal has a capped override, `ARTEX_SCHEMA_ALLOW_NEWER`; the existing database adopts a frozen baseline (`0001`, `0002`, `0003`, `5001`) in one transaction; `schema.sql` is frozen; the fork's extra `llm_usage` columns and indexes are migration `5001`; each migration waits at most 60 s for a lock and retries deadlocks; the loader rejects `CONCURRENTLY`, `VACUUM` and transaction-control statements; failed `llm_*` migrations stop the start (EnsureLLM*Table calls at server start removed; the methods remain as wrappers); migration files are pinned by hash and `.gitattributes -text`. Not delivered: a drift report (backlog). |
| ADAPT | PR #230 / `30c787d` | Integrate compatibility or data-model improvements | `db/task_scope.go` coverage lookups, `db/migrations/0003_task_scope_icp_index.sql` | Depends on migration runner or explicit idempotent DDL adaptation. Preserve scope ownership and run large-graph fixtures on temporary PostgreSQL. | DB latency/query count, not LLM token savings; addresses #10. **Status:** migration `0003` is delivered as a baseline file (byte-identical to upstream, a no-op on fork databases because `schema.sql` keeps its index line). |
| ADAPT | upstream migration `0004` (index on `llm_usage`) | Integrate compatibility or data-model improvements | `db/migrations/0004_*.sql` | Byte-identical port; runs after fork `5001` on an existing database (cross-range order). | **Status: delivered byte-identical** (Phase D.2 stage 2, S2-C; sha256 `1f27b241...`, blob `f9c66d00...`, 904 bytes; applied after fork `5001` on an existing database; [schema-upgrade.md](schema-upgrade.md)). |
| DEFER | upstream migration `0005` | Integrate compatibility or data-model improvements | `db/migrations/0005_*.sql` | Plain additive table that no fork code writes; its sealing code (`db/secrets.go`) is not ported. | **Not ported.** Planned byte-identical when the fork next ports an upstream migration numbered above it or the traffic-rewrite feature, whichever comes first. |
| ADAPT (observation only; Phase D.3 pull request 1, [ADR 0005](adr/0005-tool-rag-observation.md)) | `f3a20ef` lexical Tool RAG, `e640c1b` its keep-set test | Add independent runtime capabilities | `agent/toolrag.go`, `agent/toolrag_observe.go`, `agent/assembly.go`, `server/toolrag_writer.go`, `db/migrations/5002_tool_rag_observations.sql` | Ported ranking and tests, never filtering: the tool list is returned unchanged in every mode. Adaptations: `observeToolRAG` replaces `applyToolRAG` and ranks a copy; ranks below upstream's 20-tool threshold and records the outcome upstream would have had; caps on query (4096 bytes), per-tool text (8192 bytes), candidates (512) and stored names (256); parameter names are sorted in the scoring text; panic recovery; no per-assembly log line; only planner and worker runs with a task id; `ARTEX_TOOL_RAG=1/true/on/yes` mean observe plus a warning, `off` switches off; one content-free row per round or run in `tool_rag_observations` with the called tools, written asynchronously. The read-only report over the observation rows is delivered (PR #95; [runbook](tool-rag-observation.md), section "The report"). Filter mode and the conclusion are not built. | Measurement only: request bytes identical with the feature off and on; about 0.3 ms scoring per assembly for 40 tools. Whether a filter would hide a needed tool is the open question, answered by 14 days of data ([runbook](tool-rag-observation.md)). |
| ADAPT | `16ddfc7`, `4cde1a8` budgets | Integrate compatibility or data-model improvements | `agent/budget.go`, `server/engine_budget.go`, `llmrec.WithUsageSink` | Callback must observe failures/retries exactly once. Intent/task limits and settle/revive state reset semantics require explicit tests. | Unknown; retain forced evidence wrap-up and document restart reset. **Status 2026-11-29:** own implementation, not a port, and observe only: no limit is enforced and no prompt changes. Upstream's four variable names are kept. Differences: the ledger is rebuilt from `llm_usage` after a restart instead of starting at zero, it also meters cost and tool calls, and limits can be evaluated offline on history with `scripts/budget/report.sql`. No upstream file is copied. [budget-and-coverage.md](budget-and-coverage.md), [ADR 0012](adr/0012-budget-and-coverage-ledger.md). |
| ADAPT | `6f3a59e`, `101c92d` coverage ledger | Integrate compatibility or data-model improvements | `db/coverage_ledger.go`, `agent/coverage_ledger.go`, planner/tools | Schema, provenance, framing and per-run end reason. Untested is distinct from negative evidence. | Adds context; measure before selecting projections. **Status 2026-11-29:** own implementation of the part derived from the task graph: statuses come from confirmed findings and met goals (labelled agent-judged), never from a missing finding, and the ledger is computed on read (no table, no tool, no prompt change, no end-reason column). Upstream's agent-reported `record_coverage` tool is not ported. [budget-and-coverage.md](budget-and-coverage.md), [ADR 0012](adr/0012-budget-and-coverage-ledger.md). |
| ADAPT | `bc33db2` provenance | Integrate compatibility or data-model improvements | record_fact tool, `db/exploration.go`, `server/server.go` schema update | Existing tool schemas stored in DB must be updated, not just Go descriptions. | Preserve source identity across summaries and archive/restore. |
| ADAPT | `46e81f5` (v0.4.7), `f6b29b8` (v0.4.8) | Integrate compatibility or data-model improvements | `go.mod`, `go.sum`, provider/capture hooks | Test thinking/signature tool roundtrip (#4), Ollama, streaming usage and cancellation; SDK behavior is part of cost semantics. | Rebaseline usage when adapters change; no assumed savings. |
| DEFER | custom User-Agent branch `4acdf3b` / #5 | Add independent runtime capabilities | `agent/provider.go`, config/profile/API/UI | Saved keys must remain scoped to their saved endpoint; full URL mode requires separate transport work. | Compatibility feature, not prerequisite for token optimization. **Status 2026-11-26:** no longer deferred. The SDK custom User-Agent came with #47 (see the delivery table below); outgoing User-Agent settings for the other HTTP clients came with PR #105. |
| DEFER | secrets-at-rest / verified evidence | Add independent runtime capabilities | `db/secrets.go`, evidence snapshots, API masking | Important follow-up requiring key lifecycle, backup/restore and existing-data tests; unrelated schema not bundled into token changes. | No assumed token savings. |
| DEFER | #8 extra benchmark corpora; #9 Telegram | Add independent runtime capabilities | benchmark scripts; new inbound bot | New infrastructure and external message/approval surface. Replay harness and local tests first. | No comparable baseline yet. **Status 2026-11-26:** both still deferred. The outbound Signal notification channel (PR #107, PR #111) is a separate feature, not a port of #9.**Status 2026-12-03:** #9 is no longer fully deferred: ADAPT (first slice) of the fork's own bridge from `token-opt/phase-d-hardening` (`chatbridge/`, migration `5005`, `docs/chat-bridge.md`; off by default, allowlist required). Remote approvals stay DEFER (`Interceptor.Decide` records no approver on this branch). #8 is unchanged. |
| REJECT | #6 provider promotion | Broaden the program without attributable evidence | no code change demonstrated | Existing configurable endpoint already supports compatible providers. Do not couple promotion to a technical dependency. | None demonstrated. |
| REJECT | wholesale main merge / full-file copying | Broaden the program without attributable evidence | 304 changed files, ~32k insertions | Pulls unrelated offensive features, credentials, schema and defaults into a measurement program. Port dependency sets with independent evidence instead. | Cannot attribute results to changes. |

Validate exact commit identities with `git show` before implementation; abbreviated
commit IDs identify inspected local history. Security dependency review precedes
context reduction. See [phase0-baseline.md](phase0-baseline.md) for milestone order.

## Selection and current delivery status (2026-11-15)

Current comparison: `d147dce3442531d44eaf06774441dbf47edc024a` against `fc35ddd` (223 commits).
The original 15 rows group dependency sets; they never represented one row per
commit. Selection includes SDK/provider/session, context/compaction/tool schemas,
usage/cost, database compatibility, and security dependencies of those paths.
Independent UI, notification, feature and operational changes are deferred.
[upstream-commit-inventory.tsv](upstream-commit-inventory.tsv) enumerates **every**
commit, its upstream intent (commit subject), touched files and triage category,
including merges. Triage is not a claim that every deferred feature was tested.

| Change | Delivery in this fork | Remaining acceptance |
| --- | --- | --- |
| Cache-write pricing (`6072809`) | Independently fixed by Phase A #35 and SDK #47 | Preserve pricing regression fixtures; no second port needed |
| Stream echo accounting and logical metadata | #35, with separate SDK integration in #47 | #14 reporting and pool-attempt review fixes |
| Context projection and trace slices | #36 | #17–20 review corrections; opt-in until validated |
| Summary memo and cache prefix | #37 | #21–22 incomplete summaries, prefix and measurement review |
| Norma v0.4.8, callbacks, replay, trust boundaries | #47 | #40–43 build/provenance/session/decorator review fixes |
| Custom User-Agent (`13dde2d`, `4acdf3b`) and full URL mode | #47 | Covered by SDK endpoint and credential tests; no longer deferred |
| Runtime/system message translation | #39, prerequisite of #47 | Docker build correction |
| Target gate, migrations runner, budgets, Tool RAG and independent features | Not delivered by #34–37/#47 | Separate dependency review; not part of SDK-only milestone. Target gate: partially adapted in Phase D.1 PR 1 (see below). Migrations runner: validation delivered in schema-upgrade stage 1, runner delivered in stage 2 (S2-A; [schema-upgrade.md](schema-upgrade.md)); first real migration delivered (`0004`, PR #84); drift report not yet |

## Phase D.1 PR 1 delivery (2026-11-17)

Branch `phase-d/untrusted-boundary-audit`; plan [phase-d1-plan.md](phase-d1-plan.md);
decision [adr/0001-webfetch-destination-policy.md](adr/0001-webfetch-destination-policy.md).

| Change | Delivery in this fork | Remaining acceptance |
| --- | --- | --- |
| `f6b29b8`, `1c3a5f4` target checks: WebFetch | **Partial adaptation, not a port.** The intent is kept, but none of the upstream files are copied. Host-side hooks in `agent/webfetch_policy.go` install `CheckRedirect` and a pinned `DialContext` on the SDK's WebFetch in every role, with an initial-URL check. The fork has its own URL-aware matcher (`db/egress_match.go`) over the existing asset intercept rules, plus a built-in control-plane denylist. There is no `intercept/target_*.go`, no scope-schema change and no `mvdan.cc/sh/v3`. No SDK patch. | Proxied paths re-resolve names (residual). The PR 1 test evidence is added at the TEST gate |
| `f6b29b8`, `1c3a5f4` target checks: custom http tool | **Partial adaptation.** `server/customtool.go` uses the same guard, plus origin pinning, a task-allow-rule requirement for templated hosts with operator headers, sticky header stripping after a cross-origin hop, and refusal of cross-origin 307/308 body replays. | As above |
| `f6b29b8`, `1c3a5f4` target checks: shell and guard target gate | **Not delivered.** Bash, shell, `command`/`script` custom tools, MCP tools and WebSearch queries are not destination-checked. Plan decision Q1: a go-mitmproxy addon spike first (D.1 follow-up); the upstream shell target gate only if that route fails. | D.1 follow-up |

Corrected citations. These corrections apply to the historical selection table above,
which is not rewritten:
- Rows `8c3bae4`/`c73e287`, `975f634` and `f6b29b8`/`1c3a5f4` are marked PORT. Only
  the untrusted boundary was delivered (#47). `975f634` is adapted in Phase D.1 PR 2
  (see below), and `f6b29b8`/`1c3a5f4` are partially adapted as described above.
- In [upstream-commit-inventory.tsv](upstream-commit-inventory.tsv), `975f634`,
  `1c3a5f4`, `f6b29b8`, `c73e287`, `8c3bae4`, `8acf1be`, `09ef702` and `62c9b4a` are
  triaged `dependency-review`, and `bc33db2` is `defer-independent`.
- The row "ADAPT `46e81f5` (v0.4.7), `f6b29b8` (v0.4.8)" refers to the Norma SDK
  dependency, not to the target checks.
- `8acf1be` and `09ef702` (code-owned untrusted-content tails and the planner goal
  anchor) appear only in the inventory. They are adapted in Phase D.1 PR 2 (see below).

## Phase D.1 PR 2 delivery (2026-11-18)

Branch `phase-d/data-envelope-provenance`; plan [phase-d1-plan.md](phase-d1-plan.md)
(§10b lists the deviations); per-class results in
[agentic-attack-audit.md](agentic-attack-audit.md).

| Change | Delivery in this fork | Remaining acceptance |
| --- | --- | --- |
| `975f634` derived data envelopes | **Adapted.** `agent/data_envelope.go` frames derived fields as `[[ARTEX_DATA nonce=N field=…]]` blocks, one 16-byte random nonce per planner message, worker launch and compressor request, and neutralises forged marker stems. Fork-specific: an opt-out, `ARTEX_DATA_ENVELOPE=0`, that keeps the previous renderers; with `ARTEX_BOUNDED_CONTEXT=1` the frames are rendered after the planner snapshot JSON, not inside it, with their own projection budget; `task_credentials` is framed because agents write it (`save_task_credential`); hints carry an `origin` key only with the envelope on. | No live-model evaluation; intent summaries and `stagnation_warning.directions` unframed (C15) |
| `8acf1be`, `09ef702` code-owned tails and goal anchor | **Adapted.** `agent/untrusted_prompt.go`: `untrustedContentTail` for worker, pentest, main, auto and every chat agent (removed from the editable seeds), `untrustedDataRules` for the planner and the compressor, `compactorDataRule`, `plannerGoalAnchor`; bbot-recon skill note. Fork-specific: with `ARTEX_CACHE_PREFIX=1` the static rules are placed before the volatile part of the prompt so they stay in the cached prefix; the anchor follows the envelope opt-out. | Main agent still writes as `human` (C14, D.1 follow-up) |
| `62c9b4a`, `bc33db2` fact provenance | **Adapted without the `prove_goal` change.** `record_fact` `source` enum, `operator_input` and unknown values refused for every model tool, `origin`/`source` in `list_facts`, `recent_facts`, `compactNode` and the compressor input; `seedFactSourceSchema` (`server/orchestration.go`) adds the property to existing databases once. The refusal message lists the allowed values and does not echo the supplied one. | `prove_goal` refusal of `target_response` facts: **DEFERRED** to the goal-proof iteration (Q8); declared source is spoofable |

## Per-task sandbox, selective port (GHSA-9fqx-7xv3-gj58)

Not a merge: this line's own isolation (`artex-tool`, uid 30002), migration ledger and module path make a wholesale
merge a REJECT (see above). Upstream 0.7.1 plus its later sandbox fixes were taken as follows.

| Decision | Item | Notes |
|---|---|---|
| PORT | `sandbox/` runner, Docker backend, egress proxy and policy; `cmd/artex-runner`, `cmd/artex-egress-proxy`, `cmd/artex-exec-wrap`; the three Dockerfiles | worker uid changed to 30002 (this line's tool user); proxy and its audit directory keep 10001 |
| PORT | Engine wiring: runner health before a task, kill on pause and delete, runner `Delete` on task delete, sandbox context for planner and workers | same coverage as upstream |
| PORT | Bash and command tools in the worker; `WebFetch` and `http` tool egress policy; `exact_ip` allow rules | the `http` tool gate is adapted to this line's `runHTTPTool` |
| PORT | Fail-closed `ARTEX_SANDBOX=required` default, compose services, token generation in `install.sh`/`update.sh` | |
| ADAPT | stdio MCP, `script` tools, interactive shell | refused in `required` mode at the single spawn points; upstream reaches the same state through its discovery guards |
| DEFER | Operator approval of company scope (upstream 0019-0025, GHSA-4m9x-c3fg-cwjr) | company assets grant no egress until ported |
| ADD | File tools of a task confined with Landlock | not in upstream; a worker-planted link must not lead the panel-side file tools into another task (`docs/SANDBOX.md`) |
| DEFER | Shared-browser scope gate | the seeded Playwright `browser` MCP is stdio, hence refused in `required` mode: no browser tool there |
| ADD | Norma fork `mkilijanek/Norma` v0.10.1 as a Go module, replacing the vendored v0.4.8 (#102) | module path `github.com/mkilijanek/Norma`, no `replace`; `scripts/check-norma-module.sh` guards the pin and the checksum database |

Verification: unit and integration tests, `go test ./... -p 1` on PostgreSQL 16, the live Docker e2e
(`ARTEX_SANDBOX_DOCKER_TEST=1`, runner + worker + proxy), a live test of the panel tool through the runner HTTP
handler to a worker, and a compose smoke test (panel, runner, worker, shared workspace in both directions).
Not exercised: a full agent run with an LLM.

