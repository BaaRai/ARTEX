# ARTEX Round 2: Groq planner, Claude Code workers, token efficiency Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let ARTEX run a strong Groq model as the planner and a user-run Claude Code (Pro) session as the worker/executor, fix the Groq "reasoning" failure, and cut token/usage waste across the board.

**Architecture:** Four independently-shippable parts. (A) Add a first-class Groq provider mode to the LLM layer and fix the reasoning-field bug at the Norma boundary. (B) A token-efficiency pass: a message-history cache breakpoint and reasoning-replay hygiene in Norma, plus a per-turn dynamic-injection audit in ARTEX. (C) An inbound MCP server so a user-run Claude Code session connects to ARTEX and operates it through the existing orchestration tools (compliant Pro usage for the operator layer). (D) Hybrid execution: a new "external executor" intent mode where the Groq planner queues worker intents that Claude Code pulls, executes with its own tools, and pushes results back into the graph.

**Tech Stack:** Go 1.23+ (server, agent, db), the Norma agent SDK (forked as a `replace` target), PostgreSQL, Next.js (System → LLM UI), Docker Compose. Claude Code on the user's Mac as the MCP client/executor.

**Spec:** This plan. Prior context: the round-1 plan `docs/superpowers/plans/2026-12-04-artex-lean-free-claude.md` (Tasks 6–8 sketched the MCP server, free presets and hybrid mode; this plan supersedes and details them) and the speed/cost plan artifact `https://claude.ai/artifact/5TcuJV2LjYgMJt8haHwni1`.

## Global Constraints

- **ToS:** Claude Pro/Max OAuth tokens must never be used inside ARTEX or sent to the Anthropic API by ARTEX. Pro is reached only through the user-run Claude Code session that connects to ARTEX over MCP. ARTEX's own Anthropic calls, if any, use an API key.
- **Norma is a forked dependency.** Norma changes (Parts A, B) land in a fork the user controls, wired via `go.mod`'s `replace` directive. Today: `replace github.com/Autumn-27/norma => github.com/BaaRai/Norma v0.4.13`. Repoint to the user's own fork (e.g. `github.com/yip-eee/Norma`) at a tagged commit. Never edit the module cache in place.
- **Line endings:** some files use CRLF (`CHANGELOG.md`). Preserve each file's existing line endings; write with `newline=''` if a script touches them.
- **Backward compatible defaults:** every new behavior is opt-in or preserves current output for existing profiles (anthropic/openai/ollama) unless a task explicitly changes a documented default. Env-var names follow the `ARTEX_*` convention already in `.env.example`.
- **No secrets in logs or memory.** API keys and MCP bearer tokens are never logged or written to the plan/docs.
- **Tests run against the local Postgres** used in round 1 (`postgres://postgres@127.0.0.1:55432/artex_test?sslmode=disable`) or the project's standard harness; Go tests that need PG skip cleanly when it is absent, matching existing tests.

## Review Focus

- **Groq rejects the request even after the fix** (wrong `reasoning_format` for the chosen model, or an unsupported `reasoning_effort` value). Task A2/A3 pin the parsed error path; a reasoning model with tools must send `parsed` or `hidden`, never `raw`, and must not send an effort value the model rejects. Reproduce against the live Groq API before claiming the bug is fixed.
- **Stale reasoning replayed to Groq forever.** The OpenAI path replays every prior assistant turn's reasoning as `reasoning_content`, growing unboundedly and re-triggering the bug mid-run. Task A2/B2 strip replayed reasoning for stateless OpenAI-compatible providers and pin it with a multi-round test.
- **A cache breakpoint on a mutating message makes the cache never hit.** Task B1 must place the breakpoint on a stable boundary (not the last message) and prove a second identical-prefix request reports `cache_read_input_tokens > 0`.
- **The inbound MCP server authenticates every call and never exposes ARTEX to the network unauthenticated.** Task C2 pins that a missing/!wrong bearer token is rejected 401 and that the MCP routes sit behind the same auth as the rest of `/api`.
- **An external-executor intent can strand a task** (pulled but never completed → planner waits forever). Task D3 pins a lease/timeout so an abandoned external intent is requeued or failed, mirroring the existing worker lease model.
- **The external executor writing findings/assets without a task context corrupts the graph or crosses tasks.** Task D2 pins that MCP write tools require and validate the `intent_id`/`task_id` the session holds, and reject writes to a task the session was not handed.

---

## Part A — Groq provider and the reasoning-field fix

Goal of this part: a Groq profile that works end to end for a tool-using reasoning model, with the "reasoning flag not processed → whole run fails" bug fixed. Shippable on its own: after Part A the user can set a Groq model as the planner and it runs.

### Task A1: Reproduce the Groq failure and capture the exact wire behavior

**Files:**
- Create: `docs/groq-repro.md` (findings: exact request body ARTEX sends, exact Groq response/error, the model and params used)

**Interfaces:**
- Produces: the verbatim Groq error string and the failing request shape, consumed by A2/A3 as the thing the fix must resolve.

- [ ] **Step 1: Configure a Groq profile** in System → LLM (or `.env`): provider `openai`, base URL `https://api.groq.com/openai/v1`, a reasoning model (e.g. `openai/gpt-oss-120b` or `qwen/qwen3.8-27b`), the user's Groq key. Record the profile JSON (key redacted).
- [ ] **Step 2: Trigger a tool-using run** (a short task that forces at least two planner rounds with tool calls) and capture the raw request/response via the existing `llmrec` capture or an HTTP proxy. Save the first failing request body and Groq's response verbatim to `docs/groq-repro.md`.
- [ ] **Step 3: Classify the failure** against the two known causes: (a) ARTEX/Norma sends a param Groq rejects (`reasoning_format: "raw"` with tools → documented 400; or an unsupported `reasoning_effort`), or (b) ARTEX replays `reasoning_content` on assistant history that Groq rejects or chokes on. Note which. This classification decides whether A2 alone suffices or A3 is also needed.
- [ ] **Step 4: Commit** `docs/groq-repro.md`.

### Task A2: Strip replayed reasoning for stateless OpenAI-compatible providers (Norma fork)

Groq (unlike DeepSeek) is stateless and does not require the prior turn's `reasoning_content` echoed back. Replaying it is both the likely failure and a growing token sink. Gate the replay so it is sent only for providers that require it.

**Files:**
- Modify (Norma fork): `llm/openai.go` — `toOpenAIMessages` and `sanitizeOpenAIMessages`
- Modify (Norma fork): `llm/provider.go` — `Config` (new field)
- Test (Norma fork): `llm/openai_reasoning_replay_test.go`

**Interfaces:**
- Consumes: `Config.Format`, messages carrying `BlockThinking`.
- Produces: `Config.EchoReasoning bool` (default false). When false, `toOpenAIMessages` omits `reasoning_content` on assistant history turns (keeps the turn's text/tool_calls). When true, current behavior is preserved for DeepSeek-style providers.

- [ ] **Step 1: Write the failing test** `TestOpenAIOmitsReplayedReasoningByDefault`: build messages with two prior assistant turns each carrying a `BlockThinking`; call `buildBody` with `EchoReasoning` unset; assert no `reasoning_content` key appears in the serialized body, and that tool_calls/text are preserved. Add `TestOpenAIEchoesReasoningWhenEnabled`: with `EchoReasoning: true`, assert `reasoning_content` is present (current behavior).
- [ ] **Step 2: Run tests to verify they fail.** Run: `go test ./llm/ -run OpenAIOmitsReplayed -v`. Expected: FAIL (field/behavior absent).
- [ ] **Step 3: Implement.** Add `EchoReasoning bool` to `Config`. In `toOpenAIMessages`, only write `om.ReasoningContent` when the caller passes a flag threaded from `Config.EchoReasoning` (thread it through `buildBody` → `toOpenAIMessages`). In `sanitizeOpenAIMessages`, skip the placeholder-injection branch when reasoning is not echoed. Keep the response-side `pickReasoning` unchanged.
- [ ] **Step 4: Run tests to verify they pass.** Run: `go test ./llm/ -run 'OpenAIOmitsReplayed|OpenAIEchoesReasoning' -v`. Expected: PASS.
- [ ] **Step 5: Commit** in the Norma fork.

### Task A3: Add Groq reasoning controls to the OpenAI request (Norma fork)

Give the OpenAI wire format the `reasoning_format` and `reasoning_effort` controls Groq needs, so a tool-using reasoning model is sent `parsed` (never `raw`) and a valid effort.

**Files:**
- Modify (Norma fork): `llm/openai.go` — `oaReq` struct, `buildBody`
- Modify (Norma fork): `llm/provider.go` — `Config` (new field)
- Test (Norma fork): `llm/openai_reasoning_format_test.go`

**Interfaces:**
- Consumes: `req.Tools` (presence), `Config.ReasoningEffort`.
- Produces: `Config.ReasoningFormat string` (`""` omits; `parsed|hidden|raw`). `buildBody` serializes `reasoning_format` when set. Safety rule: when `ReasoningFormat == "raw"` and `len(req.Tools) > 0`, downgrade to `parsed` (Groq rejects raw with tools) and no-op otherwise.

- [ ] **Step 1: Write the failing test** `TestOpenAIReasoningFormatSerialized` (set `ReasoningFormat: "parsed"` → body has `"reasoning_format":"parsed"`) and `TestOpenAIRawWithToolsDowngraded` (set `"raw"` + a tool → body has `"parsed"`). Assert `reasoning_format` is omitted when the field is empty (existing openai/anthropic profiles unaffected).
- [ ] **Step 2: Run to verify fail.** Run: `go test ./llm/ -run OpenAIReasoningFormat -v`. Expected: FAIL.
- [ ] **Step 3: Implement.** Add `ReasoningFormat string` to `oaReq` (`json:"reasoning_format,omitempty"`) and to `Config`; set it in `buildBody` with the raw+tools downgrade.
- [ ] **Step 4: Run to verify pass.** Expected: PASS.
- [ ] **Step 5: Commit** in the Norma fork.

### Task A4: Surface the Groq controls through ARTEX config and UI

**Files:**
- Modify: `agent/provider.go` — `Config` (add `ReasoningFormat`), `FromEnv`, `ConfigFrom`, `NewProvider` (pass `ReasoningFormat`/`EchoReasoning` into the Norma `llm.Config`)
- Modify: `server/dto.go`, `server/server.go` — profile DTO + persistence for `reasoning_format` and an `echo_reasoning` flag
- Modify: `server/side_questions.go` — include the new fields in the profile fingerprint (line ~45)
- Modify: `web/src/app/(main)/system/llm/page.tsx` — a "Reasoning format" select (auto/parsed/hidden/raw) shown for openai-format profiles
- Modify: `.env.example` — document `ARTEX_LLM_REASONING_FORMAT`
- Test: `agent/provider_env_test.go` — `FromEnv`/`ConfigFrom` map the new env/args

**Interfaces:**
- Consumes: Norma `Config.ReasoningFormat`, `Config.EchoReasoning` from A2/A3.
- Produces: `ARTEX_LLM_REASONING_FORMAT` env var and a per-profile `reasoning_format` column/field. `EchoReasoning` stays false for all built-in formats; a Groq profile leaves it false.

- [ ] **Step 1: Write the failing test** extending `provider_env_test.go`: `ARTEX_LLM_REASONING_FORMAT=parsed` → `Config.ReasoningFormat == "parsed"`; and `ConfigFrom(..., reasoningFormat)` threads it. Assert default is `""`.
- [ ] **Step 2: Run to verify fail.** Run: `go test ./agent/ -run ProviderEnv -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the config plumbing, DTO, persistence, fingerprint, and UI select. For a new Groq profile, default the UI "Reasoning format" to `parsed` when a model is a known reasoning model, else `auto` (`""`).
- [ ] **Step 4: Run to verify pass.** Run: `go test ./agent/ ./server/ -run 'ProviderEnv|Profile' -v`. Expected: PASS.
- [ ] **Step 5: Verify the live run.** Repeat A1's trigger with the fix; confirm the task completes multiple planner rounds with no Groq 400. Append the passing request/response to `docs/groq-repro.md`.
- [ ] **Step 6: Commit** (ARTEX repo).

---

## Part B — Token-efficiency pass (round 2)

Goal: measurable reduction in tokens sent per run, using the round-1 `scripts/benchmark/token_report.py` as the before/after instrument. Shippable on its own.

### Task B1: Message-history cache breakpoint (Norma fork)

Today Norma caches only the system prefix; the entire message history is re-sent uncached every turn — the dominant cost for a long planner conversation on Anthropic-format providers. Add a cache breakpoint on a stable point in the message history so prior turns are read from cache.

**Files:**
- Modify (Norma fork): `llm/anthropic.go` — `anthropicReq.Messages` serialization to allow a `cache_control` marker on a chosen message's last content block; `buildBody`
- Modify (Norma fork): `llm/types.go` — a way to mark the breakpoint (e.g. `CompletionRequest.MessageCacheBoundary int`, index into `Messages`)
- Test (Norma fork): `llm/anthropic_message_cache_test.go`

**Interfaces:**
- Consumes: `CompletionRequest.Messages`, a new `MessageCacheBoundary int` (0/unset → no message breakpoint; current behavior).
- Produces: when set to index `i`, a `cache_control: {type: ephemeral}` on the last content block of `Messages[i]`, leaving messages after `i` uncached. Total breakpoints stay within Anthropic's limit of 4 (system prefix + at most one message breakpoint here).

- [ ] **Step 1: Write the failing test** `TestAnthropicMessageCacheBoundary`: build 6 messages, set `MessageCacheBoundary` to the 4th; assert the serialized body has exactly one `cache_control` inside `messages` and it sits on message index 3's last block, and that the system prefix breakpoint is still present. Add `TestNoMessageBoundaryByDefault` (unset → no `cache_control` in messages).
- [ ] **Step 2: Run to verify fail.** Run: `go test ./llm/ -run AnthropicMessageCache -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the marker and serialization. Pick the boundary = the last message that will not change between consecutive requests of the same turn sequence (see B1a for who sets it).
- [ ] **Step 4: Run to verify pass.** Expected: PASS.
- [ ] **Step 5: Commit** in the Norma fork.

### Task B1a: Set the message cache boundary from ARTEX's session loop

**Files:**
- Modify: wherever ARTEX assembles the `CompletionRequest` for planner/worker turns (trace from `agent/provider.go` `NewProvider` consumers and the Norma session options; likely the Norma `agentcore` session already owns message assembly — if the boundary is best chosen inside Norma's session rather than ARTEX, set it there and this task moves into the fork).
- Test: an ARTEX-level or Norma-session test asserting the boundary lands on the stable prefix (all but the in-flight turn).

**Interfaces:**
- Consumes: the running message list each turn.
- Produces: `MessageCacheBoundary` = index of the last message from before the current turn's new content (so the growing, stable history is cached and only the new turn is uncached).

- [ ] **Step 1: Write the failing test** asserting that across two consecutive turns with a shared prefix, the second request's boundary covers the first turn's messages.
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** the boundary selection at the assembly point.
- [ ] **Step 4: Run to verify pass.**
- [ ] **Step 5: Live check** — run a 3+ round Anthropic-format task and confirm `cache_read_input_tokens > 0` on rounds 2+ (via `llmrec`/usage). Record before/after input tokens with `token_report.py`.
- [ ] **Step 6: Commit.**

### Task B2: Confirm Part A2's reasoning-strip reduces Groq growth

(No new code; a measurement that guards A2.) Add a Norma-fork test proving multi-round token growth is bounded.

**Files:**
- Test (Norma fork): `llm/openai_reasoning_replay_test.go` — extend

- [ ] **Step 1: Write the test** `TestOpenAIReasoningReplayDoesNotGrow`: simulate 5 rounds, each adding an assistant turn with a 500-char `BlockThinking`; with `EchoReasoning` false, assert the serialized request size grows by roughly the visible text only (no cumulative reasoning). 
- [ ] **Step 2: Run to verify it passes** (A2 already implemented). Run: `go test ./llm/ -run ReasoningReplayDoesNotGrow -v`.
- [ ] **Step 3: Commit** in the Norma fork.

### Task B3: Audit per-turn dynamic (uncached) injections in ARTEX

The system prefix is cached; everything after `DynamicBoundary` (the graph overview, task brief, lessons block) is re-sent every turn. Round 1 trimmed intent lists; this task finds what else is both large and slow-changing and either moves it above the boundary (if static) or trims/digests it.

**Files:**
- Modify: `agent/worker.go` — `renderWorkerGraphOverview`, `workerSystemParts`, `assembleWorkerSystem` as needed
- Modify: `agent/planner.go` — the planner's equivalent per-round injection
- Test: `agent/worker_dynamic_injection_test.go`, `agent/planner_*_test.go`

**Interfaces:**
- Consumes: `graphOverviewDataFor`, `taskBriefData`.
- Produces: no interface change; a measured reduction in the dynamic-tail byte size for a representative graph, pinned by a size-bound test (as round 1 did for intent lists).

- [ ] **Step 1: Measure** the dynamic-tail size for a representative mid-run graph (dump `dynamicTail` for a seeded task). Record in `docs/perf-defaults.md`.
- [ ] **Step 2: Write failing size-bound tests** for the two or three largest contributors found (e.g. node-detail lists, finding summaries) capping them with `_omitted` counters, mirroring `trimWorkerIntentLists`.
- [ ] **Step 3: Run to verify fail.**
- [ ] **Step 4: Implement** the caps/digests; anything provably static (never changes within a task) moves above `DynamicBoundary` into the cached prefix.
- [ ] **Step 5: Run to verify pass.** Run: `go test ./agent/ -run 'DynamicInjection|Overview|Trim' -v`.
- [ ] **Step 6: Re-measure** and record before/after in `docs/perf-defaults.md`.
- [ ] **Step 7: Commit.**

### Task B4: Benchmark and document the round-2 savings

**Files:**
- Modify: `docs/perf-baseline.md`, `docs/perf-defaults.md`
- Modify: `CHANGELOG.md` (CRLF — preserve)

- [ ] **Step 1:** Run `token_report.py` on a fixed scenario before (round-1 head) and after (this branch). Capture per-role input/output/cache tokens.
- [ ] **Step 2:** Write the before/after table into `docs/perf-defaults.md`.
- [ ] **Step 3:** Add a `[Unreleased] → ### Changed` CHANGELOG entry (preserve CRLF).
- [ ] **Step 4: Commit.**

---

## Part C — Inbound MCP server (Claude Code operates ARTEX)

Goal: a user-run Claude Code session connects to ARTEX over MCP and drives it with the existing orchestration tools. This is the compliant way to put Pro on the operator layer. ARTEX already has the HTTP server, bearer auth, and the orchestration tool set; this part adds an MCP JSON-RPC transport that re-exposes them. Shippable on its own.

### Task C1: MCP JSON-RPC endpoint skeleton

**Files:**
- Create: `server/mcpserver.go` — a handler implementing MCP `initialize`, `tools/list`, `tools/call` over HTTP (mirror the wire shape ARTEX's own `mcphttp/client.go` speaks: JSON-RPC 2.0, `tools/list`→`{tools:[{name,description,inputSchema}]}`, `tools/call`→`{content:[{type:text,text}],isError}`)
- Modify: `server/routes.go` / `server/server.go` — register the route behind existing auth
- Test: `server/mcpserver_test.go`

**Interfaces:**
- Consumes: a registry of exposed tools (Task C2).
- Produces: `POST /api/mcp` (and, if Claude Code needs SSE, a streamable variant) answering JSON-RPC. `initialize` returns protocol version + server info; `tools/list` returns the exposed tool schemas; `tools/call` dispatches by name.

- [ ] **Step 1: Write the failing test** `TestMCPToolsListAndCall`: POST an `initialize` then `tools/list`; assert the known orchestration tool names appear with schemas. POST a `tools/call` for `list_tasks`; assert a JSON-RPC result with a text content block.
- [ ] **Step 2: Run to verify fail.** Run: `go test ./server/ -run MCPToolsList -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the JSON-RPC handler and route.
- [ ] **Step 4: Run to verify pass.** Expected: PASS.
- [ ] **Step 5: Commit.**

### Task C2: Expose the orchestration tools over MCP, authenticated

**Files:**
- Create: `server/mcpserver_tools.go` — build the exposed tool list from the existing orchestration tools in `server/orchestration.go` (`spawn_task`, `set_goals`, `set_constraints`, `list_tasks`, `list_llm_profiles`, `pause_task`, `get_task_graph`, `list_task_findings`, `add_task_hint`, `get_task_worker_trace`, `list_task_worker_traces`, `search_task_worker_traces`, `get_task_node_detail`, `update_finding_report`, plus `list_assets`, `insert_assets`, `list_companies`, `add_company_scope`)
- Modify: `server/auth.go` usage — the MCP route requires the same bearer token as other `/api` routes
- Test: `server/mcpserver_tools_test.go`

**Interfaces:**
- Consumes: `server/orchestration.go` tool constructors (reuse, don't duplicate).
- Produces: the exposed-tool registry consumed by C1. Each tool keeps its existing name/schema/behavior.

- [ ] **Step 1: Write the failing test** `TestMCPAuthRequired` (no/!wrong bearer → 401) and `TestMCPExposesOrchestrationTools` (the list matches the orchestration set; no worker-only exec tools like Bash are exposed).
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** the registry (reuse the orchestration constructors) and auth gating.
- [ ] **Step 4: Run to verify pass.** Run: `go test ./server/ -run 'MCPAuth|MCPExposes' -v`.
- [ ] **Step 5: Commit.**

### Task C3: Document connecting Claude Code to ARTEX

**Files:**
- Create: `docs/claude-code-mcp.md` — the exact `claude mcp add` command (HTTP transport, the `/api/mcp` URL, the bearer token header via `ARTEX_RUNNER_TOKEN`), what tools appear, and an example operator session ("scan example.com" → `spawn_task`).
- Modify: `.env.example` / `docs/perf-defaults.md` — cross-reference.

- [ ] **Step 1:** Write the doc; verify the `claude mcp add` command against the running server on the user's Mac (tools list in Claude Code).
- [ ] **Step 2:** Capture one real operator exchange (redacted) as the worked example.
- [ ] **Step 3: Commit.**

---

## Part D — Hybrid execution: Groq plans, Claude Code executes

Goal: the user's end state. The Groq planner generates worker intents; instead of ARTEX spawning an internal worker LLM for them, Claude Code (Pro) pulls each intent, performs the actual recon/exploit work with its own tools, and pushes findings/assets/facts back into ARTEX's graph. The planner keeps reviewing the graph Claude Code fills. Builds on Part C's MCP transport. This is the largest part and may be executed as a follow-up after A–C are merged.

> **The split is a user-selectable setting, not a fixed decision.** ARTEX workers today do substantial platform-specific work (skills, traffic recording, tool-RAG, graph writes). Rather than hard-code how much of that moves to Claude Code, Part D makes the execution split a per-task (and profile-default) **execution mode** the user picks:
> - `internal` — today's behavior: ARTEX's own workers execute every intent (any configured LLM, e.g. Groq or Claude via API key).
> - `external` — Claude Code executes every intent; ARTEX runs only the planner + graph + reporting. This is the user's stated end goal (Groq plans, Pro executes).
> - `hybrid` — the planner tags each intent (or the user tags by cost/difficulty): cheap/mechanical intents run on internal workers, the hard ones are queued for Claude Code.
>
> **Why ARTEX defaults to "the brain" (a recommendation, overridable):** ARTEX's durable value is orchestration — the engagement graph/memory, finding dedup, the breadth-first planner, parallel tasks, report generation. A single Claude Code session has none of that persistent state. Claude Code's strength is hands-on execution (reasoning through an exploit, running tools) on Pro. So the recommended division plays to each: ARTEX remembers and strategizes, Claude Code executes. Flipping it (Claude Code plans, ARTEX workers execute) discards ARTEX's planner and leans on its weaker executors. The modes above let the user move the line anywhere on that spectrum.

### Task D1: External-executor intent mode

**Files:**
- Modify: `db/exploration.go` / the intent/node schema — an `executor` attribute on an intent (`internal` | `external`), plus a task-level `execution_mode` (`internal` default | `external` | `hybrid`)
- Modify: `server/engine.go` / `server/manager.go` — resolve each intent's executor from the task mode (hybrid: from the planner's per-intent tag/cost); when `external`, do not spawn an internal worker; mark it `awaiting_external` and leave it in a pullable queue
- Modify: `agent/planner.go` or the profile — a task-level / profile-level `execution_mode` switch, and (for hybrid) a per-intent `executor` hint the planner may set
- Test: `server/external_intent_test.go`

**Interfaces:**
- Consumes: the planner's intent creation; the task's `execution_mode`.
- Produces: intents resolving to `executor=external` are queued, not run internally; a query `PendingExternalIntents(taskID)` returns them with their goal + context. `internal` mode is unchanged (full backward compatibility).

- [ ] **Step 1: Write the failing test** `TestExternalIntentNotRunInternally`: create a task in external-executor mode, run one planner round that emits an intent; assert no internal worker spawns and the intent is listed as pending-external.
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** the mode, schema attribute, and engine branch.
- [ ] **Step 4: Run to verify pass.** Run: `go test ./server/ -run ExternalIntent -v`.
- [ ] **Step 5: Commit.**

### Task D2: MCP executor tools — pull, write, complete

**Files:**
- Modify: `server/mcpserver_tools.go` — add executor tools: `next_worker_intent` (returns the next pending-external intent for a task: id, goal, task brief, relevant graph slice), `report_finding`, `insert_assets`, `record_fact` (bound to the pulled `intent_id`), `complete_intent(intent_id, summary)`
- Modify: the orchestration write-tool constructors so they accept an explicit `intent_id`/`task_id` from the MCP session context instead of an in-process worker context
- Test: `server/mcpserver_executor_test.go`

**Interfaces:**
- Consumes: D1's `PendingExternalIntents`; the existing `report_finding`/`insert_assets` graph writers.
- Produces: `next_worker_intent(task_id)→intent`, `complete_intent(intent_id, summary)`, and write tools that validate the `intent_id`/`task_id` belong to a task the caller pulled. A write for an intent not held by this session is rejected.

- [ ] **Step 1: Write the failing test** `TestExecutorPullWriteComplete` (pull an intent, report a finding against it, complete it → finding is on the graph under that intent, intent leaves the queue) and `TestExecutorCannotWriteForeignIntent` (write for an intent_id not pulled → error).
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** the executor tools and the `intent_id`-scoped write path.
- [ ] **Step 4: Run to verify pass.** Run: `go test ./server/ -run 'ExecutorPull|ExecutorCannotWrite' -v`.
- [ ] **Step 5: Commit.**

### Task D3: Lease and timeout for external intents

**Files:**
- Modify: `server/engine.go` / `server/manager.go` — reuse or mirror the existing worker lease model (`lease_status`, `wait_for_lease` exist for internal workers) for external intents: a pulled intent is leased; an un-completed lease past a timeout is requeued or failed so the planner is not stranded.
- Test: `server/external_lease_test.go`

**Interfaces:**
- Consumes: D1's queue, D2's pull/complete.
- Produces: `next_worker_intent` leases the intent with a deadline; `complete_intent` clears it; a lease-expiry sweep requeues or fails abandoned intents.

- [ ] **Step 1: Write the failing test** `TestAbandonedExternalIntentRequeued`: pull an intent, let the lease expire without completing; assert it is requeued (or failed per policy) and pullable again.
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** the lease + sweep.
- [ ] **Step 4: Run to verify pass.** Run: `go test ./server/ -run AbandonedExternalIntent -v`.
- [ ] **Step 5: Commit.**

### Task D4: The Claude Code executor loop (user side) + docs

**Files:**
- Create: `docs/claude-code-executor.md` — the operator runbook: connect Claude Code to ARTEX (Part C), set the task to external-executor mode, and run the loop: `next_worker_intent` → do the checks with Claude Code's own tools → `report_finding`/`insert_assets`/`record_fact` → `complete_intent` → repeat until no pending intents.
- Create: `skills/claude-code-executor/SKILL.md` (optional, if the user wants a reusable Claude Code skill that encodes the loop and the scope/safety rules)

**Interfaces:**
- Consumes: Parts C and D1–D3.
- Produces: a documented, repeatable way for the user's Claude Code to be the executor. No ARTEX code.

- [ ] **Step 1:** Write the runbook; dry-run it against a benign scoped target on the user's Mac end to end (Groq plans, Claude Code executes one intent, finding lands in ARTEX).
- [ ] **Step 2:** Capture the real end-to-end exchange (redacted) as the worked example.
- [ ] **Step 3: Commit.**

---

## Self-review

- **Spec coverage:** Groq reasoning bug → A1–A4. "Strong Groq model as planner" → A4 + D (profile drives planner). "Claude Pro runs subagents and the actual checks" → C (operator) + D (executor). "Wasting usage is the last thing I want" → B1–B4 and A2 (bounded reasoning replay). Every ask maps to a task.
- **Dependency order:** A and B touch Norma (fork + `replace` repoint — do once, in whichever of A/B lands first). C is independent of A/B. D depends on C. Recommended merge order: A → B → C → D.
- **Type consistency:** `ReasoningFormat`/`EchoReasoning` named identically across Norma `Config`, ARTEX `Config`, DTO, and env; `MessageCacheBoundary` is the single name for B1/B1a; `executor`/`intent_id`/`task_id` consistent across D1–D3.
- **Review Focus:** each of the six lines is pinned by a named test in A2/A3, B1, C2, D2, D3.
- **Proportion:** this plan is decisions, signatures and test names, not implementations; Part D is deliberately MVP-scoped with the one open split flagged for review.
