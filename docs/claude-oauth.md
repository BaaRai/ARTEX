# Running ARTEX on a Claude Subscription (`claude-oauth`)

The `claude-oauth` LLM provider runs ARTEX's planner, workers, main agent, chat, and helper calls on a personal Claude subscription token (`claude setup-token`) rather than a pay-per-token API key. Under the hood, ARTEX communicates with a lightweight Node.js sidecar (`sidecar/claude-bridge`) that drives the [Claude Agent SDK](https://code.claude.com/docs/en/agent-sdk/overview) and the unmodified Claude Code CLI binary. Everything above the model layer—tool execution, container sandboxing, scope enforcement, approval gates, goals, budgets, and context compaction—operates identically to any other LLM format.

> **Review Anthropic's terms before using subscription authentication.** Anthropic's documentation says subscription (OAuth) login is designed to support ordinary use of Claude Code and other native Anthropic applications, tells developers building on the Agent SDK to use API keys, and does not allow third parties to offer Claude.ai login or to route requests through subscription credentials on behalf of their users. It does not say whether one operator running their own subscription through the Agent SDK in self-hosted software is allowed. Read Anthropic's [legal and compliance documentation](https://code.claude.com/docs/en/legal-and-compliance) and your plan's terms before deciding; Anthropic may enforce these restrictions without prior notice. If in doubt, configure a standard API-key profile instead.

---

## Setup

### 1. Generate a Subscription Token

Run `claude setup-token` on any machine with a web browser. Copy the printed OAuth token (`sk-ant-oat01-...`).

ARTEX enforces strict credential isolation for subscription tokens:

- **UI-only storage**: Tokens exist only inside encrypted LLM profiles in the database. There is no server-wide token setting and no environment-variable configuration path. A profile with an empty token fails immediately with `no usable Claude token (401)` before launching the sidecar.
- **No host login inheritance**: ARTEX never reads an existing `claude` login from the host machine or container filesystem.
- **Environment scrubbing**: Any `CLAUDE_CODE_OAUTH_TOKEN` present in the ARTEX server's startup environment is ignored and stripped alongside other startup secrets so agent shells, custom tools, and MCP servers cannot inherit it.
- **CLI isolation**: The sidecar inherits no token: secret-looking variables are stripped from its environment, and each session's token travels inside its `open` command over stdio. Every Claude Code CLI runs with a private, empty config directory (`0700`, one per sidecar process, removed when the sidecar exits) and an empty temporary working directory of its own, removed when the session closes.

### 2. Build or Verify the Sidecar

- **Docker deployments**: The official `Dockerfile` compiles and installs the sidecar automatically at `/app/claude-bridge`, along with the platform's Claude Code binary.
- **Source builds**: Compile the TypeScript sidecar once using Node.js 22 or newer:

  ```bash
  cd sidecar/claude-bridge
  npm ci
  npm run build
  ```

  At runtime, ARTEX looks for `claude-bridge/`, `sidecar/claude-bridge/` or `../sidecar/claude-bridge/` next to the `artex` binary, then `sidecar/claude-bridge/` or `../sidecar/claude-bridge/` under the current working directory, and launches `dist/main.js` using `node` from `PATH`.

### 3. Create and Bind the Profile

1. Open **LLM** in the sidebar (AI & Tools), go to **Model profiles → Create**, and select **Claude OAuth** as the format.
2. Paste your token into `CLAUDE_CODE_OAUTH_TOKEN`. This field is write-only; leaving it blank when editing an existing profile preserves the saved token, unless you change the proxy, which requires entering the token again.
3. Choose a model and reasoning effort:
   - **Defaults**: Model defaults to `opus` (the CLI alias for the latest Opus release) and reasoning effort defaults to `high` for every bound role. You can override either with a specific model ID or CLI alias (`sonnet`, `haiku`) and any supported effort level (`low`, `medium`, `high`, `xhigh`, `max`).
   - **Model discovery**: The model picker queries the Anthropic Models API (`GET /v1/models` routed through the profile's proxy, if configured) and falls back to Claude Code's built-in `/model` list if that request fails or returns nothing.
   - **Thinking**: Setting Thinking to *Enabled* configures adaptive thinking with summarized display; *Disabled* turns thinking off.
4. Click **Test connection** to run a live inference check, then click **Set as active** on the profile card (new profiles are not activated automatically), or bind it to specific agents or a task's profile chain.

### 4. Profile Pinning and Runtime Defaults

Subscription profiles are **pinned**: work assigned to a `claude-oauth` profile never fails over to another profile—not through the global failover pool, task profile chains, or circuit breakers. Even if a pay-per-token API profile appears later in a profile chain, a `claude-oauth` profile acts as the terminal entry in that chain. When quota runs low, tasks pause cleanly and wait for the window to reset rather than spending API credit.

Fixed runtime parameters:

- **Session lifecycle**: Idle SDK sessions close after 30 minutes. The sidecar process stops automatically after 30 minutes with no active sessions or calls.
- **Concurrency cap**: Each sidecar keeps up to 16 live CLI sessions. Opening another one evicts the least-recently-used idle session; busy sessions are never evicted, so the count can briefly exceed 16.
- **Quota stop threshold**: New turns pause when any limiting usage window (five-hour, weekly or per-model) reaches 90%.
- **Refusal fallback**: Turns halted by model safeguards switch that conversation to `claude-opus-5`.
- **Proxy handling**: Profile proxies must use `http://` or `https://`; the proxy is set as `HTTP(S)_PROXY` for that session's CLI process and is also used for the model list. Inherited `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` are ignored.

> **Stretching subscription quota**: Running `opus` at `high` effort across every role consumes five-hour and weekly windows fastest. When running many parallel workers, consider binding the worker agent (or a task's profile chain) to a second `claude-oauth` profile configured with `sonnet`, keeping the planner and main agent on `opus`.

---

## Quota Exhaustion, Holds, and Automatic Resume

Claude Code emits a rate-limit status event whenever a window's state changes—reporting whether the currently limiting window (five-hour, seven-day, or model-specific weekly) is healthy, past a warning mark, or exhausted, along with its reset timestamp and overage status.

ARTEX places a **credential-level hold** on a token whenever any of the following conditions occurs (profiles backed by a different OAuth token continue running normally):

1. **Window exhausted**: The limiting window reports status `rejected` or fails a turn with `quota_exhausted`.
2. **90% threshold reached**: The larger of the window's reported `utilization` and `surpassed_threshold` reaches `0.90`. Bare warning events that carry no numeric utilization value are ignored, since server-side warning thresholds are undocumented and can fire well before a weekly window is depleted.
3. **Paid extra usage detected**: The response indicates paid overage billing is active (`is_using_overage`, `overage_in_use`, or `rate_limit_type == "overage"`).

When a hold engages, any turn currently streaming finishes normally. Subsequent model calls on that token reject immediately inside ARTEX without contacting the sidecar or Anthropic's API. The hold remains active until `resets_at + 1 minute` (or for 30 minutes if no reset timestamp was supplied or it is already in the past, after which the next call serves as the probe). When holds overlap, the later one wins, so a five-hour reset does not lift a weekly hold.

### Task Behavior During a Quota Hold

A quota hold acts as a clean checkpoint rather than an execution error:

- **Workers** stop at the boundary between turns. Active intents transition to *blocked* with reason `llm_quota_exhausted`, preserving their full transcript and completed tool outputs. Workers do not claim queued intents while the task is waiting.
- **The planner** suspends planning rounds without recording the rejected call as a planning retry failure.
- **Goal decomposition** on newly submitted tasks is deferred rather than failed, running automatically once the hold clears.
- **The main agent and chat** immediately return an error message stating the reset time. Messages sent to the main agent remain in conversation history and are answered alongside the next message after reset; chat messages can be resent once the window reopens.
- **Task timeouts** pause for the duration of the wait, crediting elapsed wait time back to the task deadline.

![Subscription hold and task wait state machine](diagrams/claude-bridge-states.svg)

Task wait states are stored in PostgreSQL (`task_llm_waits`) and survive server restarts. While waiting, the task's LLM status badge displays **Subscription limit · resumes `<time>`** and records wait/resume transitions in the activity feed. Once the reset time passes, the scheduler automatically lifts the wait, reopens all `llm_quota_exhausted` intents, and resumes execution.

To resume manually ahead of schedule (for example, after upgrading your Claude subscription tier), open the task's LLM settings and click **Save**: if the task was waiting, this clears the hold on that token (freeing every profile and task that uses it) and reopens blocked intents immediately. If the window is still exhausted, the first call will re-establish the wait; if the hold was triggered by paid extra usage, manual resumption allows subsequent calls to proceed on extra usage.

Ordinary transient HTTP 429 rate limits (unrelated to window exhaustion) and transient API or local bridge failures do not trigger a quota hold; they execute bounded retries on the same profile as usual.

### Dashboard Usage Panel

The dashboard's **Claude subscription usage** panel displays the latest window metrics observed for each active token: utilization percentage, time remaining until reset, and observation timestamp. These figures come passively from rate-limit events attached to normal model responses—the panel never polls Anthropic on its own and consumes zero quota.

- Tokens are labeled by the `claude-oauth` profile names that use them; raw tokens are never logged or returned by the API.
- Readings start empty at server startup; the panel fills in after the first Claude call. Once a token has reported anything, its five-hour and seven-day windows are always listed (*No data yet* until a report for that window arrives); model-specific weekly and extra-usage windows appear once reported by the CLI. `utilization` is a 0–1 fraction, `null` when no figure was reported or the window has since reset.
- Because the CLI emits events on state changes rather than every turn, timestamps may be several minutes old. Windows whose `resets_at` timestamp has already passed display as reset. Rows at or above 90% are highlighted, and held tokens display **Paused until `<time>`**.

Any authenticated user can query the backing endpoint at `GET /api/llm/claude-usage`:

```jsonc
{
  "stop": 0.9,
  "credentials": [
    {
      "credential": "token:3f9a1c0d5e7b2a64", // Derived credential key, never the OAuth token
      "profiles": ["Claude Max", "Claude planner"],
      "hold": null,                           // Or {"reason":"near_limit","window":"seven_day","until":"...","resets_at":"..."}
      "windows": [
        {
          "window": "five_hour",
          "utilization": 0.37,
          "resets_at": "2026-12-08T21:00:00Z",
          "status": "allowed",
          "reset": false,
          "using_overage": false,
          "observed_at": "2026-12-08T18:02:11Z"
        },
        {
          "window": "seven_day",
          "utilization": null,
          "resets_at": null,
          "reset": true,
          "using_overage": false,
          "observed_at": "2026-12-01T09:40:00Z"
        }
      ]
    }
  ]
}
```

---

## Safeguard Refusal Fallback

When model safeguards halt a response mid-turn (`stop_reason: "refusal"`), ARTEX discards the refused turn rather than passing it upstream as an assistant reply. The provider switches that conversation to `claude-opus-5` within the same profile and subscription, preserving all other profile settings (effort, thinking, tools, and system prompt) and rebuilding the session from ARTEX's clean conversation history. The fallback runs on the same subscription and counts against the same limits, including the weekly Opus window.

- **Transparent vs. retried switch**: If no content blocks had been streamed to the caller before the refusal arrived, the provider rebuilds the session on `claude-opus-5` and retries immediately inside the same call. If partial text had already streamed, the call returns a retryable error, and ARTEX's task router or worker error handler reissues the turn on `claude-opus-5`.
- **Session stickiness**: Once switched, that conversation remains on `claude-opus-5` until its session expires after 30 minutes of inactivity (or until the ARTEX server restarts). Other concurrent conversations on the same profile stay on the profile's primary model.
- **Loop prevention**: If a refusal occurs while already running on `claude-opus-5`, the error is surfaced directly without further model switching or profile failover.
- **CLI fallback disabled**: Claude Code's internal refusal fallback and same-model refusal retry mechanisms are explicitly turned off (`CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_REFUSAL_RETRY=1`, `switchModelsOnFlag: false`) so the CLI never mutates session history behind ARTEX's back. Every fallback transition logs `[claude-bridge] refusal fallback` at `INFO` level with the session key, source/target models, and refusal category.

---

## How the Bridge Works

![Bridge layer deployment view](diagrams/bridge-deployment.svg)

ARTEX's internal LLM layer is stateless and passes the complete message history on every request, whereas Claude Agent SDK sessions maintain state inside long-lived CLI processes. For each ARTEX conversation (planner, worker, or chat), the Go provider maps its session ID to one SDK session in the sidecar and stores cryptographic digests of the messages that session has already processed:

- **Incremental continuation**: When a new call's history matches the stored digests plus a single new user turn (tool execution results or new user text), the provider sends a `continue` command containing only the delta. This keeps the underlying Claude session and its prompt cache intact.
- **Session rebuild**: When history diverges—due to context compaction, newly unlocked skill tools, modified system prompts, task resumption, or a closed/desynced CLI process—the provider opens a fresh SDK session and replays prior turns in the opening message as a nonce-delimited transcript.
- **One-shot calls**: Tool-less requests (compaction summaries, side questions, background helpers) run in ephemeral sessions that close immediately upon completion.

ARTEX exposes its tools to the SDK through an in-process MCP server (`mcp__artex__<name>`) with byte-identical JSON Schemas. All built-in Claude Code tools (shell, file edit, web fetch, etc.) are disabled via `tools: []` and redundantly blocklisted via `disallowedTools`. When the model emits a tool call, the sidecar parks the MCP handler and emits `turn_done` to ARTEX. ARTEX executes the tool through its normal container sandbox and approval pipeline, then supplies the output in the subsequent `continue` command to unblock the parked handler.

![One tool-use turn and its continuation](diagrams/claude-bridge-sequence.svg)

If the CLI ever initiates an unrequested turn or attempts to invoke a non-`mcp__artex__*` tool, the sidecar immediately declares a **desync** and terminates the session so ARTEX rebuilds cleanly from authoritative history on the next call. Local bridge faults (such as an unexpected sidecar exit or desync before any events stream) automatically retry once on a fresh session. When a session closes, ARTEX logs turn count, tool calls, rebuild count, and token usage (including cache reads and writes).

For deeper architectural references:

- Wire specification: [`sidecar/claude-bridge/PROTOCOL.md`](../sidecar/claude-bridge/PROTOCOL.md)
- Go & TypeScript class structure: [`diagrams/claude-bridge-classes.svg`](diagrams/claude-bridge-classes.svg)
- Architecture & design rationale (Chinese): [`claude-oauth-design.zh.md`](claude-oauth-design.zh.md)
- Diagram generator script: `docs/diagrams/gen_bridge_diagrams.py`

---

## Differences from a Direct API Provider

- **Prompt cache resets on session rebuild**: Rebuilding a session sends the conversation history as a single new transcript message, incurring a full cache write. Normal multi-turn tool loops keep the cache warm; compaction, dynamic tool-set changes, and server restarts each cost one rebuild.
- **Prior thinking blocks are not replayed**: Cryptographically signed thinking blocks cannot be injected into a newly opened session, so a rebuilt session retains earlier reasoning only through visible assistant text and tool calls.
- **Transcript replay format**: In a rebuilt session, earlier turns appear as structured text blocks inside the initial user prompt (showing roles, text, tool call IDs/arguments, and tool results) rather than native multi-turn API messages.
- **CLI-injected system context**: Every Claude Code request prepends a short billing header, an Agent SDK identifier, a runtime environment block (pointing at an empty temporary directory, OS, and date), and an account email note. The SDK provides no option to strip these blocks.
- **Shared account quota**: Usage limits are shared across the planner, all workers, main agent, chat, and any interactive Claude Code or `claude.ai` sessions using the same account.
- **Unsupported profile settings**: Profile-level custom rate limits, custom session headers, custom `User-Agent`, `temperature`, stop sequences, and connection retry counts do not apply (the CLI manages its own HTTP transport and transient retries). `max_output_tokens` is honored when opening a session.
- **LLM traffic recording**: Token counters work identically to direct API providers. When raw LLM recording is enabled, ARTEX records the token-scrubbed JSON Lines commands and events exchanged with the sidecar rather than the underlying HTTPS payloads sent by the CLI binary.
- **Process footprint**: Active tasks run one Node.js sidecar process plus one Claude Code CLI child process per live session (capped at 16 concurrent sessions).
