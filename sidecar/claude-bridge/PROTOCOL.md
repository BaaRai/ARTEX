# `claude-bridge` Wire Protocol (Version 4)

The Go `claude-oauth` provider (`agent/claude_bridge*.go`) spawns `node dist/main.js` and communicates with it over standard streams using newline-delimited JSON (JSON Lines). `src/protocol.ts` defines the TypeScript wire types corresponding to this specification.

- **`stdin`**: Commands sent from the Go host to the sidecar (one JSON object per line).
- **`stdout`**: Events emitted by the sidecar to the Go host (one JSON object per line).
- **`stderr`**: Credential-scrubbed diagnostic logs for operators. Never parsed as protocol input.

---

## Handshake, Versioning, and Process Lifecycle

At startup, the sidecar emits a single `ready` frame on `stdout`:

```json
{"type":"ready","protocol":4,"sdk_version":"0.3.337"}
```

The Go host checks `protocol` and refuses to run against any other version. When `stdin` reaches EOF, the sidecar closes all active sessions, cleans up temporary directories, and exits—ensuring an unexpected host crash never leaves orphaned Claude Code CLI processes running.

### Protocol Revision History

- **Version 2**: Added `rate_limit` and `session_init` events, along with strict desync teardown if a foreign (non-ARTEX) tool call appears.
- **Version 3**: Added the `refusal` error kind (carrying an optional `category`). Refused turns now end in `turn_error` instead of `turn_done`, preventing the host from treating a safeguard refusal as a completed assistant message.
- **Version 4**: Made per-session `oauth_token` mandatory on `open` and introduced the `models` command so sessions never fall back to an ambient machine login.

---

## Credential and Environment Isolation

Every spawned Claude Code CLI process authenticates solely with the `oauth_token` (`claude setup-token`, scope `user:inference`) supplied in the command payload:

1. **No ambient fallback**: `open` and `models` commands without a non-empty `oauth_token` are rejected immediately before any CLI process starts.
2. **Environment scrubbing**: Inherited credential, endpoint, proxy and behaviour-switch variables (`CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, custom base URLs, `HTTP(S)_PROXY`, `ALL_PROXY`, `NO_PROXY`, `MCP_TOOL_TIMEOUT`, `CLAUDE_CODE_MAX_OUTPUT_TOKENS`, `CLAUDE_CODE_REFUSAL_FALLBACK_CATCH_ALL`, etc.), all `ARTEX_*` variables and parent Claude Code session markers (`CLAUDECODE`, `CLAUDE_CODE_SESSION_ID`, …) are stripped from the child CLI environment. (The Go host has already removed secret-looking variables before starting the sidecar.) Only the session's `oauth_token` is injected as `CLAUDE_CODE_OAUTH_TOKEN` for that child process.
3. **Private config directory**: Every CLI runs with a private config directory (`CLAUDE_CONFIG_DIR` and `CLAUDE_SECURESTORAGE_CONFIG_DIR`: one directory, created empty with mode `0700` at sidecar startup, shared by that sidecar's CLIs and removed when the sidecar exits). Each session also gets its own empty temporary working directory, removed when the session closes.
4. **Redaction**: Tokens are never written to `stderr` or echoed in any `stdout` event.

---

## Sessions and Turns

- **Session**: A single Claude Agent SDK `query()` backed by one long-lived Claude Code CLI process. The Go host assigns a `session` ID that is unique within the lifetime of the sidecar process.
- **Turn**: A single host `Stream` invocation (`open` or `continue`). The host generates a fresh `turn` ID for each turn, and the sidecar attaches that `turn` ID to every stream, completion, or error event belonging to it so stale frames are unambiguously identifiable.

---

## Host-to-Sidecar Commands (`stdin`)

### `open`

Creates a new SDK session and begins its opening turn with `prompt` as the initial user message.

```json
{
  "type": "open",
  "session": "s1",
  "turn": "t1",
  "options": {
    "model": "opus",
    "system": "...",
    "tools": [
      {"name": "lookup", "description": "...", "input_schema": {"type": "object"}}
    ],
    "thinking": {"type": "adaptive", "display": "summarized"},
    "effort": "high",
    "max_output_tokens": 32768,
    "proxy": "http://host:3128",
    "oauth_token": "sk-ant-oat01-..."
  },
  "prompt": [
    {"type": "text", "text": "..."}
  ]
}
```

Option semantics:

- `system`, `tools`, and `oauth_token` are required. Missing or blank `oauth_token` immediately returns `turn_error` (`bad_request`) without starting a session.
- `model` and `effort` map to the SDK's `model` and `effort` options (`low` | `medium` | `high` | `xhigh` | `max`; the Go host defaults to `"opus"` and `"high"`).
- `thinking` maps to the SDK's `ThinkingConfig` (`adaptive`, `enabled` with `budget_tokens`, or `disabled`).
- `max_output_tokens` sets `CLAUDE_CODE_MAX_OUTPUT_TOKENS` for the session.
- `proxy` sets `HTTP_PROXY` and `HTTPS_PROXY` for the session's CLI API traffic when provided.
- **Tool sandboxing**: Host tools are served via an in-process MCP server under `mcp__artex__<name>` with byte-identical JSON Schemas. All built-in Claude Code tools are disabled (`tools: []`) and redundantly denied by name (`disallowedTools` covering `BUILTIN_TOOL_NAMES` plus legacy aliases). Automatic context compaction and tool search are also disabled so the Go host retains full control of conversation history.
- **Refusal handling**: Built-in CLI refusal reactions are disabled (`CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1`, `CLAUDE_CODE_DISABLE_REFUSAL_RETRY=1`, and `switchModelsOnFlag: false`) so only the Go host decides how to handle a refusal.

### `continue`

Advances an idle session by one turn.

```json
{
  "type": "continue",
  "session": "s1",
  "turn": "t2",
  "tool_results": [
    {
      "tool_use_id": "toolu_1",
      "content": [{"type": "text", "text": "..."}],
      "is_error": false
    }
  ],
  "prompt": [
    {"type": "text", "text": "..."}
  ]
}
```

A `continue` payload must match one of two shapes depending on how the previous turn ended:

1. **After a turn with tool calls**: `tool_results` must supply results for the exact set of `tool_use_ids` reported in the preceding `turn_done` (order does not matter). If extra `prompt` text blocks are also supplied (for example, host reminders or injected skill instructions), they are appended, in order, to the result of the turn's last tool call (block order of `tool_use_ids`, not array order; only `text` blocks are kept) because the CLI provides no separate user-message slot mid-tool-round.
2. **After a turn without tool calls**: `prompt` only (a new user message), with `tool_results` omitted.

Any other payload shape fails the turn with `turn_error` (`bad_request`) and closes the session.

### `interrupt`

```json
{"type": "interrupt", "session": "s1"}
```

Emits `turn_error` (`interrupted`) if a turn is active, aborts it via the SDK's `interrupt()` call (waiting at most 3 seconds), and closes the session; an idle session is simply closed. `interrupt` for an unknown session is ignored. Interrupted sessions are never reused because host and CLI histories are no longer guaranteed to match.

### `close`

```json
{"type": "close", "session": "s1"}
```

Terminates the session immediately. Any parked MCP tool handlers return an error to unblock the CLI before the child process is stopped and the session's working directory is removed. `close` for an unknown session is ignored.

### `models`

Queries the list of models exposed by Claude Code's `/model` catalog for a credential.

```json
{
  "type": "models",
  "id": "m1",
  "options": {
    "oauth_token": "sk-ant-oat01-...",
    "proxy": "http://host:3128"
  }
}
```

- `oauth_token` is required; omitting it yields an `error` event carrying the same `id` and `kind: "bad_request"`.
- The sidecar opens a short-lived SDK `query()` whose prompt generator never yields a user message (no tools, no external settings, clean environment, empty temporary directory), reads `supportedModels()` and `accountInfo()`, and tears down the query within a 30-second timeout (a timeout returns `error` with kind `unknown`). No model request is made.
- Replies with either a `models` event or an `error` event (`kind: "auth"` if the CLI reports no valid login state).
- Note: Claude Code returns its built-in catalog without remotely verifying the token, and `user:inference`-scoped `setup-token` credentials only see the standard CLI model catalog. A real inference request (the console's **Test connection** button) is still required to confirm that a token is valid.

### `shutdown`

```json
{"type": "shutdown"}
```

Closes all live sessions (removing their working directories) and exits the sidecar process, which removes the shared config directory.

---

## Sidecar-to-Host Events (`stdout`)

### `ready`

Emitted once on startup (see [Handshake](#handshake-versioning-and-process-lifecycle)).

### `session_init`

```json
{
  "type": "session_init",
  "session": "s1",
  "tools": ["mcp__artex__lookup"],
  "model": "claude-opus-5-5"
}
```

Relays the CLI's initial `system/init` frame once during the session's first turn, reporting the active tool list and resolved model ID. Any tool outside `mcp__artex__*` is logged as a warning by both sidecar and host.

### `stream`

```json
{
  "type": "stream",
  "session": "s1",
  "turn": "t1",
  "event": {
    "type": "content_block_delta",
    "index": 0,
    "delta": {"type": "text_delta", "text": "Hi"}
  }
}
```

Forwards Anthropic Messages API streaming events for the active turn in native order:

1. `message_start` (includes echo input/cache usage)
2. Per content block: `content_block_start`, deltas (`text_delta`, `thinking_delta`, `signature_delta`, `input_json_delta`), `content_block_stop`
3. `message_delta` (stop reason and cumulative output usage)
4. `message_stop`

The refused turn's `message_delta`/`message_stop`, `ping` and unknown events, and subagent events (any `parent_tool_use_id`) are not forwarded. The rest are forwarded unchanged except `tool_use` `content_block_start` frames, where the sidecar strips the `mcp__artex__` prefix and restores any characters the CLI normalized to `_` (`[^A-Za-z0-9_-]`) back to the exact host tool name.

### `turn_done`

```json
{
  "type": "turn_done",
  "session": "s1",
  "turn": "t1",
  "stop_reason": "tool_use",
  "tool_use_ids": ["toolu_1"]
}
```

Emitted immediately after `message_stop` for normal completions. (Turns whose `message_delta` carries `stop_reason: "refusal"` never emit `turn_done`; they emit `turn_error` with `kind: "refusal"` instead.)

After `turn_done`, the session is idle. When `tool_use_ids` is non-empty, the CLI is waiting for those results: each handler is either parked or not yet invoked (results that arrive before their handler runs are held and returned when it fires), and the next command on this session must be a `continue` supplying matching `tool_results`.

### `rate_limit`

```json
{
  "type": "rate_limit",
  "session": "s1",
  "turn": "t1",
  "info": {
    "status": "allowed_warning",
    "resets_at": 1796528400,
    "rate_limit_type": "seven_day",
    "utilization": 0.91,
    "surpassed_threshold": 0.9,
    "is_using_overage": false
  }
}
```

Relays every SDK `rate_limit_event` (emitted by the CLI when subscription window state changes). Recognized `SDKRateLimitInfo` fields are type-checked, scrubbed and converted to `snake_case`; `status` is required (no event is sent without it), and any other field omitted by the CLI is omitted here:

- `status`: `"allowed"` | `"allowed_warning"` | `"rejected"` (for the currently limiting window)
- `resets_at`: Window reset timestamp in Unix seconds
- `rate_limit_type`: `"five_hour"` | `"seven_day"` | `"seven_day_opus"` | `"seven_day_sonnet"` | `"seven_day_overage_included"` | `"overage"`
- `utilization`, `surpassed_threshold`: Fractions in `0..1`
- `is_using_overage`, `overage_in_use`, `overage_status`: Extra-usage billing indicators

`turn` is included when a host turn is currently active. The sidecar takes no action on `rate_limit` events; quota hold decisions belong entirely to the Go host. The host holds the login when `utilization` or `surpassed_threshold` reaches 0.9 on an `allowed`/`allowed_warning` window, when `status` is `rejected`, or when overage is in use (`is_using_overage`, `overage_in_use`, or `rate_limit_type == "overage"`). A hold blocks new turns and lets running ones finish.

### `turn_error`

```json
{
  "type": "turn_error",
  "session": "s1",
  "turn": "t1",
  "error": {
    "kind": "quota_exhausted",
    "message": "You've hit your session limit · resets 5pm",
    "status": 402,
    "resets_at": 1796528400,
    "limit_type": "five_hour"
  }
}
```

Indicates that the turn failed. Unless the session had already ended, a `session_closed` event follows immediately. `message` is scrubbed of credential patterns, and `status` (when present) gives the HTTP status equivalent used by the Go host:

| `kind` | `status` | Meaning and Host Behavior |
| --- | --- | --- |
| `quota_exhausted` | `402` | Subscription window or extra-usage budget depleted (`rejected` rate-limit status, CLI limit error text, or `billing_error`). Host starts no new turn on any session using that token; calls fail with a 402 that is pinned to the profile and parked by the task router until `resets_at` + 1 minute (30 minutes if the reset time is unknown). |
| `rate_limited` | `429` | Transient API rate limit not resolved by CLI internal retries. Retried on the same profile without holding quota. |
| `overloaded` | `529` | Anthropic API temporarily overloaded. |
| `server` | `500` | Upstream API server error. |
| `auth` | `401` | Missing login, invalid or expired OAuth token, or suspended account. |
| `invalid_request` | `400` | Request rejected by the API. |
| `prompt_too_long` | `413` | Prompt exceeds the model's context window. |
| `model_not_found` | `404` | Requested model ID or alias is unknown or unavailable to the account. |
| `max_output_tokens` | `400` | Response exceeded the configured output token cap. |
| `bad_request` | `400` | Protocol violation by the host (e.g., missing `oauth_token`, duplicate session id, empty `open` prompt, tool names that collide after `[^A-Za-z0-9_-]` → `_` normalization, or a malformed `continue`). The host retries a `bad_request` on `continue` locally like a local failure. |
| `refusal` | *(none)* | Model safeguards stopped generation (`stop_reason: "refusal"`). Includes optional `category` from `stop_details.category` (e.g., `"cyber"`). Refused `message_delta`/`message_stop` frames are suppressed, the session closes, and the host switches that conversation to its refusal fallback model (`claude-opus-5`). |
| `desync` | *(none)* | CLI state diverged from host-driven turns (see [Desync Detection](#desync-detection-and-local-faults)). |
| `interrupted` | *(none)* | Turn stopped in response to a host `interrupt` command. |
| `stream_restarted` | *(none)* | CLI emitted a second `message_start` before completing `message_stop`. |
| `unstreamed` | *(none)* | Final SDK result arrived without preceding stream events. |
| `session_ended` | *(none)* | CLI process exited unexpectedly, or command targeted a closed/unknown session ID. |
| `unknown` | *(none)* | Unclassified sidecar or SDK error. |

### `session_closed`

```json
{"type": "session_closed", "session": "s1", "reason": "desync: ..."}
```

Confirms that session `s1` has terminated and been cleaned up (due to host `close`, turn failure, desync, or CLI exit). A later `continue` for `s1` receives `turn_error` with `kind: "session_ended"`; `interrupt`/`close` for it are ignored, and `open` with that id starts a new session. A duplicate `open` for a live id gets `bad_request` and does not close the existing session.

### `models`

```json
{
  "type": "models",
  "id": "m1",
  "models": [
    {
      "value": "default",
      "resolved_model": "claude-opus-5-5",
      "display_name": "Default (recommended)",
      "description": "Opus 5.5 · Most capable"
    },
    {
      "value": "sonnet",
      "resolved_model": "claude-sonnet-5",
      "display_name": "Sonnet",
      "description": "..."
    }
  ]
}
```

Answers a `models` command with the SDK's `ModelInfo` entries in catalog order: `value` (alias or full model ID accepted by `open`), `resolved_model` (underlying model ID when known), `display_name`, and `description`.

### `error`

Reports an unparseable or undispatchable command (`{"type":"error","session":"s1","message":"..."}`), or answers a failed `models` command when carrying `id` and a structured `error` object:

```json
{
  "type": "error",
  "id": "m1",
  "message": "not logged in: ...",
  "error": {"kind": "auth", "message": "not logged in: ...", "status": 401}
}
```

---

## Desync Detection and Local Faults

Because the host resends its whole history on every call and reuses an SDK session only when its history digests and options match (and the sidecar has not restarted), the sidecar guarantees that a live session never accumulates turns or tool executions that the host did not initiate. The sidecar immediately aborts and closes a session with `kind: "desync"` if any of the following occurs:

- A `message_start` event arrives when no host turn is open (for instance, if the CLI timed out a parked MCP handler and resumed generating on its own).
- An API error frame or an unstreamed response arrives outside a host turn.
- The CLI emits a `tool_result` that was not supplied by the host.
- The CLI aborts a parked tool handler without a corresponding host `interrupt`.
- An MCP tool invocation arrives that does not belong to the active assistant message or cannot be correlated to a streamed `tool_use` block. (Handlers correlate calls via `_meta["claudecode/toolUseId"]`, falling back to `(tool name, canonical JSON arguments)` against streamed blocks if metadata is absent.)
- A `content_block_start` begins a `tool_use` outside the session's registered `mcp__artex__*` tools, or begins any non-host tool block (`server_tool_use`, `mcp_tool_use`, etc.). This check fires on `content_block_start` before the CLI can invoke a tool, and the offending block is never forwarded to the host.
- The CLI emits `model_refusal_fallback`, indicating it silently retried a refused turn on another model despite refusal fallback being disabled.

Refusal signals are deduplicated per turn across whichever source fires first: `message_delta` (`stop_reason: "refusal"`), the CLI's `model_refusal_no_fallback` notice, or a refusal error frame. The first signal emits `turn_error` (`refusal`) and closes the session so trailing frames are ignored; a refusal signal arriving while no host turn is open is treated as a `desync`.

Local transport-class failures (`desync`, `stream_restarted`, `unstreamed`, `session_ended`, `unknown`, and unexpected sidecar process exits) carry no HTTP status code. If no stream events have been delivered to the caller yet, the Go host transparently rebuilds the session from its transcript and retries once; it never treats these errors as grounds to fail over to another LLM profile.
