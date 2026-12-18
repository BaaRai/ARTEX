// Wire types of the host <-> sidecar protocol. One JSON object per line on
// stdin (commands) and stdout (events); stderr carries logs only. PROTOCOL.md
// is the prose version of this file and must change with it.

export const PROTOCOL_VERSION = 4;

/** A host tool as norma describes it: the schema is served to the CLI byte-identical. */
export interface HostTool {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

export interface TextBlock {
  type: "text";
  text: string;
}

export interface ToolResult {
  tool_use_id: string;
  content: TextBlock[];
  is_error?: boolean;
}

/** SDK thinking config, passed through as-is (the host decides the mapping). */
export type ThinkingOption =
  | { type: "adaptive"; display?: "summarized" | "omitted" }
  | { type: "enabled"; budget_tokens?: number; display?: "summarized" | "omitted" }
  | { type: "disabled" };

export type EffortOption = "low" | "medium" | "high" | "xhigh" | "max";

export interface SessionOptions {
  /** SDK `model` option; empty = the CLI default model. */
  model?: string;
  /** The whole host system prompt (norma's segments joined). */
  system: string;
  tools: HostTool[];
  thinking?: ThinkingOption;
  effort?: EffortOption;
  /** Output cap for every request of the session (CLAUDE_CODE_MAX_OUTPUT_TOKENS). */
  max_output_tokens?: number;
  /** http(s) proxy for the CLI's API traffic. Empty = direct; inherited *_PROXY variables are never used. */
  proxy?: string;
  /** `claude setup-token` token the CLI runs on (required). */
  oauth_token?: string;
}

export interface ModelsOptions {
  oauth_token?: string;
  proxy?: string;
}

export interface ModelEntry {
  value: string;
  resolved_model?: string;
  display_name?: string;
  description?: string;
}

export type Command =
  | { type: "open"; session: string; turn: string; options: SessionOptions; prompt: TextBlock[] }
  | { type: "continue"; session: string; turn: string; tool_results?: ToolResult[]; prompt?: TextBlock[] }
  | { type: "interrupt"; session: string }
  | { type: "close"; session: string }
  | { type: "models"; id: string; options?: ModelsOptions }
  | { type: "shutdown" };

export type ErrorKind =
  | "quota_exhausted"
  | "rate_limited"
  | "overloaded"
  | "server"
  | "auth"
  | "invalid_request"
  | "prompt_too_long"
  | "model_not_found"
  | "max_output_tokens"
  | "refusal"
  | "desync"
  | "interrupted"
  | "stream_restarted"
  | "unstreamed"
  | "session_ended"
  | "bad_request"
  | "unknown";

export interface BridgeError {
  kind: ErrorKind;
  /** Short, credential-scrubbed description. */
  message: string;
  /** HTTP-equivalent status the host maps the error to (absent: transport-class failure). */
  status?: number;
  /** Subscription window reset, unix seconds (quota_exhausted only, when known). */
  resets_at?: number;
  /** Subscription window that ran out, e.g. five_hour (quota_exhausted only, when known). */
  limit_type?: string;
  /** Refusal category from the response's stop_details, e.g. cyber (refusal only, when present). */
  category?: string;
}

/**
 * The subscription rate-limit state the CLI reported (SDKRateLimitInfo of the
 * pinned SDK, renamed to snake case). Only fields the SDK declares are copied;
 * each is absent when the CLI sent none. The host decides what to do with it.
 */
export interface RateLimitInfo {
  /** allowed | allowed_warning | rejected (the currently limiting window). */
  status: string;
  /** When the limiting window resets, unix seconds. */
  resets_at?: number;
  /** five_hour, seven_day, seven_day_opus, seven_day_sonnet, seven_day_overage_included or overage. */
  rate_limit_type?: string;
  /** Fraction of the limiting window used (0..1), when the server sent it. */
  utilization?: number;
  /** Highest warning threshold passed, as a fraction of the limit (1 once rejected). */
  surpassed_threshold?: number;
  /** The request is being served from paid extra usage. */
  is_using_overage?: boolean;
  /** The server reports extra usage in use. */
  overage_in_use?: boolean;
  overage_status?: string;
}

export type BridgeEvent =
  | { type: "ready"; protocol: number; sdk_version: string }
  | { type: "stream"; session: string; turn: string; event: Record<string, unknown> }
  | { type: "turn_done"; session: string; turn: string; stop_reason: string | null; tool_use_ids: string[] }
  | { type: "turn_error"; session: string; turn: string; error: BridgeError }
  | { type: "session_closed"; session: string; reason: string }
  | { type: "rate_limit"; session: string; turn?: string; info: RateLimitInfo }
  | { type: "session_init"; session: string; tools: string[]; model?: string }
  | { type: "models"; id: string; models: ModelEntry[] }
  | { type: "error"; session?: string; id?: string; message: string; error?: BridgeError };
