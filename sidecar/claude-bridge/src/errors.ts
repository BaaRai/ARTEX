// Error classification and credential scrubbing. Every message that leaves the
// sidecar (events and logs) passes through scrub(); the host scrubs again.

import type { BridgeError, ErrorKind } from "./protocol.js";

const STATUS: Partial<Record<ErrorKind, number>> = {
  quota_exhausted: 402,
  rate_limited: 429,
  overloaded: 529,
  server: 500,
  auth: 401,
  invalid_request: 400,
  prompt_too_long: 413,
  model_not_found: 404,
  max_output_tokens: 400,
  bad_request: 400,
  // refusal has none on purpose (refusalError)
};

const SECRET_PATTERNS: RegExp[] = [
  /sk-ant-[A-Za-z0-9_-]+/g, // Anthropic API keys and OAuth tokens
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, // JWTs
  /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, // account email
  /\b(x-api-key|authorization|cookie)\s*[:=]\s*\S+/gi,
];

const MAX_MESSAGE = 600;

/** Removes anything credential-shaped and bounds the length. */
export function scrub(s: string): string {
  let out = String(s);
  for (const re of SECRET_PATTERNS) out = out.replace(re, "<redacted>");
  out = out.replace(/\s+/g, " ").trim();
  return out.length > MAX_MESSAGE ? `${out.slice(0, MAX_MESSAGE)}…` : out;
}

export function bridgeError(kind: ErrorKind, message: string, extra: Partial<BridgeError> = {}): BridgeError {
  const status = STATUS[kind];
  return { kind, message: scrub(message), ...(status !== undefined ? { status } : {}), ...extra };
}

/** An open-ended category label (stop_details.category), kept only when it looks like one. */
export function refusalCategory(v: unknown): string | undefined {
  return typeof v === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(v) ? v : undefined;
}

/**
 * A turn the model's safeguards stopped (stop_reason "refusal"). No HTTP
 * status: the API answered 200, so the host must neither fail over nor treat
 * it as a deterministic 4xx; it switches the session to its refusal fallback
 * model (design doc 7.1). The explanation the API may attach is unstable prose
 * and stays out of the message; the caller logs it.
 */
export function refusalError(category: unknown): BridgeError {
  const cat = refusalCategory(category);
  return bridgeError("refusal", `the model's safeguards stopped this turn (stop_reason refusal${cat ? `, category ${cat}` : ""})`, cat ? { category: cat } : {});
}

/** Subscription rate-limit state from the most recent rate_limit_event. */
export interface RateLimitState {
  status?: string;
  resetsAt?: number;
  rateLimitType?: string;
}

// Wording the CLI uses when a subscription window or extra-usage budget is used
// up (its "You've hit your session limit · resets 5pm" family). A transient 429
// is retried inside the CLI and, if it still fails, reads as an API error, so a
// bare "rate limit reached" deliberately does not match.
const QUOTA_TEXT =
  /you['’]ve hit your|usage limit|(?:session|weekly|daily|monthly|five[- ]hour|5[- ]hour|opus|sonnet) limit|·\s*resets|out of (?:extra usage|usage credits|credits)|spend limit|requires usage credits|credit balance/i;
const TOO_LONG_TEXT = /prompt is too long|too long|context (?:length|window)|maximum context/i;

/**
 * Classifies a synthetic API-error assistant message (SDKAssistantMessage.error)
 * plus the text the CLI put in it. `apiError` is the CLI's own sub-code when the
 * frame carries one (it marks usage-limit refusals "usage_limit_reached").
 */
export function classifyAssistantError(code: string, text: string, rl?: RateLimitState, apiError?: string): BridgeError {
  const quotaExtra = (): Partial<BridgeError> => ({
    ...(rl?.resetsAt ? { resets_at: rl.resetsAt } : {}),
    ...(rl?.rateLimitType ? { limit_type: rl.rateLimitType } : {}),
  });
  switch (code) {
    case "rate_limit":
      if (apiError === "usage_limit_reached" || apiError === "model_requires_usage_credits" || rl?.status === "rejected" || QUOTA_TEXT.test(text)) {
        return bridgeError("quota_exhausted", text || "subscription usage limit reached", quotaExtra());
      }
      return bridgeError("rate_limited", text || "rate limited");
    case "billing_error":
      return bridgeError("quota_exhausted", text || "billing error", quotaExtra());
    case "authentication_failed":
    case "oauth_org_not_allowed":
    case "account_on_hold":
    case "verification_required":
    case "cloud_credential_error":
      return bridgeError("auth", `${code}: ${text}`);
    case "overloaded":
      return bridgeError("overloaded", text || "overloaded");
    case "server_error":
      return bridgeError("server", text || "server error");
    case "model_not_found":
      return bridgeError("model_not_found", text || "model not found");
    case "max_output_tokens":
      return bridgeError("max_output_tokens", text || "response exceeded the output token maximum");
    case "invalid_request":
      return bridgeError(TOO_LONG_TEXT.test(text) ? "prompt_too_long" : "invalid_request", text || "invalid request");
    default:
      return classifyText(text, undefined, rl);
  }
}

/** Classifies an error result (or a thrown SDK error) from its text and HTTP status, when known. */
export function classifyText(text: string, status?: number | null, rl?: RateLimitState): BridgeError {
  if (status === 429 || /\b429\b/.test(text)) {
    return classifyAssistantError("rate_limit", text, rl);
  }
  if (status === 401 || status === 403 || /not logged in|please run \/login|failed to authenticate|invalid api key|oauth token/i.test(text)) {
    return bridgeError("auth", text);
  }
  if (status === 402) return classifyAssistantError("billing_error", text, rl);
  if (status === 529 || /overloaded/i.test(text)) return bridgeError("overloaded", text);
  if (status === 413 || TOO_LONG_TEXT.test(text)) return bridgeError("prompt_too_long", text);
  if (status === 404) return bridgeError("model_not_found", text);
  if (status === 400) return bridgeError("invalid_request", text);
  if (typeof status === "number" && status >= 500) return bridgeError("server", text);
  return bridgeError("unknown", text || "unknown error");
}
