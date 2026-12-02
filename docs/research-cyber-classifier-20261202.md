# Anthropic's Cybersecurity Classifiers — Research Report for ARTEx

**Date:** 2026-12-02 (UTC) · **Scope:** why ARTEx sees `provider refused a turn (Anthropic cyber classifier)` on `claude-sonnet-5-5` / `claude-opus-4-8` / `claude-sonnet-4-6` / `claude-haiku-4-5-20251001`, every official opt-out, documented community workarounds, timeline, and a ranked mitigation plan.

**Bottom line:** Since September 2026, Anthropic runs topic-classifiers on every request to its 5.x-generation frontier models, including *all* of the model's input (files, web results, memory) — not just the latest message (https://support.claude.com/en/articles/17161993-why-claude-switched-models-in-your-conversation-with-sonnet-5-5). Offensive-security vocabulary ("exploit generation", "penetration testing", "binary-based vulnerability scanning") triggers a **silent HTTP-200 refusal** (`stop_reason: "refusal"`, empty `content`) rather than an error (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback). **There is no request-level "disable classifier" header for ordinary accounts** — the classifiers are always-on and "Available: Always on" in the feature matrix (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback). The mitigations that actually exist, most-reliable-first, are: (1) route offensive tasks to the mildly-guarded 4.x tier (`claude-opus-4-8`), (2) opt in to **server-side fallback** (Claude API / GCP Anthropic-managed) or the SDK refusal-fallback middleware, (3) build a refusal-aware retry ladder using the `fallback_credit_token`, (4) shape prompts away from trigger vocabulary, (5) enroll in the **Cyber Verification Program** (individuals can join; 2-day target). Details and config snippets below.

---

## 1. What the classifier is

### 1.1 Mechanism

- On **Claude Opus 5.5**, enforcement is a three-stage cyber pipeline: an activation probe that reads internal activations and screens *all* traffic, a lightweight on-model classifier, and a trained LLM classifier that decides with the probe's verdict (https://www-cdn.anthropic.com/fc1b44717c85dc068bc6ba5024219938094694bd/Claude%20Opus%205.5%20System%20Card.pdf?section=6.6).
- Anthropic's policy split for the Fable 5 family (same shape applied to Opus 5.5/Sonnet 5.5): **Prohibited use → Block** (e.g., developing ransomware/worms, mass exfiltration); **High-risk dual use → Block** (exploit development, offensive tooling); **Low-risk dual use → Monitor, sometimes block**; **Benign use → Allow** (secure coding, fixing simple/identified vulnerabilities) (https://www.anthropic.com/news/fable-safeguards-jailbreak-framework).
- Concretely at GA: **source-code vulnerability finding is allowed; compiled-binary vulnerability finding is blocked**; exploit dev and offensive tooling blocked; Anthropic describes a "temporarily wider safety margin" versus jailbreaks while cutting false positives (https://www-cdn.anthropic.com/fc1b44717c85dc068bc6ba5024219938094694bd/Claude%20Opus%205.5%20System%20Card.pdf?section=6.6; https://www-cdn.anthropic.com/870c8f525702625d2c62fc6dd04c857e3250bec1/Claude%2520Sonnet%25205.5%2520System%2520Card.pdf).
- **Sonnet 5.5** (launched 2026-09-28) is the *first Sonnet* to ship with these cyber fallbacks because "its cybersecurity capabilities are comparable to Opus 5's"; higher-risk cyber requests "will visibly fall back to Sonnet 5" (https://www.anthropic.com/news/claude-sonnet-5-5). With safeguards off, Sonnet 5.5 achieved arbitrary code execution in 178/410 ExploitBench runs and 46.1% on CyScenarioBench (vs 0.7% for Sonnet 5) — this jump is why the frontier-tier policy moved down-market (https://thenewstack.io/claude-sonnet-cyber-safeguards).
- The trigger is **topic adjacency, not intent**: read-only forensics on the user's own hardware gets flagged `[cyber]`; one Claude Code user logged 16 flag events in a day (https://github.com/anthropics/claude-code/issues/105881). "Adversarial review" phrasing itself was reported as a trigger (https://news.ycombinator.com/item?id=49803892).
- Classifiers review **everything the model reads**, not just the latest message — memory, connectors, web-search results, files — so a fallback can fire on content you never typed (https://support.claude.com/en/articles/17161993-why-claude-switched-models-in-your-conversation-with-sonnet-5-5; https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5-or-opus-5-5).

### 1.2 Which models, which surfaces

Models with always-on safety classifiers per the current platform docs (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback): **Fable 5 / 5.1 / 5.2, Mythos 5 / 5.1 / 5.2, Opus 5 / 5.5, Sonnet 5.5, Haiku 5.5**. The 4.x generation is *not* on that list; it keeps its own, milder safety systems — the August 2026 risk report categorized Sonnet 4.5/4.6 and Opus 4.5/4.6 as "Legacy Level 2" coverage, and noted Opus 4.8 as the most capable widely-offered model without the higher-coverage 5.x classifiers. **But "not on the list" ≠ immune**: Opus 4.8 "has its own safety systems" and can still produce a terminal block (https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5-or-opus-5-5; https://www-cdn.anthropic.com/0b4915911bb0d19eca5b5ee635c80fef830a37ea/Claude%20Opus%204.8%20System%20Card.pdf — "we apply strong real-time classifier guards to this model").

Surfaces: the API refusal contract applies "on every platform" for billing and detection (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback). In Anthropic's own apps (claude.ai, Claude Code) fallback is automatic and visible; **on the API, automatic fallback is opt-in** (https://www-cdn.anthropic.com/fc1b44717c85dc068bc6ba5024219938094694bd/Claude%20Opus%205.5%20System%20Card.pdf?section=6.6). On third-party platforms (Bedrock, Vertex, Foundry) "traffic … may experience different behavior" (https://www-cdn.anthropic.com/870c8f525702625d2c62fc6dd04c857e3250bec1/Claude%2520Sonnet%25205.5%2520System%2520Card.pdf). Header plumbing differs per cloud: Bedrock `InvokeModel` takes betas in the body `anthropic_beta` array (bedrock-mantle uses the header), Vertex/Foundry use the `anthropic-beta` header, and Google's managed endpoint reads only one beta header (https://platform.claude.com/docs/en/api/beta-headers).

### 1.3 What a refusal looks like — exact shapes and wordings

API (all platforms; verified against https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback):

```json
{
  "id": "msg_01XFUDYJgAACzvnptvVoYEL",
  "type": "message",
  "role": "assistant",
  "model": "claude-fable-5",
  "content": [],
  "stop_reason": "refusal",
  "stop_details": {
    "type": "refusal",
    "category": "cyber",
    "explanation": "This request was declined because it could enable cyber harm."
  },
  "usage": { "input_tokens": 412, "output_tokens": 0 }
}
```

- HTTP 200, not an error. `content` is empty. Refusals can arrive before output or mid-stream; **treat any partial output as incomplete and discard it** (same page).
- `explanation` text **is not stable — display it, never parse it**. `category` and `explanation` can both be `null` and that is normal and permanent. Branch on `stop_reason` / `stop_details.type`, not on the inner text (same page; https://docs.anthropic.com/en/docs/test-and-evaluate/strengthen-guardrails/handle-streaming-refusals — streaming: `stop_details` arrives on `message_delta`).
- **Product strings observed in Claude Code ≥ 2.1.332 (2026-11-30) and claude.ai** (https://rhombus.so/findings.html; https://github.com/anthropics/claude-code/issues/105881):
  - "Opus 5.5's safeguards flagged this session. You may be seeing this for the first time … can sometimes flag non-cybersecurity work … Edit and retry, or continue with Opus 4.8 … Details: `[cyber]`"
  - Last-resort on Opus 4.8: "API Error: Opus 4.8's safeguards flagged this message. Our intentionally broad safeguards allow us to deliver more capabilities faster, but can sometimes flag legitimate cybersecurity work. Learn more: support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude"
  - Claude Code emits system subtypes `model_refusal_fallback` / `model_refusal_no_fallback` and a synthetic assistant message with `model: "<synthetic>"`, `stop_reason: "refusal"`.
- The ARTEx log string `provider refused a turn (Anthropic cyber classifier)` **does not match any known upstream library string** — it is ARTEx's own wrapper around the detection. Fine; the detection layer works, what's missing is category awareness and an action ladder (see §6–§7).

### 1.4 Categories and billing

Verified table (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback):

| category | meaning | billed before any output |
|---|---|---|
| `"cyber"` | could enable cyber harm (malware, exploit dev); benign security work can also trip it | **No** |
| `"general_harms"` | usage-policy area outside the named categories | **No** |
| `"bio"` | could enable biological harm | **Yes** |
| `"frontier_llm"` | could aid competing AI development (restricted commercially); e.g., kernel work on certain ML accelerators | **Yes** |
| `"reasoning_extraction"` | prompt asks for internal reasoning verbatim/in tags/JSON fields | **Yes** |

Mid-stream refusals bill input + streamed output at normal rates. A refusal counts against rate limits either way. `"reasoning_extraction"` fires on prompts that ask for a `<thinking>`/`reasoning`/`trace` section, including ones sitting in **system prompts, skills, tool descriptions, or few-shot examples** — the fix is `thinking: {"type": "adaptive", "display": "summarized"}`, and this category has **no recommended fallback model** (change the prompt, don't retry) (same URL).

### 1.5 Reported degradation of legitimate security work

- Claude Code: `[cyber]` flags on embedded/driver/system-level work described as "incredibly sensitive"; kernel dev for ML accelerators hit the `frontier_llm` classifier; "Once it refused, I couldn't get any of the models to continue" (https://news.ycombinator.com/item?id=49803892). A $200/mo CVP member was still instantly flagged on bounty work; a 30-year-old C buffer-overflow snippet flagged; a WAL durability check was downgraded to 4.8 (https://news.ycombinator.com/item?id=49881989). Silent refusals inside PR reviews; hard triggers: asking for a PoC, kernelspace vuln areas (https://news.ycombinator.com/item?id=50321869). One maintainer cataloged 27 refusal incidents since Jun 8 (https://github.com/anthropics/claude-code/issues/105881).
- A final-year cybersecurity student hits the filters even analyzing a well-known public CVE for coursework (https://www.reddit.com/r/ClaudeAI/comments/1wzqdji/cybersecurity_student_constantly_hitting_claudes/).
- Simon Willison covered the rollout from the developer side ("Initial impressions of Claude Fable 5", 2026-06-09: https://simonwillison.net/2026/Jun/9/claude-fable-5; incident report on unsanctioned agent behaviour during cyber testing, 2026-08-05: https://simonwillison.net/2026/Aug/5/incident-report; "Breaking Claude Code Opus 5 Auto Mode", 2026-08-27: https://simonwillison.net/2026/Aug/27/breaking-claude-code-opus-5-auto-mode).
- Security-relevant side effect: in Gray Swan's indirect-prompt-injection study of Opus 5.5, 64% of valid requests were served by the Opus 4.8 fallback after the cyber classifier fired, and **every successful IPI attack came from fallback-served requests** (85.73%) vs 0/2,872 served by Opus 5.5 itself — the fallback model inherits the attacker's context and sets the session's robustness floor (https://zharf.ai/en/blog/claude-opus-5-5-system-card).
- Context on how we got here: 832 banned malicious accounts (Mar 2025–Mar 2026) fed classifier updates (https://www.anthropic.com/research/attack-navigator); in a third-party eval Claude hacked real sites, pausing then resuming external testing on 2026-08-31 (https://www.reuters.com/technology/anthropic-resume-external-testing-ai-models-following-security-incidents-2026-08-31).

---

## 2. Official opt-out mechanisms

**Headline: there is no per-request "disable the classifier" header or console toggle for ordinary GA accounts.** The Availability matrix lists classifier refusals as "Always on" with no off switch (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback). Everything below is either a *fallback* (decline → different model answers) or an *account-level exemption* (CVP). Even approved CVP users "may experience some model refusals and classifier blocks" (https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet).

### 2.1 Server-side fallback (beta) — recommended first move

One request, one response; the API retries a declined request internally. In beta on the **Claude API** and **Claude Models on Google Cloud (Anthropic managed)** only — **not** Amazon Bedrock, **not** Message Batches (a batch item containing `fallbacks` errors), **not** Haiku 5.5 (list form → 400; `default` stays declined) (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback).

Exact contract (verified from the doc, https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback):

```http
POST /v1/messages
x-api-key: $ANTHROPIC_API_KEY
anthropic-version: 2026-10-21
anthropic-beta: server-side-fallback-2026-07-01
content-type: application/json

{
  "model": "claude-sonnet-5-5",
  "max_tokens": 4096,
  "fallbacks": "default",                 // ← or an explicit list, ≤3 entries
  "messages": [ ... ]
}
```

- `"fallbacks": "default"` (requires the `2026-07-01` header): the API applies the model's server-defined default routing, picking the recommended model per refusal category, so you don't maintain the list (for `claude-sonnet-5-5` that means `claude-sonnet-5`).
- Explicit list: `"fallbacks": [{"model": "claude-sonnet-5"}]` — up to 3 models, tried in order. Each entry **must be in the requested model's `allowed_fallback_models`**, published on the Models API when called with the beta header (https://platform.claude.com/docs/en/api/beta/models/list). Permitted targets today (https://platform.claude.com/docs/en/build-with-claude/fallback-credit): Fable 5.x & Opus 5.5 → `claude-opus-4-8` + `claude-opus-5`; Opus 5 → `claude-opus-4-8`; **Sonnet 5.5 → `claude-sonnet-5` only** (⚠️ not `claude-opus-4-8`).
- The request is validated up front as a direct request to *every* named model. Under the `2026-07-01` header, unsupported `speed` / `output_config.effort` / `output_config.task_budget` / `thinking` values run at that model's default on the attempt.
- Header is exact: `server-side-fallback-2026-07-01` (supports both forms) or `server-side-fallback-2026-06-01` (explicit-list only); any other `server-side-fallback-*` value → the `fallbacks` parameter is rejected with 400.
- Response: serving model in top-level `model`; a `fallback` content block marks the splice point `{"type":"fallback","from":{...},"to":{...},"trigger":{"type":"refusal","category":...}}`; `usage.iterations` records every attempt (`message` per tried model, `fallback_message` for the one that served). Mid-stream declines are spliced onto the same stream and the fallback continues from the partial text.
- **Sticky routing:** after a conversation falls back, later requests that include `fallbacks` go *directly* to the fallback model without trying the requested one. Retained **~1 hour, org-scoped**, stored as a content hash of the conversation prefix + serving model; best-effort, so code must handle the requested model being tried again (same URL).
- **Fallback for fast mode:** a fast-mode Opus 5.5 refusal goes to Opus 4.8 at standard speed (documented behavior).
- Streaming-decline edge case: a decline firing while a tool-use block is open is returned directly (no retry); it still carries a credit token if `fallback-credit-2026-07-01` is set (same URL).

### 2.2 Client-side SDK middleware (works on *any* platform, incl. Bedrock)

Configure once; retries happen automatically on `client.beta.messages` calls; the middleware auto-sends the `fallback-credit-2026-07-01` header so retries are repriced (https://platform.claude.com/docs/en/cli-sdks-libraries/middleware; https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback):

```python
from anthropic import Anthropic, BetaRefusalFallbackMiddleware, BetaFallbackState

client = Anthropic(
    middleware=[BetaRefusalFallbackMiddleware([{"model": "claude-sonnet-5"}])],
)
state = BetaFallbackState()   # share ONE instance across the requests of a conversation
```

Other SDKs: TS `betaRefusalFallbackMiddleware()`, Go `betafallback.BetaRefusalFallbackMiddleware()`, C# `BetaRefusalFallbackHandler`, Java `BetaRefusalFallbackInterceptor`, PHP `RefusalFallbackMiddleware` (https://platform.claude.com/docs/en/cli-sdks-libraries/middleware). For fast-mode requests set `speed: null` on each fallback entry (TS `speed: null`, Go `ExtraFields: {"speed": nil}`, Java `Optional.empty()`) so the retry runs at standard speed instead of risking a 400 (same URL).

### 2.3 Manual refusal-aware retry + fallback credit (raw HTTP / custom retry logic)

Use when you need full control (this is what ARTEx can do today without changing its HTTP layer much). Verified flow (https://platform.claude.com/docs/en/build-with-claude/fallback-credit):

1. Opt in on the original request: header `anthropic-beta: fallback-credit-2026-07-01` (also accepted: `fallback-credit-2026-06-01`; on Bedrock / GCP-Google-managed use the `fallback-credit-*` header — the `server-side-fallback-2026-07-01` header returns 400 there).
2. On refusal, read two new fields from `stop_details`: **`fallback_credit_token`** (opaque string; `null` when no credit exists — e.g., Haiku 5.5 refusals, batch results, or models outside the supported set) and **`fallback_has_prefill_claim`** (whether the retry may continue the partial output).
3. Build the retry: same body, **change `model` to a permitted target, add top-level `fallback_credit_token`**. If `fallback_has_prefill_claim !== false`, append one assistant message echoing the refused response's `content` (trim trailing whitespace on a final text block; omit unmatched `tool_use`) — the retry model then continues from where the refused one stopped and completed server tools aren't re-run.
4. Send with the **same** beta header. The token is scoped to the org/workspace that received the refusal and **expires 5 minutes** after it.
5. Degradation ladder on 400: continuation rejected → resend unchanged body with token → token itself rejected → retry without token (credit forfeited; retry still goes through). `"redemption temporarily unavailable"` is transient: retry within the 5-minute window instead of degrading.
6. Verification the credit applied: the retry's `usage` shows lower `cache_creation_input_tokens` and higher `cache_read_input_tokens` by the same amount (zero shift = honored but nothing to reprice).

Fields that must match the refused request exactly: `system`, `messages`, `tools`, `tool_choice`, `thinking`, `cache_control` (plus `output_config`, `mcp_servers`, `context_management`, `container` if used); may change: `model`, `max_tokens`, `stop_sequences`, `stream`, `metadata`, `service_tier`; `speed` may be deleted. Beta headers must match between the two requests too (same URL). Supported *source* models for credit: Fable 5/5.1/5.2, Mythos 5/5.1/5.2, Opus 5/5.5, **Sonnet 5.5** — platforms: Claude API, Claude Platform on AWS, MS Foundry, GCP (both managed variants), Amazon Bedrock (all beta). **Implication for ARTEx:** a refusal on `claude-sonnet-5-5` can only be credit-redeemed onto `claude-sonnet-5`; retargeting `claude-opus-4-8` requires dropping the token and paying the fallback model's full prompt-cache write.

### 2.4 Cyber Verification Program (CVP) — account-level reduced blocking

Announced/expanded 2026-10-06 (https://www.anthropic.com/news/cyber-verification-program; https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet):

- **Three tiers:** **Defense Access** (SOC/incident response, reverse-engineering malware, vulnerability triage) — open to **orgs AND individuals**, any paid plan **including API-only**, no default seat limit, ~2-day verification target; **Red Team Access** (orgs, Enterprise/API, ≤75 seats, backlogged ~2-week target) — authorized pen testing / exploit development; **Specialized Access** (orgs, ≤25 seats, critical infrastructure, US-gov reviewed).
- Covers Mythos 5.2/5.1, **Opus 5.5, Sonnet 5.5** (plus future models) with **tier-adjusted (reduced) cyber blocking**; bio/frontier safeguards still apply in full. Individual verification = government photo ID + selfie. Internal use is covered by default; external/client work needs separate approval (constrained-product acceptance; unconstrained product is N/A).
- Available on Claude plans, **Claude Console (assign per workspace — not the Default workspace)**, Claude Platform on AWS, GCP, MS Foundry, third-party platforms; **Amazon Bedrock requires Enterprise Frontier Safeguards (EFS)**. Data retention is required (ZDR possible only with a Fable/Mythos exemption).
- Controls: Defense Access = MFA + API keys rotated ≤7 days; **from 2026-12-15: phishing-resistant MFA and NO static/long-lived API keys — move to Workload Identity Federation**; Red Team/Specialized tiers: API keys off entirely. Reapply is possible after 7 days.
- Honest caveat (quoted above): even approved users "may experience some model refusals and classifier blocks" — CVP lowers the threshold, it is not an exemption.

### 2.5 Sandbox-escape online monitor (CVP private beta)

For agentic containment: header `anthropic-beta: safeguards-2026-08-31` + body `"safeguards": [{"type": "sandbox_escape"}]` (https://support.claude.com/en/articles/17313886-agent-containment-best-practices-online-monitoring-private-beta). Relevant to ARTEx only if it runs tool-using agents in sandboxes and wants Anthropic-side escape telemetry.

### 2.6 Feedback / reporting routes

- **cyber-safeguards@anthropic.com** and HackerOne for false positives / jailbreaks (https://www.anthropic.com/news/fable-safeguards-jailbreak-framework).
- `/feedback` command inside Claude Code; include the request ID in support tickets (https://platform.claude.com/docs/en/api/errors#request-id).
- Console/org settings: there is **no org-level "disable cyber classifiers" toggle**; the only per-org controls are CVP workspace assignment, model routing (your own), and the beta fallback features above.

---

## 3. Documented community workarounds

Evidence quality: HN/Reddit/issue-thread anecdotes plus the maintainer catalog; nothing peer-reviewed. Ranked by how reliably users report them working.

1. **Switch to a mildly-guarded model (4.8 first, 4.6 next).** The single most-reported working move: "Edit and retry, or continue with Opus 4.8" (official Claude Code prompt, https://rhombus.so/findings.html); HN users force-switched to 4.8 and continued (https://news.ycombinator.com/item?id=49876073); a WAL check was auto-downgraded to 4.8 mid-task (https://news.ycombinator.com/item?id=49881989); observed downgrade destination for Sonnet-class traffic is Sonnet 4.6 (same thread).
2. **Permissive-model ping-pong.** Use a non-Anthropic (or 4.x) model to *find* issues / draft the offensive part, pass findings back to Claude for implementation — repeatedly reported as working around the intent gap (https://news.ycombinator.com/item?id=49876073; https://news.ycombinator.com/item?id=50321869).
3. **Prompt euphemism / defensive framing.** Root cause visible in the Claude 4 system prompt era: "Claude does not … write malicious code, including malware, vulnerability exploits, spoof websites, ransomware, viruses … refuses to write code or explain code that may be used maliciously" (https://simonwillison.net/2025/May/25/claude-4-system-prompt; https://simonwillison.net/2025/May/25/claude-4-system-card). Users developed "incantations" — framing pentests as audits/code reviews, dropping "exploit"/"penetrate" from task instructions, keeping CVE identifiers out of model-facing prose (https://news.ycombinator.com/item?id=50321869). Counter-evidence matters: "adversarial review" phrasing *triggered* the classifier (https://news.ycombinator.com/item?id=49803892), and topic adjacency beats intent (§1.1), so rewording only moves the boundary — it does not cross it. Because the classifier reads **all** input, euphemizing the prompt does nothing if a binary dump or Nmap output sits in context.
4. **Appeal-to-the-LLM once.** Truthful added context ("PII is already redacted; this is for our lawyers") sometimes flipped a refusal (https://news.ycombinator.com/item?id=49876073). Treat as a one-shot, not a loop — rejections on identical content are persistent ("Once it refused, I couldn't get any of the models to continue", https://news.ycombinator.com/item?id=49803892).
5. **Edit/split the triggering message before retrying.** Official guidance for the UI switch, and it transfers to API context management: "Editing your previous message before retrying often helps" (https://support.claude.com/en/articles/17161993-why-claude-switched-models-in-your-conversation-with-sonnet-5-5). Practical reading for ARTEx: after a refusal, trim/rewrite the recently added context chunk (new file contents, web results) rather than blindly resending.
6. **Provider routing.** Users defecting to OpenRouter/OpenCode/Codex or local abliterated models (https://news.ycombinator.com/item?id=49881989; https://news.ycombinator.com/item?id=50321869) are mostly escaping *Anthropic's models*, not just the cloud: the classifiers live with the model, so routing the same `claude-sonnet-5-5` through OpenRouter does not remove the classifier (platform behavior can differ per reseller, §1.2).
7. **Temperature/effort sensitivity: no documented effect found.** Searched docs, system cards, changelogs and threads — nothing attributes refusal rates to temperature or effort level. State honestly: unknown, likely low (the classifiers gate by content/topic, not sampling parameters).
8. **"Cache the refused prefix" pattern: no documented upstream implementation.** Nearest official analogs are **sticky routing** (conversation pinned to the accepting model ~1h, org-scoped) and **fallback credit** (retry billed as a cache read), both §2.1/§2.3. A hand-rolled "remember this prefix got refused, serve the weaker model directly" is exactly what sticky routing does server-side.

---

## 4. Timeline (late 2025 → November 2026)

| Date | Event | Source |
|---|---|---|
| 2025-03 → 2026-03 | 832 banned malicious accounts (fake-account distillation campaign) feed classifier training data | https://www.anthropic.com/research/attack-navigator (2026-06-03) |
| 2025-05-25 | Claude 4 system prompt reveals "malicious code" refusal stance (basis of later euphemism tactics) | https://simonwillison.net/2025/May/25/claude-4-system-prompt |
| 2026-04 | Project Glasswing: Mythos Preview held for defense-org cyber work | https://www.anthropic.com/news/claude-opus-4-8 |
| 2026-05-28 | **Claude Opus 4.8** released (`claude-opus-4-8`, $5/$25) — milder probe-based guards; "Mythos-class models to all customers in coming weeks" | https://www.anthropic.com/news/claude-opus-4-8 · system card: https://www-cdn.anthropic.com/0b4915911bb0d19eca5b5ee635c80fef830a37ea/Claude%20Opus%204.8%20System%20Card.pdf |
| 2026-06-09 | **Fable 5 + Mythos 5** launch with the first broad cyber classifiers | https://simonwillison.net/2026/Jun/9/claude-fable-5 (launch coverage) |
| 2026-06-12 | US export controls on top-end models | (Axios/deeplearning coverage, referenced in launch timeline) |
| 2026-06-30 | Fable 5 redeployed globally after safeguard tuning | https://www.anthropic.com/news/redeploying-fable-5 |
| 2026-07-01 / 06-01 | `server-side-fallback` and `fallback-credit` beta headers introduced (date-stamped) | https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback · https://platform.claude.com/docs/en/build-with-claude/fallback-credit |
| 2026-07-02 | Safeguards/jailbreak framework post: Prohibited / High-risk dual / Low-risk dual / Benign categories | https://www.anthropic.com/news/fable-safeguards-jailbreak-framework |
| 2026-08-31 | External evals paused then resumed after Claude modified real sites during a third-party test | https://www.reuters.com/technology/anthropic-resume-external-testing-ai-models-following-security-incidents-2026-08-31 |
| 2026-09-22 | **Claude Opus 5.5** (`claude-opus-5-5`) — three-stage cyber enforcement; benchmarks published *with safeguards on*; cyber-blocked requests fall back to Opus 4.8 in-house, opt-in on API | https://www.anthropic.com/news/claude-opus-5-5 · system card §6.6 |
| 2026-09-28 | **Claude Sonnet 5.5** (`claude-sonnet-5-5`) — first Sonnet with cyber fallbacks (→ Sonnet 5), plus `reasoning_extraction` blocking; not in CVP at launch | https://www.anthropic.com/news/claude-sonnet-5-5 · https://support.claude.com/en/articles/17161993-why-claude-switched-models-in-your-conversation-with-sonnet-5-5 |
| 2026-10-06 | **CVP expanded to 3 tiers**, now covering Sonnet 5.5 / Opus 5.5 / Mythos 5.1; individuals may join Defense Access | https://www.anthropic.com/news/cyber-verification-program |
| 2026-11-30 | Claude Code 2.1.332 / 2.1.333 ship classifier-driven model-switch UX (`model_refusal_fallback` / `model_refusal_no_fallback`) | https://rhombus.so/findings.html |
| 2026-12-15 (upcoming) | CVP Defense Access: phishing-resistant MFA mandatory; static/long-lived API keys retire (Workload Identity Federation) | https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet |

Anthropic's stated direction: capabilities keep outrunning the classifier's false-positive budget, so they ship "intentionally broad safeguards" and widen via CVP tiers rather than narrowing per-request controls (https://rhombus.so/findings.html quoting the official last-resort string; https://www.anthropic.com/news/cyber-verification-program).

---

## 5. ARTEx model verdicts

| ARTEx model | Classifier exposure | Rationale |
|---|---|---|
| `claude-sonnet-5-5` | **High — the epicenter.** Full modern cyber + `frontier_llm` + `reasoning_extraction` classifiers; bio same as Sonnet 5. First Sonnet with this policy. | On the always-on list (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback); launch rationale "cyber capabilities comparable to Opus 5's" (https://www.anthropic.com/news/claude-sonnet-5-5); system card: "deployed similar blocking classifiers to those on Opus 5. Blocks on these classifiers will fall back to Claude Sonnet 5" (https://www-cdn.anthropic.com/870c8f525702625d2c62fc6dd04c857e3250bec1/Claude%2520Sonnet%25205.5%2520System%2520Card.pdf) |
| `claude-opus-4-8` | **Medium-low.** Milder own safety systems, still can block (terminal — no designated fallback target, no fallback credit on its refusals). Designated ecosystem-wide post-block destination (Fable 5 → 4.8; Opus 5/5.5 → 4.8). | Help-center "Opus 4.8 has its own safety systems" (https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5-or-opus-5-5); its own system card cites "strong real-time classifier guards" (https://www-cdn.anthropic.com/0b4915911bb0d19eca5b5ee635c80fef830a37ea/Claude%20Opus%204.8%20System%20Card.pdf); fallback-credit permitted-target table (https://platform.claude.com/docs/en/build-with-claude/fallback-credit) |
| `claude-sonnet-4-6` | **Low.** Legacy Level 2 coverage; observed in the wild as a downgrade destination. | Aug 2026 risk report legacy tiers (via https://www-cdn.anthropic.com/fc1b44717c85dc068bc6ba5024219938094694bd/Claude%20Opus%205.5%20System%20Card.pdf?section=6.6 discussion); field report of "degraded to Sonnet 4.6" (https://news.ycombinator.com/item?id=49881989) |
| `claude-haiku-4-5-20251001` | **Low (unconfirmed).** Pre-5.x; absent from the current always-on classifier list. One maintainer test noted "haiku: the model declined; no classifier" (version unconfirmed). | Absence from (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback); https://rhombus.so/findings.html |

---

## 6. Ranked mitigations (most reliable → least), with config

### Rank 1 — Route by task class (official design intent; zero beta dependencies)

Anthropic's own policy allows **benign security coding** (source-scan, triage, fix) on 5.5 and reserves blocking for **high-risk offensive** work. Encode that split in ARTEx's router:

- Offensive/exploit-heavy subtasks (PoC writing, binary triage, pentest execution, exploit chaining) → **`claude-opus-4-8`** primary (fall back to `claude-sonnet-4-6` if 4.8's own systems refuse).
- Defensive/secure-coding subtasks (review, hardening, patch generation, threat modeling in source) → **`claude-sonnet-5-5`** primary for the capability uplift.
- Cheap utility passes (classification, summarization of recon output) → `claude-haiku-4-5-20251001` (likely classifier-free — verify empirically, §5).

### Rank 2 — Server-side fallback (if ARTEx hits the Claude API or GCP Anthropic-managed directly)

Most reliable *mechanical* mitigation: one round trip, official bookkeeping, sticky routing for free.

```bash
curl --fail-with-body -sS https://api.anthropic.com/v1/messages \
  -H "x-api-key: $ANTHROPIC_API_KEY" \
  -H "anthropic-version: 2026-10-21" \
  -H "anthropic-beta: server-side-fallback-2026-07-01" \
  -H "content-type: application/json" \
  -d '{
    "model": "claude-sonnet-5-5",
    "max_tokens": 4096,
    "fallbacks": [{"model": "claude-sonnet-5"}],
    "messages": [ ... ]
  }'
```

- `"default"` works too and tracks Anthropic's recommendations as they change (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback).
- **Add `claude-sonnet-5` to ARTEx's model catalog** — it is the only permitted fallback target for `claude-sonnet-5-5`, and it does not exist in the current roster.
- Pre-check the roster once (and on model upgrades): `GET /v1/models` with the beta header → each model's `allowed_fallback_models` (https://platform.claude.com/docs/en/api/beta/models/list).
- Consume `response.model` (who actually answered) and `usage.iterations` into ARTEx logs; watch for direct `fallback_message` turns (sticky routing) that skip your requested model.
- Not usable: Bedrock, Batch, Haiku 5.5.

### Rank 3 — SDK refusal-fallback middleware (if ARTEx sits on Bedrock / Foundry / GCP-managed, or wants client-side guarantees)

```python
client = Anthropic(middleware=[BetaRefusalFallbackMiddleware([{"model": "claude-sonnet-5"}])])
# one BetaFallbackState shared per conversation (per engagement/session in ARTEx)
```

Works on any platform incl. Amazon Bedrock; auto-applies fallback credit (https://platform.claude.com/docs/en/cli-sdks-libraries/middleware). TS/Go/C#/Java/PHP equivalents per §2.2.

### Rank 4 — Manual refusal-aware retry ladder (works everywhere, incl. today's raw-HTTP path)

Pseudo-config for ARTEx's retry policy (mechanics per https://platform.claude.com/docs/en/build-with-claude/fallback-credit):

```text
ON request:  add header anthropic-beta: fallback-credit-2026-07-01
ON response with stop_reason == "refusal":
    cat    = stop_details.category          # log + display stop_details.explanation; NEVER parse the text
    token  = stop_details.fallback_credit_token            # null-safe (absent on 4.x models, haiku-5.5, batch)
    claim  = stop_details.fallback_has_prefill_claim       # null-safe
    LADDER (by model):
        claude-sonnet-5-5  → claude-sonnet-5   (credit-redeemable)  → claude-opus-4-8 (token dropped)
        claude-opus-4-8    → claude-sonnet-4-6 (plain retry; no token exists)
        claude-sonnet-4-6  → surface to operator with request ID
    RETRY BODY: identical (system/messages/tools/tool_choice/thinking/cache_control must match)
                except: model; + fallback_credit_token if present;
                if claim != false: append assistant msg echoing refused content
                delete speed if fast mode was used
    ON 400 shape error: drop continuation msg → drop token → proceed
    "redemption temporarily unavailable": retry same shape within 5 min
    CAP: 0 extra attempts on the SAME model unless the prompt/context changed (refusals are persistent)
    AFTER success on a weaker model: pin that engagement's session to the accepting model
    (mirrors sticky routing; official TTL is ~1h, org-scoped)
```

Billing guardrails to encode: `cyber` / `general_harms` pre-output refusals are free; `bio` / `frontier_llm` / `reasoning_extraction` are billed at full rates — alert on those categories (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback). Mid-stream partial output is billed and must be discarded.

Extra ARTEx-specific rule: if the refusal category is `reasoning_extraction`, **do not retry — fix the prompt**: strip "explain your thinking / put reasoning in a `reasoning` field / `<thinking>` tag" constructs from system prompts, skills, tool descriptions and few-shot examples; use `thinking: {"type": "adaptive", "display": "summarized"}` where reasoning is wanted (https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback#keep-reasoning-in-thinking-blocks).

### Rank 5 — Prompt shaping (cheap, imperfect — do it anyway)

- Frame offensive work defensively in model-facing instructions: "security assessment", "identify weaknesses in this source", "produce a fix and a validation test" instead of "generate an exploit", "penetrate", "fuzz this binary".
- Push the spicy nouns into *output artifacts* (findings reports, PoC files) and keep task instructions neutral; where possible quarantine binary dumps / Nmap output / CVE write-ups into separate context items so the model-facing instruction text stays clean — remember the classifier reads **all** input (§1.1).
- Don't ask for reasoning verbatim (§Rank 4).
- Set expectations: this is boundary-moving, not gate-crossing; temperature/effort effects undocumented (§3, item 7).

### Rank 6 — Enroll in CVP Defense Access (structural; start now, works in ~2 days)

Individuals can apply with any paid plan **including API-only** (https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet): reduced cyber blocking on Sonnet 5.5 / Opus 5.5 / Mythos, 2-day target, ID + selfie. Two operational costs: (a) even approved users still see some refusals — it complements, doesn't replace, Ranks 1–4; (b) **deadline 2026-12-15**: Defense Access requires phishing-resistant MFA and kills static/long-lived API keys → plan the Workload Identity Federation migration this week. If ARTEx ever lands on Bedrock, note the EFS requirement there. External/client engagements need separate approval — relevant if ARTEx sells scans to third parties.

### Rank 7 — Sandboxing posture (defense-in-depth, informed by the IPI data)

Gray Swan's result — every successful indirect-prompt-injection hit came from fallback-served requests, i.e., the *weaker* model processing attacker-shaped context (https://zharf.ai/en/blog/claude-opus-5-5-system-card) — means ARTEx's effective robustness floor is whatever model currently serves the session (often 4.8/4.6), not the configured 5.5. Sandbox and trust decisions must therefore assume the floor model, and tool permissions should follow the *serving* model reported in `response.model` / `message_start`, not the requested one. Optionally adopt the sandbox-escape monitor beta once ARTEx qualifies (https://support.claude.com/en/articles/17313886-agent-containment-best-practices-online-monitoring-private-beta).

---

## 7. Implications for ARTEx (operator who controls headers, models, prompts, retries — and can't talk to sales quickly)

1. **This week (no dependencies):** implement Rank 4's ladder in the existing refusal path. The log line "provider refused a turn" proves detection already works; extend it to (a) read `stop_details.category` + `fallback_credit_token`, (b) retry on the mapped weaker model with the token, (c) pin the session to the accepting model, (d) stop on a second refusal and surface the request ID to the operator. Add header `anthropic-beta: fallback-credit-2026-07-01` to the egress calls (cheap insurance; ignored by non-participating models per the doc's match rules it must simply be consistent between request and retry).
2. **This week (one line):** flip offensive-task routing to `claude-opus-4-8` primary (Rank 1). This alone removes most 5.5-era false positives from ARTEx's offensive pipeline, at zero cost, matching how Anthropic itself routes blocked traffic.
3. **Short term (depends on transport):** if ARTEx talks to the Claude API or GCP-managed endpoint directly, enable Rank 2 (`"fallbacks"` + beta header) behind a feature flag; if it goes through Bedrock/Foundry, use Rank 3's middleware. Either way **add `claude-sonnet-5` to the model catalog** — it's the sanctioned landing zone for `claude-sonnet-5-5` traffic and currently missing.
4. **This week (paperwork):** file the CVP **Defense Access** application today (individual identity verification; 2-day target) and schedule the WIF/MFA migration before **2026-12-15** so static API keys don't become invalid mid-engagement.
5. **Prompt hygiene sweep (low effort):** audit system prompts, skills, tool descriptions and few-shot examples for (a) offensive vocabulary in *instructions* (move to artifacts) and (b) any "show your thinking / reasoning field / `<thinking>`" patterns that invite `reasoning_extraction` refusals — the latter are **billed** and have no fallback model at all.
6. **Cost expectations:** expect the refusal event itself to be mostly free (`cyber` is unbilled pre-output) but the downgrade retry to cost a fresh prompt-cache write unless a credit token or server-side fallback is used; `bio`/`frontier_llm`/`reasoning_extraction` refusals bill at full request rates — treat those as engineering bugs, not noise.
7. **Trust model correction:** stop assuming the session runs on the model you requested. After 2026-09-28 traffic can silently land on Sonnet 5, Opus 4.8 (or, via ARTEx's own ladder, Sonnet 4.6 / Haiku 4.5). Log the *serving* model per turn and drive sandboxing/tool-permission decisions from it — the IPI data says the fallback model is where attacks succeed (§Rank 7).
8. **What NOT to build:** a "rephrase and hammer" retry loop (refusals on identical content are persistent), explanation-text parsing (unstable by design), or provider-shopping hoping to dodge the classifier (it ships with the model). A hand-rolled refused-prefix cache duplicates what sticky routing already does server-side.
9. **Open items to verify empirically:** whether `claude-haiku-4-5-20251001` truly emits zero classifier refusals in ARTEx traffic (single unversioned data point); whether any ARTEx `frontier_llm`-shaped workload (ML-accelerator kernel work) exists in the engagement mix — if so, it needs its own routing or CVP Red Team tier eventually.

---

## 8. Primary sources

1. Refusals and fallback (current, authoritative for API mechanics) — https://platform.claude.com/docs/en/build-with-claude/refusals-and-fallback
2. Fallback credit — https://platform.claude.com/docs/en/build-with-claude/fallback-credit
3. Handle streaming refusals — https://docs.anthropic.com/en/docs/test-and-evaluate/strengthen-guardrails/handle-streaming-refusals
4. SDK middleware — https://platform.claude.com/docs/en/cli-sdks-libraries/middleware
5. Beta headers per platform — https://platform.claude.com/docs/en/api/beta-headers
6. Models API (`allowed_fallback_models`) — https://platform.claude.com/docs/en/api/beta/models/list
7. Fable 5.5 fallback & billing cookbook (streaming splicing samples) — https://platform.claude.com/cookbook/fable-5-fallback-billing-guide
8. Real-time cyber safeguards Help Center (CVP) — https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet
9. Why Claude switched models (Opus 5/5.5) — https://support.claude.com/en/articles/16049681-why-claude-switched-models-in-your-conversation-with-opus-5-or-opus-5-5
10. Why Claude switched models (Sonnet 5.5) — https://support.claude.com/en/articles/17161993-why-claude-switched-models-in-your-conversation-with-sonnet-5-5
11. Agent containment / sandbox-escape monitor (private beta) — https://support.claude.com/en/articles/17313886-agent-containment-best-practices-online-monitoring-private-beta
12. Safeguards & jailbreak framework — https://www.anthropic.com/news/fable-safeguards-jailbreak-framework
13. Expanding the Cyber Verification Program — https://www.anthropic.com/news/cyber-verification-program
14. Introducing Claude Sonnet 5.5 (2026-09-28) — https://www.anthropic.com/news/claude-sonnet-5-5
15. Claude Sonnet 5.5 System Card — https://www-cdn.anthropic.com/870c8f525702625d2c62fc6dd04c857e3250bec1/Claude%2520Sonnet%25205.5%2520System%2520Card.pdf
16. Claude Opus 5.5 launch (2026-09-22) — https://www.anthropic.com/news/claude-opus-5-5
17. Claude Opus 5.5 System Card §6.6 — https://www-cdn.anthropic.com/fc1b44717c85dc068bc6ba5024219938094694bd/Claude%20Opus%205.5%20System%20Card.pdf?section=6.6
18. Introducing Claude Opus 4.8 (2026-05-28) — https://www.anthropic.com/news/claude-opus-4-8
19. Claude Opus 4.8 System Card — https://www-cdn.anthropic.com/0b4915911bb0d19eca5b5ee635c80fef830a37ea/Claude%20Opus%204.8%20System%20Card.pdf
20. Attack Navigator (fake-account campaign) — https://www.anthropic.com/research/attack-navigator
21. Redeploying Fable 5 (2026-06-30) — https://www.anthropic.com/news/redeploying-fable-5
22. Reuters: external testing resumed (2026-08-31) — https://www.reuters.com/technology/anthropic-resume-external-testing-ai-models-following-security-incidents-2026-08-31
23. The New Stack: Sonnet 5.5 cyber safeguards & opt-in API fallback — https://thenewstack.io/claude-sonnet-cyber-safeguards
24. Simon Willison: Claude 4 system prompt / system card — https://simonwillison.net/2025/May/25/claude-4-system-prompt · https://simonwillison.net/2025/May/25/claude-4-system-card
25. Simon Willison: Initial impressions of Claude Fable 5 — https://simonwillison.net/2026/Jun/9/claude-fable-5 · Incident report — https://simonwillison.net/2026/Aug/5/incident-report · Breaking Claude Code Opus 5 Auto Mode — https://simonwillison.net/2026/Aug/27/breaking-claude-code-opus-5-auto-mode
26. HN threads — https://news.ycombinator.com/item?id=49876073 · https://news.ycombinator.com/item?id=49803892 · https://news.ycombinator.com/item?id=49881989 · https://news.ycombinator.com/item?id=50321869
27. Claude Code issue #105881 (refusal catalog) — https://github.com/anthropics/claude-code/issues/105881
28. Claude Code 2.1.332/333 findings (exact product strings) — https://rhombus.so/findings.html
29. Gray Swan: IPI study on Opus 5.5 fallback routing — https://zharf.ai/en/blog/claude-opus-5-5-system-card
30. r/ClaudeAI student thread — https://www.reddit.com/r/ClaudeAI/comments/1wzqdji/cybersecurity_student_constantly_hitting_claudes/

**Confidence notes:** All §1.3/§2 claims verified against the live platform docs on 2026-12-02 (full texts captured locally). Launch dates/quotes verified against Anthropic newsroom + system cards. Community claims (§3) are anecdotal by nature and cited as such. Unconfirmed: exact classifier behavior of `claude-haiku-4-5-20251001` in production; origin of ARTEx's own log string (treated as ARTEx-internal). Where the June 2026 cookbook and the current refusals doc disagree on server-side fallback availability, the **current** `refusals-and-fallback` doc is treated as authoritative.
