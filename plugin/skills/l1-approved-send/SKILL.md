---
name: l1-approved-send
description: "Invoke when performing a single-step, human-approved HTTP verification via ARTEX L1 request_send (--enable-replay). Enforces scope_check, baseline derivation from recorded traffic (from_exchange_id), preview-and-pause, out-of-band human TTY approval via artex-mcp approve, structured response comparison (compare_to_exchange_id), minimum-signal stop, and verbatim evidence binding through finding-evidence."
---

# L1 Approval-Gated Single-Step Verification (`request_send`)

> **Mandatory prerequisite**: Read and obey `src-safety-rules` first. This skill applies **only** when the operator has explicitly enabled `--enable-replay` and authorized a single-step verification. Never perform automated probing, loops, bulk requests, or depth escalation beyond the minimum observable signal.

## Single-Track L1 Principle

Local lab/training ranges and formal authorized SRC engagements share the **exact same hard compliance gates**. There is no relaxed mode or unchecked sending path. Every single request passes the same three gates (`sendguard` hard rules, agent self-check, and out-of-band human TTY approval) and the same runtime limits (5-second minimum interval, maximum 10 sends per run, 10-minute single-use approval TTL).

## Six-Step L1 Closed-Loop Workflow

### Step 1: Verify Authorization Scope (`scope_check`)

- Call `scope_check` on the exact target URL/host before designing any request.
- If the verdict is `out_of_scope` or `ignored_vendor`, **stop immediately**. Never derive or preview a request against an unauthorized host or path.

### Step 2: Select a Baseline Exchange & Formulate a Minimal Hypothesis (`from_exchange_id`)

- Locate a real, previously captured exchange in the active project via `traffic_search` and inspect it via `traffic_get`.
- Select that exchange as the baseline (`from_exchange_id`) and design the **smallest single-step modification** needed to test one clear, falsifiable hypothesis.
- Confirm before previewing:
  - Uses only the operator's own test account/session (never another user's credentials or data).
  - Read-only / non-destructive with zero production mutation and zero high-frequency notification triggers (no SMS, email, captcha, password reset, or deletion endpoints).

### Step 3: Preview & Pause (`request_send(action="preview")`)

- Call `request_send` with `action="preview"`, supplying:
  - Baseline derivation: `from_exchange_id` (plus only the minimal parameter/header/path/body delta) and optional `compare_to_exchange_id`.
  - Gate 2 self-check fields: `purpose`, `expected_result`, `risk_notes`, and `minimal=true`.
- Present the full preview output clearly to the operator:
  - Exact HTTP method, URL, headers/body delta against the baseline;
  - Gate 1 risk rating and compliance verdict;
  - Whether the resulting exchange will be recorded to the local traffic store (`exchange_id` persistence);
  - The returned `approval_id` and expiration window (`10m`).
- **STOP immediately** after displaying the preview. Do not call `action="send"` or take any further external action until the operator reviews and approves out-of-band.

### Step 4: Out-of-Band Human TTY Approval (`artex-mcp approve`)

- Instruct the operator to inspect and approve the pending request in their own independent interactive terminal:
  - `artex-mcp approve --list` — list all pending approval items
  - `artex-mcp approve --show <approval_id>` — review the exact request details, baseline delta, and risk verdict
  - `artex-mcp approve <approval_id>` — type `APPROVE` interactively in a real TTY to issue a single-use `approval_token`
- **Hard prohibition**: The agent MUST NEVER run `artex-mcp approve` itself, pipe stdin to it, wrap it in a script, or attempt to obtain an `approval_token` without direct human action.

### Step 5: Execute Single Approved Step & Inspect Structured Diff (`request_send(action="send")`)

- Only after the operator manually replies with the single-use `approval_token`, call `request_send` with:
  - `action="send"`
  - `approval_id`
  - `approval_token`
  - `compare_to_exchange_id` (when comparing the response against the baseline exchange)
- Review the returned payload:
  - The newly captured `exchange_id` automatically persisted through the recording proxy;
  - The structured response diff (status, headers, and body differences relative to the baseline).
- Respect runtime limits: at least **5 seconds** between sends, at most **10 sends per run**, and single-use tokens expiring in **10 minutes**.

### Step 6: Stop at Minimum Signal & Bind Verbatim Evidence (`finding-evidence`)

- **Minimum-signal stop**: The moment the single-step response confirms or refutes the hypothesis, **STOP**. Do not chain follow-up requests to expand access, read extra records, or mutate state.
- Present the observed diff and new `exchange_id` to the operator for human confirmation.
- Once the operator confirms the finding (`verified_by_human=true`), transition to the `finding-evidence` skill:
  1. Record or update the draft with `finding_manage`;
  2. Bind verbatim quotes from both the baseline and verification `exchange_id`s using `finding_bind_traffic`;
  3. Export a redacted Markdown draft with `report_export_src` for manual review (never submit automatically).

## Non-Negotiable Boundaries

- **One request per human approval**: Never batch, loop, or retry automatically.
- **No self-approval**: Never invoke `artex-mcp approve` from agent tools or shell commands.
- **No Gate 1 overrides**: If `sendguard` blocks a request, accept the block and revise or stop; never attempt to work around compliance checks.
- **No sensitive data retention**: Keep only the minimal single observation needed to confirm the issue, and rely on redaction plus manual review before sharing any report draft.
