---
name: src-report-draft
description: "Invoke after a human reproduced a vulnerability to assemble the SRC report draft: verify the six required elements, bind exact traffic evidence, redact secrets, and export a Markdown draft for manual review. Never submits to any platform."
---

# SRC report draft

> **Mandatory prerequisite**: Obey `src-safety-rules` strictly. Stop at minimum proof, redact all secrets and real PII, never keep or forward third-party data, and never auto-submit reports.

A report is reviewer-friendly when it is short, reproducible and evidenced. You prepare the draft;
the human verifies and submits.

## The six required elements

| # | Element | Tool field | Quality bar |
| --- | --- | --- | --- |
| 1 | Title | `title` | `[type] in [feature] leads to [impact]`, no hype |
| 2 | Vulnerability type | `vuln_type` | IDOR / BOLA / SQLi / XSS / permission-check gap / info leak ... |
| 3 | Severity | `severity` | low / medium / high / critical, justified by impact |
| 4 | Target URL | `target_url` | exact affected endpoint |
| 5 | Reproduction steps | `repro_steps` | numbered, starting state included, deterministic |
| 6 | Impact proof | `impact_proof` | what an unauthorized party would gain, with the concrete observed proof |

Also expected: `feature_point`, `remediation`, `verified_by_human=true`, and at least one bound
exchange. `report_export_src`'s checklist flags whatever is missing.

## Procedure

1. `finding_manage` (`action=get`) - read the draft and its bindings.
2. Fill gaps with `finding_manage` (`action=update`). Rewrite `repro_steps` as a numbered list a
   stranger could follow: account, role, URL, action, observed result.
3. Bind the minimum evidence with `finding_bind_traffic`:
   - `role=repro`: the request that triggers it.
   - `role=proof`: the response showing the impact (other user's data, admin action accepted...).
   - `role=baseline`: the same request without the issue, when it clarifies the delta.
   - Quotes must be verbatim; the tool rejects invented ones.
4. `report_export_src` with `out_path` - inspect the Markdown:
   - Every `[ ]` item in the checklist is either fixed or consciously accepted.
   - Redaction kept the key names and removed the values; no live cookie/token/PII left.
5. Hand the file to the human. They re-verify, adapt to the platform's form, and submit.

## Severity guidance (SRC reality)

- **Critical**: code execution, full control of another account without interaction, mass data exposure.
- **High**: permission-check gap, IDOR exposing other users' sensitive data, persistent script injection in an admin context.
- **Medium**: limited info leak, business-logic inconsistency with measurable gain, script injection that only
  affects the reporter's own session and requires a real impact chain.
- **Low**: verbose errors, minor leaks with no impact chain.
Downgrade instead of inflating: rejected reports lose credibility.

## Do not

- Submit anything yourself - no platform tool exists, by design.
- Report unverified drafts, scanner output without proof, or "possible" issues.
- Include real user data beyond the single record needed to prove the issue.
- Test outside the declared scope while gathering evidence.
