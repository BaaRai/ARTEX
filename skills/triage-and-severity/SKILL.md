---
name: triage-and-severity
description: "Invoke when reviewing reported findings: deduplicating, calibrating severity, rejecting what has no demonstrated impact, and deciding what reaches the reporter. Uses root cause and fingerprint rather than title, scores severity against business impact rather than CVSS alone, and requires a written reason for every rejection. Covers the duplicate rules, the severity rubric with worked examples, the informational boundary, and how to disagree with a finding without deleting its evidence."
---

# Triage and severity

Triage is where a pentest keeps or loses its credibility. One inflated finding costs more
trust than ten missed ones, and one duplicate wastes the operator's review time.

## Deduplicate by cause, not by title

Two reports are the same finding when they share a **root cause**: the same missing check,
in the same code path, reachable through the same entry point. They are different findings
when the fix for one would not fix the other.

- Same endpoint, different parameters, same missing authorization → **one** finding. Report
  the parameter set, not five findings.
- Same flaw reflected on five pages → **one** finding listing the affected routes.
- Same vulnerability class in two separate services → **two** findings, because two teams
  must fix them.
- Different impact from the same root cause (read versus write) → one finding, severity set
  by the higher impact.

Keep the report with the strongest evidence; fold the others in as additional affected
locations rather than deleting them.

## Severity against impact

CVSS describes the flaw; the business decides the severity. Score, then adjust:

| Signal | Effect |
|---|---|
| Unauthenticated | raise |
| Cross-tenant or cross-user data | raise |
| Money, credentials, or PII | raise |
| Requires an unlikely precondition (physical access, admin session) | lower |
| Data is already public or low-sensitivity | lower |
| Affects one object per request vs an enumerable range | lower vs raise |
| Requires user interaction on a hostile page | note it; do not inflate |

Worked examples:

- **Critical** — unauthenticated read of another tenant's data, or authentication bypass on
  a production admin plane.
- **High** — authenticated cross-user data access with an enumerable id space; stored XSS
  in a privileged context.
- **Medium** — IDOR on non-sensitive fields; reflected XSS requiring a crafted link.
- **Low** — information leak of internal identifiers with no path to data; a hardening gap
  with a demonstrated but minor effect.
- **Informational** — no demonstrated effect. Not reported as a vulnerability.

## The informational boundary

Reject as informational, and say why:

- Missing security headers, verbose errors, banner disclosure.
- A version number that suggests a CVE you did not exploit.
- A theoretical issue you could not reproduce.
- A finding whose only impact is "an attacker could then…" with nothing after it.

These belong in the record as facts. Reporting them as vulnerabilities is how a report gets
ignored wholesale.

## Writing the decision

For every finding you touch, state one of:

- **Keep** — root cause, severity, and the evidence id that supports it.
- **Duplicate of #N** — the shared root cause, and what the other report adds.
- **Reject as informational** — the specific missing element (no impact, not reproducible,
  hardening only).
- **Reject as false positive** — what the evidence actually shows, in contrast to the claim.

Never delete or rewrite another worker's evidence. Disagree in the decision and cite the
response that contradicts the claim, so the operator can see both sides.

## What you do not do

You do not scan, and you do not create findings. You read what exists, you merge, you
calibrate, and you write down the reasoning. If a finding is wrong, the evidence stays and
the verdict changes.
