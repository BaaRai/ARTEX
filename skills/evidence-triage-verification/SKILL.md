---
name: evidence-triage-verification
description: "Invoke this skill before finalizing investigation findings or writing reports: enforces scope checks, traffic-capture correlation, false-positive elimination, severity calibration, and remediation-first engineering documentation."
---

# Evidence Triage, Verification, and Reporting Gate

Use this skill during review, retesting, and report writing (`planner`, `worker`, `retester`, `reporter`) to ensure every reported finding is factually verified, reproducible, strictly in scope, free of duplicates/false positives, and actionable for engineering teams.

## Core verification gates (mandatory before reporting any finding)

### Gate 1: Scope and authorization check
- Confirm the affected host, IP, endpoint, or repository path is explicitly within the engagement scope.
- Remove any accidental third-party SaaS findings that belong to external vendors outside scope (document them separately only as configuration notes if relevant to the target's integration).

### Gate 2: Direct observed evidence (no speculation)
- Every finding must cite **direct observed evidence**: exact HTTP request/response pairs from captured traffic (`:8788`), TLS inspection output, DNS records, or exact source `file:line` references.
- Never report a vulnerability based solely on version banners, directory listings without sensitive contents, or theoretical assumptions that were not corroborated.
- Distinguish clearly between:
  - **Confirmed vulnerability:** Proven boundary violation or concrete security flaw with observed impact.
  - **Defense-in-depth / hygiene recommendation:** Missing hardening header, verbose banner, or minor misconfiguration without direct exploitability.
  - **Informational / inventory observation:** Exposed public metadata or expected framework behavior (e.g., public route index returning `401` on protected endpoints).

### Gate 3: False-positive elimination checklist
Before accepting a candidate finding, verify:
- Was a `200 OK` actually a soft-404, login redirect HTML, or empty JSON array rather than real data access?
- Does a discovered route enforce server-side authentication (`401`/`403`) when actually called without a privileged session?
- Is an exposed API key actually a public client-side identifier (e.g., publishable key, public nonce) rather than a private credential?
- Are duplicate findings across multiple endpoints caused by a single shared root cause (e.g., one reverse-proxy header config or one middleware)? If so, consolidate into a single root-cause finding listing affected endpoints.

### Gate 4: Redaction and safe evidence hygiene
- Redact session cookies, bearer tokens, passwords, private keys, and real user PII from all evidence snippets before saving into final reports.
- Keep reproduction steps minimal and non-destructive so developers can safely re-verify the issue and confirm their fix.

## Report structure per validated finding

1. **Title & Severity:** Clear technical title with calibrated severity (`Critical`, `High`, `Medium`, `Low`, `Info`) justified by real impact and preconditions.
2. **Root Cause:** One concise paragraph identifying the exact architectural, configuration, or code-level defect.
3. **Affected Surface:** Exact URLs, methods, parameters, or `file:line` symbols.
4. **Verified Evidence:** Minimal redacted request/response or static proof showing expected vs observed behavior.
5. **Remediation:** Concrete, stack-appropriate engineering fix and a clear verification check to confirm closure during retesting.
