---
name: code-audit-deep
description: 'Use for deep code audit: semgrep rules, trivy/osv dependency risk, bandit/gosec, taint tracing source-to-sink, reachability verification before reporting.'
mcps: semgrep, securitycontext
---
# code-audit-deep

Use for deep code audit: semgrep rules, trivy/osv dependency risk, bandit/gosec, taint tracing source-to-sink, reachability verification before reporting.

## Method
1. Confirm operator-approved scope before any direct target traffic; passive sources first.
2. Collect evidence with timestamps; keep raw output, redact secrets.
3. Verify before claiming: reproduce minimally, rule out false positives.
4. Rate-limit active checks; no destructive actions; stop and ask operator on ambiguity.
5. Report tested vs untested, exact tools/versions used.


## SEVERITY GATE — MANDATORY (operator rule, server-enforced)
A 200 OK is NOT a vulnerability. Before reporting any finding, READ the response body and classify it: real data / JSON API data / command output vs SPA shell vs login page vs soft-404/403 error page served with 200 vs catch-all shell (same body for every path) vs redirect. Always run BOTH baselines: (1) a random nonexistent path on the same host, (2) the same request without auth / without the bypass header. If either baseline returns the same body, there is NO bypass and NO exposure — do not report it as one.
Declare on report_finding: response_classification, proof_type, proof_quote (verbatim from the body, present in evidence), baseline_difference.
Severity law: critical/high ONLY with concrete proof in the response — actual PII/confidential data (name, DOB, father name, mobile, account data in HTML/JSON), proven auth bypass (authenticated data/action without credentials), RCE with output, or SQLi data extraction. A public admin login page is exposure, MEDIUM at most; bypass proof is what makes it high/critical. SPA shell / soft error / catch-all / redirect = LOW at most. Missing headers/CSP/HSTS/version disclosure = LOW at most.
The server auto-downgrades unsupported high/critical at report time and again if POE>=3 verbatim-quote verification fails. Declaring critical does not make it critical; proof does. Planner/worker never final-declare high/critical: the verifier/reporter route confirms it against bound traffic and baselines first.
