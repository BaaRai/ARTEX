---
name: github-dorking
description: 'Use for GitHub code/repo dorking: leaked keys, configs, internal hostnames for authorized orgs/domains. Public search routes, redact secrets, never verify credentials.'
mcps: exa, fetch
---
# github-dorking

Use for GitHub code/repo dorking: leaked keys, configs, internal hostnames for authorized orgs/domains. Public search routes, redact secrets, never verify credentials.

## Method
1. Scope first: only operator-approved domains/orgs; dorks are passive search, findings still need verification.
2. Categories: exposed files (.env/.git/backup), login/admin, API docs (swagger/openapi/graphql), cloud buckets, GitHub/code, errors/stack traces, directory listing, sensitive params (id/token/debug).
3. Execute via dork_generate + dork_search (Exa/Keenable/Bing), Exa MCP, or browser; respect rate limits, no captcha bypass or scraping abuse.
4. Redact any secret values; report URL + category + evidence, tested vs untested.


## SEVERITY GATE — MANDATORY (operator rule, server-enforced)
A 200 OK is NOT a vulnerability. Before reporting any finding, READ the response body and classify it: real data / JSON API data / command output vs SPA shell vs login page vs soft-404/403 error page served with 200 vs catch-all shell (same body for every path) vs redirect. Always run BOTH baselines: (1) a random nonexistent path on the same host, (2) the same request without auth / without the bypass header. If either baseline returns the same body, there is NO bypass and NO exposure — do not report it as one.
Declare on report_finding: response_classification, proof_type, proof_quote (verbatim from the body, present in evidence), baseline_difference.
Severity law: critical/high ONLY with concrete proof in the response — actual PII/confidential data (name, DOB, father name, mobile, account data in HTML/JSON), proven auth bypass (authenticated data/action without credentials), RCE with output, or SQLi data extraction. A public admin login page is exposure, MEDIUM at most; bypass proof is what makes it high/critical. SPA shell / soft error / catch-all / redirect = LOW at most. Missing headers/CSP/HSTS/version disclosure = LOW at most.
The server auto-downgrades unsupported high/critical at report time and again if POE>=3 verbatim-quote verification fails. Declaring critical does not make it critical; proof does. Planner/worker never final-declare high/critical: the verifier/reporter route confirms it against bound traffic and baselines first.
