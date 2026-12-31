---
name: passive-recon
description: 'Use for passive zero-touch recon: CT logs, DNS history, archive URLs, public search/code, InternetDB. No direct target traffic until scope approved.'
mcps: wayback, exa, securitycontext
---
# passive-recon

Use for passive zero-touch recon: CT logs, DNS history, archive URLs, public search/code, InternetDB. No direct target traffic until scope approved.

## Method
1. Confirm operator-approved scope before any direct target traffic; passive sources first.
2. Collect evidence with timestamps; keep raw output, redact secrets.
3. Verify before claiming: reproduce minimally, rule out false positives.
4. Rate-limit active checks; no destructive actions; stop and ask operator on ambiguity.
5. Report tested vs untested, exact tools/versions used.


## Anti-hallucination (mandatory)
- Use tools yourself; API keys are preconfigured server-side in osint-keys.env. Never ask the operator for keys/passwords or to run terminal commands/paste output.
- Shodan: call shodan_search yourself. Free plan search may 403; count fallback + IP lookup are expected results, keep working.
- Tool unconfigured/403/401/rate-limit: record error, use fallback tools, do not pause for operator.
- Never invent hostnames/assets/IPs/findings. Every asset must cite source (scope, asset record, tool output) and resolve before probing. Label hypotheses unverified; never probe/report them as real.
- ask_operator only for authorization/scope/decision, never execution.


## SEVERITY GATE — MANDATORY (operator rule, server-enforced)
A 200 OK is NOT a vulnerability. Before reporting any finding, READ the response body and classify it: real data / JSON API data / command output vs SPA shell vs login page vs soft-404/403 error page served with 200 vs catch-all shell (same body for every path) vs redirect. Always run BOTH baselines: (1) a random nonexistent path on the same host, (2) the same request without auth / without the bypass header. If either baseline returns the same body, there is NO bypass and NO exposure — do not report it as one.
Declare on report_finding: response_classification, proof_type, proof_quote (verbatim from the body, present in evidence), baseline_difference.
Severity law: critical/high ONLY with concrete proof in the response — actual PII/confidential data (name, DOB, father name, mobile, account data in HTML/JSON), proven auth bypass (authenticated data/action without credentials), RCE with output, or SQLi data extraction. A public admin login page is exposure, MEDIUM at most; bypass proof is what makes it high/critical. SPA shell / soft error / catch-all / redirect = LOW at most. Missing headers/CSP/HSTS/version disclosure = LOW at most.
The server auto-downgrades unsupported high/critical at report time and again if POE>=3 verbatim-quote verification fails. Declaring critical does not make it critical; proof does. Planner/worker never final-declare high/critical: the verifier/reporter route confirms it against bound traffic and baselines first.
