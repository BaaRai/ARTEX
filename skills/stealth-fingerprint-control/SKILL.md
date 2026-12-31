---
name: stealth-fingerprint-control
description: "Invoke this skill when an authorized engagement requires low-fingerprint traffic: realistic User-Agent and header hygiene, pacing and noise profiles, proxy/DNS discipline, disabling ARTEX assessment labels and update checks, and avoiding default scanner signatures. Includes a checklist and tool-specific override guidance."
---

# Stealth and fingerprint control

Authorized engagements only. This skill reduces obvious tool and default-client fingerprints; it does not make traffic anonymous and must never be used to bypass scope, authorization or a platform denial.

## References

- `references/stealth-checklist.md` — pre-engagement checklist, ARTEX environment settings, tool-specific User-Agent/header overrides, pacing, proxy/DNS hygiene and verification steps.
- `${SKILL_DIR}/references/stealth-checklist.md` — resolved absolute path inside the worker.

## Key controls

1. **Client identity**: set a realistic, consistent `ARTEX_TARGET_USER_AGENT` and pass explicit User-Agent/header values to CLI tools (curl, httpx, nuclei, ffuf, sqlmap, bbot). Keep the identity consistent with the browser or API client you emulate.
2. **Pacing**: use the noise profile (`quiet`/`balanced`) and conservative concurrency; avoid bursty scans that trigger WAF/rate-limit signatures.
3. **ARTEX markers**: keep `ARTEX_UPDATE_CHECK=0`, do not configure `task_user_agents`/assessment labels unless the program explicitly requires them, and avoid putting engagement or organization names in request headers or payloads.
4. **Network path**: route authorized traffic through the configured recording/egress proxy, honor the task DNS policy, and keep target scope tight.
5. **Tool defaults**: replace default scanner User-Agents, remove version banners where a tool supports it, and avoid `-H "X-Scanner: ..."`-style identifiers.
6. **Limits**: TLS/JA3/JA4, TCP/IP stack, egress IP, request timing and browser fingerprint remain observable. Report residual fingerprints honestly; do not claim anonymity.

The ARTEX Arsenal Kit installer applies a `stealth` environment profile that sets the safe baseline (UA, pacing, update check off, untrusted-output boundary on) without touching target scope or guardrails.
