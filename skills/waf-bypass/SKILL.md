---
name: waf-bypass
description: Invoke this skill when a target sits behind a detected or suspected WAF/CDN (Cloudflare, AWS WAF, Akamai, Imperva, F5 ASM, ModSecurity) and payloads for another skill (XSS, SQLi, RCE, path traversal) are being blocked or filtered — fingerprinting the WAF, origin-IP discovery, and encoding/obfuscation techniques to get a payload through without changing what it does to the backend.
trigger: waf, waf bypass, cloudflare bypass, mod_security, modsecurity, 403 forbidden bypass, blocked payload, origin ip, waf fingerprint, akamai bypass, imperva bypass, f5 asm
---

# WAF Detection & Bypass

This skill is a bypass layer for other skills, not a vulnerability class on its own: it
exists to get a payload already designed by `web-pentesting`, `http-request-smuggling`, or a
similar skill past a filter so the underlying flaw can still be confirmed. Fingerprinting
technique drawn from [wafw00f](https://github.com/EnableSecurity/wafw00f) (BSD-3-Clause);
obfuscation payloads drawn from the `payloads-all-the-things` skill already in this
environment, sourced from
[PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) (MIT License).

## Boundaries

- Only bypass filters standing between you and an authorized target; never attack the WAF
  vendor's own infrastructure or shared/multi-tenant edge nodes.
- Don't flood with automated fuzzing to "map every rule" — a handful of differential
  requests is enough evidence; bulk scanning tools often cross the engagement's rate limits
  and may trip the target's abuse detection rather than just its WAF.
- Origin-IP discovery (bypassing the CDN) only through passive/OSINT sources (crt.sh,
  historical DNS, Censys/Shodan history) — do not treat finding the origin as the finding
  itself; it is an enabler. Confirm the candidate IP really serves the authorized app
  (matching TLS cert, app fingerprint, response body) before sending it any test traffic.
- A 200 instead of a 403 is not proof of exploitation. Verify the underlying payload still
  executed using the same verification approach as the vulnerability skill you unblocked.

## Phase 1: Fingerprint

- Response headers on a normal request: `Server`, `X-Powered-By`, CDN-specific headers
  (`cf-ray`, `cf-cache-status`, `x-amz-cf-id`, `x-akamai-*`, `x-iinfo`, `x-sucuri-id`).
- Trigger a blocked request (`' OR 1=1--`, `<script>alert(1)</script>`) and compare the
  403/406 body and status line against known WAF block-page signatures.
- Tool: `wafw00f <target>` for automated identification when available; cross-check its
  verdict against the header/error-page evidence above rather than trusting it alone.
- TTL/response-time differential between a clean and a blocked request can also indicate a
  challenge/JS-verification layer (Cloudflare "Under Attack" mode, Akamai Bot Manager).

## Phase 2: Origin discovery (if CDN-fronted)

- crt.sh / certificate transparency logs for historical A records predating CDN onboarding.
- Subdomains that may bypass the CDN entirely (direct-connect `mail.`, `direct.`, `origin.`,
  `dev.`, `staging.` records; mail-server MX/SPF records often leak a real origin IP).
- Shodan/Censys historical IP history for the hostname.
- Confirm a candidate origin by sending the same `Host` header used on the CDN'd hostname
  directly to the candidate IP and diffing the response against the CDN'd response — same
  app fingerprint, same TLS cert CN/SAN, same session behavior. A match that still differs
  only in headers is expected (no CDN headers on direct origin hits).

## Phase 3: Payload obfuscation

Use the smallest change that still defeats the specific rule that blocked the request —
prefer the technique below, then re-send the exact same original payload underneath it.

| Technique | Example |
|---|---|
| Case randomization | `UnIoN SeLeCt` |
| Inline SQL comments | `UNI/**/ON SEL/**/ECT` |
| Encoding | URL double-encoding, Unicode normalization, HTML entities, UTF-7 |
| Whitespace substitution | tabs, newlines, or `%0a`/%0d` instead of spaces |
| Parameter pollution | duplicate parameter names, array/bracket syntax (`id[]=1&id[]=2`) |
| Alternate content-type | switch `application/json` body to `multipart/form-data` or vice versa |
| Chunked/smuggled delivery | see the `http-request-smuggling` skill — desync the WAF and the origin so only the origin sees the payload |
| Null-byte / line-break injection | `payload%00`, embedded `\r\n` inside a header value |

For each attempt, record which single technique flipped the response from blocked to
passed — this is the artifact that proves a rule gap, not just that *something* worked.

## Phase 4: Verify, don't assume

A passed WAF is a means, not a finding. Hand the now-unblocked payload back to the
originating skill's own verification steps (reflected value, SQL error/boolean diff,
command output, etc.) before reporting anything. Record the specific bypass technique in
the finding so it is reproducible without re-discovering it.
