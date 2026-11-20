---
name: waf-bypass
description: "Invoke this skill when requests to the target are blocked, challenged, or rate-limited by a web application firewall, CDN security layer, or bot manager (403/429/503 on specific requests, challenge JS pages, acw_tc/__cf_bm-style cookies), or when an initial exploit payload is rejected while the same request shape passes."
---

# WAF Bypass & Payload Variants

A WAF verdict is about the *shape* of the request, not the truth of the request. Most bypasses are one-line transforms that preserve meaning while breaking the rule. Systematically mutate one dimension at a time and keep a ledger of what passed and what was blocked — the ledger is the finding trail.

## Before anything else

- [ ] Identify the WAF fingerprint: challenge HTML title, `Set-Cookie` markers (`acw_tc` = Cloudflare-family/Akamai-style, `__cf_bm`, `ay_fv`, `ts_*` = F5, `WAF_*`), response header names. Name it in your notes so later requests don't re-diagnose.
- [ ] Baseline the 404: request a nonsense path and save the response. Your later fuzzer depends on knowing what "not blocked" looks like.
- [ ] Separate the three failure modes before choosing a technique: (1) *signature match* (payload string blocked), (2) *rate limit* (too many requests), (3) *bot challenge* (JS proof-of-work). Signature → mutation tricks below. Rate → slow down / rotate IP (see proxy-egress). Bot challenge → browser automation (Playwright) or solve once and reuse the cookie.

## Request-shape mutations (signature matches)

Try in this order; stop at the first pass and record why it worked:

1. **Path variants**: `%2f` encoding, double slash `//`, dot-segment `./x/../y`, case change (`/Api/`), trailing slash, Unicode normalization (`%c0%af`), leading `;` (`/;/api`).
2. **Query-prefix**: `/target?a=b` — some rules match the raw path only.
3. **Method override headers**: `X-HTTP-Method-Override`, `X-Method-Override`, `X-Rewrite-URL`, `X-Original-URL`, `X-Routed-Url`, `_method=` in body. Many WAFs rule on `GET` while the app honors the override.
4. **Body encodings**: JSON ↔ form-urlencoded ↔ multipart ↔ XML (XXE if XML is accepted). A rule written for JSON strings misses the same value in a form field.
5. **Content-Type confusion**: send `application/x-www-form-urlencoded` with a JSON body (and vice versa); `application/xml` with JSON content on JSON APIs.
6. **Encoding inside values**: double URL-encode, UTF-8 overlong forms for `<`, `'`, `(`, hex vs % encoding, Unicode escape in JSON strings.
7. **Parameter pollution**: `?role=user&role=admin`; duplicate array indices.
8. **Chunked transfer + HTTP/1.0/1.1/2 switches**; keep-alive vs Connection: close. Desync between WAF and backend parsers is the classic gap.
9. **Header order and junk headers**: append benign long headers to shift offsets; reorder cookies.
10. **Cookie smuggling**: same parameter in Cookie and query; oversized cookies that get truncated differently at WAF vs backend.
11. **Protocol wrap**: GraphQL query wrapping the REST verb; JSON-RPC `method` field; WebSocket frames instead of HTTP.

## Payload variants (attack-variants)

When a known payload is blocked, generate variants by one semantic-preserving transform at a time:

- [ ] SQLi: `' OR '1'='1` → `" UNION SELECT NULL--` → `1 AND SLEEP(1)` → inline comments `/*!50000sleep(1)*/` → string concatenation (`CONCAT('sl','eep')`).
- [ ] XSS: `<script>` → `<ScRiPt>` → `<img src=x onerror=...>` → event-handler swap → DOM variant (`javascript:` in a reflected param used by location).
- [ ] Command injection: `; id` → `|id` → `` `id` `` → `$(id)` → newline `%0aid` → backslash-escaped newline.
- [ ] SSTI: `${7*7}` → `{{7*7}}` → `#{7*7}` → `{{''.__class__}}`.
- [ ] For every variant, keep a ledger file in the work dir: `timestamp | variant | status | response marker`. When one passes, replay the *exact* winning shape (byte-identical) and save the pair.

## Rate-limit hygiene

- Stay within the engagement noise profile. A bypass technique that turns a rate-limited 429 into a flood-429 gained nothing.
- If a ban appears mid-campaign: stop, record the ban (time, endpoint, IP), rotate exit (see proxy-egress), wait, resume. Log it as an ops note, not a finding.

## Completion self-check

- [ ] WAF identified and named in notes.
- [ ] Every bypassed request has the blocked original AND the passing variant saved side by side.
- [ ] Ledger file exists in the work dir with pass/block history.
- [ ] No conclusion says "the WAF allows X" without the replay artifact.
