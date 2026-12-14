---
name: web-posture-hygiene
description: "Invoke this skill to perform a non-destructive HTTP, TLS, security header, cookie, CORS, CSP, and surface-hygiene audit on authorized web applications and APIs, aligned with OWASP WSTG and Mozilla Observatory standards."
---

# Web Posture and Security Header Hygiene Audit

Use this skill on **authorized** web apps and APIs to systematically audit transport security, browser-enforced defense headers, cookie attributes, CORS configuration, and information-disclosure hygiene using standard read-only HTTP/TLS inspection.

## Boundaries

- **Non-destructive only:** Use standard `HEAD`/`GET`/`OPTIONS` requests and TLS handshakes at a gentle request rate. Never run load tests, DoS probes, or state-changing mutations.
- **Avoid low-signal noise:** Report missing headers or hygiene issues accurately with their real impact tier (Informational / Low / Medium) and concrete remediation rather than inflating severity.

## Investigation checklist

### 1. TLS and transport security
- Inspect negotiated TLS protocol versions (`TLS 1.2` / `TLS 1.3`), cipher suite strength, certificate chain validity, expiration date, hostname match, and SAN list.
- Verify HTTP-to-HTTPS redirection behavior (`301`/`308` permanent redirect to canonical HTTPS origin) and check that cookies are never issued over plain HTTP.
- Audit `Strict-Transport-Security` (HSTS): presence, `max-age` (>= 31536000 recommended), `includeSubDomains`, and `preload` alignment.

### 2. Browser defense headers (Mozilla Observatory / OWASP WSTG)
Inspect responses on HTML documents, API JSON endpoints, and error pages (`404`/`500`):
- **Content-Security-Policy (`CSP`):** Check whether `script-src` avoids `'unsafe-inline'` and `'unsafe-eval'`, uses per-request nonces or hashes, restricts `object-src 'none'`, `base-uri 'self'`, and `frame-ancestors`.
- **Cross-origin isolation & MIME safety:** Check `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy` (`same-origin`), `Cross-Origin-Resource-Policy`, `Referrer-Policy` (`strict-origin-when-cross-origin` or stricter), and `Permissions-Policy`.
- **Cache hygiene on authenticated/sensitive routes:** Verify `Cache-Control: no-store, private` (or equivalent) on login, session, profile, and financial/PII API responses so shared caches and browser history do not retain sensitive payloads.

### 3. Cookie security attributes
For every `Set-Cookie` header observed across authentication and session flows:
- Verify `HttpOnly` on session/auth tokens (prevents client-side script access).
- Verify `Secure` on all sensitive cookies.
- Verify `SameSite` (`Lax` or `Strict`, or `None; Secure` only when explicitly required for cross-site flows).
- Check `Domain` and `Path` scoping for overly broad wildcard exposure across sibling subdomains.

### 4. CORS policy inspection
- Send benign `OPTIONS` or `GET` requests with an arbitrary untrusted `Origin: https://untrusted-audit.example` header.
- Verify the response does **not** reflect arbitrary origins into `Access-Control-Allow-Origin` combined with `Access-Control-Allow-Credentials: true`, and does not trust `Origin: null` for authenticated endpoints.

### 5. Surface and metadata hygiene
- Inspect `Server`, `X-Powered-By`, framework version headers, and error responses (`400`/`404`/`405`/`500`) for stack traces, internal file paths, or verbose framework debug output.
- Inspect `/robots.txt`, `/sitemap.xml`, and `/.well-known/security.txt`: flag any internal admin/private routes inadvertently disclosed in `robots.txt` `Disallow:` entries.

## Reporting standard

For each finding, record:
1. Exact URL, HTTP method, and relevant response headers (with sensitive cookies/tokens redacted).
2. Security control gap and realistic impact level.
3. Concrete configuration fix (exact header value or reverse-proxy directive).
