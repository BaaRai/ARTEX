---
name: auth-session-boundary-audit
description: "Invoke this skill to investigate authentication flows, session lifecycle, JWT hygiene, multi-tenant isolation, and role-based access control matrices on an authorized application using authorized test accounts, mapped to OWASP API1, API2, API3, API5, and API9."
---

# Authentication, Session, and Authorization Boundary Audit

Use this skill on **authorized** applications when you have test accounts (or documented role definitions) and need a rigorous, evidence-backed audit of authentication, session management, multi-tenant boundaries, and API response minimization.

## Boundaries and authorization rules

- **Test accounts only:** Access-control verification must use explicitly provisioned test accounts (e.g., Tenant A vs Tenant B, User vs Admin) or synthetic records created for the assessment. Never access, modify, or exfiltrate real customer data.
- **Non-destructive verification:** Prefer read (`GET`) or reversible test-record operations to prove boundary enforcement. Avoid account lockouts, password-spraying bursts, or actions affecting other users.

## Investigation workflow

### 1. Build the Role x Endpoint Authorization Matrix
- Combine endpoint inventories from `api-recon`, `js-bundle-surface-audit`, and captured traffic (`:8788`).
- Group endpoints by sensitivity:
  - Unauthenticated / public routes
  - Standard authenticated user routes (object-scoped: `API1` BOLA)
  - Cross-tenant / organization-scoped routes (multi-tenant isolation / RLS)
  - Administrative / privileged routes (`API5` BFLA)
- For each sensitive endpoint, document **Expected Access** per role (Anonymous, User A, User B / Tenant B, Admin) before running checks.

### 2. Authentication and session lifecycle audit (`API2`)
- **Login & recovery flows:** Check error-message consistency (account enumeration indicators), CSRF protection on state-changing auth routes, MFA enforcement consistency, and token delivery (never in URL query strings or referrer-leaking redirects).
- **Session invalidation:** Verify that logout, password change, role downgrade, and session revocation immediately invalidate existing session cookies or refresh tokens on the server side.
- **JWT passive hygiene inspection:** Decode observed JWT headers and payloads locally (base64url decode only) to verify:
  - Strong asymmetric or properly managed signing algorithm (`alg`), never `none`.
  - Reasonable `exp` lifetime, presence of `iss` / `aud` / `sub` / `jti` claims, and absence of sensitive PII or secrets inside unencrypted JWT payloads.

### 3. Cross-account and multi-tenant boundary verification (`API1` / `API5`)
- Using authorized Test Account A and Test Account B, verify that:
  - Object identifiers (UUIDs or integer IDs) belonging to Account A cannot be read or modified by Account B (`403`/`404` consistently).
  - Administrative endpoints reject standard user tokens server-side (not just hidden in UI).
  - Tenant context cannot be overridden via client-supplied parameters (`tenant_id`, `org_id`, custom headers) when authenticated under a different tenant.

### 4. Response property minimization audit (`API3` BOPLA)
- Inspect JSON responses on profile, listing, and detail endpoints for excessive data exposure (internal flags, password hashes, MFA secrets, billing tokens, other users' emails/metadata, or debug fields not rendered in the UI).
- Check whether undocumented read-only fields (`role`, `is_admin`, `verified`, `plan`) are ignored by server-side allowlists on update endpoints.

## Expected output artifacts

1. **Authorization Matrix Table:** `Endpoint | Method | Anon | User A | User B/Tenant B | Admin | Status (Pass/Fail)`.
2. **Session & JWT Hygiene Summary:** Token lifetime, invalidation behavior, cookie flags, and claim review.
3. **Validated Boundary Findings:** Only differences proven with clean request/response evidence (redacted tokens) and mapped to OWASP API Top 10 categories with concrete server-side fixes.
