---
name: role-baseline
description: "Invoke this skill before asserting any IDOR/BOLA/object-access or privilege finding on a multi-role or multi-tenant target: establish the per-role baseline matrix (user/staff/admin x endpoint x object ownership) per tenant first, then test only deltas against it."
---

# Role Baseline (IDOR/BOLA frontier)

Most object-access false positives come from testing one identity against endpoints
without knowing what each role legitimately reaches. IDOR detection only works when
observed access is compared against a per-role baseline. In a fleet of cloned skins
(20+ near-identical tenants), the same role's frontier differs per tenant, so the
baseline is per (tenant, role) pair — never global.

## Phase 1 — establish the baseline

- [ ] Identify the role tiers present (user / staff / admin; sometimes operator or superadmin). Tier evidence: distinct login endpoints, distinct cookies or claims, distinct panel URLs.
- [ ] For each tier you hold valid credentials for (register cheap tiers yourself; reuse already-existing accounts — never create new ones mid-campaign), run a fixed probe matrix once per tier:
  - own object, another same-role user's object, a higher-tier object, and a cross-tenant object when two tenants are in scope.
- [ ] Register the result as facts in one compact table, one row per probe: `tenant | role | endpoint | object | status | verdict`. That table is the baseline. Extend it whenever a new object type appears; do not rewrite history.
- [ ] Note how the role is actually asserted per surface: token claim, session attribute, DB lookup, or request header. Surfaces frequently differ, and partial enforcement is the interesting part.

## Phase 2 — delta testing (the only findings that count)

- [ ] A finding requires crossing the baseline frontier: role R reading, modifying, or deleting an object whose matrix row says 403/404/empty for R. Same-tier cross-user is IDOR; same-tier cross-tenant is tenant bleed; lower-role reaching higher-tier objects is vertical privilege escalation.
- [ ] If the baseline is already open (role R reads other users' objects on some matrix endpoint), do not file each new endpoint as a fresh IDOR. File the systemic flaw once, with the widest evidence set.
- [ ] 200 on your own object proves nothing. 403 everywhere proves nothing until one cell breaks.
- [ ] Mutating probes only where the baseline shows at least read access, with minimal values (R$1, 1 point) on reversible targets. Any real money movement still requires operator approval regardless of what the baseline says.

## Phase 3 — hand off to judge and retester

- [ ] Every finding must cite the crossed baseline row: which role, which endpoint, which object, expected verdict vs observed status. Judge and retester replay the baseline request and the finding request side by side; a finding without its baseline row is unjudgeable.
- [ ] Retester replay order: baseline request (must pass) → finding request (must break) → baseline again (stability). Drift between the two baseline hits means the matrix went stale, not necessarily that the flaw closed.
- [ ] When the matrix changes (new endpoint, new object type, post-fix redeploy), re-run it and keep the old table in facts — the judge compares findings against the frontier that was live at discovery time.

## Pitfalls

- Role claims may be spoofable inside the token but enforced server-side: baseline by observed behavior per surface, not by the JWT claim alone.
- Staff/admin panels usually share the same API gateway: enumerate their routes like any other endpoint, not as a separate application.
- List and pagination responses can leak other objects inside an endpoint that is otherwise baseline-403 — inspect list payloads field by field, not just status codes.
- Cloned skins: one skin's baseline never transfers to the next. Rebuild per tenant, but reuse the endpoint matrix — same template, same surface shape.
- Budget rule: the baseline should cost no more than ~2x whatever you then spend exploiting the deltas. The matrix exists to make exploitation targeted, not to become its own campaign.
