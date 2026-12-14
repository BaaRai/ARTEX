---
name: csrf-clickjacking
description: Invoke this skill when testing a web application for Cross-Site Request Forgery (missing/weak anti-CSRF tokens on state-changing requests) or Clickjacking/UI-redress (missing or misconfigured frame-busting protections) — token analysis, SameSite cookie behavior, and PoC page construction.
trigger: csrf, cross-site request forgery, clickjacking, ui redress, x-frame-options, frame busting, samesite bypass, csrf token bypass, csrf poc
---

# CSRF & Clickjacking

Both classes depend on getting a victim's authenticated browser to perform an action the
victim didn't intend — CSRF through a forged cross-origin request, clickjacking through an
invisible/disguised frame. Treat them together because the triage steps overlap:
confirming a state-changing endpoint and checking its origin/frame protections.

## Boundaries

- **No destructive testing.** A CSRF or clickjacking PoC must target a benign,
  reversible, or already-authorized test action (e.g., a profile-field update on a test
  account, adding a harmless item, toggling a setting back afterward) — never a
  destructive action (password change that locks out a real account, fund transfer,
  account deletion, privilege grant) against anything but an account created for the test.
- PoC pages are hosted locally/sandboxed and only ever submitted by the tester's own
  authenticated test-account browser session — never distributed to, or triggered
  against, a real user.
- Finding evidence is the forged request succeeding against the tester's own session;
  do not attempt to find or target a real victim's session/cookie.

## Phase 1: CSRF — identify state-changing endpoints

- Enumerate requests that change state: profile updates, password/email change,
  fund transfers, privilege grants, item purchases, settings toggles (reuse
  `api-recon`/`web-pentesting` endpoint maps).
- For each, record the method (GET requests that change state are themselves a finding —
  no token can help if the action fires on a simple link/image load), and whether a
  CSRF token or equivalent is present in the body/header.

## Phase 2: CSRF — token and cookie analysis

| Check | What it means if it fails |
|---|---|
| Token absent entirely | Likely exploitable — confirm the request succeeds with the token field removed |
| Token present but not validated server-side | Resubmit with the token blank, or the token from a *different* session, and confirm the request still succeeds |
| Token tied to session but not re-checked per-request | Reuse an old/expired token against a current session |
| `SameSite=Lax`/`None` on the session cookie | `Lax` still allows top-level GET navigation CSRF; `None` without `Secure` allows cross-origin POST — check the exact cookie attributes, don't assume `SameSite` alone is sufficient mitigation |
| Custom header required (e.g., `X-Requested-With`) with no CORS exposure | Generally mitigates browser-based CSRF unless a CORS misconfiguration (see below) lets a cross-origin page set it |
| CORS `Access-Control-Allow-Origin: *` + `Allow-Credentials: true` combined with a custom-header requirement | The custom-header protection is defeated — an attacker page can set the header via a credentialed CORS request |

## Phase 3: CSRF — proof of concept

- Build a minimal auto-submitting HTML page (`<form>` with hidden inputs + `onload`
  submit, or a `fetch()` with `credentials: 'include'` for JSON endpoints) reproducing the
  state-changing request without the token, or with a stripped/foreign token.
- Load the PoC page in the same browser profile as an authenticated test session and
  confirm the target state actually changed — a request that merely returns 200 without
  the underlying state changing is not a confirmed finding.
- Revert any state the PoC changed on the test account once the finding is recorded.

## Phase 4: Clickjacking — header and frame checks

- Check response headers on sensitive pages (login, account settings, payment, admin
  actions): `X-Frame-Options` (`DENY`/`SAMEORIGIN` vs. absent) and `Content-Security-Policy:
  frame-ancestors` (the modern, CSP-based replacement — a page can set both, and CSP
  `frame-ancestors` takes precedence in browsers that support it).
- Absent or permissive framing headers on a page that performs a one-click sensitive
  action (not just "any page lacks the header" — the finding is the combination of
  frameable + a dangerous single-click action on that page) is the exploitable condition.

## Phase 5: Clickjacking — proof of concept

- Build a minimal PoC: target page in an `<iframe>` with `opacity:0`/`pointer-events`
  layered under a decoy UI element positioned over the sensitive action's button/link.
- Confirm in a real browser (not just by inspecting headers) that the frame loads and the
  overlay aligns with the real action — a theoretical missing header without a working
  overlay PoC is a weaker finding.
- Note any client-side frame-busting JS and whether it can be defeated (e.g., the classic
  double-frame bypass, or `sandbox="allow-forms"` on the containing iframe neutralizing
  busting scripts that rely on `window.top` navigation).

## Verification

Report only with: the exact request/PoC used, the before/after state proving the forged
action succeeded (CSRF) or a screenshot/recording of the working overlay (clickjacking),
and the specific missing/misconfigured control (absent token, `SameSite` value, absent
`X-Frame-Options`/`frame-ancestors`).
