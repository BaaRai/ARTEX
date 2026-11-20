---
name: web-auth
description: "Invoke this skill when testing any authentication surface: login, signup, password reset/recovery, JWT/session handling, OAuth/SSO/OIDC/SAML flows, 2FA/OTP, or when you need to prove one user can act as another through an auth mechanism rather than a plain ID swap."
---

# Web Authentication Testing

Auth flaws are the fastest path to "act as someone else" without touching business logic. This skill attacks the mechanism itself: tokens, sessions, flows. Object-level swaps belong to the payment-logic/api-security BOLA matrix; here you prove the *door* is open, then hand the door to those playbooks.

## Phase 1: enumeration and recon

- [ ] Map every auth entry point: `/login`, `/auth/*`, `/oauth/*`, `/sso/*`, `/callback/*`, `/signup`, `/register`, `/forgot`, `/reset`, `/activate`, `/verify`.
- [ ] Username enumeration: compare responses (text, status, timing) for existing vs random users on login, registration ("already taken"), and reset ("no account with this email"). A `204`/timing delta from a reset endpoint is a usable signal even when no mail arrives.
- [ ] Capture the auth artifact end to end: cookie names + flags (`HttpOnly`, `Secure`, `SameSite`), token claims, where the token travels (header vs cookie vs body).

## Phase 2: password reset & recovery

- [ ] Reset-token entropy: how many characters, alphanumeric or base64, UUID? Predictability = takeover.
- [ ] Token reuse: does a reset token still work after the first use? After logout? On a different device/IP?
- [ ] User-id swap: reset token generated for user A applied in a request body referencing user B (the classic Korean-bank pattern).
- [ ] Expired-token edge: token exactly at expiry boundary, `exp` claim in embedded JWTs.
- [ ] Method/path variants on the reset endpoint (PUT/PATCH, trailing slash, `.json`).
- [ ] Response leak: does the endpoint differ between "sent" and "unknown email"?

## Phase 3: JWT and token mechanics

- [ ] `alg: none` (both `none` and `None`/`nOnE` case tricks), signature stripped.
- [ ] Algorithm confusion: RS256 token signed with the public key as an HMAC secret.
- [ ] Weak HMAC secret: dictionary attack with jwt_tool (or a local script) — test common secrets, tenant names, "secret", the app domain.
- [ ] Claim manipulation: `sub`, `role`, `scope`, `exp`, `iat`, `iss` tampered with valid signature where the secret is known; expired-token acceptance.
- [ ] `kid` / `jku` / `x5u` header injection: path traversal and SSRF via key lookup.
- [ ] Replay across contexts: token issued for brand A / tenant A used on brand B / API v1↔v2 (ties into payment-logic cross-tenant).
- [ ] JWE wrapping a JWS (decrypt-then-sign confusion).

## Phase 4: session management

- [ ] Session fixation: session id assigned pre-login still valid post-login?
- [ ] Concurrency: same account logged in from two places — both alive, or is there a single-session policy you can abuse (log out everywhere from one, survive with the other)?
- [ ] Logout: is the old session id actually dead (replay right after)?
- [ ] Long-lived refresh tokens: rotation on use? Revocation on refresh-token reuse?
- [ ] Privilege-change propagation: role upgraded mid-session without re-login.

## Phase 5: OAuth / SSO / OIDC / SAML

- [ ] `redirect_uri`: exact match vs prefix vs contains? Open redirect chained into token theft.
- [ ] Missing/forged `state`: CSRF into account linking; link attacker's OAuth identity to victim account.
- [ ] Token leakage: `access_token` in URL fragment (implicit flow), in `Referer`, in logs, in a `responder`/postMessage to a loose origin.
- [ ] OIDC: absent `nonce`, `at_hash`/`c_hash` not verified, audience mismatch between authorization and token endpoints.
- [ ] SAML: unsigned or signature-stripped assertions, XML entity expansion, `AudienceRestriction` ignored, assertion replay.
- [ ] Social-login callbacks: Telegram/VK/Google/Apple callbacks accepting arbitrary `code` or user id (for Telegram specifics see tg-miniapp).
- [ ] Account-linking races: link two external identities to one account, then unlink one — orphans a session that still works.

## Phase 6: 2FA / OTP / passkey

- [ ] OTP resend race: request codes N times concurrently, try all received codes.
- [ ] OTP reuse after success; OTP with fixed length — brute-force digits online if rate limit is per-minute.
- [ ] SMS-gateway angle: number formatted as SIP URI or E.164 edge cases accepted by the SMS provider.
- [ ] WebAuthn: `userVerification` requirement stripped or ignored.
- [ ] TOTP: clock-drift window wider than ±30s; counter reuse after device reset.
- [ ] 2FA bypass by field: `mfa=false` in the login body, `bypass_2fa` flag, 2FA endpoint callable with only the session token (skip the first factor entirely).

## Two-session diff standard

Any claim "A can do X as B" must be shown as two request/response pairs: the authorized baseline (B as B) and the attack (A acting as B), byte-diffable, saved in the work dir. A screenshot of a different username is not proof.

## Completion self-check

- [ ] Every tested flow has artifacts for both the normal and the mutated request.
- [ ] Token/session findings include the full auth context (cookie set, headers) so a retester can replay.
- [ ] No finding relies on a single ambiguous response — at least one control request alongside it.
